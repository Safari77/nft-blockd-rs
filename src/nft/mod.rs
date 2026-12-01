#[allow(unsafe_code)]
pub mod nlmsg;

use std::{
    collections::{HashMap, HashSet},
    io,
    mem::{offset_of, size_of},
    net::IpAddr,
    os::unix::io::{AsRawFd, RawFd},
    time::Duration,
};

use nftnl::{Batch, FinalizedBatch, MsgType, ProtoFamily, nftnl_sys::libc};
use tracing::{debug, warn};

use crate::{
    error::DaemonError,
    nft::nlmsg::{
        ElemSpec, ElementSet, IpKind, KernelSetInfo, ListedElem, NLM_F_DUMP_INTR_U16,
        SetElemAction, SetId, build_getset_msg, build_getsetelem_msg, cstr_lossy,
        parse_set_elems_msg, parse_set_info_msg,
    },
};

/// Threshold below which batched existence checks use individual `GETSETELEM` probes
/// instead of streaming a full `NLM_F_DUMP` of the kernel set.
const SMALL_BATCH_PROBE_THRESHOLD: usize = 64;

/// Receive timeout applied to the Netlink socket (`SO_RCVTIMEO`) so a wedged kernel call cannot
/// block the `nft-netlink` worker thread indefinitely.
const DEFAULT_NETLINK_RECV_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddOutcome {
    Added,
    Existed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddSummary {
    pub added: Vec<IpAddr>,
    pub existed: Vec<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelSummary {
    pub deleted: Vec<IpAddr>,
    pub not_found: Vec<IpAddr>,
}

/// Retention constraints enforced on `ADD` operations against kernel set metadata.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TimeoutPolicy {
    /// Require the target set to have `flags timeout` and every inserted element to have a finite
    /// timeout (either an explicit non-zero element timeout or a finite set-level `NFTNL_SET_TIMEOUT`).
    pub require_finite_timeout: bool,
    /// Optional upper bound on effective element retention (applies to both explicit timeouts and
    /// kernel set-level default timeouts when `timeout` is omitted or `0`).
    pub max_timeout: Option<Duration>,
}

impl TimeoutPolicy {
    /// Returns `true` when finite retention must be verified against the kernel set.
    #[must_use]
    pub const fn requires_finite_timeout(self) -> bool {
        self.require_finite_timeout || self.max_timeout.is_some()
    }
}

/// Validates a single `ADD` entry against target set family, key type, and retention policy
/// without interpolating any raw IP literal into error messages.
pub(crate) fn validate_add_entry(
    id: &SetId,
    info: KernelSetInfo,
    elem: ElemSpec,
    policy: TimeoutPolicy,
) -> Result<(), DaemonError> {
    let actual_kind = IpKind::from_ip(elem.ip);
    validate_family_compat(id.family, actual_kind)?;

    if let Some(expected_kind) = info.key_kind
        && actual_kind != expected_kind
    {
        return Err(DaemonError::BadRequest(format!(
            "IP version mismatch: set '{}' expects {expected_kind:?}, got {actual_kind:?}",
            cstr_lossy(&id.set)
        )));
    }

    if elem.timeout.is_some() && !info.has_timeout {
        return Err(DaemonError::BadRequest(format!(
            "set '{}' does not have `flags timeout` enabled",
            cstr_lossy(&id.set)
        )));
    }

    if policy.requires_finite_timeout() && !info.has_timeout {
        return Err(DaemonError::BadRequest(format!(
            "set '{}' does not have `flags timeout` enabled (required for bounded IP retention)",
            cstr_lossy(&id.set)
        )));
    }

    match elem.timeout {
        Some(timeout) => {
            if policy.requires_finite_timeout() && timeout.is_zero() {
                return Err(DaemonError::BadRequest(
                    "timeout must be non-zero when bounded IP retention is enabled".to_owned(),
                ));
            }
            if let Some(max) = policy.max_timeout
                && timeout > max
            {
                return Err(DaemonError::BadRequest(format!(
                    "timeout {}s exceeds max_timeout_secs ({}s)",
                    timeout.as_secs(),
                    max.as_secs()
                )));
            }
        }
        None if policy.requires_finite_timeout() => {
            let Some(default_ms) = info.default_timeout_ms.filter(|&ms| ms > 0) else {
                return Err(DaemonError::BadRequest(format!(
                    "set '{}' has no finite kernel default timeout; an explicit non-zero timeout is required",
                    cstr_lossy(&id.set)
                )));
            };
            if let Some(max) = policy.max_timeout
                && u128::from(default_ms) > max.as_millis()
            {
                return Err(DaemonError::BadRequest(format!(
                    "kernel default timeout for set '{}' exceeds max_timeout_secs ({}s)",
                    cstr_lossy(&id.set),
                    max.as_secs()
                )));
            }
        }
        None => {}
    }

    Ok(())
}

/// 8-byte aligned byte buffer so `nlmsghdr` casts always satisfy alignment requirements.
struct AlignedBuf {
    words: Vec<u64>,
}

impl AlignedBuf {
    fn new(min_bytes: usize) -> Self {
        let num_words = min_bytes.div_ceil(size_of::<u64>()).max(1);
        Self { words: vec![0u64; num_words] }
    }

    #[allow(unsafe_code)]
    fn as_bytes_mut(&mut self) -> &mut [u8] {
        let byte_len = self.words.len().saturating_mul(size_of::<u64>());
        // SAFETY: `self.words` is an initialized `Vec<u64>` of `self.words.len()` elements
        // (`byte_len` bytes), and `u8` has alignment 1 and no invalid bit patterns.
        unsafe { std::slice::from_raw_parts_mut(self.words.as_mut_ptr().cast::<u8>(), byte_len) }
    }
}

pub struct NetlinkClient {
    socket: mnl::Socket,
    send_buf: AlignedBuf,
    recv_buf: AlignedBuf,
    next_seq: u32,
    kernel_chunk_size: usize,
    destroy_supported: bool,
}

impl NetlinkClient {
    pub fn new(kernel_chunk_size: usize) -> io::Result<Self> {
        let socket = open_netlink_socket(DEFAULT_NETLINK_RECV_TIMEOUT)?;
        let max_size = (nftnl::nft_nlmsg_maxsize() as usize).max(65_536);
        Ok(Self {
            socket,
            send_buf: AlignedBuf::new(max_size),
            recv_buf: AlignedBuf::new(max_size),
            next_seq: 1,
            kernel_chunk_size: kernel_chunk_size.max(1),
            destroy_supported: true,
        })
    }

    fn alloc_seq(&mut self) -> u32 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        if self.next_seq == 0 {
            self.next_seq = 1;
        }
        seq
    }

    /// Reopens the Netlink socket after a protocol error or truncated dump so no stale
    /// kernel messages remain queued for subsequent requests.
    fn reset_socket(&mut self) {
        match open_netlink_socket(DEFAULT_NETLINK_RECV_TIMEOUT) {
            Ok(sock) => {
                self.socket = sock;
            }
            Err(e) => {
                warn!(error = %e, "failed to reopen netlink socket after error");
            }
        }
    }

    /// Verifies that the target set already exists in the kernel and validates IP family.
    pub fn inspect_set(
        &mut self,
        id: &SetId,
        expected_ip_kind: Option<IpKind>,
    ) -> Result<KernelSetInfo, DaemonError> {
        if let Some(kind) = expected_ip_kind {
            validate_family_compat(id.family, kind)?;
        }

        let seq = self.alloc_seq();
        let msg_len = build_getset_msg(id, seq, self.send_buf.as_bytes_mut())
            .map_err(|e| DaemonError::from_io("build GETSET", e))?;

        let msg_slice = self
            .send_buf
            .as_bytes_mut()
            .get(..msg_len)
            .ok_or_else(|| DaemonError::Internal("GETSET length exceeded buffer".to_owned()))?;

        if let Err(e) = self.socket.send(msg_slice) {
            self.reset_socket();
            return Err(DaemonError::from_io("send GETSET", e));
        }

        let portid = self.socket.portid();
        let mut info: Option<KernelSetInfo> = None;

        loop {
            let recv_slice = self.recv_buf.as_bytes_mut();
            let iter = match self.socket.recv(recv_slice) {
                Ok(it) => it,
                Err(e) => {
                    self.reset_socket();
                    return Err(DaemonError::from_io("recv GETSET", e));
                }
            };

            for item in iter {
                let message = match item {
                    Ok(m) => m,
                    Err(e) => {
                        self.reset_socket();
                        return Err(DaemonError::from_io("read GETSET message", e));
                    }
                };

                let Some(hdr) = read_nlmsghdr(message) else {
                    self.reset_socket();
                    return Err(DaemonError::Internal(
                        "short netlink header in GETSET reply".to_owned(),
                    ));
                };

                if hdr.nlmsg_seq != seq
                    || (portid != 0 && hdr.nlmsg_pid != 0 && hdr.nlmsg_pid != portid)
                {
                    continue;
                }

                match i32::from(hdr.nlmsg_type) {
                    libc::NLMSG_NOOP => {}
                    libc::NLMSG_ERROR => {
                        let errno = match parse_nlmsgerr(message) {
                            Ok(e) => e,
                            Err(e) => {
                                self.reset_socket();
                                return Err(e);
                            }
                        };
                        if errno == 0 {
                            let Some(set_info) = info else {
                                self.reset_socket();
                                return Err(DaemonError::NotFound(format!(
                                    "set '{}' in table '{}' not found",
                                    cstr_lossy(&id.set),
                                    cstr_lossy(&id.table)
                                )));
                            };
                            if let (Some(expected), Some(actual)) =
                                (expected_ip_kind, set_info.key_kind)
                                && expected != actual
                            {
                                self.reset_socket();
                                return Err(DaemonError::BadRequest(format!(
                                    "IP version mismatch: set '{}' expects {:?}, got {:?}",
                                    cstr_lossy(&id.set),
                                    actual,
                                    expected
                                )));
                            }
                            return Ok(set_info);
                        }
                        self.reset_socket();
                        if errno == libc::ENOENT {
                            return Err(DaemonError::NotFound(format!(
                                "set '{}' in table '{}' does not exist",
                                cstr_lossy(&id.set),
                                cstr_lossy(&id.table)
                            )));
                        }
                        return Err(DaemonError::from_io(
                            "GETSET",
                            io::Error::from_raw_os_error(errno),
                        ));
                    }
                    _ => match parse_set_info_msg(message) {
                        Ok(parsed) => info = Some(parsed),
                        Err(e) => {
                            self.reset_socket();
                            return Err(DaemonError::from_io("parse GETSET", e));
                        }
                    },
                }
            }
        }
    }

    /// Immediate single-IP add. Returns `AddOutcome::Added` or `AddOutcome::Existed`.
    /// When the IP already exists and `timeout` is specified (on a timeout-capable set),
    /// refreshes its timeout atomically.
    pub fn add_immediate(&mut self, id: &SetId, elem: ElemSpec) -> Result<AddOutcome, DaemonError> {
        self.add_immediate_with_policy(id, elem, TimeoutPolicy::default())
    }

    /// Immediate single-IP add enforcing `policy`.
    pub fn add_immediate_with_policy(
        &mut self,
        id: &SetId,
        elem: ElemSpec,
        policy: TimeoutPolicy,
    ) -> Result<AddOutcome, DaemonError> {
        let info = self.inspect_set(id, Some(IpKind::from_ip(elem.ip)))?;
        validate_add_entry(id, info, elem, policy)?;

        match self.send_single_action_chunk(id, &[elem], SetElemAction::AddExclusive) {
            Ok(()) => Ok(AddOutcome::Added),
            Err(DaemonError::Kernel { raw_os_error: Some(code), .. }) if code == libc::EEXIST => {
                if elem.timeout.is_some() {
                    self.refresh_chunk(id, &[elem])?;
                }
                Ok(AddOutcome::Existed)
            }
            Err(e) => Err(e),
        }
    }

    /// Batched add for arbitrarily many IPs (scales to millions via chunked commits and
    /// zero-extra-memory existence probing).
    /// Returns a map indicating whether each IP already existed before this batch.
    pub fn add_batch(
        &mut self,
        id: &SetId,
        entries: &[ElemSpec],
    ) -> Result<HashMap<IpAddr, AddOutcome>, DaemonError> {
        self.add_batch_with_policy(id, entries, TimeoutPolicy::default())
    }

    /// Batched add enforcing `policy` across all entries in the slice.
    pub fn add_batch_with_policy(
        &mut self,
        id: &SetId,
        entries: &[ElemSpec],
        policy: TimeoutPolicy,
    ) -> Result<HashMap<IpAddr, AddOutcome>, DaemonError> {
        if entries.is_empty() {
            return Ok(HashMap::new());
        }

        let info = self.inspect_set(id, None)?;
        for &e in entries {
            validate_add_entry(id, info, e, policy)?;
        }

        self.add_batch_validated(id, entries)
    }

    /// Commits a batch whose entries have already been validated against `inspect_set`.
    pub(crate) fn add_batch_validated(
        &mut self,
        id: &SetId,
        entries: &[ElemSpec],
    ) -> Result<HashMap<IpAddr, AddOutcome>, DaemonError> {
        if entries.is_empty() {
            return Ok(HashMap::new());
        }

        // Step 1: Determine which IPs already exist in the kernel set.
        let mut outcomes: HashMap<IpAddr, AddOutcome> = HashMap::with_capacity(entries.len());
        for e in entries {
            outcomes.insert(e.ip, AddOutcome::Added);
        }

        if entries.len() <= SMALL_BATCH_PROBE_THRESHOLD {
            for e in entries {
                if self.probe_single_elem(id, e.ip)? {
                    outcomes.insert(e.ip, AddOutcome::Existed);
                }
            }
        } else {
            // Stream the kernel set without storing it in memory; mark hits directly in `outcomes`.
            self.dump_set_elems(id, |chunk| {
                for listed in chunk {
                    if let Some(slot) = outcomes.get_mut(&listed.ip) {
                        *slot = AddOutcome::Existed;
                    }
                }
                Ok(true)
            })?;
        }

        // Step 2: Partition into new inserts vs existing elements needing timeout refresh,
        // then commit in bounded kernel chunks so Netlink buffers never overflow.
        let mut to_insert: Vec<ElemSpec> = Vec::new();
        let mut to_refresh: Vec<ElemSpec> = Vec::new();

        for &e in entries {
            match outcomes.get(&e.ip).copied() {
                Some(AddOutcome::Existed) => {
                    if e.timeout.is_some() {
                        to_refresh.push(e);
                    }
                }
                _ => {
                    to_insert.push(e);
                }
            }
        }

        for chunk in to_insert.chunks(self.kernel_chunk_size) {
            // Use AddOrIgnore so a concurrent external insertion between Step 1 and Step 2
            // cannot roll back the entire chunk.
            self.send_single_action_chunk(id, chunk, SetElemAction::AddOrIgnore)?;
        }

        for chunk in to_refresh.chunks(self.kernel_chunk_size) {
            self.refresh_chunk(id, chunk)?;
        }

        Ok(outcomes)
    }

    /// Immediate add for one or more IPs without waiting on the batch window.
    pub fn add_immediate_many(
        &mut self,
        id: &SetId,
        ips: &[IpAddr],
        timeout: Option<Duration>,
    ) -> Result<AddSummary, DaemonError> {
        self.add_immediate_many_with_policy(id, ips, timeout, TimeoutPolicy::default())
    }

    /// Immediate add for one or more IPs enforcing `policy`.
    pub fn add_immediate_many_with_policy(
        &mut self,
        id: &SetId,
        ips: &[IpAddr],
        timeout: Option<Duration>,
        policy: TimeoutPolicy,
    ) -> Result<AddSummary, DaemonError> {
        if let &[ip] = ips {
            return match self.add_immediate_with_policy(id, ElemSpec { ip, timeout }, policy)? {
                AddOutcome::Added => Ok(AddSummary { added: vec![ip], existed: Vec::new() }),
                AddOutcome::Existed => Ok(AddSummary { added: Vec::new(), existed: vec![ip] }),
            };
        }

        let entries: Vec<ElemSpec> = ips.iter().map(|&ip| ElemSpec { ip, timeout }).collect();
        let outcomes = self.add_batch_with_policy(id, &entries, policy)?;

        let mut added = Vec::new();
        let mut existed = Vec::new();
        for &ip in ips {
            match outcomes.get(&ip).copied().unwrap_or(AddOutcome::Added) {
                AddOutcome::Added => added.push(ip),
                AddOutcome::Existed => existed.push(ip),
            }
        }
        Ok(AddSummary { added, existed })
    }

    /// Deletes one or more IPs from an existing set, reporting which were deleted vs absent.
    pub fn delete_ips(&mut self, id: &SetId, ips: &[IpAddr]) -> Result<DelSummary, DaemonError> {
        if ips.is_empty() {
            return Ok(DelSummary { deleted: Vec::new(), not_found: Vec::new() });
        }

        if let &[ip] = ips {
            let _info = self.inspect_set(id, Some(IpKind::from_ip(ip)))?;
            let elem = ElemSpec { ip, timeout: None };
            return match self.send_single_action_chunk(id, &[elem], SetElemAction::Delete) {
                Ok(()) => Ok(DelSummary { deleted: vec![ip], not_found: Vec::new() }),
                Err(DaemonError::Kernel { raw_os_error: Some(code), .. })
                    if code == libc::ENOENT =>
                {
                    Ok(DelSummary { deleted: Vec::new(), not_found: vec![ip] })
                }
                Err(e) => Err(e),
            };
        }

        let first_kind = ips.first().map(|&ip| IpKind::from_ip(ip));
        let info = self.inspect_set(id, first_kind)?;

        if let Some(expected_kind) = info.key_kind {
            for &ip in ips {
                let actual_kind = IpKind::from_ip(ip);
                if actual_kind != expected_kind {
                    return Err(DaemonError::BadRequest(format!(
                        "IP version mismatch: set '{}' expects {expected_kind:?}, got {actual_kind:?}",
                        cstr_lossy(&id.set)
                    )));
                }
            }
        }

        // Step 1: Determine which target IPs currently exist in the kernel set.
        let mut present: HashSet<IpAddr> = HashSet::new();
        if ips.len() <= SMALL_BATCH_PROBE_THRESHOLD {
            for &ip in ips {
                if self.probe_single_elem(id, ip)? {
                    present.insert(ip);
                }
            }
        } else {
            let targets: HashSet<IpAddr> = ips.iter().copied().collect();
            self.dump_set_elems(id, |chunk| {
                for listed in chunk {
                    if targets.contains(&listed.ip) {
                        present.insert(listed.ip);
                    }
                }
                Ok(true)
            })?;
        }

        // Step 2: Partition preserving request order.
        let mut to_delete: Vec<ElemSpec> = Vec::with_capacity(present.len());
        let mut deleted: Vec<IpAddr> = Vec::with_capacity(present.len());
        let mut not_found: Vec<IpAddr> = Vec::new();
        for &ip in ips {
            if present.contains(&ip) {
                to_delete.push(ElemSpec { ip, timeout: None });
                deleted.push(ip);
            } else {
                not_found.push(ip);
            }
        }

        // Step 3: Commit deletions in bounded chunks.
        for chunk in to_delete.chunks(self.kernel_chunk_size) {
            self.delete_present_chunk(id, chunk)?;
        }

        Ok(DelSummary { deleted, not_found })
    }

    fn delete_present_chunk(&mut self, id: &SetId, chunk: &[ElemSpec]) -> Result<(), DaemonError> {
        if chunk.is_empty() {
            return Ok(());
        }

        if self.destroy_supported {
            match self.send_single_action_chunk(id, chunk, SetElemAction::Destroy) {
                Ok(()) => return Ok(()),
                Err(DaemonError::Kernel { raw_os_error: Some(code), .. })
                    if code == libc::EOPNOTSUPP || code == libc::EINVAL =>
                {
                    warn!("kernel does not support NFT_MSG_DESTROYSETELEM; falling back to DEL");
                    self.destroy_supported = false;
                }
                Err(e) => return Err(e),
            }
        }

        match self.send_single_action_chunk(id, chunk, SetElemAction::Delete) {
            Ok(()) => Ok(()),
            Err(DaemonError::Kernel { raw_os_error: Some(code), .. }) if code == libc::ENOENT => {
                // Element expired between probe and delete; fall back per element.
                for &elem in chunk {
                    match self.send_single_action_chunk(id, &[elem], SetElemAction::Delete) {
                        Ok(()) => {}
                        Err(DaemonError::Kernel { raw_os_error: Some(c), .. })
                            if c == libc::ENOENT => {}
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Streams all elements in a set to `on_chunk`.
    /// Returning `Ok(false)` from `on_chunk` stops early and cleanly resets the socket.
    pub fn list_set<F>(&mut self, id: &SetId, on_chunk: F) -> Result<(), DaemonError>
    where
        F: FnMut(Vec<ListedElem>) -> Result<bool, DaemonError>,
    {
        let _info = self.inspect_set(id, None)?;
        self.dump_set_elems(id, on_chunk)
    }

    fn probe_single_elem(&mut self, id: &SetId, ip: IpAddr) -> Result<bool, DaemonError> {
        let seq = self.alloc_seq();
        let msg_len = build_getsetelem_msg(id, Some(ip), seq, self.send_buf.as_bytes_mut())
            .map_err(|e| DaemonError::from_io("build GETSETELEM probe", e))?;

        let msg_slice =
            self.send_buf.as_bytes_mut().get(..msg_len).ok_or_else(|| {
                DaemonError::Internal("GETSETELEM length exceeded buffer".to_owned())
            })?;

        if let Err(e) = self.socket.send(msg_slice) {
            self.reset_socket();
            return Err(DaemonError::from_io("send GETSETELEM probe", e));
        }

        let portid = self.socket.portid();
        let mut found = false;

        loop {
            let iter = match self.socket.recv(self.recv_buf.as_bytes_mut()) {
                Ok(it) => it,
                Err(e) => {
                    self.reset_socket();
                    return Err(DaemonError::from_io("recv GETSETELEM probe", e));
                }
            };

            for item in iter {
                let message = match item {
                    Ok(m) => m,
                    Err(e) => {
                        self.reset_socket();
                        return Err(DaemonError::from_io("read GETSETELEM probe", e));
                    }
                };
                let Some(hdr) = read_nlmsghdr(message) else {
                    self.reset_socket();
                    return Err(DaemonError::Internal(
                        "short netlink header in GETSETELEM probe".to_owned(),
                    ));
                };
                if hdr.nlmsg_seq != seq
                    || (portid != 0 && hdr.nlmsg_pid != 0 && hdr.nlmsg_pid != portid)
                {
                    continue;
                }

                match i32::from(hdr.nlmsg_type) {
                    libc::NLMSG_NOOP => {}
                    libc::NLMSG_ERROR => {
                        let errno = match parse_nlmsgerr(message) {
                            Ok(e) => e,
                            Err(e) => {
                                self.reset_socket();
                                return Err(e);
                            }
                        };
                        if errno == 0 {
                            return Ok(found);
                        }
                        if errno == libc::ENOENT {
                            return Ok(false);
                        }
                        self.reset_socket();
                        return Err(DaemonError::from_io(
                            "GETSETELEM probe",
                            io::Error::from_raw_os_error(errno),
                        ));
                    }
                    _ => {
                        found = true;
                    }
                }
            }
        }
    }

    fn dump_set_elems<F>(&mut self, id: &SetId, mut on_chunk: F) -> Result<(), DaemonError>
    where
        F: FnMut(Vec<ListedElem>) -> Result<bool, DaemonError>,
    {
        let seq = self.alloc_seq();
        let msg_len = build_getsetelem_msg(id, None, seq, self.send_buf.as_bytes_mut())
            .map_err(|e| DaemonError::from_io("build GETSETELEM dump", e))?;

        let msg_slice = self.send_buf.as_bytes_mut().get(..msg_len).ok_or_else(|| {
            DaemonError::Internal("GETSETELEM dump length exceeded buffer".to_owned())
        })?;

        if let Err(e) = self.socket.send(msg_slice) {
            self.reset_socket();
            return Err(DaemonError::from_io("send GETSETELEM dump", e));
        }

        let portid = self.socket.portid();

        loop {
            let iter = match self.socket.recv(self.recv_buf.as_bytes_mut()) {
                Ok(it) => it,
                Err(e) => {
                    self.reset_socket();
                    return Err(DaemonError::from_io("recv GETSETELEM dump", e));
                }
            };

            for item in iter {
                let message = match item {
                    Ok(m) => m,
                    Err(e) => {
                        self.reset_socket();
                        return Err(DaemonError::from_io("read GETSETELEM dump", e));
                    }
                };
                let Some(hdr) = read_nlmsghdr(message) else {
                    self.reset_socket();
                    return Err(DaemonError::Internal(
                        "short netlink header in GETSETELEM dump".to_owned(),
                    ));
                };
                if hdr.nlmsg_seq != seq
                    || (portid != 0 && hdr.nlmsg_pid != 0 && hdr.nlmsg_pid != portid)
                {
                    continue;
                }

                if (hdr.nlmsg_flags & NLM_F_DUMP_INTR_U16) != 0 {
                    debug!("kernel set modified concurrently during dump (NLM_F_DUMP_INTR)");
                }

                match i32::from(hdr.nlmsg_type) {
                    libc::NLMSG_NOOP => {}
                    libc::NLMSG_DONE => {
                        let done_err = parse_nlmsg_done_err(message);
                        if done_err != 0 {
                            self.reset_socket();
                            return Err(DaemonError::from_io(
                                "GETSETELEM dump done",
                                io::Error::from_raw_os_error(done_err),
                            ));
                        }
                        return Ok(());
                    }
                    libc::NLMSG_ERROR => {
                        let errno = match parse_nlmsgerr(message) {
                            Ok(e) => e,
                            Err(e) => {
                                self.reset_socket();
                                return Err(e);
                            }
                        };
                        if errno == 0 {
                            return Ok(());
                        }
                        self.reset_socket();
                        return Err(DaemonError::from_io(
                            "GETSETELEM dump",
                            io::Error::from_raw_os_error(errno),
                        ));
                    }
                    _ => {
                        let mut elems = Vec::new();
                        if let Err(e) = parse_set_elems_msg(message, &mut elems) {
                            self.reset_socket();
                            return Err(DaemonError::from_io("parse GETSETELEM dump", e));
                        }
                        if !elems.is_empty() {
                            match on_chunk(elems) {
                                Ok(true) => {}
                                Ok(false) => {
                                    // Consumer stopped early; reset socket to discard remaining dump packets.
                                    self.reset_socket();
                                    return Ok(());
                                }
                                Err(e) => {
                                    self.reset_socket();
                                    return Err(e);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Atomically refreshes timeouts for a chunk of existing elements using
    /// `DESTROYSETELEM` + `NEWSETELEM` in one `nftnl::Batch`.
    /// Falls back to `DELSETELEM` + `NEWSETELEM` if running on a kernel < 6.3.
    fn refresh_chunk(&mut self, id: &SetId, chunk: &[ElemSpec]) -> Result<(), DaemonError> {
        if chunk.is_empty() {
            return Ok(());
        }

        if self.destroy_supported {
            match self.send_refresh_batch(id, chunk, SetElemAction::Destroy) {
                Ok(()) => return Ok(()),
                Err(DaemonError::Kernel { raw_os_error: Some(code), .. })
                    if code == libc::EOPNOTSUPP || code == libc::EINVAL =>
                {
                    warn!(
                        "kernel does not support NFT_MSG_DESTROYSETELEM; falling back to DEL+ADD"
                    );
                    self.destroy_supported = false;
                }
                Err(e) => return Err(e),
            }
        }

        // Fallback for kernels < 6.3: try DEL+ADD; if an element expired mid-flight (ENOENT),
        // retry per element and fall back to AddOrIgnore only on ENOENT.
        match self.send_refresh_batch(id, chunk, SetElemAction::Delete) {
            Ok(()) => Ok(()),
            Err(DaemonError::Kernel { raw_os_error: Some(code), .. }) if code == libc::ENOENT => {
                for &elem in chunk {
                    match self.send_refresh_batch(id, &[elem], SetElemAction::Delete) {
                        Ok(()) => {}
                        Err(DaemonError::Kernel { raw_os_error: Some(c), .. })
                            if c == libc::ENOENT =>
                        {
                            self.send_single_action_chunk(id, &[elem], SetElemAction::AddOrIgnore)?;
                        }
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn send_refresh_batch(
        &mut self,
        id: &SetId,
        chunk: &[ElemSpec],
        remove_action: SetElemAction,
    ) -> Result<(), DaemonError> {
        let mut del_set =
            ElementSet::new(id).map_err(|e| DaemonError::from_io("alloc refresh delete set", e))?;
        let mut add_set =
            ElementSet::new(id).map_err(|e| DaemonError::from_io("alloc refresh add set", e))?;

        for elem in chunk {
            del_set
                .push_elem(elem.ip, None)
                .map_err(|e| DaemonError::from_io("push refresh delete elem", e))?;
            add_set
                .push_elem(elem.ip, elem.timeout)
                .map_err(|e| DaemonError::from_io("push refresh add elem", e))?;
        }

        let mut batch = Batch::new();
        let del_msgs = del_set
            .msgs(remove_action)
            .map_err(|e| DaemonError::from_io("build refresh delete msgs", e))?;
        batch.add_iter(del_msgs, MsgType::Del);

        let add_msgs = add_set
            .msgs(SetElemAction::AddOrIgnore)
            .map_err(|e| DaemonError::from_io("build refresh add msgs", e))?;
        batch.add_iter(add_msgs, MsgType::Add);

        self.send_and_ack_batch(&batch.finalize())
    }

    fn send_single_action_chunk(
        &mut self,
        id: &SetId,
        chunk: &[ElemSpec],
        action: SetElemAction,
    ) -> Result<(), DaemonError> {
        if chunk.is_empty() {
            return Ok(());
        }

        let mut set = ElementSet::new(id).map_err(|e| DaemonError::from_io("alloc set", e))?;
        let include_timeout =
            matches!(action, SetElemAction::AddExclusive | SetElemAction::AddOrIgnore);

        for elem in chunk {
            let timeout = if include_timeout { elem.timeout } else { None };
            set.push_elem(elem.ip, timeout).map_err(|e| DaemonError::from_io("push elem", e))?;
        }

        let mut batch = Batch::new();
        let msgs = set.msgs(action).map_err(|e| DaemonError::from_io("build set elem msgs", e))?;
        let msg_type = match action {
            SetElemAction::AddExclusive | SetElemAction::AddOrIgnore => MsgType::Add,
            SetElemAction::Delete | SetElemAction::Destroy => MsgType::Del,
        };
        batch.add_iter(msgs, msg_type);

        self.send_and_ack_batch(&batch.finalize())
    }

    /// Sends a finalized batch and validates ACKs without panicking or misreporting errors
    /// when Linux 6.10+ omits `BATCH_BEGIN` ACKs during transaction rollback.
    fn send_and_ack_batch(&mut self, batch: &FinalizedBatch) -> Result<(), DaemonError> {
        let portid = self.socket.portid();
        if let Err(e) = self.socket.send_all(batch) {
            self.reset_socket();
            return Err(DaemonError::from_io("send nftnl batch", e));
        }

        let mut pending_seqs: HashSet<u32> = batch.sequence_numbers().collect();

        while !pending_seqs.is_empty() {
            let iter = match self.socket.recv(self.recv_buf.as_bytes_mut()) {
                Ok(it) => it,
                Err(e) => {
                    self.reset_socket();
                    return Err(DaemonError::from_io("recv batch ACK", e));
                }
            };

            for item in iter {
                let message = match item {
                    Ok(m) => m,
                    Err(e) => {
                        self.reset_socket();
                        return Err(DaemonError::from_io("read batch ACK", e));
                    }
                };

                let Some(hdr) = read_nlmsghdr(message) else {
                    self.reset_socket();
                    return Err(DaemonError::Internal(
                        "short netlink header in batch ACK".to_owned(),
                    ));
                };

                if portid != 0 && hdr.nlmsg_pid != 0 && hdr.nlmsg_pid != portid {
                    continue;
                }

                if i32::from(hdr.nlmsg_type) == libc::NLMSG_NOOP {
                    continue;
                }

                if i32::from(hdr.nlmsg_type) != libc::NLMSG_ERROR {
                    continue;
                }

                // Ignore stale error/ACK frames belonging to unrelated sequence numbers.
                if !pending_seqs.contains(&hdr.nlmsg_seq) {
                    continue;
                }

                let errno = match parse_nlmsgerr(message) {
                    Ok(e) => e,
                    Err(e) => {
                        self.reset_socket();
                        return Err(e);
                    }
                };
                if errno != 0 {
                    // Kernel rolled back the batch; reset socket in case extra error ACKs remain.
                    self.reset_socket();
                    return Err(DaemonError::from_io(
                        "nftnl batch commit",
                        io::Error::from_raw_os_error(errno),
                    ));
                }

                pending_seqs.remove(&hdr.nlmsg_seq);
            }
        }

        Ok(())
    }
}

fn validate_family_compat(family: ProtoFamily, ip_kind: IpKind) -> Result<(), DaemonError> {
    match (family, ip_kind) {
        (ProtoFamily::Inet, _)
        | (ProtoFamily::Ipv4, IpKind::V4)
        | (ProtoFamily::Ipv6, IpKind::V6) => Ok(()),
        _ => Err(DaemonError::BadRequest(format!(
            "protocol family {family:?} does not accept {ip_kind:?} addresses"
        ))),
    }
}

fn read_nlmsghdr(buf: &[u8]) -> Option<libc::nlmsghdr> {
    const {
        assert!(size_of::<libc::nlmsghdr>() == 16);
        assert!(offset_of!(libc::nlmsghdr, nlmsg_len) == 0);
        assert!(offset_of!(libc::nlmsghdr, nlmsg_type) == 4);
        assert!(offset_of!(libc::nlmsghdr, nlmsg_flags) == 6);
        assert!(offset_of!(libc::nlmsghdr, nlmsg_seq) == 8);
        assert!(offset_of!(libc::nlmsghdr, nlmsg_pid) == 12);
    }

    let hdr = buf.get(..16)?;
    let nlmsg_len = u32::from_ne_bytes(hdr.get(0..4)?.try_into().ok()?);
    let nlmsg_type = u16::from_ne_bytes(hdr.get(4..6)?.try_into().ok()?);
    let nlmsg_flags = u16::from_ne_bytes(hdr.get(6..8)?.try_into().ok()?);
    let nlmsg_seq = u32::from_ne_bytes(hdr.get(8..12)?.try_into().ok()?);
    let nlmsg_pid = u32::from_ne_bytes(hdr.get(12..16)?.try_into().ok()?);

    Some(libc::nlmsghdr { nlmsg_len, nlmsg_type, nlmsg_flags, nlmsg_seq, nlmsg_pid })
}

fn parse_nlmsgerr(buf: &[u8]) -> Result<i32, DaemonError> {
    const {
        assert!(offset_of!(libc::nlmsgerr, error) == 0);
    }

    let hdr_len = size_of::<libc::nlmsghdr>();
    let err_len = size_of::<libc::nlmsgerr>();
    let needed = hdr_len
        .checked_add(err_len)
        .ok_or_else(|| DaemonError::Internal("size overflow".to_owned()))?;
    let payload = buf
        .get(hdr_len..needed)
        .ok_or_else(|| DaemonError::Internal("truncated NLMSG_ERROR payload".to_owned()))?;
    let error_bytes: [u8; 4] = payload
        .get(..4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| DaemonError::Internal("truncated NLMSG_ERROR code".to_owned()))?;
    Ok(i32::from_ne_bytes(error_bytes).saturating_neg())
}

fn parse_nlmsg_done_err(buf: &[u8]) -> i32 {
    let hdr_len = size_of::<libc::nlmsghdr>();
    let Some(end) = hdr_len.checked_add(size_of::<i32>()) else {
        return 0;
    };
    let Some(payload) = buf.get(hdr_len..end) else {
        return 0;
    };
    let Ok(bytes) = <[u8; 4]>::try_from(payload) else {
        return 0;
    };
    let code = i32::from_ne_bytes(bytes);
    if code < 0 { code.saturating_neg() } else { 0 }
}

fn open_netlink_socket(recv_timeout: Duration) -> io::Result<mnl::Socket> {
    let sock = mnl::Socket::new(mnl::Bus::Netfilter)?;
    if let Err(e) = set_socket_recv_timeout(sock.as_raw_fd(), recv_timeout) {
        warn!(error = %e, "failed to configure SO_RCVTIMEO on netlink socket");
    }
    Ok(sock)
}

#[allow(unsafe_code)]
fn set_socket_recv_timeout(fd: RawFd, timeout: Duration) -> io::Result<()> {
    let tv = libc::timeval {
        tv_sec: libc::time_t::try_from(timeout.as_secs()).unwrap_or(libc::time_t::MAX),
        tv_usec: libc::suseconds_t::from(timeout.subsec_micros()),
    };
    let len = libc::socklen_t::try_from(size_of::<libc::timeval>())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "timeval size overflow"))?;
    // SAFETY: `fd` is an open socket descriptor owned by the caller and `&raw const tv` points
    // to a valid initialized `libc::timeval` of `len` bytes.
    let rc = unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&raw const tv).cast(), len)
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "unit tests assert test setup invariants")]
mod tests {
    use std::{
        net::{Ipv4Addr, Ipv6Addr},
        os::unix::net::UnixDatagram,
        str::FromStr,
    };

    use super::*;

    #[test]
    fn set_socket_recv_timeout_configures_so_rcvtimeo() {
        let sock = UnixDatagram::unbound().expect("create unbound unix datagram socket");
        set_socket_recv_timeout(sock.as_raw_fd(), Duration::from_millis(250))
            .expect("setsockopt SO_RCVTIMEO should succeed");
        let applied = sock.read_timeout().expect("query read timeout");
        assert!(applied.is_some(), "SO_RCVTIMEO must be set on socket");
    }

    #[test]
    fn validate_add_entry_never_interpolates_raw_ip() {
        let set_id = SetId::from_str("inet/filter/block4").expect("valid SetId");
        let info = KernelSetInfo {
            key_kind: Some(IpKind::V4),
            has_timeout: true,
            default_timeout_ms: None,
        };
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x1234));
        let err = validate_add_entry(
            &set_id,
            info,
            ElemSpec { ip: v6, timeout: Some(Duration::from_secs(60)) },
            TimeoutPolicy::default(),
        )
        .expect_err("IPv6 in IPv4 set must fail");
        let msg = err.to_string();
        assert!(!msg.contains("2001:db8"), "error must not leak IP literal: {msg}");
        assert!(msg.contains("V4") && msg.contains("V6"));

        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let err = validate_add_entry(
            &set_id,
            info,
            ElemSpec { ip: v4, timeout: None },
            TimeoutPolicy { require_finite_timeout: true, max_timeout: None },
        )
        .expect_err("finite retention policy must reject omitted timeout on infinite set");
        assert!(!err.to_string().contains("192.0.2.1"));
    }
}
