use std::{
    borrow::Cow,
    cell::Cell,
    ffi::{CStr, CString, c_void},
    fmt, io,
    mem::{offset_of, size_of},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::raw::{c_char, c_int},
    ptr::{self, NonNull},
    rc::Rc,
    str::FromStr,
    time::Duration,
};

use nftnl::{
    MsgType, NlMsg, ProtoFamily,
    nftnl_sys::{self as sys, libc},
};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// Linux UAPI `NFT_MSG_DESTROYSETELEM` (kernel >= 6.3, `linux/netfilter/nf_tables.h`).
/// Deletes elements if present and succeeds without ENOENT if absent.
pub const NFT_MSG_DESTROYSETELEM: u16 = 30;

/// nftables key type IDs (`nft_datatypes` in nftables).
pub const NFT_TYPE_IPV4_ADDR: u32 = 7;
pub const NFT_TYPE_IPV6_ADDR: u32 = 8;

/// Element flags in `NFTA_SET_ELEM_FLAGS`.
pub const NFT_SET_ELEM_INTERVAL_END: u32 = 0x1;
pub const NFT_SET_ELEM_CATCHALL: u32 = 0x2;

const fn c_u32_to_u16(val: u32) -> u16 {
    assert!(val <= u16::MAX as u32, "FFI constant exceeds u16::MAX");
    #[allow(clippy::cast_possible_truncation)]
    {
        val as u16
    }
}

const fn c_i32_to_u16(val: i32) -> u16 {
    assert!(val >= 0 && val <= u16::MAX as i32, "FFI constant out of u16 range");
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        val as u16
    }
}

const ATTR_SET_FAMILY: u16 = c_u32_to_u16(sys::NFTNL_SET_FAMILY);
const ATTR_SET_TABLE: u16 = c_u32_to_u16(sys::NFTNL_SET_TABLE);
const ATTR_SET_NAME: u16 = c_u32_to_u16(sys::NFTNL_SET_NAME);
const ATTR_SET_KEY_TYPE: u16 = c_u32_to_u16(sys::NFTNL_SET_KEY_TYPE);
const ATTR_SET_FLAGS: u16 = c_u32_to_u16(sys::NFTNL_SET_FLAGS);
const ATTR_SET_TIMEOUT: u16 = c_u32_to_u16(sys::NFTNL_SET_TIMEOUT);
const ATTR_SET_ELEM_KEY: u16 = c_u32_to_u16(sys::NFTNL_SET_ELEM_KEY);
const ATTR_SET_ELEM_FLAGS: u16 = c_u32_to_u16(sys::NFTNL_SET_ELEM_FLAGS);
const ATTR_SET_ELEM_TIMEOUT: u16 = c_u32_to_u16(sys::NFTNL_SET_ELEM_TIMEOUT);
const ATTR_SET_ELEM_EXPIRATION: u16 = c_u32_to_u16(sys::NFTNL_SET_ELEM_EXPIRATION);

const MSG_GETSET: u16 = c_i32_to_u16(libc::NFT_MSG_GETSET);
const MSG_NEWSETELEM: u16 = c_i32_to_u16(libc::NFT_MSG_NEWSETELEM);
const MSG_GETSETELEM: u16 = c_i32_to_u16(libc::NFT_MSG_GETSETELEM);
const MSG_DELSETELEM: u16 = c_i32_to_u16(libc::NFT_MSG_DELSETELEM);

const FLAGS_ACK: u16 = c_i32_to_u16(libc::NLM_F_ACK);
const FLAGS_DUMP_ACK: u16 = c_i32_to_u16(libc::NLM_F_DUMP | libc::NLM_F_ACK);
const FLAGS_CREATE_ACK: u16 = c_i32_to_u16(libc::NLM_F_CREATE | libc::NLM_F_ACK);
const FLAGS_CREATE_EXCL_ACK: u16 =
    c_i32_to_u16(libc::NLM_F_CREATE | libc::NLM_F_EXCL | libc::NLM_F_ACK);
pub const NLM_F_DUMP_INTR_U16: u16 = c_i32_to_u16(libc::NLM_F_DUMP_INTR);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpKind {
    V4,
    V6,
}

impl IpKind {
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }

    pub fn from_nft_key_type(key_type: u32) -> Option<Self> {
        match key_type {
            NFT_TYPE_IPV4_ADDR => Some(Self::V4),
            NFT_TYPE_IPV6_ADDR => Some(Self::V6),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SetId {
    pub family: ProtoFamily,
    pub table: CString,
    pub set: CString,
}

impl SetId {
    pub fn parse_family(raw: &str) -> Result<ProtoFamily, String> {
        if raw.eq_ignore_ascii_case("inet") {
            Ok(ProtoFamily::Inet)
        } else if raw.eq_ignore_ascii_case("ip") || raw.eq_ignore_ascii_case("ipv4") {
            Ok(ProtoFamily::Ipv4)
        } else if raw.eq_ignore_ascii_case("ip6") || raw.eq_ignore_ascii_case("ipv6") {
            Ok(ProtoFamily::Ipv6)
        } else {
            Err(format!("unsupported family '{raw}' (expected inet, ip, or ip6)"))
        }
    }

    pub fn parse_name(label: &str, raw: &str) -> Result<CString, String> {
        if raw.is_empty() || raw.len() > 255 {
            return Err(format!("invalid {label} name length"));
        }
        if raw.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(format!("{label} name must not contain whitespace"));
        }
        CString::new(raw).map_err(|_| format!("{label} name must not contain NUL bytes"))
    }
}

impl FromStr for SetId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut parts = s.split('/');
        let (Some(fam_raw), Some(table_raw), Some(set_raw), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(format!(
                "invalid set specifier '{s}' (expected FAMILY/TABLE/SET, e.g. inet/filter/blocklist)"
            ));
        };
        let family = Self::parse_family(fam_raw)?;
        let table = Self::parse_name("table", table_raw)?;
        let set = Self::parse_name("set", set_raw)?;
        Ok(Self { family, table, set })
    }
}

impl fmt::Display for SetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let family = match self.family {
            ProtoFamily::Inet => "inet",
            ProtoFamily::Ipv4 => "ip",
            ProtoFamily::Ipv6 => "ip6",
            other => {
                return write!(
                    f,
                    "{other:?}/{}/{}",
                    cstr_lossy(&self.table),
                    cstr_lossy(&self.set)
                );
            }
        };
        write!(f, "{family}/{}/{}", cstr_lossy(&self.table), cstr_lossy(&self.set))
    }
}

impl Serialize for SetId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SetId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SetIdVisitor;

        impl de::Visitor<'_> for SetIdVisitor {
            type Value = SetId;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a set specifier in FAMILY/TABLE/SET format")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                SetId::from_str(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(SetIdVisitor)
    }
}

impl JsonSchema for SetId {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("SetId")
    }

    fn schema_id() -> Cow<'static, str> {
        Cow::Borrowed(concat!(module_path!(), "::SetId"))
    }

    fn json_schema(_gen: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "pattern": "^(inet|ip|ipv4|ip6|ipv6)/[^/\\s]+/[^/\\s]+$",
            "description": "Required nftables set target permitted for ADD, DEL, and LIST in `FAMILY/TABLE/SET` form (supported families: `inet`, `ip`, `ipv4`, `ip6`, `ipv6`). Overridden by `--allowed-sets`.",
            "examples": ["inet/filter/blocklist_v4", "inet/filter/blocklist_v6"]
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElemSpec {
    pub ip: IpAddr,
    pub timeout: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListedElem {
    pub ip: IpAddr,
    pub timeout_ms: Option<u64>,
    pub expires_ms: Option<u64>,
}

/// Netlink operation mode for [`CustomSetElemsMsg`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetElemAction {
    /// Insert new elements; aborts the transaction with EEXIST if any already exist.
    AddExclusive,
    /// Insert new elements; ignores duplicates without error (no `NLM_F_EXCL`).
    AddOrIgnore,
    /// Delete elements; aborts the transaction with ENOENT if any are missing.
    Delete,
    /// Destroy elements (Linux >= 6.3); deletes if present, ignores missing elements.
    /// Combine with `AddOrIgnore` in the same `Batch` to atomically refresh timeouts.
    Destroy,
}

struct RawSetGuard(NonNull<sys::nftnl_set>);

impl Drop for RawSetGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` was allocated by `nftnl_set_alloc` and is exclusively owned by this guard.
        unsafe {
            sys::nftnl_set_free(self.0.as_ptr());
        }
    }
}

struct RawIterGuard(NonNull<sys::nftnl_set_elems_iter>);

impl Drop for RawIterGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` was allocated by `nftnl_set_elems_iter_create` and is exclusively owned.
        unsafe {
            sys::nftnl_set_elems_iter_destroy(self.0.as_ptr());
        }
    }
}

/// Owned wrapper around `libnftnl`'s `nftnl_set` for constructing batched element messages.
pub struct ElementSet {
    raw: NonNull<sys::nftnl_set>,
    family: ProtoFamily,
}

impl ElementSet {
    pub fn new(id: &SetId) -> io::Result<Self> {
        // SAFETY: `nftnl_set_alloc` takes no arguments and returns a newly allocated pointer or NULL.
        let raw = NonNull::new(unsafe { sys::nftnl_set_alloc() })
            .ok_or_else(|| io::Error::new(io::ErrorKind::OutOfMemory, "nftnl_set_alloc failed"))?;

        let ptr = raw.as_ptr();
        // SAFETY: `ptr` is a valid non-null `nftnl_set` allocation, and `id.table`/`id.set` are
        // valid NUL-terminated C strings copied internally by `nftnl_set_set_str`.
        unsafe {
            sys::nftnl_set_set_u32(ptr, ATTR_SET_FAMILY, id.family as u32);
            sys::nftnl_set_set_str(ptr, ATTR_SET_TABLE, id.table.as_ptr());
            sys::nftnl_set_set_str(ptr, ATTR_SET_NAME, id.set.as_ptr());
        }

        Ok(Self { raw, family: id.family })
    }

    /// Appends an IP element (and optional timeout in milliseconds) to this in-memory set.
    pub fn push_elem(&mut self, ip: IpAddr, timeout: Option<Duration>) -> io::Result<()> {
        let timeout_ms = match timeout {
            Some(d) => Some(duration_to_ms(d)?),
            None => None,
        };

        // SAFETY: `nftnl_set_elem_alloc` takes no arguments and returns a newly allocated pointer or NULL.
        let elem = NonNull::new(unsafe { sys::nftnl_set_elem_alloc() }).ok_or_else(|| {
            io::Error::new(io::ErrorKind::OutOfMemory, "nftnl_set_elem_alloc failed")
        })?;

        let elem_ptr = elem.as_ptr();
        // SAFETY: `elem_ptr` is a valid non-null `nftnl_set_elem` allocation, IP octet buffers
        // have exact lengths 4 or 16 bytes copied by `nftnl_set_elem_set`, and `nftnl_set_elem_add`
        // transfers ownership of `elem_ptr` into `self.raw` (freed when `self` drops).
        unsafe {
            match ip {
                IpAddr::V4(v4) => {
                    let octets = v4.octets();
                    sys::nftnl_set_elem_set(
                        elem_ptr,
                        ATTR_SET_ELEM_KEY,
                        octets.as_ptr().cast::<c_void>(),
                        4,
                    );
                }
                IpAddr::V6(v6) => {
                    let octets = v6.octets();
                    sys::nftnl_set_elem_set(
                        elem_ptr,
                        ATTR_SET_ELEM_KEY,
                        octets.as_ptr().cast::<c_void>(),
                        16,
                    );
                }
            }

            if let Some(ms) = timeout_ms {
                sys::nftnl_set_elem_set_u64(elem_ptr, ATTR_SET_ELEM_TIMEOUT, ms);
            }

            sys::nftnl_set_elem_add(self.raw.as_ptr(), elem_ptr);
        }

        Ok(())
    }

    pub fn as_ptr(&self) -> *mut sys::nftnl_set {
        self.raw.as_ptr()
    }

    pub fn family(&self) -> ProtoFamily {
        self.family
    }

    /// Produces an iterator of [`CustomSetElemsMsg`] chunks sized to fit within
    /// `nft_nlmsg_maxsize()` for submission to `nftnl::Batch::add_iter`.
    pub(crate) fn msgs(&self, action: SetElemAction) -> io::Result<CustomSetElemsIter<'_>> {
        CustomSetElemsIter::new(self, action)
    }
}

impl Drop for ElementSet {
    fn drop(&mut self) {
        // SAFETY: `self.raw` was allocated by `nftnl_set_alloc` and is owned exclusively by `self`.
        unsafe {
            sys::nftnl_set_free(self.raw.as_ptr());
        }
    }
}

/// Iterator that partitions an [`ElementSet`] across as many Netlink messages as needed.
pub(crate) struct CustomSetElemsIter<'a> {
    set: &'a ElementSet,
    iter: Rc<RawIterGuard>,
    action: SetElemAction,
    ret: Rc<Cell<c_int>>,
}

impl<'a> CustomSetElemsIter<'a> {
    fn new(set: &'a ElementSet, action: SetElemAction) -> io::Result<Self> {
        // SAFETY: `set.as_ptr()` is a valid `nftnl_set` borrowed for lifetime `'a`.
        let iter = NonNull::new(unsafe { sys::nftnl_set_elems_iter_create(set.as_ptr()) })
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::OutOfMemory, "nftnl_set_elems_iter_create failed")
            })?;

        Ok(Self { set, iter: Rc::new(RawIterGuard(iter)), action, ret: Rc::new(Cell::new(1)) })
    }
}

impl<'a> Iterator for CustomSetElemsIter<'a> {
    type Item = CustomSetElemsMsg<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.ret.get() <= 0 {
            return None;
        }
        // SAFETY: `self.iter` is a live iterator tied to `self.set` (which outlives `'a`).
        let cur = unsafe { sys::nftnl_set_elems_iter_cur(self.iter.0.as_ptr()) };
        if cur.is_null() {
            return None;
        }
        Some(CustomSetElemsMsg {
            set: self.set,
            iter: Rc::clone(&self.iter),
            action: self.action,
            ret: Rc::clone(&self.ret),
        })
    }
}

/// Custom [`nftnl::NlMsg`] supporting timeouts, non-exclusive upserts, and Linux 6.3+ `DESTROYSETELEM`.
pub(crate) struct CustomSetElemsMsg<'a> {
    set: &'a ElementSet,
    iter: Rc<RawIterGuard>,
    action: SetElemAction,
    ret: Rc<Cell<c_int>>,
}

// SAFETY: `nftnl_set_elems_nlmsg_build_payload_iter` caps each serialized netlink message
// well below `nftnl::nft_nlmsg_maxsize()`, matching the contract of `nftnl::NlMsg`.
unsafe impl NlMsg for CustomSetElemsMsg<'_> {
    unsafe fn write(&self, buf: *mut c_void, seq: u32, _msg_type: MsgType) {
        let (nl_type, nl_flags) = match self.action {
            SetElemAction::AddExclusive => (MSG_NEWSETELEM, FLAGS_CREATE_EXCL_ACK),
            SetElemAction::AddOrIgnore => (MSG_NEWSETELEM, FLAGS_CREATE_ACK),
            SetElemAction::Delete => (MSG_DELSETELEM, FLAGS_ACK),
            SetElemAction::Destroy => (NFT_MSG_DESTROYSETELEM, FLAGS_ACK),
        };

        // SAFETY: Per `NlMsg::write`, `buf` is valid for at least `nft_nlmsg_maxsize()` bytes
        // and properly aligned for `nlmsghdr`; `self.iter` owns a shared `Rc<RawIterGuard>` tied
        // to `self.set` (which outlives `'a`), so the iterator remains valid even if
        // `CustomSetElemsIter` was dropped earlier.
        let rc = unsafe {
            let header = sys::nftnl_nlmsg_build_hdr(
                buf.cast::<c_char>(),
                nl_type,
                self.set.family() as u16,
                nl_flags,
                seq,
            );
            sys::nftnl_set_elems_nlmsg_build_payload_iter(header, self.iter.0.as_ptr())
        };
        self.ret.set(rc);
    }
}

/// Validates that `msg` contains a complete, aligned `nlmsghdr` and returns a pointer to it.
fn validate_nlmsghdr_ptr(msg: &[u8]) -> io::Result<*const libc::nlmsghdr> {
    const {
        assert!(offset_of!(libc::nlmsghdr, nlmsg_len) == 0);
    }

    if msg.len() < size_of::<libc::nlmsghdr>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "netlink message shorter than nlmsghdr",
        ));
    }

    let len_bytes: [u8; 4] = msg
        .get(..4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short nlmsghdr"))?;
    let nlmsg_len = usize::try_from(u32::from_ne_bytes(len_bytes))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "nlmsg_len overflow"))?;

    if nlmsg_len < size_of::<libc::nlmsghdr>() || nlmsg_len > msg.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "netlink message nlmsg_len out of bounds",
        ));
    }

    let ptr = msg.as_ptr().cast::<libc::nlmsghdr>();
    if !ptr.is_aligned() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "netlink message buffer is not aligned for nlmsghdr",
        ));
    }

    Ok(ptr)
}

/// Parses all IPv4/IPv6 elements from a single `NFT_MSG_NEWSETELEM` Netlink reply message.
pub fn parse_set_elems_msg(msg: &[u8], out: &mut Vec<ListedElem>) -> io::Result<()> {
    let nlh = validate_nlmsghdr_ptr(msg)?;

    // SAFETY: `nftnl_set_alloc` takes no arguments and returns a new allocation or NULL.
    let raw_set = NonNull::new(unsafe { sys::nftnl_set_alloc() })
        .ok_or_else(|| io::Error::new(io::ErrorKind::OutOfMemory, "nftnl_set_alloc failed"))?;
    let _set_guard = RawSetGuard(raw_set);

    // SAFETY: `nlh` was validated to point to an aligned, in-bounds `nlmsghdr` within `msg`,
    // and `raw_set` is a valid non-null `nftnl_set`.
    let parse_rc = unsafe { sys::nftnl_set_elems_nlmsg_parse(nlh, raw_set.as_ptr()) };
    if parse_rc < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("nftnl_set_elems_nlmsg_parse failed with code {parse_rc}"),
        ));
    }

    // SAFETY: `raw_set` is a valid populated `nftnl_set` whose guard outlives the iterator.
    let iter = NonNull::new(unsafe { sys::nftnl_set_elems_iter_create(raw_set.as_ptr()) })
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::OutOfMemory, "nftnl_set_elems_iter_create failed")
        })?;
    let _iter_guard = RawIterGuard(iter);

    loop {
        // SAFETY: `iter` is valid and owned by `_iter_guard`; returns element pointer or NULL.
        let elem = unsafe { sys::nftnl_set_elems_iter_next(iter.as_ptr()) };
        if elem.is_null() {
            break;
        }

        // Skip special interval-end or catchall elements if present.
        // SAFETY: `elem` is non-null and owned by `raw_set`, which stays alive for the loop.
        let has_flags = unsafe { sys::nftnl_set_elem_is_set(elem, ATTR_SET_ELEM_FLAGS) };
        if has_flags {
            // SAFETY: `ATTR_SET_ELEM_FLAGS` was verified to be set on `elem`.
            let flags = unsafe { sys::nftnl_set_elem_get_u32(elem, ATTR_SET_ELEM_FLAGS) };
            if (flags & (NFT_SET_ELEM_INTERVAL_END | NFT_SET_ELEM_CATCHALL)) != 0 {
                continue;
            }
        }

        // SAFETY: `elem` is a valid element owned by `raw_set`.
        let has_key = unsafe { sys::nftnl_set_elem_is_set(elem, ATTR_SET_ELEM_KEY) };
        if !has_key {
            continue;
        }

        let mut key_len: u32 = 0;
        // SAFETY: `elem` is valid and `&raw mut key_len` is a valid writable `u32` pointer.
        let key_ptr = unsafe { sys::nftnl_set_elem_get(elem, ATTR_SET_ELEM_KEY, &raw mut key_len) };
        if key_ptr.is_null() {
            continue;
        }

        let ip = match key_len {
            4 => {
                let mut octets = [0u8; 4];
                // SAFETY: `key_ptr` is non-null and `libnftnl` reported `key_len == 4` bytes;
                // `octets` is a separate stack buffer so the regions do not overlap.
                unsafe {
                    ptr::copy_nonoverlapping(key_ptr.cast::<u8>(), octets.as_mut_ptr(), 4);
                }
                IpAddr::V4(Ipv4Addr::from(octets))
            }
            16 => {
                let mut octets = [0u8; 16];
                // SAFETY: `key_ptr` is non-null and `libnftnl` reported `key_len == 16` bytes;
                // `octets` is a separate stack buffer so the regions do not overlap.
                unsafe {
                    ptr::copy_nonoverlapping(key_ptr.cast::<u8>(), octets.as_mut_ptr(), 16);
                }
                IpAddr::V6(Ipv6Addr::from(octets))
            }
            _ => continue,
        };

        // SAFETY: `elem` is a valid element owned by `raw_set`.
        let has_timeout = unsafe { sys::nftnl_set_elem_is_set(elem, ATTR_SET_ELEM_TIMEOUT) };
        let timeout_ms = if has_timeout {
            // SAFETY: `ATTR_SET_ELEM_TIMEOUT` was confirmed set on `elem`.
            Some(unsafe { sys::nftnl_set_elem_get_u64(elem, ATTR_SET_ELEM_TIMEOUT) })
        } else {
            None
        };

        // SAFETY: `elem` is a valid element owned by `raw_set`.
        let has_expiration = unsafe { sys::nftnl_set_elem_is_set(elem, ATTR_SET_ELEM_EXPIRATION) };
        let expires_ms = if has_expiration {
            // SAFETY: `ATTR_SET_ELEM_EXPIRATION` was confirmed set on `elem`.
            Some(unsafe { sys::nftnl_set_elem_get_u64(elem, ATTR_SET_ELEM_EXPIRATION) })
        } else {
            None
        };

        out.push(ListedElem { ip, timeout_ms, expires_ms });
    }

    Ok(())
}

fn validate_send_buf(buf: &mut [u8]) -> io::Result<()> {
    let max_size = usize::try_from(nftnl::nft_nlmsg_maxsize())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nft_nlmsg_maxsize overflow"))?;
    if buf.len() < max_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "netlink send buffer smaller than nft_nlmsg_maxsize",
        ));
    }
    if !buf.as_mut_ptr().cast::<libc::nlmsghdr>().is_aligned() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "netlink send buffer is not aligned for nlmsghdr",
        ));
    }
    Ok(())
}

/// Builds a standalone `NFT_MSG_GETSET` message into `buf` and returns its byte length.
pub fn build_getset_msg(id: &SetId, seq: u32, buf: &mut [u8]) -> io::Result<usize> {
    validate_send_buf(buf)?;
    let set = ElementSet::new(id)?;

    // SAFETY: `validate_send_buf` verified `buf` is aligned for `nlmsghdr` and at least
    // `nft_nlmsg_maxsize()` bytes long; `set.as_ptr()` is a valid `nftnl_set`; and `header`
    // points to the start of `buf` initialized by `nftnl_nlmsg_build_hdr`.
    let nlmsg_len = unsafe {
        let header = sys::nftnl_nlmsg_build_hdr(
            buf.as_mut_ptr().cast::<c_char>(),
            MSG_GETSET,
            id.family as u16,
            FLAGS_ACK,
            seq,
        );
        sys::nftnl_set_nlmsg_build_payload(header, set.as_ptr());
        ptr::read_unaligned(header).nlmsg_len
    };
    usize::try_from(nlmsg_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "nlmsg_len overflow"))
}

/// Builds a standalone `NFT_MSG_GETSETELEM` message (either dump or single-IP probe).
pub fn build_getsetelem_msg(
    id: &SetId,
    probe_ip: Option<IpAddr>,
    seq: u32,
    buf: &mut [u8],
) -> io::Result<usize> {
    validate_send_buf(buf)?;
    let mut set = ElementSet::new(id)?;
    let flags = match probe_ip {
        Some(ip) => {
            set.push_elem(ip, None)?;
            FLAGS_ACK
        }
        None => FLAGS_DUMP_ACK,
    };

    // SAFETY: `validate_send_buf` verified `buf` is aligned for `nlmsghdr` and at least
    // `nft_nlmsg_maxsize()` bytes long; `set.as_ptr()` is a valid `nftnl_set`; and `header`
    // points to the start of `buf` initialized by `nftnl_nlmsg_build_hdr`.
    let nlmsg_len = unsafe {
        let header = sys::nftnl_nlmsg_build_hdr(
            buf.as_mut_ptr().cast::<c_char>(),
            MSG_GETSETELEM,
            id.family as u16,
            flags,
            seq,
        );
        sys::nftnl_set_elems_nlmsg_build_payload(header, set.as_ptr());
        ptr::read_unaligned(header).nlmsg_len
    };
    usize::try_from(nlmsg_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "nlmsg_len overflow"))
}

/// Parses `NFT_MSG_NEWSET` metadata (key type, timeout capability, and set-level default timeout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelSetInfo {
    pub key_kind: Option<IpKind>,
    pub has_timeout: bool,
    pub default_timeout_ms: Option<u64>,
}

impl KernelSetInfo {
    /// Returns `true` when the kernel set defines a finite non-zero default timeout.
    #[must_use]
    pub const fn has_finite_default_timeout(self) -> bool {
        matches!(self.default_timeout_ms, Some(ms) if ms > 0)
    }
}

pub fn parse_set_info_msg(msg: &[u8]) -> io::Result<KernelSetInfo> {
    let nlh = validate_nlmsghdr_ptr(msg)?;

    // SAFETY: `nftnl_set_alloc` takes no arguments and returns a new allocation or NULL.
    let raw_set = NonNull::new(unsafe { sys::nftnl_set_alloc() })
        .ok_or_else(|| io::Error::new(io::ErrorKind::OutOfMemory, "nftnl_set_alloc failed"))?;
    let _guard = RawSetGuard(raw_set);

    // SAFETY: `nlh` was validated to point to an aligned, in-bounds `nlmsghdr` within `msg`,
    // and `raw_set` is a valid non-null `nftnl_set`.
    let rc = unsafe { sys::nftnl_set_nlmsg_parse(nlh, raw_set.as_ptr()) };
    if rc < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("nftnl_set_nlmsg_parse failed with code {rc}"),
        ));
    }

    // SAFETY: `raw_set` is a valid `nftnl_set` owned by `_guard`.
    let has_key_type = unsafe { sys::nftnl_set_is_set(raw_set.as_ptr(), ATTR_SET_KEY_TYPE) };
    let key_kind = if has_key_type {
        // SAFETY: `ATTR_SET_KEY_TYPE` was confirmed set on `raw_set`.
        let key_type = unsafe { sys::nftnl_set_get_u32(raw_set.as_ptr(), ATTR_SET_KEY_TYPE) };
        IpKind::from_nft_key_type(key_type)
    } else {
        None
    };

    // SAFETY: `raw_set` is a valid `nftnl_set` owned by `_guard`.
    let has_flags = unsafe { sys::nftnl_set_is_set(raw_set.as_ptr(), ATTR_SET_FLAGS) };
    let has_timeout = if has_flags {
        // SAFETY: `ATTR_SET_FLAGS` was confirmed set on `raw_set`.
        let flags = unsafe { sys::nftnl_set_get_u32(raw_set.as_ptr(), ATTR_SET_FLAGS) };
        (flags & (libc::NFT_SET_TIMEOUT as u32)) != 0
    } else {
        false
    };

    // SAFETY: `raw_set` is a valid `nftnl_set` owned by `_guard`.
    let has_default_timeout = unsafe { sys::nftnl_set_is_set(raw_set.as_ptr(), ATTR_SET_TIMEOUT) };
    let default_timeout_ms = if has_default_timeout {
        // SAFETY: `ATTR_SET_TIMEOUT` was confirmed set on `raw_set`.
        let ms = unsafe { sys::nftnl_set_get_u64(raw_set.as_ptr(), ATTR_SET_TIMEOUT) };
        (ms > 0).then_some(ms)
    } else {
        None
    };

    Ok(KernelSetInfo { key_kind, has_timeout, default_timeout_ms })
}

pub fn duration_to_ms(d: Duration) -> io::Result<u64> {
    u64::try_from(d.as_millis())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "timeout overflows u64 ms"))
}

pub fn cstr_lossy(c: &CStr) -> String {
    c.to_string_lossy().into_owned()
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "unit tests assert test setup invariants")]
mod tests {
    use super::*;

    #[test]
    fn builders_reject_unaligned_buffers() {
        let id = SetId::from_str("inet/filter/block4").expect("valid SetId");
        let max_size = usize::try_from(nftnl::nft_nlmsg_maxsize()).expect("positive maxsize");
        let mut words = vec![0u64; max_size.div_ceil(size_of::<u64>()) + 2];
        let byte_len = words.len() * size_of::<u64>();
        // SAFETY: `words` is an initialized `Vec<u64>`, and `u8` has alignment 1.
        let bytes =
            unsafe { std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), byte_len) };
        let unaligned = bytes.get_mut(1..).expect("slice offset 1");

        let err = build_getset_msg(&id, 1, unaligned)
            .expect_err("build_getset_msg must reject unaligned buffer");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let err = build_getsetelem_msg(&id, None, 1, unaligned)
            .expect_err("build_getsetelem_msg must reject unaligned buffer");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn custom_set_elems_msg_remains_valid_after_iter_is_dropped() {
        let id = SetId::from_str("inet/filter/block4").expect("valid SetId");
        let mut set = ElementSet::new(&id).expect("alloc ElementSet");
        set.push_elem(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), Some(Duration::from_secs(60)))
            .expect("push elem");

        let mut iter = set.msgs(SetElemAction::AddOrIgnore).expect("create iter");
        let msg = iter.next().expect("first msg");
        // Drop the iterator before serializing `msg`; Rc<RawIterGuard> keeps the C iterator alive.
        drop(iter);

        let mut batch = nftnl::Batch::new();
        batch.add(&msg, MsgType::Add);
        let finalized = batch.finalize();
        assert!(finalized.sequence_numbers().next().is_some());
    }

    #[test]
    fn parse_set_info_msg_reads_key_type_flags_and_default_timeout() {
        let id = SetId::from_str("inet/filter/block4").expect("valid SetId");
        let set = ElementSet::new(&id).expect("alloc ElementSet");
        let max_size = usize::try_from(nftnl::nft_nlmsg_maxsize()).expect("positive maxsize");
        let mut words = vec![0u64; max_size.div_ceil(size_of::<u64>()) + 1];
        let byte_len = words.len() * size_of::<u64>();
        // SAFETY: `words` is an initialized `Vec<u64>`, and `u8` has alignment 1.
        let buf =
            unsafe { std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), byte_len) };

        // SAFETY: `set.as_ptr()` is valid and `buf` is 8-byte aligned with `>= nft_nlmsg_maxsize()`.
        let msg_len = unsafe {
            sys::nftnl_set_set_u32(set.as_ptr(), ATTR_SET_KEY_TYPE, NFT_TYPE_IPV4_ADDR);
            sys::nftnl_set_set_u32(set.as_ptr(), ATTR_SET_FLAGS, libc::NFT_SET_TIMEOUT as u32);
            sys::nftnl_set_set_u64(set.as_ptr(), ATTR_SET_TIMEOUT, 3_600_000);
            let header = sys::nftnl_nlmsg_build_hdr(
                buf.as_mut_ptr().cast::<c_char>(),
                c_i32_to_u16(libc::NFT_MSG_NEWSET),
                id.family as u16,
                0,
                1,
            );
            sys::nftnl_set_nlmsg_build_payload(header, set.as_ptr());
            usize::try_from(ptr::read_unaligned(header).nlmsg_len).expect("valid nlmsg_len")
        };

        let slice = buf.get(..msg_len).expect("valid msg slice");
        let info = parse_set_info_msg(slice).expect("parse set info");
        assert_eq!(info.key_kind, Some(IpKind::V4));
        assert!(info.has_timeout);
        assert_eq!(info.default_timeout_ms, Some(3_600_000));
        assert!(info.has_finite_default_timeout());
    }
}
