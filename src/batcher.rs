use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    sync::{Arc, mpsc as std_mpsc},
    thread,
    time::Duration,
};

use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};
use tracing::{debug, error, info, warn};

use crate::{
    error::DaemonError,
    nft::{
        AddOutcome, AddSummary, DelSummary, NetlinkClient, TimeoutPolicy,
        nlmsg::{ElemSpec, IpKind, KernelSetInfo, ListedElem, SetId, cstr_lossy},
        validate_add_entry,
    },
    systemd::DaemonStats,
};

pub(crate) trait NetlinkBackend {
    fn inspect_set(
        &mut self,
        id: &SetId,
        expected_ip_kind: Option<IpKind>,
    ) -> Result<KernelSetInfo, DaemonError>;

    fn add_immediate_many_with_policy(
        &mut self,
        id: &SetId,
        ips: &[IpAddr],
        timeout: Option<Duration>,
        policy: TimeoutPolicy,
    ) -> Result<AddSummary, DaemonError>;

    fn add_batch_validated(
        &mut self,
        id: &SetId,
        entries: &[ElemSpec],
    ) -> Result<HashMap<IpAddr, AddOutcome>, DaemonError>;

    fn delete_ips(&mut self, id: &SetId, ips: &[IpAddr]) -> Result<DelSummary, DaemonError>;

    fn list_set<F>(&mut self, id: &SetId, on_chunk: F) -> Result<(), DaemonError>
    where
        F: FnMut(Vec<ListedElem>) -> Result<bool, DaemonError>;
}

impl NetlinkBackend for NetlinkClient {
    fn inspect_set(
        &mut self,
        id: &SetId,
        expected_ip_kind: Option<IpKind>,
    ) -> Result<KernelSetInfo, DaemonError> {
        Self::inspect_set(self, id, expected_ip_kind)
    }

    fn add_immediate_many_with_policy(
        &mut self,
        id: &SetId,
        ips: &[IpAddr],
        timeout: Option<Duration>,
        policy: TimeoutPolicy,
    ) -> Result<AddSummary, DaemonError> {
        Self::add_immediate_many_with_policy(self, id, ips, timeout, policy)
    }

    fn add_batch_validated(
        &mut self,
        id: &SetId,
        entries: &[ElemSpec],
    ) -> Result<HashMap<IpAddr, AddOutcome>, DaemonError> {
        Self::add_batch_validated(self, id, entries)
    }

    fn delete_ips(&mut self, id: &SetId, ips: &[IpAddr]) -> Result<DelSummary, DaemonError> {
        Self::delete_ips(self, id, ips)
    }

    fn list_set<F>(&mut self, id: &SetId, on_chunk: F) -> Result<(), DaemonError>
    where
        F: FnMut(Vec<ListedElem>) -> Result<bool, DaemonError>,
    {
        Self::list_set(self, id, on_chunk)
    }
}

const COORDINATOR_CHANNEL_CAP: usize = 65_536;
const WORKER_CHANNEL_CAP: usize = 1_024;
const LIST_STREAM_CAP: usize = 64;

#[derive(Clone)]
pub struct BatcherHandle {
    tx: mpsc::Sender<CoordinatorMsg>,
}

pub enum PendingAdd {
    Immediate(oneshot::Receiver<Result<AddSummary, DaemonError>>),
    Batched(Vec<(IpAddr, oneshot::Receiver<Result<AddOutcome, DaemonError>>)>),
}

enum CoordinatorMsg {
    AddImmediate {
        set_id: SetId,
        ips: Vec<IpAddr>,
        timeout: Option<Duration>,
        reply: oneshot::Sender<Result<AddSummary, DaemonError>>,
    },
    AddBatched {
        set_id: SetId,
        items: Vec<(IpAddr, oneshot::Sender<Result<AddOutcome, DaemonError>>)>,
        timeout: Option<Duration>,
    },
    Del {
        set_id: SetId,
        ips: Vec<IpAddr>,
        reply: oneshot::Sender<Result<DelSummary, DaemonError>>,
    },
    List {
        set_id: SetId,
        chunk_tx: mpsc::Sender<Result<Vec<ListedElem>, DaemonError>>,
    },
    HealthCheck {
        reply: oneshot::Sender<()>,
    },
}

struct BatchWaiter {
    timeout: Option<Duration>,
    reply: oneshot::Sender<Result<AddOutcome, DaemonError>>,
}

enum WorkerJob {
    AddImmediate {
        set_id: SetId,
        ips: Vec<IpAddr>,
        timeout: Option<Duration>,
        reply: oneshot::Sender<Result<AddSummary, DaemonError>>,
    },
    AddBatch {
        set_id: SetId,
        waiters: HashMap<IpAddr, Vec<BatchWaiter>>,
    },
    Del {
        set_id: SetId,
        ips: Vec<IpAddr>,
        reply: oneshot::Sender<Result<DelSummary, DaemonError>>,
    },
    List {
        set_id: SetId,
        chunk_tx: mpsc::Sender<Result<Vec<ListedElem>, DaemonError>>,
    },
    HealthCheck {
        reply: oneshot::Sender<()>,
    },
}

struct PendingEntry {
    waiters: Vec<BatchWaiter>,
}

struct PendingSetBatch {
    deadline: Instant,
    entries: HashMap<IpAddr, PendingEntry>,
}

pub struct BatcherSystem {
    pub handle: BatcherHandle,
    coordinator_task: tokio::task::JoinHandle<()>,
    worker_thread: thread::JoinHandle<()>,
}

impl BatcherSystem {
    pub fn spawn(
        batch_window: Duration,
        max_batch_size: usize,
        kernel_chunk_size: usize,
        timeout_policy: TimeoutPolicy,
        stats: Arc<DaemonStats>,
    ) -> io::Result<Self> {
        Self::spawn_with_backend(batch_window, max_batch_size, timeout_policy, stats, move || {
            NetlinkClient::new(kernel_chunk_size)
        })
    }

    pub(crate) fn spawn_with_backend<B, F>(
        batch_window: Duration,
        max_batch_size: usize,
        timeout_policy: TimeoutPolicy,
        stats: Arc<DaemonStats>,
        init_backend: F,
    ) -> io::Result<Self>
    where
        B: NetlinkBackend,
        F: FnOnce() -> io::Result<B> + Send + 'static,
    {
        let (worker_tx, worker_rx) = mpsc::channel::<WorkerJob>(WORKER_CHANNEL_CAP);
        let (init_tx, init_rx) = std_mpsc::sync_channel::<io::Result<()>>(1);

        let worker_thread =
            thread::Builder::new().name("nft-netlink".to_owned()).spawn(move || {
                // Initialize Netlink socket on the worker thread because `mnl::Socket` is !Send.
                match init_backend() {
                    Ok(nl_client) => {
                        let _ = init_tx.send(Ok(()));
                        run_netlink_worker(nl_client, worker_rx, timeout_policy, stats);
                    }
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                    }
                }
            })?;

        // Wait for Netlink initialization so permission errors (missing CAP_NET_ADMIN) fail fast.
        match init_rx.recv() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let _ = worker_thread.join();
                return Err(e);
            }
            Err(_) => {
                let _ = worker_thread.join();
                return Err(io::Error::other("netlink worker thread exited during initialization"));
            }
        }

        let (coord_tx, coord_rx) = mpsc::channel::<CoordinatorMsg>(COORDINATOR_CHANNEL_CAP);
        let coordinator_task =
            tokio::spawn(run_coordinator(coord_rx, worker_tx, batch_window, max_batch_size));

        Ok(Self { handle: BatcherHandle { tx: coord_tx }, coordinator_task, worker_thread })
    }

    /// Closes the coordinator channel so remaining batches flush, then joins both tasks.
    pub async fn shutdown(self) {
        drop(self.handle);
        if let Err(e) = self.coordinator_task.await {
            error!(error = %e, "coordinator task join error");
        }
        let _ = tokio::task::spawn_blocking(move || {
            if self.worker_thread.join().is_err() {
                error!("netlink worker thread terminated abnormally");
            }
        })
        .await;
    }
}

impl BatcherHandle {
    #[cfg(test)]
    pub(crate) fn closed_for_test() -> Self {
        let (tx, _rx) = mpsc::channel(1);
        Self { tx }
    }

    pub async fn enqueue_add(
        &self,
        set_id: SetId,
        ips: Vec<IpAddr>,
        timeout: Option<Duration>,
        batch: bool,
    ) -> Result<PendingAdd, DaemonError> {
        if !batch {
            let (reply_tx, reply_rx) = oneshot::channel();
            self.tx
                .send(CoordinatorMsg::AddImmediate { set_id, ips, timeout, reply: reply_tx })
                .await
                .map_err(|_| DaemonError::Internal("daemon is shutting down".to_owned()))?;
            return Ok(PendingAdd::Immediate(reply_rx));
        }

        let mut items = Vec::with_capacity(ips.len());
        let mut rxs = Vec::with_capacity(ips.len());
        for ip in ips {
            let (reply_tx, reply_rx) = oneshot::channel();
            items.push((ip, reply_tx));
            rxs.push((ip, reply_rx));
        }

        self.tx
            .send(CoordinatorMsg::AddBatched { set_id, items, timeout })
            .await
            .map_err(|_| DaemonError::Internal("daemon is shutting down".to_owned()))?;
        Ok(PendingAdd::Batched(rxs))
    }

    pub async fn enqueue_del(
        &self,
        set_id: SetId,
        ips: Vec<IpAddr>,
    ) -> Result<oneshot::Receiver<Result<DelSummary, DaemonError>>, DaemonError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(CoordinatorMsg::Del { set_id, ips, reply: reply_tx })
            .await
            .map_err(|_| DaemonError::Internal("daemon is shutting down".to_owned()))?;
        Ok(reply_rx)
    }

    pub async fn enqueue_list(
        &self,
        set_id: SetId,
    ) -> Result<mpsc::Receiver<Result<Vec<ListedElem>, DaemonError>>, DaemonError> {
        let (chunk_tx, chunk_rx) = mpsc::channel(LIST_STREAM_CAP);
        self.tx
            .send(CoordinatorMsg::List { set_id, chunk_tx })
            .await
            .map_err(|_| DaemonError::Internal("daemon is shutting down".to_owned()))?;
        Ok(chunk_rx)
    }

    /// Performs a lightweight round-trip through the batch coordinator and `nft-netlink` worker
    /// thread to verify neither task is deadlocked or wedged.
    pub async fn check_liveness(&self) -> Result<(), DaemonError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(CoordinatorMsg::HealthCheck { reply: reply_tx })
            .await
            .map_err(|_| DaemonError::Internal("daemon is shutting down".to_owned()))?;
        reply_rx.await.map_err(|_| DaemonError::Internal("netlink worker stopped".to_owned()))
    }
}

async fn run_coordinator(
    mut rx: mpsc::Receiver<CoordinatorMsg>,
    worker_tx: mpsc::Sender<WorkerJob>,
    batch_window: Duration,
    max_batch_size: usize,
) {
    let mut pending: HashMap<SetId, PendingSetBatch> = HashMap::new();

    loop {
        let next_deadline = pending.values().map(|b| b.deadline).min();

        match next_deadline {
            Some(deadline) => {
                tokio::select! {
                    maybe_msg = rx.recv() => {
                        match maybe_msg {
                            Some(msg) => {
                                handle_msg(msg, &mut pending, &worker_tx, batch_window, max_batch_size).await;
                            }
                            None => break,
                        }
                    }
                    () = tokio::time::sleep_until(deadline) => {
                        flush_expired(&mut pending, &worker_tx).await;
                    }
                }
            }
            None => match rx.recv().await {
                Some(msg) => {
                    handle_msg(msg, &mut pending, &worker_tx, batch_window, max_batch_size).await;
                }
                None => break,
            },
        }
    }

    // Flush any remaining buffered batches on graceful shutdown.
    let remaining_keys: Vec<SetId> = pending.keys().cloned().collect();
    for key in remaining_keys {
        if let Some(batch) = pending.remove(&key) {
            dispatch_batch(key, batch, &worker_tx).await;
        }
    }
    info!("batch coordinator shut down cleanly");
}

async fn handle_msg(
    msg: CoordinatorMsg,
    pending: &mut HashMap<SetId, PendingSetBatch>,
    worker_tx: &mpsc::Sender<WorkerJob>,
    batch_window: Duration,
    max_batch_size: usize,
) {
    match msg {
        CoordinatorMsg::AddImmediate { set_id, ips, timeout, reply } => {
            // Flush pending batch for this set first if any target IP is already queued.
            let needs_flush = pending
                .get(&set_id)
                .is_some_and(|b| ips.iter().any(|ip| b.entries.contains_key(ip)));
            if needs_flush && let Some(b) = pending.remove(&set_id) {
                dispatch_batch(set_id.clone(), b, worker_tx).await;
            }

            let job = WorkerJob::AddImmediate { set_id, ips, timeout, reply };
            if let Err(send_err) = worker_tx.send(job).await
                && let WorkerJob::AddImmediate { reply, .. } = send_err.0
            {
                let _ = reply.send(Err(DaemonError::Internal("netlink worker stopped".to_owned())));
            }
        }
        CoordinatorMsg::AddBatched { set_id, items, timeout } => {
            if batch_window.is_zero() {
                let needs_flush = pending
                    .get(&set_id)
                    .is_some_and(|b| items.iter().any(|(ip, _)| b.entries.contains_key(ip)));
                if needs_flush && let Some(b) = pending.remove(&set_id) {
                    dispatch_batch(set_id.clone(), b, worker_tx).await;
                }

                let mut immediate_batch = PendingSetBatch {
                    deadline: Instant::now(),
                    entries: HashMap::with_capacity(items.len()),
                };
                for (ip, reply) in items {
                    let entry = immediate_batch
                        .entries
                        .entry(ip)
                        .or_insert_with(|| PendingEntry { waiters: Vec::new() });
                    entry.waiters.push(BatchWaiter { timeout, reply });
                }
                dispatch_batch(set_id, immediate_batch, worker_tx).await;
                return;
            }

            let now = Instant::now();
            let deadline = now.checked_add(batch_window).unwrap_or(now);

            for (ip, reply) in items {
                let set_batch = pending
                    .entry(set_id.clone())
                    .or_insert_with(|| PendingSetBatch { deadline, entries: HashMap::new() });

                let entry = set_batch
                    .entries
                    .entry(ip)
                    .or_insert_with(|| PendingEntry { waiters: Vec::new() });
                entry.waiters.push(BatchWaiter { timeout, reply });

                if set_batch.entries.len() >= max_batch_size
                    && let Some(full_batch) = pending.remove(&set_id)
                {
                    debug!(
                        set = %cstr_lossy(&set_id.set),
                        count = full_batch.entries.len(),
                        "batch reached max_batch_size; flushing early"
                    );
                    dispatch_batch(set_id.clone(), full_batch, worker_tx).await;
                }
            }
        }
        CoordinatorMsg::Del { set_id, ips, reply } => {
            // Preserve causal ordering: flush any queued ADD batch for this set containing any target IP.
            let needs_flush = pending
                .get(&set_id)
                .is_some_and(|b| ips.iter().any(|ip| b.entries.contains_key(ip)));
            if needs_flush && let Some(b) = pending.remove(&set_id) {
                dispatch_batch(set_id.clone(), b, worker_tx).await;
            }

            let job = WorkerJob::Del { set_id, ips, reply };
            if let Err(send_err) = worker_tx.send(job).await
                && let WorkerJob::Del { reply, .. } = send_err.0
            {
                let _ = reply.send(Err(DaemonError::Internal("netlink worker stopped".to_owned())));
            }
        }
        CoordinatorMsg::List { set_id, chunk_tx } => {
            let job = WorkerJob::List { set_id, chunk_tx };
            if let Err(send_err) = worker_tx.send(job).await
                && let WorkerJob::List { chunk_tx, .. } = send_err.0
            {
                let _ = chunk_tx
                    .send(Err(DaemonError::Internal("netlink worker stopped".to_owned())))
                    .await;
            }
        }
        CoordinatorMsg::HealthCheck { reply } => {
            let job = WorkerJob::HealthCheck { reply };
            let _ = worker_tx.send(job).await;
        }
    }
}

async fn flush_expired(
    pending: &mut HashMap<SetId, PendingSetBatch>,
    worker_tx: &mpsc::Sender<WorkerJob>,
) {
    let now = Instant::now();
    let due_keys: Vec<SetId> = pending
        .iter()
        .filter_map(|(k, v)| if v.deadline <= now { Some(k.clone()) } else { None })
        .collect();

    for key in due_keys {
        if let Some(batch) = pending.remove(&key) {
            dispatch_batch(key, batch, worker_tx).await;
        }
    }
}

async fn dispatch_batch(
    set_id: SetId,
    batch: PendingSetBatch,
    worker_tx: &mpsc::Sender<WorkerJob>,
) {
    let mut waiters: HashMap<IpAddr, Vec<BatchWaiter>> =
        HashMap::with_capacity(batch.entries.len());

    for (ip, pending_entry) in batch.entries {
        waiters.insert(ip, pending_entry.waiters);
    }

    let job = WorkerJob::AddBatch { set_id, waiters };

    if let Err(send_err) = worker_tx.send(job).await
        && let WorkerJob::AddBatch { waiters, .. } = send_err.0
    {
        for (_, list) in waiters {
            for w in list {
                let _ =
                    w.reply.send(Err(DaemonError::Internal("netlink worker stopped".to_owned())));
            }
        }
    }
}

fn run_netlink_worker<B: NetlinkBackend>(
    mut client: B,
    mut rx: mpsc::Receiver<WorkerJob>,
    timeout_policy: TimeoutPolicy,
    stats: Arc<DaemonStats>,
) {
    while let Some(job) = rx.blocking_recv() {
        match job {
            WorkerJob::AddImmediate { set_id, ips, timeout, reply } => {
                let count = ips.len();
                let res =
                    client.add_immediate_many_with_policy(&set_id, &ips, timeout, timeout_policy);
                match &res {
                    Ok(summary) => stats.record_added_ips(summary.added.iter().copied()),
                    Err(e) => {
                        warn!(
                            table = %cstr_lossy(&set_id.table),
                            set = %cstr_lossy(&set_id.set),
                            count,
                            error = %e,
                            "immediate add failed"
                        );
                    }
                }
                let _ = reply.send(res);
            }
            WorkerJob::AddBatch { set_id, waiters } => {
                handle_add_batch_job(&mut client, &set_id, waiters, timeout_policy, &stats);
            }
            WorkerJob::Del { set_id, ips, reply } => {
                let count = ips.len();
                let res = client.delete_ips(&set_id, &ips);
                if let Err(ref e) = res {
                    warn!(
                        table = %cstr_lossy(&set_id.table),
                        set = %cstr_lossy(&set_id.set),
                        count,
                        error = %e,
                        "delete failed"
                    );
                }
                let _ = reply.send(res);
            }
            WorkerJob::List { set_id, chunk_tx } => {
                let res =
                    client.list_set(&set_id, |chunk| match chunk_tx.blocking_send(Ok(chunk)) {
                        Ok(()) => Ok(true),
                        Err(_) => Ok(false),
                    });
                if let Err(e) = res {
                    warn!(
                        table = %cstr_lossy(&set_id.table),
                        set = %cstr_lossy(&set_id.set),
                        error = %e,
                        "list failed"
                    );
                    let _ = chunk_tx.blocking_send(Err(e));
                }
            }
            WorkerJob::HealthCheck { reply } => {
                let _ = reply.send(());
            }
        }
    }
    info!("netlink worker thread shut down cleanly");
}

fn handle_add_batch_job<B: NetlinkBackend>(
    client: &mut B,
    set_id: &SetId,
    mut waiters: HashMap<IpAddr, Vec<BatchWaiter>>,
    timeout_policy: TimeoutPolicy,
    stats: &DaemonStats,
) {
    let total_ips = waiters.len();
    if total_ips == 0 {
        return;
    }

    let info = match client.inspect_set(set_id, None) {
        Ok(info) => info,
        Err(e) => {
            warn!(
                table = %cstr_lossy(&set_id.table),
                set = %cstr_lossy(&set_id.set),
                count = total_ips,
                error = %e,
                "batched IP update failed during set inspection"
            );
            for (_, list) in waiters.drain() {
                for w in list {
                    let _ = w.reply.send(Err(e.clone()));
                }
            }
            return;
        }
    };

    // Validate each waiter individually so one client's invalid IP family or timeout request
    // never poisons unrelated clients coalesced into the same batch window.
    let mut valid_entries: Vec<ElemSpec> = Vec::with_capacity(total_ips);
    let mut valid_waiters: HashMap<IpAddr, Vec<oneshot::Sender<Result<AddOutcome, DaemonError>>>> =
        HashMap::with_capacity(total_ips);
    let mut rejected_waiters: usize = 0;

    for (ip, list) in waiters.drain() {
        let mut accepted_for_ip = Vec::new();
        let mut effective_timeout: Option<Duration> = None;

        for w in list {
            let spec = ElemSpec { ip, timeout: w.timeout };
            match validate_add_entry(set_id, info, spec, timeout_policy) {
                Ok(()) => {
                    // Keep the latest valid requested timeout if the same IP arrived multiple times.
                    effective_timeout = w.timeout;
                    accepted_for_ip.push(w.reply);
                }
                Err(err) => {
                    rejected_waiters = rejected_waiters.saturating_add(1);
                    let _ = w.reply.send(Err(err));
                }
            }
        }

        if !accepted_for_ip.is_empty() {
            valid_entries.push(ElemSpec { ip, timeout: effective_timeout });
            valid_waiters.insert(ip, accepted_for_ip);
        }
    }

    if rejected_waiters > 0 {
        warn!(
            table = %cstr_lossy(&set_id.table),
            set = %cstr_lossy(&set_id.set),
            rejected = rejected_waiters,
            accepted = valid_entries.len(),
            "rejected incompatible entries in coalesced batch"
        );
    }

    if valid_entries.is_empty() {
        return;
    }

    let count = valid_entries.len();
    match client.add_batch_validated(set_id, &valid_entries) {
        Ok(outcomes) => {
            stats.record_added_ips(
                outcomes.iter().filter_map(|(&ip, &outcome)| {
                    matches!(outcome, AddOutcome::Added).then_some(ip)
                }),
            );
            debug!(
                table = %cstr_lossy(&set_id.table),
                set = %cstr_lossy(&set_id.set),
                count,
                "committed batched IP update"
            );
            for (ip, list) in valid_waiters.drain() {
                let outcome = outcomes.get(&ip).copied().unwrap_or(AddOutcome::Added);
                for w in list {
                    let _ = w.send(Ok(outcome));
                }
            }
        }
        Err(e) => {
            warn!(
                table = %cstr_lossy(&set_id.table),
                set = %cstr_lossy(&set_id.set),
                count,
                error = %e,
                "batched IP update failed"
            );
            for (_, list) in valid_waiters.drain() {
                for w in list {
                    let _ = w.send(Err(e.clone()));
                }
            }
        }
    }
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "unit tests assert test setup invariants")]
mod tests {
    use std::{
        collections::HashSet,
        net::{Ipv4Addr, Ipv6Addr},
        str::FromStr,
    };

    use super::*;

    fn into_batched(
        pending: PendingAdd,
    ) -> Vec<(IpAddr, oneshot::Receiver<Result<AddOutcome, DaemonError>>)> {
        match pending {
            PendingAdd::Batched(rxs) => rxs,
            PendingAdd::Immediate(_) => {
                unreachable!("test enqueued batched add")
            }
        }
    }

    fn into_immediate(pending: PendingAdd) -> oneshot::Receiver<Result<AddSummary, DaemonError>> {
        match pending {
            PendingAdd::Immediate(rx) => rx,
            PendingAdd::Batched(_) => {
                unreachable!("test enqueued immediate add")
            }
        }
    }

    struct FakeBackend {
        sets: HashMap<SetId, KernelSetInfo>,
        elements: HashMap<SetId, HashSet<IpAddr>>,
    }

    impl FakeBackend {
        fn new() -> Self {
            Self { sets: HashMap::new(), elements: HashMap::new() }
        }

        fn with_set(mut self, id: SetId, info: KernelSetInfo) -> Self {
            self.sets.insert(id, info);
            self
        }
    }

    impl NetlinkBackend for FakeBackend {
        fn inspect_set(
            &mut self,
            id: &SetId,
            expected_ip_kind: Option<IpKind>,
        ) -> Result<KernelSetInfo, DaemonError> {
            let info = self.sets.get(id).copied().ok_or_else(|| {
                DaemonError::NotFound(format!(
                    "set '{}' in table '{}' not found",
                    cstr_lossy(&id.set),
                    cstr_lossy(&id.table)
                ))
            })?;
            if let (Some(expected), Some(actual)) = (expected_ip_kind, info.key_kind)
                && expected != actual
            {
                return Err(DaemonError::BadRequest(format!(
                    "IP version mismatch: set '{}' expects {actual:?}, got {expected:?}",
                    cstr_lossy(&id.set)
                )));
            }
            Ok(info)
        }

        fn add_immediate_many_with_policy(
            &mut self,
            id: &SetId,
            ips: &[IpAddr],
            timeout: Option<Duration>,
            policy: TimeoutPolicy,
        ) -> Result<AddSummary, DaemonError> {
            let info = self.inspect_set(id, None)?;
            for &ip in ips {
                validate_add_entry(id, info, ElemSpec { ip, timeout }, policy)?;
            }
            let set = self.elements.entry(id.clone()).or_default();
            let mut added = Vec::new();
            let mut existed = Vec::new();
            for &ip in ips {
                if set.insert(ip) {
                    added.push(ip);
                } else {
                    existed.push(ip);
                }
            }
            Ok(AddSummary { added, existed })
        }

        fn add_batch_validated(
            &mut self,
            id: &SetId,
            entries: &[ElemSpec],
        ) -> Result<HashMap<IpAddr, AddOutcome>, DaemonError> {
            let set = self.elements.entry(id.clone()).or_default();
            let mut outcomes = HashMap::with_capacity(entries.len());
            for e in entries {
                let outcome =
                    if set.insert(e.ip) { AddOutcome::Added } else { AddOutcome::Existed };
                outcomes.insert(e.ip, outcome);
            }
            Ok(outcomes)
        }

        fn delete_ips(&mut self, id: &SetId, ips: &[IpAddr]) -> Result<DelSummary, DaemonError> {
            let info = self.inspect_set(id, None)?;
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
            let set = self.elements.entry(id.clone()).or_default();
            let mut deleted = Vec::new();
            let mut not_found = Vec::new();
            for &ip in ips {
                if set.remove(&ip) {
                    deleted.push(ip);
                } else {
                    not_found.push(ip);
                }
            }
            Ok(DelSummary { deleted, not_found })
        }

        fn list_set<F>(&mut self, id: &SetId, mut on_chunk: F) -> Result<(), DaemonError>
        where
            F: FnMut(Vec<ListedElem>) -> Result<bool, DaemonError>,
        {
            let _info = self.inspect_set(id, None)?;
            let elems: Vec<ListedElem> = self
                .elements
                .get(id)
                .into_iter()
                .flatten()
                .map(|&ip| ListedElem { ip, timeout_ms: None, expires_ms: None })
                .collect();
            if !elems.is_empty() {
                let _ = on_chunk(elems)?;
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn coalesced_batch_does_not_poison_valid_waiter_or_leak_ip() {
        let set_id = SetId::from_str("inet/filter/block4").expect("valid SetId");
        let backend_set_id = set_id.clone();
        let stats = DaemonStats::new();

        let sys = BatcherSystem::spawn_with_backend(
            Duration::from_millis(50),
            100,
            TimeoutPolicy::default(),
            Arc::clone(&stats),
            move || {
                Ok(FakeBackend::new().with_set(
                    backend_set_id,
                    KernelSetInfo {
                        key_kind: Some(IpKind::V4),
                        has_timeout: true,
                        default_timeout_ms: Some(3_600_000),
                    },
                ))
            },
        )
        .expect("spawn fake batcher");

        let bad_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0xbad));
        let good_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));

        // Client A sends an invalid IPv6 address into an IPv4 set; Client B sends a valid IPv4
        // address in the same coalesced batch window.
        let pending_a = sys
            .handle
            .enqueue_add(set_id.clone(), vec![bad_v6], Some(Duration::from_secs(60)), true)
            .await
            .expect("enqueue client A");
        let pending_b = sys
            .handle
            .enqueue_add(set_id, vec![good_v4], Some(Duration::from_secs(60)), true)
            .await
            .expect("enqueue client B");

        let mut rxs_a = into_batched(pending_a);
        let mut rxs_b = into_batched(pending_b);

        let (_, rx_a) = rxs_a.pop().expect("client A rx");
        let (_, rx_b) = rxs_b.pop().expect("client B rx");

        let err_a = rx_a
            .await
            .expect("client A channel open")
            .expect_err("client A IPv6 must fail on IPv4 set");
        let err_msg = err_a.to_string();
        assert!(matches!(err_a, DaemonError::BadRequest(_)), "expected BadRequest, got {err_a:?}");
        assert!(
            !err_msg.contains("2001:db8") && !err_msg.contains("192.0.2.42"),
            "error must not contain any raw IP literal: {err_msg}"
        );
        assert!(
            err_msg.contains("V4") && err_msg.contains("V6"),
            "expected family info: {err_msg}"
        );

        let res_b = rx_b
            .await
            .expect("client B channel open")
            .expect("client B valid IPv4 must succeed despite client A error");
        assert_eq!(res_b, AddOutcome::Added);
        assert_eq!(stats.snapshot().added_ipv4, 1);

        sys.shutdown().await;
    }

    #[tokio::test]
    async fn coalesced_batch_isolates_timeout_errors_even_for_same_ip() {
        let set_id = SetId::from_str("inet/filter/static4").expect("valid SetId");
        let backend_set_id = set_id.clone();
        let stats = DaemonStats::new();

        let sys = BatcherSystem::spawn_with_backend(
            Duration::from_millis(50),
            100,
            TimeoutPolicy::default(),
            Arc::clone(&stats),
            move || {
                Ok(FakeBackend::new().with_set(
                    backend_set_id,
                    KernelSetInfo {
                        key_kind: Some(IpKind::V4),
                        has_timeout: false,
                        default_timeout_ms: None,
                    },
                ))
            },
        )
        .expect("spawn fake batcher");

        let shared_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

        // Client A requests no timeout (valid on non-timeout set); Client B requests a timeout
        // on the exact same IP in the same batch window (invalid).
        let pending_a = sys
            .handle
            .enqueue_add(set_id.clone(), vec![shared_ip], None, true)
            .await
            .expect("enqueue client A");
        let pending_b = sys
            .handle
            .enqueue_add(set_id, vec![shared_ip], Some(Duration::from_secs(60)), true)
            .await
            .expect("enqueue client B");

        let mut rxs_a = into_batched(pending_a);
        let mut rxs_b = into_batched(pending_b);

        let (_, rx_a) = rxs_a.pop().expect("client A rx");
        let (_, rx_b) = rxs_b.pop().expect("client B rx");

        assert_eq!(
            rx_a.await.expect("client A channel").expect("client A must succeed"),
            AddOutcome::Added
        );
        let err_b = rx_b
            .await
            .expect("client B channel")
            .expect_err("client B timeout on non-timeout set must fail");
        assert!(matches!(err_b, DaemonError::BadRequest(_)));

        sys.shutdown().await;
    }

    #[tokio::test]
    async fn timeout_policy_enforces_finite_retention_and_checks_liveness() {
        let infinite_set = SetId::from_str("inet/filter/no_default_timeout").expect("valid SetId");
        let finite_set = SetId::from_str("inet/filter/bounded_timeout").expect("valid SetId");
        let over_cap_set = SetId::from_str("inet/filter/too_long_timeout").expect("valid SetId");
        let s1 = infinite_set.clone();
        let s2 = finite_set.clone();
        let s3 = over_cap_set.clone();

        let policy = TimeoutPolicy {
            require_finite_timeout: true,
            max_timeout: Some(Duration::from_secs(3600)),
        };

        let sys = BatcherSystem::spawn_with_backend(
            Duration::ZERO,
            100,
            policy,
            DaemonStats::new(),
            move || {
                Ok(FakeBackend::new()
                    .with_set(
                        s1,
                        KernelSetInfo {
                            key_kind: Some(IpKind::V4),
                            has_timeout: true,
                            default_timeout_ms: None,
                        },
                    )
                    .with_set(
                        s2,
                        KernelSetInfo {
                            key_kind: Some(IpKind::V4),
                            has_timeout: true,
                            default_timeout_ms: Some(1_800_000),
                        },
                    )
                    .with_set(
                        s3,
                        KernelSetInfo {
                            key_kind: Some(IpKind::V4),
                            has_timeout: true,
                            default_timeout_ms: Some(7_200_000),
                        },
                    ))
            },
        )
        .expect("spawn fake batcher");

        sys.handle.check_liveness().await.expect("worker liveness check must succeed");

        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));

        // 1. Omitted / zero timeout on set without kernel default timeout is rejected.
        let rx = into_immediate(
            sys.handle.enqueue_add(infinite_set.clone(), vec![ip], None, false).await.expect("enq"),
        );
        let err = rx.await.expect("rx").expect_err("must reject infinite retention");
        assert!(matches!(err, DaemonError::BadRequest(_)));

        // 2. Explicit non-zero timeout within cap succeeds on the same set.
        let rx = into_immediate(
            sys.handle
                .enqueue_add(infinite_set, vec![ip], Some(Duration::from_secs(600)), false)
                .await
                .expect("enq"),
        );
        assert_eq!(rx.await.expect("rx").expect("explicit timeout succeeds").added, vec![ip]);

        // 3. Omitted / zero timeout succeeds when kernel set has finite default timeout <= max.
        let rx = into_immediate(
            sys.handle.enqueue_add(finite_set, vec![ip], None, false).await.expect("enq"),
        );
        assert_eq!(rx.await.expect("rx").expect("kernel default timeout succeeds").added, vec![ip]);

        // 4. Omitted / zero timeout rejected when kernel default timeout exceeds max_timeout_secs.
        let rx = into_immediate(
            sys.handle.enqueue_add(over_cap_set, vec![ip], None, false).await.expect("enq"),
        );
        let err = rx.await.expect("rx").expect_err("must reject kernel default > max_timeout");
        assert!(matches!(err, DaemonError::BadRequest(_)));

        sys.shutdown().await;
    }
}
