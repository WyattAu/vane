//! Worker — the pinned, share-nothing thread that owns an engine, a buffer
//! pool, a session slab, and a handler (`TH-01`, `MM-01`).
//!
//! State is split into [`WorkerState`] (transport) and the [`Handler`] so a
//! handler callback can re-enter the transport through [`SessionIo`] without
//! aliasing: `SessionIo` borrows only the transport half.

use std::collections::BinaryHeap;
use std::io;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::os::fd::{AsRawFd, RawFd};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use vane_observe::LogEvent;
use vane_observe::metrics::Registry;
use vane_observe::ring::EventRing;

use crate::buffer::{BufferPool, DEFAULT_BUF_SIZE, DEFAULT_POOL_SIZE};
use crate::engine::{Engine, create_engine};
use crate::handler::{Handler, HandlerFactory, Mode, SessionIo};
use crate::net::{StreamFd, set_nodelay, shutdown_write};

/// Per-session queued-write budget (burst cap). Steady-state flow
/// control is read throttling (2 slots); this bounds a single handler
/// burst (e.g. a large pre-connect body queue).
const WRITE_PENDING_CAP: usize = 1024 * 1024;
use crate::slab::SessionSlab;
use crate::spsc::{SpscReceiver, SpscSender};
use crate::token::{Op, Token};

/// Commands the control plane sends a worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerCmd {
    /// Stop accepting; drain sessions; exit by the deadline.
    Shutdown {
        /// Hard exit horizon in milliseconds from receipt.
        deadline_ms: u64,
    },
}

/// Worker configuration knobs.
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    /// CPU core index to pin to (physical order from `core_affinity`).
    pub core: Option<usize>,
    /// Max concurrent sessions.
    pub max_sessions: usize,
    /// Buffer pool slots (double as io_uring fixed buffers).
    pub pool_slots: usize,
    /// Slot size in bytes (`[runtime] buffer_size`). Both engines derive
    /// their read/write lengths from this, and the relay's backpressure
    /// thresholds scale with it (2 * buf_size), so raising it trades
    /// per-connection memory for fewer syscalls per byte.
    pub buf_size: usize,
    /// io_uring queue depth.
    pub ring_entries: u32,
    /// Use `IORING_SETUP_SQPOLL` (zero-syscall submission).
    pub sqpoll: bool,
    /// Prefer mio even when io_uring is available.
    pub force_mio: bool,
    /// Accept backlog per listener.
    pub backlog: i32,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            core: None,
            max_sessions: 16_384,
            pool_slots: DEFAULT_POOL_SIZE,
            buf_size: DEFAULT_BUF_SIZE,
            ring_entries: 4096,
            sqpoll: false,
            force_mio: false,
            backlog: 4096,
        }
    }
}

/// Immutable context handed to a [`HandlerFactory::build`].
pub struct WorkerCtx {
    /// Worker index (0..N).
    pub id: usize,
    /// Shared metric registry.
    pub registry: Arc<Registry>,
    /// Worker-local log/event ring (drained by the control plane).
    pub events: Arc<EventRing<LogEvent, { vane_observe::EVENT_RING_CAPACITY }>>,
    /// Effective worker config.
    pub config: WorkerConfig,
    /// Live-session gauge (worker-maintained).
    pub connections: vane_observe::metrics::MetricHandle,
}

/// Live handle to a running worker thread.
pub struct WorkerHandle {
    /// Worker index.
    pub id: usize,
    /// Command sender (shutdown).
    pub cmd: SpscSender<WorkerCmd, 64>,
    /// Set when the worker exits.
    done: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl WorkerHandle {
    /// `true` once the worker thread has exited.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    /// Joins the worker thread.
    pub fn join(&mut self) {
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

/// Internal per-session state.
struct Session {
    downstream: StreamFd,
    peer: SocketAddr,
    upstream: Option<StreamFd>,
    /// Read slot held across an in-flight downstream read.
    rslot: Option<u32>,
    /// Downstream write queue: `(slot, len, offset)`.
    wq: std::collections::VecDeque<(u32, u32, u32)>,
    /// Upstream read slot.
    urslot: Option<u32>,
    /// Upstream write queue.
    uwq: std::collections::VecDeque<(u32, u32, u32)>,
    /// Bytes queued while the pool was exhausted (runaway-guarded).
    pending_down: Vec<u8>,
    pending_up: Vec<u8>,
    read_inflight: bool,
    upstream_read_inflight: bool,
    write_inflight: bool,
    upstream_write_inflight: bool,
    /// Nonblocking connect still in progress (diagnostics).
    #[allow(dead_code)] // consumed by CQE dispatch; kept for state clarity
    connect_inflight: bool,
    /// Bumped whenever the upstream fd is replaced; rides the token aux so
    /// stale completions for a discarded fd are dropped.
    upstream_epoch: u8,
    /// Request head already serialized to the upstream (no failover past it).
    request_sent: bool,
    /// `on_upstream_connected` was already delivered for this dial. A
    /// connect can complete inline (submission-time Done) AND post its
    /// CQE, and the inline path ALSO queues a deferred delivery —
    /// without this guard the callback runs up to three times, and the
    /// repeated `s.upstream = Some(StreamFd(fd))` closes the dial
    /// socket out from under the live session. It is also the
    /// event-ordering gate (issue #5): the upstream read is armed only
    /// inside the delivery, so no upstream CQE can dispatch before the
    /// handler has seen connected.
    upstream_connected_delivered: bool,
    downstream_eof: bool,
    upstream_eof: bool,
    /// Half-close (FIN) requested while writes are still flushing.
    fin_queued: bool,
    splice: bool,
    #[cfg(feature = "body-splice")]
    /// HTTP body splice (see `start_body_splice`): armed, or pending
    /// until the downstream write queue drains.
    body_splice: Option<BodySpliceState>,
    #[cfg(feature = "body-splice")]
    body_splice_pending: Option<u64>,

    deadline: Option<Instant>,
}

impl Session {
    /// True while a body splice is armed or parked: the engine reads
    /// for this session belong to the splice — the handler must not
    /// be dispatched and reads must not re-arm.
    #[cfg(feature = "body-splice")]
    fn body_splice_active(&self) -> bool {
        self.body_splice.is_some() || self.body_splice_pending.is_some()
    }
}

/// State of an in-progress HTTP body splice (see `WorkerState::
/// start_body_splice`).
#[cfg(feature = "body-splice")]
struct BodySpliceState {
    /// Bytes still owed to the downstream (the Content-Length tail).
    remaining: u64,
    /// The kernel pipe the bytes flow through: (read end, write end).
    pipe: (RawFd, RawFd),
    /// Bytes currently sitting in the pipe.
    pipe_len: u64,
    /// Bytes that have reached the downstream socket.
    moved: u64,
    /// A POLLOUT watch is armed on the downstream (backpressure).
    watching_out: bool,
}

/// Timer heap entry.
#[derive(PartialEq, Eq)]
struct Timer {
    at: Instant,
    slot: u32,
    generation: u16,
    reason_aux: u16,
}

impl Ord for Timer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other.at.cmp(&self.at) // min-heap
    }
}
impl PartialOrd for Timer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Transport half of the worker. Every handler callback receives a
/// [`SessionIo`] that borrows exactly this struct.
pub(crate) struct WorkerState {
    ctx: WorkerCtx,
    engine: Box<dyn Engine>,
    pool: BufferPool,
    /// Reusable data buffers for the relay hot path: every read event
    /// hands `buf_size` bytes to the handler, and handing out the pool
    /// slot itself is impossible (the handler needs `&mut self` while
    /// the data would borrow it). A LIFO freelist gives the same
    /// steady state as slot reuse — after warmup, zero allocations per
    /// event; the previous per-event `to_vec()` malloc'd a fresh Vec
    /// per read, which is what payload-heavy legs pay 16 times per
    /// 64 KiB response.
    data_pool: Vec<Vec<u8>>,
    slab: SessionSlab<Session>,
    listeners: Vec<StdTcpListener>,
    timers: BinaryHeap<Timer>,
    draining: bool,
    drain_deadline: Option<Instant>,
    #[allow(dead_code)] // kept for per-mode logging in follow-ups
    mode: Mode,
    /// Connects that completed inline (UDS always; TCP rarely) and need
    /// their `on_upstream_connected` callback delivered on the next loop
    /// pass — the handler is not reachable from the connect call site.
    inline_connected: Vec<(u32, u16)>,
}

impl WorkerState {
    /// Returns a relay data buffer to the freelist. The list converges to
    /// the high-water mark of concurrent handler invocations — one per
    /// worker, since handlers run synchronously — so this is
    /// allocation-free in steady state; the small bound only guards a
    /// pathological future where buffers accumulate.
    fn return_data_buf(&mut self, buf: Vec<u8>) {
        if self.data_pool.len() < 8 {
            self.data_pool.push(buf);
        }
    }

    fn io_for(&mut self, slot: u32, generation: u16) -> SessionIo<'_> {
        SessionIo {
            worker: self,
            slot,
            generation,
        }
    }

    fn valid(&self, slot: u32, generation: u16) -> bool {
        self.slab.matches(slot, generation)
    }

    // ----- SessionIo surface (called by handlers) ----------------------------

    pub(crate) fn downstream_write(&mut self, slot: u32, generation: u16, bytes: &[u8]) {
        if !self.valid(slot, generation) || bytes.is_empty() {
            return;
        }
        // Direct write requires the full queue to be idle: pending_down
        // may hold OLDER bytes (pool exhaustion defers them), and
        // writing the new batch first would reorder the stream.
        let can_direct = self
            .slab
            .get(slot)
            .is_some_and(|s| !s.write_inflight && s.wq.is_empty() && s.pending_down.is_empty());
        if can_direct {
            if let Some(ws) = self.pool.take() {
                let Some(s) = self.slab.get_mut(slot) else {
                    return;
                };
                let n = bytes.len().min(self.pool.buf_size());
                self.pool.slot_mut(ws)[..n].copy_from_slice(&bytes[..n]);
                if bytes.len() > n {
                    s.pending_down.extend_from_slice(&bytes[n..]);
                }
                s.wq.push_back((ws, n as u32, 0));
                s.write_inflight = true;
                #[cfg(feature = "vane_dbg")]
                eprintln!("[dwrite] direct submit n={n} fd={}", s.downstream.fd());
                let fd = s.downstream.fd();
                let token = Token::new(Op::DownstreamWrite, slot, generation, 0);
                let _ = self.engine.write(token, fd, ws, n, 0);
                return;
            }
        }
        // Queue path (pool exhausted or write already in flight).
        let overflow = self
            .slab
            .get(slot)
            .is_some_and(|s| s.pending_down.len() + bytes.len() > WRITE_PENDING_CAP);
        if overflow {
            self.close_session(slot, generation, "write-queue-overflow");
            return;
        }
        if let Some(s) = self.slab.get_mut(slot) {
            s.pending_down.extend_from_slice(bytes);
        }
    }

    pub(crate) fn upstream_write(&mut self, slot: u32, generation: u16, bytes: &[u8]) {
        if !self.valid(slot, generation) || bytes.is_empty() {
            return;
        }
        // Same queue-jump guard as downstream_write: pending_up may
        // hold older deferred bytes.
        let can_direct = self.slab.get(slot).is_some_and(|s| {
            s.upstream.is_some()
                && !s.upstream_write_inflight
                && s.uwq.is_empty()
                && s.pending_up.is_empty()
        });
        if can_direct {
            if let Some(ws) = self.pool.take() {
                let Some(s) = self.slab.get_mut(slot) else {
                    return;
                };
                let Some(up) = &s.upstream else { return };
                let fd = up.fd();
                let n = bytes.len().min(self.pool.buf_size());
                self.pool.slot_mut(ws)[..n].copy_from_slice(&bytes[..n]);
                if bytes.len() > n {
                    s.pending_up.extend_from_slice(&bytes[n..]);
                }
                s.uwq.push_back((ws, n as u32, 0));
                s.upstream_write_inflight = true;
                let epoch = u16::from(s.upstream_epoch);
                let token = Token::new(Op::UpstreamWrite, slot, generation, epoch);
                let _ = self.engine.write(token, fd, ws, n, 0);
                return;
            }
        }
        let overflow = self
            .slab
            .get(slot)
            .is_some_and(|s| s.pending_up.len() + bytes.len() > WRITE_PENDING_CAP);
        if overflow {
            self.close_session(slot, generation, "write-queue-overflow");
            return;
        }
        if let Some(s) = self.slab.get_mut(slot) {
            s.pending_up.extend_from_slice(bytes);
        }
    }

    pub(crate) fn connect_upstream(
        &mut self,
        slot: u32,
        generation: u16,
        addr: SocketAddr,
    ) -> bool {
        if !self.valid(slot, generation) {
            return false;
        }
        let token = Token::new(Op::Connect, slot, generation, 0);
        match self.engine.connect(token, addr) {
            Ok((fd, poll)) => {
                let Some(s) = self.slab.get_mut(slot) else {
                    return false;
                };
                crate::dbg_trace!("DIAL fd={fd} slot={slot}");
                // A NEW dial: the delivered-guard is per-dial.
                s.upstream_connected_delivered = false;
                s.upstream = Some(StreamFd(fd));
                if poll == crate::engine::Poll::Done(0) {
                    // Inline completion (UDS always; loopback TCP
                    // sometimes): the handler is not reachable from
                    // this call site (a handler callback dialed us), so
                    // the connected delivery — AND WITH IT THE UPSTREAM
                    // READ-ARM — is deferred to the next loop pass.
                    // Arming the read here lets the peer's first bytes
                    // complete as an UpstreamRead CQE that dispatches
                    // BEFORE the connected event (CQEs dispatch before
                    // the deferred queue in the loop): the handler sees
                    // upstream data for a dial it was never told
                    // connected — the h2up session treats it as an h1
                    // response and 502s pre-preface (issue #5).
                    self.inline_connected.push((slot, generation));
                }
                true
            }
            Err(_) => false,
        }
    }

    pub(crate) fn connect_upstream_unix(
        &mut self,
        slot: u32,
        generation: u16,
        path: PathBuf,
    ) -> bool {
        if !self.valid(slot, generation) {
            return false;
        }
        let token = Token::new(Op::Connect, slot, generation, 0);
        match self.engine.connect_unix(token, &path) {
            Ok((fd, poll)) => {
                let Some(s) = self.slab.get_mut(slot) else {
                    return false;
                };
                crate::dbg_trace!("DIAL fd={fd} slot={slot}");
                // A NEW dial: the delivered-guard is per-dial.
                s.upstream_connected_delivered = false;
                s.upstream = Some(StreamFd(fd));
                if poll == crate::engine::Poll::Done(0) {
                    // Inline completion: defer the whole connected
                    // delivery (see connect_upstream — issue #5).
                    self.inline_connected.push((slot, generation));
                }
                true
            }
            Err(_) => false,
        }
    }

    pub(crate) fn start_splice(&mut self, slot: u32, generation: u16) -> bool {
        if !self.valid(slot, generation) {
            return false;
        }
        let Some(s) = self.slab.get_mut(slot) else {
            return false;
        };
        let Some(up) = &s.upstream else { return false };
        let (a, b) = (s.downstream.fd(), up.fd());
        // Splice bypasses the buffer pool. Slots with in-flight reads are
        // KEPT: their CQEs will land after the pump starts and must be
        // forwarded raw (see the splice branch in the read dispatchers) —
        // releasing them now would drop the bytes they hold.
        if !s.read_inflight {
            if let Some(rs) = s.rslot.take() {
                self.pool.release(rs);
            }
        }
        if !s.upstream_read_inflight {
            if let Some(rs) = s.urslot.take() {
                self.pool.release(rs);
            }
        }
        s.splice = true;
        let ta = Token::new(Op::Splice, slot, generation, 1);
        let tb = Token::new(Op::Splice, slot, generation, 2);
        self.engine.splice_pump(ta, a, tb, b).is_ok()
    }

    pub(crate) fn shutdown_downstream_write(&mut self, slot: u32, generation: u16) {
        if !self.valid(slot, generation) {
            return;
        }
        let Some(s) = self.slab.get_mut(slot) else {
            return;
        };
        if s.wq.is_empty() && s.pending_down.is_empty() && !s.write_inflight {
            shutdown_write(s.downstream.fd());
        } else {
            s.fin_queued = true; // flush paths complete it
        }
    }

    pub(crate) fn shutdown_upstream_write(&mut self, slot: u32, generation: u16) {
        if !self.valid(slot, generation) {
            return;
        }
        let Some(s) = self.slab.get_mut(slot) else {
            return;
        };
        if let Some(up) = &s.upstream {
            if s.uwq.is_empty() && s.pending_up.is_empty() && !s.upstream_write_inflight {
                shutdown_write(up.fd());
            }
        }
    }

    /// Closes and drops a session. `reason` documents the call site for
    /// crash triage (compiled out in release... kept as a parameter so the
    /// next debug session can re-enable the trace in one line).
    /// Starts the capped body splice for one HTTP response: moves up
    /// to `max` bytes upstream -> pipe -> downstream entirely in the
    /// kernel, then delivers [`Handler::on_body_spliced`].
    ///
    /// Ordering: any bytes still queued toward the downstream (the
    /// response head, the part of the body that rode the first read)
    /// must reach the socket FIRST — the splice writes the socket
    /// directly and would jump the queue. When the queue is not
    /// drained the request is parked as pending and armed by the
    /// write-completion drain instead. Returns `false` when the fast
    /// path is unavailable — the caller relays through slots as usual.
    #[cfg(feature = "body-splice")]
    pub(crate) fn start_body_splice(&mut self, slot: u32, generation: u16, max: u64) -> bool {
        if !self.valid(slot, generation) || max == 0 {
            return false;
        }
        // The pump is driven entirely by `watch` readiness (POLLIN on
        // the upstream, POLLOUT on the downstream). Per the engine-core
        // contract, completion engines accept `watch` as a silent
        // no-op — arming the pump there leaves it permanently
        // un-triggered while `body_splice_active()` keeps upstream
        // reads parked: the relay stalls after the first buffered
        // read (the 4030-of-65536 shape). Engines without watch
        // completions degrade to the copied relay.
        if !self.engine.watch_supported() {
            return false;
        }
        let Some(s) = self.slab.get_mut(slot) else {
            return false;
        };
        // An in-flight upstream read would double-deliver bytes the
        // splice will also move, and a busy splice is not re-entrant.
        if s.upstream_read_inflight || s.splice || s.body_splice.is_some() {
            return false;
        }
        let queue_busy = !s.wq.is_empty() || !s.pending_down.is_empty() || s.write_inflight;
        if queue_busy {
            // Park until the write queue drains; the drain converts it.
            #[cfg(feature = "vane_dbg")]
            eprintln!("[bsplice] parked pending={max}");
            s.body_splice_pending = Some(max);
            return true;
        }
        #[cfg(feature = "vane_dbg")]
        eprintln!("[bsplice] arm immediate max={max}");
        self.arm_body_splice(slot, generation, max)
    }

    /// Converts a pending body splice into an armed one (queue empty).
    #[cfg(feature = "body-splice")]
    fn arm_body_splice(&mut self, slot: u32, generation: u16, max: u64) -> bool {
        let Some(s) = self.slab.get_mut(slot) else {
            return false;
        };
        let Some(up) = &s.upstream else {
            return false;
        };
        let ufd = up.fd();
        let mut fds = [0 as RawFd; 2];
        // SAFETY: pipe2 with valid out-array; both ends nonblocking +
        // close-on-exec (closed explicitly at completion/teardown).
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if rc != 0 {
            return false;
        }
        s.body_splice = Some(BodySpliceState {
            remaining: max,
            pipe: (fds[0], fds[1]),
            pipe_len: 0,
            moved: 0,
            watching_out: false,
        });
        let up_token = Token::new(Op::BodySpliceIn, slot, generation, 0);
        self.engine
            .watch(ufd, up_token, libc::POLLIN as u32)
            .is_ok()
    }

    /// Tears the body splice down (closes the pipe, drops state).
    /// Idempotent; called from completion, session close, and reset.
    #[cfg(feature = "body-splice")]
    fn teardown_body_splice(&mut self, slot: u32) {
        if let Some(bs) = self.slab.get_mut(slot).and_then(|s| s.body_splice.take()) {
            // SAFETY: the pipe ends are owned by this state and no
            // longer referenced by any engine watch (watches on a
            // closed fd complete with ECANCELED, filtered by the
            // engine).
            unsafe {
                libc::close(bs.pipe.0);
                libc::close(bs.pipe.1);
            }
        }
        self.slab
            .get_mut(slot)
            .map(|s| s.body_splice_pending.take());
    }

    /// The body-splice pump: moves upstream bytes into the pipe, then
    /// drains the pipe into the downstream socket, honouring the byte
    /// cap and backpressure. Called on either readiness event.
    #[cfg(feature = "body-splice")]
    fn pump_body_splice(&mut self, slot: u32, generation: u16, h: &mut dyn Handler) {
        let (ufd, dfd) = {
            let Some(s) = self.slab.get(slot) else {
                return;
            };
            let Some(up) = &s.upstream else {
                return;
            };
            (up.fd(), s.downstream.fd())
        };
        // Ingress: upstream -> pipe, capped by the remaining budget.
        loop {
            let Some(bs) = self.slab.get_mut(slot).and_then(|s| s.body_splice.as_mut()) else {
                return;
            };
            let want = (bs.remaining - bs.pipe_len).min(1 << 16) as usize;
            if want == 0 {
                break;
            }
            // SAFETY: all fds live and nonblocking; null offsets mean
            // current file position (sockets/pipes).
            let n = unsafe {
                libc::splice(
                    ufd,
                    std::ptr::null_mut(),
                    bs.pipe.1,
                    std::ptr::null_mut(),
                    want,
                    libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
                    break;
                }
                // Hard error only: EAGAIN is the pump's normal rhythm,
                // and a print here floods captured stderr under the
                // live e2e path (vane_dbg + response_splice).
                #[cfg(feature = "vane_dbg")]
                eprintln!(
                    "[bsplice] ingress splice errno={err} ({} {n})",
                    io::Error::last_os_error()
                );
                if err == libc::EINTR {
                    continue;
                }
                #[cfg(feature = "body-splice")]
                self.teardown_body_splice(slot);
                self.close_session(slot, generation, "body-splice-in");
                return;
            }
            if n == 0 {
                // Upstream EOF. Bytes still owed means the response is
                // truncated (the head is already on the wire — no 502
                // possible): kill the session so the client sees a
                // short body instead of a silent hang.
                let bs = self
                    .slab
                    .get(slot)
                    .and_then(|s| s.body_splice.as_ref())
                    .map(|b| (b.remaining, b.pipe_len));
                match bs {
                    Some((0, 0)) => { /* exact fit: the drain completes it */ }
                    _ => {
                        self.teardown_body_splice(slot);
                        self.close_session(slot, generation, "body-splice-truncated");
                        return;
                    }
                }
                break;
            }
            let bs = self
                .slab
                .get_mut(slot)
                .and_then(|s| s.body_splice.as_mut())
                .expect("checked");
            bs.pipe_len += u64::try_from(n).unwrap_or(0);
        }

        // Egress: pipe -> downstream, drain fully or park on EAGAIN.
        loop {
            let Some(bs) = self.slab.get_mut(slot).and_then(|s| s.body_splice.as_mut()) else {
                return;
            };
            if bs.pipe_len == 0 {
                break;
            }
            // SAFETY: live nonblocking descriptors; positions null.
            let n = unsafe {
                libc::splice(
                    bs.pipe.0,
                    std::ptr::null_mut(),
                    dfd,
                    std::ptr::null_mut(),
                    bs.pipe_len as usize,
                    libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
                    let need_out = !bs.watching_out;
                    if need_out {
                        bs.watching_out = true;
                        let out_token = Token::new(Op::BodySpliceOut, slot, generation, 0);
                        let _ = self.engine.watch(dfd, out_token, libc::POLLOUT as u32);
                    }
                    return;
                }
                if err == libc::EINTR {
                    continue;
                }
                self.teardown_body_splice(slot);
                self.close_session(slot, generation, "body-splice-out");
                return;
            }
            let bs = self
                .slab
                .get_mut(slot)
                .and_then(|s| s.body_splice.as_mut())
                .expect("checked");
            bs.pipe_len -= u64::try_from(n).unwrap_or(0);
            bs.moved += u64::try_from(n).unwrap_or(0);
            // The budget shrinks as bytes REACH the client (the cap
            // bounds delivered bytes; the ingress budget above already
            // accounts for the pipe in flight via remaining-pipe_len).
            // Without this the completion condition (remaining == 0)
            // can never fire: the splice never finishes, the handler
            // never sees on_body_spliced, and the session leaks.
            bs.remaining = bs.remaining.saturating_sub(u64::try_from(n).unwrap_or(0));
        }

        // Completion: the cap is met and the pipe is empty.
        let done = self
            .slab
            .get(slot)
            .and_then(|s| s.body_splice.as_ref())
            .is_some_and(|bs| bs.remaining == 0 && bs.pipe_len == 0);
        if done {
            self.finish_body_splice(slot, generation, h);
        }
    }

    /// Hands the completed splice back to the handler: bytes are on
    /// the wire, the transaction completes through the normal tail
    /// (access emit, adaptive release, pool park, keep-alive).
    #[cfg(feature = "body-splice")]
    fn finish_body_splice(&mut self, slot: u32, generation: u16, h: &mut dyn Handler) {
        let Some(s) = self.slab.get_mut(slot) else {
            return;
        };
        let dfd = s.downstream.fd();
        // Disarm the watches BEFORE the handler runs: completion may
        // park the upstream (detach it) and the session continues.
        let up_token = Token::new(Op::BodySpliceIn, slot, generation, 0);
        let _ = self.engine.unwatch(dfd, up_token);
        let out_token = Token::new(Op::BodySpliceOut, slot, generation, 0);
        let _ = self.engine.unwatch(dfd, out_token);
        let moved = s.body_splice.as_ref().map_or(0, |bs| bs.moved);
        if let Some(bs) = s.body_splice.take() {
            // SAFETY: owned pipe ends; watches cancelled above.
            unsafe {
                libc::close(bs.pipe.0);
                libc::close(bs.pipe.1);
            }
        }
        let mut io = self.io_for(slot, generation);
        h.on_body_spliced(&mut io, moved);
    }

    pub(crate) fn close_session(&mut self, slot: u32, generation: u16, reason: &str) {
        // vane-core stays dependency-light: no tracing here.
        #[cfg(feature = "vane_dbg")]
        eprintln!(
            "[close] slot={slot} gen={generation} valid={} reason={reason}",
            self.valid(slot, generation)
        );
        let _ = reason;
        if !self.valid(slot, generation) {
            return;
        }
        #[cfg(feature = "body-splice")]
        self.teardown_body_splice(slot);
        let Some(s) = self.slab.remove(slot) else {
            return;
        }; // generation bumps inside
        if let Some(rs) = s.rslot {
            self.pool.release(rs);
        }
        for (ws, _, _) in s.wq {
            self.pool.release(ws);
        }
        if let Some(rs) = s.urslot {
            self.pool.release(rs);
        }
        for (ws, _, _) in s.uwq {
            self.pool.release(ws);
        }
        // Shut both sockets down BEFORE closing: an io_uring op still
        // submitted on a socket (a keep-alive downstream read, an
        // upstream read awaiting the peer) holds a kernel reference to
        // the struct file, so close(2) alone frees the fd NUMBER but
        // not the socket — no FIN, and the op blocks forever waiting
        // for data that will never come. shutdown(2) forces every
        // in-flight op to complete/cancel immediately; queued send-
        // buffer data still delivers, then the FIN goes out.
        // SAFETY: shutdown on live, owned, connected descriptors.
        unsafe {
            libc::shutdown(s.downstream.fd(), libc::SHUT_RDWR);
        }
        if let Some(up) = &s.upstream {
            // SAFETY: same — live owned connected descriptor.
            unsafe {
                libc::shutdown(up.fd(), libc::SHUT_RDWR);
            }
        }
        // Drain unread downstream bytes before close: closing a socket
        // with pending receive data sends RST, which wipes any frames
        // we just wrote (e.g. GOAWAY/RST_STREAM error responses) before
        // the peer reads them.
        let dfd = s.downstream.fd();
        let mut scratch = [0u8; 4096];
        loop {
            // SAFETY: dfd is an open, owned nonblocking socket; the
            // buffer is stack-allocated and sized for the read.
            let n = unsafe { libc::read(dfd, scratch.as_mut_ptr().cast(), scratch.len()) };
            if n <= 0 {
                break;
            }
        }
        self.engine.remove(s.downstream.fd());
        if let Some(up) = &s.upstream {
            self.engine.remove(up.fd());
        }
        // StreamFd Drop closes the descriptors.
    }

    pub(crate) fn set_deadline(
        &mut self,
        slot: u32,
        generation: u16,
        at: Option<Instant>,
        reason: crate::handler::DeadlineReason,
    ) {
        if !self.valid(slot, generation) {
            return;
        }
        let Some(s) = self.slab.get_mut(slot) else {
            return;
        };
        s.deadline = at;
        if let Some(at) = at {
            self.timers.push(Timer {
                at,
                slot,
                generation,
                reason_aux: reason.aux(),
            });
        }
    }

    pub(crate) fn peer_of(&self, slot: u32, generation: u16) -> Option<SocketAddr> {
        if self.valid(slot, generation) {
            self.slab.get(slot).map(|s| s.peer)
        } else {
            None
        }
    }

    pub(crate) fn has_upstream(&self, slot: u32, generation: u16) -> bool {
        self.valid(slot, generation) && self.slab.get(slot).is_some_and(|s| s.upstream.is_some())
    }

    /// Discards a dead upstream: removes it from the engine, closes the fd,
    /// releases its slots, and bumps the epoch so stale CQEs are dropped.
    pub(crate) fn discard_upstream(&mut self, slot: u32, generation: u16) {
        if !self.valid(slot, generation) {
            return;
        }
        let Some(s) = self.slab.get_mut(slot) else {
            return;
        };
        let Some(old) = s.upstream.take() else { return };
        let fd = old.fd();
        // StreamFd Drop closes it — ownership is simply dropped.
        drop(old);
        self.engine.remove(fd);
        if let Some(rs) = s.urslot.take() {
            self.pool.release(rs);
        }
        for (ws, _, _) in s.uwq.drain(..) {
            self.pool.release(ws);
        }
        s.pending_up.clear();
        s.upstream_read_inflight = false;
        s.upstream_write_inflight = false;
        s.upstream_eof = false;
        s.request_sent = false;
        s.upstream_epoch = s.upstream_epoch.wrapping_add(1);
    }

    /// Detaches the upstream fd (no close) for connection pooling.
    pub(crate) fn detach_upstream(&mut self, slot: u32, generation: u16) -> Option<RawFd> {
        if !self.valid(slot, generation) {
            return None;
        }
        let fd = {
            let s = self.slab.get_mut(slot)?;
            let owned = s.upstream.take()?;
            let fd = owned.fd();
            // Ownership transfers to the caller (pool) — forget the guard
            // so Drop does not close the descriptor.
            std::mem::forget(owned);

            fd
        };
        // Stop tracking it in the engine and return every slot it holds.
        self.engine.remove(fd);
        if let Some(s) = self.slab.get_mut(slot) {
            if let Some(rs) = s.urslot.take() {
                self.pool.release(rs);
            }
            s.upstream_read_inflight = false;
            for (ws, _, _) in s.uwq.drain(..) {
                self.pool.release(ws);
            }
            s.pending_up.clear();
            s.upstream_write_inflight = false;
            s.upstream_eof = false;
            s.request_sent = false;
        }
        Some(fd)
    }

    /// Attaches a pooled fd as this session's upstream and arms its read.
    pub(crate) fn attach_upstream(&mut self, slot: u32, generation: u16, fd: RawFd) -> bool {
        if !self.valid(slot, generation) {
            return false;
        }
        let token = Token::new(Op::UpstreamRead, slot, generation, 0);
        if self.engine.add_stream(fd, token).is_err() {
            return false;
        }
        let Some(s) = self.slab.get_mut(slot) else {
            return false;
        };
        crate::dbg_trace!("DIAL fd={fd} slot={slot}");
        // Attach is a NEW upstream and the caller drives
        // `on_upstream_connected` synchronously right after this returns
        // (pooled conn is already connected), so the delivery has
        // happened: the connected guard stays satisfied for later
        // re-arms of the upstream read.
        s.upstream_connected_delivered = true;
        s.upstream = Some(StreamFd(fd));
        if s.urslot.is_none() {
            if let Some(uslot) = self.pool.take() {
                let epoch = u16::from(s.upstream_epoch);
                s.urslot = Some(uslot);
                s.upstream_read_inflight = true;
                let token = Token::new(Op::UpstreamRead, slot, generation, epoch);
                let _ = self.engine.read(token, fd, uslot);
            }
        }
        true
    }

    /// Raw upstream descriptor (diagnostics).
    pub(crate) fn upstream_fd(&self, slot: u32, generation: u16) -> Option<RawFd> {
        if self.valid(slot, generation) {
            self.slab
                .get(slot)
                .and_then(|s| s.upstream.as_ref())
                .map(StreamFd::fd)
        } else {
            None
        }
    }

    /// Request-head-written flag (failover guard).
    pub(crate) fn request_sent(&self, slot: u32, generation: u16) -> bool {
        self.valid(slot, generation) && self.slab.get(slot).is_some_and(|s| s.request_sent)
    }

    pub(crate) fn mark_request_sent(&mut self, slot: u32, generation: u16) {
        if !self.valid(slot, generation) {
            return;
        }
        if let Some(s) = self.slab.get_mut(slot) {
            s.request_sent = true;
        }
    }

    // ----- internal event handling (called with the handler split out) -------

    /// Delivers the upstream-connected transition: arms the upstream
    /// read and returns whether THIS call performed the delivery.
    ///
    /// SAFETY (event ordering, issue #5): this must be the only place a
    /// read is armed on a fresh dial, and every caller must invoke the
    /// handler's `on_upstream_connected` iff this returns true. Arming
    /// before delivery (or delivering twice) lets upstream CQEs reach
    /// the handler around the connected event, where the h2up session
    /// misreads the peer's h2 preface bytes as an h1 response.
    fn do_upstream_connected(&mut self, slot: u32, generation: u16) -> bool {
        {
            let Some(s) = self.slab.get_mut(slot) else {
                return false;
            };
            // Idempotence gate: a connect can complete inline AND post
            // its CQE (io_uring), and the inline path also queues a
            // deferred delivery. Without this gate the callback runs up
            // to three times, and the repeated
            // `s.upstream = Some(StreamFd(fd))` closes the live dial
            // socket out from under the session.
            if s.upstream_connected_delivered {
                return false;
            }
            s.upstream_connected_delivered = true;
            if s.urslot.is_none() && !s.splice {
                if let Some(uslot) = self.pool.take() {
                    let epoch = u16::from(s.upstream_epoch);
                    let fd = s.upstream.as_ref().map_or(-1, StreamFd::fd);
                    s.urslot = Some(uslot);
                    s.upstream_read_inflight = true;
                    let token = Token::new(Op::UpstreamRead, slot, generation, epoch);
                    let _ = self.engine.read(token, fd, uslot);
                }
            }
        }
        // Bytes buffered before the dial completed (early client data):
        // kick the write queue now that the upstream exists, or they
        // would sit until the next write-completion event (which may
        // never come — nothing was in flight).
        let needs_kick = self
            .slab
            .get(slot)
            .is_some_and(|s| !s.pending_up.is_empty() && !s.upstream_write_inflight);
        if needs_kick {
            self.kick_pending_upstream(slot, generation);
        }
        true
    }

    fn arm_downstream_read(&mut self, slot: u32, generation: u16) {
        // NOTE: no upstream-write backpressure pause here. Skipping the
        // read while paused loses epoll ET edges (a readable event
        // consumed with no parked read op is gone forever), which
        // deadlocks streaming responses. Upstream buffering is already
        // bounded by WRITE_PENDING_CAP at write_upstream time.
        let Some(s) = self.slab.get_mut(slot) else {
            return;
        };
        #[cfg(feature = "body-splice")]
        let splice_busy = s.body_splice_active();
        #[cfg(not(feature = "body-splice"))]
        let splice_busy = false;
        if s.read_inflight || s.splice || splice_busy {
            crate::dbg_trace!(
                "ARMDbg skip slot={slot} inflight={} splice={}",
                s.read_inflight,
                s.splice
            );
            return;
        }
        if s.rslot.is_none() {
            let Some(rs) = self.pool.take() else {
                crate::dbg_trace!("ARMDbg pool-exhausted slot={slot}");
                return;
            }; // backpressure
            s.rslot = Some(rs);
        }
        let Some(rs) = s.rslot else { return };
        s.read_inflight = true;
        let fd = s.downstream.fd();
        let token = Token::new(Op::DownstreamRead, slot, generation, 0);
        let _ = self.engine.read(token, fd, rs);
    }

    fn arm_upstream_read(&mut self, slot: u32, generation: u16) {
        let Some(s) = self.slab.get_mut(slot) else {
            return;
        };
        // The handler may have detached (parked) or discarded the upstream
        // during its callback — there is nothing to read anymore. Re-arming
        // here would submit a read on fd -1 / a closed descriptor whose
        // EBADF completion then kills the idle keep-alive session.
        if s.upstream.is_none() {
            return;
        }
        // Event ordering (issue #5): the upstream read is armed only
        // once the connected delivery has run. A fresh dial whose
        // connect is still pending can drain the downstream write queue
        // (continue_downstream_write), and arming here would let the
        // peer's first bytes — h2 servers send SETTINGS on accept —
        // complete and dispatch as UpstreamRead before the Connect CQE
        // delivers on_upstream_connected. The h2up session then reads
        // the SETTINGS frame as an h1 response and 502s.
        if !s.upstream_connected_delivered {
            return;
        }
        // Read throttling: pause while the client-bound write queue is
        // backed up (resumed from the downstream write-completion path).
        if s.pending_down.len() > 2 * self.pool.buf_size() {
            return;
        }
        #[cfg(feature = "body-splice")]
        let splice_busy = s.body_splice_active();
        #[cfg(not(feature = "body-splice"))]
        let splice_busy = false;
        if s.upstream_read_inflight || s.splice || splice_busy {
            return;
        }
        if s.urslot.is_none() {
            let Some(rs) = self.pool.take() else { return };
            s.urslot = Some(rs);
        }
        let Some(rs) = s.urslot else { return };
        s.upstream_read_inflight = true;
        let epoch = u16::from(s.upstream_epoch);
        let fd = s.upstream.as_ref().map_or(-1, StreamFd::fd);
        let token = Token::new(Op::UpstreamRead, slot, generation, epoch);
        let _ = self.engine.read(token, fd, rs);
    }

    fn continue_downstream_write(
        &mut self,
        slot: u32,
        generation: u16,
        wrote: u32,
        h: &mut dyn Handler,
    ) {
        // Partial write completion: the kernel accepted fewer bytes
        // than the queued slot holds (slow reader, full send buffer).
        // The slot is still owned by the queue — resubmit the
        // remainder instead of releasing it; popping on any Ok(n>0)
        // silently drops `len - off - wrote` bytes (truncated bodies
        // under backpressure). A zero-byte completion resubmits
        // unchanged: for a socket write of nonzero length it carries
        // no progress and no error, and the session deadline bounds a
        // pathological repeat.
        let resub = {
            let Some(s) = self.slab.get_mut(slot) else {
                return;
            };
            match s.wq.front_mut() {
                Some((ws, len, off)) if wrote < *len - *off => {
                    *off += wrote;
                    Some((*ws, *len, *off))
                }
                _ => None,
            }
        };
        if let Some((ws, len, off)) = resub {
            let Some(s) = self.slab.get_mut(slot) else {
                return;
            };
            let fd = s.downstream.fd();
            let token = Token::new(Op::DownstreamWrite, slot, generation, 0);
            let _ = self.engine.write(token, fd, ws, len as usize, off as usize);
            return; // slot stays queued; write_inflight stays set
        }
        let next = {
            let Some(s) = self.slab.get_mut(slot) else {
                return;
            };
            if let Some((ws, _, _)) = s.wq.front() {
                let ws = *ws;
                s.wq.pop_front();
                self.pool.release(ws);
            }
            if let Some(&(ws, len, off)) = s.wq.front() {
                s.write_inflight = true;
                Some((ws, len, off))
            } else if !s.pending_down.is_empty() {
                let Some(ws) = self.pool.take() else {
                    s.write_inflight = false;
                    return;
                };
                let n = s.pending_down.len().min(self.pool.buf_size());
                self.pool.slot_mut(ws)[..n].copy_from_slice(&s.pending_down[..n]);
                s.pending_down.drain(..n);
                s.wq.push_back((ws, n as u32, 0));
                s.write_inflight = true;
                Some((ws, n as u32, 0))
            } else {
                s.write_inflight = false;
                None
            }
        };
        if let Some((ws, len, off)) = next {
            let Some(s) = self.slab.get_mut(slot) else {
                return;
            };
            let fd = s.downstream.fd();
            let token = Token::new(Op::DownstreamWrite, slot, generation, 0);
            let _ = self.engine.write(token, fd, ws, len as usize, off as usize);
        } else {
            // A parked body splice arms here: the queue the splice
            // would have jumped is now empty, so the kernel-side copy
            // starts at the right socket position. Without this the
            // parked splice is never converted and the client starves.
            // (Feature-gated in vane-kernel; see the body-splice
            // feature docs.)
            #[cfg(feature = "body-splice")]
            {
                let pending = self.slab.get(slot).and_then(|s| s.body_splice_pending);
                if let Some(max) = pending {
                    self.slab
                        .get_mut(slot)
                        .map(|s| s.body_splice_pending.take());
                    if !self.arm_body_splice(slot, generation, max) {
                        // Arm failure here cannot fall back (the handler
                        // already returned "splicing"): the only safe
                        // state is a closed session.
                        self.teardown_body_splice(slot);
                        self.close_session(slot, generation, "body-splice-arm");
                        return;
                    }
                }
            }
            // Queue fully flushed: complete a deferred FIN.
            let fin = {
                let Some(s) = self.slab.get_mut(slot) else {
                    return;
                };
                if s.fin_queued {
                    s.fin_queued = false;
                    shutdown_write(s.downstream.fd());
                    true
                } else {
                    false
                }
            };
            if !fin {
                let mut io = self.io_for(slot, generation);
                h.on_downstream_flushed(&mut io);
            }
        }
        // Queue drained: resume client reads paused by backpressure.
        let drained = self
            .slab
            .get(slot)
            .is_some_and(|s| s.pending_up.len() <= 2 * self.pool.buf_size());
        if drained {
            self.arm_downstream_read(slot, generation);
        }
        // Same for UPSTREAM reads: `arm_upstream_read` throttles itself
        // while the client-bound queue is backed up, so it has to be
        // re-armed here once that queue drains. Without this the throttle
        // is a one-way door — a response larger than the queue (the
        // throttle threshold is only 2 buffer sizes) pauses upstream
        // reads permanently and the transaction deadlocks: the client
        // waits for the rest of the body while vane waits for upstream
        // bytes it will never read again.
        let downstream_ready = self
            .slab
            .get(slot)
            .is_some_and(|s| s.pending_down.len() <= 2 * self.pool.buf_size());
        if downstream_ready {
            self.arm_upstream_read(slot, generation);
        }
    }

    /// Kicks pending_up bytes into the upstream write queue (used after
    /// a dial completes with buffered early data). Public within the
    /// worker for `do_upstream_connected`.
    fn kick_pending_upstream(&mut self, slot: u32, generation: u16) {
        let next = {
            let Some(s) = self.slab.get_mut(slot) else {
                return;
            };
            if s.uwq.front().is_some() || s.pending_up.is_empty() || s.upstream_write_inflight {
                return;
            }
            let Some(ws) = self.pool.take() else {
                return; // backpressure: flushed on the next completion
            };
            let n = s.pending_up.len().min(self.pool.buf_size());
            self.pool.slot_mut(ws)[..n].copy_from_slice(&s.pending_up[..n]);
            s.pending_up.drain(..n);
            s.uwq.push_back((ws, n as u32, 0));
            s.upstream_write_inflight = true;
            Some((ws, n as u32, 0))
        };
        if let Some((ws, len, off)) = next {
            let Some(s) = self.slab.get_mut(slot) else {
                return;
            };
            let Some(up) = &s.upstream else { return };
            let fd = up.fd();
            let epoch = u16::from(s.upstream_epoch);
            let token = Token::new(Op::UpstreamWrite, slot, generation, epoch);
            let _ = self.engine.write(token, fd, ws, len as usize, off as usize);
        }
    }

    fn continue_upstream_write(
        &mut self,
        slot: u32,
        generation: u16,
        wrote: u32,
        h: &mut dyn Handler,
    ) {
        // Mirror of the downstream partial-write resubmission: an
        // Ok(n) with n < the queued slot's remaining bytes keeps the
        // slot queued and resubmits the tail instead of dropping it.
        let resub = {
            let Some(s) = self.slab.get_mut(slot) else {
                return;
            };
            match s.uwq.front_mut() {
                Some((ws, len, off)) if wrote < *len - *off => {
                    *off += wrote;
                    Some((*ws, *len, *off))
                }
                _ => None,
            }
        };
        if let Some((ws, len, off)) = resub {
            let Some(s) = self.slab.get_mut(slot) else {
                return;
            };
            let Some(up) = &s.upstream else {
                return;
            };
            let fd = up.fd();
            let epoch = u16::from(s.upstream_epoch);
            let token = Token::new(Op::UpstreamWrite, slot, generation, epoch);
            let _ = self.engine.write(token, fd, ws, len as usize, off as usize);
            return; // slot stays queued; upstream_write_inflight stays set
        }
        let next = {
            let Some(s) = self.slab.get_mut(slot) else {
                return;
            };
            if let Some((ws, _, _)) = s.uwq.front() {
                let ws = *ws;
                s.uwq.pop_front();
                self.pool.release(ws);
            }
            if let Some(&(ws, len, off)) = s.uwq.front() {
                s.upstream_write_inflight = true;
                Some((ws, len, off))
            } else if !s.pending_up.is_empty() {
                let Some(ws) = self.pool.take() else {
                    s.upstream_write_inflight = false;
                    return;
                };
                let n = s.pending_up.len().min(self.pool.buf_size());
                self.pool.slot_mut(ws)[..n].copy_from_slice(&s.pending_up[..n]);
                s.pending_up.drain(..n);
                s.uwq.push_back((ws, n as u32, 0));
                s.upstream_write_inflight = true;
                Some((ws, n as u32, 0))
            } else {
                s.upstream_write_inflight = false;
                None
            }
        };
        if let Some((ws, len, off)) = next {
            let Some(s) = self.slab.get_mut(slot) else {
                return;
            };
            let Some(up) = &s.upstream else { return };
            let fd = up.fd();
            let epoch = u16::from(s.upstream_epoch);
            let token = Token::new(Op::UpstreamWrite, slot, generation, epoch);
            let _ = self.engine.write(token, fd, ws, len as usize, off as usize);
        } else {
            // Queue fully drained: resume client reads that were paused
            // by the pending_up backpressure (arm_downstream_read's
            // pause condition). Without this the pause never lifts —
            // the client's socket goes unread and the connection
            // deadlocks once its send window exhausts.
            self.arm_downstream_read(slot, generation);
            let mut io = self.io_for(slot, generation);
            h.on_upstream_flushed(&mut io);
        }
    }

    fn maybe_finish(&mut self, slot: u32, generation: u16) {
        let done = self.slab.get(slot).is_some_and(|s| {
            s.downstream_eof
                // A session whose upstream half never existed (client
                // connected + dropped before any dial) must close too —
                // otherwise it leaks its fd and its mio registration,
                // and the REUSED fd number later collides with the
                // stale registration (dial failures, hung sessions).
                && (s.upstream_eof || s.upstream.is_none())
                && s.wq.is_empty()
                && s.pending_down.is_empty()
                && s.uwq.is_empty()
                && s.pending_up.is_empty()
                && !s.write_inflight
                && !s.upstream_write_inflight
        });
        if done {
            self.close_session(slot, generation, "both-eof-flushed");
        }
    }

    fn dispatch_cqe(&mut self, cqe: crate::engine::Cqe, h: &mut dyn Handler) {
        let (slot, generation) = (cqe.token.slot(), cqe.token.generation());
        if !self.valid(slot, generation) {
            return; // stale token for a closed/reused session
        }
        match cqe.token.op() {
            Op::Accept => {}
            Op::Connect => match cqe.result {
                Ok(_) => {
                    // Gate the handler on the delivery: an inline
                    // (submission-time Done) connect ALSO posts its CQE
                    // on some backends — the callback must run once.
                    if self.do_upstream_connected(slot, generation) {
                        let mut io = self.io_for(slot, generation);
                        h.on_upstream_connected(&mut io);
                    }
                }
                Err(e) => {
                    let mut io = self.io_for(slot, generation);
                    h.on_upstream_error(&mut io, e);
                }
            },
            Op::DownstreamRead => {
                {
                    let Some(s) = self.slab.get_mut(slot) else {
                        crate::dbg_trace!("slot gone mid-completion");
                        return;
                    };
                    s.read_inflight = false;
                    // Splice takeover: forward the in-flight bytes raw to
                    // the upstream (the kernel pump handles everything
                    // after) and do not re-arm.
                    let res = match &cqe.result {
                        Ok(n) => Ok(*n),
                        Err(e) => Err(io::Error::from_raw_os_error(e.raw_os_error().unwrap_or(0))),
                    };
                    if s.splice {
                        self.splice_forward_inflight(slot, generation, true, res);
                        return;
                    }
                }
                match cqe.result {
                    Ok(n) if n > 0 => {
                        let data = {
                            let Some(s) = self.slab.get_mut(slot) else {
                                return;
                            };
                            let Some(rs) = s.rslot.take() else { return };
                            // Destructure so `pool` and `data_pool` are
                            // disjoint field borrows: one copy, straight
                            // into a freelist buffer — no per-event
                            // allocation (`s`'s borrow ended above).
                            let WorkerState {
                                pool, data_pool, ..
                            } = self;
                            let mut buf = data_pool
                                .pop()
                                .unwrap_or_else(|| Vec::with_capacity(n as usize));
                            buf.clear();
                            buf.extend_from_slice(&pool.slot(rs)[..n as usize]);
                            pool.release(rs);
                            buf
                        };
                        let mut io = self.io_for(slot, generation);
                        h.on_downstream_data(&mut io, &data);
                        self.return_data_buf(data);
                        self.arm_downstream_read(slot, generation);
                    }
                    Ok(0) => {
                        let Some(s) = self.slab.get_mut(slot) else {
                            return;
                        };
                        if let Some(rs) = s.rslot.take() {
                            self.pool.release(rs);
                        }
                        s.downstream_eof = true;
                        let mut io = self.io_for(slot, generation);
                        h.on_downstream_eof(&mut io);
                        self.maybe_finish(slot, generation);
                    }
                    Ok(_) => {}
                    Err(e) => {
                        let mut io = self.io_for(slot, generation);
                        h.on_downstream_error(&mut io, e);
                    }
                }
            }
            Op::DownstreamWrite => match cqe.result {
                Ok(n) => self.continue_downstream_write(slot, generation, n, h),
                Err(e) => {
                    let mut io = self.io_for(slot, generation);
                    h.on_downstream_error(&mut io, e);
                }
            },
            Op::UpstreamRead | Op::UpstreamWrite => {
                // Stale completions for a discarded upstream fd (failover
                // replaced it) must not touch the session: the epoch rides
                // the token aux and must match.
                let epoch = u8::try_from(cqe.token.aux()).unwrap_or(u8::MAX);
                let epoch_ok = self
                    .slab
                    .get(slot)
                    .is_some_and(|s| s.upstream_epoch == epoch);
                if !epoch_ok {
                    return;
                }
                match cqe.token.op() {
                    Op::UpstreamRead => self.dispatch_upstream_read(cqe, slot, generation, h),
                    _ => self.dispatch_upstream_write(cqe, slot, generation, h),
                }
            }
            #[cfg(feature = "body-splice")]
            Op::BodySpliceIn | Op::BodySpliceOut => {
                #[cfg(feature = "vane_dbg")]
                eprintln!("[bsplice] CQE");
                self.pump_body_splice(slot, generation, h);
            }
            #[cfg(feature = "body-splice")]
            Op::BodySpliceCancel => {}
            #[cfg(not(feature = "body-splice"))]
            Op::BodySpliceIn | Op::BodySpliceOut | Op::BodySpliceCancel => {}
            Op::Splice => match cqe.result {
                Ok(0) => {
                    let aux = cqe.token.aux();
                    let Some(s) = self.slab.get_mut(slot) else {
                        return;
                    };
                    if aux == 1 {
                        if let Some(up) = &s.upstream {
                            shutdown_write(up.fd());
                        }
                        s.downstream_eof = true;
                    } else {
                        shutdown_write(s.downstream.fd());
                        s.upstream_eof = true;
                    }
                    self.maybe_finish(slot, generation);
                }
                Ok(_) => { /* bytes moved; multishot readiness continues */ }
                Err(_) => self.close_session(slot, generation, "splice-err"),
            },
        }
    }

    /// Forwards the bytes held by an in-flight read slot to the opposite
    /// side after splice takeover. `from_downstream` selects direction.
    /// `result` is the read CQE: Ok(n) forwards, Ok(0) half-closes,
    /// Err kills the session. The slot rides the write queue so it is
    /// released on write completion (zero copy).
    fn splice_forward_inflight(
        &mut self,
        slot: u32,
        generation: u16,
        from_downstream: bool,
        result: io::Result<u32>,
    ) {
        let held = if from_downstream {
            self.slab.get_mut(slot).and_then(|s| s.rslot.take())
        } else {
            self.slab.get_mut(slot).and_then(|s| s.urslot.take())
        };
        let Some(rs) = held else { return }; // no in-flight slot: pump owns it
        let Some(s) = self.slab.get_mut(slot) else {
            return;
        };
        match result {
            Ok(n) if n > 0 => {
                // Queue the held slot toward the opposite fd (zero copy).
                if from_downstream {
                    let Some(up) = &s.upstream else {
                        self.pool.release(rs);
                        return;
                    };
                    let fd = up.fd();
                    s.uwq.push_back((rs, n, 0));
                    s.upstream_write_inflight = true;
                    let epoch = u16::from(s.upstream_epoch);
                    let token = Token::new(Op::UpstreamWrite, slot, generation, epoch);
                    let _ = self.engine.write(token, fd, rs, n as usize, 0);
                } else {
                    let fd = s.downstream.fd();
                    s.wq.push_back((rs, n, 0));
                    s.write_inflight = true;
                    let token = Token::new(Op::DownstreamWrite, slot, generation, 0);
                    let _ = self.engine.write(token, fd, rs, n as usize, 0);
                }
            }
            // Only Ok(0) reaches here (n > 0 matched above): EOF —
            // half-close the opposite write side.
            Ok(_) => {
                if from_downstream {
                    if let Some(up) = &s.upstream {
                        shutdown_write(up.fd());
                    }
                    s.downstream_eof = true;
                } else {
                    shutdown_write(s.downstream.fd());
                    s.upstream_eof = true;
                }
                self.pool.release(rs);
                self.maybe_finish(slot, generation);
            }
            Err(_) => {
                self.pool.release(rs);
                self.close_session(slot, generation, "splice-forward-err");
            }
        }
    }

    fn dispatch_upstream_read(
        &mut self,
        cqe: crate::engine::Cqe,
        slot: u32,
        generation: u16,
        h: &mut dyn Handler,
    ) {
        {
            let Some(s) = self.slab.get_mut(slot) else {
                return;
            };
            s.upstream_read_inflight = false;
            // Splice takeover: forward in-flight bytes raw to the client.
            let res = match &cqe.result {
                Ok(n) => Ok(*n),
                Err(e) => Err(io::Error::from_raw_os_error(e.raw_os_error().unwrap_or(0))),
            };
            if s.splice {
                self.splice_forward_inflight(slot, generation, false, res);
                return;
            }
        }
        match cqe.result {
            Ok(n) if n > 0 => {
                let data = {
                    let Some(s) = self.slab.get_mut(slot) else {
                        return;
                    };
                    let Some(rs) = s.urslot.take() else { return };
                    // Same destructure as the downstream site.
                    let WorkerState {
                        pool, data_pool, ..
                    } = self;
                    let mut buf = data_pool
                        .pop()
                        .unwrap_or_else(|| Vec::with_capacity(n as usize));
                    buf.clear();
                    buf.extend_from_slice(&pool.slot(rs)[..n as usize]);
                    pool.release(rs);
                    buf
                };
                let mut io = self.io_for(slot, generation);
                h.on_upstream_data(&mut io, &data);
                self.return_data_buf(data);
                self.arm_upstream_read(slot, generation);
            }
            Ok(0) => {
                let Some(s) = self.slab.get_mut(slot) else {
                    return;
                };
                if let Some(rs) = s.urslot.take() {
                    self.pool.release(rs);
                }
                s.upstream_eof = true;
                let mut io = self.io_for(slot, generation);
                h.on_upstream_eof(&mut io);
                self.maybe_finish(slot, generation);
            }
            Ok(_) => {}
            Err(e) => {
                let mut io = self.io_for(slot, generation);
                h.on_upstream_error(&mut io, e);
            }
        }
    }

    fn dispatch_upstream_write(
        &mut self,
        cqe: crate::engine::Cqe,
        slot: u32,
        generation: u16,
        h: &mut dyn Handler,
    ) {
        match cqe.result {
            Ok(n) => self.continue_upstream_write(slot, generation, n, h),
            Err(e) => {
                let mut io = self.io_for(slot, generation);
                h.on_upstream_error(&mut io, e);
            }
        }
    }

    fn run_timers(&mut self, now: Instant, h: &mut dyn Handler) {
        while self.timers.peek().is_some() {
            if self.timers.peek().is_some_and(|t| t.at > now) {
                break;
            }
            #[allow(clippy::expect_used, reason = "peeked non-empty above")]
            let t = self.timers.pop().expect("peeked non-empty");
            if self.valid(t.slot, t.generation) {
                let Some(s) = self.slab.get(t.slot) else {
                    continue;
                };
                let Some(deadline) = s.deadline else { continue };
                if deadline > t.at {
                    continue; // superseded
                }
                let reason = crate::handler::DeadlineReason::from_aux(t.reason_aux);
                let mut io = self.io_for(t.slot, t.generation);
                h.on_deadline(&mut io, reason);
            }
        }
    }

    fn next_timeout(&self) -> Option<Duration> {
        if let Some(t) = self.timers.peek() {
            return Some(t.at.saturating_duration_since(Instant::now()));
        }
        if self.draining {
            Some(Duration::from_millis(5))
        } else {
            Some(Duration::from_millis(50))
        }
    }

    fn drain_finished(&mut self) -> bool {
        if !self.draining {
            return false;
        }
        if self.slab.live().is_empty() {
            return true;
        }
        if let Some(deadline) = self.drain_deadline {
            if Instant::now() >= deadline {
                for (slot, generation) in self.slab.live() {
                    self.close_session(slot, generation, "generic");
                }
                return true;
            }
        }
        false
    }

    fn apply_cmd(&mut self, cmd: WorkerCmd, h: &mut dyn Handler) {
        match cmd {
            WorkerCmd::Shutdown { deadline_ms } => {
                self.draining = true;
                self.drain_deadline = Some(Instant::now() + Duration::from_millis(deadline_ms));
                for (slot, generation) in self.slab.live() {
                    let mut io = self.io_for(slot, generation);
                    h.on_shutdown_hint(&mut io);
                }
            }
        }
    }

    fn accept_pending(&mut self, lidx: usize, h: &mut dyn Handler) {
        let Some(l) = self.listeners.get(lidx) else {
            return;
        };
        let lfd = l.as_raw_fd();
        let ltoken = Token::accept(lidx as u16);
        // Drain the current backlog; `Err`/`None` ends the round.
        #[allow(clippy::while_let_loop)]
        while let Ok(Some((fd, peer))) = self.engine.accept(lfd, ltoken) {
            self.accept_connection(fd, peer, h);
        }
    }

    fn accept_connection(&mut self, fd: i32, peer: SocketAddr, h: &mut dyn Handler) {
        crate::dbg_trace!("ACCEPT fd={fd} peer={peer}");
        let _ = set_nodelay(fd);
        self.ctx.connections.inc(&self.ctx.registry);
        if self.draining || self.slab.live().len() >= self.ctx.config.max_sessions {
            // Overload / drain: refuse.
            // SAFETY: owned, unregistered descriptor.
            unsafe { libc::close(fd) };
            return;
        }
        struct FdGuard(i32);
        impl Drop for FdGuard {
            fn drop(&mut self) {
                // SAFETY: single close of an owned descriptor.
                unsafe { libc::close(self.0) };
            }
        }
        let guard = FdGuard(fd);
        let session = Session {
            #[cfg(feature = "body-splice")]
            body_splice: None,
            #[cfg(feature = "body-splice")]
            body_splice_pending: None,
            downstream: StreamFd(-1),
            peer,
            upstream: None,
            rslot: None,
            wq: Default::default(),
            urslot: None,
            uwq: Default::default(),
            pending_down: Vec::new(),
            pending_up: Vec::new(),
            read_inflight: false,
            upstream_read_inflight: false,
            write_inflight: false,
            upstream_write_inflight: false,
            connect_inflight: false,
            upstream_epoch: 0,
            request_sent: false,
            upstream_connected_delivered: false,
            downstream_eof: false,
            upstream_eof: false,
            fin_queued: false,
            splice: false,
            deadline: None,
        };
        let Ok((slot, generation)) = self.slab.insert(session) else {
            return; // guard closes fd
        };
        {
            let Some(s) = self.slab.get_mut(slot) else {
                return;
            };
            s.downstream = StreamFd(fd);
        }
        std::mem::forget(guard); // ownership moved into the session
        let token = Token::new(Op::DownstreamRead, slot, generation, 0);
        if self.engine.add_stream(fd, token).is_err() {
            self.close_session(slot, generation, "add-stream-failed");
            return;
        }
        {
            let mut io = self.io_for(slot, generation);
            h.on_connected(&mut io);
        }
        self.arm_downstream_read(slot, generation);
    }
}

/// Worker thread entry — owns transport state and the handler, drives the
/// loop until drain completes.
struct WorkerInner {
    state: WorkerState,
    handler: Box<dyn Handler>,
}

impl WorkerInner {
    /// Main loop: commands → accepts → engine CQEs → timers.
    pub fn run(mut self, cmd_rx: SpscReceiver<WorkerCmd, 64>) {
        for (i, l) in self.state.listeners.iter().enumerate() {
            let _ = self
                .state
                .engine
                .add_listener(l.as_raw_fd(), Token::accept(i as u16));
        }
        let mut cqes: Vec<crate::engine::Cqe> = Vec::with_capacity(512);
        loop {
            while let Some(cmd) = cmd_rx.recv() {
                let WorkerInner { state, handler } = &mut self;
                state.apply_cmd(cmd, handler.as_mut());
            }
            if self.state.drain_finished() {
                break;
            }
            for lidx in 0..self.state.listeners.len() {
                let WorkerInner { state, handler } = &mut self;
                state.accept_pending(lidx, handler.as_mut());
            }
            if self.state.drain_finished() {
                break;
            }

            let timeout = self.state.next_timeout();
            match self.state.engine.poll(timeout, &mut cqes) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break, // engine failure: exit worker
            }
            for cqe in cqes.drain(..) {
                if cqe.token.op() == Op::Accept {
                    let aux = usize::from(cqe.token.aux());
                    let WorkerInner { state, handler } = &mut self;
                    state.accept_pending(aux, handler.as_mut());
                } else {
                    let WorkerInner { state, handler } = &mut self;
                    state.dispatch_cqe(cqe, handler.as_mut());
                }
            }
            // Inline-completed connects: deliver the deferred callback.
            if !self.state.inline_connected.is_empty() {
                let queued = std::mem::take(&mut self.state.inline_connected);
                for (slot, generation) in queued {
                    if !self.state.valid(slot, generation) {
                        continue;
                    }
                    let WorkerInner { state, handler } = &mut self;
                    // The deferred delivery is the ONLY thing an inline
                    // connect queues — the read-arm happens inside
                    // do_upstream_connected, i.e. at the same instant as
                    // the handler callback, never before it (issue #5:
                    // an earlier arm let the peer's first bytes dispatch
                    // as an UpstreamRead CQE before connected ran).
                    // Handler gated on the delivery: an inline connect
                    // that ALSO posts a CQE (io_uring) delivers here or
                    // via the CQE, never both.
                    if state.do_upstream_connected(slot, generation) {
                        let mut io = state.io_for(slot, generation);
                        handler.on_upstream_connected(&mut io);
                    }
                }
            }
            let now = Instant::now();
            let WorkerInner { state, handler } = &mut self;
            state.run_timers(now, handler.as_mut());
            if self.state.drain_finished() {
                break;
            }
        }
    }
}

/// Spawns a worker thread (pinned when `config.core` is set) over a
/// pre-bound listener.
///
/// # Errors
/// Thread spawn or engine creation failure.
#[allow(
    clippy::expect_used,
    reason = "startup-only allocation failures abort the worker, never a live request"
)]
pub fn spawn(
    id: usize,
    config: WorkerConfig,
    listener: StdTcpListener,
    registry: Arc<Registry>,
    events: Arc<EventRing<LogEvent, { vane_observe::EVENT_RING_CAPACITY }>>,
    factory: &dyn HandlerFactory,
) -> io::Result<WorkerHandle> {
    let connections = registry.register(
        "vane_active_connections",
        vane_observe::metrics::MetricKind::Gauge,
    );
    let ctx = WorkerCtx {
        id,
        registry,
        events,
        config: config.clone(),
        connections,
    };
    let handler = factory.build(&ctx);
    let (cmd_tx, cmd_rx) = crate::spsc::channel::<WorkerCmd, 64>();
    let done = Arc::new(AtomicBool::new(false));
    let done2 = Arc::clone(&done);
    let mode = factory.mode();
    let core = config.core;
    let pool_slots = config.pool_slots;
    let buf_size = config.buf_size;
    let ring_entries = config.ring_entries;
    let sqpoll = config.sqpoll;
    let force_mio = config.force_mio;
    let max_sessions = config.max_sessions;

    let builder = std::thread::Builder::new().name(format!("vane-worker-{id}"));
    let handle = builder.spawn(move || {
        if let Some(core) = core {
            // Pin to the requested core (TH-01). Failure is non-fatal.
            let cores = core_affinity::get_core_ids().unwrap_or_default();
            if let Some(c) = cores.get(core) {
                let _ = core_affinity::set_for_current(*c);
            }
        }
        let pool = BufferPool::new(pool_slots, buf_size).expect("fixed pool allocation");
        let data_pool: Vec<Vec<u8>> = Vec::with_capacity(pool_slots);
        let engine: Box<dyn Engine> = if force_mio {
            crate::engine::create_mio_engine(&pool).expect("mio engine init")
        } else {
            match create_engine(ring_entries, Some(&pool), sqpoll) {
                Ok(e) => e,
                Err(_) => crate::engine::create_mio_engine(&pool).expect("mio fallback"),
            }
        };
        let slab = SessionSlab::new(max_sessions).expect("session slab");
        let inner = WorkerInner {
            state: WorkerState {
                ctx,
                engine,
                pool,
                data_pool,
                slab,
                listeners: vec![listener],
                timers: BinaryHeap::new(),
                draining: false,
                drain_deadline: None,
                mode,
                inline_connected: Vec::new(),
            },
            handler,
        };
        inner.run(cmd_rx);
        done2.store(true, Ordering::Release);
    })?;

    Ok(WorkerHandle {
        id,
        cmd: cmd_tx,
        done,
        join: Some(handle),
    })
}

/// Worker-level tests for the body-splice fast path. Compiled only
/// under the `body-splice` cargo feature (the machinery is cfg-gated
/// dark): they pin the pump's byte-accounting, completion handoff, and
/// truncation contract for the eventual re-entry, and keep the dark
/// machinery measured by the all-features Tier-A coverage sweep. The
/// e2e-level starvation (bytes accepted by the client socket but never
/// surfacing in its receive queue) remains open in
/// docs/perf-arc-2026-10.md; these tests prove the worker logic itself
/// moves the right bytes through the right descriptors.
#[cfg(all(test, feature = "body-splice"))]
mod body_splice_worker_tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::IntoRawFd;
    use std::path::Path;

    use crate::engine::{Cqe, Poll};

    /// Delegates to a real engine but reports `watch_supported()`.
    /// The production gate bounces `start_body_splice` on engines
    /// whose `watch` is a silent no-op (the engine-core contract for
    /// completion engines). These tests hand-drive the pump, so no
    /// real readiness is needed — the override just keeps the pump
    /// mechanics unit-testable while the shipped engines cannot
    /// deliver watch completions.
    struct WatchCapableEngine {
        inner: Box<dyn Engine>,
    }

    impl Engine for WatchCapableEngine {
        fn kind(&self) -> &'static str {
            self.inner.kind()
        }

        fn add_listener(&mut self, fd: RawFd, token: Token) -> io::Result<()> {
            self.inner.add_listener(fd, token)
        }

        fn add_stream(&mut self, fd: RawFd, token: Token) -> io::Result<()> {
            self.inner.add_stream(fd, token)
        }

        fn read(&mut self, token: Token, fd: RawFd, slot: u32) -> io::Result<Poll> {
            self.inner.read(token, fd, slot)
        }

        fn write(
            &mut self,
            token: Token,
            fd: RawFd,
            slot: u32,
            len: usize,
            offset: usize,
        ) -> io::Result<Poll> {
            self.inner.write(token, fd, slot, len, offset)
        }

        fn connect(&mut self, token: Token, addr: SocketAddr) -> io::Result<(RawFd, Poll)> {
            self.inner.connect(token, addr)
        }

        fn watch(&mut self, fd: RawFd, token: Token, events: u32) -> io::Result<()> {
            self.inner.watch(fd, token, events)
        }

        fn unwatch(&mut self, fd: RawFd, token: Token) -> io::Result<()> {
            self.inner.unwatch(fd, token)
        }

        fn connect_unix(&mut self, token: Token, path: &Path) -> io::Result<(RawFd, Poll)> {
            self.inner.connect_unix(token, path)
        }

        fn accept(&mut self, lfd: RawFd, ltoken: Token) -> io::Result<Option<(RawFd, SocketAddr)>> {
            self.inner.accept(lfd, ltoken)
        }

        fn splice_pump(&mut self, a: Token, afd: i32, b: Token, bfd: i32) -> io::Result<()> {
            self.inner.splice_pump(a, afd, b, bfd)
        }

        fn watch_supported(&self) -> bool {
            true
        }

        fn remove(&mut self, fd: RawFd) {
            self.inner.remove(fd);
        }

        fn poll(&mut self, timeout: Option<Duration>, out: &mut Vec<Cqe>) -> io::Result<()> {
            self.inner.poll(timeout, out)
        }

        fn take_accepted(&mut self, fd: RawFd) -> Option<SocketAddr> {
            self.inner.take_accepted(fd)
        }
    }

    fn test_worker() -> WorkerState {
        let pool = BufferPool::new(8, 16384).expect("pool");
        let engine =
            crate::engine::create_uring_engine(64, &pool, false).expect("io_uring available");
        let engine = Box::new(WatchCapableEngine { inner: engine });
        let registry = Arc::new(Registry::new());
        let connections = registry.register(
            "vane_test_connections",
            vane_observe::metrics::MetricKind::Gauge,
        );
        WorkerState {
            ctx: WorkerCtx {
                id: 0,
                registry,
                events: Arc::new(EventRing::new()),
                config: WorkerConfig::default(),
                connections,
            },
            engine,
            pool,
            data_pool: Vec::new(),
            slab: SessionSlab::new(64).expect("slab"),
            listeners: Vec::new(),
            timers: BinaryHeap::new(),
            draining: false,
            drain_deadline: None,
            mode: Mode::Http,
            inline_connected: Vec::new(),
        }
    }

    /// Connected TCP pair: the worker leg is nonblocking (the pump
    /// splices between worker legs), the test leg stays blocking so
    /// reads/writes on the test side need no polling.
    fn tcp_pair() -> (RawFd, RawFd) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = TcpStream::connect(addr).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        let sfd = server.as_raw_fd();
        // SAFETY: fcntl on an owned live descriptor.
        unsafe {
            let fl = libc::fcntl(sfd, libc::F_GETFL);
            libc::fcntl(sfd, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
        (server.into_raw_fd(), client.into_raw_fd())
    }

    fn add_session(w: &mut WorkerState, up: RawFd, down: RawFd) -> (u32, u16) {
        let session = Session {
            body_splice: None,
            body_splice_pending: None,
            downstream: StreamFd(down),
            peer: "127.0.0.1:9".parse().expect("peer"),
            upstream: Some(StreamFd(up)),
            rslot: None,
            wq: Default::default(),
            urslot: None,
            uwq: Default::default(),
            pending_down: Vec::new(),
            pending_up: Vec::new(),
            read_inflight: false,
            upstream_read_inflight: false,
            write_inflight: false,
            upstream_write_inflight: false,
            connect_inflight: false,
            upstream_epoch: 0,
            request_sent: false,
            upstream_connected_delivered: false,
            downstream_eof: false,
            upstream_eof: false,
            fin_queued: false,
            splice: false,
            deadline: None,
        };
        w.slab.insert(session).expect("slab room")
    }

    /// Records the completion handoff.
    struct SpliceStub {
        spliced: Option<u64>,
    }

    impl Handler for SpliceStub {
        fn on_downstream_data(&mut self, _io: &mut SessionIo<'_>, _data: &[u8]) {}
        fn on_upstream_connected(&mut self, _io: &mut SessionIo<'_>) {}
        fn on_upstream_data(&mut self, _io: &mut SessionIo<'_>, _data: &[u8]) {}
        fn on_downstream_eof(&mut self, _io: &mut SessionIo<'_>) {}
        fn on_upstream_eof(&mut self, _io: &mut SessionIo<'_>) {}
        fn on_upstream_error(&mut self, _io: &mut SessionIo<'_>, _err: io::Error) {}
        fn on_body_spliced(&mut self, _io: &mut SessionIo<'_>, moved: u64) {
            self.spliced = Some(moved);
        }
    }

    #[test]
    fn pump_moves_the_capped_bytes_and_hands_off_to_the_handler() {
        let mut w = test_worker();
        let (up_leg, resp_writer) = tcp_pair();
        let (down_leg, reader) = tcp_pair();
        // The reader drains between pump rounds: nonblocking so a
        // drained queue returns EAGAIN instead of blocking the loop.
        // SAFETY: fcntl on an owned descriptor.
        unsafe {
            let fl = libc::fcntl(reader, libc::F_GETFL);
            libc::fcntl(reader, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
        let (slot, generation) = add_session(&mut w, up_leg, down_leg);

        // Small on purpose: the pump must complete in ONE call, which
        // needs the body to fit the client socket's INITIAL send
        // window (the test reader drains only after the pump returns).
        // 512 bytes fits any minimum; the 64 KiB chunked path is the
        // e2e's job.
        let body: Vec<u8> = (0..512).map(|i| b'a' + (i % 26) as u8).collect();
        assert!(w.start_body_splice(slot, generation, body.len() as u64));
        assert!(
            w.slab.get(slot).is_some_and(|s| s.body_splice.is_some()),
            "armed immediately on an idle queue"
        );

        // SAFETY: write to an owned connected descriptor.
        unsafe {
            libc::write(resp_writer, body.as_ptr().cast(), body.len());
        }
        // The pump may return mid-response when the client socket's
        // send window temporarily bounds the egress (the shim parks on
        // POLLOUT); a real client drains and its WINDOW_UPDATEs resume
        // the flow. Drive the pump until completion, draining the
        // reader between rounds — bounded against a true wedge.
        let mut h = SpliceStub { spliced: None };
        let mut received: Vec<u8> = Vec::new();
        let mut scratch = [0u8; 4096];
        for _ in 0..1000 {
            w.pump_body_splice(slot, generation, &mut h);
            // SAFETY: drain a live descriptor; EAGAIN ends the round.
            unsafe {
                loop {
                    let n = libc::read(reader, scratch.as_mut_ptr().cast(), scratch.len());
                    if n <= 0 {
                        break;
                    }
                    received.extend_from_slice(&scratch[..n as usize]);
                }
            }
            if h.spliced.is_some() && received.len() >= body.len() {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }

        assert_eq!(h.spliced, Some(body.len() as u64), "completion hook fired");
        assert_eq!(received, body, "the client sees exactly the spliced bytes");
        assert!(
            w.slab.get(slot).is_some_and(|s| s.body_splice.is_none()),
            "the splice state is consumed; the session survives"
        );
        // Close ONLY the test-owned legs. up_leg/down_leg belong to the
        // session's StreamFd (closed once by `w`'s drop just below):
        // a close here double-closes them — the freed numbers recycle
        // to CONCURRENT tests' sockets in-process, and the stale close
        // murders a sibling's fresh descriptor mid-test (issue #7: the
        // load-only EBADF/EAGAIN one-offs under parallel runs).
        // SAFETY: owned descriptors.
        unsafe {
            libc::close(resp_writer);
            libc::close(reader);
        }
    }

    #[test]
    fn upstream_eof_mid_splice_kills_the_session() {
        let mut w = test_worker();
        let (up_leg, resp_writer) = tcp_pair();
        let (down_leg, reader) = tcp_pair();
        let (slot, generation) = add_session(&mut w, up_leg, down_leg);

        assert!(w.start_body_splice(slot, generation, 4096));
        // FIN with no data: the response is truncated mid-splice. The
        // pump must kill the session (short body beats a silent hang).
        // SAFETY: owned connected descriptor.
        unsafe {
            libc::shutdown(resp_writer, libc::SHUT_WR);
        }
        let mut h = SpliceStub { spliced: None };
        w.pump_body_splice(slot, generation, &mut h);

        assert!(h.spliced.is_none(), "no completion on truncation");
        assert!(w.slab.get(slot).is_none(), "the session was closed");
        // Close ONLY the test-owned legs: close_session already closed
        // up_leg/down_leg via StreamFd::drop — closing them again here
        // is a stale close on recycled numbers (see the pump test; the
        // issue #7 parallel-run one-offs).
        // SAFETY: owned descriptors.
        unsafe {
            libc::close(resp_writer);
            libc::close(reader);
        }
    }

    #[test]
    fn start_rejects_reentry_and_parks_on_a_busy_queue() {
        let mut w = test_worker();
        let (up_leg, resp_writer) = tcp_pair();
        let (down_leg, reader) = tcp_pair();
        let (slot, generation) = add_session(&mut w, up_leg, down_leg);

        assert!(
            !w.start_body_splice(slot, generation, 0),
            "zero cap rejected"
        );

        // An armed splice is not re-entrant.
        assert!(w.start_body_splice(slot, generation, 4096));
        assert!(
            !w.start_body_splice(slot, generation, 4096),
            "already armed"
        );
        w.teardown_body_splice(slot);

        // A busy downstream queue parks the splice instead of arming.
        w.downstream_write(slot, generation, b"queued-head");
        assert!(w.start_body_splice(slot, generation, 4096), "parked=true");
        assert!(
            w.slab
                .get(slot)
                .is_some_and(|s| s.body_splice.is_none() && s.body_splice_pending.is_some()),
            "parked, not armed: the drain hook converts it"
        );
        // Close ONLY the test-owned legs — see the pump test: the
        // session's StreamFd owns up_leg/down_leg (issue #7).
        // SAFETY: owned descriptors.
        unsafe {
            libc::close(resp_writer);
            libc::close(reader);
        }
    }
}

/// Regression tests for the upstream connect→connected→first-read
/// ordering (issue #5, docs/h2-streaming-flake.md): an inline-completed
/// dial (UDS always, loopback TCP sometimes) must defer the WHOLE
/// connected delivery — handler callback AND the upstream read-arm —
/// to one delivery point. Arming the read at dial time let the peer's
/// first bytes complete as an UpstreamRead CQE that dispatched BEFORE
/// the deferred connected event (engine CQEs dispatch before the
/// deferred queue in the loop pass); the h2up handler then parsed the
/// peer's h2 SETTINGS frame as an h1 response and 502'd the request
/// before the preface ever went out. The companion fix carries the
/// upstream epoch in every UpstreamWrite token aux: the dispatch-side
/// epoch guard silently dropped write completions carrying aux=0 once
/// a failover had bumped the epoch, sticking `upstream_write_inflight`
/// and stalling every write after a re-dial.
#[cfg(test)]
mod upstream_connect_order_tests {
    use super::*;
    use crate::engine::{Cqe, Poll};
    use std::os::unix::net::UnixListener;

    fn mio_test_worker() -> WorkerState {
        let pool = BufferPool::new(8, 16384).expect("pool");
        let engine = crate::engine::create_mio_engine(&pool).expect("mio engine");
        let registry = Arc::new(Registry::new());
        let connections = registry.register(
            "vane_test_connections",
            vane_observe::metrics::MetricKind::Gauge,
        );
        WorkerState {
            ctx: WorkerCtx {
                id: 0,
                registry,
                events: Arc::new(EventRing::new()),
                config: WorkerConfig::default(),
                connections,
            },
            engine,
            pool,
            data_pool: Vec::new(),
            slab: SessionSlab::new(64).expect("slab"),
            listeners: Vec::new(),
            timers: BinaryHeap::new(),
            draining: false,
            drain_deadline: None,
            mode: Mode::Http,
            inline_connected: Vec::new(),
        }
    }

    fn add_dial_target_session(w: &mut WorkerState) -> (u32, u16) {
        let session = Session {
            #[cfg(feature = "body-splice")]
            body_splice: None,
            #[cfg(feature = "body-splice")]
            body_splice_pending: None,
            downstream: StreamFd(-1),
            peer: "127.0.0.1:9".parse().expect("peer"),
            upstream: None,
            rslot: None,
            wq: Default::default(),
            urslot: None,
            uwq: Default::default(),
            pending_down: Vec::new(),
            pending_up: Vec::new(),
            read_inflight: false,
            upstream_read_inflight: false,
            write_inflight: false,
            upstream_write_inflight: false,
            connect_inflight: false,
            upstream_epoch: 0,
            request_sent: false,
            upstream_connected_delivered: false,
            downstream_eof: false,
            upstream_eof: false,
            fin_queued: false,
            splice: false,
            deadline: None,
        };
        w.slab.insert(session).expect("slab room")
    }

    /// A UDS listener whose connects complete INLINE: the exact shape
    /// that triggered the race on the loopback TCP dial in issue #5,
    /// now deterministic.
    fn uds_listener() -> (std::path::PathBuf, UnixListener) {
        let path = std::env::temp_dir().join(format!(
            "vane-dd1-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind uds");
        (path, listener)
    }

    #[test]
    fn inline_connect_defers_the_read_arm_until_delivery() {
        let mut w = mio_test_worker();
        let (path, _listener) = uds_listener();
        let (slot, generation) = add_dial_target_session(&mut w);

        assert!(
            w.connect_upstream_unix(slot, generation, path.clone()),
            "uds dial succeeds"
        );
        {
            let s = w.slab.get(slot).expect("session alive");
            // THE ORDERING CONTRACT: a pre-delivery dial arms NOTHING.
            // The old code armed the upstream read right here — its CQE
            // could then dispatch before the deferred connected event
            // and feed the handler upstream bytes for an un-connected
            // dial (issue #5's 502-without-send).
            assert!(
                s.urslot.is_none() && !s.upstream_read_inflight,
                "no upstream read may be armed before the connected delivery"
            );
            assert!(
                !s.upstream_connected_delivered,
                "connected not yet delivered at dial time"
            );
        }
        assert_eq!(
            w.inline_connected.len(),
            1,
            "the inline connect queued exactly one deferred delivery"
        );

        // The deferred pass performs the whole delivery: gate, read-arm,
        // handler handoff — in that order.
        assert!(
            w.do_upstream_connected(slot, generation),
            "first delivery wins"
        );
        {
            let s = w.slab.get(slot).expect("session alive");
            assert!(
                s.upstream_connected_delivered,
                "delivered flag set by the delivery"
            );
            assert!(
                s.urslot.is_some() && s.upstream_read_inflight,
                "the read arms AT delivery, not before"
            );
        }
        assert!(
            !w.do_upstream_connected(slot, generation),
            "the gate rejects a second delivery (io_uring inline+CQE)"
        );
        drop(_listener); // owned fd: Drop closes, no manual close
        let _ = std::fs::remove_file(&path);
    }

    /// Records handler callbacks for the delivery-gate assertions.
    struct ConnectCountingStub {
        connected: usize,
    }

    impl Handler for ConnectCountingStub {
        fn on_downstream_data(&mut self, _io: &mut SessionIo<'_>, _data: &[u8]) {}
        fn on_upstream_connected(&mut self, _io: &mut SessionIo<'_>) {
            self.connected += 1;
        }
        fn on_upstream_data(&mut self, _io: &mut SessionIo<'_>, _data: &[u8]) {}
        fn on_downstream_eof(&mut self, _io: &mut SessionIo<'_>) {}
        fn on_upstream_eof(&mut self, _io: &mut SessionIo<'_>) {}
        fn on_upstream_error(&mut self, _io: &mut SessionIo<'_>, _err: io::Error) {}
    }

    #[test]
    fn connect_cqe_after_an_inline_delivery_runs_the_handler_once() {
        let mut w = mio_test_worker();
        let (path, _listener) = uds_listener();
        let (slot, generation) = add_dial_target_session(&mut w);
        assert!(w.connect_upstream_unix(slot, generation, path.clone()));

        // The backend also posts a Connect CQE for the inline connect
        // (io_uring does). Whichever delivery site runs first — the CQE
        // dispatcher or the deferred queue — the handler runs ONCE.
        let mut h = ConnectCountingStub { connected: 0 };
        w.dispatch_cqe(
            Cqe {
                token: Token::new(Op::Connect, slot, generation, 0),
                result: Ok(0),
            },
            &mut h,
        );
        assert_eq!(h.connected, 1, "first delivery reaches the handler");
        // A duplicate CQE (replayed batch) is swallowed by the gate.
        w.dispatch_cqe(
            Cqe {
                token: Token::new(Op::Connect, slot, generation, 0),
                result: Ok(0),
            },
            &mut h,
        );
        assert_eq!(h.connected, 1, "duplicate CQE does not re-deliver");
        // And the deferred queue's delivery for the same inline connect
        // is likewise gated: it would call the handler only if
        // do_upstream_connected returned true.
        assert!(
            !w.do_upstream_connected(slot, generation),
            "deferred delivery after the CQE delivery is gated off"
        );
        drop(_listener); // owned fd: Drop closes, no manual close
        let _ = std::fs::remove_file(&path);
    }

    /// The write-side half: after a failover bumped the epoch, every
    /// submitted UpstreamWrite token must carry the CURRENT epoch — the
    /// dispatch guard drops completions whose aux does not match, and a
    /// dropped write completion permanently sticks
    /// `upstream_write_inflight` (every post-failover write stalled).
    #[test]
    fn upstream_write_tokens_carry_the_current_epoch() {
        // Records the aux of every submitted write token; delegates
        // everything else to a real mio engine.
        struct WriteTokenRecordingEngine {
            inner: Box<dyn Engine>,
            write_auxes: std::sync::mpsc::Sender<u16>,
        }
        impl Engine for WriteTokenRecordingEngine {
            fn kind(&self) -> &'static str {
                self.inner.kind()
            }
            fn add_listener(&mut self, fd: RawFd, token: Token) -> io::Result<()> {
                self.inner.add_listener(fd, token)
            }
            fn add_stream(&mut self, fd: RawFd, token: Token) -> io::Result<()> {
                self.inner.add_stream(fd, token)
            }
            fn read(&mut self, token: Token, fd: RawFd, slot: u32) -> io::Result<Poll> {
                self.inner.read(token, fd, slot)
            }
            fn write(
                &mut self,
                token: Token,
                fd: RawFd,
                slot: u32,
                len: usize,
                offset: usize,
            ) -> io::Result<Poll> {
                let _ = self.write_auxes.send(token.aux());
                self.inner.write(token, fd, slot, len, offset)
            }
            fn connect(&mut self, token: Token, addr: SocketAddr) -> io::Result<(RawFd, Poll)> {
                self.inner.connect(token, addr)
            }
            fn watch(&mut self, fd: RawFd, token: Token, events: u32) -> io::Result<()> {
                self.inner.watch(fd, token, events)
            }
            fn unwatch(&mut self, fd: RawFd, token: Token) -> io::Result<()> {
                self.inner.unwatch(fd, token)
            }
            fn connect_unix(
                &mut self,
                token: Token,
                path: &std::path::Path,
            ) -> io::Result<(RawFd, Poll)> {
                self.inner.connect_unix(token, path)
            }
            fn accept(
                &mut self,
                lfd: RawFd,
                ltoken: Token,
            ) -> io::Result<Option<(RawFd, SocketAddr)>> {
                self.inner.accept(lfd, ltoken)
            }
            fn splice_pump(&mut self, a: Token, afd: i32, b: Token, bfd: i32) -> io::Result<()> {
                self.inner.splice_pump(a, afd, b, bfd)
            }
            fn remove(&mut self, fd: RawFd) {
                self.inner.remove(fd);
            }
            fn poll(&mut self, timeout: Option<Duration>, out: &mut Vec<Cqe>) -> io::Result<()> {
                self.inner.poll(timeout, out)
            }
            fn take_accepted(&mut self, fd: RawFd) -> Option<SocketAddr> {
                self.inner.take_accepted(fd)
            }
        }

        let (aux_tx, aux_rx) = std::sync::mpsc::channel();
        let mut w = mio_test_worker();
        w.engine = Box::new(WriteTokenRecordingEngine {
            inner: w.engine,
            write_auxes: aux_tx,
        });

        let (up_leg, resp_writer) = tcp_pair_for_tests();
        let (down_leg, _reader) = tcp_pair_for_tests();
        let (slot, generation) = add_session_for_tests(&mut w, up_leg, down_leg);

        // Failover bookkeeping: bump the epoch like discard_upstream.
        w.slab.get_mut(slot).expect("session").upstream_epoch = 1;
        // One pending byte: the kick submits the queued write.
        w.slab.get_mut(slot).expect("session").pending_up = b"x".to_vec();
        w.kick_pending_upstream(slot, generation);

        let submitted_aux = aux_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("write submitted");
        let epoch = w.slab.get(slot).expect("session").upstream_epoch;
        assert_eq!(
            usize::from(submitted_aux),
            usize::from(epoch),
            "the submitted write token carries the CURRENT epoch \
             (aux=0 tokens are dropped by the dispatch guard after a failover)"
        );
        // End-to-end: feeding the SUBMITTED token's completion back
        // through dispatch clears the in-flight flag; a dropped (wrong
        // epoch) completion would leave it stuck true forever.
        let mut h = ConnectCountingStub { connected: 0 };
        w.dispatch_cqe(
            Cqe {
                token: Token::new(Op::UpstreamWrite, slot, generation, submitted_aux),
                result: Ok(1),
            },
            &mut h,
        );
        assert!(
            w.slab.get(slot).is_some_and(|s| !s.upstream_write_inflight),
            "the epoch-matched completion cleared upstream_write_inflight"
        );
        // SAFETY: cleanup of test-owned descriptors.
        unsafe {
            libc::close(resp_writer);
            libc::close(up_leg);
            libc::close(down_leg);
        }
    }

    fn tcp_pair_for_tests() -> (RawFd, RawFd) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = std::net::TcpStream::connect(addr).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        let sfd = std::os::fd::AsRawFd::as_raw_fd(&server);
        // SAFETY: fcntl on an owned live descriptor.
        unsafe {
            let fl = libc::fcntl(sfd, libc::F_GETFL);
            libc::fcntl(sfd, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
        (
            std::os::fd::IntoRawFd::into_raw_fd(server),
            std::os::fd::IntoRawFd::into_raw_fd(client),
        )
    }

    fn add_session_for_tests(w: &mut WorkerState, up: RawFd, down: RawFd) -> (u32, u16) {
        let session = Session {
            #[cfg(feature = "body-splice")]
            body_splice: None,
            #[cfg(feature = "body-splice")]
            body_splice_pending: None,
            downstream: StreamFd(down),
            peer: "127.0.0.1:9".parse().expect("peer"),
            upstream: Some(StreamFd(up)),
            rslot: None,
            wq: Default::default(),
            urslot: None,
            uwq: Default::default(),
            pending_down: Vec::new(),
            pending_up: Vec::new(),
            read_inflight: false,
            upstream_read_inflight: false,
            write_inflight: false,
            upstream_write_inflight: false,
            connect_inflight: false,
            upstream_epoch: 0,
            request_sent: false,
            upstream_connected_delivered: false,
            downstream_eof: false,
            upstream_eof: false,
            fin_queued: false,
            splice: false,
            deadline: None,
        };
        w.slab.insert(session).expect("slab room")
    }
}
