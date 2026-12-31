//! Loom model-checking for the kernel worker's upstream slot state
//! machine (Tier A concurrency gate).
//!
//! Run: `cargo test -p vane-kernel --features loom --test loom_worker`
//!
//! `worker.rs` is single-threaded by design, but its inputs are not:
//! the engine completes ops whenever it wants (a connect can finish
//! inline at submission time AND still post its CQE), and the loop
//! interleaves CQE dispatch with the deferred `inline_connected` pass.
//! Four real bugs this month lived exactly in that surface:
//!
//! 1. silent watch no-op consumption — an event consumed with no state
//!    effect (model: a dispatch whose inflight-flag swap observes
//!    `false` fails),
//! 2. partial-write slot release — an `Ok(n < remaining)` completion
//!    that released the buffer slot instead of advancing the offset and
//!    resubmitting the tail (model: a dispatch-path slot release is
//!    only legal at full byte accounting),
//! 3. inline-connect event tear — the upstream read armed at connect
//!    time let a peer CQE dispatch before the handler saw `connected`
//!    (model: every read dispatch observes `connected_delivered`, and
//!    the callback runs exactly once),
//! 4. epoch-less write tokens — completions for a discarded upstream
//!    touched the live session (model: every event carries the epoch
//!    its token would have; a dispatch under a bumped epoch is dropped
//!    before any state effect).
//!
//! Two loom threads replay the two actors that interleave in the real
//! loop (crates/vane-kernel/src/worker.rs):
//!
//! * dispatcher — the CQE half: the epoch guard of `dispatch_cqe`,
//!   `dispatch_upstream_read`, `continue_upstream_write` (offset
//!   advance, tail resubmission, release at full);
//! * deferred — the inline half: `connect_upstream` queuing into
//!   `inline_connected` on a submission-time Done, the end-of-pass
//!   drain in `WorkerInner::run` calling `do_upstream_connected`
//!   (idempotence gate, read arm INSIDE the delivery), then
//!   `discard_upstream` (failover: release slots, clear flags, bump
//!   the epoch).
//!
//! Both threads call the same `do_upstream_connected` body — exactly
//! the contest the real gate arbitrates across loop passes.
//!
//! `loop_lock` is the single worker thread, not a real lock: vane's
//! loop is sequential, so each modeled step (one CQE dispatch, the
//! inline-connect queuing, the deferred drain, `discard_upstream`) is
//! atomic exactly as one loop-thread block. Loom explores the block
//! ORDER — i.e. when engine completions land relative to loop passes —
//! which is the nondeterminism the real loop is exposed to.

#![allow(clippy::unwrap_used, clippy::expect_used)]
#[cfg(feature = "loom")]
mod tests {
    use loom::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, Ordering};
    use loom::sync::{Arc, Mutex};
    use loom::thread;
    use std::collections::VecDeque;

    /// One engine completion. `epoch` is what the real CQE's token aux
    /// would carry (the upstream epoch captured at submission time);
    /// `wrote` is the byte count of a write completion.
    #[derive(Clone, Copy, Debug)]
    enum Cqe {
        Connect,
        UpstreamRead { epoch: u8 },
        UpstreamWrite { epoch: u8, wrote: u32 },
    }

    /// Slot release site: a write buffer may only leave the queue via
    /// full byte accounting (dispatcher) or failover abandonment
    /// (`discard_upstream` drains the queue). Anything else is the
    /// partial-write release tear.
    const SITE_NONE: u32 = 0;
    const SITE_FULL_DISPATCH: u32 = 1;
    const SITE_FAILOVER: u32 = 2;

    /// Modeled upstream slot state of one session — field-for-field
    /// the `Session` upstream half of worker.rs.
    struct UpstreamSlot {
        generation: AtomicU16,
        /// `upstream_epoch` — bumped by `discard_upstream`.
        epoch: AtomicU8,
        /// `upstream_read_inflight`.
        read_inflight: AtomicBool,
        /// `upstream_write_inflight`.
        write_inflight: AtomicBool,
        /// `upstream_connected_delivered` — the idempotence gate.
        delivered: AtomicBool,
        /// Modeled `uwq` head: `w_len` bytes queued, `w_off` already
        /// accepted by the socket.
        w_len: AtomicU32,
        w_off: AtomicU32,
        /// Pool-slot bookkeeping (`pool.take` / `pool.release`).
        r_slot_held: AtomicBool,
        w_slot_released: AtomicU32,
        // ---- observability counters (assertion inputs only) ----
        deliveries: AtomicU32,
        read_arms: AtomicU32,
        read_dispatches: AtomicU32,
        pool_takes: AtomicU32,
        pool_releases: AtomicU32,
        bytes_sent: AtomicU32,
        stale_dropped: AtomicU32,
        /// The engine completion queue (`engine.poll` output, FIFO).
        cq: Mutex<VecDeque<Cqe>>,
        /// `WorkerState::inline_connected` (deferred deliveries).
        dq: Mutex<VecDeque<(u32, u16)>>,
        /// The worker thread itself: every modeled loop block runs
        /// under it, so loom explores block orderings only — never an
        /// intra-block preemption the sequential loop cannot have.
        loop_lock: Mutex<()>,
        /// Set once the deferred script has pushed its last CQE: the
        /// dispatcher drains until this is visible and the queue is
        /// empty.
        q_done: AtomicBool,
    }

    /// The armed write: 4 bytes queued, the engine's first completion
    /// accepts 1 of them (partial), the tail resubmission accepts 3.
    const W_LEN: u32 = 4;
    const W_FIRST_WRITE: u32 = 1;
    /// Modeled slab generation (single session, no close/reopen).
    const GENERATION: u16 = 7;

    impl UpstreamSlot {
        fn valid(&self, slot: u32, generation: u16) -> bool {
            slot == 0 && self.generation.load(Ordering::SeqCst) == generation
        }

        /// `WorkerState::do_upstream_connected`: the idempotence gate
        /// plus the read arm. Returns whether the caller must run the
        /// handler callback. The read arm happens HERE — inside the
        /// delivery — never at connect-submission time (the DD1 fix).
        fn do_upstream_connected(&self, slot: u32, generation: u16) -> bool {
            if !self.valid(slot, generation) {
                return false;
            }
            // A connect can complete inline AND post its CQE, and the
            // inline path also queues a deferred delivery: without this
            // gate the callback runs up to three times.
            if self.delivered.swap(true, Ordering::SeqCst) {
                return false;
            }
            self.deliveries.fetch_add(1, Ordering::SeqCst);
            // Arm the upstream read: pool.take, flag, submit (its CQE
            // arrives later — pushed AFTER the flags are set, so no
            // dispatch can observe the read before the delivery).
            if !self.r_slot_held.swap(true, Ordering::SeqCst) {
                self.pool_takes.fetch_add(1, Ordering::SeqCst);
            }
            self.read_inflight.store(true, Ordering::SeqCst);
            self.read_arms.fetch_add(1, Ordering::SeqCst);
            let epoch = self.epoch.load(Ordering::SeqCst);
            self.cq
                .lock()
                .unwrap()
                .push_back(Cqe::UpstreamRead { epoch });
            // kick_pending_upstream: arm the modeled write (its pool
            // slot is taken here and rides the uwq entry); the first
            // engine completion is partial.
            self.pool_takes.fetch_add(1, Ordering::SeqCst);
            self.write_inflight.store(true, Ordering::SeqCst);
            self.w_len.store(W_LEN, Ordering::SeqCst);
            self.w_off.store(0, Ordering::SeqCst);
            let epoch = self.epoch.load(Ordering::SeqCst);
            self.cq.lock().unwrap().push_back(Cqe::UpstreamWrite {
                epoch,
                wrote: W_FIRST_WRITE,
            });
            true
        }

        /// `discard_upstream`: failover. Releases what is still held,
        /// clears the inflight flags, bumps the epoch.
        fn discard_upstream(&self, slot: u32, generation: u16) {
            if !self.valid(slot, generation) {
                return;
            }
            if self.r_slot_held.swap(false, Ordering::SeqCst) {
                self.pool_releases.fetch_add(1, Ordering::SeqCst);
            }
            // Atomic under the loop block: record FAILOVER only if the
            // write slot was still held — a full completion's earlier
            // release stays visible for the final assertions.
            if self.w_slot_released.load(Ordering::SeqCst) == SITE_NONE {
                self.w_slot_released.store(SITE_FAILOVER, Ordering::SeqCst);
                self.pool_releases.fetch_add(1, Ordering::SeqCst);
            }
            self.read_inflight.store(false, Ordering::SeqCst);
            self.write_inflight.store(false, Ordering::SeqCst);
            let old = self.epoch.fetch_add(1, Ordering::SeqCst);
            // The abandoned read's completion lands after the bump,
            // carrying its submit-time token epoch.
            self.cq
                .lock()
                .unwrap()
                .push_back(Cqe::UpstreamRead { epoch: old });
            // The abandoned write's completion likewise — but only if
            // it was still in flight (an already-drained write has no
            // late completion).
            if self.w_slot_released.load(Ordering::SeqCst) == SITE_FAILOVER
                && self.w_off.load(Ordering::SeqCst) < self.w_len.load(Ordering::SeqCst)
            {
                self.cq.lock().unwrap().push_back(Cqe::UpstreamWrite {
                    epoch: old,
                    wrote: self.w_len.load(Ordering::SeqCst),
                });
            }
        }
    }

    /// The dispatcher half of the loop (`dispatch_cqe` + the
    /// upstream-specific dispatchers).
    fn dispatch(slot: &UpstreamSlot, cqe: Cqe) {
        match cqe {
            Cqe::Connect => {
                // Op::Connect, Ok(_): the callback is gated on the
                // delivery — an inline Done AND its CQE must not run
                // it twice.
                let _delivered = slot.do_upstream_connected(0, GENERATION);
            }
            Cqe::UpstreamRead { epoch } => {
                // Stale completions for a discarded upstream must not
                // touch the session (epoch rides the token aux).
                if slot.epoch.load(Ordering::SeqCst) != epoch {
                    slot.stale_dropped.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                // The DD1 invariant: a read completion can only exist
                // after the connected delivery armed it.
                assert!(
                    slot.delivered.load(Ordering::SeqCst),
                    "upstream read dispatched before the connected delivery (DD1 tear)"
                );
                assert!(
                    slot.read_inflight.swap(false, Ordering::SeqCst),
                    "read completion consumed with no armed in-flight read"
                );
                slot.read_dispatches.fetch_add(1, Ordering::SeqCst);
                // urslot.take() + pool.release, exactly once.
                assert!(
                    slot.r_slot_held.swap(false, Ordering::SeqCst),
                    "read slot taken twice"
                );
                slot.pool_releases.fetch_add(1, Ordering::SeqCst);
            }
            Cqe::UpstreamWrite { epoch, wrote } => {
                if slot.epoch.load(Ordering::SeqCst) != epoch {
                    slot.stale_dropped.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                let len = slot.w_len.load(Ordering::SeqCst);
                let off = slot.w_off.load(Ordering::SeqCst);
                // continue_upstream_write: a partial completion keeps
                // the slot queued, advances the offset and resubmits
                // the tail (the E1 fix); the slot is released only
                // when the buffer is fully accepted.
                if wrote < len - off {
                    let new_off = off + wrote;
                    slot.w_off.store(new_off, Ordering::SeqCst);
                    slot.bytes_sent.fetch_add(wrote, Ordering::SeqCst);
                    // Resubmission carries the CURRENT epoch — it may
                    // still be dropped if the failover lands first.
                    let now = slot.epoch.load(Ordering::SeqCst);
                    slot.cq.lock().unwrap().push_back(Cqe::UpstreamWrite {
                        epoch: now,
                        wrote: len - new_off,
                    });
                } else {
                    assert!(
                        off + wrote == len,
                        "write completion over/under-runs the buffer: \
                         off={off} wrote={wrote} len={len}"
                    );
                    slot.bytes_sent.fetch_add(wrote, Ordering::SeqCst);
                    slot.w_off.store(len, Ordering::SeqCst);
                    assert!(
                        slot.write_inflight.swap(false, Ordering::SeqCst),
                        "write completion consumed with no armed in-flight write"
                    );
                    // Release the buffer exactly once, at full
                    // accounting only (the E1 tripwire).
                    assert_eq!(
                        slot.w_slot_released
                            .swap(SITE_FULL_DISPATCH, Ordering::SeqCst),
                        SITE_NONE,
                        "write slot released before full byte accounting (E1 tear)"
                    );
                    slot.pool_releases.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
    }

    #[test]
    fn worker_slot_state_machine() {
        let mut builder = loom::model::Builder::new();
        // Bounded exhaustive run: every interleaving within 3
        // preemptions of the two loop halves. LOOM_MAX_PREEMPTIONS
        // lifts the bound for a deeper soak; `=0` removes the bound
        // entirely (full exhaustive exploration).
        builder.preemption_bound = match std::env::var("LOOM_MAX_PREEMPTIONS") {
            Ok(v) if v == "0" => None,
            Ok(v) => v.parse::<usize>().ok().or(Some(3)),
            Err(_) => Some(3),
        };
        builder.max_threads = 3;
        builder.check(|| {
            let slot = Arc::new(UpstreamSlot {
                generation: AtomicU16::new(GENERATION),
                epoch: AtomicU8::new(0),
                read_inflight: AtomicBool::new(false),
                write_inflight: AtomicBool::new(false),
                delivered: AtomicBool::new(false),
                w_len: AtomicU32::new(0),
                w_off: AtomicU32::new(0),
                r_slot_held: AtomicBool::new(false),
                w_slot_released: AtomicU32::new(SITE_NONE),
                deliveries: AtomicU32::new(0),
                read_arms: AtomicU32::new(0),
                read_dispatches: AtomicU32::new(0),
                pool_takes: AtomicU32::new(0),
                pool_releases: AtomicU32::new(0),
                bytes_sent: AtomicU32::new(0),
                stale_dropped: AtomicU32::new(0),
                cq: Mutex::new(VecDeque::new()),
                dq: Mutex::new(VecDeque::new()),
                loop_lock: Mutex::new(()),
                q_done: AtomicBool::new(false),
            });

            // The CQE half of the worker loop: each pass-block pops and
            // dispatches ONE completion, atomically (the real loop is
            // sequential; arrivals choose what waits in the queue).
            let dispatcher = Arc::clone(&slot);
            let dt = thread::spawn(move || {
                loop {
                    let block = dispatcher.loop_lock.lock().unwrap();
                    let next = dispatcher.cq.lock().unwrap().pop_front();
                    if let Some(cqe) = next {
                        dispatch(&dispatcher, cqe);
                        drop(block);
                    } else if dispatcher.q_done.load(Ordering::SeqCst) {
                        // Checked under the same block as the pop: no
                        // event can land between an empty queue and
                        // q_done.
                        break;
                    } else {
                        drop(block);
                        thread::yield_now();
                    }
                }
            });

            // The inline half: connect completes at submission time AND
            // the engine posts its CQE; queue the deferred delivery,
            // run the end-of-pass drain, then failover — each a loop
            // block.
            let deferred = Arc::clone(&slot);
            let qt = thread::spawn(move || {
                let block = deferred.loop_lock.lock().unwrap();
                deferred.cq.lock().unwrap().push_back(Cqe::Connect);
                deferred.dq.lock().unwrap().push_back((0, GENERATION));
                drop(block);
                // WorkerInner::run's drain of `inline_connected`.
                let block = deferred.loop_lock.lock().unwrap();
                while let Some((slot_idx, generation)) = deferred.dq.lock().unwrap().pop_front() {
                    if !deferred.valid(slot_idx, generation) {
                        continue;
                    }
                    let _delivered = deferred.do_upstream_connected(slot_idx, generation);
                    // if delivered: handler.on_upstream_connected(io)
                }
                drop(block);
                // The handler gives up on this upstream (failover).
                let block = deferred.loop_lock.lock().unwrap();
                deferred.discard_upstream(0, GENERATION);
                deferred.q_done.store(true, Ordering::SeqCst);
                drop(block);
            });

            dt.join().expect("dispatcher");
            qt.join().expect("deferred");

            // ---- final invariants, every interleaving ---------------
            // (d) the connected callback ran exactly once, and the read
            // was armed exactly once (inside that delivery).
            let deliveries = slot.deliveries.load(Ordering::SeqCst);
            assert_eq!(
                deliveries, 1,
                "on_upstream_connected ran {deliveries} times (gate torn)"
            );
            assert!(slot.delivered.load(Ordering::SeqCst));
            assert_eq!(slot.read_arms.load(Ordering::SeqCst), 1, "read armed once");
            // (b) every arm clears: flags end false; the read dispatch
            // swap observed `true` at most once per arm (asserted at
            // dispatch), so count them.
            assert!(slot.read_dispatches.load(Ordering::SeqCst) <= 1);
            assert!(
                !slot.read_inflight.load(Ordering::SeqCst),
                "read flag left armed"
            );
            assert!(
                !slot.write_inflight.load(Ordering::SeqCst),
                "write flag left armed"
            );
            // (a) completions under a bumped epoch are dropped before
            // any state effect (asserted in dispatch); at least the
            // abandoned read's completion is always dropped.
            assert!(
                slot.stale_dropped.load(Ordering::SeqCst) >= 1,
                "the abandoned read's completion must be dropped, not dispatched"
            );
            // (c) byte accounting: offsets track observed writes, and a
            // dispatch-path slot release is only legal at full
            // accounting (failover may abandon a partial buffer).
            let bytes = slot.bytes_sent.load(Ordering::SeqCst);
            assert_eq!(
                bytes,
                slot.w_off.load(Ordering::SeqCst),
                "write completions and offset advance disagree"
            );
            let site = slot.w_slot_released.load(Ordering::SeqCst);
            assert!(site != SITE_NONE, "write slot never returned");
            if site == SITE_FULL_DISPATCH {
                assert_eq!(
                    bytes, W_LEN,
                    "dispatch-path slot release without full byte accounting (E1 tear)"
                );
            }
            assert!(bytes <= W_LEN, "more bytes accepted than the buffer held");
            assert_eq!(
                slot.pool_takes.load(Ordering::SeqCst),
                slot.pool_releases.load(Ordering::SeqCst),
                "pool slot leaked"
            );
            assert!(
                !slot.r_slot_held.load(Ordering::SeqCst),
                "read slot never returned"
            );
        });
    }
}
