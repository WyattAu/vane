//! Cacheline-padded, lock-free SPSC ring for cross-thread signaling (`TH-02`).
//!
//! The implementation is the estate's canonical lock-free leaf:
//! [`ds_ring::SpscRing`] — the padded Vyukov protocol, loom-tested in
//! ds-kit (where the CAP-1 sequence-collision lost update was found and
//! refused at compile time). This module is a re-export shim so the
//! kernel's API surface is unchanged; the algorithm lives in exactly one
//! place (A0 survey absorb: "vane spsc" → ds-ring 0.2.0).

pub use ds_ring::{SpscReceiver, SpscRing, SpscSender, channel};
