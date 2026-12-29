//! Loom model-checking for the SPSC ring (Tier A concurrency gate).
//!
//! Run: `cargo test -p vane-kernel --features loom --test loom_spsc`
//!
//! The ring itself is `ds_ring::SpscRing` (0.2.0) re-exported; ds-kit runs
//! the full model battery (prefix-of-produced handoff, backpressure,
//! no-loss/no-dup at capacity 2). This file keeps the kernel's own two
//! scenarios green through the re-export, with the CAP-1 shape removed:
//! the sequence protocol's write and consume transitions collide at
//! CAP == 1 (a lost update loom found in ds-kit), so the ring refuses it
//! at compile time and CAP 2 is the smallest honest model.

#![allow(clippy::unwrap_used, clippy::expect_used)]
#[cfg(feature = "loom")]
mod tests {
    use vane_core::spsc::SpscRing;

    #[test]
    fn spsc_handoff_order() {
        loom::model(|| {
            let ring: std::sync::Arc<SpscRing<u8, 2>> = std::sync::Arc::new(SpscRing::new());
            let producer = std::sync::Arc::clone(&ring);
            let consumer = std::sync::Arc::clone(&ring);

            let p = std::thread::spawn(move || {
                // Prefix semantics: pops may precede pushes, so a push can
                // legally land on a full ring — the value comes back and is
                // dropped. The model asserts only on what the consumer saw.
                let _ = producer.try_push(1);
                let _ = producer.try_push(2);
            });
            let c = std::thread::spawn(move || {
                let first = consumer.try_pop();
                let second = consumer.try_pop();
                (first, second)
            });
            p.join().expect("producer");
            let (first, second) = c.join().expect("consumer");
            // Whatever was received must be a prefix of [1, 2]: pops may
            // precede pushes entirely ([], both None), land between them
            // ([1]), or follow both ([1, 2]). A lone 2 or a duplicate 1 is
            // a protocol violation.
            let got: Vec<u8> = [first, second].into_iter().flatten().collect();
            assert!(
                got.is_empty() || got == [1] || got == [1, 2],
                "received {got:?}: not a prefix of [1, 2]"
            );
        });
    }

    #[test]
    fn spsc_full_backpressure() {
        loom::model(|| {
            let ring: std::sync::Arc<SpscRing<u32, 2>> = std::sync::Arc::new(SpscRing::new());
            let producer = std::sync::Arc::clone(&ring);
            let consumer = std::sync::Arc::clone(&ring);

            let p = std::thread::spawn(move || {
                assert_eq!(producer.try_push(7), None, "empty ring accepts");
                // Second push may or may not fit; if full, the value
                // comes back unchanged.
                let _ = producer.try_push(8);
            });
            let c = std::thread::spawn(move || consumer.try_pop());
            p.join().expect("producer");
            let popped = c.join().expect("consumer");
            // A single pop takes the OLDEST slot: 7 whenever anything was
            // accepted, None if it beat both pushes. 8 would mean 7 was
            // overwritten before being read (a lost update).
            assert!(
                popped.is_none() || popped == Some(7),
                "unexpected value {popped:?}"
            );
        });
    }
}
