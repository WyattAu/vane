# Architecture

## How is vane structured?

A Tokio control plane publishes immutable route generations; N pinned data-plane workers consume them. The control plane owns configuration, file/docker/Kubernetes upstream providers, ACME certificates, and health checks, and swaps route generations across cores with epoch-based reclamation (EBR) in well under a millisecond.

```text
control plane (Tokio): providers · ACME · health
  ── publishes route generations (EBR swap) ──▶
worker 0..N: pinned cores, io_uring (mio fallback), slab, fixed buffers
```

## Why thread-per-core, share-nothing?

Pinned workers with slab-allocated sessions and fixed registered buffers remove locks and allocation from the data plane entirely. Commands travel cacheline-padded lock-free SPSC rings. Route lookups are an immutable radix trie: ~220 ns at 10k routes.

## What does the kernel give it?

io_uring with fixed registered buffers — zero per-operation kernel mapping — with automatic mio/epoll fallback on older kernels. For L4 passthrough, kernel splice moves request bytes without them ever entering user space.

## How do services call the sidecar?

POSIX shared-memory rings: a co-located service round-trips the proxy in ~2.8 µs (10× under the 30 µs target). `vane-shm` owns the ring transport, the hot-upgrade handover, and the C ABI (`include/vane_sidecar.h`); the Rust SDK is `vane-client-sdk`.

## How do upgrades work without dropping connections?

Listeners hand over via `SCM_RIGHTS`; route state archives to disk; connections never reset. Zero-loss hot upgrade is a first-class deployment mode, not a best effort.

## Where do filters and plugins live?

Filter pipelines are monomorphized at compile time — no vtable dispatch — with GCRA rate limiting and circuit breaking built in, reusing the estate's `throttle-kit` and `breaker` crates. `vane-plugins` adds a wasmtime sandbox (feature `wasm`) for user extensions.
