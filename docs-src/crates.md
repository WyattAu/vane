# Crates

## Which crates make up vane?

| Crate | Role |
|---|---|
| `vane-kernel` (crate `vane_core`) | io_uring/mio engines, pinned workers, session slab, SPSC rings, splice |
| `vane-proto` | zero-copy HTTP/1.1 (httparse), date cache, response writer |
| `vane-router` | EBR-published radix trie, P2C/RR/least-conn balancers |
| `vane-filters` | compile-time pipelines + GCRA rate limiting, circuit breaking, forwarded headers |
| `vane-control` | config, file/docker/K8s providers, ACME, health checks |
| `vane-shm` | sidecar ring transport, hot-upgrade handover, C ABI |
| `vane-tls` | rustls termination, ALPN, ChaCha20 session-ticket cache |
| `vane-plugins` | wasmtime sandbox (feature `wasm`) |
| `vane-client-sdk` | Rust SDK + `include/vane_sidecar.h` for C/C++ |
| `vane-proxy` (installs `vane`) | the binary: CLI, proxy handler, admin plane |

## Which estate crates does it reuse?

Rate limiting and circuit breaking are built on [`throttle-kit`](https://crates.io/crates/throttle-kit) and [`breaker`](https://crates.io/crates/breaker) — the estate's concurrency-control kits — monomorphized into vane's compile-time filter pipelines.

## Which crate do I depend on as a consumer?

Services calling a co-located vane use `vane-client-sdk` (Rust) or the C ABI header; operators install `vane-proxy`; embedders compose the individual crates (`vane-kernel` for the engines, `vane-router` for routing, `vane-filters` for pipelines).
