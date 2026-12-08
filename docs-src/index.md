# vane documentation

 vane is a deterministic, zero-copy L4/L7 reverse proxy, edge gateway, and micro sidecar for Rust — thread-per-core, share-nothing, io_uring-first with automatic epoll fallback.

## What it is

One platform for three deployments: a standalone reverse proxy (`cargo install vane-proxy`), an edge gateway with ACME and health-checked upstreams, and a micro sidecar that co-located services call over POSIX shared memory with ~2.8 µs round-trips. Hot upgrades hand listeners over via `SCM_RIGHTS` — connections never reset.

## Where to start

- [Architecture](/docs/architecture.html): the control-plane/data-plane split, EBR route swaps, io_uring engines, and the sidecar transport.
- [Quickstart](/docs/quickstart.html): a working vane.toml in three commands.
- [Crates](/docs/crates.html): the eleven workspace crates and their roles.
- [FAQ](/docs/faq.html): kernel requirements, determinism, plugins, and hot upgrades.

## Install

```sh
cargo install vane-proxy
```

Source: [github.com/WyattAu/vane](https://github.com/WyattAu/vane). Rate limiting and circuit breaking reuse the estate's [`throttle-kit`](https://crates.io/crates/throttle-kit) and [`breaker`](https://crates.io/crates/breaker) kits.
