# Frequently asked questions

## What kernel does vane need?

io_uring with fixed registered buffers is the fast path; older kernels automatically fall back to mio/epoll. L4 passthrough uses kernel splice, so proxied bytes never enter user space.

## How fast is routing, really?

~220 ns per lookup at 10k routes against an immutable radix trie; generation swaps propagate cross-core via EBR in well under a millisecond. The sidecar transport round-trips in ~2.8 µs against a 30 µs target.

## Does an upgrade drop connections?

No. Listeners hand over via `SCM_RIGHTS`, route state archives to disk, and connections never reset — zero-loss hot upgrade is a deployment mode, not a hope.

## Can I extend it with my own logic?

Two ways: compile-time filter pipelines (monomorphized, no vtable dispatch) for in-process logic, and `vane-plugins` (wasmtime sandbox behind the `wasm` feature) for sandboxed user extensions.

## Does it only speak HTTP?

The data plane is L4/L7: kernel splice for raw TCP passthrough, zero-copy HTTP/1.1 in `vane-proto`, rustls termination with ALPN and a ChaCha20 session-ticket cache in `vane-tls`.

## Who maintains it?

WyattAu, as part of the estate — reusing the `throttle-kit` and `breaker` concurrency kits rather than reimplementing them.
