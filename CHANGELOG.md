# Changelog

All notable changes to vane are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning is
semver.

## vane-kernel 0.10.0: 2026-12-31

Crate versions: `vane-kernel` 0.9.3 → **0.10.0** (the only crate
changed; repo-internal versioning — vane-kernel is not published to
crates.io). The major-version cut that records the engine
consolidation's (PR #3) deliberate public-API removals; required for
the semver gate (`cargo semver-checks --baseline-rev v0.15.0`),
which flagged them as major breaks against 0.9.x (#6).

### Removed

The pre-unification public API, reachable as re-exports and module
paths; deliberate removals, nothing restored:

- **`Poll`** — was `vane_core::Poll`, `vane_core::engine::Poll`
- **`spsc::channel` + `SpscRing`/`SpscSender`/`SpscReceiver`** —
  was `vane_core::spsc::channel` and the `vane_core::{...}` /
  `vane_core::spsc::{...}` re-exports
- **`BufferPool`** — was `vane_core::BufferPool`,
  `vane_core::buffer::BufferPool`
- **`MioEngine`** — was `vane_core::engine::mio_engine::MioEngine`
- **`UringEngine`** — was `vane_core::engine::uring::UringEngine`
- **`engine::{mio_engine, uring}` modules** — was
  `vane_core::engine::{mio_engine,uring}`

## [0.15.0]: 2026-10-21

Crate versions: `vane-kernel` 0.8.0 → **0.9.0**, `vane-control`
0.11.0 → **0.12.0**, `vane-proxy` 0.14.0 → **0.15.0**. The
body-splice release: the HTTP fast path is root-caused, proven, and
default-on; get64k at 2.52× median with the profile flat where the
memmove pair used to own 29.3% of on-CPU time.

### Added

- **HTTP body splice, default-on** (`vane-proxy` 0.15.0 +
  `vane-kernel` 0.9.0). Eligible responses (identity Content-Length
  over plain TCP on both legs, no gzip, not h2, keep-alive) relay
  through a kernel pipe with splice(2): the worker arms readiness
  watches, pumps ingress→pipe→egress under a byte cap, and hands the
  completed transaction back to the handler. get64k A/B (same
  binary, interleaved median-of-3): 34.2k → 86.3k rps median, p50
  178 → 77 µs, p99 834 → 267 µs, zero errors; perf shows the
  copies eliminated. `response_splice` cargo feature + config flag
  default on; TLS, h2, chunked, upgrade/tunnel, keep-alive-close
  and mio-engine responses stay on the copied relay by the
  eligibility gates.
- **`SessionIo::splice_response_body` + `Handler::on_body_spliced`**
  (`vane-kernel` 0.9.0, feature `body-splice`): the handler-side
  seam for the fast path; request the splice, get the completion
  with the moved byte count.
- **`Engine::watch`-based readiness plumbing** reused by the splice
  pump (the 0.8.0 primitives get their first production user).
- **Worker-level body-splice unit tests** (`body_splice_worker_tests`):
  exact byte movement + completion handoff, truncation
  kills-the-session, re-entry/parking rejections; compiled only
  under the `body-splice` feature.

### Fixed

- **The splice pump never completed** (`vane-kernel` 0.9.0): the
  egress loop incremented `moved` but never decremented `remaining`,
  so the completion condition could never fire and the session
  leaked; the "client starves after the first chunk" symptom that
  looked like a kernel byte-loss mystery for two sessions. Found by
  the worker-level unit tests the coverage gate demanded.
- **Truncated-upstream client hang** (`vane-kernel` 0.9.0): an
  io_uring op still submitted on a socket holds a kernel reference
  to the struct file, so `close(2)` alone freed the fd NUMBER
  without closing the socket; no FIN, client hangs forever.
  `close_session` now shutdowns both sockets before close, and the
  truncation path half-closes after flushing queued bytes
  (nginx-style partial relay). Gated repro
  (`truncated_clean_main.rs`) passes.
- **Pool tests serialized** (`vane-proxy`): parallel pool tests
  closing descriptors freed fd numbers that concurrent socketpairs
  re-adopted, racing the liveness probes (~1 CI run in 6).

### Changed

- **`ProxyConfig` is `#[non_exhaustive]`** (`vane-proxy` 0.15.0)
  per the config-struct family rule (feature-compat R2: fields can
  be feature-gated), with a public `ProxyConfig::new` constructor
  for the four required wiring handles.
- **`response_splice` config field** (`vane-control` 0.12.0):
  default ON via an explicit serde default fn; `#[serde(default)]`
  alone would call `bool::default()` (false) and silently keep the
  fast path off.
- Supply-chain: wasmtime 48.0.7 (RUSTSEC-2026-0378/0379),
  rustls-webpki 0.103.16 + webpki-roots 1.0.10
  (RUSTSEC-2026-0381/0382/0383).

## [0.14.0]: 2026-10-18

Crate versions: `vane-kernel` 0.8.0, `vane-proxy` 0.14.0. A
kernel-internals release that exists because the semver gate caught
what a performance experiment did to the public API; exactly what
that gate is for.

### Changed

- **`Op` is `#[non_exhaustive]`** (`vane-kernel` 0.8.0). The engine's
  operation enum is routing-internal: handlers interact through
  `SessionIo` methods and `Handler` callbacks, never by matching
  `Op`, so new operations must not break downstream matches.
  Shipping it with the exhaustive `Token::op` fix below.
- **`Token::op()` decodes every operation** (`vane-kernel`): the
  match previously knew ops 1..=7 and silently mapped anything else
  to `Op::Splice`; a latent trap where any new operation's
  completions would vanish into the wrong dispatcher. It is now
  exhaustive, and a standalone engine test
  (`watch_fires_on_readability`) proves a readiness watch fires
  twice (first data + EOF), pinning the round-trip.
- **`Engine::watch`/`unwatch`** (`vane-kernel` 0.8.0): generic
  multishot readiness primitives with cancellation filtering, with
  the two-firing contract test. Added for (and currently only used
  by) the kernel test suite; the body-splice fast path they were
  built for is recorded as rolled-back in
  docs/perf-arc-2026-10.md, iteration 3; the lean proofs refused
  it (corrupted relay + truncated hang) and the honest state is
  dark until the offset interaction is understood.

### Breaking

- `vane-kernel` 0.8.0: `Op` gained three variants and
  `#[non_exhaustive]`; downstream `match`es over `Op` need a
  wildcard arm.
- `vane-proxy` 0.14.0 tracks it.

## [0.13.0]: 2026-10-17

Crate versions: `vane-proxy` 0.13.0, `vane-control` 0.11.0.
The performance-arc release (iterations 1-2 of
docs/perf-arc-2026-10.md): upstream connection reuse becomes
first-class and observable, and clusters gain gradient-based load
shedding.

### Added

- **Upstream pool telemetry** (`vane-proxy`): `vane_upstream_pool_
  hits_total`, `vane_upstream_pool_misses_total`,
  `vane_upstream_dials_total` and the `vane_upstream_pool_idle`
  gauge. Reuse is the single biggest lever on proxy throughput, and
  until now the reuse ratio was invisible. Measured under c=64 load:
  92.9% reuse (1.24M hits vs 94k dials), zero non-200 in 2.6M
  requests.
- **`runtime.pool_idle_ms`** (default 30000): a pooled upstream
  connection is reusable for this long after it was parked, then
  reaped; a connection the backend has already retired (nginx
  `keepalive_timeout` 60 s, most LBs 60 s) used to be handed out
  anyway, costing the next request a failed attach plus a fresh
  dial. Park reaps expired entries BEFORE refusing room, so a burst
  can no longer evict a connection the next burst would reuse.
- **Adaptive concurrency** (`vane-control` 0.11.0 + `vane-proxy`,
  opt-in per cluster): `[clusters.<name>.adaptive]` installs a
  Netflix-Gradient2 controller (also Envoy's adaptive-concurrency
  family) that tracks the cluster's latency baseline and sheds with
  503 `overloaded` when in-flight requests reach the current limit -
  instead of queueing behind a collapsed backend. Worker-local
  (shared-nothing, no atomics on the request path); rejected requests
  never sample, so shedding cannot poison the baseline. Metrics:
  `vane_cluster_<name>_overload_shed_total` and
  `vane_cluster_<name>_concurrency_limit` (per worker). The lean
  proof caught a real algorithm bug before it shipped: sampling the
  in-flight count AFTER releasing the slot lets the app-limited rule
  eat ~289 of 290 updates on a fast cluster; a limit that never
  grows never recovers; the pre-release count is what Netflix passes.

### Fixed

- **A dropped worker no longer leaks pooled descriptors**; parked
  upstream fds are detached from the engine, so `Drop` now closes
  every idle connection an embedder teardown or failed restart was
  holding.

### Changed

- `RuntimeConfig` and `ClusterConfig` are `#[non_exhaustive]` (the
  config-struct family rule; both are parsed structs, serde builds
  them in-crate). `ProxyConfig` deliberately stays exhaustively
  constructible; it is the programmatic embedder API; and gains a
  `Default` so tests and embedders can write struct-update literals.
- The development pool test suite caught a silent-total-failure bug
  during development: `get_mut` instead of `entry` disabled parking
  for every backend's first connection; pooling would have done
  nothing while every test that only checked "it runs" stayed green.

### Benchmarks

Fresh quiet-window runs (load 4-7, loadgen, h1 c=64, 2 workers,
medians of 3): 86.7-91.1k rps (p50 ~129 us), zero non-200 across all
windows; the pool changes are throughput-neutral within the ~3%
host drift, stated rather than tuned around. Full table and the
reuse evidence in docs/benchmarks.md.

## [0.12.0]: 2026-10-17

Crate versions: `vane-proxy` 0.12.0, `vane-tls` 0.6.0,
`vane-control` 0.10.1. The research-loop release, part two
(iterations 6-10 of docs/research-loop-2026-10.md): the post-quantum
feature train, two fuzz-found fixes, and the closed ten-iteration
verdict ledger.

### Added

- **`post-quantum` cargo feature** (`vane-tls` 0.6.0, forwarded by
  `vane-proxy` 0.12.0): installs the aws-lc-rs crypto provider with
  rustls's `prefer-post-quantum`, making X25519MLKEM768 the
  highest-priority key-exchange group on every TLS listener AND the
  h3/QUIC endpoint. This is the harvest-now-decrypt-later defense
  Chrome and Cloudflare negotiate by default, applied to the leg that
  actually carries attacker-visible plaintext. Off by default; the
  ring build is unchanged, and switching providers needs cmake to
  build, so the switch is a deliberate build choice.
  - With both provider features compiled, rustls refuses to auto-pick
    a process default, so a `ctor` in `vane-tls` installs aws-lc-rs
    before `main` in every binary that links the crate (production
    startup installs it explicitly too; the test binaries needed it
    and now cannot forget it).
  - Lean proof: `pq_provider_offers_x25519_mlkem768` asserts the PQ
    hybrid leads the installed provider's kx list iff the feature is
    on; the h3 suites pass over a PQ-negotiated QUIC handshake.

### Fixed

- **Nameless xDS clusters are rejected at decode** (`vane-control`,
  fuzz-found). A `Cluster` message with an empty `name` has no valid
  proto (field 1 is required) but previously produced a snapshot keyed
  by `""`; two such clusters collapsed onto one key, and the
  resulting route pointed nowhere. `decode_cluster` now returns `None`
  for an empty name. Regression seed in
  `fuzz/corpus/regression/xds_nameless_cluster`.
- **Access records now carry the client's inbound trace id**
  (`vane-proxy`). The request span continued an inbound
  `traceparent`, but the access log emitted a freshly generated id -
  so log records and spans could not be joined for any request that
  arrived with tracing. `ctx.trace` is now seeded from the parsed
  header. E2E proof: `access_log_correlates_inbound_traceparent`.

### Research ledger (docs/research-loop-2026-10.md)

Iterations 6-10 closed the arc: post-quantum KEX (ADOPT, shipped
above), the zero-copy path (KEEP; registered fixed buffers + splice
stay; SEND_ZC and ZC-Rx parked with measured triggers), xDS
subscriptions (KEEP SotW ADS; delta parked behind a 10k-resource or
resource-TTL trigger), observability (KEEP + the trace fix above),
and proof methods (KEEP + the HTTP Garden integer-parser quirks
pinned as regression tests). Every parked item names the measurement
that would reopen it.

## [0.11.0]: 2026-10-16

Crate versions: `vane-proxy` 0.11.0, `vane-control` 0.10.0,
`vane-router` 0.7.0, `vane-proto` 0.7.0. The research-loop release
(iterations 1-5 of docs/research-loop-2026-10.md).

### Security

- **Chunked-body segmentation could change where a body ends**
  (`vane-proto`). The nightly deep fuzz found an input where the
  scanner declared the body complete byte-by-byte but incomplete fed
  whole; a segmentation-dependent verdict, i.e. a request-smuggling
  primitive. `take_line` now searches the virtual join of carry+data
  with exact consumed-accounting, and the LINE_CAP rule is a property
  of the line rather than of the segmentation. The 10149-byte crash
  input ships as a regression corpus seed; the whole-vs-dripped
  assertion is the standing tripwire.
- **Malformed chunked bodies no longer parse their tails as new
  messages** (`vane-proxy`, `vane-proto`). An invalid chunk size line
  or an over-long line now marks the scan malformed and the
  connection CLOSES; request side, inline-body side, and the
  response relay side (which also stops reusing either connection).
  This is the Akamai CVE-2025-66373 class.
- **HTTP/2 CONTINUATION-flood triple bounds** (`vane-kernel`):
  fragments past the advertised SETTINGS_MAX_HEADER_LIST_SIZE are a
  PROTOCOL_ERROR connection error (not a buffered informative
  response; the Apache CVE-2024-27316 lesson); a CONTINUATION larger
  than max_frame_size is FRAME_SIZE_ERROR; more than 64
  CONTINUATIONs per block is PROTOCOL_ERROR (the zero-length-frame
  bypass, Netty CVE-2026-33871).
- **TE framing obfuscation rejected** (`vane-proto`): a
  Transfer-Encoding value OPENING with whitespace (Kettle desync-
  delusion) or any TE on an HTTP/1.0 request (Pingora CVE-2026-2835
  class) is ConflictingFraming → 400.

### Changed

- **P2C is weight-aware** (`vane-router`): effective load =
  in-flight/weight, cross-multiplied; previously `policy = "p2c"`
  silently ignored backend weights.
- **Outlier ejection is capped** (`vane-router`,
  `outlier.max_ejection_percent`, default 50%, at least one host): a
  shared-cause transient can no longer eject an entire cluster.
- **ACME renewal is expiry-gated** (`vane-control`): the loop reads
  the stored leaf's validity hourly and re-issues only past
  `renew_at_fraction` (previously it re-issued daily with no check,
  colliding with Let's Encrypt's 5-duplicates-per-week limit).
- **The h3 edge rejects 0-RTT by design** (documented at the accept
  path): no replay protection in 0-RTT (RFC 9308 §3.1), and RFC 8740
  only blesses idempotent methods.
- **rustls 0.23.46 / wasmtime 48.0.6** advisory bumps.
- **The nightly deep fuzz now completes**: event-scoped concurrency
  groups (a push no longer cancels the 2.5 h schedule run), a 200
  minute ceiling, and workflow_dispatch; and its first completed run
  found the chunked bug above.

## [0.10.1]: 2026-10-14

Crate versions: `vane-proxy` 0.10.1, `vane-control` 0.9.1.

### Fixed

- **The ACME renewal loop re-issued certificates daily with no expiry
  check** (`vane-control`). `spawn_renewal` slept 24 hours and called
  `obtain_certificate()` unconditionally; and `renew_at_fraction`,
  the documented 2/3-lifetime threshold, was dead config: parsed,
  defaulted, never read. Against Let's Encrypt's duplicate-certificate
  limit (5 per week for the same names), a deployment broke its own
  renewals on day 5 of uptime and then failed forever. The loop now
  reads the stored leaf's validity hourly and re-issues only once the
  configured fraction of the lifetime has elapsed; missing or
  unparsable material always renews. Hourly (not daily) is what makes
  short-lived certificates viable: at the 2/3 point of a 6-day
  certificate the loop holds ~48 retry opportunities of margin.

## [0.10.0]: 2026-10-13

Crate versions: `vane-proxy` 0.10.0, `vane-control` 0.9.0,
`vane-proto` 0.6.0. (`vane-kernel` 0.7.0 and `vane-filters` 0.6.0 are
unchanged from 0.9.0.)

### Added

- **PROXY protocol v1/v2** (`listeners.proxy_protocol = true`): the
  client-IP contract for vane deployed behind an L4 load balancer (AWS
  NLB, HAProxy, Cloudflare). Every connection on an enabled listener
  must open with a PROXY protocol header, and vane attributes the
  connection to the address it carries; X-Forwarded-For, access
  records, and filter contexts name the ORIGINAL client instead of the
  balancer. The header precedes the TLS handshake (the case that
  breaks naive implementations), which the e2e suite exercises with a
  real rustls handshake after the header.
  - Trust is the operator's declaration, matching vane's
    untrusted-X-Forwarded-For posture: enable it only where every
    sender is the trusted fronting proxy.
  - The header is REQUIRED on an enabled listener (do not mix modes):
    a plain request or a malformed header closes the connection with
    no response.
  - Bounded by design: a v2 payload over 4 KiB is refused (a peer
    cannot pin memory dribbling a partial header), and a v2 LOCAL
    header (health checks) claims no address; the real socket peer is
    kept.
- `quinn-proto` bumped to 0.11.19 (RustSec advisories against 0.11.17
  in the QUIC transport layer; vane's h3 suites re-run green on the
  fix).

### Changed

- `ListenerConfig` is `#[non_exhaustive]` with a `Default`
  (`vane-control`): config structs grow (h2c, h3, and now
  `proxy_protocol` were each added after the first release), and this
  makes the NEXT field addition a non-event instead of a breaking
  change. Construct with `ListenerConfig::default()` plus field
  assignment; struct expressions are refused cross-crate by design.
  Version bumps in this train (`vane-proto` 0.6.0 for the new
  `proxy_protocol` wire module, `vane-control` 0.9.0,
  `vane-proxy` 0.10.0) are the semver cost of the feature.

## [0.9.0]: 2026-10-11

Crate versions: `vane-proxy` 0.9.0, `vane-control` 0.8.0,
`vane-kernel` 0.7.0, `vane-filters` 0.6.0 (first version off the
workspace train; it is the crate that changed).

The coverage arc closed this release: quality/coverage reads 90.19%
against the 90% Tier A bar, and every CI gate is green. What closed it
was not coverage-chasing; the dark lines were hiding the defects
below.

### Fixed

- **Tunnel bytes that arrived with the 101 response head were dropped**
  (`vane-proxy`). `relay_body` had no `Tunnel` arm, so its catch-all
  relayed nothing; bytes coalesced into the same read as the upgrade
  head vanished, and the stream ended short. On loopback with separate
  writes the case never occurs; CI's slower runners coalesce segments,
  which is where the byte-exact tunnel test failed ("pattern mismatch
  at 0, got 3"). `relay_body` now relays tunnels like chunked, and
  `upgrade_with_coalesced_tunnel_bytes_loses_nothing` pins the case
  deterministically (head + first data bytes in one write).
- **The h1 circuit breaker could not see the failures it exists for**
  (`vane-proxy`, `vane-filters`). A backend that accepted the request
  and closed without answering; the most common "backend is gone"
  signature; counted as nothing; resets, dial failures and timeouts
  counted. `note_upstream_failure` now serves all of them.
- **Debug stderr prints in hot paths**: `request_body` (every body
  through an h2up cluster) and `upstream_flush` printed unconditionally
  to stderr; leftover instrumentation from the previous release's
  h2up investigation, invisible to tests because tests never assert on
  stderr.

### Changed

- **The circuit breaker is process-wide** (`vane-proxy`). The gate was
  built per worker, so a dead backend cost `threshold × workers`
  failures before the whole process stopped dialing it, and each worker
  kept hammering a backend the others had ejected. One gate is now
  shared by every worker (keyed by the metrics registry, so embedders
  and tests keep independent state).
- **Breaker policy is explicit and anti-flap** (`vane-filters`,
  `breaker` 1.0 → 2.0). Trip on a 50% failure rate over a full 20-call
  window; the 5-failure-streak rule is off; with the gate shared, a
  sub-second backend blip used to trip it and hold the circuit open for
  30 s. Now: 5 s open window, at most 3 half-open probes, 2 successes
  to close. A handful of failures ejects nothing; a backend failing
  half its calls is ejected and re-probed within seconds. `chaos_breaker_flap`'s
  SLO was rewritten to what a breaker legitimately promises (traffic
  flows, down windows yield gateway errors, recovery happens); called
  out because weakening a test is never free.
- **RFC 9218 SETTINGS_NO_RFC7540_PRIORITIES** (`vane-kernel`): values
  greater than 1 are now a PROTOCOL_ERROR connection error (RFC 9113
  §6.5.2; the setting is a bool); previously every value was silently
  accepted. vane also declares the setting (value 1) once in its first
  SETTINGS frame, which is accurate: PRIORITY frames are validated but
  never acted on. The public `Setting` enum is unchanged (additive
  accessors only); an earlier variant addition was correctly rejected
  by cargo-semver-checks as breaking.
- **Config tables reject unknown fields** (`vane-control`): every
  user-authored table (19 of them; the top-level document stays
  permissive for forward compatibility) now carries
  `deny_unknown_fields`; a typo like `challenge = "http-01"` (the
  RFC 8555 spelling the enum then lacked) is a load error naming the
  field, not a silently ignored line.

### Added

- In-process **mock ACME v2 server** harness: the full issuance flow
  (directory → newAccount → newOrder → http-01 → finalize → chain
  download) against a server that decodes and verifies our JWS
  protected headers the way a real CA would. No docker, ~0.03 s; the
  pebble e2e stays for the full stack.
- **h3 → h2 upstream relay** e2e: the only vane path where QUIC meets
  HTTP/2 had no coverage.
- **xDS decode matrix through the real client loop**: LDS attachment,
  EDS endpoint overrides, SDS secrets, and the NACK branch; the loop
  previously only ever decoded CLUSTER and ROUTE in tests. One
  asymmetry surfaced and is documented rather than changed: malformed
  EDS/SDS resources are skipped silently while malformed
  LDS/CDS/RDS NACKs (an empty endpoint set is a legitimate
  scale-to-zero, so EDS leniency looks deliberate).
- Startup failure contracts: a standby pointed at a handover socket it
  cannot create, and a config whose listener port is already bound,
  both exit 1 cleanly instead of hanging.
- `strip_prefix` path rewriting asserted against what the upstream
  receives (all three branches), and mesh SPIFFE chain extension
  (verified caller appends to the forwarded chain; unverified callers
  cannot inject hops).
- Kernel h2 unit tests for the credit oracles (budgets, windows, direct
  reserve), peer GOAWAY observability, control-frame shapes, and the
  SETTINGS validation edges above.
- `scripts/h2spec_run.sh` fetches h2spec v2.6.0 on demand with a pinned
  SHA-256, and `bench_compare.sh` fetches Caddy 2.10.2 / Traefik 3.5.4
  the same way; all spec/bench artifacts now live under
  `${VANE_ARTIFACTS:-/var/tmp/vane-artifacts}` instead of a `/tmp`
  path this host wipes on restart (a gate that degrades to "binary
  missing" is not a gate). The `Enforce Tier A threshold` CI step now
  uses `cargo llvm-cov report` on the measurement the job actually
  took instead of re-running the workspace with `--skip` filters that
  cargo-llvm-cov mangles into run-only filters.

## [0.8.0]: 2026-10-07

Crate versions: `vane-proxy` 0.8.0, `vane-control` 0.7.0,
`vane-kernel` 0.6.0.

### Security

- **HPACK string-length arithmetic overflow** (`vane-kernel` h2). A
  12-byte crafted header block drove `decode_int` to `u64::MAX - 1`, so
  `len_pos + len` overflowed: a panic in any overflow-checked build, and
  in release a wrap to a *valid but wrong* range; the decoder would
  copy bytes the declared length never described. Found by the 600 s
  nightly `hpack` fuzz run; fixed with checked arithmetic, and the
  minimized input is kept as three unit tests plus a tracked regression
  seed.
- **DER SAN walk slice overrun** (`vane-tls`). `spiffe_id`; which
  parses the peer-presented leaf certificate during the TLS handshake -
  indexed directly at the one step of the DER walk where every sibling
  used `get()`, so a GeneralName with an over-long length panicked.
  Found by a same-class sweep after the HPACK fix. `der_header` now
  rejects any TLV whose declared length exceeds the buffer it was read
  from, which bounds every caller at the source.
- New `cert_san` fuzz target covers the DER walk: it takes fully
  peer-controlled bytes and no target watched it (5.6 M runs clean
  after the fix).

### Fixed

- **k8s provider ignored the chart's own `namespaces` default**
  (`vane-control`). `namespaces = ["*"]` (or an empty list); the
  documented default in vane's Helm chart; was forwarded as a literal
  namespace name and matched nothing: zero routes, permanent 503s.
  `["*"]` and `[]` now watch all namespaces.
- **CI repairs**: the fuzz regression-seed gate never actually ran
  (wrong corpus path); fuzz ran on stable where the profile needs
  nightly; the helm template step redirected into a directory GitHub
  runners do not have; the fuzz targets were never compiled by any gate
  (`fuzz/` is its own workspace) and one did not compile; kind-smoke
  got its first green run (leftover-cluster cleanup, corrected upstream
  args, diagnosable cluster-creation failure).
- `h3_client` was compiled even without the `h3` feature; the
  `--no-default-features` build was broken.

### Added

- **`[runtime] buffer_size`** (`vane-control` 0.7.0, `vane-kernel`
  0.6.0). The relay's buffer slot size is now a knob (default 4096,
  validated `[512, 65536]`): read/write lengths derive from it in both
  engines and the backpressure thresholds scale with it, so operators
  trade per-connection memory for syscalls-per-byte. Verified with the
  h1 boundary sweep at the 512-byte minimum and io_uring end-to-end at
  16 KiB. Measured on the one leg the default loses (64 KiB bodies: 16
  slot round trips per response): +30% median throughput at 16384 -
  docs/benchmarks.md.
- **Tunnel backpressure proof**: the 101-upgrade arm (WebSocket et al.)
  now has the same stalled-reader proof the h1 relay has; 8 MiB
  floods in both directions, byte-verified.
- **`tools/loadgen`**; the benchmark load generator now lives in-repo
  (own workspace, `publish = false`) instead of an untracked scratch
  crate under `/tmp/opencode`: h1/h2/h3 clients with a shared 13-field
  output contract, `certgen`, and a configurable upstream. Other
  projects can clone it standalone. `scripts/bench.sh` moved off `ab`,
  and `scripts/bench_compare.sh` gained POST 4 KB / GET 64 KB breadth
  legs routed through every compared proxy.

## [0.7.0]: 2026-10-06

Crate versions: `vane-proxy` 0.7.0, `vane-proto` 0.5.5,
`vane-router` 0.6.1, `vane-control` 0.6.1.

### Added

- **Per-route CORS at the edge** (`[[routes]] cors`). Preflights
  (`OPTIONS` + `Access-Control-Request-Method`) are answered at the
  edge with 204 and the upstream is never dialed; a preflight is exempt
  from the route's method allowlist, since a browser will not send the
  real request if the preflight fails. Actual requests are proxied
  normally with the response headers injected into the upstream's head,
  and `Vary` is *merged* with the upstream's own rather than
  duplicated. `allow_origins = ["*"]` emits the wildcard, except with
  `allow_credentials`, where the fetch spec requires a named origin. A
  request with no `Origin`, or one outside the policy, is relayed
  untouched; the browser is the enforcement point, so the common
  non-CORS path allocates nothing. Per-route, and hot-reload applies
  with the rest of the routes.
- `vane_proto::chunked::ChunkedScanner`; incremental chunked-transfer
  decoder (new public module).
- `vane_router::CorsPolicy`; a resolved CORS policy (new public type).

### Fixed

- **A client that read slowly could deadlock the relay permanently.**
  Upstream reads are throttled while the client-bound write queue is
  backed up, and nothing ever resumed them; the throttle was a one-way
  door. Once the queue passed 8 KiB the response simply stopped arriving:
  the client waited for the rest of a body vane would never fetch, until
  its read timeout fired. Any pause long enough to cover 8 KiB of
  traffic triggers it (a mobile link, a GC pause, a busy loop). This is
  the root cause of the "large body streaming stall" family tracked
  across a dozen earlier attempts in `docs/h2-streaming-flake.md`.
- **Chunked framing is now decided by the grammar, not a content scan.**
  Both directions looked for `0\r\n\r\n` inside each read. That
  sequence is legal *inside* chunk data (any base64 blob, a compressed
  payload, text with a NUL) and can straddle two reads. On the response
  side that truncated bodies or hung the relay; on the request side it
  additionally left the remaining bytes to be parsed as the next request
  head on the same connection; a desync, and a smuggling vector when
  the backend frames the same bytes differently.
- **An upstream response head split across TCP segments returned 502.**
  TCP carries no message boundaries, so a valid head prefix is now
  accumulated instead of being treated as a malformed response.
- **Edge-generated responses replayed on the next keep-alive
  transaction.** Intake appends the request head to the connection's
  parse buffer and only the upstream path drains it, so every response
  generated before that point left the head in place: rate-limit and
  breaker short-circuits, plugin rejects, no-healthy-upstream,
  circuit-open and CORS preflights all made the *next* request on that
  connection re-parse the stale head and receive the previous response.
  Edge responses now consume the head; a request that declares a body is
  closed after the reply, since vane never read that body.
- **A gzipped response never terminated an h2 stream.** The head rewrite
  strips `Content-Length` (the compressed length is not known up front),
  so the shim had no way to derive END_STREAM and the response ended
  with the connection close; a broken stream. The same path also never
  accounted for body bytes that arrived with the head, so the gzip
  trailer was dropped and the deflate stream left incomplete.
- **An h2 upstream response never terminated the downstream stream** -
  the same missing-END_STREAM class, because an h2 response is framed by
  h2 rules and normally carries no `Content-Length` for the shim to count
  against.
- **A gzip feed that produced no output was framed as a chunk.**
  `chunk(&[])` is literally the terminal `0\r\n\r\n`, so any response
  whose input deflate held back was truncated mid-body.
- Unconditional `eprintln!` debug prints removed from hot paths: one per
  h2 DATA/HEADERS/WINDOW_UPDATE frame, two per accepted h2c connection,
  two per mirrored request. They now compile out without the `vane_dbg`
  feature instead of taking a stderr lock per frame.

### Tests

- **Read-boundary sweeps.** Every response split point across
  Content-Length, chunked, gzip and an h2 downstream; the same on the
  request side, twice per keep-alive connection; and across the h2
  upstream leg with the h2 backend driven by vane's own server shim.
  Loopback almost always coalesces a small response into one read, so
  every boundary defect above passed the suite indistinguishably from a
  correct relay. Reverting each fix fails a distinct sweep.

## [0.6.1]: 2026-10-05 (vane-proxy)

- Allocation tranche 2: reusable path/host buffers on the relay, so the
  per-request head scratch is allocated once per connection instead of
  once per request (RSS 225 MB → 205 MB on the plain benchmark shape).
- Release hygiene: this release corrects the version ordering; a
  `v0.5.7` tag had been cut after `v0.6.0`, so the tranche above would
  otherwise have shipped under a patch number that postdated a minor.

## [0.6.0]: 2026-10-04 (vane-control, vane-router, vane-proxy)

The adoption release.

- **Config hot-reload.** `vane run` watches the config file (notify,
  with a 30 s poll and an mtime debounce). A valid changed config
  re-applies routes, clusters and health through the same reconciler
  path as xDS; no restart. An invalid config keeps the previous
  generation and is logged. Listener changes remain startup-bound and
  are logged as restart-required.
- `[[routes]] retry`; `max_attempts` and `retry_5xx`. A 5xx retry
  replays the stored request head through the existing failover
  machinery; idempotent bodyless requests only (GET/HEAD/PUT/DELETE),
  capped by `max_attempts`.
- `mirror = "shadow-cluster"`; a fire-and-forget copy of each request
  to a named cluster, on a detached thread. Never delays or fails the
  real response; a down shadow is invisible to callers.

## [0.5.7]: 2026-10-05, superseded

The `v0.5.7` tag was cut on 2026-10-05, after `v0.6.0`, and re-issued
as `v0.6.1`,
which carries the same allocation-tranche work. Kept as a tag because
it was pushed; crates.io only ever saw 0.6.1.

## [0.5.6]: 2026-10-04 (vane-proxy)

- The circuit breaker `Arc` is cached per connection, keyed by cluster,
  instead of being resolved per request (~2.5% relay CPU).

## [0.5.5]: 2026-10-04 (vane-proxy)

- Zero-copy relay dial: the request-head buffer is taken and restored
  rather than cloned per request (+2-4% h1, RSS -4% / -41% depending
  on shape).
- Rate limiting is opt-in. The per-request GCRA is not run unless
  `[rate_limit]` is configured (~2% relay CPU).

## [0.5.4]: 2026-10-03 (vane-proto, vane-proxy)

- Security, from fuzzing: a length-varint overflow in the protobuf
  decoder and an unvalidated status range in the h1 pool response
  parser, both fixed with regression tests. Fuzz coverage extended to
  ten targets, including `h2_conn_server`, `xds_decode` and
  `h1pool_response`.
- `SECURITY.md` published with a reporting policy.

## [0.5.3]: 2026-10-03

- Three stacked h2 bugs refused or dropped every request after the
  first: the kernel counted closed streams without pruning them, the
  shim and kernel diverged on stream state, and `resp_done` was never
  reset. The h2 edge went from 1 to 32.7k req/s; h2spec 145/145 in
  strict mode is preserved.

## [0.5.2]: 2026-10-03 (vane-proxy)

- Pooled h1 upstream client for the h3 edge, shared by the mesh path
  (+85% on the mesh benchmark).

## [0.5.1]: 2026-10-03 (vane-control, vane-proxy)

- Full LDS: listener decode plus the multi-RDS attachment merge.

## [0.5.0]: 2026-10-02

- Mesh operations: bridge metrics, identity chaining.
- SDS: control-plane-delivered TLS secrets.

## [0.4.1]: 2026-10-02

- SPIFFE identity propagation for mesh callers, and a multi-listener h3
  fix.

## [0.4.0]: 2026-10-02

Mesh over QUIC, across all 11 crates: SVID rotation for the h3 bridge,
`mesh.http3`, and SPIFFE enforcement on the h3 edge. h2spec 145/145 in
strict mode.

## [0.3.1]: 2026-09-29 (vane-proxy)

- HTTP/3 upstream bridge: h3 to backends, with a shared endpoint,
  connection reuse and health ownership.

## [0.3.0]: 2026-09-28

### Changed

- **HTTP/3 promoted out of experimental; the `h3` feature is now
  default.** The published binary serves h3 (QUIC) listeners and the
  Alt-Svc advertisement out of the box, matching the h2 promotion in
  0.2.3. Compile it out with `default-features = false` or
  `features = ["h2"]`.

### Fixed

- **h2 stream-level WINDOW_UPDATE overflow is now a stream error**:
  the offending stream is reset with an in-band
  `RST_STREAM(FLOW_CONTROL_ERROR)` (RFC 7540 §6.9) and the connection
  survives; previously it tore the whole connection down. h2spec
  137/138 (the one documented divergence: lenient idle-stream
  WINDOW_UPDATE, required by the h2 crate client's early credit
  grants).
- **chunked_relay_h2_to_h1 un-quarantined**: the window-overflow
  accumulator had double-counted the initial 65,535 window and
  FLOW_CONTROL_ERROR'd the client's legitimate early grant. With the
  0-based accumulator the relay passes and the streaming suite is
  green (16/16 ×3).
- Idle-stream WINDOW_UPDATEs are applied (not rejected) via the
  retired-stream accumulator and merged into the stream window when
  the stream opens.

### Added

- **Snapshot-driven listener TLS rotation (LDS parity, TLS
  dimension).** `XdsSnapshot.listeners` carries
  `{ address, cert, key, client_ca }`; the admin plane swaps the
  pre-bound listener's TLS slot live; certificate rotation via
  control plane, same hot-swap the file watcher performs. An address
  that is not a pre-bound TLS listener is rejected with `400` (xDS
  never binds ports).
- h3spec harness (`scripts/h3spec_run.sh`) + calibration against the
  h3 crate's own reference server (identical 48 error-case failures
  upstream; documented in `docs/h3-design.md`).

## [0.2.3]: 2026-09-26 (vane-proxy only)

### Fixed

- **HTTP/2 is now a default feature.** The 0.2.2 installable binary was
  built without it, and `h2c = true` listeners silently hung: the h2
  promotion code is feature-gated, so connections were accepted and
  then never answered. h2c listeners now work out of the box, and
  startup fails fast with a clear message if the feature is compiled
  out while h2c is configured.
- h2spec v2.6.0 run against the h2c listener: 112/138 pass. The 25
  remaining failures are missing protocol validations (frame-size
  limits, idle/closed-stream rules, pseudo-header rules,
  content-length mismatch); worklist in `docs/h2-conformance.md`.

## [0.2.2]: 2026-09-25 (vane-proxy only)

### Added

- **EDS endpoint merge** in `vane xds-client`: ClusterLoadAssignment
  resources are decoded (`envoy::decode_cla`) and override the inline
  CDS endpoint sets per cluster name; an EDS update re-publishes the
  snapshot so endpoint drift applies without config changes.
  (vane-proxy 0.2.1 carried only the RDS-after-CDS ordering fix.)
- Stray xds-client debug prints removed.

## [0.2.1]: 2026-09-21

### Fixed: xDS interop (found by the go-control-plane interop test)

- `DiscoveryRequest` wire fields were swapped: `version_info` is field
  1 and `node` is field 2 (envoy/service/discovery/v3/discovery.proto).
  Real management planes saw `node` as empty and never matched the
  snapshot; NACK `error_detail.message` also corrected (field 2 of
  google.rpc.Status, was 3).
- Envoy `Cluster` endpoint decoding: `load_assignment` is field 33 in
  the current v3 API (field 4 is `connect_timeout`),
  `ClusterLoadAssignment.endpoints` = 2,
  `LocalityLbEndpoints.lb_endpoints` = 2, `Address.socket_address` = 1,
  and `SocketAddress.port_value` = 3. The decoder previously only
  worked against self-encoded fixtures with invented field numbers -
  backends decoded as empty against go-control-plane.
- `vane xds-client` now subscribes RDS only after the CDS ACK: real
  management planes answer watches independently, and an RDS response
  arriving before CDS was mapped into a snapshot with an empty cluster
  set that the admin plane rejected.

### Added

- `interop/ads`: a go-control-plane-based ADS management-server
  fixture + local test driving `vane xds-client` against it end to
  end (route live in ~1 s).

### Renamed (crates.io)

- `vane-core` → **`vane-kernel`** and the installable package
  `vane` → **`vane-proxy`**: the crates.io names `vane`/`vane-core`
  are owned by an unrelated project. Library and binary names are
  unchanged (`cargo install vane-proxy` installs `vane`); published
  on crates.io as 0.2.0 alongside the rest of the workspace.

### Security

- Request-smuggling hardening: ambiguous request framing is rejected
  with `400`; `Content-Length` + `Transfer-Encoding` together,
  duplicate `Content-Length` (even self-consistent), multiple
  `Transfer-Encoding` headers, and transfer codings that do not end in
  `chunked` (vane-proto `ParseError::ConflictingFraming`).
- `Transfer-Encoding` is now treated as hop-by-hop on the h1 edge: the
  upstream head re-emits a normalized `Transfer-Encoding: chunked`
  instead of relaying the client's value verbatim.
- Inbound `X-Forwarded-For` / `X-Forwarded-Proto` / `X-Forwarded-Host`
  are stripped before the edge appends its own (spoofed values no
  longer reach upstreams).
- `X-Forwarded-Proto` reflects the terminating listener: `https` on
  TLS listeners (was hardcoded `http`).
- Admin plane: optional bearer-token auth via `[admin]
  auth_token_file` or the `VANE_ADMIN_TOKEN` env var; requests without
  a matching `Authorization: Bearer <token>` get `401` (constant-time
  compare). Default bind remains `127.0.0.1:9100`.
- `/readyz` now reports real readiness (`503` + JSON until routes are
  loaded and listeners are bound); `/healthz` liveness is unchanged.
- Added `SECURITY.md` and `THREAT-MODEL.md` (STRIDE per surface).

### Added

- **Mesh mTLS (docs/mesh-mtls-design.md)**: cluster `mesh` upstream
  identities; the proxy presents a SVID, requires the backend to
  chain to the mesh CA (ALPN `vane-mesh`), and enforces the backend's
  SPIFFE URI SAN prefix after the handshake; verification failure
  answers `502` while the response is unsent (TLS-or-nothing).
- **SPIFFE Workload API source**: cluster `mesh.svid_socket` fetches
  the X.509 SVID from the agent at startup and a watcher
  re-materializes the PEM cache on every agent push; rotation with
  no restarts. First fetch is fail-closed.
- **Per-route caller authorization**: routes gain
  `allowed_spiffe_prefixes`; with `listeners.tls.client_ca` set the
  listener requires client certificates and non-matching callers get
  `403` (missing certs fail the handshake with
  `certificate_required`).
- **xDS control plane (docs/xds-grpc-transport.md)**: hand-rolled
  gRPC/protobuf wire codecs (no prost/tonic), ADS session state
  machine with per-type ACK/NACK, a blocking ADS client over the
  engine's h2, Envoy `Cluster`/`RouteConfiguration` decoding into
  router snapshots, and the `vane xds-client` subcommand publishing
  snapshots to the admin plane. E2E-verified against a fake
  management plane: hand-encoded Envoy resources drive live
  host-scoped routing.
- **Kubernetes**: watch mode and a multi-namespace Gateway API
  operator (`vane gateway-operator`).
- **Compression**: downstream gzip on h2 edges (cluster
  `compression`).
- **Chunked upstreams**: `Transfer-Encoding: chunked` request bodies
  are re-framed and relayed to h2 upstreams.

### Fixed

- TLS streaming corruption: rustls' writer backpressure silently
  dropped plaintext on partial writes (16 KiB record-sized pieces +
  eager ciphertext drain + fatal errors at all TLS write sites).
- Upstream write backpressure: overflow under CPU starvation closed
  sessions mid-stream; upstream-bound bytes now defer and flush in
  512 KiB chunks gated on queue-drain (16 MiB runaway guard).
- h2 upstream: bodyless requests (no/zero `Content-Length`) set
  END_STREAM on HEADERS; gRPC trailer relays complete again.
- TLS listeners: handshake failures now flush rustls' queued alert
  before close (a cert-less mTLS client sees `certificate_required`
  instead of hanging), and early-exit replies (405) close the session
  instead of holding sockets until the idle deadline.

### Documentation

- `docs/h2-streaming-flake.md`: full evidence dossier for the
  streaming corruption + the remaining suite-sequence wedge
  (quiet-box forensics; fix candidates listed).
- `docs/xds-grpc-transport.md`, `docs/mesh-mtls-design.md`,
  `docs/h3-design.md`: designs with milestone status.
- `docs/config.md`: `mesh` (incl. `svid_socket`), `compression`,
  `outlier`, `h2c`, and route `allowed_spiffe_prefixes` reference.

## [0.1.0]: 2026-09-09

First tagged release of the full implementation.

### Engine (vane-core)

- Thread-per-core pinned workers (share-nothing), timer wheel, graceful
  drain with deadline
- `AsyncEngine` completion abstraction with two backends: **io_uring**
  (fixed registered buffers, optional SQPOLL, multishot accept, splice
  readiness via `PollAdd`) and **mio** (edge-triggered epoll/kqueue
  fallback with identical completion semantics)
- Upstream connection lifecycle: dial/connect-completion, detached-fd
  pooling primitives (`attach`/`detach` with epoch invalidation for
  stale completions), graceful half-close, deferred FIN on drain
- Generational session slab, fixed buffer pools (kernel-registered on
  io_uring), cacheline-padded lock-free SPSC command rings (loom
  model-checked), kernel `splice(2)` L4 passthrough
- Handler trait with `DeadlineReason`-aware timers; per-worker
  connection gauges

### Protocol (vane-proto)

- Zero-copy HTTP/1.1 request views (httparse, caller-owned storage),
  keep-alive semantics, per-second cached `Date` header, allocation-free
  response writer

### Routing (vane-router)

- Immutable path-copying radix trie (literal > param > catch-all with
  backtracking), EBR lock-free generation swap via crossbeam-epoch
- P2C / round-robin / least-connections balancers with shared health
  flags that survive config generations

### Filters (vane-filters)

- Monomorphized `Pipeline` composition (no vtable dispatch)
- GCRA rate limiting (throttle-kit), circuit-breaker gate (breaker),
  forwarded headers, request-id built-ins

### Control plane (vane-control)

- Layered TOML config with validation; `VANE_*` environment overrides
- Providers: file (inotify + poll), Docker (label-based), Kubernetes
  Gateway API HTTPRoute (feature `k8s`)
- ACME v2 client: ES256 JWS, HTTP-01, nonce queue + badNonce retry,
  kid via Location header, CSR finalize, renewal loop
- Flap-proof active health checks; reconciliation merges provider
  updates into router generations

### Sidecar (vane-shm, vane-client-sdk)

- POSIX SHM request/response transport over shm-rings SPMC pairs with
  slot arenas (~2.8 µs RTT measured), C ABI (`vane_sidecar.h`)
- Zero-loss hot upgrade: listener fds over SCM_RIGHTS + route state
  archive; standby choreography documented and e2e tested
- In-process sidecar bridge mode

### TLS (vane-tls)

- rustls termination with ALPN (h2/http1.1), ChaCha20-Poly1305 session
  ticket cache persisted across hot upgrades, certificate hot reload

### Edge (vane bin)

- run / validate / sidecar subcommands; TLS + ACME listeners; upstream
  keep-alive pooling; failover; enforced connect/first-byte/idle
  timeouts; access-log drain; per-cluster metrics; admin plane
  (`/metrics`, `/config`, `/health`); WebSocket-ready connection state
- Experimental: HTTP/2 edge acceptor (`h2`), wasm plugin sandbox
  (`wasm`), HTTP/3 scaffolding (`h3`)

### Known limitations

- Upstream HTTP/2 and HTTP/3 (frontend h2/h3 terminate to HTTP/1.1)
- H2 edge buffers request bodies (32 MiB cap)
- wasm plugin ABI is path-gate only (header access planned)
- `pool_per_backend` sustained-load hardening is fresh; regression
  suites pass on mio and io_uring
