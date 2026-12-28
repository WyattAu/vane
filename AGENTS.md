# AGENTS.md — vane

<!-- gen-agents-md v1 managed: begin (regenerate with scripts/gen-agents-md.py) -->
Generated 2026-12-09 from engineering-standards/estate.yml.

**What this is**: L4/L7 proxy monorepo; 12 published crates.

| Registry | |
|---|---|
| area | net |
| status | core |
| crates.io | `vane-client-sdk`, `vane-control`, `vane-filters`, `vane-kernel`, `vane-observe`, `vane-plugins`, `vane-proto`, `vane-proxy`, `vane-router`, `vane-shm`, `vane-tls` |
| site | https://vane.wyattau.com/ |
| docs tier | k |

**Canon**: validation ladder and invariants live in engineering-standards/
AGENTS.md; fleet rules in ~/.config/opencode/instructions/; key pattern
in the estate-keys skill. Dogfood before writing: `gh search code --owner WyattAu`.
<!-- gen-agents-md v1 managed: end -->

<!-- hand-authored: preserved on regeneration -->
## Hard rules

- (repo-specific rules; what would break if an agent ignored them?)

## Known traps

- (lessons that cost real debugging time)
<!-- end hand-authored -->

## Where the truth lives

| Concern | File |
|---|---|
| Contract and usage | `README.md` |
| Requirements | `requirements.md` |
| Threat model | `THREAT-MODEL.md` |
| Pattern adoption record | `PATTERN_ADOPTION.md` |
| Security policy | `SECURITY.md` |
| Workspace manifest | `Cargo.toml` |
| Kernel core | `crates/vane-kernel/src/` |
| Proxy and control plane | `crates/vane/`, `crates/vane-control/` |
