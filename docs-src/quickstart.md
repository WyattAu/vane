# Quickstart

## What is the fastest end-to-end run?

Three commands: an upstream, a config, and the proxy.

```bash
# 1. upstream
python3 -m http.server 9001 &

# 2. config
cat > vane.toml <<'EOF'
[[listeners]]
address = "0.0.0.0:8080"

[clusters.demo]
backends = ["127.0.0.1:9001"]

[[routes]]
pattern = "/*rest"
cluster = "demo"

[admin]
enabled = true
address = "127.0.0.1:9100"
EOF

# 3. run
cargo run -p vane-proxy -- run -c vane.toml
```

The admin plane listens on 127.0.0.1:9100 for live state; requests to :8080 proxy to the demo cluster.

## How do I install the binary?

From crates.io: `cargo install vane-proxy` puts `vane` on your PATH.

## Where does the config surface go from here?

The same `vane.toml` carries TLS termination (`vane-tls`), health checks, docker/Kubernetes upstream providers, and filter pipelines — see the [crates page](/docs/crates.html) for which crate owns each surface.
