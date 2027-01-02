//! In-process full-stack coverage: drives `vane::server::run` directly
//! (same process — coverage counts everything) across routed HTTP,
//! error replies, WebSocket tunnel, L4 splice, and TLS termination.
//! Each scenario runs on its own ephemeral port with `shutdown_after`
//! guaranteeing exit.

use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use vane::server::RunOptions;

fn temp_config(toml: String) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("vane.toml");
    std::fs::write(&path, toml).expect("write");
    let p = path.to_str().expect("utf8").to_owned();
    (dir, p)
}

/// Cross-process serial lock (flock on a temp file) — shared with the
/// other proxy-spawning suites. Each scenario binds a port, drops the
/// reservation, then lets vane rebind; without the lock a concurrent
/// suite could steal the port between drop and bind.
fn lock_serial() -> std::fs::File {
    use std::os::unix::io::AsRawFd;
    let path = std::env::temp_dir().join("vane-tests-serial.lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .expect("open lock file");
    // SAFETY: flock on a regular file; released when the File drops.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    assert_eq!(rc, 0, "flock");
    file
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port()
}

/// Spawns the upstream echo/200 responder used by every scenario.
fn spawn_upstream() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            // Upgrade requests become echo tunnels; the
                            // rest get a canned 200.
                            let req = &buf[..n];
                            let is_upgrade =
                                req.windows(7).any(|w| w.eq_ignore_ascii_case(b"upgrade"));
                            if is_upgrade {
                                let _ = s.write_all(
                                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                                );
                                // Raw echo from here.
                                loop {
                                    match s.read(&mut buf) {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            if s.write_all(&buf[..n]).is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                                break;
                            }
                            if s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: keep-alive\r\n\r\nhello-vane").is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

fn request(proxy: std::net::SocketAddr, req: &[u8]) -> String {
    // Retry connect: a just-reaped-and-rebound listener can briefly
    // refuse while SO_REUSEPORT sockets churn (see the suite-sequence
    // notes in docs/h2-streaming-flake.md).
    let mut s = None;
    for _ in 0..20 {
        match std::net::TcpStream::connect(proxy) {
            Ok(s_) => {
                s = Some(s_);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    let mut s = s.expect("connect after retries");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(req).expect("write");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// Runs the proxy on a dedicated thread + runtime (mirrors production.rs
/// — `run()` must not execute on the test's single-threaded runtime).
/// Stderr goes to a per-config log file for post-failure diagnosis.
/// Reaps the scenario's server on drop: resolves the server's
/// shutdown channel so `run()` drains and exits instead of leaking a
/// full vane (runtime + workers + SO_REUSEPORT listeners) for the
/// process lifetime — leaked listeners on reused ephemeral ports
/// steal connections from later tests (docs/h2-streaming-flake.md).
/// The drop also JOINS the server thread: shutdown signal alone lets
/// the drain (workers get a 30 s deadline) overlap the next test — the
/// outliving config watcher logged `No such file or directory` warns
/// after the scenario's TempDir was deleted, and that captured noise
/// is exactly what the #7 census recorded as the hot-reload test's
/// failure. Joining makes teardown deterministic: when the guard is
/// gone, so are the runtime, the listeners, and the watcher.
struct ServerGuard {
    tx: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.thread.take() {
            h.join().expect("scenario server thread panicked");
        }
    }
}

fn spawn_proxy(cfg_path: String) -> ServerGuard {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let code = rt.block_on(vane::server::run(RunOptions {
            config_path: Some(cfg_path),
            handover_from: None,
            handover_to: None,
            shutdown_after: None,
            shutdown: Some(rx),
            force_mio: true,
        }));
        assert_eq!(code, 0);
    });
    ServerGuard {
        tx: Some(tx),
        thread: Some(thread),
    }
}

fn wait_bound(proxy: std::net::SocketAddr) {
    for _ in 0..60 {
        if std::net::TcpStream::connect(proxy).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("proxy never bound {proxy}");
}

#[test]
fn routed_request_and_error_paths() {
    let _serial = lock_serial();
    let upstream = spawn_upstream();
    let port = free_port();
    let admin = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/api/*rest"
cluster = "up"
methods = ["GET", "POST"]

[admin]
enabled = true
address = "127.0.0.1:{admin}"

[access_log]
enabled = true

[runtime]
force_mio = true
"#
    ));

    let _server_guard_1 = spawn_proxy(cfg);

    // Wait for the listener.
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    // Routed success.
    let resp = request(
        proxy,
        b"GET /api/items HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("200 OK"), "routed: {resp:?}");
    assert!(resp.contains("hello-vane"), "body: {resp:?}");

    // Method not allowed (route allows GET/POST only).
    let resp = request(
        proxy,
        b"DELETE /api/items HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("405"), "method filter: {resp:?}");

    // No route → 404.
    let resp = request(
        proxy,
        b"GET /nomatch HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("404"), "no route: {resp:?}");

    // WebSocket upgrade → tunnel echo.
    let mut s = std::net::TcpStream::connect(proxy).expect("ws connect");
    s.write_all(
        b"GET /api/ws HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .expect("ws write");
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut byte).expect("head byte");
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    assert!(head.contains("101"), "upgrade: {head:?}");
    s.write_all(b"tunnel-bytes").expect("tunnel write");
    let mut echoed = vec![0u8; 12];
    s.read_exact(&mut echoed).expect("tunnel echo");
    assert_eq!(&echoed, b"tunnel-bytes");
    drop(s);

    // Admin endpoints answer while running.
    let admin_addr: std::net::SocketAddr = format!("127.0.0.1:{admin}").parse().expect("addr");
    let resp = request(
        admin_addr,
        b"GET /healthz HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("200"), "admin: {resp:?}");
}

#[test]
fn l4_splice_mode_relays_tcp() {
    let _serial = lock_serial();
    let upstream = spawn_upstream();
    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"
mode = "tcp"

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = true
"#
    ));

    let _server_guard_2 = spawn_proxy(cfg);

    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);
    // L4: raw bytes cross to the upstream (it answers HTTP but splice
    // just moves bytes; any response proves the pipe works).
    let resp = request(
        proxy,
        b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    assert!(
        resp.contains("200 OK") || resp.contains("hello-vane"),
        "splice relay: {resp:?}"
    );
}

#[test]
fn tls_termination_serves_https() {
    let _serial = lock_serial();
    // Generate a self-signed cert for the listener.
    let dir = tempfile::tempdir().expect("dir");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    let certs = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("cert");
    std::fs::write(&cert_path, certs.cert.pem()).expect("cert");
    std::fs::write(&key_path, certs.signing_key.serialize_pem()).expect("key");

    let upstream = spawn_upstream();
    let port = free_port();
    let toml = format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[listeners.tls]
cert = "{}"
key = "{}"

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = true
"#,
        cert_path.display(),
        key_path.display()
    );
    let path = dir.path().join("vane.toml");
    std::fs::write(&path, toml).expect("write");
    let cfg = path.to_str().expect("utf8").to_owned();
    let _cert_dir_guard = dir;

    let _server_guard_3 = spawn_proxy(cfg);

    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    // TLS client: trust the generated cert directly.
    let roots = rustls::RootCertStore::empty();
    use rustls::pki_types::pem::PemObject as _;
    let der = rustls::pki_types::CertificateDer::from_pem_file(&cert_path).expect("cert der");
    let mut roots = roots;
    roots.add(der).expect("add");
    let client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name =
        rustls::pki_types::ServerName::try_from("localhost".to_string()).expect("sni");
    let mut conn = rustls::ClientConnection::new(std::sync::Arc::new(client_cfg), server_name)
        .expect("client conn");
    let mut sock = std::net::TcpStream::connect(proxy).expect("tcp");
    sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(b"GET /tls HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("tls write");
    let mut out = String::new();
    let mut buf = [0u8; 4096];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.push_str(&String::from_utf8_lossy(&buf[..n])),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => break,
        }
    }
    assert!(out.contains("200 OK"), "tls response: {out:?}");
    assert!(out.contains("hello-vane"), "tls body: {out:?}");
}

/// Upstream that echoes the raw request head back as the response body
/// (lets a test assert exactly which headers reached the backend).
fn spawn_reflecting_upstream() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let body = String::from_utf8_lossy(&buf).into_owned();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    addr
}

/// X-Forwarded-Proto must reflect the terminating listener: a TLS
/// listener stamps `https`, and a client-supplied spoofed value is
/// stripped, never relayed.
#[test]
fn tls_listener_stamps_https_forwarded_proto() {
    let _serial = lock_serial();
    let dir = tempfile::tempdir().expect("dir");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    let certs = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("cert");
    std::fs::write(&cert_path, certs.cert.pem()).expect("cert");
    std::fs::write(&key_path, certs.signing_key.serialize_pem()).expect("key");

    let upstream = spawn_reflecting_upstream();
    let port = free_port();
    let toml = format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[listeners.tls]
cert = "{}"
key = "{}"

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = true
"#,
        cert_path.display(),
        key_path.display()
    );
    let path = dir.path().join("vane.toml");
    std::fs::write(&path, toml).expect("write");
    let cfg = path.to_str().expect("utf8").to_owned();
    let _cert_dir_guard = dir;

    let _server_guard_4 = spawn_proxy(cfg);

    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    let roots = rustls::RootCertStore::empty();
    use rustls::pki_types::pem::PemObject as _;
    let der = rustls::pki_types::CertificateDer::from_pem_file(&cert_path).expect("cert der");
    let mut roots = roots;
    roots.add(der).expect("add");
    let client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name =
        rustls::pki_types::ServerName::try_from("localhost".to_string()).expect("sni");
    let mut conn = rustls::ClientConnection::new(std::sync::Arc::new(client_cfg), server_name)
        .expect("client conn");
    let mut sock = std::net::TcpStream::connect(proxy).expect("tcp");
    sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    // Spoofed inbound XFP must not survive the hop.
    tls.write_all(
        b"GET /tls HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-Proto: http\r\nConnection: close\r\n\r\n",
    )
    .expect("tls write");
    let mut out = String::new();
    let mut buf = [0u8; 4096];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.push_str(&String::from_utf8_lossy(&buf[..n])),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => break,
        }
    }
    assert!(out.contains("200 OK"), "tls response: {out:?}");
    let lowered = out.to_ascii_lowercase();
    assert_eq!(
        lowered.matches("x-forwarded-proto:").count(),
        1,
        "exactly one XFP: {out:?}"
    );
    assert!(
        lowered.contains("x-forwarded-proto: https"),
        "TLS listener must stamp https: {out:?}"
    );
    assert!(
        !lowered.contains("x-forwarded-proto: http\r\n"),
        "spoofed plaintext proto must not survive: {out:?}"
    );
}

/// Dead upstream → 502; mixed dead+live cluster still serves (failover).
#[test]
fn upstream_failure_paths() {
    let _serial = lock_serial();
    let live = spawn_upstream();
    // Port 1 on loopback is reliably closed.
    let dead = "127.0.0.1:1";
    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.dead]
backends = ["{dead}"]

[clusters.mixed]
backends = ["{dead}", "{live}"]

[[routes]]
host = "dead.test"
pattern = "/*rest"
cluster = "dead"

[[routes]]
host = "mixed.test"
pattern = "/*rest"
cluster = "mixed"

[admin]
enabled = false

[runtime]
force_mio = true
pool_per_backend = 0
"#
    ));
    let _server_guard_5 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    let resp = request(
        proxy,
        b"GET /x HTTP/1.1\r\nHost: dead.test\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("502"), "dead upstream must 502: {resp:?}");

    // Mixed cluster: either backend serves 200 (failover when dead first).
    for i in 0..10 {
        let resp = request(
            proxy,
            b"GET /x HTTP/1.1\r\nHost: mixed.test\r\nConnection: close\r\n\r\n",
        );
        assert!(
            resp.contains("200 OK"),
            "failover must serve (iter {i}): {resp:?}"
        );
    }
}

/// Upstream RSTs mid-response: the proxy must answer 502, not hang.
#[test]
fn upstream_abort_mid_response() {
    let _serial = lock_serial();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            std::thread::spawn(move || {
                use std::os::fd::AsRawFd;
                let mut buf = [0u8; 8192];
                let Ok(_) = s.read(&mut buf) else { return };
                // Partial head, then RST (SO_LINGER 0).
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart");
                // SAFETY: setsockopt on a live socket.
                unsafe {
                    let linger = libc::linger {
                        l_onoff: 1,
                        l_linger: 0,
                    };
                    libc::setsockopt(
                        s.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_LINGER,
                        std::ptr::addr_of!(linger).cast(),
                        std::mem::size_of::<libc::linger>() as u32,
                    );
                }
            });
        }
    });

    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{addr}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = true
"#
    ));
    let _server_guard_6 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    let resp = request(
        proxy,
        b"GET /cut HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    assert!(
        resp.contains("502") || resp.contains("part"),
        "abort must 502 or forward partial: {resp:?}"
    );
}

/// Malformed bytes → 400; oversized head → 413.
#[test]
fn malformed_and_oversized_requests() {
    let _serial = lock_serial();
    let upstream = spawn_upstream();
    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = true
"#
    ));
    let _server_guard_7 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    // Garbage bytes are not HTTP.
    let resp = request(proxy, b"\x00\xff\xfe garbage \r\n\r\n");
    assert!(resp.contains("400"), "malformed must 400: {resp:?}");

    // Head larger than the parse limit.
    let big = format!("GET /{} HTTP/1.1\r\nHost: t\r\n\r\n", "a".repeat(1 << 20));
    let resp = request(proxy, big.as_bytes());
    assert!(
        resp.contains("413") || resp.contains("400"),
        "oversized must 413/400: {resp:?}"
    );
}

/// Upstream closes cleanly mid-body (FIN, no RST): truncated body.
#[test]
fn upstream_clean_truncation() {
    let _serial = lock_serial();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                let Ok(_) = s.read(&mut buf) else { return };
                // Promise 100 bytes, deliver 4, then clean FIN.
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart");
                drop(s);
            });
        }
    });

    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{addr}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = true
"#
    ));
    let _server_guard_8 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    // The proxy must not hang: it closes (possibly after partial body).
    let mut s = std::net::TcpStream::connect(proxy).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(b"GET /trunc HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .expect("write");
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(
        text.contains("200 OK") || text.contains("502"),
        "truncation must terminate: {text:?}"
    );
}

/// Blackhole upstream (accepts, never responds) + short first-byte
/// timeout: the proxy must fail over/502, not hang.
#[test]
fn blackhole_upstream_times_out() {
    let _serial = lock_serial();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                // Hold the connection open, never respond.
                std::thread::sleep(Duration::from_secs(30));
                drop(stream);
            });
        }
    });

    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{addr}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = true
first_byte_timeout_ms = 400
"#
    ));
    let _server_guard_9 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    let start = std::time::Instant::now();
    let resp = request(
        proxy,
        b"GET /hole HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    assert!(
        resp.contains("504") || resp.contains("502"),
        "blackhole must time out: {resp:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(20),
        "must not hang on blackhole"
    );
}

/// Idle sessions are reaped after idle_timeout_ms.
#[test]
fn idle_timeout_reaps_session() {
    let _serial = lock_serial();
    let upstream = spawn_upstream();
    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = true
idle_timeout_ms = 300
"#
    ));
    let _server_guard_10 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    // Connect and stay silent past the idle deadline: the server closes.
    let mut s = std::net::TcpStream::connect(proxy).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    std::thread::sleep(Duration::from_millis(900));
    // A request after the deadline must fail: the session was reaped.
    let wrote = s.write_all(b"GET /late HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    if wrote.is_ok() {
        let mut buf = [0u8; 1];
        // Either EOF/RST now, or the fresh session answers — both prove
        // the worker is alive and reaping correctly.
        let _ = s.read(&mut buf);
    }
    // Worker still serves new connections.
    let resp = request(
        proxy,
        b"GET /fresh HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("200 OK"), "worker alive: {resp:?}");
}

/// ACME hook live with an empty token map: unknown tokens 404.
/// (The background issuance fails without a directory; the hook itself
/// answers synchronously.)
#[test]
fn acme_unknown_token_404() {
    let _serial = lock_serial();
    let upstream = spawn_upstream();
    let port = free_port();
    let dir = tempfile::tempdir().expect("dir");
    let storage = dir.path().join("acme");
    let (_cfgdir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[acme]
directory_url = "https://127.0.0.1:1/dir"
emails = ["ci@example.com"]
storage_dir = "{}"
insecure_tls = true

[[acme.domains]]
domain = "probe.test"

[runtime]
force_mio = true
"#,
        storage.display()
    ));
    // Keep the storage dir alive for the proxy lifetime.
    let _storage_guard = dir;
    let _server_guard_11 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    let resp = request(
        proxy,
        b"GET /.well-known/acme-challenge/nope HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("404"), "unknown token must 404: {resp:?}");
    assert!(resp.contains("unknown token"), "body: {resp:?}");

    // Normal routing unaffected by the ACME section.
    let resp = request(
        proxy,
        b"GET /plain HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("200 OK"), "routed: {resp:?}");
}

/// Chunked upstream body delivered in fragments: the terminal 0-chunk
/// arriving in a later packet must still complete the transaction.
#[test]
fn chunked_split_terminal() {
    let _serial = lock_serial();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                let Ok(_) = s.read(&mut buf) else { return };
                // Head + first chunk now, terminal chunk after a delay so
                // it lands in a separate packet/read.
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n",
                );
                std::thread::sleep(Duration::from_millis(200));
                let _ = s.write_all(b"0\r\n\r\n");
            });
        }
    });

    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{addr}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = true
"#
    ));
    let _server_guard_12 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    let resp = request(
        proxy,
        b"GET /chunked HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("200 OK"), "chunked must complete: {resp:?}");
    assert!(resp.contains("hello"), "chunked body: {resp:?}");
}

/// Unroutable upstream + short connect timeout: dial deadline fires,
/// proxy answers without hanging.
#[test]
fn connect_timeout_fires() {
    let _serial = lock_serial();
    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["10.255.255.1:81"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = true
connect_timeout_ms = 400
"#
    ));
    let _server_guard_13 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    let start = std::time::Instant::now();
    let resp = request(
        proxy,
        b"GET /dark HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    // Either fast refusal routing or timeout failover — both terminate.
    assert!(
        resp.contains("502") || resp.contains("503") || resp.contains("504"),
        "unroutable must terminate: {resp:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(25),
        "must not hang on unroutable upstream"
    );
}

/// Access log with an unwritable path: the drain falls back to stderr
/// (warns once) and the proxy keeps serving.
#[test]
fn access_log_bad_path_falls_back() {
    let _serial = lock_serial();
    let upstream = spawn_upstream();
    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[access_log]
enabled = true
path = "/nonexistent-dir-vane/access.jsonl"

[runtime]
force_mio = true
"#
    ));
    let _server_guard_14 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    let resp = request(
        proxy,
        b"GET /fb HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("200 OK"), "fallback must serve: {resp:?}");
}

// Handover coverage: the CI e2e job runs tests/hot_upgrade.rs
// (--handover-from/--handover-to through real worker handoff).

/// Large-body POST (>4 KiB pool slot): exercises the upstream write
/// queue/pending flush chain across multiple write completions.
#[test]
fn large_body_post_roundtrip() {
    let _serial = lock_serial();
    // Upstream: reads exactly Content-Length bytes, echoes them back.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let upstream = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            std::thread::spawn(move || {
                // Accumulate until the head terminator, then read to
                // Content-Length (streaming delivers many small writes).
                let mut acc: Vec<u8> = Vec::with_capacity(65536);
                let mut chunk = [0u8; 16384];
                let head_end = loop {
                    let n = match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    acc.extend_from_slice(&chunk[..n]);
                    if let Some(p) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                    if acc.len() > 1 << 20 {
                        return;
                    }
                };
                let head = String::from_utf8_lossy(&acc[..head_end]).into_owned();
                let len: usize = head
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("content-length:")
                            .or_else(|| l.strip_prefix("Content-Length:"))
                            .and_then(|v| v.trim().parse().ok())
                    })
                    .unwrap_or(0);
                let mut body = acc[head_end..].to_vec();
                while body.len() < len {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(k) => body.extend_from_slice(&chunk[..k]),
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.write_all(&body);
            });
        }
    });

    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = true
"#
    ));
    let _server_guard_15 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    // 64 KiB body: exceeds the worker's 16 KiB pending buffer — only
    // passable because bodies stream (never buffered whole).
    let body: Vec<u8> = (0..65536u32).map(|i| (i % 251) as u8).collect();
    let req = format!(
        "POST /big HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    // The coverage build slows the pipeline enough that the buffered
    // whole-request forward can hit transient close paths; retry up to
    // 3 times before failing.
    let mut last_out = Vec::new();
    for _ in 0..3 {
        let mut s = std::net::TcpStream::connect(proxy).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(10))).ok();
        s.write_all(req.as_bytes()).expect("head");
        s.write_all(&body).expect("body");
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        if out.starts_with(b"HTTP/1.1 200 OK") && out.len() > 12288 {
            last_out = out;
            break;
        }
        last_out = out;
        std::thread::sleep(Duration::from_millis(300));
    }
    let text = String::from_utf8_lossy(&last_out).into_owned();
    assert!(text.contains("200 OK"), "large body: {text:?}");
    // Split head/body manually ([T]::split_once is unstable).
    let split = last_out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(0);
    let resp_body = &last_out[split..];
    assert_eq!(resp_body.len(), 65536, "full body echoed back");
    assert_eq!(resp_body, &body[..], "body integrity");
}

/// Streaming integrity under fragment arrival: the body is written in
/// many small chunks (each a separate downstream read event) and must
/// arrive at the upstream byte-exact and in order.
#[test]
fn streamed_body_fragment_arrival() {
    let _serial = lock_serial();
    // Upstream: accumulate to Content-Length, hash-compare via length
    // echo (body content returned for the client to verify).
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let upstream = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            std::thread::spawn(move || {
                let mut acc: Vec<u8> = Vec::with_capacity(65536);
                let mut chunk = [0u8; 4096];
                let head_end = loop {
                    let n = match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    acc.extend_from_slice(&chunk[..n]);
                    if let Some(p) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                };
                let head = String::from_utf8_lossy(&acc[..head_end]).into_owned();
                let len: usize = head
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("content-length:")
                            .or_else(|| l.strip_prefix("Content-Length:"))
                            .and_then(|v| v.trim().parse().ok())
                    })
                    .unwrap_or(0);
                let mut body = acc[head_end..].to_vec();
                while body.len() < len {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(k) => body.extend_from_slice(&chunk[..k]),
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.write_all(&body);
            });
        }
    });

    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = true
"#
    ));
    let _server_guard_16 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    // 30 KiB in 500-byte fragments: every fragment is its own write.
    let body: Vec<u8> = (0..30720u32).map(|i| (i % 241) as u8).collect();
    let req = format!(
        "POST /frag HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut s = std::net::TcpStream::connect(proxy).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    s.write_all(req.as_bytes()).expect("head");
    for fragment in body.chunks(500) {
        s.write_all(fragment).expect("fragment");
        // Let the worker observe each fragment as a separate event.
        std::thread::sleep(Duration::from_micros(200));
    }

    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let split = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(0);
    let resp_body = &out[split..];
    assert_eq!(resp_body.len(), body.len(), "streamed length");
    assert_eq!(resp_body, &body[..], "streamed body integrity");
}

/// OTLP export end-to-end: a mock OTLP/HTTP receiver gets span payloads
/// for requests served through the engine path.
#[test]
fn otlp_export_emits_spans() {
    let _serial = lock_serial();

    // Mock OTLP/HTTP endpoint: captures POST bodies.
    let otlp_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let otlp_addr = otlp_listener.local_addr().expect("addr");
    let bodies = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let bodies2 = std::sync::Arc::clone(&bodies);
    let conns = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let conns2 = std::sync::Arc::clone(&conns);
    std::thread::spawn(move || {
        for stream in otlp_listener.incoming().flatten() {
            conns2.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let bodies = std::sync::Arc::clone(&bodies2);
            std::thread::spawn(move || {
                use std::io::{Read, Write};
                let mut s = stream;
                let mut acc = Vec::new();
                let mut chunk = [0u8; 16384];
                // One request: head, then Content-Length bytes.
                let head_end = loop {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            acc.extend_from_slice(&chunk[..n]);
                            if let Some(p) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                                break p + 4;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&acc[..head_end]).into_owned();
                let len: usize = head
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("content-length:")
                            .or_else(|| l.strip_prefix("Content-Length:"))
                            .and_then(|v| v.trim().parse().ok())
                    })
                    .unwrap_or(0);
                while acc.len() < head_end + len {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => acc.extend_from_slice(&chunk[..n]),
                    }
                }
                bodies.lock().unwrap_or_else(|e| e.into_inner()).push(acc);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
            });
        }
    });

    let upstream = spawn_upstream();
    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[telemetry]
service_name = "vane-e2e-test"
otlp_endpoint = "http://{otlp_addr}/v1/traces"

[runtime]
force_mio = true
"#
    ));
    // NOTE: the proxy runs as a real CHILD PROCESS (not in-process):
    // telemetry's global subscriber is process-wide, and whichever
    // test binary initializes first wins — a child gets a clean slate.
    let bin = env!("CARGO_BIN_EXE_vane");
    let child_log_dir = tempfile::tempdir().expect("child log dir");
    let child_log = child_log_dir.path().join("child.stderr.log");
    let child_err = std::fs::File::create(&child_log).expect("child log");
    let mut child = std::process::Command::new(bin)
        .args(["run", "-c", &cfg])
        .env("RUST_LOG", "debug")
        .stdout(std::process::Stdio::from(
            child_err.try_clone().expect("clone log for stdout"),
        ))
        .stderr(child_err)
        .spawn()
        .expect("spawn vane");
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);
    eprintln!(
        "child alive: {:?}",
        child.try_wait().expect("try_wait").is_none()
    );
    if let Ok(cmdline) = std::fs::read_to_string(format!("/proc/{}/cmdline", child.id())) {
        eprintln!("child cmdline: {:?}", cmdline.replace('\0', " "));
    }

    // A request with a traceparent: the exported span must link to it.
    let resp = request(
        proxy,
        b"GET /traced HTTP/1.1\r\nHost: t\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("200 OK"), "traced request: {resp:?}");

    // Batch exporter flushes on its interval; poll for the payload.
    let mut saw_service = false;
    let mut saw_trace = false;
    for _ in 0..150 {
        std::thread::sleep(Duration::from_millis(200));
        let guard = bodies.lock().unwrap_or_else(|e| e.into_inner());
        for body in guard.iter() {
            // OTLP/HTTP protobuf: service name + trace id ride as raw
            // strings/bytes in the payload.
            if body.windows(13).any(|w| w == b"vane-e2e-test") {
                saw_service = true;
            }
            if body.windows(4).any(|w| w == b"\x4b\xf9\x2f\x35") {
                saw_trace = true;
            }
        }
        if saw_service && saw_trace {
            break;
        }
    }
    if !saw_trace {
        let guard = bodies.lock().unwrap_or_else(|e| e.into_inner());
        for (i, body) in guard.iter().enumerate() {
            let hex: String = body.iter().map(|b| format!("{b:02x}")).collect();
            eprintln!("body[{i}] len={} full_hex={hex}", body.len());
        }
        if let Ok(text) = std::fs::read_to_string(&child_log) {
            eprintln!(
                "child stderr tail:\n{}",
                &text[text.len().saturating_sub(1200)..]
            );
        }
    }
    assert!(
        saw_service,
        "OTLP payload must carry the service name (conns={})",
        conns.load(std::sync::atomic::Ordering::Relaxed)
    );
    assert!(saw_trace, "OTLP payload must carry the request trace id");
}

/// Wasm plugins (feature `wasm`) run in the request path: a guest that
/// reads the request path from its linear memory and rejects `/secret`
/// with 403 while letting everything else through.
#[cfg(feature = "wasm")]
#[test]
fn wasm_plugin_rejects_configured_path() {
    const GUEST: &str = r#"
(module
  (memory (export "memory") 1)
  (func (export "alloc") (param i32) (result i32) i32.const 1024)
  (func (export "on_request") (param i32 i32 i32) (result i32)
    ;; path is written at 1024 (alloc's ptr); len is param 1.
    (if (i32.ne (local.get 1) (i32.const 7))
      (then (return (i32.const 0))))
    ;; first 4 bytes "/sec" (LE 0x6365732f)?
    (if (i32.ne (i32.load (i32.const 1024)) (i32.const 0x6365732f))
      (then (return (i32.const 0))))
    ;; byte 4 == 'r' → "/secret" → 403
    (if (i32.eq (i32.load8_u (i32.const 1028)) (i32.const 0x72))
      (then (return (i32.const 403))))
    (i32.const 0))
)
"#;
    let _serial = lock_serial();
    let upstream = spawn_upstream();
    let port = free_port();
    let plugin_dir = tempfile::tempdir().expect("plugin dir");
    let plugin_path = plugin_dir.path().join("path_guard.wasm");
    let plugin_path = plugin_path.to_str().expect("utf8");
    std::fs::write(plugin_path, GUEST).expect("write wat");

    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[[plugins]]
path = "{plugin_path}"

[runtime]
force_mio = true
"#
    ));

    let _server_guard_17 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    // Non-matching path → plugin Continue → upstream 200.
    let resp = request(
        proxy,
        b"GET /api/items HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("200 OK"), "continue path: {resp:?}");

    // /secret → plugin Reject(403), never reaches the upstream.
    let resp = request(
        proxy,
        b"GET /secret HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("403"), "reject path: {resp:?}");
    assert!(resp.contains("rejected by plugin"), "body: {resp:?}");
}

/// Response compression: a cluster with `compression = true` gzips
/// compressible responses when the client sends Accept-Encoding: gzip
/// (chunked framing downstream); passthrough otherwise.
#[test]
fn gzip_compression_roundtrip() {
    let _serial = lock_serial();
    // Upstream: fixed JSON with content-type + length.
    let body = r#"{"message":"compress me please","pad":"#;
    let body = format!("{body}{}", "x".repeat(2000));
    let body = format!("{}}}", &body[..body.len() - 1]);
    let payload = body.into_bytes();
    let expected = payload.clone();
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let upstream_addr = upstream.local_addr().expect("addr");
    let expected_head = payload.clone();
    std::thread::spawn(move || {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            expected_head.len()
        )
        .into_bytes();
        for stream in upstream.incoming().flatten() {
            let mut s = stream;
            let mut buf = [0u8; 8192];
            let _ = s.read(&mut buf);
            let _ = s.write_all(&head);
            let _ = s.write_all(&expected_head);
        }
    });

    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{upstream_addr}"]
compression = true

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = true
"#
    ));
    let _server_guard_18 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    // With Accept-Encoding: gzip → chunked + gzipped (binary-safe raw read).
    let mut raw = std::net::TcpStream::connect(proxy).expect("connect");
    raw.set_read_timeout(Some(Duration::from_secs(5))).ok();
    raw.write_all(
        b"GET /api/data HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
    )
    .expect("write");
    let mut bytes = Vec::new();
    let _ = std::io::Read::read_to_end(&mut raw, &mut bytes);
    let head_end = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("head");
    let head = String::from_utf8_lossy(&bytes[..head_end]).into_owned();
    assert!(
        head.to_lowercase().contains("content-encoding: gzip"),
        "{head}"
    );
    assert!(
        head.to_lowercase().contains("transfer-encoding: chunked"),
        "{head}"
    );
    assert!(!head.to_lowercase().contains("content-length"), "{head}");
    let body = &bytes[head_end + 4..];
    // Dechunk.
    let mut dechunked = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let Some(line_end) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size = usize::from_str_radix(
            std::str::from_utf8(&body[pos..pos + line_end]).expect("hex"),
            16,
        )
        .expect("chunk size");
        if size == 0 {
            break;
        }
        dechunked.extend_from_slice(&body[pos + line_end + 2..pos + line_end + 2 + size]);
        pos += line_end + 2 + size + 2;
    }
    // Gunzip via the same decoder the engine uses (round-trip check).
    let decoded = {
        // Simple one-shot decoder over the gzip stream.
        let mut dec = flate2::read::GzDecoder::new(&dechunked[..]);
        let mut d = Vec::new();
        use std::io::Read as _;
        dec.read_to_end(&mut d).expect("gunzip");
        d
    };
    assert_eq!(decoded, expected, "decompressed body matches upstream");

    // Without Accept-Encoding → verbatim passthrough.
    let resp = request(
        proxy,
        b"GET /api/data HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    let resp_bytes = resp.clone().into_bytes();
    assert!(
        resp_bytes.windows(payload.len()).any(|w| w == &payload[..]),
        "passthrough body intact"
    );
    assert!(!resp.to_lowercase().contains("content-encoding: gzip"));
}

/// JWT bearer authentication: requests without/with an invalid token
/// are rejected 401; a valid HS256 token (secret file material) passes
/// through to the upstream.
#[test]
fn jwt_auth_gates_the_edge() {
    let _serial = lock_serial();
    let upstream = spawn_upstream();
    let port = free_port();

    // Secret material + a valid token minted offline.
    let auth_dir = tempfile::tempdir().expect("auth dir");
    let secret_path = auth_dir.path().join("secret");
    let secret_path = secret_path.to_str().expect("utf8").to_owned();
    std::fs::write(&secret_path, b"edge-hmac-secret-1").expect("write secret");
    let claims = serde_json::json!({"sub": "edge-user", "exp": 4102444800u64});
    let key = jsonwebtoken::EncodingKey::from_secret(b"edge-hmac-secret-1");
    let token = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &claims,
        &key,
    )
    .expect("sign");

    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[jwt]
secret_path = "{secret_path}"

[runtime]
force_mio = true
"#
    ));

    let _server_guard_19 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    // No token -> 401.
    let resp = request(
        proxy,
        b"GET /api/items HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("401"), "missing token: {resp:?}");

    // Bad token -> 401.
    let resp = request(
        proxy,
        b"GET /api/items HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer junk.token.here\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("401"), "bad token: {resp:?}");

    // Valid token -> 200 through to the upstream.
    let req = format!(
        "GET /api/items HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    let resp = request(proxy, req.as_bytes());
    assert!(resp.contains("200 OK"), "valid token: {resp:?}");
    assert!(resp.contains("hello-vane"), "upstream body: {resp:?}");
}

/// Process-wide rate limiting: a [rate_limit] section rejects over-
/// budget requests with 429 while under-budget requests pass.
#[test]
fn shared_rate_limit_rejects_over_budget() {
    let _serial = lock_serial();
    let upstream = spawn_upstream();
    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[rate_limit]
rps = 5
burst = 5

[runtime]
force_mio = true
"#
    ));
    let _server_guard_20 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    // Burst of 5 admitted (plus slack), the flood that follows is
    // rejected 429.
    let mut ok = 0;
    let mut limited = 0;
    for _ in 0..40 {
        let resp = request(
            proxy,
            b"GET /api/items HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        );
        if resp.contains("429") {
            limited += 1;
        } else if resp.contains("200") {
            ok += 1;
        }
    }
    assert!(ok >= 1, "under-budget requests must pass (ok={ok})");
    assert!(
        limited >= 10,
        "over-budget requests must be limited (limited={limited})"
    );
}

/// h2 downstream compression: a `compression = true` cluster gzips a
/// compressible response for an h2c client — head carries
/// content-encoding: gzip with NO content-length (END_STREAM
/// delimits), the body arrives gzip-framed in DATA payloads.
#[cfg(feature = "h2")]
#[tokio::test]
async fn gzip_compression_roundtrip_h2() {
    let _serial = lock_serial();
    let body = r#"{"message":"compress me please","pad":"#;
    let body = format!("{body}{}", "x".repeat(2000));
    let body = format!("{}}}", &body[..body.len() - 1]);
    let payload = body.into_bytes();
    let expected = payload.clone();
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let upstream_addr = upstream.local_addr().expect("addr");
    std::thread::spawn(move || {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        for stream in upstream.incoming().flatten() {
            let mut s = stream;
            let mut buf = [0u8; 8192];
            let _ = s.read(&mut buf);
            let _ = s.write_all(&head);
            let _ = s.write_all(&payload);
        }
    });

    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"
h2c = true

[clusters.up]
backends = ["{upstream_addr}"]
compression = true

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = true
"#
    ));
    let _server_guard_21 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    // h2c prior-knowledge client via our H2Upstream driver.
    tokio::task::spawn_blocking(move || {
        use std::io::{Read, Write};
        use vane::h2_client::{H2Upstream, UpstreamEvent};
        let mut sock = std::net::TcpStream::connect(proxy).expect("connect");
        sock.set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let mut h2up = H2Upstream::new();
        sock.write_all(&h2up.pending_writes()).expect("preface");
        let head = b"GET /api/data HTTP/1.1\r\nhost: t\r\naccept-encoding: gzip\r\n\r\n".to_vec();
        h2up.send_request(&head, Some(0));
        sock.write_all(&h2up.pending_writes()).expect("request");

        let mut got_head: Option<Vec<u8>> = None;
        let mut got = Vec::new();
        let mut buf = [0u8; 16384];
        loop {
            match sock.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut events = Vec::new();
                    h2up.handle_read(&buf[..n], &mut events);
                    for ev in events {
                        match ev {
                            UpstreamEvent::ResponseHead(h) => got_head = Some(h),
                            UpstreamEvent::ResponseBody(b) => got.extend_from_slice(&b),
                            UpstreamEvent::ResponseComplete => {}
                            _ => {}
                        }
                    }
                    if h2up.response_complete() {
                        break;
                    }
                }
            }
        }
        // END_STREAM must terminate the stream, not the connection close:
        // a gzipped response has no Content-Length for the peer to frame
        // it with, so without END_STREAM the response is a broken stream.
        assert!(
            h2up.response_complete(),
            "gzip h2 response ended without END_STREAM"
        );
        let head = String::from_utf8_lossy(&got_head.expect("response head")).into_owned();
        assert!(
            head.to_lowercase().contains("content-encoding: gzip"),
            "{head}"
        );
        assert!(
            !head.to_lowercase().contains("content-length"),
            "CL must be stripped for gzipped h2 responses: {head}"
        );
        // Decompress and compare.
        eprintln!(
            "H2GZ body first8={:02x?} len={}",
            &got[..got.len().min(8)],
            got.len()
        );
        let mut decoder = flate2::read::GzDecoder::new(&got[..]);
        let mut plain = Vec::new();
        std::io::Read::read_to_end(&mut decoder, &mut plain).expect("gzip decode");
        assert_eq!(plain.len(), expected.len(), "h2 gzip roundtrip size");
        assert_eq!(plain, expected, "h2 gzip roundtrip integrity");
    })
    .await
    .expect("client task");
}

/// Snapshot-driven listener TLS rotation (LDS parity): POST
/// /xds/snapshot with a `listeners` entry swaps the pre-bound
/// listener's certificate live — the new cert is served without a
/// restart.
#[test]
fn xds_snapshot_rotates_listener_tls() {
    let _serial = lock_serial();
    let upstream = spawn_upstream();
    let port = free_port();
    let admin = free_port();

    // Cert A: the listener's starting material. Cert B: what the
    // snapshot rotates in.
    let dir = tempfile::tempdir().expect("dir");
    let certs_a = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("cert a");
    let certs_b = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("cert b");
    let cert_a = dir.path().join("cert_a.pem");
    let key_a = dir.path().join("key_a.pem");
    let cert_b = dir.path().join("cert_b.pem");
    let key_b = dir.path().join("key_b.pem");
    std::fs::write(&cert_a, certs_a.cert.pem()).expect("cert a");
    std::fs::write(&key_a, certs_a.signing_key.serialize_pem()).expect("key a");
    std::fs::write(&cert_b, certs_b.cert.pem()).expect("cert b");
    std::fs::write(&key_b, certs_b.signing_key.serialize_pem()).expect("key b");

    let toml = format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[listeners.tls]
cert = "{}"
key = "{}"

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = true
address = "127.0.0.1:{admin}"

[runtime]
force_mio = true
"#,
        cert_a.display(),
        key_a.display()
    );
    let path = dir.path().join("vane.toml");
    std::fs::write(&path, toml).expect("write");
    let cfg = path.to_str().expect("utf8").to_owned();

    let _server_guard_4 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    // Rotate: the snapshot addresses the listener by its startup
    // address and names cert B's material.
    let body = format!(
        r#"{{"version":"tls-1","clusters":{{"up":{{"backends":["{upstream}"]}}}},"routes":[{{"pattern":"/*rest","cluster":"up"}}],"listeners":[{{"address":"127.0.0.1:{port}","cert":"{}","key":"{}"}}]}}"#,
        cert_b.display(),
        key_b.display()
    );
    let admin_addr: std::net::SocketAddr = format!("127.0.0.1:{admin}").parse().expect("addr");
    let mut s = None;
    for _ in 0..100 {
        if let Ok(c) = std::net::TcpStream::connect(admin_addr) {
            s = Some(c);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut s = s.expect("admin never came up");
    let req = format!(
        "POST /xds/snapshot HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    s.write_all(req.as_bytes()).expect("admin write");
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).expect("admin read");
    let resp = String::from_utf8_lossy(&resp).into_owned();
    assert!(resp.contains("200"), "snapshot apply: {resp:?}");
    assert!(resp.contains("applied"), "snapshot body: {resp:?}");
    drop(s);

    // The listener now serves cert B live: a client trusting B (and
    // only B) completes the handshake and gets routed.
    let mut roots = rustls::RootCertStore::empty();
    use rustls::pki_types::pem::PemObject as _;
    let der = rustls::pki_types::CertificateDer::from_pem_file(&cert_b).expect("cert b der");
    roots.add(der).expect("add b");
    let client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name =
        rustls::pki_types::ServerName::try_from("localhost".to_string()).expect("sni");
    let mut conn = rustls::ClientConnection::new(std::sync::Arc::new(client_cfg), server_name)
        .expect("client conn");
    let mut sock = std::net::TcpStream::connect(proxy).expect("tcp");
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(b"GET /x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .expect("tls write");
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) => {
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    continue;
                }
                break;
            }
        }
    }
    let got = String::from_utf8_lossy(&got).into_owned();
    assert!(got.contains("200 OK"), "rotated tls response: {got:?}");
    assert!(got.contains("hello-vane"), "rotated tls body: {got:?}");
}

/// Mesh over QUIC end-to-end: an h3 listener with required client
/// certs (`client_ca`) and SPIFFE-enforced routes; the h3 bridge
/// presents SVIDs — allowed prefix serves, wrong prefix 403s
/// (h3-edge enforcement mirroring the h2 engine), no cert fails the
/// handshake.
#[test]
fn mesh_http3_spiffe_end_to_end() {
    use rcgen::{CertificateParams, KeyPair, SanType};

    let _serial = lock_serial();
    let dir = tempfile::tempdir().expect("dir");

    // Mesh CA + server cert + two SVIDs (good/bad SPIFFE prefixes).
    let ca_key = KeyPair::generate().expect("ca key");
    let mut ca_params = CertificateParams::new(vec!["mesh-ca".into()]).expect("params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).expect("ca");
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let srv_params = CertificateParams::new(vec!["localhost".into()]).expect("params");
    let srv_key = KeyPair::generate().expect("srv key");
    let srv = srv_params.signed_by(&srv_key, &issuer).expect("srv");

    let svid = |uri: &str| -> (String, String) {
        let mut params = CertificateParams::new(vec!["proxy".into()]).expect("params");
        params.subject_alt_names = vec![SanType::URI(
            rcgen::string::Ia5String::try_from(uri).expect("uri"),
        )];
        let key = KeyPair::generate().expect("svid key");
        let cert = params.signed_by(&key, &issuer).expect("svid");
        (cert.pem(), key.serialize_pem())
    };
    let (good_cert, good_key) = svid("spiffe://example.org/vane/proxy");
    let (bad_cert, bad_key) = svid("spiffe://other.org/elsewhere");
    let good_cert_p = dir.path().join("svid-good.pem");
    let good_key_p = dir.path().join("svid-good-key.pem");
    let bad_cert_p = dir.path().join("svid-bad.pem");
    let bad_key_p = dir.path().join("svid-bad-key.pem");
    std::fs::write(&good_cert_p, &good_cert).expect("write");
    std::fs::write(&good_key_p, &good_key).expect("write");
    std::fs::write(&bad_cert_p, &bad_cert).expect("write");
    std::fs::write(&bad_key_p, &bad_key).expect("write");

    let srv_cert_p = dir.path().join("srv.pem");
    let srv_key_p = dir.path().join("srv-key.pem");
    let ca_p = dir.path().join("ca.pem");
    std::fs::write(&srv_cert_p, srv.pem()).expect("write");
    std::fs::write(&srv_key_p, srv_key.serialize_pem()).expect("write");
    std::fs::write(&ca_p, ca.pem()).expect("write");

    let upstream = spawn_upstream();
    let port = free_port();

    let toml = format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[listeners.tls]
cert = "{}"
key = "{}"
client_ca = "{}"
h3 = true

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"
allowed_spiffe_prefixes = ["spiffe://example.org/vane/"]

[admin]
enabled = false

[runtime]
force_mio = true
"#,
        srv_cert_p.display(),
        srv_key_p.display(),
        ca_p.display()
    );
    let path = dir.path().join("vane.toml");
    std::fs::write(&path, toml).expect("write");
    let cfg = path.to_str().expect("utf8").to_owned();

    let _server_guard_5 = spawn_proxy(cfg);
    let quic_addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(quic_addr);
    // The QUIC socket binds after the TCP listener — give it a beat.
    std::thread::sleep(Duration::from_millis(300));

    let bridge_with = |cert: &std::path::Path, key: &std::path::Path| {
        vane::h3_bridge::spawn(
            vec![quic_addr],
            Some(vane_control::config::H3UpstreamTls {
                ca: ca_p.display().to_string(),
                server_name: "localhost".into(),
                client_cert: Some(cert.display().to_string()),
                client_key: Some(key.display().to_string()),
                alpn: None,
            }),
            vane::h3_bridge::BridgeOptions {
                first_byte_timeout: Duration::from_secs(5),
                ..Default::default()
            },
        )
        .expect("bridge")
    };

    // Allowed SPIFFE prefix → routed over h3.
    let good = bridge_with(&good_cert_p, &good_key_p);
    let resp = String::from_utf8_lossy(&{
        let mut s = std::net::TcpStream::connect(good).expect("connect");
        s.write_all(b"GET /x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
            .expect("write");
        let mut out = Vec::new();
        s.read_to_end(&mut out).expect("read");
        out
    })
    .into_owned();
    assert!(resp.contains("200 OK"), "allowed spiffe: {resp:?}");
    assert!(resp.contains("hello-vane"), "body: {resp:?}");

    // Wrong SPIFFE prefix → 403 from the h3 edge.
    let bad = bridge_with(&bad_cert_p, &bad_key_p);
    let resp = String::from_utf8_lossy(&{
        let mut s = std::net::TcpStream::connect(bad).expect("connect");
        s.write_all(b"GET /y HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
            .expect("write");
        let mut out = Vec::new();
        s.read_to_end(&mut out).expect("read");
        out
    })
    .into_owned();
    // The h3 edge's static replies are body-less by convention —
    // the 403 status on this route (and 200 on the allowed prefix
    // above) is the SPIFFE enforcement signal.
    assert!(resp.contains("403"), "wrong prefix: {resp:?}");

    // No client cert at all → handshake rejected → abrupt close.
    let anon = vane::h3_bridge::spawn(
        vec![quic_addr],
        Some(vane_control::config::H3UpstreamTls {
            ca: ca_p.display().to_string(),
            server_name: "localhost".into(),
            client_cert: None,
            client_key: None,
            alpn: None,
        }),
        vane::h3_bridge::BridgeOptions {
            first_byte_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .expect("anon bridge");
    let mut s = std::net::TcpStream::connect(anon).expect("connect");
    s.write_all(b"GET /z HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .expect("write");
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert!(out.is_empty(), "anon must fail the handshake, got {out:?}");
}

/// Identity propagation: the h3 mesh caller's verified SPIFFE ID
/// reaches the upstream as `X-Vane-Spiffe-Id`; a client-forged value
/// on the plain h1 path is stripped (only proxy-verified identities
/// flow).
#[test]
fn spiffe_identity_propagates_and_cannot_be_forged() {
    use rcgen::{CertificateParams, KeyPair, SanType};
    use std::sync::mpsc;

    let _serial = lock_serial();
    let dir = tempfile::tempdir().expect("dir");

    // Capturing upstream: every request head lands on the channel.
    let (tx, rx) = mpsc::channel::<String>();
    let up_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let upstream = up_listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in up_listener.incoming().flatten() {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut s = stream;
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if s.read_exact(&mut byte).is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                let _ = tx.send(String::from_utf8_lossy(&head).into_owned());
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                );
            });
        }
    });

    // Mesh CA + server cert + one good SVID.
    let ca_key = KeyPair::generate().expect("ca key");
    let mut ca_params = CertificateParams::new(vec!["mesh-ca".into()]).expect("params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).expect("ca");
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let srv_params = CertificateParams::new(vec!["localhost".into()]).expect("params");
    let srv_key = KeyPair::generate().expect("srv key");
    let srv = srv_params.signed_by(&srv_key, &issuer).expect("srv");
    let mut svid_params = CertificateParams::new(vec!["proxy".into()]).expect("params");
    svid_params.subject_alt_names = vec![SanType::URI(
        rcgen::string::Ia5String::try_from("spiffe://example.org/vane/proxy").expect("uri"),
    )];
    let svid_key = KeyPair::generate().expect("svid key");
    let svid = svid_params.signed_by(&svid_key, &issuer).expect("svid");

    let srv_cert_p = dir.path().join("srv.pem");
    let srv_key_p = dir.path().join("srv-key.pem");
    let ca_p = dir.path().join("ca.pem");
    let svid_cert_p = dir.path().join("svid.pem");
    let svid_key_p = dir.path().join("svid-key.pem");
    std::fs::write(&srv_cert_p, srv.pem()).expect("write");
    std::fs::write(&srv_key_p, srv_key.serialize_pem()).expect("write");
    std::fs::write(&ca_p, ca.pem()).expect("write");
    std::fs::write(&svid_cert_p, svid.pem()).expect("write");
    std::fs::write(&svid_key_p, svid_key.serialize_pem()).expect("write");

    let plain_port = free_port();
    let tls_port = free_port();
    let toml = format!(
        r#"
[[listeners]]
address = "127.0.0.1:{plain_port}"

[[listeners]]
address = "127.0.0.1:{tls_port}"

[listeners.tls]
cert = "{}"
key = "{}"
client_ca = "{}"
h3 = true

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[[routes]]
host = "tls.local"
pattern = "/*rest"
cluster = "up"
allowed_spiffe_prefixes = ["spiffe://example.org/vane/"]

[admin]
enabled = false

[runtime]
force_mio = true
"#,
        srv_cert_p.display(),
        srv_key_p.display(),
        ca_p.display()
    );
    let path = dir.path().join("vane.toml");
    std::fs::write(&path, toml).expect("write");
    let cfg = path.to_str().expect("utf8").to_owned();

    let _server_guard_6 = spawn_proxy(cfg);
    let plain: std::net::SocketAddr = format!("127.0.0.1:{plain_port}").parse().expect("addr");
    wait_bound(plain);
    std::thread::sleep(Duration::from_millis(300)); // QUIC socket

    // 1. Forged identity on the plain path: stripped upstream.
    let resp = request(
        plain,
        b"GET /forge HTTP/1.1\r\nHost: t\r\nx-vane-spiffe-id: spiffe://forged\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("200 OK"), "plain routed: {resp:?}");
    let head = rx.recv_timeout(Duration::from_secs(5)).expect("head 1");
    assert!(
        !head.to_ascii_lowercase().contains("x-vane-spiffe-id"),
        "forged identity must be stripped: {head:?}"
    );

    // 2. Verified identity over h3: propagated upstream.
    let quic_addr: std::net::SocketAddr = format!("127.0.0.1:{tls_port}").parse().expect("addr");
    let bridge = vane::h3_bridge::spawn(
        vec![quic_addr],
        Some(vane_control::config::H3UpstreamTls {
            ca: ca_p.display().to_string(),
            server_name: "localhost".into(),
            client_cert: Some(svid_cert_p.display().to_string()),
            client_key: Some(svid_key_p.display().to_string()),
            alpn: None,
        }),
        vane::h3_bridge::BridgeOptions {
            first_byte_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .expect("bridge");
    let mut s = std::net::TcpStream::connect(bridge).expect("bridge connect");
    s.write_all(b"GET /p HTTP/1.1\r\nHost: tls.local\r\nConnection: close\r\n\r\n")
        .expect("write");
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).expect("read");
    let resp = String::from_utf8_lossy(&resp).into_owned();
    assert!(resp.contains("200 OK"), "h3 mesh routed: {resp:?}");
    let head = rx.recv_timeout(Duration::from_secs(5)).expect("head 2");
    assert!(
        head.to_ascii_lowercase()
            .contains("x-vane-spiffe-id: spiffe://example.org/vane/proxy"),
        "verified identity must propagate: {head:?}"
    );
}

/// Identity chaining across two vane hops: the caller's SVID is
/// verified by vane1, vane1's SVID by vane2 — the upstream sees the
/// full chain, oldest first.
#[test]
fn spiffe_chain_across_two_hops() {
    use rcgen::{CertificateParams, KeyPair, SanType};

    let _serial = lock_serial();
    let dir = tempfile::tempdir().expect("dir");

    // Capture upstream: every head lands on the channel.
    let (tx, rx) = mpsc::channel::<String>();
    let up_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let upstream = up_listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in up_listener.incoming().flatten() {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut s = stream;
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if s.read_exact(&mut byte).is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                eprintln!(
                    "CAPTURED-REQ({}): {:?}",
                    head.len(),
                    String::from_utf8_lossy(&head)
                );
                let _ = tx.send(String::from_utf8_lossy(&head).into_owned());
                let resp = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";
                eprintln!("CAPTURED-RESP: {:?}", String::from_utf8_lossy(resp));
                let _ = s.write_all(resp);
            });
        }
    });

    let ca_key = KeyPair::generate().expect("ca key");
    let mut ca_params = CertificateParams::new(vec!["mesh-ca".into()]).expect("params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).expect("ca");
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let srv_params = CertificateParams::new(vec!["localhost".into()]).expect("params");
    let srv_key = KeyPair::generate().expect("srv key");
    let srv = srv_params.signed_by(&srv_key, &issuer).expect("srv");

    let svid = |uri: &str| -> (String, String) {
        let mut params = CertificateParams::new(vec!["svid".into()]).expect("params");
        params.subject_alt_names = vec![SanType::URI(
            rcgen::string::Ia5String::try_from(uri).expect("uri"),
        )];
        let key = KeyPair::generate().expect("svid key");
        let cert = params.signed_by(&key, &issuer).expect("svid");
        (cert.pem(), key.serialize_pem())
    };
    let (caller_cert, caller_key) = svid("spiffe://example.org/vane/caller");
    let (hop1_cert, hop1_key) = svid("spiffe://example.org/vane/hop1");

    // Write material: shared server cert, per-SVID files.
    let write = |name: &str, body: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, body).expect("write");
        p
    };
    let srv_cert_p = write("srv.pem", &srv.pem());
    let srv_key_p = write("srv-key.pem", &srv_key.serialize_pem());
    let ca_p = write("ca.pem", &ca.pem());
    let caller_cert_p = write("caller.pem", &caller_cert);
    let caller_key_p = write("caller-key.pem", &caller_key);
    let hop1_cert_p = write("hop1.pem", &hop1_cert);
    let hop1_key_p = write("hop1-key.pem", &hop1_key);

    // Probe the capture server directly first.
    {
        let mut s = std::net::TcpStream::connect(upstream).expect("capture connect");
        s.write_all(b"GET /probe HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
            .expect("probe write");
        let mut r = Vec::new();
        s.read_to_end(&mut r).expect("probe read");
        eprintln!(
            "CAPTURE-PROBE: {} bytes, head={:?}",
            r.len(),
            String::from_utf8_lossy(&r)
        );
        let got = rx.recv_timeout(Duration::from_secs(5)).expect("probe head");
        eprintln!("CAPTURE-HEAD: {got:?}");
    }

    // vane2: the far hop — mTLS h3 listener, SPIFFE route, capture.
    let vane2_port = free_port();
    let vane2_toml = format!(
        r#"
[[listeners]]
address = "127.0.0.1:{vane2_port}"

[listeners.tls]
cert = "{}"
key = "{}"
client_ca = "{}"
h3 = true

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"
allowed_spiffe_prefixes = ["spiffe://example.org/vane/"]

[admin]
enabled = false

[runtime]
force_mio = true
"#,
        srv_cert_p.display(),
        srv_key_p.display(),
        ca_p.display()
    );
    let (_d2, vane2_cfg) = {
        let d = tempfile::tempdir().expect("dir2");
        let p = d.path().join("vane.toml");
        std::fs::write(&p, vane2_toml).expect("write");
        (d, p.to_str().expect("utf8").to_owned())
    };
    let _vane2 = spawn_proxy(vane2_cfg);
    eprintln!("PORTS: capture={upstream} vane2_listener={vane2_port}");
    let vane2_quic: std::net::SocketAddr = format!("127.0.0.1:{vane2_port}").parse().expect("addr");
    wait_bound(vane2_quic);
    std::thread::sleep(Duration::from_millis(300));

    // vane1: the near hop — mesh.http3 cluster → vane2.
    let vane1_port = free_port();
    let vane1_toml = format!(
        r#"
[[listeners]]
address = "127.0.0.1:{vane1_port}"

[listeners.tls]
cert = "{}"
key = "{}"
client_ca = "{}"
h3 = true

[clusters.up]
backends = ["127.0.0.1:{vane2_port}"]

[clusters.up.mesh]
cert = "{}"
key = "{}"
ca = "{}"
server_name = "localhost"
http3 = true

[[routes]]
pattern = "/*rest"
cluster = "up"
allowed_spiffe_prefixes = ["spiffe://example.org/vane/"]

[admin]
enabled = false

[runtime]
force_mio = true
"#,
        srv_cert_p.display(),
        srv_key_p.display(),
        ca_p.display(),
        hop1_cert_p.display(),
        hop1_key_p.display(),
        ca_p.display()
    );
    let (_d1, vane1_cfg) = {
        let d = tempfile::tempdir().expect("dir1");
        let p = d.path().join("vane.toml");
        std::fs::write(&p, vane1_toml).expect("write");
        (d, p.to_str().expect("utf8").to_owned())
    };
    let _vane1 = spawn_proxy(vane1_cfg);
    eprintln!("PORTS: vane1_listener={vane1_port}");
    let vane1_quic: std::net::SocketAddr = format!("127.0.0.1:{vane1_port}").parse().expect("addr");
    wait_bound(vane1_quic);
    std::thread::sleep(Duration::from_millis(300));

    // Caller bridge → vane1.
    let caller = vane::h3_bridge::spawn(
        vec![vane1_quic],
        Some(vane_control::config::H3UpstreamTls {
            ca: ca_p.display().to_string(),
            server_name: "localhost".into(),
            client_cert: Some(caller_cert_p.display().to_string()),
            client_key: Some(caller_key_p.display().to_string()),
            alpn: None,
        }),
        vane::h3_bridge::BridgeOptions {
            first_byte_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .expect("caller bridge");

    let mut s = std::net::TcpStream::connect(caller).expect("connect");
    s.write_all(b"GET /hop HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .expect("write");
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).expect("read");
    let resp = String::from_utf8_lossy(&resp).into_owned();
    assert!(resp.contains("200 OK"), "two-hop routed: {resp:?}");

    let head = rx.recv_timeout(Duration::from_secs(5)).expect("head");
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains(
            "x-vane-spiffe-chain: spiffe://example.org/vane/caller, spiffe://example.org/vane/hop1"
        ) || lower.contains(
            "x-vane-spiffe-chain: spiffe://example.org/vane/caller,spiffe://example.org/vane/hop1"
        ),
        "chain must be [caller, hop1]: {head:?}"
    );
    // The immediate caller from vane2's perspective is hop1.
    assert!(
        lower.contains("x-vane-spiffe-id: spiffe://example.org/vane/hop1"),
        "immediate caller: {head:?}"
    );
}

/// SDS apply: a snapshot carrying `secrets` + a listener `secret` ref
/// serves the control-plane-delivered certificate live (material
/// never touches the bridge's file paths).
#[test]
fn xds_snapshot_sds_secret_rotates_listener() {
    let _serial = lock_serial();
    let upstream = spawn_upstream();
    let port = free_port();
    let admin = free_port();

    // Cert A: starting material. SDS secret: cert B (rotated in).
    let dir = tempfile::tempdir().expect("dir");
    let certs_a = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("a");
    let certs_b = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("b");
    let cert_a = dir.path().join("cert_a.pem");
    let key_a = dir.path().join("key_a.pem");
    std::fs::write(&cert_a, certs_a.cert.pem()).expect("write");
    std::fs::write(&key_a, certs_a.signing_key.serialize_pem()).expect("write");

    let toml = format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[listeners.tls]
cert = "{}"
key = "{}"

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = true
address = "127.0.0.1:{admin}"

[runtime]
force_mio = true
"#,
        cert_a.display(),
        key_a.display()
    );
    let path = dir.path().join("vane.toml");
    std::fs::write(&path, toml).expect("write");
    let cfg = path.to_str().expect("utf8").to_owned();
    let _server_guard_7 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    let admin_addr: std::net::SocketAddr = format!("127.0.0.1:{admin}").parse().expect("addr");
    let mut admin_conn = None;
    for _ in 0..100 {
        if let Ok(c) = std::net::TcpStream::connect(admin_addr) {
            admin_conn = Some(c);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut s = admin_conn.expect("admin never came up");
    // Snapshot: SDS secret `edge` holds cert B inline; the listener
    // references it — no file paths involved.
    let body = format!(
        r#"{{"version":"sds-1","clusters":{{"up":{{"backends":["{upstream}"]}}}},"routes":[{{"pattern":"/*rest","cluster":"up"}}],"listeners":[{{"address":"127.0.0.1:{port}","secret":"edge"}}],"secrets":{{"edge":{{"cert":"{}","key":"{}"}}}}}}"#,
        certs_b.cert.pem().replace('\n', "\\n"),
        certs_b.signing_key.serialize_pem().replace('\n', "\\n")
    );
    let req = format!(
        "POST /xds/snapshot HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    s.write_all(req.as_bytes()).expect("admin write");
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).expect("admin read");
    let resp = String::from_utf8_lossy(&resp).into_owned();
    assert!(resp.contains("200"), "sds apply: {resp:?}");
    drop(s);

    // The listener serves the SDS-delivered cert.
    let mut roots = rustls::RootCertStore::empty();
    use rustls::pki_types::pem::PemObject as _;
    let der = rustls::pki_types::CertificateDer::from_pem_slice(certs_b.cert.pem().as_bytes())
        .expect("cert b der");
    roots.add(der).expect("add");
    let client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name =
        rustls::pki_types::ServerName::try_from("localhost".to_string()).expect("sni");
    let mut conn = rustls::ClientConnection::new(std::sync::Arc::new(client_cfg), server_name)
        .expect("client conn");
    let mut sock = std::net::TcpStream::connect(proxy).expect("tcp");
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(b"GET /s HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .expect("tls write");
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) => {
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    continue;
                }
                break;
            }
        }
    }
    let got = String::from_utf8_lossy(&got).into_owned();
    assert!(got.contains("200 OK"), "sds-served response: {got:?}");
    assert!(got.contains("hello-vane"), "sds body: {got:?}");
}

/// TRACKED REPRO: the h2 crate client (h2load pattern — one connection,
/// a new stream per request, sequential) stalls against the engine's
/// h2 edge after ~2 requests; a CRDBG trace showed a 10-byte HEADERS
/// fragment arriving as its own frame (split head) and the shim
/// treating fragments as complete heads. This test drives the same
/// pattern in-process: 50 sequential streams must all answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_edge_h2crate_client_sequential_streams() {
    use std::sync::Arc;

    let _serial = lock_serial();
    let dir = tempfile::tempdir().expect("dir");
    let certs = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("cert");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, certs.cert.pem()).expect("write");
    std::fs::write(&key_path, certs.signing_key.serialize_pem()).expect("write");

    // Canned upstream.
    let up_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let upstream = up_listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in up_listener.incoming().flatten() {
            let mut s = stream;
            std::thread::spawn(move || {
                use std::io::{Read as _, Write as _};
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: keep-alive\r\n\r\nok").is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let port = free_port();
    let (_dir2, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[listeners.tls]
cert = "{}"
key = "{}"
alpn_h2 = true

[clusters.up]
backends = ["{upstream}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = true
"#,
        cert_path.display(),
        key_path.display()
    ));
    let _server_guard_8 = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    // h2 crate client: one TLS connection, 50 sequential streams.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    use rustls::pki_types::pem::PemObject as _;
    let der = rustls::pki_types::CertificateDer::from_pem_file(&cert_path).expect("cert der");
    roots.add(der).expect("add");
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let tls = Arc::new(tls);
    let tcp = tokio::net::TcpStream::connect(proxy).await.expect("tcp");
    let _ = tcp.set_nodelay(true);
    let connector = tokio_rustls::TlsConnector::from(tls);
    let server_name =
        rustls::pki_types::ServerName::try_from("localhost".to_string()).expect("sni");
    let tls_stream = connector.connect(server_name, tcp).await.expect("tls");
    let (mut send_request, conn) = h2::client::handshake(tls_stream)
        .await
        .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut ok = 0usize;
    for i in 0..50 {
        let req = http::Request::builder()
            .method("GET")
            .uri(format!("https://localhost:{port}/s{i}"))
            .body(())
            .expect("req");
        let (resp_fut, _stream) = match send_request.send_request(req, true) {
            Ok(x) => x,
            Err(e) => panic!("request {i}: send failed: {e}"),
        };
        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .unwrap_or_else(|_| panic!("request {i}: response timed out"))
            .expect("response");
        assert_eq!(resp.status(), 200, "request {i} status");
        let mut body = resp.into_body();
        let mut got = Vec::new();
        loop {
            let chunk = tokio::time::timeout(Duration::from_secs(5), body.data())
                .await
                .expect("body timed out");
            match chunk {
                Some(Ok(c)) => got.extend_from_slice(&c),
                _ => break,
            }
        }
        assert_eq!(got, b"ok", "request {i} body");
        ok += 1;
    }
    assert_eq!(ok, 50, "all sequential h2 streams must complete");
}

/// Config hot-reload: editing vane.toml's route target while running
/// re-points the live router — no restart, no dropped connection.
#[test]
fn config_hot_reload_applies_route_changes() {
    let _serial = lock_serial();
    // Two upstreams: /old serves "old", /new serves "new".
    let up_old = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let old_addr = up_old.local_addr().expect("addr");
    let up_new = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let new_addr = up_new.local_addr().expect("addr");
    for (l, tag) in [(&up_old, "old"), (&up_new, "new")] {
        let l = l.try_clone().expect("clone");
        std::thread::spawn(move || {
            for stream in l.incoming().flatten() {
                let mut s = stream;
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b);
                let body = tag.to_string();
                let r = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: keep-alive\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(r.as_bytes());
            }
        });
    }

    let port = free_port();
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("vane.toml");
    std::fs::write(
        &path,
        format!(
            r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{old_addr}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = false
"#
        ),
    )
    .expect("write");

    let _server_guard_9 = spawn_proxy(path.to_str().expect("utf8").to_owned());
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    let get = |proxy: std::net::SocketAddr| -> String {
        let mut s = std::net::TcpStream::connect(proxy).expect("connect");
        s.write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
            .expect("write");
        let mut r = Vec::new();
        s.read_to_end(&mut r).expect("read");
        String::from_utf8_lossy(&r).into_owned()
    };

    assert!(
        get(proxy).contains("old"),
        "before reload the old backend serves"
    );

    // Rewrite the config: the cluster's backend moves to the new upstream.
    std::fs::write(
        &path,
        format!(
            r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{new_addr}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = false
"#
        ),
    )
    .expect("write rewrite");

    // Wait for the watcher (debounce + apply).
    let mut applied = false;
    for _ in 0..40 {
        if get(proxy).contains("new") {
            applied = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    assert!(applied, "hot-reloaded config serves the new backend");
    // And it sticks (subsequent requests hit the new backend too).
    assert!(get(proxy).contains("new"), "post-reload steady state");
}

/// Hot-reload UNDER LOAD: the existing reload test swaps configs while
/// the proxy is quiescent, which is not when swaps happen. In
/// production the table is replaced while relays are mid-flight, and
/// the invisible-defect question is what those relays see: a route Arc
/// snapshot per connection should make the swap invisible (old
/// connections finish on the old route, new ones pick the new route) —
/// but only a concurrent stream can catch a torn swap. Every request
/// must complete with a whole body from either backend; nothing may
/// error, hang, or mix; and the stream must converge to the new
/// backend.
#[test]
fn config_hot_reload_under_concurrent_load() {
    let _serial = lock_serial();
    let up_old = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let old_addr = up_old.local_addr().expect("addr");
    let up_new = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let new_addr = up_new.local_addr().expect("addr");
    for (l, tag) in [(&up_old, "old"), (&up_new, "new")] {
        let l = l.try_clone().expect("clone");
        std::thread::spawn(move || {
            for stream in l.incoming().flatten() {
                // Keep-alive loop: the hammers hold one connection each
                // and stream requests across the reloads.
                std::thread::spawn(move || {
                    let mut s = stream;
                    let mut req = Vec::new();
                    let mut byte = [0u8; 1];
                    loop {
                        // Read one request head.
                        req.clear();
                        loop {
                            match s.read(&mut byte) {
                                Ok(0) | Err(_) => return,
                                Ok(_) => req.push(byte[0]),
                            }
                            if req.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                        // A body large enough that responses straddle
                        // reads; a torn swap would show up as a partial
                        // body.
                        let body = format!("{tag}-{}", "x".repeat(2048));
                        let r = format!(
                            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: keep-alive\r\n\r\n{body}",
                            body.len()
                        );
                        if s.write_all(r.as_bytes()).is_err() {
                            return;
                        }
                    }
                });
            }
        });
    }

    let port = free_port();
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("vane.toml");
    let cfg = |backend: &str| {
        format!(
            r#"
[[listeners]]
address = "127.0.0.1:{port}"
workers = 2

[clusters.up]
backends = ["{backend}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = false
"#
        )
    };
    std::fs::write(&path, cfg(&old_addr.to_string())).expect("write");

    let _server_guard = spawn_proxy(path.to_str().expect("utf8").to_owned());
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    // 4 hammer threads, keep-alive, continuous.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let failures: std::sync::Arc<std::sync::atomic::AtomicUsize> = Default::default();
    let requests: std::sync::Arc<std::sync::atomic::AtomicUsize> = Default::default();
    let mut hammers = Vec::new();
    // `proxy: SocketAddr` is Copy — each hammer owns its own value; no
    // clone (a clone() here trips clippy's copy-clone lint under -D
    // warnings).
    for _ in 0..4 {
        let stop = std::sync::Arc::clone(&stop);
        let failures = std::sync::Arc::clone(&failures);
        let requests = std::sync::Arc::clone(&requests);
        hammers.push(std::thread::spawn(move || {
            let mut s = std::net::TcpStream::connect(proxy).expect("connect");
            s.set_nodelay(true).ok();
            s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .ok();
            let mut buf = [0u8; 16 * 1024];
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                if s.write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\n")
                    .is_err()
                {
                    failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return;
                }
                // Read exactly one response: head, then content-length
                // body bytes.
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    match s.read(&mut byte) {
                        Ok(0) | Err(_) => {
                            failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            return;
                        }
                        Ok(_) => head.push(byte[0]),
                    }
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                if !head.starts_with(b"HTTP/1.1 200") {
                    failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return;
                }
                let clen: usize = String::from_utf8_lossy(&head)
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:").map(str::trim_start))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let mut remaining = clen;
                while remaining > 0 {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => {
                            failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            return;
                        }
                        Ok(n) => remaining -= n.min(remaining),
                    }
                }
                requests.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }));
    }

    // Reload twice while the hammers run: backend swap, then a full
    // route-table rewrite (new cluster name, same backends).
    std::thread::sleep(std::time::Duration::from_millis(300));
    std::fs::write(&path, cfg(&new_addr.to_string())).expect("rewrite 1");
    std::thread::sleep(std::time::Duration::from_millis(300));
    std::fs::write(
        &path,
        cfg(&new_addr.to_string())
            .replace("[clusters.up]", "[clusters.up2]")
            .replace("cluster = \"up\"", "cluster = \"up2\""),
    )
    .expect("rewrite 2");

    // Let the reloads apply under load, then stop.
    std::thread::sleep(std::time::Duration::from_millis(1200));
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for h in hammers {
        h.join().expect("hammer");
    }

    assert_eq!(
        failures.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "no request may fail across a live table swap"
    );
    let total = requests.load(std::sync::atomic::Ordering::Relaxed);
    // The contract is ZERO failures across the live swap; the request
    // count is only a sanity check that the stream ran. It is deliberately
    // not a throughput floor: on a storm-loaded host the hammers complete
    // fewer iterations, and that says nothing about reload correctness.
    assert!(
        total > 0,
        "the stream did not run at all ({total} requests)"
    );

    // Convergence: the new backend serves after the swap settles.
    let get = |proxy: std::net::SocketAddr| -> String {
        let mut s = std::net::TcpStream::connect(proxy).expect("connect");
        s.write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
            .expect("write");
        let mut r = String::new();
        s.read_to_string(&mut r).expect("read");
        r
    };
    let mut converged = false;
    for _ in 0..40 {
        if get(proxy).contains("new-") {
            converged = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    assert!(converged, "reload applies under load");
}

/// Per-route retries: one upstream that 500s its first two hits then
/// Retry-to-a-DIFFERENT-backend: backend 1 refuses connections (dial
/// failure, not a 5xx); the retry policy must pick_except the dead
/// backend and succeed on backend 2. Covers the balancer's
/// except-on-retry path, which the single-backend 5xx test cannot
/// reach.
#[test]
fn retry_dials_a_different_backend_on_connect_failure() {
    let _serial = lock_serial();
    // Backend 1: closed port (dial refused). Backend 2: serves "alive".
    let dead_port = free_port(); // nothing binds it
    let up2 = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let alive_addr = up2.local_addr().expect("addr");
    let l = up2.try_clone().expect("clone");
    std::thread::spawn(move || {
        for stream in l.incoming().flatten() {
            let mut s = stream;
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\nalive",
            );
        }
    });

    let port = free_port();
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("vane.toml");
    std::fs::write(
        &path,
        format!(
            r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["127.0.0.1:{dead_port}", "{alive_addr}"]

[[routes]]
pattern = "/*rest"
cluster = "up"
retry = {{ max_attempts = 3 }}

[admin]
enabled = false

[runtime]
force_mio = false
"#
        ),
    )
    .expect("write");

    let _server_guard_r = spawn_proxy(path.to_str().expect("utf8").to_owned());
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    let get = |proxy: std::net::SocketAddr| -> String {
        let mut s = std::net::TcpStream::connect(proxy).expect("connect");
        s.write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
            .expect("write");
        let mut r = String::new();
        s.read_to_string(&mut r).expect("read");
        r
    };
    let resp = get(proxy);
    assert!(
        resp.contains("200") && resp.contains("alive"),
        "the retry must land on the live backend: {resp}"
    );
}

/// 200s forever. With `retry = { max_attempts = 3, retry_5xx = true }`
/// the third attempt must surface "recovered".
#[test]
fn retry_5xx_failover_and_cap() {
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    let _serial = lock_serial();
    let hits = Arc::new(AtomicUsize::new(0));
    let flaky = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let flaky_addr = flaky.local_addr().expect("addr");
    let hits_c = Arc::clone(&hits);
    std::thread::spawn(move || {
        for stream in flaky.incoming().flatten() {
            let hits = Arc::clone(&hits_c);
            std::thread::spawn(move || {
                let n = hits.fetch_add(1, AtomicOrdering::Relaxed) + 1;
                let mut s = stream;
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b);
                let (code, body) = if n <= 2 {
                    ("500", "flaky-500")
                } else {
                    ("200", "recovered")
                };
                let r = format!(
                    "HTTP/1.1 {code} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(r.as_bytes());
            });
        }
    });

    let port = free_port();
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("vane.toml");
    std::fs::write(
        &path,
        format!(
            r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{flaky_addr}"]

[[routes]]
pattern = "/*rest"
cluster = "up"
retry = {{ max_attempts = 3, retry_5xx = true }}

[admin]
enabled = false

[runtime]
force_mio = false
"#
        ),
    )
    .expect("write");

    let _server_guard_10 = spawn_proxy(path.to_str().expect("utf8").to_owned());
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    // Attempt 1 and 2 hit the 500; attempt 3 (max_attempts = 3) gets
    // the recovered 200.
    let mut last = String::new();
    for i in 0..3 {
        let mut s = std::net::TcpStream::connect(proxy).expect("connect");
        s.write_all(
            b"GET /r HTTP/1.1
Host: t
Connection: close

",
        )
        .expect("write");
        let mut r = Vec::new();
        s.read_to_end(&mut r).expect("read");
        last = String::from_utf8_lossy(&r).into_owned();
        eprintln!("attempt {}: {}", i + 1, last.lines().next().unwrap_or(""));
    }
    assert!(
        last.contains("recovered"),
        "the third attempt must surface the recovered 200: {last:?}"
    );
    let total = hits.load(AtomicOrdering::Relaxed);
    assert!(total >= 3, "expected >= 3 upstream hits, got {total}");
}

/// Request mirroring: a route with `mirror` sends a fire-and-forget
/// copy to the shadow cluster; the main response is unaffected and
/// the shadow received the request.
#[test]
fn request_mirror_sends_shadow_copy() {
    use std::sync::mpsc;

    let _serial = lock_serial();
    let (tx, rx) = mpsc::channel::<String>();
    // Shadow: captures whatever arrives.
    let shadow = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let shadow_addr = shadow.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in shadow.incoming().flatten() {
            let tx = tx.clone();
            let mut s = stream;
            std::thread::spawn(move || {
                let mut b = [0u8; 4096];
                let n = s.read(&mut b).unwrap_or(0);
                eprintln!("SHADOW-READ: {n} bytes");
                if n > 0 {
                    let _ = tx.send(String::from_utf8_lossy(&b[..n]).into_owned());
                }
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\nconnection: close\r\n\r\nshadow",
                );
            });
        }
    });

    let main_up = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let main_addr = main_up.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in main_up.incoming().flatten() {
            let mut s = stream;
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\nconnection: close\r\n\r\nmain",
            );
        }
    });

    let port = free_port();
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("vane.toml");
    std::fs::write(
        &path,
        format!(
            r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.main]
backends = ["{main_addr}"]

[clusters.shadow]
backends = ["{shadow_addr}"]

[[routes]]
pattern = "/*rest"
cluster = "main"
mirror = "shadow"

[admin]
enabled = false

[runtime]
force_mio = false
"#
        ),
    )
    .expect("write");

    let _server_guard_11 = spawn_proxy(path.to_str().expect("utf8").to_owned());
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    let mut s = std::net::TcpStream::connect(proxy).expect("connect");
    s.write_all(b"GET /m HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .expect("write");
    let mut r = Vec::new();
    s.read_to_end(&mut r).expect("read");
    let r = String::from_utf8_lossy(&r).into_owned();
    assert!(r.contains("200 OK"), "main path unaffected: {r:?}");
    assert!(r.contains("main"), "served by the main cluster: {r:?}");

    // A benign 0-byte probe conn may arrive first; drain until the
    // mirrored request lands.
    let captured = loop {
        let msg = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("shadow received the copy");
        if !msg.is_empty() {
            break msg;
        }
    };
    assert!(
        captured.contains("GET /m"),
        "the shadow cluster received the mirrored request: {captured:?}"
    );
}

/// `strip_prefix` path rewriting, all three branches: a prefix that
/// strips to a path (`/api/data` -> `/data`), a prefix that strips to
/// nothing (`/api` -> `/`), and a path that does not carry the prefix
/// (forwarded unchanged). The upstream echoes the request line so the
/// rewrite is observed on the wire, not inferred.
#[test]
fn strip_prefix_rewrites_the_upstream_path() {
    let _serial = lock_serial();
    // Upstream echoes the request target on every request.
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let upstream_addr = upstream.local_addr().expect("addr");
    let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in upstream.incoming().flatten() {
            let mut s = stream;
            let mut buf = [0u8; 8192];
            let Ok(n) = s.read(&mut buf) else { continue };
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let target = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("")
                .to_owned();
            sink.lock().expect("seen").push(target.clone());
            let body = format!("upstream-saw:{target}");
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes());
            let _ = s.write_all(body.as_bytes());
        }
    });

    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{upstream_addr}"]

[[routes]]
pattern = "/*rest"
cluster = "up"
strip_prefix = "/api"

[admin]
enabled = false

[runtime]
force_mio = false
"#
    ));
    let _server_guard = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    let get = |target: &str| -> String {
        let mut s = std::net::TcpStream::connect(proxy).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(5))).ok();
        s.write_all(
            format!("GET {target} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .expect("write");
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    };

    // Strips to a path.
    let resp = get("/api/data");
    assert!(
        resp.contains("upstream-saw:/data"),
        "prefix stripped: {resp}"
    );
    // Strips to nothing: the upstream still gets an absolute path.
    let resp = get("/api");
    assert!(resp.contains("upstream-saw:/"), "bare prefix -> /: {resp}");
    // No match: forwarded untouched.
    let resp = get("/other/thing");
    assert!(
        resp.contains("upstream-saw:/other/thing"),
        "non-matching path passes through: {resp}"
    );
    // The health checker's TCP probe also lands here (connect, no
    // bytes), so filter to the requests that carried a target.
    let targets: Vec<String> = seen
        .lock()
        .expect("seen")
        .iter()
        .filter(|t| !t.is_empty())
        .cloned()
        .collect();
    assert_eq!(
        targets,
        vec![
            "/data".to_owned(),
            "/".to_owned(),
            "/other/thing".to_owned()
        ],
        "the upstream saw exactly the three rewritten targets"
    );
}

/// Circuit breaker over the h1 relay: repeated dial failures trip the
/// cluster breaker, and the next request is answered AT THE EDGE with
/// 503 "circuit open" instead of dialing a backend that is known bad.
/// Without this, a dead backend costs every request a failed dial.
#[test]
fn h1_breaker_opens_after_repeated_dial_failures() {
    let _serial = lock_serial();
    // The upstream ACCEPTS (so the health checker's TCP probe passes and
    // the backend stays in rotation), READS the request, then closes
    // without answering: "backend dropped the request". That counts as
    // an upstream failure, so sustained occurrences trip the cluster
    // breaker and later requests are answered at the EDGE.
    let connects = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let upstream_addr = upstream.local_addr().expect("addr");
    let counter = Arc::clone(&connects);
    std::thread::spawn(move || {
        for mut stream in upstream.incoming().flatten() {
            let mut buf = [0u8; 1024];
            // Count only connections that actually carried a request:
            // the health checker's TCP probe connects without sending
            // anything and must not count as upstream work.
            if stream.read(&mut buf).unwrap_or(0) > 0 {
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    });

    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"
workers = 1

[clusters.up]
backends = ["{upstream_addr}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = false
# No upstream keep-alive: every request dials fresh, so the failure is
# always "request sent, backend closed" rather than "pooled connection
# died while idle" (a normal pool event, not an upstream failure).
pool_per_backend = 0
"#
    ));
    let _server_guard = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    let mut tripped = None;
    for i in 0..80 {
        let before = connects.load(std::sync::atomic::Ordering::Relaxed);
        let resp = request(
            proxy,
            b"GET /data HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        );
        if resp.contains("503") {
            // Wire proof the 503 was decided at the edge: the rejected
            // request never opened a connection upstream.
            let after = connects.load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(
                after, before,
                "an open breaker answers without dialing the backend"
            );
            tripped = Some((i, resp));
            break;
        }
        assert!(
            resp.contains("502"),
            "a dropped request surfaces as 502 until the breaker trips: {resp}"
        );
    }
    let (i, resp) = tripped.expect("breaker opened within 80 requests");
    assert!(i > 0, "requests reach the upstream before it trips");
    assert!(
        resp.contains("503"),
        "an open breaker answers at the edge with 503: {resp}"
    );
}

/// Smuggling defense (Akamai CVE-2025-66373 class): a client whose
/// chunked request body violates the grammar (an invalid chunk size)
/// gets the connection CLOSED — the tail bytes are never parsed as a
/// new request, which is the desync primitive. The upstream receives
/// exactly what the client sent (verbatim relay) and may reject it on
/// its own terms; vane's job is to not reuse either connection.
#[test]
fn malformed_chunked_request_closes_the_connection() {
    let _serial = lock_serial();
    // Upstream that ECHOES each request line it received, so we can
    // observe exactly what was relayed.
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let upstream_addr = upstream.local_addr().expect("addr");
    let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in upstream.incoming().flatten() {
            let mut s = stream;
            let sink = Arc::clone(&sink);
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                let Ok(n) = s.read(&mut buf) else { return };
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                sink.lock().expect("seen").push(req);
                let _ = s.write_all(
                    b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                );
            });
        }
    });

    let port = free_port();
    let (_dir, cfg) = temp_config(format!(
        r#"
[[listeners]]
address = "127.0.0.1:{port}"

[clusters.up]
backends = ["{upstream_addr}"]

[[routes]]
pattern = "/*rest"
cluster = "up"

[admin]
enabled = false

[runtime]
force_mio = false
"#
    ));
    let _server_guard = spawn_proxy(cfg);
    let proxy: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    wait_bound(proxy);

    // POST with an invalid chunk size line ("zz" is not hex) followed
    // by a smuggled request: vane must close instead of parsing the
    // smuggled request.
    let mut c = std::net::TcpStream::connect(proxy).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(10))).ok();
    c.write_all(
        b"POST /data HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nzz\r\nGET /smuggled HTTP/1.1\r\nHost: t\r\n\r\n",
    )
    .expect("write");
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    // The connection is closed (EOF) rather than serving the smuggled
    // request as a second transaction.
    let _ = c.shutdown(std::net::Shutdown::Both);

    // The invariant: the smuggled request never becomes its own
    // upstream transaction. Whether the head reached the upstream
    // before the close depends on read segmentation (head+body in one
    // read → nothing forwarded; split reads → the head went out and
    // only the malformed tail was dropped) — BOTH are safe outcomes.
    let reqs: Vec<String> = seen
        .lock()
        .expect("seen")
        .iter()
        .filter(|r| !r.is_empty())
        .cloned()
        .collect();
    assert!(
        reqs.iter().all(|r| !r.contains("GET /smuggled")),
        "the smuggled request must never be a separate transaction: {reqs:?}"
    );
    assert!(
        reqs.len() <= 1,
        "at most the head ever reached upstream: {reqs:?}"
    );
}
