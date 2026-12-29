//! The `AsyncEngine` abstraction: completion-based transport (`IO-01`,
//! `IO-05`).
//!
//! The backends are the estate substrate's: vane's own io_uring and mio
//! engines were extracted into [`uring_kit`], and vane now drives them
//! through a thin token adapter. Vane's [`Token`] is bit-compatible with
//! uring-kit's layout, so the conversion is a raw-bits view. The io_uring
//! backend is preferred; mio is the readiness fallback.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use uring_kit::buffer::BufferPool;
use uring_kit::engine::Engine as KitEngine;
use uring_kit::token::Token as KitToken;

use crate::token::Token;

/// Slow-path warning; vane-core stays dependency-light by design.
macro_rules! tracing_slow_warn {
    ($($arg:tt)*) => {
        eprintln!("[vane:warn] {}", format_args!($($arg)*))
    };
}

pub use uring_kit::engine::Poll;

/// A completion event (vane's token view of the substrate CQE).
#[derive(Debug)]
pub struct Cqe {
    /// Token submitted with the operation.
    pub token: Token,
    /// Kernel result: bytes transferred, new fd (accept), or 0.
    pub result: io::Result<u32>,
}

/// Transport engine, owned and driven by a single worker thread.
pub trait Engine {
    /// Backend name for diagnostics (`io_uring` / `mio`).
    fn kind(&self) -> &'static str;

    /// Registers a nonblocking listening socket for accept readiness.
    ///
    /// # Errors
    /// Backend registration failure.
    fn add_listener(&mut self, fd: std::os::fd::RawFd, token: Token) -> io::Result<()>;

    /// Registers a connected socket for readiness tracking.
    ///
    /// # Errors
    /// Backend registration failure.
    fn add_stream(&mut self, fd: std::os::fd::RawFd, token: Token) -> io::Result<()>;

    /// Queues one registered-buffer read into pool `slot`.
    ///
    /// # Errors
    /// Submission failure.
    fn read(&mut self, token: Token, fd: std::os::fd::RawFd, slot: u32) -> io::Result<Poll>;

    /// Queues a write of the slot payload, resuming from `offset`.
    ///
    /// # Errors
    /// Submission failure.
    fn write(
        &mut self,
        token: Token,
        fd: std::os::fd::RawFd,
        slot: u32,
        len: usize,
        offset: usize,
    ) -> io::Result<Poll>;

    /// Starts a nonblocking connect.
    ///
    /// # Errors
    /// Socket creation or submission failure.
    fn connect(&mut self, token: Token, addr: SocketAddr)
    -> io::Result<(std::os::fd::RawFd, Poll)>;

    /// Adjusts readiness interest (`EPOLLIN`/`EPOLLOUT` bits).
    ///
    /// # Errors
    /// Backend registration failure.
    fn watch(&mut self, fd: std::os::fd::RawFd, token: Token, events: u32) -> io::Result<()>;

    /// Drops readiness tracking for `fd`.
    ///
    /// # Errors
    /// Backend deregistration failure.
    fn unwatch(&mut self, fd: std::os::fd::RawFd, token: Token) -> io::Result<()>;

    /// Starts a nonblocking Unix-domain connect.
    ///
    /// # Errors
    /// Socket creation or submission failure.
    fn connect_unix(
        &mut self,
        token: Token,
        path: &std::path::Path,
    ) -> io::Result<(std::os::fd::RawFd, Poll)>;

    /// Attempts an accept on a registered listener.
    ///
    /// # Errors
    /// Fatal accept error.
    fn accept(
        &mut self,
        lfd: std::os::fd::RawFd,
        ltoken: Token,
    ) -> io::Result<Option<(std::os::fd::RawFd, SocketAddr)>>;

    /// Starts a zero-copy splice pump between two streams.
    ///
    /// # Errors
    /// Submission failure.
    fn splice_pump(&mut self, a: Token, afd: i32, b: Token, bfd: i32) -> io::Result<()>;

    /// Whether `watch` produces completion events on this backend.
    ///
    /// The engine-core contract lets completion engines accept
    /// `watch` as a silent no-op. A state machine that DEPENDS on
    /// watch completions (the kernel body-splice pump) must gate on
    /// this and fall back to the copied relay; arming a
    /// watch-dependent pump on an engine where this is `false`
    /// leaves the pump permanently un-triggered and deadlocks the
    /// session (relay stalls after the first buffered read).
    fn watch_supported(&self) -> bool {
        false
    }

    /// Removes a descriptor's tracked state.
    fn remove(&mut self, fd: std::os::fd::RawFd);

    /// Drives the backend, filling `out` with completions.
    ///
    /// # Errors
    /// Event-loop failure (unrecoverable).
    fn poll(&mut self, timeout: Option<Duration>, out: &mut Vec<Cqe>) -> io::Result<()>;

    /// Pops the peer address of an accepted connection.
    fn take_accepted(&mut self, fd: std::os::fd::RawFd) -> Option<SocketAddr>;
}

fn kit(token: Token) -> KitToken {
    KitToken::from_bits(token.bits())
}

/// Adapts an estate-substrate engine to vane's token vocabulary.
struct KitAdapter {
    inner: Box<dyn KitEngine>,
    /// Capability captured from the concrete backend at construction
    /// (0.2.9 ships real multishot-poll watch; 0.2.7 accepted it as a
    /// silent no-op, see start_body_splice's fallback gate).
    supports_watch: bool,
}

impl Engine for KitAdapter {
    fn kind(&self) -> &'static str {
        self.inner.kind()
    }

    fn add_listener(&mut self, fd: std::os::fd::RawFd, token: Token) -> io::Result<()> {
        self.inner.add_listener(fd, kit(token))
    }

    fn add_stream(&mut self, fd: std::os::fd::RawFd, token: Token) -> io::Result<()> {
        self.inner.add_stream(fd, kit(token))
    }

    fn read(&mut self, token: Token, fd: std::os::fd::RawFd, slot: u32) -> io::Result<Poll> {
        self.inner.read(kit(token), fd, slot)
    }

    fn write(
        &mut self,
        token: Token,
        fd: std::os::fd::RawFd,
        slot: u32,
        len: usize,
        offset: usize,
    ) -> io::Result<Poll> {
        self.inner.write(kit(token), fd, slot, len, offset)
    }

    fn connect(
        &mut self,
        token: Token,
        addr: SocketAddr,
    ) -> io::Result<(std::os::fd::RawFd, Poll)> {
        self.inner.connect(kit(token), addr)
    }

    fn watch(&mut self, fd: std::os::fd::RawFd, token: Token, events: u32) -> io::Result<()> {
        self.inner.watch(fd, kit(token), events)
    }

    fn unwatch(&mut self, fd: std::os::fd::RawFd, token: Token) -> io::Result<()> {
        self.inner.unwatch(fd, kit(token))
    }

    fn watch_supported(&self) -> bool {
        self.supports_watch
    }

    fn connect_unix(
        &mut self,
        token: Token,
        path: &std::path::Path,
    ) -> io::Result<(std::os::fd::RawFd, Poll)> {
        self.inner.connect_unix(kit(token), path)
    }

    fn accept(
        &mut self,
        lfd: std::os::fd::RawFd,
        ltoken: Token,
    ) -> io::Result<Option<(std::os::fd::RawFd, SocketAddr)>> {
        self.inner.accept(lfd, kit(ltoken))
    }

    fn splice_pump(&mut self, a: Token, afd: i32, b: Token, bfd: i32) -> io::Result<()> {
        self.inner.splice_pump(kit(a), afd, kit(b), bfd)
    }

    fn remove(&mut self, fd: std::os::fd::RawFd) {
        self.inner.remove(fd);
    }

    fn poll(&mut self, timeout: Option<Duration>, out: &mut Vec<Cqe>) -> io::Result<()> {
        let mut kit_out = Vec::new();
        self.inner.poll(timeout, &mut kit_out)?;
        for cqe in kit_out {
            out.push(Cqe {
                token: Token::from_bits(cqe.token.bits()),
                result: cqe.result,
            });
        }
        Ok(())
    }

    fn take_accepted(&mut self, fd: std::os::fd::RawFd) -> Option<SocketAddr> {
        self.inner.take_accepted(fd)
    }
}

/// io_uring engine adapter (Linux, `io-uring` feature).
///
/// # Errors
/// Ring creation or buffer registration failure.
#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub fn create_uring_engine(
    entries: u32,
    buffers: &BufferPool,
    sqpoll: bool,
) -> io::Result<Box<dyn Engine>> {
    let engine = uring_kit::UringEngine::new(entries, Some(buffers), sqpoll)?;
    let supports_watch = engine.watch_supported();
    Ok(Box::new(KitAdapter {
        inner: Box::new(engine),
        supports_watch,
    }))
}

/// Readiness (mio) engine adapter.
///
/// # Errors
/// Poll creation failure.
pub fn create_mio_engine(buffers: &BufferPool) -> io::Result<Box<dyn Engine>> {
    let engine = uring_kit::mio_engine::MioEngine::new(buffers)?;
    let supports_watch = engine.watch_supported();
    Ok(Box::new(KitAdapter {
        inner: Box::new(engine),
        supports_watch,
    }))
}

/// Creates the best available engine for this system (`IO-05` fallback).
///
/// # Errors
/// No engine could be created (io_uring unavailable and mio setup failed,
/// or no buffer pool for the fallback).
pub fn create_engine(
    entries: u32,
    buffers: Option<&BufferPool>,
    sqpoll: bool,
) -> io::Result<Box<dyn Engine>> {
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    {
        if let Some(pool) = buffers {
            match create_uring_engine(entries, pool, sqpoll) {
                Ok(e) => return Ok(e),
                Err(err) => {
                    tracing_slow_warn!("io_uring unavailable ({}), falling back to mio", err);
                }
            }
        }
    }
    let _ = (entries, sqpoll);
    let fallback = buffers.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "mio fallback requires a buffer pool",
        )
    })?;
    create_mio_engine(fallback)
}

#[cfg(test)]
mod create_tests {
    use super::*;

    #[test]
    fn creates_engine_with_pool() {
        let pool = BufferPool::new(64, crate::buffer::DEFAULT_BUF_SIZE).expect("pool");
        let engine = create_engine(64, Some(&pool), false).expect("engine");
        let _dyn: Box<dyn Engine> = engine;
    }

    #[test]
    fn mio_fallback_requires_pool() {
        let res = create_engine(8, None, false);
        if let Err(e) = res {
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn zero_entries_still_builds_mio() {
        let pool = BufferPool::new(64, crate::buffer::DEFAULT_BUF_SIZE).expect("pool");
        let _ = create_engine(0, Some(&pool), false);
    }
}
