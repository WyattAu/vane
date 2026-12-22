//! Fixed buffer pool (stable-address slots for `IORING_REGISTER_BUFFERS`).
//!
//! The implementation is the estate substrate's: vane's pool was extracted
//! into [`uring_kit::buffer`], and vane now consumes it directly (one
//! implementation, many consumers). The vane-specific policy constants
//! stay here.

pub use uring_kit::buffer::BufferPool;

/// Default per-slot buffer size (single read batch).
pub const DEFAULT_BUF_SIZE: usize = 4096;

/// Default slots per worker (power of two, io_uring registration-friendly).
pub const DEFAULT_POOL_SIZE: usize = 1024;

/// Smallest configurable slot size (policy: below this the fixed-buffer
/// registration amortizes nothing).
pub const MIN_BUF_SIZE: usize = 512;

/// Largest configurable slot size (policy: memory/backpressure bounds).
pub const MAX_BUF_SIZE: usize = 65536;
