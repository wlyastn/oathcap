//! Capture web pages with a TLSNotary proof and verify them offline

pub mod archive;
pub mod capture;
pub mod key;
pub mod notary;
pub use oathcap_verify::proof;
pub mod text;
pub mod timestamp;
pub mod watch;
mod wire;

/// Most data an MPC-TLS session may carry, in bytes
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_sent: usize,
    pub max_recv: usize,
}
