//! Offline verification of .oathcap files. No network or filesystem access,
//! so it also builds for the browser.

pub mod key;
pub mod proof;
mod session;
pub mod timestamp;
