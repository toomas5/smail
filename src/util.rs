//! Small shared helpers.

use std::time::{SystemTime, UNIX_EPOCH};

/// Fill an array from the OS CSPRNG. Panics only if the OS RNG is unavailable,
/// in which case nothing secure can be done anyway.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("operating system random number generator unavailable");
    b
}

/// Milliseconds since the Unix epoch (wall clock).
pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// First 4 bytes as hex: enough to tell IDs apart in logs, never a full key.
pub fn short_hex(b: &[u8]) -> String {
    hex::encode(&b[..b.len().min(4)])
}
