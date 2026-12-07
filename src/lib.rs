//! smail: a serverless, end-to-end encrypted terminal messenger.
//!
//! Layering (top to bottom); each layer only talks to the one below it:
//!
//! * `ui`        – terminal chat screen
//! * `engine`    – contacts, outbox, acks, history, verification, key-change detection
//! * `crypto`    – identity keys, PQ-hybrid sessions (Double Ratchet), SAS verification
//! * `store`     – encrypted local database
//! * `transport` – "connect me to identity X" (iroh direct, or Tor)

// No unsafe code, except the few Windows API calls in `desktop::win` (window
// flashing, notifications, shortcuts), which are allowed there explicitly.
#![deny(unsafe_code)]

// First, so its tr! macros can be used everywhere below.
#[macro_use]
pub mod i18n;
pub mod code;
pub mod config;
pub mod crypto;
pub mod desktop;
pub mod engine;
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzz;
pub mod identity;
pub mod keystore;
pub mod model;
pub mod paths;
pub mod profile;
pub mod sanitize;
pub mod store;
pub mod transport;
pub mod ui;
pub mod util;
