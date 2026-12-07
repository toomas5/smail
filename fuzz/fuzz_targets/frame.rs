//! Anything a stranger can send over the network. Rules: see `smail::fuzz::frame`.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| smail_fuzz::run(smail::fuzz::frame, data));
