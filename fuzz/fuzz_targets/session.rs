//! Forged or garbled encrypted messages. Rules: see `smail::fuzz::session`.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| smail_fuzz::run(smail::fuzz::session, data));
