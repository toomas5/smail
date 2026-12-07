//! What contacts, group members and strangers send inside a session. Rules: see `smail::fuzz::contact`.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| smail_fuzz::run(smail::fuzz::contact, data));
