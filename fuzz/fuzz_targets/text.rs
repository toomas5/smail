//! Text and names from others, as they're shown and saved. Rules: see `smail::fuzz::text`.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| smail_fuzz::run(smail::fuzz::text, data));
