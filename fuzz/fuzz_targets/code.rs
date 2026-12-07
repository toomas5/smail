//! Contact codes and published address records. Rules: see `smail::fuzz::code`.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| smail_fuzz::run(smail::fuzz::code, data));
