//! What the fuzz targets share.

/// Run `target` on `data` so that, on Windows too, libFuzzer saves an input
/// that makes it fail.
///
/// A broken rule is a panic, which libfuzzer-sys turns into Rust's abort. On
/// Windows that's a "fast fail" no handler can catch, so libFuzzer would stop
/// without saving the input. The C runtime's `abort` raises SIGABRT instead,
/// which libFuzzer handles: it writes `artifacts/<target>/crash-…` first.
pub fn run(target: fn(&[u8]), data: &[u8]) {
    #[cfg(windows)]
    {
        static HOOK: std::sync::Once = std::sync::Once::new();
        HOOK.call_once(|| {
            std::panic::set_hook(Box::new(|info| {
                eprintln!("{info}");
                unsafe extern "C" {
                    fn abort() -> !;
                }
                // SAFETY: the C runtime's abort takes nothing and never returns.
                unsafe { abort() }
            }))
        });
    }
    target(data)
}
