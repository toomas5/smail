//! Optional desktop integration: starting smail when you log in (minimised),
//! flashing the taskbar button and showing system notifications for new
//! messages.
//!
//! Everything here is best effort. A failure is logged and otherwise ignored;
//! it never stops smail from working.
//!
//! * **Windows:** the console window is minimised and flashed directly. Start
//!   with Windows is a shortcut in the Startup folder (run minimised).
//!   Notifications are Windows toasts. Windows only shows toasts for an app it
//!   knows, so turning them on also adds an "smail" Start-menu shortcut that
//!   carries smail's app id.
//! * **Linux:** start on login is an XDG autostart entry (opened in your
//!   terminal). The "flash" is the terminal bell, which most terminals turn
//!   into an urgency hint; notifications use `notify-send` if it's installed.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tracing::debug;

/// App id that Windows attributes smail's notifications to.
pub const APP_ID: &str = "smail.messenger";
#[cfg(windows)]
const SHORTCUT_NAME: &str = "smail.lnk";

/// Minimise our own terminal window (Windows; nothing elsewhere).
pub fn minimize_window() {
    #[cfg(windows)]
    win::minimize();
}

/// Whether smail is drawn by the classic Windows console window (conhost),
/// as opposed to Windows Terminal or another terminal (which leave only a
/// hidden stand-in console window). The classic console can't draw emoji: it
/// shows a box, and leaves the old character in the emoji's second column.
pub fn classic_console() -> bool {
    #[cfg(windows)]
    return win::console().is_some();
    #[cfg(not(windows))]
    false
}

/// Whether our window is in front, if that can be told directly (Windows
/// console windows). `None` means: rely on the terminal's focus events.
pub fn window_focused() -> Option<bool> {
    #[cfg(windows)]
    return win::focused();
    #[cfg(not(windows))]
    None
}

/// Draw attention to the window without stealing focus: the taskbar button
/// flashes (orange) until the window is brought to the front.
pub fn flash() {
    #[cfg(windows)]
    win::flash();
    #[cfg(not(windows))]
    {
        use std::io::Write;
        let mut out = std::io::stdout();
        let _ = out.write_all(b"\x07");
        let _ = out.flush();
    }
}

/// Put `text` on the clipboard. Windows: the system clipboard. Elsewhere: the
/// terminal's clipboard request (OSC 52), which most terminals pass on to the
/// system clipboard. The text is base64-encoded there, so it can't be read as
/// a terminal command.
pub fn copy_to_clipboard(text: &str) -> Result<()> {
    #[cfg(windows)]
    return win::set_clipboard(text);
    #[cfg(not(windows))]
    {
        use base64::Engine;
        use std::io::Write;
        let mut out = std::io::stdout();
        write!(out, "\x1b]52;c;{}\x07", base64::engine::general_purpose::STANDARD.encode(text))?;
        out.flush()?;
        Ok(())
    }
}

/// What's on the clipboard, as text ("" when it holds no text). smail reads it
/// itself for Ctrl+V: in its full screen the classic Windows console doesn't
/// paste on Ctrl+V, and with `/mouse on` right-click belongs to smail. On other
/// systems the terminal pastes by itself (usually Ctrl+Shift+V), and smail gets
/// the text as typed or pasted input.
pub fn paste_from_clipboard() -> Result<String> {
    #[cfg(windows)]
    return win::get_clipboard();
    #[cfg(not(windows))]
    anyhow::bail!("use your terminal's paste (usually Ctrl+Shift+V)")
}

/// Show a system notification. Runs in the background; never blocks.
pub fn notify(title: &str, body: &str) {
    let (title, body) = (title.to_string(), body.to_string());
    std::thread::spawn(move || {
        #[cfg(windows)]
        if let Err(e) = win::toast(&title, &body) {
            debug!("notification failed: {e}");
        }
        #[cfg(not(windows))]
        if let Err(e) = std::process::Command::new("notify-send")
            .args(["--app-name=smail", &title, &body])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
        {
            debug!("notify-send failed: {e}");
        }
    });
}

/// Make sure notifications can be shown (Windows: the Start-menu shortcut with
/// smail's app id, pointing at this exe with `args`).
pub fn prepare_notifications(args: &[String]) -> Result<()> {
    #[cfg(windows)]
    {
        let dir = start_menu_dir().context("no Start menu folder")?;
        let exe = std::env::current_exe().context("locating smail.exe")?;
        win::write_shortcut(&dir.join(SHORTCUT_NAME), &exe, &join_args(args), false, Some(APP_ID))?;
    }
    #[cfg(not(windows))]
    let _ = args;
    Ok(())
}

/// Start smail (minimised) when you log in, with `args`; or stop doing so.
pub fn set_autostart(enable: bool, args: &[String]) -> Result<()> {
    let path = autostart_path().context("no autostart folder")?;
    if !enable {
        return match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("removing {}", path.display())),
        };
    }
    let exe = std::env::current_exe().context("locating smail")?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    #[cfg(windows)]
    win::write_shortcut(&path, &exe, &join_args(args), true, Some(APP_ID))?;
    #[cfg(not(windows))]
    std::fs::write(&path, desktop_entry(&exe, args)).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

pub fn autostart_enabled() -> bool {
    autostart_path().is_some_and(|p| p.exists())
}

fn autostart_path() -> Option<PathBuf> {
    #[cfg(windows)]
    return start_menu_dir().map(|d| d.join("Startup").join(SHORTCUT_NAME));
    #[cfg(not(windows))]
    dirs::config_dir().map(|d| d.join("autostart").join("smail.desktop"))
}

#[cfg(windows)]
fn start_menu_dir() -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("Microsoft").join("Windows").join("Start Menu").join("Programs"))
}

/// Command-line arguments as one string, quoted for Windows.
#[cfg_attr(not(windows), allow(dead_code))]
fn join_args(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            if a.is_empty() || a.contains([' ', '\t', '"']) {
                format!("\"{}\"", a.replace('"', "\\\""))
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// An XDG autostart entry that opens smail in the user's terminal.
#[cfg_attr(windows, allow(dead_code))]
fn desktop_entry(exe: &Path, args: &[String]) -> String {
    let quote = |s: &str| {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"").replace('$', "\\$").replace('`', "\\`"))
    };
    let mut exec = quote(&exe.display().to_string());
    for a in args {
        exec.push(' ');
        exec.push_str(&quote(a));
    }
    format!(
        "[Desktop Entry]\nType=Application\nName=smail\nComment=Serverless encrypted messenger\nExec={exec}\nTerminal=true\nX-GNOME-Autostart-enabled=true\n"
    )
}

/// Escape text for the toast's XML.
#[cfg_attr(not(windows), allow(dead_code))]
fn xml_escape(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&apos;".to_string(),
            c => c.to_string(),
        })
        .collect()
}

// The only unsafe code in smail: plain calls into the Windows API. Each one
// passes either nothing, a window handle we just got from Windows, or a
// properly sized struct/COM object owned by this function.
#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    use std::path::Path;

    use anyhow::{Context, Result};
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};
    use windows::Win32::Storage::EnhancedStorage::PKEY_AppUserModel_ID;
    use windows::Win32::System::Com::StructuredStorage::PROPVARIANT;
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile,
    };
    use windows::Win32::System::Console::GetConsoleWindow;
    use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    use windows::Win32::UI::WindowsAndMessaging::{
        FLASHW_TIMERNOFG, FLASHW_TRAY, FLASHWINFO, FlashWindowEx, GetForegroundWindow, IsWindowVisible, SW_MINIMIZE,
        SW_SHOWMINNOACTIVE, ShowWindow,
    };
    use windows::core::{HSTRING, Interface};

    use super::{APP_ID, xml_escape};

    /// Our console window, if it's a real, visible one. (Under Windows
    /// Terminal it's a hidden stand-in that can't be flashed or minimised.)
    pub(super) fn console() -> Option<windows::Win32::Foundation::HWND> {
        let h = unsafe { GetConsoleWindow() };
        (!h.is_invalid() && unsafe { IsWindowVisible(h) }.as_bool()).then_some(h)
    }

    pub fn minimize() {
        if let Some(h) = console() {
            let _ = unsafe { ShowWindow(h, SW_MINIMIZE) };
        }
    }

    pub fn focused() -> Option<bool> {
        console().map(|h| unsafe { GetForegroundWindow() } == h)
    }

    pub fn flash() {
        if let Some(h) = console() {
            let info = FLASHWINFO {
                cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
                hwnd: h,
                dwFlags: FLASHW_TRAY | FLASHW_TIMERNOFG,
                uCount: 0,
                dwTimeout: 0,
            };
            let _ = unsafe { FlashWindowEx(&info) };
        }
    }

    const CF_UNICODETEXT: u32 = 13;

    /// Open the clipboard (close it with `CloseClipboard`). Another program
    /// may have it open for a moment, so this tries for about 150 ms.
    fn open_clipboard() -> Result<()> {
        use windows::Win32::System::DataExchange::OpenClipboard;

        let owner = unsafe { GetConsoleWindow() };
        let owner = (!owner.is_invalid()).then_some(owner);
        let mut failed = None;
        for _ in 0..10 {
            match unsafe { OpenClipboard(owner) } {
                Ok(()) => return Ok(()),
                Err(e) => failed = Some(e),
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        let why = failed.map(|e| e.message()).unwrap_or_default();
        anyhow::bail!("the clipboard can't be opened: {why}")
    }

    /// The clipboard's text ("" if it holds none). Reads at most 256 Ki UTF-16
    /// units (far more than a message can hold).
    pub fn get_clipboard() -> Result<String> {
        use windows::Win32::Foundation::HGLOBAL;
        use windows::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, IsClipboardFormatAvailable};
        use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
        const MAX_UNITS: usize = 256 * 1024;

        if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) }.is_err() {
            return Ok(String::new());
        }
        open_clipboard()?;
        let res = (|| -> Result<String> {
            unsafe {
                // The clipboard keeps owning this memory; we only read it.
                let Ok(data) = GetClipboardData(CF_UNICODETEXT) else { return Ok(String::new()) };
                let mem = HGLOBAL(data.0);
                let p = GlobalLock(mem).cast::<u16>();
                if p.is_null() {
                    anyhow::bail!("the clipboard's text can't be read");
                }
                // The text ends at a NUL; never read past the memory block.
                let units = (GlobalSize(mem) / 2).min(MAX_UNITS);
                let all = std::slice::from_raw_parts(p, units);
                let len = all.iter().position(|&u| u == 0).unwrap_or(units);
                let text = String::from_utf16_lossy(&all[..len]);
                let _ = GlobalUnlock(mem);
                Ok(text)
            }
        })();
        let _ = unsafe { CloseClipboard() };
        res
    }

    /// Replace what's on the clipboard with `text` (as Unicode text).
    pub fn set_clipboard(text: &str) -> Result<()> {
        use windows::Win32::Foundation::{GlobalFree, HANDLE};
        use windows::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, SetClipboardData};
        use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};

        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        open_clipboard()?;
        let res = (|| -> Result<()> {
            unsafe {
                EmptyClipboard().context("clearing the clipboard")?;
                let mem = GlobalAlloc(GMEM_MOVEABLE, wide.len() * 2).context("clipboard memory")?;
                let p = GlobalLock(mem).cast::<u16>();
                if p.is_null() {
                    let _ = GlobalFree(Some(mem));
                    anyhow::bail!("clipboard memory couldn't be locked");
                }
                std::ptr::copy_nonoverlapping(wide.as_ptr(), p, wide.len());
                let _ = GlobalUnlock(mem);
                // On success the clipboard owns the memory.
                if let Err(e) = SetClipboardData(CF_UNICODETEXT, Some(HANDLE(mem.0))) {
                    let _ = GlobalFree(Some(mem));
                    return Err(e).context("setting the clipboard");
                }
                Ok(())
            }
        })();
        let _ = unsafe { CloseClipboard() };
        res
    }

    pub fn toast(title: &str, body: &str) -> windows::core::Result<()> {
        let xml = XmlDocument::new()?;
        xml.LoadXml(&HSTRING::from(format!(
            "<toast><visual><binding template=\"ToastGeneric\"><text>{}</text><text>{}</text></binding></visual></toast>",
            xml_escape(title),
            xml_escape(body)
        )))?;
        let toast = ToastNotification::CreateToastNotification(&xml)?;
        ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_ID))?.Show(&toast)
    }

    /// Create or replace a shortcut. Runs on its own thread so COM setup never
    /// interferes with the caller.
    pub fn write_shortcut(path: &Path, target: &Path, args: &str, minimized: bool, app_id: Option<&str>) -> Result<()> {
        let (path, target, args, app_id) =
            (path.to_owned(), target.to_owned(), args.to_owned(), app_id.map(str::to_owned));
        std::thread::spawn(move || -> Result<()> {
            unsafe {
                let init = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
                let res = (|| -> windows::core::Result<()> {
                    let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
                    link.SetPath(&HSTRING::from(target.as_os_str()))?;
                    link.SetArguments(&HSTRING::from(args.as_str()))?;
                    if let Some(dir) = target.parent() {
                        link.SetWorkingDirectory(&HSTRING::from(dir.as_os_str()))?;
                    }
                    link.SetDescription(&HSTRING::from("smail: serverless encrypted messenger"))?;
                    if minimized {
                        link.SetShowCmd(SW_SHOWMINNOACTIVE)?;
                    }
                    if let Some(id) = &app_id {
                        let store: IPropertyStore = link.cast()?;
                        store.SetValue(&PKEY_AppUserModel_ID, &PROPVARIANT::from(id.as_str()))?;
                        store.Commit()?;
                    }
                    let file: IPersistFile = link.cast()?;
                    file.Save(&HSTRING::from(path.as_os_str()), true)
                })();
                if init.is_ok() {
                    CoUninitialize();
                }
                res.with_context(|| format!("creating shortcut {}", path.display()))
            }
        })
        .join()
        .map_err(|_| anyhow::anyhow!("shortcut thread panicked"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_and_entries_are_quoted() {
        assert_eq!(
            join_args(&["--minimized".into(), "--data-dir".into(), r"C:\My Data".into()]),
            r#"--minimized --data-dir "C:\My Data""#
        );
        let e = desktop_entry(Path::new("/opt/smail/smail"), &["--data-dir".into(), "/home/a b/$x".into()]);
        assert!(e.contains(r#"Exec="/opt/smail/smail" "--data-dir" "/home/a b/\$x""#), "{e}");
        assert!(e.contains("Terminal=true"));
        assert_eq!(xml_escape("a<b & \"c\""), "a&lt;b &amp; &quot;c&quot;");
    }

    #[cfg(windows)]
    #[test]
    fn shortcuts_are_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.lnk");
        let exe = std::env::current_exe().unwrap();
        win::write_shortcut(&path, &exe, "--minimized", true, Some(APP_ID)).unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() > 0);
        // Replacing an existing one works too.
        win::write_shortcut(&path, &exe, "", false, None).unwrap();
    }
}
