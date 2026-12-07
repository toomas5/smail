//! The chat screen. Two styles share everything but the drawing:
//! * classic (this file): full screen, contacts on the left, conversation on
//!   the right, input at the bottom;
//! * inline ([`inline`]): messages are printed into the terminal's own
//!   scrollback and only an input box with menus stays at the bottom.
//!
//! Everything drawn that came from another person was already sanitised by the
//! engine; [`clean`] is applied again at draw time as defence in depth.

mod fx;
mod inline;
mod text;
mod theme;

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use chrono::{Local, TimeZone};
use crossterm::event::{
    DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture, Event as TermEvent,
    EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use crossterm::execute;
use futures::StreamExt;
use qrcode::render::unicode::Dense1x2;
use qrcode::{EcLevel, QrCode};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::config::{Config, Language, NotifyMode, QuietHours, ThemeName, TorMode, UiMode};
use crate::crypto::sas::{Phase, Role};
use crate::crypto::wire::MAX_TEXT_BYTES;
use crate::desktop;
use crate::engine::{Engine, Event};
use crate::i18n::lookup;
use crate::identity::IdentityPub;
use crate::model::{
    Contact, ContactState, FileMeta, FileState, Group, GroupState, LocalId, MsgStatus, PendingRequest, RequestFlag,
    StoredMessage,
};
use crate::sanitize::sanitize_text;
use crate::transport::{NetKind, NetPart, NetState, TOR_KIND};

const HISTORY_LIMIT: usize = 500;

/// Settings the UI can show and change (they take effect on restart).
#[derive(Clone, Debug, Default)]
pub struct UiSettings {
    pub config_path: Option<PathBuf>,
    pub tor: TorMode,
    /// New-message alerts (changeable at once with /notify).
    pub notify: NotifyMode,
    /// Started minimised (e.g. at login), so not the window in front.
    pub minimized: bool,
    /// Arguments that start this same profile (for /startup and shortcuts).
    pub profile_args: Vec<String>,
    /// Which chat screen to show.
    pub ui: UiMode,
    /// Animations (/effects).
    pub effects: bool,
    /// Clicking in the classic screen (/mouse). Off by default: while smail
    /// has the mouse, the console can't select, copy or paste with it.
    pub mouse: bool,
    /// Colour theme (/theme).
    pub theme: ThemeName,
    /// NO_COLOR is set: no colours whatever the theme (Mono).
    pub no_color: bool,
    /// The language smail speaks (/language).
    pub language: Language,
    /// No alerts in these hours (/quiet).
    pub quiet: Option<QuietHours>,
    /// Starting this profile asks for a passphrase (a restart would too).
    pub asks_passphrase: bool,
    /// The running smail.exe and when it was written: a newer file there
    /// means a new version to /restart into.
    pub exe: Option<(PathBuf, std::time::SystemTime)>,
    /// The chat to open (after /restart).
    pub open_chat: Option<LocalId>,
}

/// How the chat screen ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Quit,
    /// Start smail again in the same window (a newer smail.exe, a change of
    /// Tor mode), with `open` open. `tor`: the Tor mode to keep, so a mode
    /// given on the command line (`--tor only`) isn't lost; `None` uses the
    /// saved one.
    Restart {
        open: Option<LocalId>,
        tor: Option<TorMode>,
    },
}

/// What ends one run of a screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ending {
    Quit,
    Restart {
        tor: Option<TorMode>,
    },
    /// The other screen, at once, with everything as it was.
    Switch(UiMode),
}

/// The theme to draw in: Mono while NO_COLOR is set.
fn theme_for(s: &UiSettings) -> &'static theme::Theme {
    theme::get(if s.no_color { ThemeName::Mono } else { s.theme })
}

const TOR_STUCK_HELP: &str = "Tor can't get through. Usually one of two things blocks it:\n\n\
     1. Security software that scans encrypted connections (Kaspersky, ESET, Avast, Bitdefender…): \
     exclude smail.exe from that scanning.\n\
     2. Your network blocks Tor: use bridges. Get obfs4 lines from bridges.torproject.org, \
     add each with /bridge add <line>, point to the lyrebird helper (it comes with Tor Browser) \
     with /bridge helper <path>, then restart smail.\n\n\
     Tip: if Tor Browser also gets stuck on this computer, it's the network.";

/// Commands, as `/help` and the inline screen's command menu list them.
const COMMANDS: &[(&str, &str)] = &[
    ("/code", en!("show your contact code (and QR)")),
    ("/add <code>", en!("add a contact")),
    ("/requests", en!("review contact requests")),
    ("/verify", en!("compare safety words with the selected contact")),
    ("/group <name>", en!("start a group chat")),
    ("/invite", en!("add people to this group (its creator)")),
    ("/members", en!("who's in this group")),
    ("/leave", en!("leave this group")),
    ("/rename <name>", en!("your name for the contact; a group's name")),
    ("/name <name>", en!("change the name others see")),
    ("/send <path>", en!("send a file (up to 100 MB)")),
    ("/save", en!("save the newest received file to Downloads")),
    ("/autodelete <t>", en!("disappearing messages: off, 1h, 1d, 7d, 30d")),
    ("/mute [time]", en!("no alerts from this chat: 1h, 8h, 1d, 1w, or until /unmute")),
    ("/unmute", en!("alerts from this chat again")),
    ("/quiet [from-to]", en!("quiet hours without alerts, e.g. /quiet 22:00-07:00, or off")),
    ("/clear", en!("clear history and cancel unsent messages")),
    ("/delete", en!("remove the contact (they're told)")),
    ("/replacekey <code>", en!("contact got a new key (needs re-verify)")),
    ("/retry", en!("retry delivery now")),
    ("/restart", en!("start smail again: a new version, or Tor switched")),
    ("/tor [off|on|only]", en!("Tor: show or change (only = private mode)")),
    ("/bridge [add|clear]", en!("Tor bridges: hide that you use Tor")),
    ("/notify <mode>", en!("alerts: off, flash, on, preview")),
    ("/startup on|off", en!("start minimised when you log in")),
    ("/ui classic|inline", en!("chat screen: full screen, or in the scrollback")),
    ("/language [code]", en!("language: {codes}")),
    ("/settings", en!("theme, effects, alerts, Tor\u{2026} in one place")),
    ("/theme [name]", en!("colour theme: classic, calm, light, pink\u{2026}")),
    ("/effects [on|off]", en!("animations: shimmer, fades, flashes")),
    ("/mouse [on|off]", en!("on: click contacts and links (no text selection)")),
    ("/help", en!("this list")),
    ("/quit", en!("exit (Ctrl+C)")),
];

/// Keys on the classic screen, as `/help` shows them.
const CLASSIC_KEYS: &[(&str, &str)] = &[
    ("\u{2191} \u{2193} / Tab", en!("switch contact")),
    ("PgUp PgDn", en!("scroll history")),
    ("Alt+Enter", en!("new line in a message")),
    ("Ctrl+O", en!("copy a link from this chat")),
];

/// More keys for /help: what the mouse does, which depends on /mouse.
const MOUSE_ON_KEYS: &[(&str, &str)] = &[
    (en!("click"), en!("contacts; links (copies them); files (saves them)")),
    (en!("right-click"), en!("copy a message; anywhere else: paste (Ctrl+V pastes too)")),
];
const MOUSE_OFF_KEYS: &[(&str, &str)] = &[(en!("mouse"), en!("select, copy and paste as usual (Ctrl+V pastes too)"))];

/// The keys in /requests (each can be clicked).
const REQUEST_KEYS: &str = en!(" [a] accept   [i] ignore   [\u{2191}\u{2193}] select   [Esc] close");
/// The keys when picking people to invite to a group.
const PICK_KEYS: &str = en!(" [Space] pick   [Enter] invite   [\u{2191}\u{2193}] select   [Esc] close");
/// What joining a group means (shown with invitations).
const JOIN_NOTE: &str = "Joining lets the members reach you directly: they learn your connection address \
     (only your onion address if you use Tor only).";
/// The keys in the links list (Ctrl+O).
const LINK_KEYS: &str = en!(" [Enter] copy   [\u{2191}\u{2193}] select   [Esc] close");

/// What the marks in the chat mean (end of `/help`).
const LEGEND: &[(&str, &str)] = &[
    ("\u{2502} purple / grey", en!("message went over Tor (\u{1F9C5} if emoji work) / directly")),
    ("\u{25CF} \u{25CB}", en!("contact online / offline")),
    ("\u{25CF} \u{2022} \u{25CB} !", en!("network (bottom right): ready, getting ready, waiting, trouble")),
];

/// The command's name in a [`COMMANDS`] entry: `"/tor [off|on|only]"` -> `"tor"`.
fn command_name(usage: &str) -> &str {
    usage.trim_start_matches('/').split([' ', '<', '[']).next().unwrap_or("")
}

/// Whether running the command needs more typing first (an argument that
/// isn't optional).
fn takes_args(usage: &str) -> bool {
    usage.contains(' ') && !usage.contains('[')
}

/// The network's parts as dots: `● direct  • Tor 45%  ○ onion`.
/// * ready: green ●; `ready_dot` may draw it otherwise (filling in);
/// * working: a pulsing dot (still with `t` None, effects off) and a
///   shimmering label;
/// * waiting for another part: grey ○;
/// * trouble: a red `!` and a word.
fn net_spans(
    parts: &[NetPart],
    t: Option<f32>,
    ready_dot: impl Fn(NetKind) -> Option<(&'static str, Color)>,
) -> Vec<Span<'static>> {
    let dim = Style::new().fg(Color::DarkGray);
    let mut out = Vec::new();
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            out.push(Span::raw("  "));
        }
        let name = match p.kind {
            NetKind::Direct => tr!("direct").to_string(),
            NetKind::Tor if p.bridge => format!("Tor{}", tr!(" via bridge")),
            NetKind::Tor => "Tor".to_string(),
            NetKind::Onion => tr!("onion").to_string(),
        };
        match p.state {
            NetState::Ready => {
                let (dot, colour) = ready_dot(p.kind).unwrap_or(("\u{25CF}", Color::Green));
                out.push(Span::styled(format!("{dot} "), Style::new().fg(colour)));
                out.push(Span::styled(name, dim));
            }
            NetState::Working(pct) => {
                out.push(Span::styled(format!("{} ", fx::pulse(t)), Style::new().fg(Color::Yellow)));
                let label = match pct {
                    Some(n) => format!("{name} {n}%"),
                    None => name,
                };
                match t {
                    Some(t) => out.extend(fx::shimmer(&label, t, Style::new())),
                    None => out.push(Span::styled(label, dim)),
                }
            }
            NetState::Waiting => {
                out.push(Span::styled("\u{25CB} ", dim));
                out.push(Span::styled(name, dim));
            }
            NetState::Trouble => {
                let red = Style::new().fg(Color::Red);
                let word = if p.kind == NetKind::Onion { tr!("down") } else { tr!("blocked") };
                out.push(Span::styled("! ", red.add_modifier(Modifier::BOLD)));
                out.push(Span::styled(format!("{name} {word}"), red));
            }
        }
    }
    out
}

/// `/help`: the commands, then `keys` (which differ between the screens), then
/// what the marks mean.
fn help_lines(keys: &[(&str, &str)]) -> Vec<Line<'static>> {
    COMMANDS
        .iter()
        .chain(&[("", "")])
        .chain(keys)
        .chain(&[("", "")])
        .chain(LEGEND)
        .map(|(k, v)| {
            Line::from(vec![
                Span::styled(format!(" {:<20}", for_display(lookup(k))), Style::new().fg(Color::Cyan)),
                Span::raw(for_display(&about(v))),
            ])
        })
        .collect()
}

/// Check a Tor bridge line before saving it.
fn check_bridge(line: &str) -> Result<()> {
    #[cfg(feature = "tor")]
    {
        crate::transport::tor::check_bridge_line(line).map(|_| ())
    }
    #[cfg(not(feature = "tor"))]
    {
        let _ = line;
        anyhow::bail!("{}", tr!("this smail was built without Tor support"))
    }
}

fn human_size(n: u64) -> String {
    match n {
        n if n >= 1024 * 1024 => format!("{:.1} MB", n as f64 / (1024.0 * 1024.0)),
        n if n >= 1024 => format!("{:.0} KB", n as f64 / 1024.0),
        n => format!("{n} B"),
    }
}

fn describe_file(f: &FileMeta) -> String {
    let size = human_size(f.size);
    let pct = |done: u32| (done as u64 * 100 / f.chunks.max(1) as u64) as u32;
    let state = match &f.state {
        FileState::Sending => tr!("sending {pct}%", pct = pct(f.done)),
        FileState::Sent => tr!("sent").into(),
        FileState::Receiving => tr!("receiving {pct}%", pct = pct(f.done)),
        FileState::Received => tr!("received · /save to keep it").into(),
        FileState::Saved(p) => tr!("saved to {p}", p),
        FileState::Failed(why) => tr!("failed: {why}", why = crate::i18n::stored(why)),
    };
    tr!("[file] {name} ({size}) · {state}", name = f.name, size, state)
}
const CONTACTS_WIDTH: u16 = 30;
/// The waiting lines in /verify: cyan, lighting up softly.
fn verify_wait() -> fx::Tint {
    fx::Tint::soft(Style::new().fg(Color::Cyan))
}

/// Draws a frame. The typing cursor is a block drawn into the frame itself
/// ([`draw_caret`]), so the console's own cursor stays
/// hidden the whole time: shown, the classic console paints it after the last
/// cell written, which flickers beside whatever glimmers. The hidden cursor
/// still goes where the block is (`caret`), for input methods and screen readers.
fn draw_frame(
    terminal: &mut ratatui::DefaultTerminal,
    render: impl FnOnce(&mut Frame),
    caret: impl FnOnce() -> Option<Position>,
) -> std::io::Result<()> {
    // No cursor set in the frame, so ratatui keeps the console's hidden.
    terminal.draw(render)?;
    if let Some(at) = caret() {
        terminal.set_cursor_position(at)?;
    }
    Ok(())
}

/// The typing cursor at `at`: that cell drawn reversed (a light block, with
/// the character under it dark). A wide character is written with its first
/// cell's style, so the block covers all of it.
fn draw_caret(f: &mut Frame, at: Position) {
    if f.area().contains(at) {
        f.buffer_mut()[at].set_style(Style::new().add_modifier(Modifier::REVERSED));
    }
}

/// Text from other people, safe and drawable: sanitised, then fitted to what
/// this terminal can draw (see [`for_display`]).
fn clean(s: &str) -> String {
    for_display(&sanitize_text(s))
}

/// Which characters this terminal draws at the width `unicode-width` gives
/// them (and ratatui assumes). The classic Windows console draws emoji one
/// column wide or not at all; when that disagrees with ratatui, its picture of
/// the screen drifts from the real one and old characters are left behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TermWidths {
    /// Emoji and other two-column symbols.
    emoji: bool,
    /// Two-column CJK characters.
    wide: bool,
    /// Zero-width combining marks.
    combining: bool,
}

impl TermWidths {
    const ALL: Self = Self { emoji: true, wide: true, combining: true };
    const NONE: Self = Self { emoji: false, wide: false, combining: false };

    fn bits(self) -> u8 {
        self.emoji as u8 | (self.wide as u8) << 1 | (self.combining as u8) << 2
    }

    fn from_bits(b: u8) -> Self {
        Self { emoji: b & 1 != 0, wide: b & 2 != 0, combining: b & 4 != 0 }
    }
}

/// What the terminal was measured to handle (everything until measured).
static TERM_WIDTHS: AtomicU8 = AtomicU8::new(0b111);

fn term_widths() -> TermWidths {
    TermWidths::from_bits(TERM_WIDTHS.load(Ordering::Relaxed))
}

/// Measure what this terminal does: print samples and see where the cursor
/// ends up. Runs once, on the alternate screen, before the first frame.
fn probe_terminal() -> TermWidths {
    use crossterm::cursor::{MoveTo, position};
    use crossterm::queue;
    use crossterm::style::Print;
    use std::io::Write;

    let fallback = if cfg!(windows) { TermWidths::NONE } else { TermWidths::ALL };
    let mut out = std::io::stdout();
    let Ok((_, row)) = position() else { return fallback };
    let mut column = |sample: &str| -> Option<u16> {
        queue!(out, MoveTo(0, row), Print(sample)).ok()?;
        out.flush().ok()?;
        position().ok().map(|(x, _)| x)
    };
    let mut found = match (column("\u{1F600}"), column("\u{4E2D}"), column("e\u{301}")) {
        (Some(e), Some(w), Some(c)) => TermWidths { emoji: e == 2, wide: w == 2, combining: c == 1 },
        _ => fallback,
    };
    // The classic Windows console moves the cursor two columns for an emoji
    // but draws a one-column box and leaves whatever was in the second column.
    if desktop::classic_console() {
        found.emoji = false;
    }
    // Leave no trace of the samples.
    let _ = queue!(out, MoveTo(0, row), crossterm::terminal::Clear(crossterm::terminal::ClearType::CurrentLine));
    let _ = out.flush();
    found
}

/// Stands in for a character the terminal can't draw at the expected width.
const PLACEHOLDER: char = '\u{25A1}'; // □, in every Windows console font

/// Two-column CJK ranges (as opposed to emoji and symbols).
fn is_cjk(c: char) -> bool {
    matches!(c as u32,
        0x1100..=0x115F | 0x2E80..=0xA4CF | 0xAC00..=0xD7A3 | 0xF900..=0xFAFF
        | 0xFE30..=0xFE4F | 0xFF00..=0xFF60 | 0xFFE0..=0xFFE6 | 0x20000..=0x3FFFD)
}

/// How to draw `c` on a terminal with widths `w`: as itself, as [`PLACEHOLDER`],
/// or not at all.
fn display_char(c: char, w: TermWidths) -> Option<char> {
    if c.is_ascii() {
        return Some(c);
    }
    let emoji_part = matches!(c as u32, 0x1F3FB..=0x1F3FF | 0xFE0E | 0xFE0F);
    if emoji_part && !w.emoji {
        // Skin tones and emoji/text selectors only modify the emoji before them.
        return None;
    }
    match c.width() {
        Some(2) if is_cjk(c) => Some(if w.wide { c } else { PLACEHOLDER }),
        Some(2) => Some(if w.emoji { c } else { PLACEHOLDER }),
        Some(0) if !w.combining => None,
        _ => Some(c),
    }
}

/// For fuzzing: everything that reaches the terminal when `text` from someone
/// else is shown, at `width` columns: a message's rows (formatting and links),
/// the same text as a plain note, as a name, and the links' hosts as the status
/// bar shows them when one is copied.
#[cfg(any(test, feature = "fuzzing"))]
pub fn fuzz_shown(s: &str, width: usize) -> Vec<String> {
    let row_text = |rows: Vec<Vec<text::Piece>>| -> Vec<String> {
        rows.iter().map(|r| text::spans(r, None).iter().map(|sp| sp.content.to_string()).collect()).collect()
    };
    let rich = text::rich(s, Style::new());
    let mut out = row_text(text::wrap_rich(&rich, width));
    out.extend(row_text(text::wrap_rich(&text::Rich::plain(s, Style::new()), width)));
    out.push(clean(&crate::sanitize::sanitize_line(s, crate::sanitize::MAX_NAME_CHARS)));
    for link in &rich.links {
        let link = text::Link::new(link.url.clone());
        out.push(clean(&link.host));
        out.extend(link.ascii);
    }
    out
}

/// `s` with every character the terminal can't draw properly replaced or dropped.
/// A text from [`COMMANDS`] in the current language, with the language codes
/// filled in.
fn about(text: &str) -> String {
    crate::i18n::fill(lookup(text), &[("codes", &Language::codes())])
}

fn for_display(s: &str) -> String {
    let w = term_widths();
    s.chars().filter_map(|c| display_char(c, w)).collect()
}

/// The visible part of the input line and the cursor's column in it: the
/// cursor is kept in view by scrolling the text left.
fn input_view(input: &[char], cursor: usize, avail: usize, newline: char, w: TermWidths) -> (String, usize) {
    let shown: Vec<Option<char>> =
        input.iter().map(|&c| if c == '\n' { Some(newline) } else { display_char(c, w) }).collect();
    let widths: Vec<usize> = shown.iter().map(|c| c.and_then(|c| c.width()).unwrap_or(0)).collect();
    let cursor_x: usize = widths[..cursor.min(widths.len())].iter().sum();
    let mut start = 0;
    let mut skipped = 0;
    while cursor_x - skipped > avail && start < shown.len() {
        skipped += widths[start];
        start += 1;
    }
    (shown[start..].iter().flatten().collect(), cursor_x - skipped)
}

/// How a message travelled, as the chat shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Path {
    Tor,
    Direct,
}

impl Path {
    fn of(kind: &str) -> Self {
        if kind == TOR_KIND || kind == crate::transport::memory::TOR_KIND { Path::Tor } else { Path::Direct }
    }

    fn color(self) -> Color {
        match self {
            Path::Tor => TOR_COLOR,
            Path::Direct => Color::DarkGray,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Path::Tor => tr!("over Tor"),
            Path::Direct => tr!("direct"),
        }
    }

    /// Tor's onion, where the terminal can draw emoji (Tor has no emoji of its own).
    fn icon(self) -> Option<&'static str> {
        (self == Path::Tor && term_widths().emoji).then_some("\u{1F9C5}")
    }

    /// "over Tor", with the onion in front where it can be drawn.
    fn described(self) -> String {
        match self.icon() {
            Some(i) => format!("{i} {}", self.label()),
            None => self.label().to_string(),
        }
    }
}

/// Tor's purple (256-colour palette, which every supported terminal has).
const TOR_COLOR: Color = Color::Indexed(135);
/// How long a notice stays in the status bar.
const NOTICE_FOR: Duration = Duration::from_secs(8);
/// How long a new notice takes to type itself in (with effects on).
const NOTICE_REVEAL: Duration = Duration::from_millis(250);

/// Let smail have the mouse (clicks, wheel) or give it back to the terminal.
fn set_mouse(on: bool) {
    let _ = if on {
        execute!(std::io::stdout(), EnableMouseCapture)
    } else {
        execute!(std::io::stdout(), DisableMouseCapture)
    };
}

/// A full-width rule with `label` in the middle: `──── label ────`.
fn rule(label: &str, width: usize, style: Style) -> Line<'static> {
    let label = format!(" {label} ");
    let side = width.saturating_sub(label.width()) / 2;
    let left = "\u{2500}".repeat(side.max(2));
    let right = "\u{2500}".repeat(width.saturating_sub(side + label.width()).max(2));
    Line::from(vec![Span::styled(left, style), Span::styled(label, style), Span::styled(right, style)])
}

/// Symbols that need font fallback. The classic Windows console (conhost, the
/// default on Windows 10) has none, so ✓ ⚠ ✗ ⏎ would show as empty boxes there;
/// it gets look-alikes every console font has instead.
#[derive(Clone, Copy)]
struct Glyphs {
    tick: &'static str,
    warn: &'static str,
    cross: &'static str,
    newline: char,
}

impl Glyphs {
    const FANCY: Glyphs = Glyphs { tick: "✓", warn: "⚠", cross: "✗", newline: '⏎' };
    const SAFE: Glyphs = Glyphs { tick: "√", warn: "!", cross: "×", newline: '¶' };

    /// Always the safe set on Windows: environment hints (WT_SESSION,
    /// TERM_PROGRAM) are inherited by child windows and can't be trusted to
    /// describe the console smail is actually drawn in.
    fn detect() -> Self {
        if cfg!(windows) { Self::SAFE } else { Self::FANCY }
    }
}

enum Modal {
    Help,
    MyCode,
    Requests {
        sel: usize,
    },
    Verify {
        contact: LocalId,
    },
    Warning(String),
    ConfirmDelete(LocalId),
    /// The links in the open chat (Ctrl+O), to copy one.
    Links {
        sel: usize,
    },
    /// Who's in a group (/members).
    Members {
        group: LocalId,
        sel: usize,
    },
    /// Contacts to invite to a group (/invite).
    PickMembers {
        group: LocalId,
        sel: usize,
        picked: Vec<LocalId>,
    },
    ConfirmLeave(LocalId),
    /// /settings: the settings, changed with the arrow keys.
    Settings {
        sel: usize,
    },
    /// /theme or /language on its own: a list to pick one from.
    Choose {
        list: Choice,
        sel: usize,
    },
}

/// What a pick list ([`Modal::Choose`]) picks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Choice {
    /// Each theme shows as you move to it; Esc puts back the one you had.
    Theme { was: ThemeName },
    /// A language changes only when picked.
    Language,
}

/// The keys in a pick list.
const CHOOSE_KEYS: &str = en!(" [\u{2191}\u{2193}] choose   [Enter] pick   [Esc] cancel");

/// What /settings lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Setting {
    Language,
    Theme,
    Effects,
    Mouse,
    Alerts,
    Quiet,
    Screen,
    Startup,
    Tor,
}

/// The keys in /settings.
const SETTINGS_KEYS: &str = en!(" [\u{2191}\u{2193}] choose   [\u{2190}\u{2192}] change   [Esc] close");

/// The Latin letter on the same key of a Russian (ЙЦУКЕН) keyboard, so a
/// dialog's `[a]`, `[y]` or `[n]` works without switching layouts.
fn latin_key(c: char) -> char {
    const RU: &str = "йцукенгшщзфывапролдячсмить";
    const EN: &str = "qwertyuiopasdfghjklzxcvbnm";
    let lower = c.to_lowercase().next().unwrap_or(c);
    RU.chars().position(|r| r == lower).and_then(|i| EN.chars().nth(i)).unwrap_or(c)
}

/// Ctrl without Alt. On Windows AltGr, which types `@`, `€`, `{`… on many
/// keyboards (Estonian, German, Polish), arrives as Ctrl+Alt and must type its
/// character, not count as a Ctrl shortcut.
fn ctrl_held(m: KeyModifiers) -> bool {
    m.contains(KeyModifiers::CONTROL) && !m.contains(KeyModifiers::ALT)
}

/// The letter of a Ctrl+letter shortcut, as the Latin letter on that key, so
/// Ctrl+V still pastes with a Russian layout (where that key types `м`).
fn shortcut(key: &KeyEvent) -> Option<char> {
    match key.code {
        KeyCode::Char(c) if ctrl_held(key.modifiers) => Some(latin_key(c).to_ascii_lowercase()),
        _ => None,
    }
}

/// How a setting's value is written (`on`, `flash`, `inline`…).
fn value_name<T: clap::ValueEnum>(v: &T) -> String {
    v.to_possible_value().map(|p| p.get_name().to_string()).unwrap_or_default()
}

/// The value after (or before) `now`, going round.
fn next_value<T: clap::ValueEnum + PartialEq>(now: &T, forward: bool) -> String {
    let all = T::value_variants();
    let at = all.iter().position(|v| v == now).unwrap_or(0);
    let n = all.len();
    value_name(&all[if forward { (at + 1) % n } else { (at + n - 1) % n }])
}

/// Something on the classic screen that reacts to the mouse.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Target {
    Contact(LocalId),
    /// A link: clicking copies it (links are never opened).
    Link(String),
    /// A message: right-click copies it; clicking a received file saves it.
    Message(LocalId),
    /// A key shown in a dialog (`[a] accept`): clicking it presses it.
    Key(KeyCode),
    /// A command (in /help, or under the contact list).
    Command(&'static str),
    /// A contact request in /requests.
    Request(usize),
    /// A row in a list dialog (members, people to invite).
    Row(usize),
    /// Retry a pending contact request now.
    Retry,
    /// The number of contact requests.
    Requests,
    /// Your contact code in /code: clicking copies it.
    MyCode,
    /// Anywhere outside an open dialog.
    Outside,
}

impl Target {
    /// Whether it lights up under the mouse.
    fn hoverable(&self) -> bool {
        !matches!(self, Target::Message(_) | Target::Outside)
    }
}

/// Where a [`Target`] is on screen (filled in while drawing).
struct Hit {
    area: Rect,
    target: Target,
}

/// A message's row on screen, and where its links are on it: (column, width,
/// index into the message's links).
struct MsgRow {
    line: Line<'static>,
    links: Vec<(u16, u16, usize)>,
}

/// Puts text on the clipboard (a fake in tests).
type CopyFn = Box<dyn Fn(&str) -> Result<()> + Send>;
/// Reads the clipboard's text (a fake in tests).
type PasteFn = Box<dyn Fn() -> Result<String> + Send>;

enum UiMsg {
    Error(String),
    Info(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NoticeKind {
    Info,
    Error,
    /// Someone came online / went offline.
    Online,
    Offline,
}

struct App {
    engine: Engine,
    contacts: Vec<Contact>,
    /// Group chats, listed after the contacts.
    groups: Vec<Group>,
    requests: Vec<PendingRequest>,
    /// Invitations to groups, listed after the contact requests.
    invites: Vec<Group>,
    /// How the open group's members are named (sender names).
    names: HashMap<IdentityPub, String>,
    selected: Option<LocalId>,
    messages: Vec<StoredMessage>,
    input: Vec<char>,
    cursor: usize,
    scroll: usize,
    modal: Option<Modal>,
    warnings: VecDeque<String>,
    notice: Option<(String, NoticeKind, Instant)>,
    ui_tx: mpsc::UnboundedSender<UiMsg>,
    ending: Option<Ending>,
    /// A newer smail.exe is where this one started from.
    newer_exe: bool,
    exe_checked: Option<Instant>,
    /// /tor saved a new mode this session (a /restart then uses it).
    tor_changed: bool,
    my_code: String,
    qr: Vec<String>,
    g: Glyphs,
    settings: UiSettings,
    /// Whether the terminal has focus, from its focus events (where the window
    /// itself can't be asked, see `desktop::window_focused`).
    focused: bool,
    base_title: String,
    shown_title: String,
    tor_stuck_warned: bool,
    /// The parts of the network seen ready (a new one fills in).
    net_ready: Vec<NetKind>,
    /// When contacts came online or went offline while we watched.
    presence_since: HashMap<LocalId, (bool, u64)>,
    fx: fx::Fx,
    /// Which chat `messages` belongs to (switching chats doesn't animate history).
    messages_of: Option<LocalId>,
    /// What the mouse can click on the classic screen, from the last frame.
    hits: RefCell<Vec<Hit>>,
    /// What the mouse is over.
    hover: Option<Target>,
    help_scroll: u16,
    /// How far /help can scroll (from the last frame).
    help_max: Cell<u16>,
    /// What config.toml says, while /settings is open (for what applies after
    /// a restart), and whether smail starts at login.
    saved: Option<Config>,
    autostart: bool,
    copy: CopyFn,
    paste: PasteFn,
    /// Where the typing cursor goes, from the last frame (`None` hides it). The
    /// run loop places it once the frame is written: see [`draw_frame`].
    caret: Cell<Option<Position>>,
}

fn qr_lines(code: &str) -> Vec<String> {
    // Upper case uses the compact alphanumeric QR mode; bech32 is case-insensitive.
    // The *light* modules are drawn as blocks: styled white-on-black they scan on
    // any theme, and if colours are off (NO_COLOR) they still come out right on the
    // usual dark terminal background instead of inverted.
    match QrCode::with_error_correction_level(code.to_uppercase(), EcLevel::L) {
        Ok(q) => q
            .render::<Dense1x2>()
            .dark_color(Dense1x2::Light)
            .light_color(Dense1x2::Dark)
            .quiet_zone(true)
            .build()
            .lines()
            .map(str::to_string)
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// A contact code cut into rows of at most `width` characters (it's ASCII).
fn code_rows(code: &str, width: usize) -> Vec<&str> {
    let width = width.max(1);
    (0..code.len()).step_by(width).map(|i| &code[i..(i + width).min(code.len())]).collect()
}

/// A group member's colours (normal, and glowing when a message arrives).
fn sender_colors(id: &IdentityPub) -> (Color, Color) {
    const COLORS: [(Color, Color); 5] = [
        (Color::Magenta, Color::LightMagenta),
        (Color::Yellow, Color::LightYellow),
        (Color::Blue, Color::LightBlue),
        (Color::Green, Color::LightGreen),
        (Color::Red, Color::LightRed),
    ];
    COLORS[id.as_bytes()[0] as usize % COLORS.len()]
}

fn fmt_time(ms: u64) -> String {
    let Some(t) = Local.timestamp_millis_opt(ms as i64).single() else { return "--:--".into() };
    let today = Local::now().date_naive();
    if t.date_naive() == today {
        t.format("%H:%M").to_string()
    } else {
        t.format(crate::i18n::current().date_format()).to_string()
    }
}

/// Wrap one logical line into rows of at most `width` columns.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut rows = Vec::new();
    for line in text.split('\n') {
        let mut row = String::new();
        let mut w = 0;
        for c in line.chars() {
            let cw = c.width().unwrap_or(0);
            if w + cw > width && !row.is_empty() {
                rows.push(std::mem::take(&mut row));
                w = 0;
            }
            row.push(c);
            w += cw;
        }
        rows.push(row);
    }
    rows
}

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width);
    let h = h.min(area.height);
    Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height - h) / 2, width: w, height: h }
}

fn parse_duration(s: &str) -> Option<Option<u64>> {
    match s.trim() {
        "off" | "never" | "0" => Some(None),
        s => {
            let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit())?);
            let n: u64 = num.parse().ok()?;
            let mult = match unit {
                "m" => 60,
                "h" => 3600,
                "d" => 86_400,
                "w" => 604_800,
                _ => return None,
            };
            (n > 0).then_some(Some(n * mult))
        }
    }
}

fn describe_duration(secs: u64) -> String {
    match secs {
        s if s % 604_800 == 0 => tr!("{n}w", n = s / 604_800),
        s if s % 86_400 == 0 => tr!("{n}d", n = s / 86_400),
        s if s % 3600 == 0 => tr!("{n}h", n = s / 3600),
        s => tr!("{n}m", n = s / 60),
    }
}

impl App {
    fn new(engine: Engine, ui_tx: mpsc::UnboundedSender<UiMsg>, first_run: bool, settings: UiSettings) -> Self {
        let my_code = engine.my_code();
        let qr = qr_lines(&my_code);
        let mut app = Self {
            engine,
            contacts: Vec::new(),
            groups: Vec::new(),
            requests: Vec::new(),
            invites: Vec::new(),
            names: HashMap::new(),
            selected: None,
            messages: Vec::new(),
            input: Vec::new(),
            cursor: 0,
            scroll: 0,
            modal: first_run.then_some(Modal::MyCode),
            warnings: VecDeque::new(),
            notice: None,
            ui_tx,
            ending: None,
            newer_exe: false,
            exe_checked: None,
            tor_changed: false,
            my_code,
            qr,
            g: Glyphs::detect(),
            focused: !settings.minimized,
            fx: fx::Fx::new(settings.effects && theme_for(&settings).colour),
            settings,
            base_title: String::new(),
            shown_title: String::new(),
            tor_stuck_warned: false,
            net_ready: Vec::new(),
            presence_since: HashMap::new(),
            messages_of: None,
            hits: RefCell::new(Vec::new()),
            hover: None,
            help_scroll: 0,
            help_max: Cell::new(0),
            saved: None,
            autostart: false,
            copy: Box::new(desktop::copy_to_clipboard),
            paste: Box::new(desktop::paste_from_clipboard),
            caret: Cell::new(None),
        };
        app.refresh_all();
        if let Some(id) = app.settings.open_chat {
            app.select(id);
        }
        app
    }

    fn refresh_all(&mut self) {
        self.refresh_contacts();
        self.refresh_requests();
        self.refresh_messages();
    }

    fn refresh_contacts(&mut self) {
        match self.engine.contacts() {
            Ok(c) => {
                // Someone just verified: their name sweeps once.
                for new in c.iter().filter(|n| n.verified) {
                    if self.contacts.iter().any(|old| old.id == new.id && !old.verified) {
                        self.fx.start(fx::Anim::Verified(new.id));
                    }
                }
                self.contacts = c;
            }
            Err(e) => self.error(format!("{e:#}")),
        }
        match self.engine.groups() {
            Ok(g) => self.groups = g,
            Err(e) => self.error(format!("{e:#}")),
        }
        let chats = self.chat_ids();
        if self.selected.is_none_or(|s| !chats.contains(&s)) {
            self.selected = chats.first().copied();
            self.scroll = 0;
            self.refresh_messages();
        }
        self.update_title();
    }

    /// Every chat in list order: contacts, then groups.
    fn chat_ids(&self) -> Vec<LocalId> {
        self.contacts.iter().map(|c| c.id).chain(self.groups.iter().map(|g| g.id)).collect()
    }

    fn selected_group(&self) -> Option<&Group> {
        self.selected.and_then(|id| self.groups.iter().find(|g| g.id == id))
    }

    /// A chat's name: the contact's, or the group's after a `#`.
    fn chat_name(&self, id: &LocalId) -> String {
        match self.groups.iter().find(|g| &g.id == id) {
            Some(g) => format!("# {}", clean(&g.display_name())),
            None => self.contact_name(id),
        }
    }

    /// Contact requests and group invitations waiting for an answer.
    fn request_count(&self) -> usize {
        self.requests.len() + self.invites.len()
    }

    /// Whether smail is the window in front.
    fn in_front(&self) -> bool {
        desktop::window_focused().unwrap_or(self.focused)
    }

    /// Window title, with the number of unread messages while there are any.
    fn update_title(&mut self) {
        // Muted chats don't count.
        let counted = |id: &LocalId, n: u32| if self.muted_until(id).is_some() { 0 } else { n };
        let unread: u32 = self.contacts.iter().map(|c| counted(&c.id, c.unread)).sum::<u32>()
            + self.groups.iter().map(|g| counted(&g.id, g.unread)).sum::<u32>();
        let title = if unread == 0 || self.settings.notify == NotifyMode::Off {
            self.base_title.clone()
        } else {
            format!("({unread}) {}", self.base_title)
        };
        if title != self.shown_title {
            let _ = execute!(std::io::stdout(), crossterm::terminal::SetTitle(&title));
            self.shown_title = title;
        }
    }

    /// Whether it's quiet hours now (no alerts).
    fn quiet_now(&self) -> bool {
        use chrono::Timelike;
        let now = Local::now();
        self.settings.quiet.is_some_and(|q| q.contains((now.hour() * 60 + now.minute()) as u16))
    }

    /// When a chat is muted until (`None`: it isn't).
    fn muted_until(&self, chat: &LocalId) -> Option<u64> {
        let until = match self.contacts.iter().find(|c| &c.id == chat) {
            Some(c) => c.muted_until_ms,
            None => self.groups.iter().find(|g| &g.id == chat).and_then(|g| g.muted_until_ms),
        };
        until.filter(|_| crate::model::muted(until, crate::util::now_ms()))
    }

    /// "muted" or "muted until 14:00", for a chat's title.
    fn mute_note(&self, chat: &LocalId) -> Option<String> {
        self.muted_until(chat).map(|until| match until {
            u64::MAX => tr!("muted").to_string(),
            t => tr!("muted until {time}", time = fmt_time(t)),
        })
    }

    /// Draw attention to something that happened while smail wasn't in front.
    fn alert(&self, title: &str, body: &str) {
        if self.quiet_now() {
            return;
        }
        match self.settings.notify {
            NotifyMode::Off => {}
            NotifyMode::Flash => desktop::flash(),
            NotifyMode::On | NotifyMode::Preview => {
                desktop::flash();
                desktop::notify(title, body);
            }
        }
    }

    fn on_incoming(&self, contact: LocalId, text: &str) {
        if self.in_front() || self.muted_until(&contact).is_some() {
            // The chat or the contact list's unread count already shows it.
            return;
        }
        let name = self.chat_name(&contact);
        let name = if name.is_empty() { tr!("a contact").to_string() } else { name };
        let group = self.groups.iter().any(|g| g.id == contact);
        match self.settings.notify {
            NotifyMode::Preview => {
                let mut body: String = clean(text).chars().take(200).collect();
                if body.chars().count() == 200 {
                    body.push('…');
                }
                self.alert(&name, &body)
            }
            _ if group => self.alert("smail", &tr!("New message in {name}", name)),
            _ => self.alert("smail", &tr!("New message from {name}", name)),
        }
    }

    fn set_focus(&mut self, focused: bool) {
        self.focused = focused;
        if focused {
            // Whatever arrived meanwhile in the open chat is now seen.
            self.refresh_messages();
            self.refresh_contacts();
        }
    }

    /// Once, if Tor can't get through: explain what usually causes it. And
    /// start the fill of a part of the network that just got ready.
    fn check_network(&mut self) {
        self.watch_network();
        self.check_exe();
        if !self.tor_stuck_warned && self.engine.tor_stuck() {
            self.tor_stuck_warned = true;
            self.warnings.push_back(TOR_STUCK_HELP.to_string());
            self.show_next_warning();
        }
    }

    fn refresh_requests(&mut self) {
        let before = (self.requests.len(), self.invites.len());
        self.requests = self.engine.requests().unwrap_or_default();
        self.invites = self.engine.group_invites().unwrap_or_default();
        if !self.in_front() {
            if self.requests.len() > before.0 {
                self.alert("smail", tr!("New contact request: type /requests"));
            } else if self.invites.len() > before.1 {
                self.alert("smail", tr!("New group invitation: type /requests"));
            }
        }
    }

    fn refresh_messages(&mut self) {
        let in_front = self.in_front();
        let fresh = match self.selected {
            Some(id) => {
                // Only counts as read once you can actually see it.
                if in_front {
                    let _ = self.engine.mark_read(&id);
                }
                self.engine.messages(&id, HISTORY_LIMIT).unwrap_or_default()
            }
            None => Vec::new(),
        };
        self.names = match self.selected_group() {
            Some(g) => self.engine.group_names(g),
            None => HashMap::new(),
        };
        if self.messages_of == self.selected {
            self.animate_changes(&fresh);
        }
        self.messages = fresh;
        self.messages_of = self.selected;
    }

    /// Start the effects for what changed in the open chat: new messages fade
    /// in, ticks flash on delivery, a new "now over Tor" rule sweeps in.
    fn animate_changes(&mut self, fresh: &[StoredMessage]) {
        if !self.fx.enabled {
            return;
        }
        let old: HashMap<LocalId, (MsgStatus, bool)> =
            self.messages.iter().map(|m| (m.id, (m.status, m.via.is_some()))).collect();
        let mut before: Option<Path> = None;
        for m in fresh {
            let path = m.via.as_deref().map(Path::of);
            let had_path = match old.get(&m.id) {
                None => {
                    if !m.outgoing {
                        self.fx.start(fx::Anim::Arrived(m.id));
                    }
                    false
                }
                Some(&(status, had_path)) => {
                    if status == MsgStatus::Queued && m.status == MsgStatus::Delivered {
                        self.fx.start(fx::Anim::Delivered(m.id));
                    }
                    had_path
                }
            };
            if let Some(p) = path {
                if !had_path && before.is_some_and(|b| b != p) {
                    self.fx.start(fx::Anim::Rule(m.id));
                }
                before = Some(p);
            }
        }
    }

    fn selected_contact(&self) -> Option<&Contact> {
        self.selected.and_then(|id| self.contacts.iter().find(|c| c.id == id))
    }

    fn contact_name(&self, id: &LocalId) -> String {
        self.contacts.iter().find(|c| &c.id == id).map(|c| clean(&c.display_name())).unwrap_or_default()
    }

    fn info(&mut self, s: impl Into<String>) {
        self.notice = Some((s.into(), NoticeKind::Info, Instant::now()));
    }

    fn error(&mut self, s: impl Into<String>) {
        self.notice = Some((s.into(), NoticeKind::Error, Instant::now()));
    }

    /// "● Bob is online" / "○ Bob went offline" in the status bar. Several at
    /// once (as when Tor finishes starting) are listed together; a fresh error
    /// isn't covered up.
    fn presence_notice(&mut self, contact: LocalId, online: bool) {
        self.presence_since.insert(contact, (online, crate::util::now_ms()));
        let name = self.contact_name(&contact);
        if name.is_empty() {
            return;
        }
        let (text, kind) = if online {
            (tr!("\u{25CF} {name} is online", name), NoticeKind::Online)
        } else {
            (tr!("\u{25CB} {name} went offline", name), NoticeKind::Offline)
        };
        match &mut self.notice {
            Some((_, NoticeKind::Error, at)) if at.elapsed() < NOTICE_FOR => {}
            Some((s, k @ (NoticeKind::Online | NoticeKind::Offline), at)) if at.elapsed() < NOTICE_FOR => {
                s.push_str("  \u{00B7}  ");
                s.push_str(&text);
                *k = kind;
                *at = Instant::now();
            }
            _ => self.notice = Some((text, kind, Instant::now())),
        }
    }

    fn select(&mut self, id: LocalId) {
        self.selected = Some(id);
        self.scroll = 0;
        self.refresh_messages();
        self.refresh_contacts();
    }

    fn move_selection(&mut self, delta: isize) {
        let chats = self.chat_ids();
        if chats.is_empty() {
            return;
        }
        let cur = self.selected.and_then(|s| chats.iter().position(|c| *c == s)).unwrap_or(0) as isize;
        let next = (cur + delta).rem_euclid(chats.len() as isize) as usize;
        self.select(chats[next]);
    }

    fn spawn(&self, fut: impl std::future::Future<Output = Result<()>> + Send + 'static) {
        let tx = self.ui_tx.clone();
        tokio::spawn(async move {
            if let Err(e) = fut.await {
                let _ = tx.send(UiMsg::Error(format!("{e:#}")));
            }
        });
    }

    fn show_next_warning(&mut self) {
        if self.modal.is_none()
            && let Some(w) = self.warnings.pop_front()
        {
            self.modal = Some(Modal::Warning(w));
        }
    }

    fn on_engine_event(&mut self, ev: Event) {
        match ev {
            Event::ContactsChanged | Event::Presence(_) => self.refresh_contacts(),
            Event::GroupsChanged => {
                self.refresh_contacts();
                self.refresh_requests();
                if self.selected_group().is_some() {
                    self.refresh_messages();
                }
            }
            Event::RequestsChanged => self.refresh_requests(),
            Event::Messages(id) => {
                if Some(id) == self.selected {
                    self.refresh_messages();
                }
                self.refresh_contacts();
            }
            Event::Sas(id) => {
                // Pop up the check when the other person starts one.
                if self.modal.is_none()
                    && let Some(v) = self.engine.sas_view(&id)
                    && v.role == Role::Responder
                    && !matches!(v.phase, Phase::Done | Phase::Cancelled(_))
                {
                    self.select(id);
                    self.modal = Some(Modal::Verify { contact: id });
                }
            }
            Event::Incoming { contact, text } => {
                self.fx.start(if Some(contact) == self.selected { fx::Anim::Border } else { fx::Anim::Badge(contact) });
                self.on_incoming(contact, &text)
            }
            Event::OnlineChanged { contact, online } => {
                self.fx.start(if online { fx::Anim::Online(contact) } else { fx::Anim::Offline(contact) });
                self.refresh_contacts();
                self.presence_notice(contact, online);
            }
            Event::Notice(s) => self.info(clean(&s)),
            Event::Warning(s) => {
                self.warnings.push_back(clean(&s));
                self.show_next_warning();
            }
        }
    }

    fn on_ui_msg(&mut self, m: UiMsg) {
        match m {
            UiMsg::Error(e) => self.error(e),
            UiMsg::Info(i) => self.info(i),
        }
    }

    // ---- input -------------------------------------------------------------

    fn insert_str(&mut self, s: &str) {
        for c in s.chars() {
            let c = if c == '\r' { '\n' } else { c };
            if c == '\n' || !c.is_control() {
                self.input.insert(self.cursor, c);
                self.cursor += 1;
            }
        }
    }

    /// Paste the clipboard into the typing box: Ctrl+V, Shift+Insert, or a
    /// right-click with the mouse on. Nothing while a dialog is open.
    fn paste(&mut self) {
        if self.modal.is_some() {
            return;
        }
        match (self.paste)() {
            Ok(text) if text.is_empty() => self.info(tr!("Nothing to paste: the clipboard holds no text.")),
            Ok(text) => self.insert_pasted(&text),
            Err(e) => self.error(tr!("Couldn't paste: {why}", why = format!("{e:#}"))),
        }
    }

    /// Put pasted text into the typing box at the cursor. Line ends become
    /// line breaks (`\r\n` counts once), tabs four spaces, other control
    /// characters are dropped, and what doesn't fit in a message is cut off.
    fn insert_pasted(&mut self, text: &str) {
        let text = text.replace("\r\n", "\n").replace('\t', "    ");
        let mut room = MAX_TEXT_BYTES.saturating_sub(self.input.iter().map(|c| c.len_utf8()).sum());
        let mut cut = false;
        let mut fits = String::new();
        for c in text.chars().filter(|&c| c == '\n' || c == '\r' || !c.is_control()) {
            if c.len_utf8() > room {
                cut = true;
                break;
            }
            room -= c.len_utf8();
            fits.push(c);
        }
        self.insert_str(&fits);
        if cut {
            self.info(tr!(
                "The pasted text was cut off: a message holds at most {max} KB.",
                max = MAX_TEXT_BYTES / 1024
            ));
        }
    }

    fn on_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        let ctrl = ctrl_held(key.modifiers);
        let shortcut = shortcut(&key);
        if matches!(shortcut, Some('c' | 'q')) {
            self.ending = Some(Ending::Quit);
            return;
        }
        if self.modal.is_some() {
            self.on_modal_key(key);
            return;
        }
        match key.code {
            KeyCode::Enter
                if key.modifiers.contains(KeyModifiers::SHIFT) || key.modifiers.contains(KeyModifiers::ALT) =>
            {
                self.insert_str("\n")
            }
            KeyCode::Enter => self.submit(),
            KeyCode::Esc => {
                self.input.clear();
                self.cursor = 0;
            }
            KeyCode::Backspace if self.cursor > 0 => {
                self.cursor -= 1;
                self.input.remove(self.cursor);
            }
            KeyCode::Delete if self.cursor < self.input.len() => {
                self.input.remove(self.cursor);
            }
            KeyCode::Left => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right => self.cursor = (self.cursor + 1).min(self.input.len()),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.input.len(),
            KeyCode::Up => self.move_selection(-1),
            KeyCode::Down | KeyCode::Tab => self.move_selection(1),
            KeyCode::BackTab => self.move_selection(-1),
            KeyCode::PageUp => self.scroll = self.scroll.saturating_add(10),
            KeyCode::PageDown => self.scroll = self.scroll.saturating_sub(10),
            _ if shortcut == Some('u') => {
                self.input.drain(..self.cursor);
                self.cursor = 0;
            }
            _ if shortcut == Some('o') => {
                if self.chat_links().is_empty() {
                    self.info(tr!("No links in this chat."));
                } else {
                    self.modal = Some(Modal::Links { sel: 0 });
                }
            }
            _ if shortcut == Some('v') => self.paste(),
            KeyCode::Insert if key.modifiers.contains(KeyModifiers::SHIFT) => self.paste(),
            KeyCode::Char(c) if !ctrl => {
                self.input.insert(self.cursor, c);
                self.cursor += 1;
            }
            _ => {}
        }
    }

    fn on_modal_key(&mut self, mut key: KeyEvent) {
        // A dialog's letter keys work with a Russian keyboard layout too.
        if let KeyCode::Char(c) = key.code {
            key.code = KeyCode::Char(latin_key(c));
        }
        let Some(modal) = self.modal.take() else { return };
        let keep = match &modal {
            Modal::Help => {
                let max = self.help_max.get();
                match key.code {
                    KeyCode::Up => self.help_scroll = self.help_scroll.saturating_sub(1),
                    KeyCode::Down => self.help_scroll = (self.help_scroll + 1).min(max),
                    KeyCode::PageUp => self.help_scroll = self.help_scroll.saturating_sub(10),
                    KeyCode::PageDown => self.help_scroll = (self.help_scroll + 10).min(max),
                    _ => {}
                }
                !matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char(' ') | KeyCode::Char('q'))
            }
            Modal::MyCode | Modal::Warning(_) => {
                !matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char(' ') | KeyCode::Char('q'))
            }
            Modal::Links { sel } => {
                let links = self.chat_links();
                let last = links.len().saturating_sub(1);
                match key.code {
                    KeyCode::Up => self.modal = Some(Modal::Links { sel: sel.saturating_sub(1) }),
                    KeyCode::Down | KeyCode::Tab => self.modal = Some(Modal::Links { sel: (sel + 1).min(last) }),
                    KeyCode::Enter | KeyCode::Char('c') => {
                        if let Some((l, _)) = links.get(*sel) {
                            self.copy_link(&l.url);
                        }
                    }
                    _ => {}
                }
                !matches!(key.code, KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter | KeyCode::Char('c'))
            }
            Modal::ConfirmDelete(id) => {
                if key.code == KeyCode::Char('y') {
                    let name = self.chat_name(id);
                    let done = if self.groups.iter().any(|g| &g.id == id) {
                        self.engine.delete_group(id)
                    } else {
                        self.engine.delete_contact(id)
                    };
                    match done {
                        Ok(()) => self.info(tr!("Deleted {name}.", name)),
                        Err(e) => self.error(format!("{e:#}")),
                    }
                    self.refresh_contacts();
                }
                false
            }
            Modal::ConfirmLeave(id) => {
                if key.code == KeyCode::Char('y') {
                    match self.engine.leave_group(id) {
                        Ok(()) => self.info(tr!("You left {name}.", name = self.chat_name(id))),
                        Err(e) => self.error(format!("{e:#}")),
                    }
                    self.refresh_contacts();
                    self.refresh_messages();
                }
                false
            }
            Modal::Members { group, sel } => self.on_members_key(*group, *sel, key),
            Modal::PickMembers { group, sel, picked } => self.on_pick_key(*group, *sel, picked.clone(), key),
            Modal::Requests { sel } => self.on_requests_key(*sel, key),
            Modal::Verify { contact } => self.on_verify_key(*contact, key),
            Modal::Settings { sel } => self.on_settings_key(*sel, key),
            Modal::Choose { list, sel } => self.on_choose_key(*list, *sel, key),
        };
        if keep && self.modal.is_none() {
            self.modal = Some(modal);
        }
        self.show_next_warning();
    }

    fn on_settings_key(&mut self, sel: usize, key: KeyEvent) -> bool {
        let list = self.settings_list();
        let sel = sel.min(list.len() - 1);
        let (sel, change) = match key.code {
            KeyCode::Up | KeyCode::BackTab => (sel.checked_sub(1).unwrap_or(list.len() - 1), None),
            KeyCode::Down | KeyCode::Tab => ((sel + 1) % list.len(), None),
            KeyCode::Right | KeyCode::Enter | KeyCode::Char(' ') => (sel, Some(true)),
            KeyCode::Left => (sel, Some(false)),
            KeyCode::Esc | KeyCode::Char('q') => return false,
            _ => (sel, None),
        };
        if let Some(forward) = change {
            self.change_setting(list[sel], forward);
        }
        // A change may have opened a warning instead.
        if self.modal.is_none() {
            self.modal = Some(Modal::Settings { sel });
        }
        true
    }

    /// /theme or /language on its own: a list opened at the current one.
    fn open_choose(&mut self, list: Choice) {
        let sel = match list {
            Choice::Theme { was } => theme::THEMES.iter().position(|t| t.name == was),
            Choice::Language => Language::ALL.iter().position(|l| *l == self.settings.language),
        };
        self.modal = Some(Modal::Choose { list, sel: sel.unwrap_or(0) });
    }

    /// How many rows a pick list has, and whether row `i` can be picked (a
    /// language that's still coming can't).
    fn choices(list: Choice) -> (usize, impl Fn(usize) -> bool) {
        let n = match list {
            Choice::Theme { .. } => theme::THEMES.len(),
            Choice::Language => Language::ALL.len(),
        };
        (n, move |i: usize| list != Choice::Language || Language::ALL[i].available())
    }

    fn on_choose_key(&mut self, list: Choice, sel: usize, key: KeyEvent) -> bool {
        let (n, ok) = Self::choices(list);
        // The next row that can be picked, going round.
        let step = |forward: bool| {
            let mut i = sel;
            for _ in 0..n {
                i = if forward { (i + 1) % n } else { (i + n - 1) % n };
                if ok(i) {
                    return i;
                }
            }
            sel
        };
        let sel = match key.code {
            KeyCode::Up | KeyCode::BackTab | KeyCode::Left => step(false),
            KeyCode::Down | KeyCode::Tab | KeyCode::Right => step(true),
            KeyCode::Enter | KeyCode::Char(' ') if ok(sel) => {
                match list {
                    Choice::Theme { was } => {
                        // Saved from what you had, so a failed save leaves that.
                        self.show_theme(was);
                        self.set_theme(theme::THEMES[sel].name);
                    }
                    Choice::Language => self.set_language(Language::ALL[sel]),
                }
                return false;
            }
            KeyCode::Esc | KeyCode::Char('q') => {
                if let Choice::Theme { was } = list {
                    self.show_theme(was);
                }
                return false;
            }
            _ => sel,
        };
        if let Choice::Theme { .. } = list {
            self.show_theme(theme::THEMES[sel].name);
        }
        self.modal = Some(Modal::Choose { list, sel });
        true
    }

    /// The rows of a pick list, `sel` highlighted.
    fn choose_lines(&self, list: Choice, sel: usize) -> Vec<Line<'static>> {
        let dim = Style::new().fg(Color::DarkGray);
        let rows: Vec<Line<'static>> = match list {
            Choice::Theme { .. } => theme::THEMES
                .iter()
                .map(|t| {
                    Line::from(vec![
                        Span::raw(format!(" {:<18}", t.name_here())),
                        Span::styled(lookup(t.about).to_string(), dim),
                    ])
                })
                .collect(),
            Choice::Language => Language::ALL
                .iter()
                .map(|l| {
                    let note = match (l.available(), l.reviewed()) {
                        (false, _) => tr!(" (coming)").trim(),
                        (true, false) => tr!("draft translation"),
                        (true, true) => "",
                    };
                    let code = if l.available() { Style::new().fg(Color::Cyan) } else { dim };
                    let line = Line::from(vec![
                        Span::raw(format!(" {:<14}", l.native_name())),
                        Span::styled(format!("{:<5}", l.code()), code),
                        Span::styled(note.to_string(), dim),
                    ]);
                    if l.available() { line } else { line.style(dim) }
                })
                .collect(),
        };
        let highlight = Style::new().bg(Color::Indexed(237)).add_modifier(Modifier::BOLD);
        rows.into_iter().enumerate().map(|(i, l)| if i == sel { l.style(highlight) } else { l }).collect()
    }

    /// A pick list's title.
    fn choose_title(list: Choice) -> &'static str {
        match list {
            Choice::Theme { .. } => tr!("Theme"),
            Choice::Language => tr!("Language"),
        }
    }

    // ---- settings ------------------------------------------------------------

    fn open_settings(&mut self) {
        self.refresh_saved();
        self.modal = Some(Modal::Settings { sel: 0 });
    }

    /// What's saved for the settings that apply after a restart, and whether
    /// smail starts at login.
    fn refresh_saved(&mut self) {
        self.saved = self.settings.config_path.as_deref().and_then(|p| Config::load(p).ok());
        self.autostart = desktop::autostart_enabled();
    }

    /// The settings /settings shows: the mouse only on the classic screen.
    fn settings_list(&self) -> Vec<Setting> {
        let all = [
            Setting::Language,
            Setting::Theme,
            Setting::Effects,
            Setting::Mouse,
            Setting::Alerts,
            Setting::Quiet,
            Setting::Screen,
            Setting::Startup,
            Setting::Tor,
        ];
        all.into_iter().filter(|s| *s != Setting::Mouse || self.settings.ui == UiMode::Classic).collect()
    }

    /// The chat screen and Tor mode saved for the next start.
    fn saved_ui(&self) -> UiMode {
        self.saved.as_ref().and_then(|c| c.ui).unwrap_or(self.settings.ui)
    }

    fn saved_tor(&self) -> TorMode {
        self.saved.as_ref().and_then(|c| c.tor).unwrap_or(self.settings.tor)
    }

    /// A setting's name, its value, and a word about it.
    fn setting_row(&self, s: Setting) -> (&'static str, String, String) {
        let on = |b: bool| if b { tr!("on") } else { tr!("off") }.to_string();
        let later = || tr!("applies after a restart").to_string();
        match s {
            Setting::Language => {
                let l = self.settings.language;
                let note = if l.reviewed() { "" } else { tr!("draft translation") };
                (tr!("Language"), l.native_name().into(), note.into())
            }
            Setting::Theme => {
                let t = theme::get(self.settings.theme);
                let note = if self.settings.no_color { tr!("NO_COLOR is set: no colours") } else { lookup(t.about) };
                (tr!("Theme"), t.name_here().into(), note.into())
            }
            Setting::Effects => {
                let note = if self.theme().colour {
                    tr!("shimmer, fades, flashes")
                } else {
                    tr!("Mono keeps everything still")
                };
                (tr!("Effects"), on(self.settings.effects), note.into())
            }
            Setting::Mouse => {
                let note = if self.settings.mouse {
                    tr!("click contacts and links")
                } else {
                    tr!("select, copy and paste as usual")
                };
                (tr!("Mouse"), on(self.settings.mouse), note.into())
            }
            Setting::Alerts => (
                tr!("Alerts"),
                lookup(&value_name(&self.settings.notify)).into(),
                self.settings.notify.describe().into(),
            ),
            Setting::Quiet => (
                tr!("Quiet hours"),
                match self.settings.quiet {
                    Some(q) => q.to_string(),
                    None => tr!("off").into(),
                },
                tr!("no alerts then; messages still arrive").into(),
            ),
            Setting::Screen => {
                let v = self.saved_ui();
                (
                    tr!("Screen"),
                    lookup(&value_name(&v)).into(),
                    if v == self.settings.ui { v.describe().into() } else { later() },
                )
            }
            Setting::Startup => (tr!("Start at login"), on(self.autostart), tr!("minimised").into()),
            Setting::Tor => {
                let v = self.saved_tor();
                (
                    "Tor",
                    lookup(&value_name(&v)).into(),
                    if v == self.settings.tor { v.describe().into() } else { later() },
                )
            }
        }
    }

    /// Change setting `s` to its next (or previous) value, at once.
    fn change_setting(&mut self, s: Setting, forward: bool) {
        let toggle = |b: bool| if b { "off" } else { "on" };
        match s {
            Setting::Language => {
                let all: Vec<Language> = Language::ALL.into_iter().filter(|l| l.available()).collect();
                let at = all.iter().position(|l| *l == self.settings.language).unwrap_or(0);
                let n = all.len();
                self.set_language(all[if forward { (at + 1) % n } else { (at + n - 1) % n }]);
            }
            Setting::Theme => self.set_theme(theme::get(self.settings.theme).step(forward).name),
            Setting::Effects => self.effects_command(toggle(self.settings.effects)),
            Setting::Mouse => self.mouse_command(toggle(self.settings.mouse)),
            Setting::Alerts => self.notify_command(&next_value(&self.settings.notify, forward)),
            Setting::Quiet => {
                // off, then each preset, and round.
                let all: Vec<Option<QuietHours>> =
                    std::iter::once(None).chain(QuietHours::PRESETS.into_iter().map(Some)).collect();
                let at = all.iter().position(|q| *q == self.settings.quiet).unwrap_or(0);
                let n = all.len();
                self.set_quiet(all[if forward { (at + 1) % n } else { (at + n - 1) % n }]);
            }
            Setting::Screen => self.ui_command(&next_value(&self.saved_ui(), forward)),
            Setting::Startup => self.startup_command(toggle(self.autostart)),
            Setting::Tor => self.tor_command(&next_value(&self.saved_tor(), forward)),
        }
        self.refresh_saved();
    }

    /// The rows of /settings, `sel` highlighted.
    fn settings_lines(&self, sel: usize) -> Vec<Line<'static>> {
        let list = self.settings_list();
        let sel = sel.min(list.len() - 1);
        list.iter()
            .enumerate()
            .map(|(i, s)| {
                let (name, value, note) = self.setting_row(*s);
                let value = if i == sel { format!("< {value} >") } else { format!("  {value}") };
                let line = Line::from(vec![
                    Span::raw(format!(" {name:<16}")),
                    Span::styled(format!("{value:<18}"), Style::new().fg(Color::Cyan)),
                    Span::styled(note, Style::new().fg(Color::DarkGray)),
                ]);
                if i == sel {
                    line.style(Style::new().bg(Color::Indexed(237)).add_modifier(Modifier::BOLD))
                } else {
                    line
                }
            })
            .collect()
    }

    fn on_requests_key(&mut self, sel: usize, key: KeyEvent) -> bool {
        let n = self.request_count();
        let current = self.requests.get(sel).cloned();
        // Invitations come after the contact requests.
        let invite = sel.checked_sub(self.requests.len()).and_then(|i| self.invites.get(i)).cloned();
        if let Some(g) = invite {
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => return false,
                KeyCode::Char('a') | KeyCode::Enter => match self.engine.accept_group_invite(&g.id) {
                    Ok(()) => {
                        self.refresh_all();
                        self.select(g.id);
                        self.info(tr!(
                            "Joining {group}: its creator's smail adds you when it's online.",
                            group = clean(&g.name)
                        ));
                    }
                    Err(e) => self.error(format!("{e:#}")),
                },
                KeyCode::Char('i') | KeyCode::Delete => {
                    let _ = self.engine.ignore_group_invite(&g.id);
                }
                _ => {}
            }
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => return false,
            KeyCode::Up => self.modal = Some(Modal::Requests { sel: sel.saturating_sub(1) }),
            KeyCode::Down => self.modal = Some(Modal::Requests { sel: (sel + 1).min(n.saturating_sub(1)) }),
            KeyCode::Char('a') | KeyCode::Enter => {
                if let Some(r) = current {
                    match self.engine.accept_request(&r.id) {
                        Ok(id) => {
                            self.refresh_all();
                            self.select(id);
                            self.info(tr!("Accepted. Verify them with /verify while you're both online."));
                        }
                        Err(e) => self.error(format!("{e:#}")),
                    }
                }
            }
            KeyCode::Char('k') => {
                if let Some(r) = current
                    && let Some(RequestFlag::SameNameAs(cid) | RequestFlag::SameAddressAs(cid)) = r.flag
                {
                    match self.engine.accept_request_as_key_change(&r.id, &cid) {
                        Ok(()) => {
                            self.refresh_all();
                            self.select(cid);
                        }
                        Err(e) => self.error(format!("{e:#}")),
                    }
                }
            }
            KeyCode::Char('i') | KeyCode::Delete => {
                if let Some(r) = current {
                    let _ = self.engine.ignore_request(&r.id);
                    self.refresh_requests();
                }
            }
            _ => {}
        }
        self.refresh_requests();
        if self.request_count() == 0 {
            self.modal = None;
            return false;
        }
        if self.modal.is_none() {
            self.modal = Some(Modal::Requests { sel: sel.min(self.request_count() - 1) });
        }
        true
    }

    /// Keys in /members.
    fn on_members_key(&mut self, group: LocalId, sel: usize, key: KeyEvent) -> bool {
        let members = self.engine.group_members(&group).unwrap_or_default();
        let last = members.len().saturating_sub(1);
        let current = members.get(sel.min(last)).cloned();
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter => return false,
            KeyCode::Up => self.modal = Some(Modal::Members { group, sel: sel.saturating_sub(1) }),
            KeyCode::Down | KeyCode::Tab => self.modal = Some(Modal::Members { group, sel: (sel + 1).min(last) }),
            KeyCode::Char('i') => {
                self.open_picker(group);
                return false;
            }
            KeyCode::Char('x') | KeyCode::Delete => {
                if let Some(m) = current.filter(|m| !m.me) {
                    match self.engine.remove_from_group(&group, &m.identity) {
                        Ok(()) => self.info(if m.invited {
                            tr!("Invitation to {name} withdrawn.", name = clean(&m.name))
                        } else {
                            tr!("Removed {name} from the group.", name = clean(&m.name))
                        }),
                        Err(e) => self.error(format!("{e:#}")),
                    }
                    self.refresh_messages();
                }
            }
            KeyCode::Char('a') => {
                if let Some(m) = current.filter(|m| !m.me && m.contact.is_none()) {
                    match self.engine.add_group_member(m.identity) {
                        Ok(_) => {
                            self.refresh_contacts();
                            self.info(tr!("Contact request sent to {name}.", name = clean(&m.name)));
                        }
                        Err(e) => self.error(format!("{e:#}")),
                    }
                }
            }
            _ => {}
        }
        true
    }

    /// Contacts who could be invited to a group.
    fn invitable(&self, group: &LocalId) -> Vec<Contact> {
        let Some(g) = self.groups.iter().find(|g| &g.id == group) else { return Vec::new() };
        self.contacts
            .iter()
            .filter(|c| {
                c.state == ContactState::Active && !g.is_member(&c.identity) && !g.invited.contains(&c.identity)
            })
            .cloned()
            .collect()
    }

    /// Open the invite list, or say why not.
    fn open_picker(&mut self, group: LocalId) {
        let Some(g) = self.groups.iter().find(|g| g.id == group) else { return };
        if g.state != GroupState::Joined {
            return self.error(tr!("You're not in this group."));
        }
        if g.admin != self.engine.my_identity() {
            let who = self.names.get(&g.admin).cloned().unwrap_or_else(|| self.engine.person_name(&g.admin));
            return self.error(tr!("Only {who} (who manages this group) can add people.", who));
        }
        if self.invitable(&group).is_empty() {
            return self
                .error(tr!("Everyone you could invite is in this group already. Add contacts with /add first."));
        }
        self.modal = Some(Modal::PickMembers { group, sel: 0, picked: Vec::new() });
    }

    /// Keys in the invite list.
    fn on_pick_key(&mut self, group: LocalId, sel: usize, mut picked: Vec<LocalId>, key: KeyEvent) -> bool {
        let list = self.invitable(&group);
        let last = list.len().saturating_sub(1);
        let sel = sel.min(last);
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => return false,
            KeyCode::Up => self.modal = Some(Modal::PickMembers { group, sel: sel.saturating_sub(1), picked }),
            KeyCode::Down | KeyCode::Tab => {
                self.modal = Some(Modal::PickMembers { group, sel: (sel + 1).min(last), picked })
            }
            KeyCode::Char(' ') => {
                if let Some(c) = list.get(sel) {
                    if let Some(i) = picked.iter().position(|p| p == &c.id) {
                        picked.remove(i);
                    } else {
                        picked.push(c.id);
                    }
                }
                self.modal = Some(Modal::PickMembers { group, sel, picked });
            }
            KeyCode::Enter => {
                if picked.is_empty()
                    && let Some(c) = list.get(sel)
                {
                    picked.push(c.id);
                }
                match self.engine.invite_to_group(&group, &picked) {
                    Ok(0) => {}
                    Ok(n) => self.info(tr_n!(
                        n,
                        "Invited {n} person. They join once they say yes.",
                        "Invited {n} people. They join once they say yes."
                    )),
                    Err(e) => self.error(format!("{e:#}")),
                }
                self.refresh_contacts();
                self.refresh_messages();
                return false;
            }
            _ => {}
        }
        true
    }

    fn on_verify_key(&mut self, contact: LocalId, key: KeyEvent) -> bool {
        let phase = self.engine.sas_view(&contact).map(|v| v.phase);
        match (phase, key.code) {
            (Some(Phase::ShowWords), KeyCode::Char('y')) => {
                let e = self.engine.clone();
                self.spawn(async move { e.confirm_verification(&contact).await });
                true
            }
            (Some(Phase::ShowWords), KeyCode::Char('n')) => {
                let e = self.engine.clone();
                self.spawn(async move { e.reject_verification(&contact).await });
                true
            }
            (Some(Phase::Done | Phase::Cancelled(_)) | None, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) => {
                self.engine.dismiss_verification(&contact);
                false
            }
            (Some(_), KeyCode::Esc) => {
                let e = self.engine.clone();
                self.spawn(async move { e.cancel_verification(&contact).await });
                self.engine.dismiss_verification(&contact);
                false
            }
            _ => true,
        }
    }

    fn submit(&mut self) {
        let text: String = self.input.iter().collect();
        if text.trim().is_empty() {
            return;
        }
        if let Some(cmd) = text.strip_prefix('/') {
            self.input.clear();
            self.cursor = 0;
            self.command(cmd.trim());
            return;
        }
        let Some(id) = self.selected else {
            self.error(tr!("No contact selected. Add one with /add <code> (type /code to see yours)."));
            return;
        };
        match self.engine.send_text(&id, &text) {
            Ok(()) => {
                self.input.clear();
                self.cursor = 0;
                self.scroll = 0;
                self.refresh_messages();
            }
            Err(e) => self.error(format!("{e:#}")),
        }
    }

    fn command(&mut self, cmd: &str) {
        let (name, arg) = cmd.split_once(char::is_whitespace).map(|(a, b)| (a, b.trim())).unwrap_or((cmd, ""));
        let sel = self.selected_contact().cloned();
        let group = self.selected_group().cloned();
        let need = |app: &mut Self| -> Option<Contact> {
            if sel.is_none() {
                app.error(if group.is_some() {
                    tr!("That's for one contact: open their chat first. In a group, /members shows who's in it.")
                } else {
                    tr!("Select a contact first (↑/↓).")
                });
            }
            sel.clone()
        };
        // A contact's or a group's chat.
        let chat = self.selected;
        let need_chat = |app: &mut Self| -> Option<LocalId> {
            if chat.is_none() {
                app.error(tr!("Select a chat first (↑/↓)."));
            }
            chat
        };
        let need_group = |app: &mut Self| -> Option<Group> {
            if group.is_none() {
                app.error(tr!("Open a group chat first (↑/↓), or start one with /group <name>."));
            }
            group.clone()
        };
        match name {
            "help" | "h" | "?" => {
                self.help_scroll = 0;
                self.modal = Some(Modal::Help);
            }
            "code" | "me" => self.modal = Some(Modal::MyCode),
            "quit" | "q" | "exit" => self.ending = Some(Ending::Quit),
            "restart" => self.restart(),
            "add" => {
                if arg.is_empty() {
                    // In the chat of someone who removed us: ask them again.
                    if let Some(c) = self.selected_contact().filter(|c| c.state == ContactState::RemovedUs) {
                        let id = c.id;
                        match self.engine.ask_again(&id) {
                            Ok(()) => {
                                self.refresh_all();
                                // They had asked us too: that was accepting.
                                let again = self.selected_contact().filter(|c| c.state == ContactState::Active);
                                self.info(match again {
                                    Some(c) => {
                                        tr!("You and {name} are contacts again.", name = clean(&c.display_name()))
                                    }
                                    None => {
                                        tr!("Contact request queued. It's delivered as soon as they're online.").into()
                                    }
                                });
                            }
                            Err(e) => self.error(format!("{e:#}")),
                        }
                        return;
                    }
                    self.error(tr!("Usage: /add <contact code>"));
                    return;
                }
                match self.engine.add_contact(arg) {
                    Ok(id) => {
                        self.refresh_all();
                        self.select(id);
                        self.info(tr!("Contact request queued. It's delivered as soon as they're online."));
                    }
                    Err(e) => self.error(format!("{e:#}")),
                }
            }
            "requests" | "r" => {
                self.refresh_requests();
                if self.request_count() == 0 {
                    self.info(tr!("No pending contact requests or group invitations."));
                } else {
                    self.modal = Some(Modal::Requests { sel: 0 });
                }
            }
            "group" | "newgroup" => {
                if arg.is_empty() {
                    self.error(tr!("Usage: /group <name>  (starts a group chat)"));
                    return;
                }
                match self.engine.create_group(arg) {
                    Ok(id) => {
                        self.refresh_contacts();
                        self.select(id);
                        self.open_picker(id);
                    }
                    Err(e) => self.error(format!("{e:#}")),
                }
            }
            "invite" => {
                if let Some(g) = need_group(self) {
                    self.open_picker(g.id);
                }
            }
            "members" | "who" => {
                if let Some(g) = need_group(self) {
                    self.modal = Some(Modal::Members { group: g.id, sel: 0 });
                }
            }
            "leave" => {
                if let Some(g) = need_group(self) {
                    if matches!(g.state, GroupState::Joined | GroupState::Joining) {
                        self.modal = Some(Modal::ConfirmLeave(g.id));
                    } else {
                        self.error(tr!("You're not in this group any more. /delete removes it."));
                    }
                }
            }
            "verify" | "v" => {
                if let Some(c) = need(self) {
                    let e = self.engine.clone();
                    let id = c.id;
                    self.modal = Some(Modal::Verify { contact: id });
                    self.spawn(async move { e.start_verification(&id).await });
                }
            }
            "rename" if group.is_some() => {
                let id = group.as_ref().map(|g| g.id).unwrap_or_default();
                match self.engine.rename_group(&id, arg) {
                    Ok(()) => {
                        self.refresh_contacts();
                        self.refresh_messages();
                    }
                    Err(e) => self.error(format!("{e:#}")),
                }
            }
            "rename" => {
                if let Some(c) = need(self) {
                    let n = (!arg.is_empty()).then_some(arg);
                    match self.engine.rename(&c.id, n) {
                        Ok(()) => self.refresh_contacts(),
                        Err(e) => self.error(format!("{e:#}")),
                    }
                }
            }
            "name" => match self.engine.set_display_name(arg) {
                Ok(()) => self.info(tr!("Your display name is now \"{name}\".", name = self.engine.display_name())),
                Err(e) => self.error(format!("{e:#}")),
            },
            "mute" | "unmute" => {
                if let Some(id) = need_chat(self) {
                    self.mute_command(id, if name == "unmute" { "off" } else { arg });
                }
            }
            "quiet" => self.quiet_command(arg),
            "autodelete" => {
                if let Some(id) = need_chat(self) {
                    match parse_duration(arg) {
                        Some(d) => match self.engine.set_autodelete(&id, d) {
                            Ok(()) => self.info(match d {
                                Some(s) => {
                                    tr!(
                                        "Messages in this chat now disappear after {time}.",
                                        time = describe_duration(s)
                                    )
                                }
                                None => tr!("Disappearing messages off.").into(),
                            }),
                            Err(e) => self.error(format!("{e:#}")),
                        },
                        None => self.error(tr!("Usage: /autodelete off | 1h | 1d | 7d | 30d")),
                    }
                }
            }
            "clear" => {
                if let Some(id) = need_chat(self) {
                    match self.engine.clear_history(&id) {
                        Ok(0) => self.info(tr!("History cleared.")),
                        Ok(1) => self.info(tr!("History cleared, and 1 unsent message cancelled.")),
                        Ok(n) => self.info(tr!("History cleared, and {n} unsent messages cancelled.", n)),
                        Err(e) => self.error(format!("{e:#}")),
                    }
                    self.refresh_messages();
                }
            }
            "delete" => {
                if let Some(id) = need_chat(self) {
                    self.modal = Some(Modal::ConfirmDelete(id));
                }
            }
            "replacekey" => {
                if let Some(c) = need(self) {
                    match self.engine.replace_key(&c.id, arg) {
                        Ok(()) => self.refresh_contacts(),
                        Err(e) => self.error(format!("{e:#}")),
                    }
                }
            }
            "retry" => {
                self.engine.retry_all();
                self.info(tr!("Retrying now."));
            }
            "send" | "file" => {
                if let Some(id) = need_chat(self) {
                    if arg.is_empty() {
                        self.error(tr!("Usage: /send <path to file>"));
                        return;
                    }
                    // A big file takes a moment to read and seal: the screen
                    // carries on, and the file shows up once it's queued.
                    let path = PathBuf::from(arg.trim_matches('"'));
                    let file = path.file_name().map(|n| clean(&n.to_string_lossy())).unwrap_or_default();
                    self.info(tr!("Preparing {file}\u{2026}", file));
                    let engine = self.engine.clone();
                    self.spawn(async move { engine.send_file_in_background(id, path).await });
                }
            }
            "save" => {
                if let Some(id) = need_chat(self) {
                    match self.engine.latest_unsaved_file(&id) {
                        Ok(Some(m)) => self.save_in_background(id, m.id),
                        Ok(None) => self.error(tr!("No received file to save in this chat.")),
                        Err(e) => self.error(format!("{e:#}")),
                    }
                }
            }
            "tor" => self.tor_command(arg),
            "bridge" | "bridges" => self.bridge_command(arg),
            "notify" | "notifications" => self.notify_command(arg),
            "startup" => self.startup_command(arg),
            "ui" => self.ui_command(arg),
            "effects" | "fx" => self.effects_command(arg),
            "theme" | "themes" | "colours" | "colors" => self.theme_command(arg),
            "settings" | "options" | "preferences" | "prefs" => self.open_settings(),
            "language" | "lang" | "keel" => self.language_command(arg),
            "mouse" => self.mouse_command(arg),
            other => self.error(tr!("Unknown command /{other}. Type /help.", other)),
        }
    }

    /// Whether this is the classic screen with clicking on.
    fn mouse_on(&self) -> bool {
        self.settings.mouse && self.settings.ui == UiMode::Classic
    }

    fn effects_command(&mut self, arg: &str) {
        let on = match arg {
            "" => {
                let state = if self.fx.enabled { tr!("on") } else { tr!("off") };
                return self.info(tr!("Effects: {state}. Change with /effects on | off.", state));
            }
            "on" => true,
            "off" => false,
            _ => return self.error(tr!("Usage: /effects on | off")),
        };
        if self.save_setting(|c| c.effects = Some(on)) {
            self.settings.effects = on;
            self.fx = fx::Fx::new(on && self.theme().colour);
            self.info(match (on, self.theme().colour) {
                (true, false) => tr!("Effects on (they show with a colour theme; Mono keeps everything still)."),
                (true, true) => tr!("Effects on."),
                (false, _) => tr!("Effects off: nothing moves."),
            });
        }
    }

    fn mute_command(&mut self, chat: LocalId, arg: &str) {
        let until = match arg.trim() {
            "" | "on" => Some(u64::MAX),
            "off" => None,
            t => match parse_duration(t) {
                Some(Some(secs)) => Some(crate::util::now_ms() + secs * 1000),
                _ => return self.error(tr!("Usage: /mute [1h | 8h | 1d | 1w], /unmute")),
            },
        };
        if let Err(e) = self.engine.set_muted(&chat, until) {
            return self.error(format!("{e:#}"));
        }
        self.refresh_contacts();
        let name = self.chat_name(&chat);
        self.info(match until {
            None => tr!("Alerts from {name} are back on.", name),
            Some(u64::MAX) => tr!("{name} is muted: no alerts until you /unmute.", name),
            Some(t) => tr!("{name} is muted until {time}.", name, time = fmt_time(t)),
        });
    }

    fn quiet_command(&mut self, arg: &str) {
        let arg = arg.trim();
        if arg.is_empty() {
            return self.info(match self.settings.quiet {
                Some(q) => tr!("Quiet hours: {hours} (no alerts then). /quiet off ends them.", hours = q),
                None => tr!("No quiet hours. Set them like this: /quiet 22:00-07:00").into(),
            });
        }
        let quiet = match arg {
            "off" | "none" => None,
            hours => match QuietHours::parse(hours) {
                Some(q) => Some(q),
                None => return self.error(tr!("Usage: /quiet 22:00-07:00 | off")),
            },
        };
        self.set_quiet(quiet);
    }

    fn set_quiet(&mut self, quiet: Option<QuietHours>) {
        if !self.save_setting(|c| c.quiet = quiet) {
            return;
        }
        self.settings.quiet = quiet;
        self.info(match quiet {
            Some(q) => tr!("Quiet hours: {hours}. No alerts then; messages still arrive.", hours = q),
            None => tr!("Quiet hours off.").into(),
        });
    }

    fn theme_command(&mut self, arg: &str) {
        if arg.is_empty() {
            return self.open_choose(Choice::Theme { was: self.settings.theme });
        }
        let names = theme::THEMES.iter().map(|t| t.name.id()).collect::<Vec<_>>().join(" | ");
        let arg = arg.to_lowercase().replace([' ', '-'], "");
        let named = |label: &str| label.to_lowercase().replace(' ', "") == arg;
        match theme::THEMES.iter().find(|t| t.name.id() == arg || named(t.label) || named(t.name_here())) {
            Some(t) => self.set_theme(t.name),
            None => self.error(tr!("Usage: /theme {names}", names)),
        }
    }

    fn language_command(&mut self, arg: &str) {
        if arg.is_empty() {
            return self.open_choose(Choice::Language);
        }
        let list = Language::ALL
            .into_iter()
            .map(|l| {
                let state = match (l.available(), l.reviewed()) {
                    (false, _) => tr!(" (coming)"),
                    (true, false) => tr!(" (draft)"),
                    (true, true) => "",
                };
                format!("{} {}{state}", l.code(), l.native_name())
            })
            .collect::<Vec<_>>()
            .join(" \u{00B7} ");
        match Language::from_code(arg) {
            Some(l) => self.set_language(l),
            None => self.error(tr!("Usage: /language <code>: {list}", list)),
        }
    }

    /// Speak `lang` from now on, and remember it.
    fn set_language(&mut self, lang: Language) {
        if !lang.available() {
            return self.error(tr!("smail doesn't speak {language} yet.", language = lang.native_name()));
        }
        if !self.save_setting(|c| c.language = Some(lang)) {
            return;
        }
        self.settings.language = lang;
        // Tests switch only their own thread, so the others keep English.
        #[cfg(not(test))]
        crate::i18n::set(lang);
        #[cfg(test)]
        crate::i18n::set_for_this_thread(Some(lang));
        self.info(tr!("Language: {language}.", language = lang.native_name()));
    }

    /// Show theme `name` without saving it (the /theme list does this as you
    /// move). Effects stop on Mono and start again in colour.
    fn show_theme(&mut self, name: ThemeName) {
        let was_still = !self.theme().colour;
        self.settings.theme = name;
        if was_still != !self.theme().colour {
            self.fx = fx::Fx::new(self.settings.effects && self.theme().colour);
        }
    }

    /// Switch to theme `name` at once, and remember it.
    fn set_theme(&mut self, name: ThemeName) {
        if !self.save_setting(|c| c.theme = Some(name)) {
            return;
        }
        self.show_theme(name);
        let note = if self.settings.no_color {
            tr!(" NO_COLOR is set, so smail shows no colours until it isn't.")
        } else if name == ThemeName::Light && self.settings.ui == UiMode::Inline {
            tr!(" This screen paints only its own rows, so a light console suits it best.")
        } else {
            ""
        };
        self.info(tr!("Theme: {theme}.{note}", theme = theme::get(name).name_here(), note));
    }

    fn mouse_command(&mut self, arg: &str) {
        if self.settings.ui == UiMode::Inline {
            return self.info(
                "This screen leaves the mouse to the terminal, so the wheel scrolls back and you can select text. \
                 Ctrl+O copies a link.",
            );
        }
        let on = match arg {
            "" => {
                let state = if self.settings.mouse { tr!("on") } else { tr!("off") };
                return self.info(tr!("Mouse: {state}. Change with /mouse on | off.", state));
            }
            "on" => true,
            "off" => false,
            _ => return self.error(tr!("Usage: /mouse on | off")),
        };
        if self.save_setting(|c| c.mouse = Some(on)) {
            self.settings.mouse = on;
            set_mouse(on);
            self.hover = None;
            self.info(if on {
                tr!("Mouse on: click contacts, links and files; right-click: copy a message or paste.")
            } else {
                tr!("Mouse off: select, copy and paste with the mouse as usual.")
            });
        }
    }

    // ---- mouse, clipboard and links ----------------------------------------

    /// Remember that `target` is at `area` on screen (while drawing).
    fn hit_area(&self, area: Rect, target: Target) {
        if area.width > 0 && area.height > 0 {
            self.hits.borrow_mut().push(Hit { area, target });
        }
    }

    /// What's at column `x`, row `y` (the last one drawn there wins).
    fn target_at(&self, x: u16, y: u16) -> Option<Target> {
        self.hits.borrow().iter().rev().find(|h| h.area.contains(Position { x, y })).map(|h| h.target.clone())
    }

    fn hovered(&self, t: &Target) -> bool {
        self.hover.as_ref() == Some(t)
    }

    /// Handle the mouse; whether the screen needs redrawing.
    fn on_mouse(&mut self, m: MouseEvent) -> bool {
        if !self.mouse_on() {
            return false;
        }
        let target = self.target_at(m.column, m.row);
        match m.kind {
            MouseEventKind::Down(MouseButton::Left) => self.click(target),
            MouseEventKind::Down(MouseButton::Right) => match target {
                Some(Target::Message(id)) => self.copy_message(id),
                Some(Target::Link(url)) => self.copy_link(&url),
                // Anywhere else it pastes, as the console's own right-click
                // would (smail has the mouse, so the console can't).
                _ if self.modal.is_none() => self.paste(),
                _ => return false,
            },
            MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                let up = m.kind == MouseEventKind::ScrollUp;
                match self.modal {
                    Some(Modal::Help) => {
                        self.help_scroll = if up {
                            self.help_scroll.saturating_sub(3)
                        } else {
                            (self.help_scroll + 3).min(self.help_max.get())
                        }
                    }
                    Some(_) => return false,
                    None if m.column < CONTACTS_WIDTH => self.move_selection(if up { -1 } else { 1 }),
                    None if up => self.scroll = self.scroll.saturating_add(3),
                    None => self.scroll = self.scroll.saturating_sub(3),
                }
            }
            MouseEventKind::Moved => {
                let hover = target.filter(Target::hoverable);
                if hover == self.hover {
                    return false;
                }
                self.hover = hover;
            }
            _ => return false,
        }
        true
    }

    fn click(&mut self, target: Option<Target>) {
        let Some(target) = target else { return };
        match target {
            Target::Contact(id) => self.select(id),
            Target::Link(url) => {
                if matches!(self.modal, Some(Modal::Links { .. })) {
                    self.modal = None;
                }
                self.copy_link(&url);
            }
            Target::Message(id) => self.click_message(id),
            Target::Key(code) => self.on_key(KeyEvent::new(code, KeyModifiers::NONE)),
            Target::Command(usage) => {
                self.modal = None;
                if takes_args(usage) {
                    self.input = format!("/{} ", command_name(usage)).chars().collect();
                    self.cursor = self.input.len();
                } else {
                    self.command(command_name(usage));
                }
            }
            Target::Request(i) => {
                if let Some(Modal::Requests { sel }) = &mut self.modal {
                    *sel = i;
                }
            }
            Target::Row(i) => match &mut self.modal {
                Some(Modal::Members { sel, .. }) => *sel = i,
                Some(Modal::PickMembers { sel, .. }) => {
                    // A click picks (or unpicks) the person.
                    *sel = i;
                    self.on_modal_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
                }
                Some(Modal::Settings { sel }) => {
                    // A click changes it.
                    *sel = i;
                    self.on_modal_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
                }
                Some(Modal::Choose { sel, .. }) => {
                    // A click picks it.
                    *sel = i;
                    self.on_modal_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
                }
                _ => {}
            },
            Target::Retry => {
                self.engine.retry_all();
                self.info(tr!("Retrying now."));
            }
            Target::Requests => self.command("requests"),
            Target::MyCode => {
                let code = self.my_code.clone();
                self.copy_text(&code, tr!("Copied your contact code."));
            }
            Target::Outside => {
                if matches!(self.modal, Some(Modal::Choose { .. })) {
                    // Like Esc: a theme you were only looking at is put back.
                    self.on_modal_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
                } else if matches!(
                    self.modal,
                    Some(Modal::Help | Modal::MyCode | Modal::Warning(_) | Modal::Links { .. })
                ) {
                    self.modal = None;
                    self.show_next_warning();
                }
            }
        }
    }

    /// A click on a message: a received file is saved, a saved one's path copied.
    fn click_message(&mut self, id: LocalId) {
        let Some(m) = self.messages.iter().find(|m| m.id == id) else { return };
        let (contact, file) = (m.contact, m.file.clone());
        match file.map(|f| f.state) {
            Some(FileState::Received) => self.save_in_background(contact, id),
            Some(FileState::Saved(p)) => self.copy_text(&p, tr!("Copied where the file is.")),
            _ => {}
        }
    }

    /// Write a received file to Downloads without holding up the screen.
    fn save_in_background(&self, chat: LocalId, msg: LocalId) {
        let (engine, tx) = (self.engine.clone(), self.ui_tx.clone());
        self.spawn(async move {
            let p = engine.save_file_in_background(chat, msg).await?;
            let _ = tx.send(UiMsg::Info(tr!("Saved to {path}", path = p.display())));
            Ok(())
        });
    }

    fn copy_message(&mut self, id: LocalId) {
        let Some(m) = self.messages.iter().find(|m| m.id == id) else { return };
        let text = match &m.file {
            Some(f) => sanitize_text(&f.name),
            None => sanitize_text(&m.text),
        };
        self.copy_text(&text, tr!("Copied the message."));
    }

    fn copy_text(&mut self, text: &str, done: &str) {
        match (self.copy)(text) {
            Ok(()) => self.info(done),
            Err(e) => self.error(tr!("Couldn't copy: {why}", why = format!("{e:#}"))),
        }
    }

    /// Copy a link (they're never opened) and say where it really leads.
    fn copy_link(&mut self, url: &str) {
        let link = text::Link::new(url.to_string());
        let host = clean(&link.host);
        if let Err(e) = (self.copy)(&link.url) {
            return self.error(tr!("Couldn't copy the link: {why}", why = format!("{e:#}")));
        }
        match &link.ascii {
            Some(real) => self.error(tr!(
                "Copied a link to {host}. Careful: it uses look-alike letters; the address really is {real}.",
                host,
                real
            )),
            None => {
                let tor = if self.settings.tor.uses_tor() { tr!(" (Tor Browser keeps your IP hidden)") } else { "" };
                self.info(tr!("Copied link to {host} \u{00B7} paste it into your browser{tor}", host, tor));
            }
        }
    }

    /// The links in the open chat, newest first, each once, with who sent it and when.
    fn chat_links(&self) -> Vec<(text::Link, String)> {
        let them = self.selected_contact().map(|c| clean(&c.display_name())).unwrap_or_default();
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for m in self.messages.iter().rev().filter(|m| m.file.is_none()) {
            let who = if m.outgoing { "you".to_string() } else { self.sender_name(m).unwrap_or_else(|| them.clone()) };
            for l in text::links(&m.text) {
                if seen.insert(l.url.clone()) {
                    out.push((l, format!("{who} {}", fmt_time(m.local_ms))));
                }
            }
        }
        out
    }

    /// The links list's rows (`sel` highlighted), `width` wide.
    fn link_rows(&self, sel: usize, width: usize) -> Vec<(Line<'static>, String)> {
        let highlight = Style::new().bg(Color::Indexed(237)).add_modifier(Modifier::BOLD);
        self.chat_links()
            .into_iter()
            .enumerate()
            .map(|(i, (l, from))| {
                // Where it really leads: for an address in look-alike letters,
                // its plain-letter form, which can't pass for a familiar one.
                let (host, host_style) = match &l.ascii {
                    Some(real) => (
                        tr!("  {warn} {real} (look-alike letters)  ", warn = self.g.warn, real),
                        Style::new().fg(Color::LightRed).add_modifier(Modifier::BOLD),
                    ),
                    None => (format!("  {}  ", clean(&l.host)), Style::new().add_modifier(Modifier::BOLD)),
                };
                let room = width.saturating_sub(host.width() + from.width() + 4).max(8);
                let mut url = clean(&l.url);
                if url.width() > room {
                    url = url.chars().take(room.saturating_sub(1)).collect::<String>() + "\u{2026}";
                }
                let target = Target::Link(l.url.clone());
                let url_style = if self.hovered(&target) { text::hovered(l.style()) } else { l.style() };
                let line = Line::from(vec![
                    Span::styled(host, host_style),
                    Span::styled(url, url_style),
                    Span::styled(format!("  {from}"), Style::new().fg(Color::DarkGray)),
                ]);
                (if i == sel { line.style(highlight) } else { line }, l.url)
            })
            .collect()
    }

    /// A row of key hints (`[a] accept   [Esc] close`) that starts at `at` on
    /// screen: each hint can be clicked (it presses its key) and lights up
    /// under the mouse.
    fn hint_line(&self, hints: &str, at: Position) -> Line<'static> {
        let hints = lookup(hints);
        let dim = Style::new().fg(Color::DarkGray);
        let mut spans = Vec::new();
        let mut x = at.x;
        for (i, part) in hints.split("   ").enumerate() {
            if i > 0 {
                spans.push(Span::styled("   ", dim));
                x += 3;
            }
            let key = part.trim_start().strip_prefix('[').and_then(|r| r.split_once(']')).and_then(|(k, _)| match k {
                "Esc" => Some(KeyCode::Esc),
                "Enter" => Some(KeyCode::Enter),
                "Space" => Some(KeyCode::Char(' ')),
                k if k.len() == 1 => k.chars().next().map(KeyCode::Char),
                _ => None,
            });
            let w = part.width() as u16;
            let style = match key {
                Some(k) if self.mouse_on() => {
                    let t = Target::Key(k);
                    let lit = self.hovered(&t);
                    self.hit_area(Rect { x, y: at.y, width: w, height: 1 }, t);
                    if lit { Style::new().fg(Color::White).add_modifier(Modifier::BOLD) } else { dim }
                }
                _ => dim,
            };
            spans.push(Span::styled(part.to_string(), style));
            x += w;
        }
        Line::from(spans)
    }

    // ---- effects ------------------------------------------------------------

    /// What's going on in the open chat, for the activity line: the text, and
    /// whether it's work in progress (it shimmers) rather than waiting.
    fn activity(&self) -> Option<(String, bool)> {
        if let Some(g) = self.selected_group() {
            return self.group_activity(g);
        }
        let c = self.selected_contact()?;
        let name = clean(&c.display_name());
        for m in self.messages.iter().rev() {
            if let Some(f) = &m.file {
                let pct = (f.done as u64 * 100 / f.chunks.max(1) as u64) as u32;
                match f.state {
                    FileState::Sending => {
                        return Some((tr!("Sending {file} \u{00B7} {pct}%", file = clean(&f.name), pct), true));
                    }
                    FileState::Receiving => {
                        return Some((tr!("Receiving {file} \u{00B7} {pct}%", file = clean(&f.name), pct), true));
                    }
                    _ => {}
                }
            }
        }
        if c.state == ContactState::RequestSent {
            return None; // the banner explains
        }
        let queued = self.messages.iter().filter(|m| m.outgoing && m.status == MsgStatus::Queued).count();
        match queued {
            0 => None,
            _ if self.engine.is_online(&c.id) => Some((tr!("Sending to {name}\u{2026}", name), true)),
            n => Some((
                tr_n!(
                    n,
                    "{name} is offline \u{00B7} your message goes when they're back",
                    "{name} is offline \u{00B7} your {n} messages go when they're back",
                    name
                ),
                false,
            )),
        }
    }

    /// What's going on in a group chat: a file on its way, or messages some
    /// members don't have yet.
    fn group_activity(&self, g: &Group) -> Option<(String, bool)> {
        for m in self.messages.iter().rev() {
            if let Some(f) = &m.file {
                let pct = (f.done as u64 * 100 / f.chunks.max(1) as u64) as u32;
                match f.state {
                    FileState::Sending => {
                        return Some((tr!("Sending {file} \u{00B7} {pct}%", file = clean(&f.name), pct), true));
                    }
                    FileState::Receiving => {
                        return Some((tr!("Receiving {file} \u{00B7} {pct}%", file = clean(&f.name), pct), true));
                    }
                    _ => {}
                }
            }
        }
        let waiting = self.messages.iter().filter(|m| m.outgoing && m.status == MsgStatus::Queued).count();
        if waiting == 0 || g.state != GroupState::Joined {
            return None;
        }
        let (online, _) = self.engine.group_online(g);
        Some(if online > 0 {
            (tr!("Sending to {name}\u{2026}", name = clean(&g.display_name())), true)
        } else {
            (
                tr!(
                    "Nobody else in {group} is online \u{00B7} your message goes when they're back",
                    group = clean(&g.display_name())
                ),
                false,
            )
        })
    }

    /// The activity line: a dot, then what's going on (shimmering while busy).
    fn activity_line(&self) -> Option<Line<'static>> {
        let (text, busy) = self.activity()?;
        let t = self.fx.t();
        let mut spans =
            vec![Span::styled(" \u{2022} ", Style::new().fg(if busy { Color::Cyan } else { Color::DarkGray }))];
        if busy && self.fx.enabled {
            spans.extend(fx::shimmer(&text, t, Style::new()));
        } else {
            spans.push(Span::styled(text, Style::new().fg(if busy { Color::Gray } else { Color::DarkGray })));
        }
        Some(Line::from(spans))
    }

    /// The status bar's notice, while it lasts: it types itself in and fades out.
    fn notice_line(&self) -> Option<Line<'static>> {
        let (s, kind, at) = self.notice.as_ref()?;
        let age = at.elapsed();
        if age >= NOTICE_FOR {
            return None;
        }
        let mut style = match kind {
            NoticeKind::Info => Style::new().fg(Color::Cyan),
            NoticeKind::Error => Style::new().fg(Color::Red).add_modifier(Modifier::BOLD),
            NoticeKind::Online => Style::new().fg(Color::Green),
            NoticeKind::Offline => Style::new().fg(Color::Gray),
        };
        let mut shown = s.clone();
        if self.fx.enabled {
            if age < NOTICE_REVEAL {
                let n = s.chars().count();
                let p = age.as_secs_f32() / NOTICE_REVEAL.as_secs_f32();
                shown = s.chars().take(((n as f32 * p).ceil() as usize).max(1)).collect();
            }
            let left = NOTICE_FOR - age;
            if left < fx::NOTICE_FADE {
                let p = 1.0 - left.as_secs_f32() / fx::NOTICE_FADE.as_secs_f32();
                style = style.fg(fx::grey(0.7 - 0.45 * p));
            }
        }
        Some(Line::styled(format!(" {shown}"), style))
    }

    /// Whether a part of the network is getting ready (its dot then pulses).
    fn network_busy(&self) -> bool {
        self.fx.enabled && self.engine.network_parts().iter().any(|p| matches!(p.state, NetState::Working(_)))
    }

    /// Your name and a dot for each part of the network, for the right of the
    /// status bar: ` Alice · ● direct  • Tor 45%  ○ onion `.
    fn network_line(&self) -> Line<'static> {
        let dim = Style::new().fg(Color::DarkGray);
        let me = clean(&self.engine.display_name());
        let parts = self.engine.network_parts();
        if parts.is_empty() {
            return Line::styled(format!(" {me} "), dim);
        }
        let t = self.fx.enabled.then(|| self.fx.t());
        // A part that just got ready fills in; until its fill starts, it's hollow.
        let ready_dot = |k: NetKind| {
            if !self.fx.enabled {
                None
            } else if let Some(p) = self.fx.progress(fx::Anim::NetReady(k)) {
                Some(fx::filling(p))
            } else if !self.net_ready.contains(&k) {
                Some(("\u{25CB}", Color::DarkGray))
            } else {
                None
            }
        };
        let mut spans = vec![Span::styled(format!(" {me} \u{00B7} "), dim)];
        spans.extend(net_spans(&parts, t, ready_dot));
        spans.push(Span::raw(" "));
        Line::from(spans)
    }

    /// Every half minute: is there a newer smail.exe where this one started?
    fn check_exe(&mut self) {
        if self.newer_exe || self.exe_checked.is_some_and(|t| t.elapsed() < Duration::from_secs(30)) {
            return;
        }
        self.exe_checked = Some(Instant::now());
        if let Some((path, started)) = &self.settings.exe {
            let now = std::fs::metadata(path).and_then(|m| m.modified());
            self.newer_exe = now.is_ok_and(|t| t > *started);
        }
    }

    /// /restart: smail starts again in this window, on this chat.
    fn restart(&mut self) {
        // Keep the Tor mode it runs in (it may come from --tor), unless /tor
        // changed it: then the new one.
        let tor = (!self.tor_changed).then_some(self.settings.tor);
        self.ending = Some(Ending::Restart { tor });
    }

    /// Start the fill of each part of the network that just got ready.
    fn watch_network(&mut self) {
        let ready: Vec<NetKind> =
            self.engine.network_parts().iter().filter(|p| p.state == NetState::Ready).map(|p| p.kind).collect();
        for k in &ready {
            if !self.net_ready.contains(k) {
                self.fx.start(fx::Anim::NetReady(*k));
            }
        }
        self.net_ready = ready;
    }

    /// Whether anything on screen is moving (then frames come quickly).
    fn animating(&self) -> bool {
        if !self.fx.enabled {
            return false;
        }
        let notice_moving = self.notice.as_ref().is_some_and(|(_, _, at)| {
            let age = at.elapsed();
            age < NOTICE_REVEAL || (age < NOTICE_FOR && age + fx::NOTICE_FADE >= NOTICE_FOR)
        });
        self.fx.active()
            || notice_moving
            || self.activity().is_some_and(|(_, busy)| busy)
            || self.network_busy()
            || self.banner_glimmers()
            || matches!(self.modal, Some(Modal::Verify { contact }) if self.verify_in_progress(contact))
    }

    /// Whether the open chat's banner is about waiting for something (then it
    /// glimmers): a contact request on its way, or being added to a group.
    fn banner_glimmers(&self) -> bool {
        if let Some(g) = self.selected_group() {
            return g.state == GroupState::Joining;
        }
        self.selected_contact()
            .is_some_and(|c| c.state == ContactState::RequestSent && self.engine.request_progress(c).1)
    }

    /// Whether /verify with `contact` is still going (not done or failed).
    fn verify_in_progress(&self, contact: LocalId) -> bool {
        self.engine.sas_view(&contact).is_none_or(|v| !matches!(v.phase, Phase::Done | Phase::Cancelled(_)))
    }

    /// The /verify dialog's title, `text` in `style`. While it's going, with
    /// effects on, a soft light passes over it every few seconds.
    fn verify_title(&self, contact: LocalId, text: String, style: Style) -> Line<'static> {
        if self.fx.enabled && self.verify_in_progress(contact) {
            Line::from(fx::shimmer_every(&text, self.fx.t(), style, fx::Tint::soft(style), fx::CALM))
        } else {
            Line::styled(text, style)
        }
    }

    /// `text` with a band of light going over it again and again while effects
    /// are on; just `style` with them off.
    fn glimmer(&self, text: String, style: Style, tint: fx::Tint) -> Line<'static> {
        if self.fx.enabled {
            Line::from(fx::shimmer_tinted(&text, self.fx.t(), style, tint))
        } else {
            Line::styled(text, style)
        }
    }

    fn tor_command(&mut self, arg: &str) {
        let mode = match arg {
            "" => {
                self.info(tr!(
                    "Tor is {mode}. Change with /tor off | on | only (smail restarts to switch).",
                    mode = self.settings.tor.describe()
                ));
                return;
            }
            "off" => TorMode::Off,
            "on" => TorMode::On,
            "only" | "private" => TorMode::Only,
            _ => {
                self.error(tr!("Usage: /tor off | on | only"));
                return;
            }
        };
        let Some(path) = self.settings.config_path.clone() else {
            self.error(tr!("Settings can't be changed in this session."));
            return;
        };
        let saved = Config::load(&path).and_then(|mut c| {
            c.tor = Some(mode);
            c.save(&path)
        });
        if let Err(e) = saved {
            return self.error(format!("{e:#}"));
        }
        self.tor_changed = true;
        if mode == self.settings.tor {
            self.info(tr!("Tor: {mode}.", mode = mode.describe()));
        } else if self.settings.asks_passphrase {
            self.info(tr!(
                "Tor set to {mode}. Type /restart to switch (it asks for your passphrase).",
                mode = mode.describe()
            ));
        } else {
            // A fresh start is the only switch that can't send anything
            // directly in private mode, not even for a moment.
            self.ending = Some(Ending::Restart { tor: None });
        }
    }

    fn save_setting(&mut self, change: impl FnOnce(&mut Config)) -> bool {
        let Some(path) = self.settings.config_path.clone() else {
            self.error(tr!("Settings can't be changed in this session."));
            return false;
        };
        let saved = Config::load(&path).and_then(|mut c| {
            change(&mut c);
            c.save(&path)
        });
        match saved {
            Ok(()) => true,
            Err(e) => {
                self.error(format!("{e:#}"));
                false
            }
        }
    }

    fn notify_command(&mut self, arg: &str) {
        let mode = match arg {
            "" => {
                return self.info(tr!(
                    "Alerts: {mode}. Change with /notify off | flash | on | preview.",
                    mode = self.settings.notify.describe()
                ));
            }
            "off" => NotifyMode::Off,
            "flash" => NotifyMode::Flash,
            "on" => NotifyMode::On,
            "preview" => NotifyMode::Preview,
            _ => return self.error(tr!("Usage: /notify off | flash | on | preview")),
        };
        if !self.save_setting(|c| c.notify = Some(mode)) {
            return;
        }
        self.settings.notify = mode;
        self.update_title();
        if mode.toasts() {
            if let Err(e) = desktop::prepare_notifications(&self.settings.profile_args) {
                return self.error(tr!("Notifications may not show: {why}", why = format!("{e:#}")));
            }
            desktop::notify("smail", tr!("Notifications are on."));
        }
        self.info(tr!("Alerts: {mode}.", mode = mode.describe()));
    }

    fn ui_command(&mut self, arg: &str) {
        let mode = match arg {
            "" => {
                return self.info(tr!(
                    "Chat screen: {screen}. Change with /ui classic | inline.",
                    screen = self.settings.ui.describe()
                ));
            }
            "classic" => UiMode::Classic,
            "inline" => UiMode::Inline,
            _ => return self.error(tr!("Usage: /ui classic | inline")),
        };
        if self.save_setting(|c| c.ui = Some(mode)) && mode != self.settings.ui {
            self.ending = Some(Ending::Switch(mode));
        }
    }

    fn startup_command(&mut self, arg: &str) {
        let enable = match arg {
            "" => {
                let state = if desktop::autostart_enabled() { tr!("on") } else { tr!("off") };
                return self.info(tr!("Start when you log in: {state}. Change with /startup on | off.", state));
            }
            "on" => true,
            "off" => false,
            _ => return self.error(tr!("Usage: /startup on | off")),
        };
        let mut args = self.settings.profile_args.clone();
        args.push("--minimized".into());
        if let Err(e) = desktop::set_autostart(enable, &args) {
            return self.error(format!("{e:#}"));
        }
        if self.save_setting(|c| c.autostart = enable) {
            self.info(if enable {
                tr!("smail will start minimised when you log in.")
            } else {
                tr!("smail won't start when you log in any more.")
            });
        }
    }

    fn bridge_command(&mut self, arg: &str) {
        let Some(path) = self.settings.config_path.clone() else {
            self.error(tr!("Settings can't be changed in this session."));
            return;
        };
        let mut config = match Config::load(&path) {
            Ok(c) => c,
            Err(e) => return self.error(format!("{e:#}")),
        };
        let (sub, rest) = arg.split_once(' ').map(|(a, b)| (a, b.trim())).unwrap_or((arg, ""));
        let done = match sub {
            "" | "list" => {
                let helper = match &config.bridge_helper {
                    Some(p) => tr!(" Helper: {path}.", path = p.display()),
                    None => String::new(),
                };
                let msg = if config.bridges.is_empty() {
                    tr!("No bridges: Tor connects to public relays. Add one with /bridge add <line> \
                         (get lines from bridges.torproject.org).")
                    .to_string()
                } else {
                    tr_n!(
                        config.bridges.len(),
                        "{n} bridge set: Tor only connects through it.{helper} /bridge clear removes it.",
                        "{n} bridges set: Tor only connects through them.{helper} /bridge clear removes them.",
                        helper
                    )
                };
                self.info(msg);
                return;
            }
            "add" => {
                if rest.is_empty() {
                    return self.error(tr!("Usage: /bridge add <bridge line from bridges.torproject.org>"));
                }
                if let Err(e) = check_bridge(rest) {
                    return self.error(format!("{e:#}"));
                }
                if !config.bridges.iter().any(|b| b == rest) {
                    config.bridges.push(rest.to_string());
                }
                tr!("Bridge added ({count} set).", count = config.bridges.len())
            }
            "clear" | "off" => {
                config.bridges.clear();
                tr!("Bridges removed: Tor will connect to public relays.").to_string()
            }
            "helper" => match rest {
                "" => return self.error(tr!("Usage: /bridge helper <path to lyrebird> | off")),
                "off" | "none" => {
                    config.bridge_helper = None;
                    tr!("Bridge helper removed.").to_string()
                }
                p => {
                    let p = std::path::PathBuf::from(p.trim_matches('"'));
                    if !p.is_file() {
                        return self.error(tr!("{path} doesn't exist.", path = p.display()));
                    }
                    config.bridge_helper = Some(p);
                    tr!("Bridge helper set.").to_string()
                }
            },
            _ => return self.error(tr!("Usage: /bridge [add <line> | clear | helper <path>|off]")),
        };
        match config.save(&path) {
            Ok(()) => {
                let note = if self.settings.tor.uses_tor() {
                    ""
                } else {
                    tr!(" Bridges are only used with Tor on (/tor on or /tor only).")
                };
                self.info(tr!("{done} /restart applies it.{note}", done, note));
            }
            Err(e) => self.error(format!("{e:#}")),
        }
    }

    // ---- drawing -----------------------------------------------------------

    fn draw(&self, f: &mut Frame) {
        self.hits.borrow_mut().clear();
        self.caret.set(None);
        let [main, status] = Layout::vertical([Constraint::Min(5), Constraint::Length(1)]).areas(f.area());
        let [left, right] = Layout::horizontal([Constraint::Length(CONTACTS_WIDTH), Constraint::Min(20)]).areas(main);
        self.draw_contacts(f, left);
        self.draw_chat(f, right);
        self.draw_status(f, status);
        if let Some(m) = &self.modal {
            // Only the dialog reacts to the mouse now.
            self.hits.borrow_mut().clear();
            self.hit_area(f.area(), Target::Outside);
            self.draw_modal(f, m);
        }
        if !self.mouse_on() {
            self.hits.borrow_mut().clear();
        }
        self.theme().apply(f.buffer_mut());
    }

    /// The theme the screen is drawn in.
    fn theme(&self) -> &'static theme::Theme {
        theme_for(&self.settings)
    }

    /// A contact's online dot, pulsing as they come online, fading as they go.
    fn presence_dot(&self, id: &LocalId) -> Span<'static> {
        // Nobody checks on someone who removed us: what's known would be stale.
        let removed_us = self.contacts.iter().any(|c| &c.id == id && c.state == ContactState::RemovedUs);
        let online = self.engine.is_online(id) && !removed_us;
        let (dot, mut style) = if online {
            ("\u{25CF} ", Style::new().fg(Color::Green))
        } else {
            ("\u{25CB} ", Style::new().fg(Color::DarkGray))
        };
        if online && let Some(p) = self.fx.progress(fx::Anim::Online(*id)) {
            style = Style::new().fg(if fx::blink(p * 2.0, 3.0) { Color::LightGreen } else { Color::Green });
        } else if !online && let Some(p) = self.fx.progress(fx::Anim::Offline(*id)) {
            style = Style::new().fg(fx::grey(0.8 - 0.4 * p));
        }
        Span::styled(dot, style)
    }

    /// A contact's unread count: a badge with effects on, "(3)" without.
    fn unread_badge(&self, id: LocalId, unread: u32) -> Vec<Span<'static>> {
        if unread == 0 {
            return Vec::new();
        }
        if self.muted_until(&id).is_some() {
            return vec![Span::styled(format!(" ({unread})"), Style::new().fg(Color::DarkGray))];
        }
        if !self.fx.enabled {
            return vec![Span::styled(format!(" ({unread})"), Style::new().add_modifier(Modifier::BOLD))];
        }
        let lit = self.fx.progress(fx::Anim::Badge(id)).is_some_and(|p| fx::blink(p * 1.5, 4.0));
        let bg = if lit { Color::LightYellow } else { Color::Yellow };
        let badge = Style::new().fg(Color::Black).bg(bg).add_modifier(Modifier::BOLD);
        vec![Span::raw(" "), Span::styled(format!(" {unread} "), badge)]
    }

    /// A group's row in the list: a dot when anyone else is online, `#`, its name.
    fn group_item(&self, g: &Group) -> ListItem<'static> {
        let (online, _) = self.engine.group_online(g);
        let dot = if online > 0 {
            Span::styled("\u{25CF} ", Style::new().fg(Color::Green))
        } else {
            Span::styled("\u{25CB} ", Style::new().fg(Color::DarkGray))
        };
        let name_style = if g.state == GroupState::Joined { Style::new() } else { Style::new().fg(Color::DarkGray) };
        let mut spans = vec![
            dot,
            Span::styled("# ", Style::new().fg(Color::Cyan)),
            Span::styled(clean(&g.display_name()), name_style),
        ];
        spans.extend(self.unread_badge(g.id, g.unread));
        ListItem::new(Line::from(spans))
    }

    /// A row in the chat list: highlighted when selected, lit under the mouse.
    fn list_item_style(&self, item: ListItem<'static>, id: LocalId) -> ListItem<'static> {
        if Some(id) == self.selected {
            item.style(Style::new().bg(Color::Indexed(237)).add_modifier(Modifier::BOLD))
        } else if self.hovered(&Target::Contact(id)) {
            item.style(Style::new().bg(Color::Indexed(235)))
        } else {
            item
        }
    }

    fn draw_contacts(&self, f: &mut Frame, area: Rect) {
        let items: Vec<ListItem> = self
            .contacts
            .iter()
            .map(|c| {
                let dot = self.presence_dot(&c.id);
                let (mark, style) = match (c.state, c.verified) {
                    (ContactState::KeyChanged, _) => {
                        (self.g.warn, Style::new().fg(Color::Red).add_modifier(Modifier::BOLD))
                    }
                    (ContactState::RequestSent, _) => ("…", Style::new().fg(Color::Gray)),
                    (ContactState::RemovedUs, _) => (self.g.cross, Style::new().fg(Color::DarkGray)),
                    (_, true) => (self.g.tick, Style::new().fg(Color::Green)),
                    (_, false) => ("?", Style::new().fg(Color::Yellow)),
                };
                let mark = Span::styled(format!("{mark} "), style);
                let name = Span::raw(clean(&c.display_name()));
                let mut spans = vec![dot];
                if let Some(p) = self.fx.progress(fx::Anim::Verified(c.id)) {
                    spans.extend(fx::glint_spans(vec![mark, name], p, fx::Tint::Green));
                } else if let Some(p) = self.fx.progress(fx::Anim::Online(c.id)) {
                    spans.push(mark);
                    spans.extend(fx::glint_spans(vec![name], p, fx::Tint::Green));
                } else {
                    spans.extend([mark, name]);
                }
                spans.extend(self.unread_badge(c.id, c.unread));
                // The selection is the row's own style, so the badge's colours stay on top.
                let item = ListItem::new(Line::from(spans));
                self.list_item_style(item, c.id)
            })
            .collect();
        let items: Vec<ListItem> = items
            .into_iter()
            .chain(self.groups.iter().map(|g| self.list_item_style(self.group_item(g), g.id)))
            .collect();
        let title = if self.request_count() == 0 {
            Line::raw(tr!(" Contacts "))
        } else {
            let n = self.request_count();
            let style = if self.hovered(&Target::Requests) {
                Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
            } else {
                Style::new().fg(Color::Yellow)
            };
            Line::from(vec![
                Span::raw(tr!(" Contacts · ")),
                Span::styled(tr_n!(n, "{n} request ", "{n} requests "), style),
            ])
        };
        if self.request_count() > 0 {
            self.hit_area(Rect { x: area.x + 1, y: area.y, width: title.width() as u16, height: 1 }, Target::Requests);
        }
        // " /add · /code · /help " under the list; each can be clicked.
        let mut bottom = vec![Span::raw(" ")];
        let mut x = area.x + 2;
        for (i, (label, usage)) in
            [("/add", "/add <code>"), ("/code", "/code"), ("/help", "/help")].into_iter().enumerate()
        {
            if i > 0 {
                bottom.push(Span::raw(" · "));
                x += 3;
            }
            let t = Target::Command(usage);
            let style = if self.hovered(&t) { Style::new().fg(Color::Cyan) } else { Style::new() };
            self.hit_area(
                Rect { x, y: area.y + area.height.saturating_sub(1), width: label.len() as u16, height: 1 },
                t,
            );
            bottom.push(Span::styled(label, style));
            x += label.len() as u16;
        }
        bottom.push(Span::raw(" "));
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .title(title)
            .title_bottom(Line::from(bottom).style(Style::new().fg(Color::DarkGray)));
        if items.is_empty() {
            let p = Paragraph::new(vec![
                Line::raw(""),
                Line::raw(tr!(" No contacts yet.")),
                Line::raw(""),
                Line::raw(tr!(" Share your code (/code)")),
                Line::raw(tr!(" or add a friend:")),
                Line::styled(tr!(" /add smail1…"), Style::new().fg(Color::Cyan)),
            ])
            .block(block);
            f.render_widget(p, area);
            return;
        }
        let chats = self.chat_ids();
        let mut state = ListState::default();
        state.select(self.selected.and_then(|s| chats.iter().position(|c| *c == s)));
        // A dark (256-colour) bar keeps dim markers readable, and the ▌ symbol marks
        // the selection even when colours are off (NO_COLOR).
        let list = List::new(items).block(block).highlight_symbol("▌");
        f.render_stateful_widget(list, area, &mut state);
        // One row per contact, from the first one shown.
        let offset = state.offset();
        for (i, id) in chats.iter().enumerate().skip(offset) {
            let y = area.y + 1 + (i - offset) as u16;
            if y + 1 >= area.y + area.height {
                break;
            }
            self.hit_area(
                Rect { x: area.x + 1, y, width: area.width.saturating_sub(2), height: 1 },
                Target::Contact(*id),
            );
        }
    }

    fn draw_chat(&self, f: &mut Frame, area: Rect) {
        let contact = self.selected_contact();
        let group = self.selected_group();
        // A banner about waiting for something glimmers.
        let joining = group.is_some_and(|g| g.state == GroupState::Joining);
        let group_banner = group.and_then(|g| self.group_banner(g)).map(|(t, s)| (t, s, joining));
        let banner: Option<(String, Style, bool)> = group_banner.or_else(|| contact.and_then(|c| match (c.state, c.verified) {
            (ContactState::KeyChanged, _) => Some((
                tr!("{warn} {name}'s KEY CHANGED. Sending is blocked until you verify again: type /verify while you're both online.", warn = self.g.warn, name = clean(&c.display_name())),
                Style::new().fg(theme::FIXED_WHITE).bg(Color::Red).add_modifier(Modifier::BOLD),
                false,
            )),
            (ContactState::RemovedUs, _) => Some((
                tr!("{name} removed you as a contact. The chat stays here, but nothing can be sent. To ask them again, type /add.", name = clean(&c.display_name())),
                Style::new().fg(theme::FIXED_WHITE).bg(Color::DarkGray),
                false,
            )),
            (ContactState::RequestSent, _) => {
                let (status, waiting) = self.engine.request_progress(c);
                Some((
                    format!("{}{}", clean(&status), if self.mouse_on() { tr!("  [Retry now]") } else { "" }),
                    Style::new().fg(Color::Black).bg(Color::Yellow).add_modifier(if self.hovered(&Target::Retry) {
                        Modifier::BOLD
                    } else {
                        Modifier::empty()
                    }),
                    waiting,
                ))
            }
            _ if self.engine.reachability_hint(c).is_some() => Some((
                self.engine.reachability_hint(c).unwrap_or_default(),
                Style::new().fg(Color::Black).bg(Color::Yellow),
                false,
            )),
            (_, false) => Some((
                tr!("Not verified yet. Type /verify while you're both online and compare the words.").into(),
                Style::new().fg(Color::Yellow),
                false,
            )),
            _ => None,
        }));
        // As many rows as the banner needs (up to 4), so longer explanations fit.
        let banner_h = banner.as_ref().map_or(0, |(t, _, _)| wrap(t, area.width as usize).len().clamp(1, 4) as u16);
        let [banner_area, msgs_area, input_area] =
            Layout::vertical([Constraint::Length(banner_h), Constraint::Min(3), Constraint::Length(3)]).areas(area);

        if let Some((text, style, glimmers)) = banner {
            let text = if glimmers { self.glimmer(text, Style::new(), fx::Tint::OnYellow) } else { Line::raw(text) };
            f.render_widget(Paragraph::new(text).style(style).wrap(Wrap { trim: true }), banner_area);
            if contact.is_some_and(|c| c.state == ContactState::RequestSent) {
                self.hit_area(banner_area, Target::Retry);
            }
        }

        let title = match contact {
            None if group.is_some() => group.map(|g| self.group_title(g)).unwrap_or_default(),
            Some(c) => {
                let mut t = format!(" {} ", clean(&c.display_name()));
                if c.verified {
                    t.push_str(&tr!("{tick} verified ", tick = self.g.tick));
                }
                if c.state == ContactState::RemovedUs {
                    // Not checked on any more (see `presence_dot`).
                } else if self.engine.is_online(&c.id) {
                    match self.engine.connection(&c.id) {
                        Some(kind) => t.push_str(&tr!("\u{00B7} online, {path} ", path = Path::of(kind).described())),
                        None => t.push_str(tr!("\u{00B7} online ")),
                    }
                } else if let Some((false, at)) = self.presence_since.get(&c.id) {
                    t.push_str(&tr!("\u{00B7} offline since {time} ", time = fmt_time(*at)));
                }
                if let Some(s) = c.autodelete_secs {
                    t.push_str(&tr!("· disappearing {time} ", time = describe_duration(s)));
                }
                if let Some(m) = self.mute_note(&c.id) {
                    t.push_str(&format!("\u{00B7} {m} "));
                }
                t
            }
            None => " smail ".into(),
        };
        let block = Block::default().borders(Borders::ALL).border_type(BorderType::Rounded).title(title);
        let inner = block.inner(msgs_area);
        f.render_widget(block, msgs_area);
        f.render_widget(Paragraph::new(self.message_rows(inner)), inner);

        let blocked = contact.is_some_and(|c| c.state == ContactState::KeyChanged);
        let removed = contact.is_some_and(|c| c.state == ContactState::RemovedUs);
        let outside = group.is_some_and(|g| g.state != GroupState::Joined) || removed;
        let is_cmd = self.input.first() == Some(&'/');
        let input_title = if is_cmd {
            tr!(" Command ")
        } else if blocked {
            tr!(" Sending blocked: /verify ")
        } else if removed {
            tr!(" They removed you: /add asks again ")
        } else if group.is_some_and(|g| g.state == GroupState::Joining) {
            tr!(" Waiting to be added ")
        } else if outside {
            tr!(" Not in this group ")
        } else {
            tr!(" Message · Enter to send ")
        };
        let blocked = blocked || outside;
        let input_block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .title(input_title)
            .border_style(if blocked && !is_cmd { Style::new().fg(Color::Red) } else { Style::new() });
        let iw = input_block.inner(input_area);
        f.render_widget(input_block, input_area);
        // Newlines show as ⏎; what the terminal can't draw shows as □.
        let avail = iw.width.saturating_sub(1) as usize;
        let (visible, cursor_x) = input_view(&self.input, self.cursor, avail, self.g.newline, term_widths());
        if visible.is_empty()
            && let Some(hint) = self.input_hint()
        {
            f.render_widget(Paragraph::new(Span::styled(hint, Style::new().fg(Color::DarkGray))), iw);
        } else {
            f.render_widget(Paragraph::new(visible), iw);
        }
        if self.modal.is_none() {
            let at = Position { x: iw.x + cursor_x as u16, y: iw.y };
            self.caret.set(Some(at));
            draw_caret(f, at);
        }
    }

    /// What the empty typing box says: nothing in a chat, and how to add
    /// someone while no chat is open.
    fn input_hint(&self) -> Option<String> {
        (self.modal.is_none() && self.selected_group().is_none() && self.selected_contact().is_none())
            .then(|| tr!("/add <code> to add someone \u{00B7} /code shows yours").into())
    }

    /// Why a group chat is held up, if it is.
    fn group_banner(&self, g: &Group) -> Option<(String, Style)> {
        let admin = || self.names.get(&g.admin).cloned().unwrap_or_else(|| self.engine.person_name(&g.admin));
        match g.state {
            GroupState::Joining => Some((
                tr!(
                    "Waiting for {name} to add you. Their smail does it by itself as soon as it's online.",
                    name = clean(&admin())
                ),
                Style::new().fg(Color::Black).bg(Color::Yellow),
            )),
            GroupState::Left => Some((
                tr!("You left this group. /delete removes it from your list.").into(),
                Style::new().fg(Color::Yellow),
            )),
            GroupState::Removed => Some((
                tr!("You were taken out of this group. /delete removes it from your list.").into(),
                Style::new().fg(Color::Yellow),
            )),
            GroupState::Joined if g.members.len() < 2 && g.invited.is_empty() => Some((
                tr!("Only you are here so far. Invite people with /invite.").into(),
                Style::new().fg(Color::Cyan),
            )),
            _ => None,
        }
    }

    /// " # Trip · 4 members · 2 online · disappearing 1d "
    fn group_title(&self, g: &Group) -> String {
        let mut t = format!(" # {} ", clean(&g.display_name()));
        if g.state == GroupState::Joined {
            let (online, others) = self.engine.group_online(g);
            let n = g.members.len();
            t.push_str(&format!("\u{00B7} {n} {} ", if n == 1 { "member" } else { "members" }));
            if others > 0 {
                t.push_str(&tr!("\u{00B7} {online} online ", online));
            }
        }
        if let Some(s) = g.autodelete_secs {
            t.push_str(&tr!("\u{00B7} disappearing {time} ", time = describe_duration(s)));
        }
        if let Some(m) = self.mute_note(&g.id) {
            t.push_str(&format!("\u{00B7} {m} "));
        }
        t
    }

    /// Who wrote a group message, as shown here.
    fn sender_name(&self, m: &StoredMessage) -> Option<String> {
        let id = m.group.as_ref()?.sender?;
        Some(clean(&self.names.get(&id).cloned().unwrap_or_else(|| self.engine.person_name(&id))))
    }

    fn message_rows(&self, area: Rect) -> Vec<Line<'static>> {
        let width = area.width as usize;
        let height = area.height as usize;
        let them = self.selected_contact().map(|c| clean(&c.display_name())).unwrap_or_default();
        if self.selected.is_none() {
            return vec![
                Line::raw(""),
                Line::raw(tr!("  Welcome to smail.")),
                Line::raw(""),
                Line::raw(tr!("  1. Type /code and share your contact code with a friend.")),
                Line::raw(tr!("  2. Paste theirs with /add <code>, or accept their request (/requests).")),
                Line::raw(tr!("  3. Type /verify and compare the words, ideally on a call or in person.")),
            ];
        }
        if self.messages.is_empty() {
            return vec![Line::styled(tr!("  No messages yet. Say hi!"), Style::new().fg(Color::DarkGray))];
        }
        // How each message's predecessor travelled (for the "now over Tor"
        // rules), then rows from the newest message back, only as many as show.
        let mut before = Vec::with_capacity(self.messages.len());
        let mut last: Option<Path> = None;
        for m in &self.messages {
            before.push(last);
            if let Some(v) = m.via.as_deref() {
                last = Some(Path::of(v));
            }
        }
        let need = height.saturating_add(self.scroll);
        let mut blocks = Vec::new();
        let mut total = 0;
        for (i, m) in self.messages.iter().enumerate().rev() {
            let mut lp = before[i];
            let (rows, links) = self.message_rows_of(m, &them, width, &mut lp, false);
            total += rows.len();
            blocks.push((m.id, rows, links));
            if total >= need {
                break;
            }
        }
        blocks.reverse();
        // (message, row, which block's links)
        let mut rows: Vec<(LocalId, MsgRow, usize)> = Vec::with_capacity(total);
        for (b, (id, block_rows, _)) in blocks.iter_mut().enumerate() {
            rows.extend(std::mem::take(block_rows).into_iter().map(|r| (*id, r, b)));
        }
        let scroll = self.scroll.min(rows.len().saturating_sub(height));
        let end = rows.len() - scroll;
        let start = end.saturating_sub(height);
        let mut lines = Vec::with_capacity(end - start);
        for (k, (id, row, b)) in rows.into_iter().skip(start).take(end - start).enumerate() {
            let y = area.y + k as u16;
            self.hit_area(Rect { x: area.x, y, width: area.width, height: 1 }, Target::Message(id));
            for (x, w, l) in row.links {
                let url = blocks[b].2[l].url.clone();
                self.hit_area(
                    Rect { x: area.x + x, y, width: w.min(area.width.saturating_sub(x)), height: 1 },
                    Target::Link(url),
                );
            }
            lines.push(row.line);
        }
        lines
    }

    /// One message as screen lines `width` wide (see [`App::message_rows_of`]).
    fn message_lines(
        &self,
        m: &StoredMessage,
        them: &str,
        width: usize,
        last_path: &mut Option<Path>,
        still: bool,
    ) -> Vec<Line<'static>> {
        self.message_rows_of(m, them, width, last_path, still).0.into_iter().map(|r| r.line).collect()
    }

    /// One message as screen rows `width` wide, and its links: a coloured bar
    /// in front says how it travelled (purple: over Tor, grey: direct), and
    /// when that differs from `last_path`, a rule saying so comes first.
    /// `still`: without effects in progress (for text that can't be redrawn,
    /// like the inline screen's scrollback).
    fn message_rows_of(
        &self,
        m: &StoredMessage,
        them: &str,
        width: usize,
        last_path: &mut Option<Path>,
        still: bool,
    ) -> (Vec<MsgRow>, Vec<text::Link>) {
        let anim = |a| if still { None } else { self.fx.progress(a) };
        let mut rows = Vec::new();
        let width = width.saturating_sub(2);
        if m.group.as_ref().is_some_and(|g| g.notice) {
            // A line about the group itself: dim, with its time.
            let lead = format!("{} \u{00B7} ", fmt_time(m.local_ms));
            let style = Style::new().fg(Color::DarkGray).add_modifier(Modifier::ITALIC);
            let text = clean(&crate::i18n::stored(&m.text));
            for (i, row) in wrap(&text, width.saturating_sub(lead.width()).max(10)).into_iter().enumerate() {
                let lead = if i == 0 { lead.clone() } else { " ".repeat(lead.width()) };
                rows.push(MsgRow {
                    line: Line::from(vec![
                        Span::raw("  "),
                        Span::styled(lead, Style::new().fg(Color::DarkGray)),
                        Span::styled(row, style),
                    ]),
                    links: Vec::new(),
                });
            }
            return (rows, Vec::new());
        }
        let path = m.via.as_deref().map(Path::of);
        if let Some(p) = path {
            if last_path.is_some_and(|l| l != p) {
                let style = Style::new().fg(p.color());
                let full = rule(&tr!("now {path}", path = p.described()), width + 2, style);
                let line = match anim(fx::Anim::Rule(m.id)) {
                    Some(sweep) => {
                        let text: String = full.spans.iter().map(|s| s.content.as_ref()).collect();
                        Line::styled(fx::sweep(&text, sweep), style)
                    }
                    None => full,
                };
                rows.push(MsgRow { line, links: Vec::new() });
            }
            *last_path = Some(p);
        }
        // The onion (two columns wide) on a Tor message's first line where
        // emoji work; otherwise a thin bar in the path's colour.
        let first_gutter = match path {
            Some(p) => match p.icon() {
                Some(i) => Span::raw(i),
                None => Span::styled("\u{2502} ", Style::new().fg(p.color())),
            },
            None => Span::raw("  "),
        };
        let gutter = match path {
            Some(p) if p.icon().is_none() => Span::styled("\u{2502} ", Style::new().fg(p.color())),
            _ => Span::raw("  "),
        };
        let sender = if m.outgoing { None } else { m.group.as_ref().and_then(|g| g.sender) };
        let who = match (m.outgoing, sender) {
            (true, _) => tr!("You").to_string(),
            (false, Some(_)) => self.sender_name(m).unwrap_or_default(),
            (false, None) => them.to_string(),
        };
        // In a group, each sender keeps a colour.
        let (color, glow) = match sender {
            Some(id) => sender_colors(&id),
            None => (Color::Magenta, Color::LightMagenta),
        };
        let ts = fmt_time(if m.outgoing { m.local_ms } else { m.sent_ms.min(m.local_ms.max(m.sent_ms)) });
        let prefix = format!("{ts} {who}: ");
        let pw = prefix.width();
        // A message that just arrived fades in, and its sender's name glows.
        let arrived = anim(fx::Anim::Arrived(m.id));
        let who_style = match (m.outgoing, arrived) {
            (true, _) => Style::new().fg(Color::Cyan),
            (false, Some(_)) => Style::new().fg(glow),
            (false, None) => Style::new().fg(color),
        };
        // A group message not everyone has (yet, or ever: we left before it went).
        let part = m.group.as_ref().filter(|g| g.delivered < g.total);
        let base = arrived.map_or(Style::new(), |p| Style::new().fg(fx::fade_in(p)));
        let suffix = match (m.outgoing, m.status, &m.file) {
            (_, _, Some(_)) => None,
            (true, MsgStatus::Delivered, _) if part.is_some_and(|g| g.delivered == 0) => {
                Some(Span::styled(tr!(" not sent"), Style::new().fg(Color::DarkGray)))
            }
            (true, MsgStatus::Delivered, _) if part.is_some() => {
                let g = part.expect("checked");
                Some(Span::styled(
                    format!(" {} {}/{}", self.g.tick, g.delivered, g.total),
                    Style::new().fg(Color::DarkGray),
                ))
            }
            (true, MsgStatus::Delivered, _) => Some(match anim(fx::Anim::Delivered(m.id)) {
                Some(_) => Span::styled(
                    format!(" {}", self.g.tick),
                    Style::new().fg(Color::LightGreen).add_modifier(Modifier::BOLD),
                ),
                None => Span::styled(format!(" {}", self.g.tick), Style::new().fg(Color::Green)),
            }),
            // Some members have it, others not yet.
            (true, MsgStatus::Queued, _) if part.is_some_and(|g| g.delivered > 0) => {
                let g = part.expect("checked");
                Some(Span::styled(
                    format!(" {} {}/{}", self.g.tick, g.delivered, g.total),
                    Style::new().fg(Color::DarkGray),
                ))
            }
            (true, MsgStatus::Queued, _) => Some(Span::styled(tr!(" (queued)"), Style::new().fg(Color::DarkGray))),
            (true, MsgStatus::NotSent, _) => Some(Span::styled(tr!(" not sent"), Style::new().fg(Color::DarkGray))),
            _ => None,
        };
        let rich = match &m.file {
            Some(f) => text::Rich::plain(&describe_file(f), base),
            None => text::rich(&m.text, base),
        };
        let hover = match &self.hover {
            Some(Target::Link(url)) => rich.links.iter().position(|l| &l.url == url),
            _ => None,
        };
        let body = text::wrap_rich(&rich, width.saturating_sub(pw).max(10));
        let n = body.len();
        // A file on its way glimmers until it's there.
        let moving = self.fx.enabled
            && m.file.as_ref().is_some_and(|f| matches!(f.state, FileState::Sending | FileState::Receiving));
        let left = (2 + pw) as u16; // gutter and prefix
        for (i, pieces) in body.into_iter().enumerate() {
            let mut spans = if i == 0 {
                vec![
                    first_gutter.clone(),
                    Span::styled(format!("{ts} "), Style::new().fg(Color::DarkGray)),
                    Span::styled(format!("{who}: "), who_style.add_modifier(Modifier::BOLD)),
                ]
            } else {
                vec![gutter.clone(), Span::raw(" ".repeat(pw))]
            };
            let links = text::link_spots(&pieces).into_iter().map(|(x, w, l)| (left + x as u16, w as u16, l)).collect();
            if moving {
                let row: String = pieces.iter().map(|p| p.text.as_str()).collect();
                spans.extend(fx::shimmer(&row, self.fx.t(), Style::new()));
            } else {
                spans.extend(text::spans(&pieces, hover));
            }
            if i + 1 == n
                && let Some(s) = suffix.clone()
            {
                spans.push(s);
            }
            rows.push(MsgRow { line: Line::from(spans), links });
        }
        (rows, rich.links)
    }

    fn draw_status(&self, f: &mut Frame, area: Rect) {
        let right = self.network_line();
        let rw = (right.width() as u16).min(area.width / 2);
        let [l, r] = Layout::horizontal([Constraint::Min(1), Constraint::Length(rw)]).areas(area);
        let left = self.notice_line().or_else(|| self.activity_line()).unwrap_or_else(|| {
            if self.newer_exe {
                Line::styled(tr!(" A new smail is ready \u{00B7} /restart"), Style::new().fg(Color::Yellow))
            } else {
                Line::styled(tr!(" Ctrl+C quit · ↑↓ contacts · /help"), Style::new().fg(Color::DarkGray))
            }
        });
        f.render_widget(Paragraph::new(left), l);
        f.render_widget(Paragraph::new(right), r);
    }

    fn modal_block(title: &str, color: Color) -> Block<'static> {
        Self::modal_block_titled(Line::styled(format!(" {title} "), Self::modal_title_style(color)), color)
    }

    fn modal_block_titled(title: Line<'static>, color: Color) -> Block<'static> {
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(color))
            .title(title)
    }

    fn modal_title_style(color: Color) -> Style {
        Style::new().fg(color).add_modifier(Modifier::BOLD)
    }

    fn draw_modal(&self, f: &mut Frame, m: &Modal) {
        let area = f.area();
        match m {
            Modal::Help => {
                let mouse = if self.mouse_on() { MOUSE_ON_KEYS } else { MOUSE_OFF_KEYS };
                let mut lines = help_lines(&[CLASSIC_KEYS, mouse].concat());
                // Wide enough for longer languages, up to the screen.
                let widest = lines.iter().map(Line::width).max().unwrap_or(0) as u16 + 3;
                let r = centered(area, widest.clamp(76, 110).min(area.width), lines.len() as u16 + 2);
                let visible = r.height.saturating_sub(2);
                let max = (lines.len() as u16).saturating_sub(visible);
                self.help_max.set(max);
                let scroll = self.help_scroll.min(max);
                // Commands can be clicked: those that need more typing go into
                // the typing box, the others run.
                for (i, &(usage, _)) in COMMANDS.iter().enumerate() {
                    let row = i as u16;
                    if row >= scroll && row < scroll + visible {
                        let t = Target::Command(usage);
                        if self.hovered(&t) {
                            lines[i] = std::mem::take(&mut lines[i]).style(Style::new().bg(Color::Indexed(237)));
                        }
                        self.hit_area(
                            Rect { x: r.x + 1, y: r.y + 1 + row - scroll, width: r.width.saturating_sub(2), height: 1 },
                            t,
                        );
                    }
                }
                let title =
                    if max > 0 { tr!("Help · ↑↓ scroll · Esc to close") } else { tr!("Help · Esc to close") };
                f.render_widget(Clear, r);
                f.render_widget(
                    Paragraph::new(lines).scroll((scroll, 0)).block(Self::modal_block(title, Color::Cyan)),
                    r,
                );
            }
            Modal::MyCode => {
                // The code takes one row if the window is wide enough (with
                // the borders and a space on each side).
                let width = (area.width as usize).saturating_sub(4).max(16);
                let rows = code_rows(&self.my_code, width).len();
                let height = area.height as usize;
                // With all the blank lines, or (a code's QR in a usual
                // 30-row window) without them.
                let (qr, compact) = if height >= self.qr.len() + 8 + rows {
                    (true, false)
                } else if height >= self.qr.len() + 4 + rows {
                    (true, true)
                } else {
                    (false, false)
                };
                let lines = self.code_lines(qr, compact, width);
                let w = (self.my_code.width() as u16 + 6).max(64);
                let r = centered(area, w, lines.len() as u16 + 2);
                f.render_widget(Clear, r);
                f.render_widget(
                    Paragraph::new(lines).block(Self::modal_block(tr!("Your code · Esc to close"), Color::Yellow)),
                    r,
                );
                // The code copies itself when clicked.
                let first = if compact { 1 } else { 3 };
                self.hit_area(
                    Rect { x: r.x + 1, y: r.y + 1 + first, width: r.width.saturating_sub(2), height: rows as u16 },
                    Target::MyCode,
                );
            }
            Modal::Requests { sel } => {
                let r = centered(area, 90, 0);
                let inner_x = r.x + 1;
                let mut lines = vec![Line::raw("")];
                let mut rows = Vec::new(); // (first line, lines) per request
                for (i, req) in self.requests.iter().enumerate() {
                    let entry = self.request_entry(req, i == *sel, 86);
                    rows.push((lines.len(), entry.len()));
                    lines.extend(entry);
                }
                for (i, g) in self.invites.iter().enumerate() {
                    let entry = self.invite_entry(g, self.requests.len() + i == *sel, 86);
                    rows.push((lines.len(), entry.len()));
                    lines.extend(entry);
                }
                lines.push(Line::raw(""));
                let r = centered(area, 90, lines.len() as u16 + 3);
                let keys_y = r.y + 1 + lines.len() as u16;
                lines.push(self.hint_line(REQUEST_KEYS, Position { x: inner_x, y: keys_y }));
                for (i, (first, n)) in rows.into_iter().enumerate() {
                    let area = Rect {
                        x: inner_x,
                        y: r.y + 1 + first as u16,
                        width: r.width.saturating_sub(2),
                        height: n as u16,
                    };
                    self.hit_area(area, Target::Request(i));
                }
                f.render_widget(Clear, r);
                f.render_widget(Paragraph::new(lines).block(Self::modal_block(self.requests_title(), Color::Cyan)), r);
            }
            Modal::Links { sel } => {
                let width = 100u16.min(area.width);
                let rows = self.link_rows(*sel, width.saturating_sub(2) as usize);
                let r = centered(area, width, rows.len() as u16 + 5);
                let mut lines = vec![Line::raw("")];
                for (i, (line, url)) in rows.into_iter().enumerate() {
                    let y = r.y + 2 + i as u16;
                    self.hit_area(
                        Rect { x: r.x + 1, y, width: r.width.saturating_sub(2), height: 1 },
                        Target::Link(url),
                    );
                    lines.push(line);
                }
                lines.push(Line::raw(""));
                let keys_y = r.y + 1 + lines.len() as u16;
                lines.push(self.hint_line(LINK_KEYS, Position { x: r.x + 1, y: keys_y }));
                f.render_widget(Clear, r);
                f.render_widget(
                    Paragraph::new(lines).block(Self::modal_block(tr!("Links in this chat · copy one"), Color::Cyan)),
                    r,
                );
            }
            Modal::Verify { contact } => self.draw_verify(f, *contact),
            Modal::Settings { sel } => self.draw_list(f, tr!("Settings"), self.settings_lines(*sel), SETTINGS_KEYS),
            Modal::Choose { list, sel } => {
                self.draw_list(f, Self::choose_title(*list), self.choose_lines(*list, *sel), CHOOSE_KEYS)
            }
            Modal::Warning(w) => {
                // Size the box to the (wrapped) text; paragraphs are separated by \n.
                let width = 72u16.min(area.width);
                let inner = usize::from(width.saturating_sub(4)).max(10);
                let style = Style::new().fg(Color::Red).add_modifier(Modifier::BOLD);
                let mut lines = vec![Line::raw("")];
                let mut rows = 1;
                for part in w.split('\n') {
                    rows += part.width().div_ceil(inner).max(1);
                    lines.push(Line::styled(part.to_string(), style));
                }
                lines.push(Line::raw(""));
                lines.push(Line::styled(tr!("[Enter] OK"), Style::new().fg(Color::DarkGray)));
                rows += 2;
                let r = centered(area, width, rows as u16 + 2);
                // A click anywhere on it closes it, like Enter.
                self.hit_area(r, Target::Key(KeyCode::Enter));
                f.render_widget(Clear, r);
                let p = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
                    Self::modal_block(&tr!("{warn} Warning", warn = self.g.warn), Color::Red)
                        .padding(ratatui::widgets::Padding::horizontal(1)),
                );
                f.render_widget(p, r);
            }
            Modal::ConfirmDelete(id) => {
                let (title, question) = self.delete_question(id);
                let r = centered(area, 70, 6);
                f.render_widget(Clear, r);
                f.render_widget(
                    Paragraph::new(vec![Line::raw(""), Line::raw(question)])
                        .wrap(Wrap { trim: false })
                        .block(Self::modal_block(title, Color::Red)),
                    r,
                );
            }
            Modal::ConfirmLeave(id) => {
                let r = centered(area, 70, 6);
                f.render_widget(Clear, r);
                f.render_widget(
                    Paragraph::new(vec![Line::raw(""), Line::raw(self.leave_question(id))])
                        .wrap(Wrap { trim: false })
                        .block(Self::modal_block(tr!("Leave group"), Color::Yellow)),
                    r,
                );
            }
            Modal::Members { group, sel } => {
                let rows = self.member_rows(group, *sel);
                let keys = self.member_keys(group, *sel);
                self.draw_list(f, &tr!("{group} \u{00B7} members", group = self.chat_name(group)), rows, &keys);
            }
            Modal::PickMembers { group, sel, picked } => {
                let rows = self.pick_rows(group, *sel, picked);
                let title = tr!("Invite to {group}", group = self.chat_name(group));
                self.draw_list(f, &title, rows, PICK_KEYS);
            }
        }
    }

    /// What `/code` shows: the contact code in rows of at most `width`
    /// characters (pasted back in, it still works: a code's spaces and line
    /// breaks are ignored), its QR code if `qr`, and how to copy it.
    /// `compact` leaves out the blank lines.
    fn code_lines(&self, qr: bool, compact: bool, width: usize) -> Vec<Line<'static>> {
        let blank = |lines: &mut Vec<Line<'static>>| {
            if !compact {
                lines.push(Line::raw(""));
            }
        };
        let mut lines = Vec::new();
        blank(&mut lines);
        lines.push(Line::raw(tr!(" Your contact code. Share it any way you like:")));
        blank(&mut lines);
        let style = Style::new().fg(Color::Yellow).add_modifier(if self.hovered(&Target::MyCode) {
            Modifier::BOLD | Modifier::UNDERLINED
        } else {
            Modifier::BOLD
        });
        for row in code_rows(&self.my_code, width) {
            lines.push(Line::styled(format!(" {row}"), style));
        }
        blank(&mut lines);
        if qr && !self.qr.is_empty() {
            for q in &self.qr {
                lines.push(Line::from(vec![
                    Span::raw(" "),
                    Span::styled(q.clone(), Style::new().fg(theme::FIXED_WHITE).bg(theme::FIXED_BLACK)),
                ]));
            }
            blank(&mut lines);
        }
        lines.push(Line::styled(
            if self.mouse_on() {
                tr!(" Click the code to copy it, or run `smail code` in another terminal.")
            } else {
                tr!(" Copy it from here, or run `smail code` in another terminal.")
            },
            Style::new().fg(Color::DarkGray),
        ));
        lines
    }

    /// The pending contact requests and invitations, `sel` highlighted, with the keys to use.
    fn request_lines(&self, sel: usize) -> Vec<Line<'static>> {
        let mut lines = Vec::new();
        for (i, r) in self.requests.iter().enumerate() {
            lines.extend(self.request_entry(r, i == sel, 86));
        }
        for (i, g) in self.invites.iter().enumerate() {
            lines.extend(self.invite_entry(g, self.requests.len() + i == sel, 86));
        }
        lines.push(Line::raw(""));
        lines.push(Line::styled(lookup(REQUEST_KEYS), Style::new().fg(Color::DarkGray)));
        lines
    }

    /// The requests dialog's title.
    fn requests_title(&self) -> &'static str {
        match (self.requests.is_empty(), self.invites.is_empty()) {
            (false, true) => tr!("Contact requests"),
            (true, false) => tr!("Group invitations"),
            _ => tr!("Requests and invitations"),
        }
    }

    /// One group invitation: who invites you to what, and what joining means.
    fn invite_entry(&self, g: &Group, selected: bool, width: usize) -> Vec<Line<'static>> {
        let by = self.engine.inviter(g).map(|c| clean(&c.display_name())).unwrap_or_else(|| tr!("Someone").into());
        let style =
            if selected { Style::new().bg(Color::Indexed(237)).add_modifier(Modifier::BOLD) } else { Style::new() };
        let others: Vec<String> = g.invite_names.iter().map(|n| clean(n)).filter(|n| *n != by).collect();
        let with = if others.is_empty() { String::new() } else { tr!(" (with {names})", names = others.join(", ")) };
        let mut lines = vec![Line::styled(
            tr!(" # {by} invites you to {group}{with}", by = by, group = clean(&g.display_name()), with),
            style,
        )];
        for row in text::wrap_rich(&text::Rich::plain(JOIN_NOTE, Style::new().fg(Color::DarkGray)), width - 3) {
            let mut spans = vec![Span::raw("   ")];
            spans.extend(text::spans(&row, None));
            lines.push(Line::from(spans));
        }
        lines
    }

    /// The members list's rows (`sel` highlighted).
    fn member_rows(&self, group: &LocalId, sel: usize) -> Vec<Line<'static>> {
        let highlight = Style::new().bg(Color::Indexed(237)).add_modifier(Modifier::BOLD);
        let members = self.engine.group_members(group).unwrap_or_default();
        members
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let dot = match (m.me, m.invited, m.online) {
                    (true, _, _) => Span::styled("\u{25CF} ", Style::new().fg(Color::Cyan)),
                    (_, true, _) => Span::raw("  "),
                    (_, _, true) => Span::styled("\u{25CF} ", Style::new().fg(Color::Green)),
                    _ => Span::styled("\u{25CB} ", Style::new().fg(Color::DarkGray)),
                };
                let mut spans = vec![Span::raw(" "), dot, Span::raw(clean(&m.name))];
                let mut tag = |t: String, c: Color| spans.push(Span::styled(t, Style::new().fg(c)));
                if m.me {
                    tag(tr!(" (you)").into(), Color::DarkGray);
                }
                if m.verified {
                    tag(tr!(" {tick} verified", tick = self.g.tick), Color::Green);
                }
                if m.admin {
                    tag(tr!(" \u{00B7} manages the group").into(), Color::Cyan);
                }
                if m.invited {
                    tag(tr!(" \u{00B7} invited, hasn't joined yet").into(), Color::DarkGray);
                } else if !m.me && m.contact.is_none() {
                    tag(tr!(" \u{00B7} not your contact").into(), Color::DarkGray);
                }
                let line = Line::from(spans);
                if i == sel { line.style(highlight) } else { line }
            })
            .collect()
    }

    /// The keys that apply in the members list, for whoever is selected.
    fn member_keys(&self, group: &LocalId, sel: usize) -> String {
        let members = self.engine.group_members(group).unwrap_or_default();
        let manage = self.groups.iter().any(|g| &g.id == group && g.admin == self.engine.my_identity());
        let current = members.get(sel.min(members.len().saturating_sub(1)));
        let mut keys = Vec::new();
        if manage {
            keys.push(tr!(" [i] invite"));
            if current.is_some_and(|m| !m.me) {
                keys.push(tr!("[x] remove"));
            }
        }
        if current.is_some_and(|m| !m.me && !m.invited && m.contact.is_none()) {
            keys.push(tr!("[a] add as contact"));
        }
        keys.push(tr!("[\u{2191}\u{2193}] select"));
        keys.push(tr!("[Esc] close"));
        let joined = keys.join("   ");
        if joined.starts_with(' ') { joined } else { format!(" {joined}") }
    }

    /// The invite list's rows: `[x]` for those picked.
    fn pick_rows(&self, group: &LocalId, sel: usize, picked: &[LocalId]) -> Vec<Line<'static>> {
        let highlight = Style::new().bg(Color::Indexed(237)).add_modifier(Modifier::BOLD);
        self.invitable(group)
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let mark = if picked.contains(&c.id) { "[x]" } else { "[ ]" };
                let line = Line::from(vec![
                    Span::styled(format!(" {mark} "), Style::new().fg(Color::Cyan)),
                    self.presence_dot(&c.id),
                    Span::raw(clean(&c.display_name())),
                ]);
                if i == sel { line.style(highlight) } else { line }
            })
            .collect()
    }

    /// A list dialog: `rows` (each one clickable), then the keys.
    fn draw_list(&self, f: &mut Frame, title: &str, rows: Vec<Line<'static>>, keys: &str) {
        let area = f.area();
        let widest = rows.iter().map(Line::width).max().unwrap_or(0) as u16 + 3;
        let width = widest.clamp(76, 110).min(area.width);
        let r = centered(area, width, rows.len() as u16 + 5);
        let mut lines = vec![Line::raw("")];
        let visible = r.height.saturating_sub(5) as usize;
        for (i, row) in rows.into_iter().enumerate().take(visible) {
            self.hit_area(
                Rect { x: r.x + 1, y: r.y + 2 + i as u16, width: r.width.saturating_sub(2), height: 1 },
                Target::Row(i),
            );
            lines.push(row);
        }
        lines.push(Line::raw(""));
        let keys_y = r.y + 1 + lines.len() as u16;
        lines.push(self.hint_line(keys, Position { x: r.x + 1, y: keys_y }));
        f.render_widget(Clear, r);
        f.render_widget(Paragraph::new(lines).block(Self::modal_block(title, Color::Cyan)), r);
    }

    /// What /delete asks: (title, question).
    fn delete_question(&self, id: &LocalId) -> (&'static str, String) {
        match self.groups.iter().find(|g| &g.id == id) {
            Some(g) if matches!(g.state, GroupState::Joined | GroupState::Joining) => {
                (tr!("Delete group"), tr!(" Leave {group} and delete its messages? [y/N]", group = self.chat_name(id)))
            }
            Some(_) => {
                (tr!("Delete group"), tr!(" Delete {group} and its messages? [y/N]", group = self.chat_name(id)))
            }
            None => {
                let name = self.contact_name(id);
                // Unless they removed us first, they're told.
                let told =
                    self.contacts.iter().find(|c| &c.id == id).is_some_and(|c| c.state != ContactState::RemovedUs);
                let q = if told {
                    tr!(" Delete {name} and all messages? They'll be told you removed them. [y/N]", name)
                } else {
                    tr!(" Delete {name} and all messages? [y/N]", name)
                };
                (tr!("Delete contact"), q)
            }
        }
    }

    /// What /leave asks.
    fn leave_question(&self, id: &LocalId) -> String {
        let next = self.groups.iter().find(|g| &g.id == id).and_then(|g| {
            (g.admin == self.engine.my_identity())
                .then(|| g.members.iter().find(|m| m.identity != g.admin))
                .flatten()
                .map(|m| clean(&self.names.get(&m.identity).cloned().unwrap_or_else(|| m.name.clone())))
        });
        match next {
            Some(n) => tr!(" Leave {group}? {n} will manage it after you. [y/N]", group = self.chat_name(id), n),
            None => tr!(" Leave {group}? You'll stop getting its messages. [y/N]", group = self.chat_name(id)),
        }
    }

    /// One contact request: who, and a warning if it could be an impostor,
    /// wrapped to `width` so every row is known.
    fn request_entry(&self, r: &PendingRequest, selected: bool, width: usize) -> Vec<Line<'static>> {
        let name =
            if r.profile.name.is_empty() { format!("smail-{}", r.identity.short()) } else { clean(&r.profile.name) };
        let style =
            if selected { Style::new().bg(Color::Indexed(237)).add_modifier(Modifier::BOLD) } else { Style::new() };
        let mut lines =
            vec![Line::styled(format!(" {}  ({})  {}", name, r.identity.short(), fmt_time(r.received_ms)), style)];
        if let Some(RequestFlag::SameNameAs(cid) | RequestFlag::SameAddressAs(cid)) = r.flag {
            let warning = format!(
                "{} Uses the same {} as your contact {} but a DIFFERENT key. Could be an impostor. \
                 If they really got a new key, press [k] to replace the old one (needs re-verify).",
                self.g.warn,
                if matches!(r.flag, Some(RequestFlag::SameNameAs(_))) { "name" } else { "address" },
                self.contact_name(&cid)
            );
            for row in text::wrap_rich(&text::Rich::plain(&warning, Style::new().fg(Color::Red)), width - 3) {
                let mut spans = vec![Span::raw("   ")];
                spans.extend(text::spans(&row, None));
                lines.push(Line::from(spans));
            }
        }
        lines
    }

    fn draw_verify(&self, f: &mut Frame, contact: LocalId) {
        let name = self.contact_name(&contact);
        let (color, lines) = self.verify_lines(contact);
        let r = centered(f.area(), 76, lines.len() as u16 + 2);
        let title = self.verify_title(contact, tr!(" Verify {name} ", name), Self::modal_title_style(color));
        f.render_widget(Clear, r);
        f.render_widget(Paragraph::new(lines).block(Self::modal_block_titled(title, color)), r);
    }

    /// The live verification with `contact`: what to do now, and its colour.
    fn verify_lines(&self, contact: LocalId) -> (Color, Vec<Line<'static>>) {
        let name = self.contact_name(&contact);
        let view = self.engine.sas_view(&contact);
        let dim = Style::new().fg(Color::DarkGray);
        let (color, lines): (Color, Vec<Line<'static>>) = match view {
            None => (
                Color::Cyan,
                vec![
                    Line::raw(""),
                    self.glimmer(
                        tr!(" Contacting {name}… (both apps must be open)", name),
                        Style::new(),
                        verify_wait(),
                    ),
                ],
            ),
            Some(v) => match v.phase {
                Phase::WaitingAccept | Phase::WaitingKey => (
                    Color::Cyan,
                    vec![
                        Line::raw(""),
                        self.glimmer(tr!(" Connecting to {name}…", name), Style::new(), verify_wait()),
                        Line::styled(tr!(" Both apps must be open at the same time."), dim),
                        Line::raw(""),
                        Line::styled(tr!(" [Esc] cancel"), dim),
                    ],
                ),
                Phase::ShowWords | Phase::Confirmed => {
                    let words = v.words.unwrap_or_default().join("   ");
                    let mut l = vec![
                        Line::raw(""),
                        Line::raw(tr!(" Compare these words with {name}:", name)),
                        Line::raw(""),
                        Line::styled(
                            format!("    {words}"),
                            Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD),
                        ),
                        Line::raw(""),
                        Line::styled(tr!(" Read them aloud on a call or in person, not by text message."), dim),
                        Line::styled(tr!(" They are different every time you verify."), dim),
                        Line::raw(""),
                    ];
                    if v.phase == Phase::ShowWords {
                        l.push(Line::raw(tr!(" [y] they match    [n] they don't match    [Esc] cancel")));
                    } else {
                        l.push(self.glimmer(
                            tr!(" You confirmed. Waiting for {name} to confirm…", name),
                            Style::new().fg(Color::Cyan),
                            verify_wait(),
                        ));
                    }
                    (Color::Yellow, l)
                }
                Phase::Done => (
                    Color::Green,
                    vec![
                        Line::raw(""),
                        {
                            let text = tr!(" {tick} {name} is verified.", tick = self.g.tick, name);
                            let style = Style::new().fg(Color::Green).add_modifier(Modifier::BOLD);
                            match self.fx.progress(fx::Anim::Verified(contact)) {
                                Some(p) => Line::from(fx::glint(&text, p, style, fx::Tint::Green)),
                                None => Line::styled(text, style),
                            }
                        },
                        Line::raw(""),
                        Line::styled(tr!(" [Enter] close"), dim),
                    ],
                ),
                Phase::Cancelled(r) => {
                    let mut l = vec![
                        Line::raw(""),
                        Line::styled(
                            tr!(" {cross} Verification failed: {reason}.", cross = self.g.cross, reason = r.describe()),
                            Style::new().fg(Color::Red).add_modifier(Modifier::BOLD),
                        ),
                    ];
                    if r.is_security_failure() {
                        l.push(Line::raw(""));
                        l.push(Line::styled(
                            tr!(" Someone may be intercepting your connection. Don't trust this contact"),
                            Style::new().fg(Color::Red),
                        ));
                        l.push(Line::styled(tr!(" until you have verified in person."), Style::new().fg(Color::Red)));
                    }
                    l.push(Line::raw(""));
                    l.push(Line::styled(tr!(" [Enter] close"), dim));
                    (Color::Red, l)
                }
            },
        };
        (color, lines)
    }
}

/// Run the chat screen until the user quits (or restarts smail). `/ui`
/// switches between the two screens without stopping.
pub async fn run(engine: Engine, first_run: bool, settings: UiSettings) -> Result<Exit> {
    let (ui_tx, mut ui_rx) = mpsc::unbounded_channel();
    let mut app = App::new(engine, ui_tx, first_run, settings);
    // smail handles NO_COLOR itself (the Mono theme): crossterm's own switch
    // would also wipe bold and reversed text, the typing cursor included.
    crossterm::style::force_color_output(true);
    // Even after a crash, the console gets its own mouse handling (selecting
    // text), its cursor and its normal mode back. Once, however often the
    // screens switch.
    static HOOK: std::sync::Once = std::sync::Once::new();
    HOOK.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            set_mouse(false);
            let _ = ratatui::try_restore();
            let _ = execute!(std::io::stdout(), crossterm::cursor::Show);
            previous(info);
        }));
    });
    loop {
        app.ending = None;
        if app.settings.ui == UiMode::Inline {
            inline::run(&mut app, &mut ui_rx).await?;
        } else {
            run_classic(&mut app, &mut ui_rx).await?;
        }
        match app.ending {
            Some(Ending::Switch(ui)) => {
                app.settings.ui = ui;
                app.refresh_all();
                app.info(tr!("Chat screen: {screen}.", screen = ui.describe()));
            }
            Some(Ending::Restart { tor }) => return Ok(Exit::Restart { open: app.selected, tor }),
            _ => return Ok(Exit::Quit),
        }
    }
}

/// The classic screen, until it ends (`app.ending`).
async fn run_classic(app: &mut App, ui_rx: &mut mpsc::UnboundedReceiver<UiMsg>) -> Result<()> {
    crossterm::terminal::enable_raw_mode()?;
    execute!(std::io::stdout(), crossterm::terminal::EnterAlternateScreen)?;
    let mut terminal = ratatui::Terminal::new(ratatui::backend::CrosstermBackend::new(std::io::stdout()))?;
    TERM_WIDTHS.store(probe_terminal().bits(), Ordering::Relaxed);
    terminal.clear()?;
    let name = clean(&app.engine.display_name());
    app.base_title = if name.is_empty() { "smail".to_string() } else { format!("smail — {name}") };
    let _ = execute!(std::io::stdout(), EnableBracketedPaste, crossterm::event::EnableFocusChange);
    if app.settings.mouse {
        set_mouse(true);
    }
    app.update_title();
    let mut term_events = EventStream::new();
    let mut engine_events = app.engine.subscribe();
    let mut tick = tokio::time::interval(Duration::from_millis(500));

    let result: Result<()> = async {
        let mut redraw = true;
        loop {
            if redraw {
                draw_frame(&mut terminal, |f| app.draw(f), || app.caret.get())?;
            }
            redraw = true;
            let moving = app.animating();
            tokio::select! {
                ev = term_events.next() => match ev {
                    Some(Ok(TermEvent::Key(k))) => app.on_key(k),
                    Some(Ok(TermEvent::Mouse(m))) => redraw = app.on_mouse(m),
                    Some(Ok(TermEvent::FocusGained)) => app.set_focus(true),
                    Some(Ok(TermEvent::FocusLost)) => app.set_focus(false),
                    Some(Ok(TermEvent::Paste(s))) => {
                        if app.modal.is_none() {
                            app.insert_pasted(&s);
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => return Err(e.into()),
                    None => break,
                },
                ev = engine_events.recv() => match ev {
                    Ok(e) => app.on_engine_event(e),
                    Err(RecvError::Lagged(_)) => app.refresh_all(),
                    Err(RecvError::Closed) => break,
                },
                Some(m) = ui_rx.recv() => app.on_ui_msg(m),
                _ = tick.tick() => app.check_network(),
                _ = tokio::time::sleep(fx::FRAME), if moving => app.check_network(),
            }
            if app.ending.is_some() {
                break;
            }
        }
        Ok(())
    }
    .await;

    // The mouse first: the console's mode is restored in the reverse order it
    // was changed.
    set_mouse(false);
    let _ = execute!(std::io::stdout(), DisableBracketedPaste, crossterm::event::DisableFocusChange);
    ratatui::restore();
    let _ = execute!(std::io::stdout(), crossterm::cursor::Show);
    result
}

/// For the screens' tests: you (Alice) manage "Trip" with your contact Bob
/// (verified) and Dave, who isn't your contact; Carol is a contact outside it;
/// Bob invites you to "Party". Trip is open.
#[cfg(test)]
struct GroupFixture {
    engine: Engine,
    trip: LocalId,
    carol: IdentityPub,
}

#[cfg(test)]
fn group_fixture(settings: UiSettings) -> (App, GroupFixture) {
    use std::sync::Arc;

    use crate::identity::Identity;
    use crate::model::{GroupMember, GroupMeta};
    use crate::util::random_bytes;

    let net = crate::transport::memory::MemoryNet::new();
    let id = Arc::new(Identity::generate());
    let store = crate::store::Store::open_in_memory(&crate::keystore::MasterKey::from_bytes(random_bytes())).unwrap();
    store.meta_set("display_name", &"Alice".to_string()).unwrap();
    let person = |name: &str, state, at| {
        let mut c = Contact::new(random_bytes(), Identity::generate().public(), state, at);
        c.their_name = name.into();
        c
    };
    let mut bob = person("Bob", ContactState::Active, 1);
    bob.verified = true;
    let carol = person("Carol", ContactState::Active, 2);
    let dave = person("Dave", ContactState::GroupPeer, 3);
    for c in [&bob, &carol, &dave] {
        store.put_contact(c).unwrap();
    }
    let me = id.public();
    let member = |c: &Contact| GroupMember { identity: c.identity, name: c.their_name.clone() };
    let trip = Group {
        id: random_bytes(),
        gid: random_bytes(),
        name: "Trip".into(),
        admin: me,
        version: 3,
        members: vec![GroupMember { identity: me, name: "Alice".into() }, member(&bob), member(&dave)],
        invited: vec![],
        invite_names: vec![],
        left: vec![],
        past: vec![],
        state: GroupState::Joined,
        autodelete_secs: None,
        added_ms: 10,
        unread: 0,
        muted_until_ms: None,
    };
    let party = Group {
        id: random_bytes(),
        gid: random_bytes(),
        name: "Party".into(),
        admin: bob.identity,
        version: 0,
        members: vec![],
        invited: vec![],
        invite_names: vec!["Bob".into(), "Eve".into()],
        left: vec![],
        past: vec![],
        state: GroupState::Invited { by: bob.id },
        autodelete_secs: None,
        added_ms: 11,
        unread: 0,
        muted_until_ms: None,
    };
    store.put_group(&trip).unwrap();
    store.put_group(&party).unwrap();
    let line = |at: u64, text: &str, outgoing: bool, status: MsgStatus, group: GroupMeta| StoredMessage {
        id: random_bytes(),
        wire_id: random_bytes(),
        contact: trip.id,
        outgoing,
        sent_ms: at,
        local_ms: at,
        text: text.into(),
        status,
        file: None,
        via: None,
        group: Some(group),
    };
    let from = |c: &Contact| GroupMeta { sender: Some(c.identity), ..Default::default() };
    for m in [
        line(1, "You added ~Dave.", false, MsgStatus::Received, GroupMeta { notice: true, ..Default::default() }),
        line(2, "hi from Bob", false, MsgStatus::Received, from(&bob)),
        line(3, "hi from Dave", false, MsgStatus::Received, from(&dave)),
        line(4, "on my way", true, MsgStatus::Queued, GroupMeta { delivered: 1, total: 2, ..Default::default() }),
        line(5, "never went", true, MsgStatus::Delivered, GroupMeta { delivered: 0, total: 2, ..Default::default() }),
    ] {
        store.insert_message(&m).unwrap();
    }
    let (tx, rx) = mpsc::channel(8);
    let t = net.transport(tx);
    let router =
        Arc::new(crate::transport::Router::new(id.clone(), vec![t as Arc<dyn crate::transport::Transport>], None));
    let engine = Engine::start(id, store, router, rx, crate::engine::EngineConfig::fast());
    let (ui_tx, _ui_rx) = mpsc::unbounded_channel();
    let mut app = App::new(engine.clone(), ui_tx, false, settings);
    app.select(trip.id);
    (app, GroupFixture { engine, trip: trip.id, carol: carol.identity })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use crate::engine::EngineConfig;
    use crate::identity::Identity;
    use crate::keystore::MasterKey;
    use crate::store::Store;
    use crate::transport::memory::MemoryNet;
    use crate::transport::{Router, Transport};
    use crate::util::random_bytes;

    /// Render the screen with one contact in `state` who sent a hostile message.
    async fn render(state: ContactState, verified: bool) -> String {
        let net = MemoryNet::new();
        let id = Arc::new(Identity::generate());
        let store = Store::open_in_memory(&MasterKey::from_bytes(random_bytes())).unwrap();
        let mut c = Contact::new(random_bytes(), Identity::generate().public(), state, 1);
        c.their_name = "Mallory\x1b]0;owned\x07".into();
        c.verified = verified;
        store.put_contact(&c).unwrap();
        store
            .insert_message(&StoredMessage {
                id: random_bytes(),
                wire_id: random_bytes(),
                contact: c.id,
                outgoing: false,
                sent_ms: 1,
                local_ms: 1,
                text: "hi\x1b[2J\x1b[31mred\u{202E}txet\u{9b}0m".into(),
                status: MsgStatus::Received,
                file: None,
                via: None,
                group: None,
            })
            .unwrap();
        let (tx, rx) = mpsc::channel(8);
        let t = net.transport(tx);
        let router = Arc::new(Router::new(id.clone(), vec![t as Arc<dyn Transport>], None));
        let engine = Engine::start(id, store, router, rx, EngineConfig::fast());
        let (ui_tx, _ui_rx) = mpsc::unbounded_channel();
        let app = App::new(engine.clone(), ui_tx, false, UiSettings::default());
        let mut term = Terminal::new(TestBackend::new(110, 30)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        engine.shutdown().await;
        term.backend().buffer().content().iter().map(|c| c.symbol()).collect()
    }

    #[tokio::test]
    async fn hostile_text_renders_harmlessly() {
        let screen = render(ContactState::Active, false).await;
        for bad in ['\x1b', '\x07', '\u{9b}', '\u{202E}'] {
            assert!(!screen.contains(bad), "{bad:?} reached the screen");
        }
        assert!(screen.contains("Mallory"));
        assert!(screen.contains("red"));
        assert!(screen.contains("Not verified"));
    }

    #[tokio::test]
    async fn key_change_shows_blocking_banner() {
        let screen = render(ContactState::KeyChanged, true).await;
        assert!(screen.contains("KEY CHANGED"));
        assert!(screen.contains("Sending blocked"));
    }

    #[tokio::test]
    async fn someone_who_removed_you_shows_why_nothing_sends() {
        let screen = render(ContactState::RemovedUs, false).await;
        assert!(screen.contains("removed you as a contact"), "{screen}");
        assert!(screen.contains("They removed you: /add asks again"), "{screen}");
        // The chat is still there.
        assert!(screen.contains("red"));
    }

    #[test]
    fn the_network_shows_as_dots_that_pulse_and_fill() {
        let p = |kind, state| NetPart { kind, state, bridge: false };
        let parts = [
            p(NetKind::Direct, NetState::Ready),
            p(NetKind::Tor, NetState::Working(Some(45))),
            p(NetKind::Onion, NetState::Waiting),
        ];
        let text = |spans: &[Span]| spans.iter().map(|s| s.content.as_ref()).collect::<String>();
        // With effects off nothing moves: a still dot, no shimmer.
        let still = net_spans(&parts, None, |_| None);
        assert_eq!(text(&still), "\u{25CF} direct  \u{2022} Tor 45%  \u{25CB} onion");
        assert_eq!((still[0].style.fg, still[3].style.fg), (Some(Color::Green), Some(Color::Yellow)));
        // Working: · • ● • about 6 times a second, and the label shimmers.
        let dot_at = |t: f32| net_spans(&parts, Some(t), |_| None)[3].content.trim().to_string();
        let steps: Vec<String> = [0.0, 0.2, 0.4, 0.55, 0.7].into_iter().map(dot_at).collect();
        assert_eq!(steps, ["\u{00B7}", "\u{2022}", "\u{25CF}", "\u{2022}", "\u{00B7}"]);
        let moving = net_spans(&parts, Some(0.3), |_| None);
        assert!(moving.len() > still.len(), "the working label shimmers");
        assert_eq!(text(&moving), text(&still));
        // Just ready: ○ fills through • to ●, glowing, then green.
        let filled: Vec<_> = [0.1, 0.3, 0.6, 0.9].into_iter().map(fx::filling).collect();
        assert_eq!(
            filled,
            [
                ("\u{25CB}", Color::LightGreen),
                ("\u{2022}", Color::LightGreen),
                ("\u{25CF}", Color::LightGreen),
                ("\u{25CF}", Color::Green)
            ]
        );
        let filling = net_spans(&parts, None, |k| (k == NetKind::Direct).then_some(fx::filling(0.3)));
        assert_eq!(filling[0].content, "\u{2022} ");
        // Trouble: a red ! and a word; Tor through a bridge says so.
        let blocked = [NetPart { kind: NetKind::Tor, state: NetState::Trouble, bridge: true }, parts[2]];
        let spans = net_spans(&blocked, Some(1.0), |_| None);
        assert_eq!(text(&spans), "! Tor via bridge blocked  \u{25CB} onion");
        assert_eq!(spans[0].style.fg, Some(Color::Red));
    }

    #[test]
    fn files_are_described() {
        let mut f = FileMeta {
            file_id: [0; 16],
            name: "report.pdf".into(),
            size: 3 * 1024 * 1024,
            sha256: [0; 32],
            chunks: 4,
            done: 1,
            state: FileState::Receiving,
        };
        assert_eq!(describe_file(&f), "[file] report.pdf (3.0 MB) · receiving 25%");
        f.state = FileState::Received;
        assert!(describe_file(&f).contains("/save"));
        assert_eq!(human_size(2048), "2 KB");
    }

    #[test]
    fn wrap_respects_width_and_newlines() {
        assert_eq!(wrap("abcdef", 4), vec!["abcd", "ef"]);
        assert_eq!(wrap("ab\ncd", 10), vec!["ab", "cd"]);
        assert_eq!(wrap("世界世界", 4), vec!["世界", "世界"]);
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("off"), Some(None));
        assert_eq!(parse_duration("1d"), Some(Some(86_400)));
        assert_eq!(parse_duration("30d"), Some(Some(30 * 86_400)));
        assert_eq!(parse_duration("2h"), Some(Some(7200)));
        assert_eq!(parse_duration("abc"), None);
        assert_eq!(describe_duration(7 * 86_400), "1w");
    }

    #[test]
    fn qr_renders() {
        let id = crate::identity::Identity::generate();
        let lines = qr_lines(&crate::code::encode(&id.public(), &id.pq_fp()));
        assert!(!lines.is_empty() && lines.len() < 25, "QR should fit a normal terminal: {}", lines.len());
        // The quiet zone (light) must be drawn as blocks so the code isn't inverted
        // on a dark terminal even without colours.
        assert!(lines[0].chars().all(|c| c == '█'), "top quiet zone should be solid: {:?}", lines[0]);
        let mid = &lines[lines.len() / 2];
        assert!(mid.starts_with("████") && mid.ends_with("████"), "side quiet zones should be solid");
    }

    #[test]
    fn characters_the_terminal_cannot_draw_become_placeholders() {
        let none = TermWidths::NONE;
        assert_eq!(display_char('a', none), Some('a'));
        assert_eq!(display_char('\u{e9}', none), Some('\u{e9}'));
        for c in ['\u{1F600}', '\u{2615}', '\u{4E2D}', '\u{1F9C5}'] {
            assert_eq!(display_char(c, none), Some(PLACEHOLDER), "{c}");
            assert_eq!(display_char(c, TermWidths::ALL), Some(c), "{c}");
        }
        // Skin tones, emoji selectors and combining marks have no width of their own.
        for c in ['\u{1F3FD}', '\u{FE0F}', '\u{301}'] {
            assert_eq!(display_char(c, none), None, "{c:?}");
        }
        // A terminal that only gets emoji wrong keeps CJK.
        let no_emoji = TermWidths { emoji: false, ..TermWidths::ALL };
        assert_eq!(display_char('\u{4E2D}', no_emoji), Some('\u{4E2D}'));
        assert_eq!(display_char('\u{1F600}', no_emoji), Some(PLACEHOLDER));
        assert_eq!(TermWidths::from_bits(no_emoji.bits()), no_emoji);
    }

    #[test]
    fn the_input_line_matches_what_the_terminal_draws() {
        let input: Vec<char> = "a\u{1F600}b".chars().collect();
        assert_eq!(input_view(&input, 3, 40, '|', TermWidths::NONE), ("a\u{25A1}b".to_string(), 3));
        assert_eq!(input_view(&input, 3, 40, '|', TermWidths::ALL), ("a\u{1F600}b".to_string(), 4));
        assert_eq!(input_view(&input, 1, 40, '|', TermWidths::ALL).1, 1);
        // Long input scrolls so the cursor stays inside the box.
        let long: Vec<char> = "\u{1F600}".repeat(30).chars().collect();
        let (shown, x) = input_view(&long, 30, 10, '|', TermWidths::ALL);
        assert!(x <= 10 && shown.width() >= x, "cursor at {x}");
    }

    #[tokio::test]
    async fn tor_messages_are_marked_and_switches_shown() {
        let net = MemoryNet::new();
        let id = Arc::new(Identity::generate());
        let store = Store::open_in_memory(&MasterKey::from_bytes(random_bytes())).unwrap();
        let c = Contact::new(random_bytes(), Identity::generate().public(), ContactState::Active, 1);
        store.put_contact(&c).unwrap();
        for (i, (text, via)) in
            [("direct one", "iroh"), ("onion one", TOR_KIND), ("onion two", TOR_KIND)].into_iter().enumerate()
        {
            store
                .insert_message(&StoredMessage {
                    id: random_bytes(),
                    wire_id: random_bytes(),
                    contact: c.id,
                    outgoing: true,
                    sent_ms: i as u64 + 1,
                    local_ms: i as u64 + 1,
                    text: text.into(),
                    status: MsgStatus::Delivered,
                    file: None,
                    via: Some(via.into()),
                    group: None,
                })
                .unwrap();
        }
        let (tx, rx) = mpsc::channel(8);
        let t = net.transport(tx);
        let router = Arc::new(Router::new(id.clone(), vec![t as Arc<dyn Transport>], None));
        let engine = Engine::start(id, store, router, rx, EngineConfig::fast());
        let (ui_tx, _ui_rx) = mpsc::unbounded_channel();
        let app = App::new(engine.clone(), ui_tx, false, UiSettings::default());
        let mut term = Terminal::new(TestBackend::new(110, 30)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        engine.shutdown().await;
        let screen: String = term.backend().buffer().content().iter().map(|c| c.symbol()).collect();
        // One rule where the path changes, none between the two Tor messages.
        assert_eq!(screen.matches("over Tor").count(), 1, "{screen}");
        assert!(screen.contains("\u{1F9C5}"), "onion marks Tor messages where emoji work");
        assert!(screen.contains("direct one") && screen.contains("onion two"));
    }

    type Copied = Arc<std::sync::Mutex<Vec<String>>>;

    /// The classic screen with the mouse on: contacts `names` (verified), the
    /// first one's chat open and holding `texts` from them; what gets copied
    /// is logged instead of reaching the clipboard.
    fn mouse_app(names: &[&str], texts: &[&str]) -> (App, Engine, Copied) {
        let net = MemoryNet::new();
        let id = Arc::new(Identity::generate());
        let store = Store::open_in_memory(&MasterKey::from_bytes(random_bytes())).unwrap();
        let mut ids = Vec::new();
        for (i, n) in names.iter().enumerate() {
            let mut c = Contact::new(random_bytes(), Identity::generate().public(), ContactState::Active, i as u64);
            c.their_name = n.to_string();
            c.verified = true;
            store.put_contact(&c).unwrap();
            ids.push(c.id);
        }
        for (i, t) in texts.iter().enumerate() {
            store
                .insert_message(&StoredMessage {
                    id: random_bytes(),
                    wire_id: random_bytes(),
                    contact: ids[0],
                    outgoing: false,
                    sent_ms: i as u64 + 1,
                    local_ms: i as u64 + 1,
                    text: t.to_string(),
                    status: MsgStatus::Received,
                    file: None,
                    via: None,
                    group: None,
                })
                .unwrap();
        }
        let (tx, rx) = mpsc::channel(8);
        let t = net.transport(tx);
        let router = Arc::new(Router::new(id.clone(), vec![t as Arc<dyn Transport>], None));
        let engine = Engine::start(id, store, router, rx, EngineConfig::fast());
        let (ui_tx, _ui_rx) = mpsc::unbounded_channel();
        let settings = UiSettings { mouse: true, ..Default::default() };
        let mut app = App::new(engine.clone(), ui_tx, false, settings);
        let copied: Copied = Arc::default();
        let log = copied.clone();
        app.copy = Box::new(move |s| {
            log.lock().unwrap().push(s.to_string());
            Ok(())
        });
        app.select(ids[0]);
        (app, engine, copied)
    }

    fn draw(app: &App) -> Terminal<TestBackend> {
        let mut term = Terminal::new(TestBackend::new(110, 30)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        term
    }

    fn screen_text(term: &Terminal<TestBackend>) -> String {
        term.backend().buffer().content().iter().map(|c| c.symbol()).collect()
    }

    /// Where `needle` first shows on screen (rows top to bottom).
    fn find(term: &Terminal<TestBackend>, needle: &str) -> Option<(u16, u16)> {
        let buf = term.backend().buffer();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                let mut s = String::new();
                let mut cx = x;
                while s.len() < needle.len() && cx < buf.area.width {
                    s.push_str(buf[(cx, y)].symbol());
                    cx += 1;
                }
                if s.starts_with(needle) {
                    return Some((x, y));
                }
            }
        }
        None
    }

    fn mouse(app: &mut App, kind: MouseEventKind, (column, row): (u16, u16)) -> bool {
        app.on_mouse(MouseEvent { kind, column, row, modifiers: KeyModifiers::NONE })
    }

    const CLICK: MouseEventKind = MouseEventKind::Down(MouseButton::Left);

    #[tokio::test]
    async fn the_mouse_opens_chats_copies_links_and_scrolls() {
        let (mut app, engine, copied) =
            mouse_app(&["Alice", "Bob"], &["see https://example.org/x for **details**", "second"]);
        let term = draw(&app);
        let screen = screen_text(&term);
        assert!(screen.contains("details") && !screen.contains("**"), "formatting shown, markers hidden");
        // Over the link it lights up; a click copies it (links are never opened).
        let at = find(&term, "https://example.org/x").expect("link shown");
        assert!(mouse(&mut app, MouseEventKind::Moved, (at.0 + 2, at.1)), "hovering redraws");
        assert!(!mouse(&mut app, MouseEventKind::Moved, (at.0 + 3, at.1)), "same link: nothing to redraw");
        mouse(&mut app, CLICK, (at.0 + 3, at.1));
        assert_eq!(*copied.lock().unwrap(), vec!["https://example.org/x"]);
        assert!(app.notice.as_ref().is_some_and(|(s, _, _)| s.contains("example.org")), "{:?}", app.notice);
        // Right-click copies a whole message.
        let msg = find(&term, "second").unwrap();
        mouse(&mut app, MouseEventKind::Down(MouseButton::Right), msg);
        assert_eq!(copied.lock().unwrap().last().map(String::as_str), Some("second"));
        // The wheel scrolls the conversation; over the contacts it switches chat.
        mouse(&mut app, MouseEventKind::ScrollUp, (60, 10));
        assert_eq!(app.scroll, 3);
        // A click on a contact opens their chat.
        let bob = find(&term, "Bob").unwrap();
        assert!(bob.0 < CONTACTS_WIDTH);
        mouse(&mut app, CLICK, bob);
        assert_eq!(app.selected_contact().unwrap().their_name, "Bob");
        engine.shutdown().await;
    }

    /// What `app.paste` finds on the (fake) clipboard from now on.
    fn fake_clipboard(app: &mut App, text: &str) {
        let text = text.to_string();
        app.paste = Box::new(move || Ok(text.clone()));
    }

    fn typed(app: &App) -> String {
        app.input.iter().collect()
    }

    fn notice(app: &App) -> String {
        app.notice.as_ref().map(|(s, _, _)| s.clone()).unwrap_or_default()
    }

    fn ctrl(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }

    #[tokio::test]
    async fn ctrl_v_and_shift_insert_paste_the_clipboard() {
        let (mut app, engine, _) = mouse_app(&["Alice"], &[]);
        // At the cursor; Windows line ends count once, tabs become spaces,
        // other control characters are dropped.
        fake_clipboard(&mut app, "one\r\ntwo\tthree\x07\x1b[2J");
        app.insert_str("[]");
        app.cursor = 1;
        app.on_key(ctrl('v'));
        assert_eq!(typed(&app), "[one\ntwo    three[2J]");
        assert_eq!(app.cursor, typed(&app).chars().count() - 1);
        // Shift+Insert too, and Ctrl+V with a Russian layout (that key types "м").
        app.input.clear();
        app.cursor = 0;
        fake_clipboard(&mut app, "x");
        app.on_key(KeyEvent::new(KeyCode::Insert, KeyModifiers::SHIFT));
        app.on_key(KeyEvent::new(KeyCode::Char('м'), KeyModifiers::CONTROL));
        assert_eq!(typed(&app), "xx");
        // Not while a dialog is open.
        app.modal = Some(Modal::Help);
        app.on_key(ctrl('v'));
        app.modal = None;
        assert_eq!(typed(&app), "xx");
        // An empty clipboard, or one that can't be read, says so.
        fake_clipboard(&mut app, "");
        app.on_key(ctrl('v'));
        assert!(notice(&app).contains("Nothing to paste"), "{}", notice(&app));
        app.paste = Box::new(|| anyhow::bail!("the clipboard can't be opened: busy"));
        app.on_key(ctrl('v'));
        assert!(notice(&app).contains("Couldn't paste") && notice(&app).contains("busy"), "{}", notice(&app));
        assert_eq!(typed(&app), "xx");
        // What doesn't fit in a message is cut off (never in the middle of a letter).
        app.input.clear();
        app.cursor = 0;
        fake_clipboard(&mut app, &"é".repeat(MAX_TEXT_BYTES));
        app.on_key(ctrl('v'));
        assert_eq!(typed(&app).len(), MAX_TEXT_BYTES);
        assert!(notice(&app).contains("cut off"), "{}", notice(&app));
        app.on_key(ctrl('v'));
        assert_eq!(typed(&app).len(), MAX_TEXT_BYTES, "a full box takes no more");
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn altgr_types_its_character_and_never_quits() {
        let (mut app, engine, _) = mouse_app(&["Alice"], &[]);
        // Windows reports AltGr as Ctrl+Alt.
        let altgr = KeyModifiers::CONTROL | KeyModifiers::ALT;
        for c in ['@', '€', '{', 'q', 'c', 'v'] {
            app.on_key(KeyEvent::new(KeyCode::Char(c), altgr));
        }
        assert_eq!(typed(&app), "@€{qcv");
        assert!(app.ending.is_none(), "AltGr+Q (@ on German keyboards) doesn't quit");
        app.on_key(ctrl('q'));
        assert!(matches!(app.ending, Some(Ending::Quit)));
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn right_click_pastes_outside_messages_and_links() {
        let (mut app, engine, copied) = mouse_app(&["Alice"], &["hello there"]);
        fake_clipboard(&mut app, "pasted");
        let right = MouseEventKind::Down(MouseButton::Right);
        let term = draw(&app);
        // On a message it still copies the message.
        let msg = find(&term, "hello there").unwrap();
        mouse(&mut app, right, msg);
        assert_eq!(copied.lock().unwrap().last().map(String::as_str), Some("hello there"));
        assert_eq!(typed(&app), "");
        // Anywhere else (here the typing box) it pastes.
        let area = term.backend().buffer().area;
        let typing_box = (area.width / 2, area.height - 2);
        assert!(mouse(&mut app, right, typing_box));
        assert_eq!(typed(&app), "pasted");
        // Not while a dialog is open.
        app.modal = Some(Modal::Help);
        assert!(!mouse(&mut app, right, typing_box));
        assert_eq!(typed(&app), "pasted");
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn dialogs_react_to_clicks() {
        let (mut app, engine, copied) = mouse_app(&["Alice"], &[]);
        // "/code" under the contact list shows your code; clicking the code copies it.
        let term = draw(&app);
        let at = find(&term, "/code").unwrap();
        assert!(at.0 < CONTACTS_WIDTH, "{at:?}");
        mouse(&mut app, CLICK, at);
        assert!(matches!(app.modal, Some(Modal::MyCode)));
        let term = draw(&app);
        let code = app.my_code.clone();
        let at = find(&term, &code[..20]).unwrap();
        mouse(&mut app, CLICK, at);
        assert_eq!(*copied.lock().unwrap(), vec![code]);
        // A click outside closes it.
        mouse(&mut app, CLICK, (0, 0));
        assert!(app.modal.is_none());
        // /help: a command that needs more typing goes into the typing box.
        app.command("help");
        let term = draw(&app);
        let at = find(&term, "/send <path>").unwrap();
        mouse(&mut app, CLICK, at);
        assert_eq!(app.input.iter().collect::<String>(), "/send ");
        assert!(app.modal.is_none());
        // Without the mouse, nothing reacts.
        app.settings.mouse = false;
        let term = draw(&app);
        let at = find(&term, "/code").unwrap();
        assert!(!mouse(&mut app, CLICK, at));
        assert!(app.modal.is_none());
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn ctrl_o_lists_the_chats_links_and_copies_one() {
        let (mut app, engine, copied) =
            mouse_app(&["Alice"], &["old https://a.example/1", "new www.b.example and https://a.example/1"]);
        app.on_key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL));
        assert!(matches!(app.modal, Some(Modal::Links { sel: 0 })));
        let screen = screen_text(&draw(&app));
        assert!(screen.contains("Links in this chat") && screen.contains("b.example"), "{screen}");
        // Newest first, each once.
        let urls: Vec<String> = app.chat_links().into_iter().map(|(l, _)| l.url).collect();
        assert_eq!(urls, vec!["www.b.example", "https://a.example/1"]);
        app.on_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
        app.on_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(*copied.lock().unwrap(), vec!["https://a.example/1"]);
        assert!(app.modal.is_none());
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn new_messages_fade_in_but_not_where_they_cant_be_redrawn() {
        let (mut app, engine, _) = mouse_app(&["Alice"], &["hello there"]);
        app.fx = fx::Fx::new(true);
        let m = app.messages[0].clone();
        app.fx.start(fx::Anim::Arrived(m.id));
        let fg = |still: bool| -> Vec<Option<Color>> {
            let mut lp = None;
            let lines = app.message_lines(&m, "Alice", 80, &mut lp, still);
            lines[0].spans.iter().filter(|s| s.content.contains("hello")).map(|s| s.style.fg).collect()
        };
        assert!(matches!(fg(false)[..], [Some(Color::Indexed(_))]), "fading in: {:?}", fg(false));
        assert_eq!(fg(true), vec![None], "the scrollback gets the final look");
        engine.shutdown().await;
    }

    /// The text colours across `needle` where it first shows within columns
    /// `cols` (rows top to bottom).
    fn colors_at(term: &Terminal<TestBackend>, needle: &str, cols: std::ops::Range<u16>) -> Vec<Option<Color>> {
        cells_at(term, needle, cols, |c| c.fg)
    }

    /// Like [`colors_at`], for the background colours.
    fn backgrounds_at(term: &Terminal<TestBackend>, needle: &str, cols: std::ops::Range<u16>) -> Vec<Option<Color>> {
        cells_at(term, needle, cols, |c| c.bg)
    }

    fn cells_at(
        term: &Terminal<TestBackend>,
        needle: &str,
        cols: std::ops::Range<u16>,
        pick: impl Fn(&ratatui::buffer::Cell) -> Color,
    ) -> Vec<Option<Color>> {
        let buf = term.backend().buffer();
        let n = needle.chars().count() as u16;
        for y in 0..buf.area.height {
            for x in cols.start..cols.end.min(buf.area.width).saturating_sub(n) {
                let s: String = (x..x + n).map(|cx| buf[(cx, y)].symbol()).collect();
                if s == needle {
                    let mut seen = Vec::new();
                    for cx in x..x + n {
                        let fg = Some(pick(&buf[(cx, y)]));
                        if !seen.contains(&fg) {
                            seen.push(fg);
                        }
                    }
                    return seen;
                }
            }
        }
        panic!("{needle:?} isn't on screen:\n{}", screen_text(term));
    }

    #[tokio::test]
    async fn things_in_progress_glimmer_and_nothing_moves_with_effects_off() {
        for effects in [true, false] {
            let (mut app, engine, _) = mouse_app(&["Alice"], &["hello"]);
            app.fx = fx::Fx::new(effects);
            app.fx.rewind(Duration::from_millis(400));
            let id = app.contacts[0].id;
            // A file on its way glimmers; once it's there, it's still.
            let mut m = app.messages[0].clone();
            m.outgoing = true;
            m.file = Some(FileMeta {
                file_id: [0; 16],
                name: "photo.jpg".into(),
                size: 2048,
                sha256: [0; 32],
                chunks: 4,
                done: 1,
                state: FileState::Sending,
            });
            app.messages = vec![m];
            let n = colors_at(&draw(&app), "[file] photo", 0..110).len();
            assert_eq!(n > 1, effects, "a file on its way: {n} colours");
            app.messages[0].file.as_mut().unwrap().state = FileState::Sent;
            assert_eq!(colors_at(&draw(&app), "[file] photo", 0..110).len(), 1, "sent");
            // A contact request waiting for an answer.
            app.contacts[0].state = ContactState::RequestSent;
            // The banner's text stays black; a golden band passes behind it.
            let term = draw(&app);
            assert_eq!(colors_at(&term, "Request delivered", 0..110), vec![Some(Color::Black)]);
            let n = backgrounds_at(&term, "Request delivered", 0..110).len();
            assert_eq!(n > 1, effects, "request banner: {n} colours");
            assert_eq!(app.animating(), effects);
            // /verify, still reaching them.
            app.contacts[0].state = ContactState::Active;
            app.modal = Some(Modal::Verify { contact: id });
            let term = draw(&app);
            let colors = colors_at(&term, "Contacting Alice", 0..110);
            assert_eq!(colors.len() > 1, effects, "verify: {colors:?}");
            assert!(!colors.contains(&Some(Color::White)), "softly: {colors:?}");
            // Its title too, softly.
            let n = colors_at(&term, "Verify Alice", 0..110).len();
            assert_eq!(n > 1, effects, "verify title: {n} colours");
            assert_eq!(app.animating(), effects);
            engine.shutdown().await;
        }
    }

    #[tokio::test]
    async fn waiting_to_be_added_to_a_group_glimmers() {
        let (mut app, fixture) = group_fixture(UiSettings::default());
        app.fx = fx::Fx::new(true);
        app.fx.rewind(Duration::from_millis(400));
        let gid = app.selected_group().expect("a group is open").id;
        app.groups.iter_mut().filter(|g| g.id == gid).for_each(|g| g.state = GroupState::Joining);
        let bgs = backgrounds_at(&draw(&app), "Waiting for", 0..110);
        assert!(bgs.len() > 1 && bgs.contains(&Some(Color::Indexed(178))), "{bgs:?}");
        assert!(app.animating());
        fixture.engine.shutdown().await;
    }

    #[tokio::test]
    async fn names_sweep_once_when_someone_comes_online_or_is_verified() {
        let (mut app, engine, _) = mouse_app(&["Alice"], &[]);
        app.fx = fx::Fx::new(true);
        let id = app.contacts[0].id;
        let in_list = |app: &App| colors_at(&draw(app), "Alice", 0..CONTACTS_WIDTH);
        assert!(!in_list(&app).contains(&Some(Color::LightGreen)), "{:?}", in_list(&app));
        // Halfway through coming online, a green band is over the name.
        app.fx.start_ago(fx::Anim::Online(id), Duration::from_millis(1000));
        assert!(in_list(&app).contains(&Some(Color::LightGreen)), "{:?}", in_list(&app));

        // The words matched: the next refresh sees it and the name sweeps.
        app.fx = fx::Fx::new(true);
        app.contacts[0].verified = false;
        app.refresh_contacts();
        assert!(app.fx.progress(fx::Anim::Verified(id)).is_some());
        app.fx.start_ago(fx::Anim::Verified(id), Duration::from_millis(750));
        assert!(in_list(&app).contains(&Some(Color::LightGreen)), "{:?}", in_list(&app));
        // Only once: refreshing again doesn't start it over.
        app.fx = fx::Fx::new(true);
        app.refresh_contacts();
        assert!(app.fx.progress(fx::Anim::Verified(id)).is_none());
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn the_cursor_is_a_block_in_the_typing_box() {
        // The columns of the typing box's row drawn reversed (the block).
        fn blocks(term: &Terminal<TestBackend>, y: u16) -> Vec<u16> {
            let buf = term.backend().buffer();
            (CONTACTS_WIDTH..buf.area.width).filter(|&x| buf[(x, y)].modifier.contains(Modifier::REVERSED)).collect()
        }
        let (mut app, engine, _) = mouse_app(&["Alice"], &[]);
        let term = draw(&app);
        let at = app.caret.get().expect("a cursor in the typing box");
        assert_eq!((at.x, at.y), (CONTACTS_WIDTH + 1, 27));
        assert_eq!(blocks(&term, 27), vec![CONTACTS_WIDTH + 1]);
        // It follows the typing, after the text.
        app.insert_str("hi");
        let term = draw(&app);
        assert_eq!(app.caret.get().map(|p| p.x), Some(CONTACTS_WIDTH + 3));
        assert_eq!(blocks(&term, 27), vec![CONTACTS_WIDTH + 3]);
        // Moved back, it covers the letter it's on.
        app.cursor = 1;
        let term = draw(&app);
        assert_eq!(blocks(&term, 27), vec![CONTACTS_WIDTH + 2]);
        assert_eq!(term.backend().buffer()[(CONTACTS_WIDTH + 2, 27)].symbol(), "i");
        app.modal = Some(Modal::MyCode);
        let term = draw(&app);
        assert_eq!(app.caret.get(), None, "hidden behind a dialog");
        assert!(blocks(&term, 27).is_empty());
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn the_code_dialog_shows_the_whole_code_and_its_qr_in_a_usual_window() {
        let (mut app, engine, copied) = mouse_app(&["Alice"], &[]);
        let code = app.my_code.clone();
        assert!(code.len() > 110, "a full code");
        app.modal = Some(Modal::MyCode);
        let at_size = |app: &App, w: u16, h: u16| {
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            term.draw(|f| app.draw(f)).unwrap();
            term
        };
        let qr_shown = |term: &Terminal<TestBackend>| screen_text(term).contains('\u{2580}');
        // A usual window (120 × 30): the code on one row, and the QR code
        // (without the blank lines, to fit).
        let term = at_size(&app, 120, 30);
        assert!(qr_shown(&term), "QR in a 30-row window");
        let at = find(&term, &code).expect("the whole code on one row");
        mouse(&mut app, CLICK, (at.0 + 3, at.1));
        assert_eq!(copied.lock().unwrap().last(), Some(&code), "clicking the code copies it");
        app.modal = Some(Modal::MyCode);
        // Taller: with the blank lines.
        let term = at_size(&app, 120, 40);
        assert!(qr_shown(&term));
        let at = find(&term, &code).expect("code shown");
        let buf = term.backend().buffer();
        let under: String = (at.0..at.0 + code.len() as u16).map(|x| buf[(x, at.1 + 1)].symbol()).collect();
        assert!(under.trim().is_empty(), "a blank line under the code: {under:?}");
        let term30 = at_size(&app, 120, 30);
        let at30 = find(&term30, &code).unwrap();
        let buf = term30.backend().buffer();
        let under: String = (at30.0..at30.0 + code.len() as u16).map(|x| buf[(x, at30.1 + 1)].symbol()).collect();
        assert!(!under.trim().is_empty(), "the QR right under the code in 30 rows");
        // Narrower than the code: it's split over rows, all of them shown and
        // clickable.
        let term = at_size(&app, 80, 30);
        let first = find(&term, &code[..76]).expect("first part of the code");
        let rest = find(&term, &code[76..]).expect("the rest on the next row");
        assert_eq!((rest.0, rest.1), (first.0, first.1 + 1));
        assert!(qr_shown(&term), "the QR still fits");
        copied.lock().unwrap().clear();
        mouse(&mut app, CLICK, (rest.0 + 1, rest.1));
        assert_eq!(copied.lock().unwrap().last(), Some(&code), "the second row copies the whole code");
        // Copied from the console row by row, it still works.
        let whole = crate::code::decode(&code).unwrap();
        let rows = crate::code::decode(&format!("{}\r\n {}", &code[..76], &code[76..])).unwrap();
        assert_eq!(whole, rows);
        app.modal = Some(Modal::MyCode);
        // Too short for the QR: the code still shows.
        let term = at_size(&app, 120, 20);
        assert!(!qr_shown(&term));
        assert!(find(&term, &code).is_some());
        engine.shutdown().await;
    }

    /// The 16 named colours and the console's own: what a theme must not leave behind.
    fn named(c: Color) -> bool {
        !matches!(c, Color::Indexed(_) | Color::Rgb(..))
    }

    #[tokio::test]
    async fn themes_recolour_every_screen_and_classic_nothing() {
        let (mut app, engine, _) = mouse_app(&["Alice"], &["hi **there** `code` https://example.com"]);
        app.contacts[0].state = ContactState::RequestSent;
        let screens = |app: &mut App| {
            let mut out = Vec::new();
            for modal in [None, Some(Modal::Help), Some(Modal::MyCode), Some(Modal::Settings { sel: 0 })] {
                app.modal = modal;
                out.push(draw(app));
            }
            app.modal = None;
            out
        };
        // Classic is the old look: the named colours, the console's own background.
        let classic = screens(&mut app);
        assert!(classic[0].backend().buffer().content.iter().any(|c| c.fg == Color::Cyan));
        for t in theme::THEMES.iter().filter(|t| t.colour && t.name != ThemeName::Classic) {
            app.settings.theme = t.name;
            for term in screens(&mut app) {
                for (i, c) in term.backend().buffer().content.iter().enumerate() {
                    let at = term.backend().buffer().pos_of(i);
                    assert!(!named(c.fg), "{}: text {:?} at {at:?}", t.label, c.fg);
                    if t.name == ThemeName::Light {
                        assert!(!named(c.bg), "Light: background {:?} at {at:?}", c.bg);
                    } else {
                        assert!(!named(c.bg) || c.bg == Color::Reset, "{}: background {:?} at {at:?}", t.label, c.bg);
                    }
                }
            }
        }
        // Mono: no colours at all; what stood out by its colour is reversed.
        app.settings.theme = ThemeName::Mono;
        for term in screens(&mut app) {
            assert!(term.backend().buffer().content.iter().all(|c| c.fg == Color::Reset && c.bg == Color::Reset));
        }
        // NO_COLOR means Mono whatever the theme.
        app.settings.theme = ThemeName::Pink;
        app.settings.no_color = true;
        assert_eq!(app.theme().name, ThemeName::Mono);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn the_theme_and_other_settings_change_at_once_and_are_saved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let (mut app, engine, _) = mouse_app(&["Alice"], &[]);
        app.settings.config_path = Some(path.clone());
        app.settings.effects = true;
        app.fx = fx::Fx::new(true);
        let saved = || Config::load(&path).unwrap();
        app.command("theme pink");
        assert_eq!(app.settings.theme, ThemeName::Pink);
        app.command("theme High Contrast");
        assert_eq!((app.settings.theme, saved().theme), (ThemeName::Contrast, Some(ThemeName::Contrast)));
        app.command("theme beige");
        assert!(app.notice.as_ref().is_some_and(|(t, k, _)| *k == NoticeKind::Error && t.contains("/theme")));
        // Mono keeps everything still; back in colour, the effects return.
        app.command("theme mono");
        assert!(!app.fx.enabled && !app.animating());
        app.command("theme classic");
        assert!(app.fx.enabled);

        // /settings: the arrows change the theme at once.
        let key = |app: &mut App, code| app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
        app.command("settings");
        key(&mut app, KeyCode::Down);
        key(&mut app, KeyCode::Right);
        assert_eq!(app.settings.theme, ThemeName::Calm);
        key(&mut app, KeyCode::Left);
        key(&mut app, KeyCode::Left);
        assert_eq!((app.settings.theme, saved().theme), (ThemeName::Pink, Some(ThemeName::Pink)));
        // Effects, the next row.
        key(&mut app, KeyCode::Down);
        key(&mut app, KeyCode::Enter);
        assert!(!app.settings.effects && saved().effects == Some(false));
        // Up from the top goes round to Tor, which applies after a restart.
        key(&mut app, KeyCode::Up);
        key(&mut app, KeyCode::Up);
        key(&mut app, KeyCode::Up);
        assert!(matches!(app.modal, Some(Modal::Settings { sel: 8 })));
        key(&mut app, KeyCode::Right);
        assert_eq!(saved().tor, Some(TorMode::On));
        assert_eq!(app.settings.tor, TorMode::Off, "the running mode stays");
        let s = screen_text(&draw(&app));
        assert!(s.contains("Settings") && s.contains("Pink") && s.contains("applies after a restart"), "{s}");
        key(&mut app, KeyCode::Esc);
        assert!(app.modal.is_none());
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn restart_screen_and_tor_switches_end_the_screen_the_right_way() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let (mut app, engine, _) = mouse_app(&["Alice"], &[]);
        app.settings.config_path = Some(path.clone());
        app.settings.tor = TorMode::Only;
        // /restart keeps the Tor mode it runs in (it may come from --tor).
        app.command("restart");
        assert_eq!(app.ending, Some(Ending::Restart { tor: Some(TorMode::Only) }));
        app.ending = None;
        // /ui: the other screen at once (and saved); the same one: nothing.
        app.command("ui classic");
        assert_eq!(app.ending, None);
        app.command("ui inline");
        assert_eq!(app.ending, Some(Ending::Switch(UiMode::Inline)));
        assert_eq!(Config::load(&path).unwrap().ui, Some(UiMode::Inline));
        app.ending = None;
        // /tor: saved, then a fresh start in the new mode...
        app.command("tor off");
        assert_eq!(app.ending, Some(Ending::Restart { tor: None }));
        assert_eq!(Config::load(&path).unwrap().tor, Some(TorMode::Off));
        app.ending = None;
        // ...which a later /restart keeps, too.
        app.command("restart");
        assert_eq!(app.ending, Some(Ending::Restart { tor: None }));
        app.ending = None;
        // A profile with a passphrase would ask for it: /restart is up to you.
        app.settings.asks_passphrase = true;
        app.command("tor on");
        assert_eq!(app.ending, None);
        assert!(app.notice.as_ref().is_some_and(|(t, _, _)| t.contains("/restart")), "{:?}", app.notice);

        // A newer smail.exe where this one started: the status bar says so.
        let exe = dir.path().join("smail.exe");
        std::fs::write(&exe, b"old").unwrap();
        let written = std::fs::metadata(&exe).unwrap().modified().unwrap();
        app.settings.exe = Some((exe.clone(), written));
        app.check_exe();
        assert!(!app.newer_exe);
        app.settings.exe = Some((exe, written - Duration::from_secs(60)));
        app.exe_checked = None;
        app.check_exe();
        assert!(app.newer_exe);
        app.notice = None;
        assert!(screen_text(&draw(&app)).contains("A new smail is ready"));
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn chats_can_be_muted_and_quiet_hours_set() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let (mut app, engine, _) = mouse_app(&["Alice"], &[]);
        app.settings.config_path = Some(path.clone());
        let alice = app.contacts[0].id;
        app.select(alice);
        let title = |app: &App| screen_text(&draw(app));

        app.command("mute 1h");
        let until = engine.contact(&alice).unwrap().unwrap().muted_until_ms.unwrap();
        assert!(until > crate::util::now_ms() + 3_500_000 && until < crate::util::now_ms() + 3_700_000);
        assert!(app.muted_until(&alice).is_some());
        assert!(title(&app).contains("muted until"), "{}", title(&app));
        app.command("mute");
        assert_eq!(engine.contact(&alice).unwrap().unwrap().muted_until_ms, Some(u64::MAX));
        let s = title(&app);
        assert!(s.contains("muted") && !s.contains("muted until"), "{s}");
        app.command("unmute");
        assert!(app.muted_until(&alice).is_none() && !title(&app).contains("muted"));
        app.command("mute soon");
        assert!(app.notice.as_ref().is_some_and(|(t, k, _)| *k == NoticeKind::Error && t.contains("/mute")));
        // A mute that ran out is over.
        engine.set_muted(&alice, Some(1)).unwrap();
        app.refresh_contacts();
        assert!(app.muted_until(&alice).is_none());

        // Quiet hours: saved, shown in /settings, and turned off again.
        app.command("quiet 22:00-07:00");
        let q = QuietHours::parse("22:00-07:00");
        assert_eq!((app.settings.quiet, Config::load(&path).unwrap().quiet), (q, q));
        app.command("settings");
        assert!(title(&app).contains("Quiet hours") && title(&app).contains("22:00-07:00"));
        app.modal = None;
        app.command("quiet off");
        assert_eq!((app.settings.quiet, Config::load(&path).unwrap().quiet), (None, None));
        app.command("quiet 25-99");
        assert!(app.notice.as_ref().is_some_and(|(_, k, _)| *k == NoticeKind::Error));
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn theme_and_language_on_their_own_open_a_list_to_pick_from() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let (mut app, engine, _) = mouse_app(&["Alice"], &[]);
        app.settings.config_path = Some(path.clone());
        let saved = || Config::load(&path).ok().and_then(|c| c.theme);
        let key = |app: &mut App, code| app.on_key(KeyEvent::new(code, KeyModifiers::NONE));

        // Each theme shows as you move to it, but isn't saved; Esc puts yours back.
        app.command("theme");
        assert!(matches!(app.modal, Some(Modal::Choose { sel: 0, .. })));
        let s = screen_text(&draw(&app));
        assert!(s.contains("Theme") && s.contains("Pink") && s.contains("blues and teals"), "{s}");
        key(&mut app, KeyCode::Down);
        assert_eq!((app.settings.theme, saved()), (ThemeName::Calm, None));
        key(&mut app, KeyCode::Esc);
        assert_eq!((app.settings.theme, app.modal.is_none()), (ThemeName::Classic, true));
        // Enter picks it and remembers it; up from the top goes round.
        app.command("theme");
        key(&mut app, KeyCode::Up);
        let last = theme::THEMES.last().unwrap().name;
        assert_eq!(app.settings.theme, last);
        key(&mut app, KeyCode::Enter);
        assert_eq!((app.settings.theme, saved(), app.modal.is_none()), (last, Some(last), true));
        // A click on a row picks that one.
        app.command("theme");
        draw(&app);
        app.click(Some(Target::Row(1)));
        assert_eq!((app.settings.theme, saved()), (ThemeName::Calm, Some(ThemeName::Calm)));

        // Languages, each in its own name (one still to come would be listed
        // but skipped).
        app.command("language");
        let s = screen_text(&draw(&app));
        for name in ["English", "Eesti", "Suomi", "Polski", "Deutsch"] {
            assert!(s.contains(name), "{name}: {s}");
        }
        key(&mut app, KeyCode::Down);
        key(&mut app, KeyCode::Down);
        assert!(matches!(app.modal, Some(Modal::Choose { sel: 2, .. })));
        for _ in 0..3 {
            key(&mut app, KeyCode::Up);
        }
        let bottom = Language::ALL.len() - 1;
        assert!(matches!(app.modal, Some(Modal::Choose { sel, .. }) if sel == bottom), "round from the top");
        assert_eq!(app.settings.language, Language::EN, "nothing changes before Enter");
        // Down goes round to the top, then on to Estonian.
        let et = Language::from_code("et").unwrap();
        for _ in 0..=Language::ALL.iter().position(|l| *l == et).unwrap() {
            key(&mut app, KeyCode::Down);
        }
        key(&mut app, KeyCode::Enter);
        assert_eq!(app.settings.language, et);
        assert!(screen_text(&draw(&app)).contains("Kontaktid"));
        // With a name, they still switch at once.
        app.command("language en");
        app.command("theme ocean");
        assert_eq!((app.settings.language, app.settings.theme), (Language::EN, ThemeName::Ocean));
        crate::i18n::set_for_this_thread(None);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn smail_speaks_estonian_when_asked() {
        let dir = tempfile::tempdir().unwrap();
        let (mut app, engine, _) = mouse_app(&["Alice"], &[]);
        app.settings.config_path = Some(dir.path().join("config.toml"));
        app.command("language et");
        assert_eq!(app.settings.language, Language::from_code("et").unwrap());
        assert!(app.notice.as_ref().is_some_and(|(t, _, _)| t == "Keel: Eesti."), "{:?}", app.notice);
        assert_eq!(
            Config::load(&dir.path().join("config.toml")).unwrap().language,
            Some(Language::from_code("et").unwrap())
        );
        app.command("settings");
        let s = screen_text(&draw(&app));
        assert!(
            s.contains("Seaded") && s.contains("Keel") && s.contains("Teema") && s.contains("tõlke mustand"),
            "{s}"
        );
        // A dialog's keys work with a Russian layout: ф is the a key.
        app.modal = Some(Modal::Help);
        app.on_key(KeyEvent::new(KeyCode::Char('й'), KeyModifiers::NONE));
        assert!(app.modal.is_none(), "й is the q key, which closes help");
        // The history follows the language; numbers too.
        assert_eq!(crate::i18n::stored(&notice!("{who} joined.", who = "Bob")), "Bob liitus.");
        assert_eq!(tr_n!(2, "{n} contact request", "{n} contact requests"), "2 kontaktitaotlust");
        assert_eq!(describe_duration(7 * 86_400), "1 näd");
        app.command("language en");
        assert_eq!(crate::i18n::current(), Language::EN);
        assert!(screen_text(&draw(&app)).contains("Contacts"));
        crate::i18n::set_for_this_thread(None);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn look_alike_links_are_called_out() {
        let (mut app, engine, copied) = mouse_app(&["Alice"], &[]);
        app.copy_link("https://\u{0440}\u{0430}ypal.com/login");
        assert_eq!(copied.lock().unwrap().len(), 1);
        let (text, kind, _) = app.notice.clone().unwrap();
        assert!(kind == NoticeKind::Error && text.contains("look-alike") && text.contains("xn--"), "{text}");
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn groups_are_listed_and_show_who_wrote_what() {
        let (app, fx) = group_fixture(UiSettings::default());
        let screen = screen_text(&draw(&app));
        assert!(screen.contains("# Trip") && screen.contains("3 members"), "{screen}");
        // Senders by name; someone who isn't your contact with a ~.
        assert!(screen.contains("Bob:") && screen.contains("~Dave:"), "{screen}");
        assert!(screen.contains("You added ~Dave."), "lines about the group show: {screen}");
        assert!(screen.contains(&format!("{} 1/2", app.g.tick)), "partly delivered: {screen}");
        assert!(screen.contains("never went not sent"), "cancelled when we left: {screen}");
        assert!(!screen.contains("for commands"), "the typing box stays empty: {screen}");
        // Dave isn't in the contact list; the invitation counts as a request.
        assert_eq!(app.contacts.iter().map(|c| c.their_name.as_str()).collect::<Vec<_>>(), ["Bob", "Carol"]);
        assert!(screen.contains("1 request"), "{screen}");
        assert_eq!(app.chat_ids().len(), 3, "Bob, Carol and Trip (Party isn't joined)");
        fx.engine.shutdown().await;
    }

    #[tokio::test]
    async fn invitations_members_and_picking_people() {
        let (mut app, fx) = group_fixture(UiSettings { mouse: true, ..Default::default() });
        app.command("requests");
        let screen = screen_text(&draw(&app));
        assert!(screen.contains("Bob invites you to Party (with Eve)"), "{screen}");
        assert!(screen.contains("Joining lets the members reach you"), "{screen}");
        app.on_modal_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));

        app.command("members");
        let screen = screen_text(&draw(&app));
        assert!(screen.contains("(you)") && screen.contains("manages the group"), "{screen}");
        assert!(screen.contains("not your contact") && screen.contains("verified"), "{screen}");
        // Dave (third) can be asked to be a contact.
        for _ in 0..2 {
            app.on_modal_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
        }
        let screen = screen_text(&draw(&app));
        assert!(screen.contains("[a] add as contact") && screen.contains("[x] remove"), "{screen}");
        app.on_modal_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
        assert!(app.contacts.iter().any(|c| c.their_name == "Dave" && c.state == ContactState::RequestSent));
        app.on_modal_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(app.modal.is_none());

        // Inviting: only Carol can be picked (Bob is in it); a click picks her.
        app.command("invite");
        let term = draw(&app);
        let screen = screen_text(&term);
        assert!(
            screen.contains("[ ] ") && screen.contains("Carol") && !screen.contains("[ ] \u{25CB} Bob"),
            "{screen}"
        );
        let at = find(&term, "[ ]").unwrap();
        mouse(&mut app, CLICK, at);
        assert!(matches!(&app.modal, Some(Modal::PickMembers { picked, .. }) if picked.len() == 1));
        assert!(screen_text(&draw(&app)).contains("[x]"));
        app.on_modal_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        let trip = fx.engine.group(&fx.trip).unwrap().unwrap();
        assert_eq!(trip.invited, vec![fx.carol]);
        assert!(app.notice.as_ref().is_some_and(|(s, _, _)| s.starts_with("Invited 1 person")), "{:?}", app.notice);
        fx.engine.shutdown().await;
    }

    #[tokio::test]
    async fn contact_commands_explain_themselves_in_a_group() {
        let (mut app, fx) = group_fixture(UiSettings::default());
        app.command("verify");
        assert!(app.notice.as_ref().is_some_and(|(s, _, _)| s.contains("one contact")), "{:?}", app.notice);
        app.command("leave");
        let screen = screen_text(&draw(&app));
        assert!(screen.contains("Bob will manage it after you"), "{screen}");
        app.on_modal_key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
        let screen = screen_text(&draw(&app));
        assert!(screen.contains("You left this group") && screen.contains("Not in this group"), "{screen}");
        fx.engine.shutdown().await;
    }
}
