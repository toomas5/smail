//! Optional settings in `<data dir>/config.toml`. Nothing here is needed for
//! normal use.
//!
//! ```toml
//! # Tor: "off" (default), "on" (also reachable over Tor, needed to talk to
//! # contacts in private mode) or "only" (private mode: Tor only, hides your IP).
//! tor = "only"
//! # Use your own iroh relay instead of the public n0 relays.
//! relay_url = "https://relay.example.com"
//! # Where identity -> address announcements are published (pkarr relay).
//! pkarr_relay_url = "https://dns.example.com/pkarr"
//! # Enter Tor through bridges, so your network can't see you use Tor
//! # (get lines from https://bridges.torproject.org). /bridge edits these.
//! bridges = ["obfs4 192.0.2.55:443 <FINGERPRINT> cert=... iat-mode=0"]
//! # Program for disguised (obfs4, webtunnel) bridges; plain bridges need none.
//! bridge_helper = "C:/Tools/lyrebird.exe"
//! # New-message alerts while smail isn't in front: off | flash | on | preview.
//! notify = "flash"
//! # Set by /startup on: smail starts (minimised) when you log in.
//! autostart = true
//! # Chat screen: "classic" (full screen, contact list) or "inline" (messages
//! # printed into the terminal's own scrollback). /ui changes it.
//! ui = "inline"
//! # Animations (shimmer, fades). /effects changes it. Off with NO_COLOR too.
//! effects = false
//! # Clicking in the classic screen (contacts, links, files). Off by default,
//! # so the terminal's own select, copy and paste work. /mouse changes it.
//! mouse = true
//! # Colours: classic, calm, contrast, light, mono, ocean, ember or pink.
//! # /theme or /settings changes it. NO_COLOR means mono.
//! theme = "calm"
//! # Language: en (default) or the code of a file in lang/. /language changes it.
//! language = "et"
//! ```

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub use crate::i18n::Language;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum TorMode {
    /// Direct peer-to-peer connections only.
    #[default]
    Off,
    /// Direct connections, and also reachable over Tor.
    On,
    /// Private mode: Tor only. Contacts and relays never see your IP address.
    Only,
}

/// Colour theme (/theme).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum ThemeName {
    /// The console's own colours.
    #[default]
    Classic,
    /// Soft, muted colours.
    Calm,
    /// Bright colours, hints in white.
    Contrast,
    /// Dark text on white.
    Light,
    /// No colours; nothing moves.
    Mono,
    /// Blues and teals.
    Ocean,
    /// Warm oranges and ambers.
    Ember,
    /// Pinks, with mint and peach.
    Pink,
}

impl ThemeName {
    /// As /theme and config.toml write it.
    pub fn id(self) -> &'static str {
        match self {
            ThemeName::Classic => "classic",
            ThemeName::Calm => "calm",
            ThemeName::Contrast => "contrast",
            ThemeName::Light => "light",
            ThemeName::Mono => "mono",
            ThemeName::Ocean => "ocean",
            ThemeName::Ember => "ember",
            ThemeName::Pink => "pink",
        }
    }
}

/// Which chat screen to use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum UiMode {
    /// Full screen: contact list on the left, chat on the right.
    #[default]
    Classic,
    /// Messages are printed into the terminal's own scrollback; only the input
    /// box and status line at the bottom are redrawn. Ctrl+K switches chats.
    Inline,
}

impl UiMode {
    pub fn describe(self) -> &'static str {
        match self {
            UiMode::Classic => tr!("classic (full screen with a contact list)"),
            UiMode::Inline => tr!("inline (messages in the terminal's scrollback, Ctrl+K switches chats)"),
        }
    }
}

/// A setting that's simply on or off (for command-line flags).
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Toggle {
    On,
    Off,
}

impl Toggle {
    pub fn on(self) -> bool {
        self == Toggle::On
    }
}

/// What to do when a message arrives while smail isn't the window in front.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum NotifyMode {
    /// Nothing.
    Off,
    /// Flash the taskbar button and show the unread count in the window title.
    #[default]
    Flash,
    /// Also show a system notification with the sender's name.
    On,
    /// Also show the message text in the notification.
    Preview,
}

impl NotifyMode {
    pub fn describe(self) -> &'static str {
        match self {
            NotifyMode::Off => tr!("off"),
            NotifyMode::Flash => tr!("flash (taskbar button and window title)"),
            NotifyMode::On => tr!("on (flash, plus a notification with the sender's name)"),
            NotifyMode::Preview => tr!("preview (flash, plus a notification with the message text)"),
        }
    }

    pub fn toasts(self) -> bool {
        matches!(self, NotifyMode::On | NotifyMode::Preview)
    }
}

impl TorMode {
    pub fn uses_tor(self) -> bool {
        self != TorMode::Off
    }
    pub fn uses_direct(self) -> bool {
        self != TorMode::Only
    }
    pub fn describe(self) -> &'static str {
        match self {
            TorMode::Off => tr!("off (direct connections)"),
            TorMode::On => tr!("on (direct + Tor)"),
            TorMode::Only => tr!("only (private mode: Tor only)"),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tor: Option<TorMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkarr_relay_url: Option<String>,
    /// Tor bridge lines; Tor connects only through these when any are set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bridges: Vec<String>,
    /// Pluggable-transport program for disguised bridges (e.g. lyrebird).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bridge_helper: Option<PathBuf>,
    /// New-message alerts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notify: Option<NotifyMode>,
    /// This profile is started when you log in (`/startup on`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub autostart: bool,
    /// Chat screen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ui: Option<UiMode>,
    /// Animations (default on).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effects: Option<bool>,
    /// Clicking in the classic screen (default off).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mouse: Option<bool>,
    /// Colour theme (default classic).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub theme: Option<ThemeName>,
    /// Language (default English). A code smail doesn't know reads as English
    /// instead of making the whole file invalid.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "known_language")]
    pub language: Option<Language>,
    /// No alerts in these hours, e.g. `"22:00-07:00"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quiet: Option<QuietHours>,
}

/// A `language` value: the language it names, or `None` for one smail doesn't have.
fn known_language<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<Language>, D::Error> {
    Ok(Language::from_code(&String::deserialize(d)?))
}

/// Hours without alerts, as minutes after midnight; `to` may be the next day.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct QuietHours {
    pub from: u16,
    pub to: u16,
}

impl QuietHours {
    /// The choices /settings goes through (besides off).
    pub const PRESETS: [QuietHours; 3] = [
        QuietHours { from: 22 * 60, to: 7 * 60 },
        QuietHours { from: 23 * 60, to: 8 * 60 },
        QuietHours { from: 0, to: 8 * 60 },
    ];

    /// `"22:00-07:00"` (also `22-7`, `22.00–07.00`).
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.replace(['\u{2013}', '\u{2014}'], "-");
        let (a, b) = s.split_once('-')?;
        let time = |t: &str| -> Option<u16> {
            let t = t.trim();
            let (h, m) = t.split_once([':', '.']).unwrap_or((t, "0"));
            let (h, m): (u16, u16) = (h.parse().ok()?, m.parse().ok()?);
            (h < 24 && m < 60).then_some(h * 60 + m)
        };
        let (from, to) = (time(a)?, time(b)?);
        (from != to).then_some(Self { from, to })
    }

    /// Whether `minute` (after midnight) is in these hours.
    pub fn contains(self, minute: u16) -> bool {
        if self.from < self.to {
            (self.from..self.to).contains(&minute)
        } else {
            minute >= self.from || minute < self.to
        }
    }
}

impl std::fmt::Display for QuietHours {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:02}:{:02}-{:02}:{:02}", self.from / 60, self.from % 60, self.to / 60, self.to % 60)
    }
}

impl TryFrom<String> for QuietHours {
    type Error = String;
    fn try_from(s: String) -> std::result::Result<Self, String> {
        Self::parse(&s).ok_or_else(|| format!("quiet hours look like \"22:00-07:00\", not {s:?}"))
    }
}

impl From<QuietHours> for String {
    fn from(q: QuietHours) -> String {
        q.to_string()
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(s) => toml::from_str(&s).with_context(|| format!("invalid {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let s = toml::to_string(self).context("encoding settings")?;
        std::fs::write(path, s).with_context(|| format!("writing {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_hours_read_and_wrap_over_midnight() {
        let q = QuietHours::parse("22:00-07:00").unwrap();
        assert_eq!((q.from, q.to), (22 * 60, 7 * 60));
        assert_eq!(QuietHours::parse("22-7"), Some(q));
        assert_eq!(QuietHours::parse(" 22.00 \u{2013} 07.00 "), Some(q));
        assert!(q.contains(23 * 60) && q.contains(0) && q.contains(6 * 60 + 59));
        assert!(!q.contains(7 * 60) && !q.contains(12 * 60) && !q.contains(21 * 60 + 59));
        let day = QuietHours::parse("09:30-17:00").unwrap();
        assert!(day.contains(10 * 60) && !day.contains(17 * 60) && !day.contains(9 * 60));
        for bad in ["", "22:00", "25:00-07:00", "22:61-07:00", "7-7", "late-early"] {
            assert_eq!(QuietHours::parse(bad), None, "{bad}");
        }
        assert_eq!(q.to_string(), "22:00-07:00");
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.toml");
        Config { quiet: Some(q), ..Default::default() }.save(&p).unwrap();
        assert!(std::fs::read_to_string(&p).unwrap().contains("quiet = \"22:00-07:00\""));
        assert_eq!(Config::load(&p).unwrap().quiet, Some(q));
    }

    #[test]
    fn roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.toml");
        assert!(Config::load(&p).unwrap().tor.is_none());
        let c = Config { tor: Some(TorMode::Only), ..Default::default() };
        c.save(&p).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap().trim(), r#"tor = "only""#);
        assert_eq!(Config::load(&p).unwrap().tor, Some(TorMode::Only));

        let c = Config {
            bridges: vec!["198.51.100.25:443 7DD62766BF2052432051D7B7E08A22F7E34A4543".into()],
            bridge_helper: Some(PathBuf::from("lyrebird.exe")),
            ..c
        };
        c.save(&p).unwrap();
        let back = Config::load(&p).unwrap();
        assert_eq!(back.bridges, c.bridges);
        assert_eq!(back.bridge_helper, c.bridge_helper);

        let c = Config { notify: Some(NotifyMode::Preview), autostart: true, ..c };
        c.save(&p).unwrap();
        let back = Config::load(&p).unwrap();
        assert_eq!(back.notify, Some(NotifyMode::Preview));
        assert!(back.autostart);

        let c = Config { effects: Some(false), mouse: Some(true), theme: Some(ThemeName::Contrast), ..c };
        c.save(&p).unwrap();
        let back = Config::load(&p).unwrap();
        assert_eq!((back.effects, back.mouse, back.theme), (Some(false), Some(true), Some(ThemeName::Contrast)));
        assert!(std::fs::read_to_string(&p).unwrap().contains("theme = \"contrast\""));

        let et = Language::from_code("et").unwrap();
        let c = Config { language: Some(et), ..c };
        c.save(&p).unwrap();
        assert_eq!(Config::load(&p).unwrap().language, Some(et));
        std::fs::write(&p, "language = \"xx\"\n").unwrap();
        assert_eq!(Config::load(&p).unwrap().language, None);
    }
}
