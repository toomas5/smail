//! Effects: a band of light sweeping across the text of work in progress
//! (sending, files on their way, Tor starting, waiting for someone), a single glint when
//! someone comes online or is verified, messages fading in, ticks flashing on
//! delivery, presence dots flashing, notices fading out.
//!
//! Only colour and motion: no symbol here needs more than the classic Windows
//! console's fonts. With effects off (`/effects off`, or `NO_COLOR` set)
//! nothing moves.
//!
//! Everything that depends on time takes it as an argument, so it can be
//! tested; [`Fx`] keeps when each animation started.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use ratatui::style::{Color, Style};
use ratatui::text::Span;
use unicode_width::UnicodeWidthChar;

use crate::model::LocalId;
use crate::transport::NetKind;

/// Time between frames while something moves (about 16 a second). When nothing
/// moves, the screen is only redrawn when something changes.
pub(super) const FRAME: Duration = Duration::from_millis(60);

/// How long a notice takes to fade out, at the end of its time in the status bar.
pub(super) const NOTICE_FADE: Duration = Duration::from_millis(1200);

/// Something animating.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Anim {
    /// A message that just arrived fades in.
    Arrived(LocalId),
    /// A tick that just turned up (delivered) flashes.
    Delivered(LocalId),
    /// The "now over Tor" rule before this message sweeps in from the middle.
    Rule(LocalId),
    /// A contact's dot (and name) when they come online / go offline.
    Online(LocalId),
    Offline(LocalId),
    /// A contact's name and mark when the words matched in /verify.
    Verified(LocalId),
    /// A contact's unread count when a message arrives in a chat that isn't open.
    Badge(LocalId),
    /// The inline screen's input box when a message arrives in the open chat.
    Border,
    /// A part of the network that just got ready: its ○ fills into ●.
    NetReady(NetKind),
}

impl Anim {
    fn duration(self) -> Duration {
        Duration::from_millis(match self {
            Anim::NetReady(_) => 900,
            Anim::Arrived(_) => 600,
            Anim::Delivered(_) => 1200,
            Anim::Rule(_) => 450,
            Anim::Online(_) => 2000,
            Anim::Offline(_) => 1200,
            Anim::Verified(_) => 1500,
            Anim::Badge(_) | Anim::Border => 1500,
        })
    }
}

pub(super) struct Fx {
    pub(super) enabled: bool,
    started: HashMap<Anim, Instant>,
    epoch: Instant,
}

impl Fx {
    pub(super) fn new(enabled: bool) -> Self {
        Self { enabled, started: HashMap::new(), epoch: Instant::now() }
    }

    /// Start (or restart) `a`. Does nothing with effects off.
    pub(super) fn start(&mut self, a: Anim) {
        if self.enabled {
            let now = Instant::now();
            self.started.retain(|a, at| now.duration_since(*at) < a.duration());
            self.started.insert(a, now);
        }
    }

    /// How far along `a` is (0 to 1) while it runs; `None` when it isn't running.
    pub(super) fn progress(&self, a: Anim) -> Option<f32> {
        let at = self.started.get(&a)?;
        let p = at.elapsed().as_secs_f32() / a.duration().as_secs_f32();
        (self.enabled && p < 1.0).then_some(p)
    }

    /// Whether any animation is still running.
    pub(super) fn active(&self) -> bool {
        self.enabled && self.started.iter().any(|(a, at)| at.elapsed() < a.duration())
    }

    /// Seconds since effects started: the clock for shimmers and spinners.
    pub(super) fn t(&self) -> f32 {
        if self.enabled { self.epoch.elapsed().as_secs_f32() } else { 0.0 }
    }
}

#[cfg(test)]
impl Fx {
    /// As if effects had started `by` earlier (to see a shimmer partway).
    pub(super) fn rewind(&mut self, by: Duration) {
        self.epoch = self.epoch.checked_sub(by).unwrap_or(self.epoch);
    }

    /// Start `a` as if `ago` had already passed.
    pub(super) fn start_ago(&mut self, a: Anim, ago: Duration) {
        let at = Instant::now().checked_sub(ago).unwrap_or_else(Instant::now);
        self.started.insert(a, at);
    }
}

/// A step on the terminal's 24-step grey ramp: 0 is near black, 1 near white.
pub(super) fn grey(level: f32) -> Color {
    Color::Indexed(232 + (level.clamp(0.0, 1.0) * 23.0).round() as u8)
}

/// Whether a blink that switches `times` times a second is on at `t` seconds.
pub(super) fn blink(t: f32, times: f32) -> bool {
    ((t * times) as u32).is_multiple_of(2)
}

/// The pulsing dot in front of a part of the network that's getting ready
/// (`· • ● •`, about 6 steps a second). Still (`•`) with effects off.
pub(super) fn pulse(t: Option<f32>) -> &'static str {
    const STEPS: [&str; 4] = ["\u{00B7}", "\u{2022}", "\u{25CF}", "\u{2022}"];
    match t {
        Some(t) => STEPS[(t * 6.0) as usize % STEPS.len()],
        None => "\u{2022}",
    }
}

/// A part of the network that just got ready, at `p` (0 to 1): its ○ fills
/// through • to ●, which glows and settles to green.
pub(super) fn filling(p: f32) -> (&'static str, Color) {
    match p {
        p if p < 0.2 => ("\u{25CB}", Color::LightGreen),
        p if p < 0.4 => ("\u{2022}", Color::LightGreen),
        p if p < 0.75 => ("\u{25CF}", Color::LightGreen),
        _ => ("\u{25CF}", Color::Green),
    }
}

/// The colour of new text at `p` (0 to 1) of fading in.
pub(super) fn fade_in(p: f32) -> Color {
    grey(0.3 + 0.55 * p)
}

/// Half the width of the bright band, in columns.
const BAND: f32 = 5.0;
/// How fast the band moves: columns a second.
const SPEED: f32 = 24.0;
/// The pause between sweeps for a calm shimmer ([`shimmer_every`]), in
/// columns' worth of time: about two and a half seconds.
pub(super) const CALM: f32 = 60.0;

/// The colours a band of light goes through over some text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Tint {
    /// Grey text brightening to white (work in progress).
    Grey,
    /// A gentle band in the text's own colour: `base`, then `mid` over most of
    /// the band and `peak` at its centre (waiting in /verify, yellow waiting
    /// lines). See [`Tint::soft`].
    Soft { base: Color, mid: Color, peak: Color },
    /// Green (someone came online, the words matched).
    Green,
    /// Black text on a yellow banner, with a golden band behind it.
    OnYellow,
}

impl Tint {
    /// The text colour at `level` of the band: 0 outside it, 1 at its middle.
    pub(super) fn color(self, level: f32) -> Color {
        let step = |base, mid| match level {
            l if l < 0.34 => base,
            l if l < 0.67 => mid,
            _ => Color::White,
        };
        match self {
            Tint::Grey => grey(0.55 + 0.45 * level),
            Tint::Soft { base, mid, peak } => match level {
                l if l >= 0.7 => peak,
                l if l >= 0.2 => mid,
                _ => base,
            },
            Tint::Green => step(Color::Green, Color::LightGreen),
            Tint::OnYellow => Color::Black,
        }
    }

    /// `style` at `level` of the band: the text colour changes, except on the
    /// yellow banner, where the background turns golden behind black text.
    fn apply(self, style: Style, level: f32) -> Style {
        match self {
            Tint::OnYellow => style.fg(Color::Black).bg(Tint::soft(Style::new().fg(Color::Yellow)).color(level)),
            t => style.fg(t.color(level)),
        }
    }

    /// A [`Tint::Soft`] for text in `style`. Cyan (a mid blue in the classic
    /// console) lights to a lighter blue, then light cyan at the centre; yellow
    /// stays yellow, going golden. Bold text already shows in the light shade
    /// in the classic console, so its band uses paler 256-colour shades, which
    /// bold doesn't change.
    pub(super) fn soft(style: Style) -> Tint {
        let base = style.fg.unwrap_or(Color::Reset);
        let bold = style.add_modifier.contains(ratatui::style::Modifier::BOLD);
        let (mid, peak) = match (base, bold) {
            (Color::Cyan, false) => (Color::Indexed(74), Color::LightCyan),
            (Color::Cyan, true) => (Color::Indexed(116), Color::Indexed(159)),
            (Color::Yellow, false) => (Color::Indexed(178), Color::Indexed(220)),
            (Color::Yellow, true) => (Color::Indexed(221), Color::Indexed(220)),
            _ => (lighter(base), Color::White),
        };
        Tint::Soft { base, mid, peak }
    }
}

/// The lighter shade of a terminal colour.
fn lighter(c: Color) -> Color {
    match c {
        Color::Cyan => Color::LightCyan,
        Color::Green => Color::LightGreen,
        Color::Yellow => Color::LightYellow,
        Color::Red => Color::LightRed,
        Color::Blue => Color::LightBlue,
        Color::Magenta => Color::LightMagenta,
        Color::DarkGray => Color::Gray,
        _ => Color::White,
    }
}

/// `text` coloured by a band centred at column `pos`. Outside the band it's the
/// tint's base colour, or just `style` when `plain_outside`.
fn band(text: &str, pos: f32, style: Style, tint: Tint, plain_outside: bool) -> Vec<Span<'static>> {
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut run = String::new();
    let mut run_style = None;
    let mut x = 0.0;
    for c in text.chars() {
        let level = (1.0 - (x - pos).abs() / BAND).max(0.0);
        let st = if plain_outside && level <= 0.0 { style } else { tint.apply(style, level) };
        if let Some(rs) = run_style.filter(|rs| *rs != st) {
            spans.push(Span::styled(std::mem::take(&mut run), rs));
        }
        run_style = Some(st);
        run.push(c);
        x += c.width().unwrap_or(0) as f32;
    }
    if let Some(st) = run_style {
        spans.push(Span::styled(run, st));
    }
    spans
}

fn columns(text: &str) -> f32 {
    text.chars().map(|c| c.width().unwrap_or(0) as f32).sum()
}

/// `text` with a bright band sweeping across it, left to right, about every
/// two seconds.
pub(super) fn shimmer(text: &str, t: f32, style: Style) -> Vec<Span<'static>> {
    shimmer_tinted(text, t, style, Tint::Grey)
}

/// [`shimmer`] in other colours.
pub(super) fn shimmer_tinted(text: &str, t: f32, style: Style, tint: Tint) -> Vec<Span<'static>> {
    shimmer_every(text, t, style, tint, 12.0)
}

/// [`shimmer_tinted`] with `pause` (columns' worth of time) between sweeps.
pub(super) fn shimmer_every(text: &str, t: f32, style: Style, tint: Tint, pause: f32) -> Vec<Span<'static>> {
    let cycle = columns(text) + 2.0 * BAND + pause;
    let pos = (t.max(0.0) * SPEED) % cycle - BAND;
    band(text, pos, style, tint, false)
}

/// A band crossing `text` once, as `p` goes from 0 to 1. Before and after,
/// the text is just `style`.
pub(super) fn glint(text: &str, p: f32, style: Style, tint: Tint) -> Vec<Span<'static>> {
    glint_spans(vec![Span::styled(text.to_string(), style)], p, tint)
}

/// [`glint`] across several spans, each keeping its own style outside the band.
pub(super) fn glint_spans(spans: Vec<Span<'static>>, p: f32, tint: Tint) -> Vec<Span<'static>> {
    let total: f32 = spans.iter().map(|s| columns(&s.content)).sum();
    let pos = -BAND + p.clamp(0.0, 1.0) * (total + 2.0 * BAND);
    let mut x = 0.0;
    let mut out = Vec::new();
    for s in spans {
        out.extend(band(&s.content, pos - x, s.style, tint, true));
        x += columns(&s.content);
    }
    out
}

/// The part of a full-width row that has appeared at `p` (0 to 1) of
/// sweeping in from the middle: other characters become spaces.
pub(super) fn sweep(row: &str, p: f32) -> String {
    let chars: Vec<char> = row.chars().collect();
    let mid = chars.len() as f32 / 2.0;
    let reach = mid * p.clamp(0.0, 1.0) + 1.0;
    chars.iter().enumerate().map(|(i, &c)| if (i as f32 + 0.5 - mid).abs() <= reach { c } else { ' ' }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grey_ramp_and_blink() {
        assert_eq!(grey(0.0), Color::Indexed(232));
        assert_eq!(grey(1.0), Color::Indexed(255));
        assert_eq!(grey(7.0), Color::Indexed(255));
        assert!(blink(0.0, 4.0) && !blink(0.3, 4.0));
    }

    #[test]
    fn shimmer_keeps_the_text_and_moves_a_bright_band() {
        let text = "Sending to Bob…";
        let at = |t: f32| shimmer(text, t, Style::new());
        for t in [0.0, 0.3, 0.9, 5.0] {
            let joined: String = at(t).iter().map(|s| s.content.as_ref()).collect();
            assert_eq!(joined, text);
        }
        // The brightest character moves right as time passes.
        let brightest = |t: f32| {
            let mut x = 0;
            let mut best = (0, 0u8);
            for s in at(t) {
                if let Some(Color::Indexed(i)) = s.style.fg
                    && i > best.1
                {
                    best = (x, i);
                }
                x += s.content.chars().count();
            }
            best
        };
        let (a, _) = brightest(0.25);
        let (b, peak) = brightest(0.5);
        assert!(b > a, "band moved from {a} to {b}");
        assert_eq!(peak, 255);
    }

    #[test]
    fn tints_start_at_their_base_colour_and_peak_bright() {
        let cyan = Tint::soft(Style::new().fg(Color::Cyan));
        let yellow = Tint::soft(Style::new().fg(Color::Yellow));
        let cases =
            [(Tint::Grey, grey(0.55)), (cyan, Color::Cyan), (Tint::Green, Color::Green), (yellow, Color::Yellow)];
        for (tint, base) in cases {
            assert_eq!(tint.color(0.0), base, "{tint:?}");
            assert_ne!(tint.color(1.0), base, "{tint:?}");
        }
        assert_eq!(Tint::Green.color(1.0), Color::White);
        // Soft bands: most of the band a slightly lighter shade, the centre
        // lighter still, never white.
        assert_eq!(
            (cyan.color(0.1), cyan.color(0.5), cyan.color(1.0)),
            (Color::Cyan, Color::Indexed(74), Color::LightCyan)
        );
        assert_eq!(yellow.color(0.5), Color::Indexed(178));
        assert_eq!(yellow.color(1.0), Color::Indexed(220));
        // Bold text already looks light in the classic console: paler shades.
        let bold = Style::new().fg(Color::Yellow).add_modifier(ratatui::style::Modifier::BOLD);
        assert!(matches!(Tint::soft(bold), Tint::Soft { mid: Color::Indexed(221), peak: Color::Indexed(220), .. }));
        // On the yellow banner the text stays black; the background goes golden.
        let plain = Style::new();
        assert_eq!(Tint::OnYellow.apply(plain, 0.0), plain.fg(Color::Black).bg(Color::Yellow));
        assert_eq!(Tint::OnYellow.apply(plain, 1.0), plain.fg(Color::Black).bg(Color::Indexed(220)));
    }

    #[test]
    fn a_calm_shimmer_waits_longer_between_sweeps() {
        let text = " Verify Bob ";
        let moving = |spans: &[Span]| spans.len() > 1;
        let tint = Tint::soft(Style::new().fg(Color::Cyan));
        // Both sweep at first; the usual one is back over it before 2 s, while
        // the calm one is still waiting.
        assert!(moving(&shimmer_every(text, 0.4, Style::new(), tint, 12.0)));
        assert!(moving(&shimmer_every(text, 0.4, Style::new(), tint, CALM)));
        assert!(moving(&shimmer_every(text, 1.8, Style::new(), tint, 12.0)));
        assert!(!moving(&shimmer_every(text, 1.8, Style::new(), tint, CALM)));
        let all: String =
            shimmer_every(text, 0.4, Style::new(), tint, CALM).iter().map(|s| s.content.as_ref()).collect();
        assert_eq!(all, text);
    }

    #[test]
    fn a_tinted_shimmer_keeps_the_text_and_its_style() {
        use ratatui::style::Modifier;
        let text = "Waiting for Bob to accept\u{2026}";
        let bold = Style::new().add_modifier(Modifier::BOLD);
        for t in [0.0, 0.4, 1.3] {
            let spans = shimmer_tinted(text, t, bold, Tint::OnYellow);
            assert_eq!(spans.iter().map(|s| s.content.as_ref()).collect::<String>(), text);
            assert!(spans.iter().all(|s| s.style.add_modifier.contains(Modifier::BOLD)));
        }
        assert!(shimmer_tinted(text, 0.5, bold, Tint::OnYellow).len() > 1, "the band shows partway through");
    }

    #[test]
    fn a_glint_crosses_once_and_leaves_the_text_as_it_was() {
        let name = "Bob Builder";
        let plain = Style::new();
        for p in [0.0, 1.0, 3.0] {
            let spans = glint(name, p, plain, Tint::Green);
            assert_eq!(spans.len(), 1, "at {p}: {spans:?}");
            assert_eq!(spans[0].style, plain);
        }
        let mid = glint(name, 0.5, plain, Tint::Green);
        assert_eq!(mid.iter().map(|s| s.content.as_ref()).collect::<String>(), name);
        assert!(mid.iter().any(|s| s.style.fg == Some(Color::White)), "{mid:?}");
        // The band moves right.
        let first_lit = |p| {
            let mut x = 0;
            for s in glint(name, p, plain, Tint::Green) {
                if s.style.fg.is_some() {
                    return x;
                }
                x += s.content.chars().count();
            }
            usize::MAX
        };
        assert!(first_lit(0.7) > first_lit(0.3));
        // Across spans, each keeps its own colour outside the band.
        let tick = Span::styled("\u{221A} ", Style::new().fg(Color::Green));
        let spans = glint_spans(vec![tick.clone(), Span::raw("Bob")], 0.95, Tint::Green);
        assert_eq!(spans[0], tick, "{spans:?}");
    }

    #[test]
    fn sweep_grows_from_the_middle() {
        let row = "-----now over Tor-----";
        assert_eq!(sweep(row, 1.0), row);
        let start = sweep(row, 0.0);
        assert!(start.starts_with("     ") && start.ends_with("     "));
        assert!(start.trim().len() < 4, "{start:?}");
        let half = sweep(row, 0.5);
        assert!(half.contains("over") && half.starts_with(' '), "{half:?}");
    }

    #[test]
    fn nothing_runs_with_effects_off() {
        let mut off = Fx::new(false);
        off.start(Anim::Border);
        assert!(!off.active() && off.progress(Anim::Border).is_none());
        let mut on = Fx::new(true);
        on.start(Anim::Border);
        assert!(on.active());
        assert!(on.progress(Anim::Border).is_some_and(|p| p < 0.5));
        assert!(on.progress(Anim::Arrived([0; 16])).is_none());
    }
}
