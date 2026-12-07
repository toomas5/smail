//! Colour themes.
//!
//! The screens are drawn in the classic palette, whose colours work as names
//! for what they mean: cyan is the accent, yellow a warning or something to
//! wait for, dark grey a hint, green good news, red a problem, magenta the
//! other person. A theme then turns each of them into its own colour as the
//! frame is finished ([`Theme::apply`]), so every screen, dialog and effect
//! follows the theme without knowing about it. Classic keeps every colour as
//! drawn.
//!
//! Two colours are never changed: [`FIXED_WHITE`] and [`FIXED_BLACK`], for
//! what must stay as it is (the QR code, white text on a red warning).

use ratatui::buffer::Buffer;
use ratatui::style::{Color, Modifier};

use crate::config::ThemeName;

/// White that no theme changes.
pub(super) const FIXED_WHITE: Color = Color::Indexed(231);
/// Black that no theme changes.
pub(super) const FIXED_BLACK: Color = Color::Indexed(16);

const fn i(n: u8) -> Color {
    Color::Indexed(n)
}

pub(super) struct Theme {
    pub name: ThemeName,
    /// How it's called on screen (English: [`Theme::name_here`] translates it).
    pub label: &'static str,
    /// One line about it, for /settings (English, like the label).
    pub about: &'static str,
    /// Text where nothing else is set (`Reset`: the console's own).
    text: Color,
    /// The background where nothing else is set (`Reset`: the console's own).
    background: Color,
    /// The classic colours and what they become, as text and as backgrounds.
    fg: &'static [(Color, Color)],
    bg: &'static [(Color, Color)],
    /// Greys (232–255) not listed run the other way: dark on a light background.
    light: bool,
    /// Colours at all. Without them (Mono) the text keeps only bold and
    /// reversed, and nothing moves.
    pub colour: bool,
}

impl Theme {
    /// Turn the classic colours in `buf` into this theme's.
    pub fn apply(&self, buf: &mut Buffer) {
        if self.name == ThemeName::Classic {
            return;
        }
        for cell in &mut buf.content {
            if !self.colour {
                // What stood out by its background (the selection, banners,
                // badges) is shown reversed instead.
                if !matches!(cell.bg, Color::Reset | Color::Indexed(235 | 236)) {
                    cell.modifier.insert(Modifier::REVERSED);
                }
                cell.fg = Color::Reset;
                cell.bg = Color::Reset;
                continue;
            }
            cell.fg = self.fg(cell.fg);
            cell.bg = self.bg(cell.bg);
        }
    }

    pub fn fg(&self, c: Color) -> Color {
        if c == Color::Reset {
            return self.text;
        }
        if let Some(&(_, to)) = self.fg.iter().find(|(from, _)| *from == c) {
            return to;
        }
        match c {
            Color::Indexed(n @ 232..=255) if self.light => Color::Indexed(255 - (n - 232)),
            _ => c,
        }
    }

    pub fn bg(&self, c: Color) -> Color {
        if c == Color::Reset {
            return self.background;
        }
        self.bg.iter().find(|(from, _)| *from == c).map_or(c, |&(_, to)| to)
    }

    /// Its name in the current language.
    pub fn name_here(&self) -> &'static str {
        crate::i18n::lookup(self.label)
    }

    /// The next (or previous) theme in the list.
    pub fn step(&self, forward: bool) -> &'static Theme {
        let at = THEMES.iter().position(|t| t.name == self.name).unwrap_or(0);
        let n = THEMES.len();
        &THEMES[if forward { (at + 1) % n } else { (at + n - 1) % n }]
    }
}

pub(super) fn get(name: ThemeName) -> &'static Theme {
    THEMES.iter().find(|t| t.name == name).unwrap_or(&THEMES[0])
}

pub(super) static THEMES: [Theme; 8] = [
    Theme {
        name: ThemeName::Classic,
        label: en!("Classic"),
        about: en!("the console's own colours"),
        text: Color::Reset,
        background: Color::Reset,
        fg: &[],
        bg: &[],
        light: false,
        colour: true,
    },
    Theme {
        name: ThemeName::Calm,
        label: en!("Calm"),
        about: en!("soft, muted colours"),
        text: i(252),
        background: Color::Reset,
        fg: &[
            (Color::Black, i(235)),
            (Color::Red, i(167)),
            (Color::Green, i(108)),
            (Color::Yellow, i(180)),
            (Color::Blue, i(67)),
            (Color::Magenta, i(139)),
            (Color::Cyan, i(110)),
            (Color::Gray, i(248)),
            (Color::DarkGray, i(243)),
            (Color::LightRed, i(174)),
            (Color::LightGreen, i(151)),
            (Color::LightYellow, i(223)),
            (Color::LightBlue, i(109)),
            (Color::LightMagenta, i(182)),
            (Color::LightCyan, i(153)),
            (Color::White, i(255)),
            (i(74), i(117)),
            (i(116), i(152)),
            (i(135), i(140)),
            (i(159), i(189)),
            (i(178), i(222)),
            (i(180), i(180)),
            (i(220), i(223)),
            (i(221), i(223)),
            (i(244), i(243)),
            (i(252), i(250)),
        ],
        bg: &[
            (Color::Yellow, i(180)),
            (Color::LightYellow, i(223)),
            (Color::Red, i(131)),
            (i(178), i(222)),
            (i(220), i(223)),
        ],
        light: false,
        colour: true,
    },
    Theme {
        name: ThemeName::Contrast,
        label: en!("High contrast"),
        about: en!("bright colours, hints in white"),
        text: i(231),
        background: Color::Reset,
        fg: &[
            (Color::Black, i(16)),
            (Color::Red, i(196)),
            (Color::Green, i(46)),
            (Color::Yellow, i(226)),
            (Color::Blue, i(39)),
            (Color::Magenta, i(201)),
            (Color::Cyan, i(51)),
            (Color::Gray, i(253)),
            (Color::DarkGray, i(252)),
            (Color::LightRed, i(210)),
            (Color::LightGreen, i(120)),
            (Color::LightYellow, i(229)),
            (Color::LightBlue, i(117)),
            (Color::LightMagenta, i(219)),
            (Color::LightCyan, i(195)),
            (Color::White, i(231)),
            (i(74), i(123)),
            (i(116), i(195)),
            (i(135), i(177)),
            (i(159), i(231)),
            (i(178), i(227)),
            (i(180), i(229)),
            (i(220), i(229)),
            (i(221), i(229)),
            (i(244), i(250)),
            (i(252), i(231)),
        ],
        bg: &[
            (Color::Yellow, i(226)),
            (Color::LightYellow, i(229)),
            (Color::Red, i(160)),
            (i(178), i(227)),
            (i(220), i(229)),
            (i(235), i(236)),
            (i(237), i(25)),
        ],
        light: false,
        colour: true,
    },
    Theme {
        name: ThemeName::Light,
        label: en!("Light"),
        about: en!("dark text on white"),
        text: i(235),
        background: i(231),
        fg: &[
            (Color::Black, i(235)),
            (Color::Red, i(160)),
            (Color::Green, i(28)),
            (Color::Yellow, i(130)),
            (Color::Blue, i(26)),
            (Color::Magenta, i(127)),
            (Color::Cyan, i(25)),
            (Color::Gray, i(240)),
            (Color::DarkGray, i(244)),
            (Color::LightRed, i(124)),
            (Color::LightGreen, i(22)),
            (Color::LightYellow, i(94)),
            (Color::LightBlue, i(19)),
            (Color::LightMagenta, i(90)),
            (Color::LightCyan, i(24)),
            (Color::White, i(232)),
            (i(74), i(32)),
            (i(116), i(32)),
            (i(135), i(91)),
            (i(159), i(17)),
            (i(178), i(136)),
            (i(180), i(94)),
            (i(220), i(94)),
            (i(221), i(94)),
            (i(244), i(246)),
            (i(252), i(236)),
        ],
        bg: &[
            (Color::Yellow, i(229)),
            (Color::LightYellow, i(230)),
            (Color::Red, i(160)),
            (i(178), i(228)),
            (i(220), i(221)),
            (i(235), i(255)),
            (i(236), i(254)),
            (i(237), i(252)),
        ],
        light: true,
        colour: true,
    },
    Theme {
        name: ThemeName::Mono,
        label: en!("Mono"),
        about: en!("no colours, nothing moves"),
        text: Color::Reset,
        background: Color::Reset,
        fg: &[],
        bg: &[],
        light: false,
        colour: false,
    },
    Theme {
        name: ThemeName::Ocean,
        label: en!("Ocean"),
        about: en!("blues and teals"),
        text: i(195),
        background: Color::Reset,
        fg: &[
            (Color::Black, i(17)),
            (Color::Red, i(203)),
            (Color::Green, i(43)),
            (Color::Yellow, i(222)),
            (Color::Blue, i(33)),
            (Color::Magenta, i(147)),
            (Color::Cyan, i(38)),
            (Color::Gray, i(152)),
            (Color::DarkGray, i(67)),
            (Color::LightRed, i(210)),
            (Color::LightGreen, i(86)),
            (Color::LightYellow, i(229)),
            (Color::LightBlue, i(75)),
            (Color::LightMagenta, i(189)),
            (Color::LightCyan, i(81)),
            (Color::White, i(231)),
            (i(74), i(39)),
            (i(116), i(117)),
            (i(135), i(141)),
            (i(159), i(159)),
            (i(178), i(223)),
            (i(180), i(116)),
            (i(220), i(230)),
            (i(221), i(230)),
            (i(244), i(67)),
            (i(252), i(195)),
        ],
        bg: &[
            (Color::Yellow, i(222)),
            (Color::LightYellow, i(229)),
            (Color::Red, i(167)),
            (i(178), i(223)),
            (i(220), i(230)),
            (i(236), i(23)),
            (i(237), i(24)),
        ],
        light: false,
        colour: true,
    },
    Theme {
        name: ThemeName::Ember,
        label: en!("Ember"),
        about: en!("warm oranges and ambers"),
        text: i(230),
        background: Color::Reset,
        fg: &[
            (Color::Black, i(52)),
            (Color::Red, i(196)),
            (Color::Green, i(149)),
            (Color::Yellow, i(220)),
            (Color::Blue, i(173)),
            (Color::Magenta, i(168)),
            (Color::Cyan, i(208)),
            (Color::Gray, i(180)),
            (Color::DarkGray, i(137)),
            (Color::LightRed, i(203)),
            (Color::LightGreen, i(193)),
            (Color::LightYellow, i(227)),
            (Color::LightBlue, i(216)),
            (Color::LightMagenta, i(211)),
            (Color::LightCyan, i(215)),
            (Color::White, i(231)),
            (i(74), i(209)),
            (i(116), i(215)),
            (i(135), i(170)),
            (i(159), i(223)),
            (i(178), i(221)),
            (i(180), i(180)),
            (i(220), i(228)),
            (i(221), i(228)),
            (i(244), i(137)),
            (i(252), i(230)),
        ],
        bg: &[
            (Color::Yellow, i(214)),
            (Color::LightYellow, i(221)),
            (Color::Red, i(124)),
            (i(178), i(215)),
            (i(220), i(221)),
            (i(236), i(52)),
            (i(237), i(88)),
        ],
        light: false,
        colour: true,
    },
    Theme {
        name: ThemeName::Pink,
        label: en!("Pink"),
        about: en!("pinks, with mint and peach"),
        text: i(225),
        background: Color::Reset,
        fg: &[
            (Color::Black, i(53)),
            (Color::Red, i(196)),
            (Color::Green, i(121)),
            (Color::Yellow, i(222)),
            (Color::Blue, i(141)),
            (Color::Magenta, i(213)),
            (Color::Cyan, i(205)),
            (Color::Gray, i(182)),
            (Color::DarkGray, i(132)),
            (Color::LightRed, i(203)),
            (Color::LightGreen, i(158)),
            (Color::LightYellow, i(229)),
            (Color::LightBlue, i(183)),
            (Color::LightMagenta, i(225)),
            (Color::LightCyan, i(219)),
            (Color::White, i(231)),
            (i(74), i(211)),
            (i(116), i(218)),
            (i(135), i(135)),
            (i(159), i(225)),
            (i(178), i(223)),
            (i(180), i(218)),
            (i(220), i(230)),
            (i(221), i(230)),
            (i(244), i(132)),
            (i(252), i(225)),
        ],
        bg: &[
            (Color::Yellow, i(218)),
            (Color::LightYellow, i(225)),
            (Color::Red, i(161)),
            (i(178), i(219)),
            (i(220), i(225)),
            (i(236), i(53)),
            (i(237), i(89)),
        ],
        light: false,
        colour: true,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::layout::Rect;
    use ratatui::style::Style;

    /// The colours the screens draw text in (besides greys, which only
    /// Light changes).
    const TEXT_COLOURS: [Color; 26] = [
        Color::Black,
        Color::Red,
        Color::Green,
        Color::Yellow,
        Color::Blue,
        Color::Magenta,
        Color::Cyan,
        Color::Gray,
        Color::DarkGray,
        Color::LightRed,
        Color::LightGreen,
        Color::LightYellow,
        Color::LightBlue,
        Color::LightMagenta,
        Color::LightCyan,
        Color::White,
        i(74),
        i(116),
        i(135),
        i(159),
        i(178),
        i(180),
        i(220),
        i(221),
        i(244),
        i(252),
    ];
    /// The backgrounds they use.
    const BACKGROUNDS: [Color; 8] =
        [Color::Yellow, Color::LightYellow, Color::Red, i(178), i(220), i(235), i(236), i(237)];

    /// The 256-colour palette in RGB (the classic console's own for 0–15).
    fn rgb(c: Color) -> (u8, u8, u8) {
        const CAMPBELL: [(u8, u8, u8); 16] = [
            (12, 12, 12),
            (197, 15, 31),
            (19, 161, 14),
            (193, 156, 0),
            (0, 55, 218),
            (136, 23, 152),
            (58, 150, 221),
            (204, 204, 204),
            (118, 118, 118),
            (231, 72, 86),
            (22, 198, 12),
            (249, 241, 165),
            (59, 120, 255),
            (180, 0, 158),
            (97, 214, 214),
            (242, 242, 242),
        ];
        let n = match c {
            Color::Indexed(n) => n,
            Color::Reset => 0,
            other => panic!("not a palette colour: {other:?}"),
        };
        match n {
            0..=15 => CAMPBELL[n as usize],
            16..=231 => {
                let level = |v: u8| if v == 0 { 0 } else { 55 + 40 * v };
                let k = n - 16;
                (level(k / 36), level(k / 6 % 6), level(k % 6))
            }
            _ => {
                let v = 8 + 10 * (n - 232);
                (v, v, v)
            }
        }
    }

    /// Contrast between two colours, as accessibility guidelines measure it.
    fn contrast(a: Color, b: Color) -> f64 {
        let lum = |c: Color| {
            let (r, g, b) = rgb(c);
            let ch = |v: u8| {
                let v = f64::from(v) / 255.0;
                if v <= 0.03928 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
            };
            0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)
        };
        let (x, y) = (lum(a), lum(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    /// The themes with colours of their own.
    fn painted() -> impl Iterator<Item = &'static Theme> {
        THEMES.iter().filter(|t| t.colour && t.name != ThemeName::Classic)
    }

    #[test]
    fn every_theme_gives_every_colour_its_own() {
        for t in painted() {
            for c in TEXT_COLOURS {
                assert!(t.fg.iter().any(|(from, _)| *from == c), "{}: text {c:?}", t.label);
            }
            for c in BACKGROUNDS {
                // Unlisted dark backgrounds suit every dark theme as they are.
                let dark_ok = !t.light && matches!(c, Color::Indexed(235..=237));
                assert!(dark_ok || t.bg.iter().any(|(from, _)| *from == c), "{}: background {c:?}", t.label);
            }
        }
    }

    #[test]
    fn text_is_readable_in_every_theme() {
        for t in painted() {
            // The console's own background in the dark themes: the classic console's black.
            let back = if t.background == Color::Reset { Color::Indexed(0) } else { t.background };
            let check = |what: &str, fg: Color, bg: Color, min: f64| {
                let c = contrast(fg, bg);
                assert!(c >= min, "{}: {what} {fg:?} on {bg:?} is {c:.2}:1", t.label);
            };
            check("text", t.text, back, 7.0);
            for c in [Color::Cyan, Color::Green, Color::Yellow, Color::Red, Color::Magenta, Color::White] {
                check(&format!("{c:?}"), t.fg(c), back, 4.5);
            }
            check("hints", t.fg(Color::DarkGray), back, 3.0);
            check("banner", t.fg(Color::Black), t.bg(Color::Yellow), 4.5);
            check("selection", t.text, t.bg(i(237)), 4.5);
            check("code", t.fg(i(180)), t.bg(i(236)), 4.5);
            check("white on red", FIXED_WHITE, t.bg(Color::Red), 3.0);
        }
    }

    #[test]
    fn classic_changes_nothing_and_mono_takes_the_colours_away() {
        let mut buf = Buffer::empty(Rect::new(0, 0, 3, 1));
        buf[(0, 0)].set_style(Style::new().fg(Color::Cyan));
        buf[(1, 0)].set_style(Style::new().fg(Color::Black).bg(Color::Yellow));
        let before = buf.clone();
        get(ThemeName::Classic).apply(&mut buf);
        assert_eq!(buf, before);
        get(ThemeName::Mono).apply(&mut buf);
        assert!(buf.content.iter().all(|c| c.fg == Color::Reset && c.bg == Color::Reset));
        // The banner cell stands out by being reversed instead.
        assert!(buf[(1, 0)].modifier.contains(Modifier::REVERSED));
        assert!(!buf[(0, 0)].modifier.contains(Modifier::REVERSED));
    }

    #[test]
    fn light_paints_its_background_and_turns_greys_around() {
        let t = get(ThemeName::Light);
        let mut buf = Buffer::empty(Rect::new(0, 0, 2, 1));
        buf[(1, 0)].set_style(Style::new().fg(Color::Indexed(250)));
        t.apply(&mut buf);
        assert_eq!((buf[(0, 0)].fg, buf[(0, 0)].bg), (i(235), i(231)));
        assert_eq!(buf[(1, 0)].fg, i(237), "a light grey becomes a dark one");
        // The fixed colours stay.
        assert_eq!(t.fg(FIXED_WHITE), FIXED_WHITE);
        assert_eq!(t.bg(FIXED_BLACK), FIXED_BLACK);
    }

    #[test]
    fn stepping_goes_round_all_of_them() {
        let mut t = &THEMES[0];
        for _ in 0..THEMES.len() {
            t = t.step(true);
        }
        assert_eq!(t.name, ThemeName::Classic);
        assert_eq!(THEMES[0].step(false).name, ThemeName::Pink);
    }
}
