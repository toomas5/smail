//! Message text as the chat shows it: a small part of Markdown (`**bold**`,
//! `*italics*`, `` `code` ``, code blocks, `> quotes`, `- lists`) and links.
//!
//! Display only: what was sent never changes. The text is sanitised before
//! anything else, and this only adds styles, so nothing here can reach the
//! terminal as an escape sequence. Markdown links (`[text](address)`) are deliberately left as typed:
//! a label must never hide where a link goes. Links are never opened, only
//! copied (see the chat screens).

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Span;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use super::{display_char, term_widths};
use crate::sanitize::sanitize_text;

/// Links: cyan and underlined.
pub(super) const LINK: Style = Style::new().fg(Color::Cyan).add_modifier(Modifier::UNDERLINED);
/// A link whose address uses letters from other alphabets (they can look like
/// familiar ones): red, so it doesn't pass for the site it imitates.
pub(super) const LINK_LOOKALIKE: Style = Style::new().fg(Color::LightRed).add_modifier(Modifier::UNDERLINED);

/// `style` for a link under the mouse: brighter and bold.
pub(super) fn hovered(style: Style) -> Style {
    let style = style.add_modifier(Modifier::BOLD);
    if style.fg == Some(Color::Cyan) { style.fg(Color::LightCyan) } else { style }
}

impl Link {
    /// How the link is drawn.
    pub(super) fn style(&self) -> Style {
        if self.ascii.is_some() { LINK_LOOKALIKE } else { LINK }
    }
}
const CODE: Style = Style::new().fg(Color::Indexed(180)).bg(Color::Indexed(236));
const CODE_BLOCK: Style = Style::new().fg(Color::Indexed(252)).bg(Color::Indexed(236));
const MARK: Style = Style::new().fg(Color::Indexed(244));

/// A link found in a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Link {
    /// As written (after sanitising): what gets copied.
    pub url: String,
    /// The computer it really leads to (after any `name@` in front), as written.
    pub host: String,
    /// The host in plain ASCII letters when it's written with others, which
    /// can look like familiar letters (`xn--…`, or "?" if it isn't valid).
    pub ascii: Option<String>,
}

impl Link {
    pub(super) fn new(url: String) -> Self {
        let rest = url.split_once("://").map_or(url.as_str(), |(_, r)| r);
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let host = if hostport.starts_with('[') {
            hostport.split_inclusive(']').next().unwrap_or(hostport)
        } else {
            hostport.split(':').next().unwrap_or(hostport)
        }
        .to_string();
        let ascii = (!host.is_ascii()).then(|| {
            url::Url::parse(&format!("http://{host}/"))
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| "?".into())
        });
        Self { url, host, ascii }
    }
}

/// Some text in one style, maybe part of a link (an index into [`Rich::links`]).
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Piece {
    pub text: String,
    pub style: Style,
    pub link: Option<usize>,
}

impl Piece {
    fn new(text: impl Into<String>, style: Style) -> Self {
        Self { text: text.into(), style, link: None }
    }
}

/// One line of a message (between two newlines).
#[derive(Debug)]
pub(super) struct RichLine {
    /// Before the first row: a quote bar, a list bullet.
    lead: Vec<Piece>,
    /// Before every further row, so wrapped quotes and list items stay indented.
    cont: Vec<Piece>,
    body: Vec<Piece>,
    /// Part of a code block: rows are filled with its background.
    code: bool,
}

/// A message, ready to wrap and draw.
#[derive(Debug)]
pub(super) struct Rich {
    pub lines: Vec<RichLine>,
    pub links: Vec<Link>,
}

impl Rich {
    /// Text shown as it is, in one style (file descriptions and the like).
    pub(super) fn plain(text: &str, style: Style) -> Self {
        let lines = sanitize_text(text)
            .split('\n')
            .map(|l| RichLine { lead: vec![], cont: vec![], body: vec![Piece::new(shown(l), style)], code: false })
            .collect();
        Self { lines, links: Vec::new() }
    }
}

/// What the terminal can draw of `s` (see [`super::for_display`]).
fn shown(s: &str) -> String {
    let w = term_widths();
    s.chars().filter_map(|c| display_char(c, w)).collect()
}

/// The links in `text`, in order.
pub(super) fn links(text: &str) -> Vec<Link> {
    rich(text, Style::new()).links
}

/// `text` (from anyone: it's sanitised here) with formatting and links, in
/// `base` style.
pub(super) fn rich(text: &str, base: Style) -> Rich {
    let text = sanitize_text(text);
    let mut links = Vec::new();
    let mut lines = Vec::new();
    let mut in_code = false;
    for line in text.split('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            // The fences themselves (and a language name after them) aren't shown.
            in_code = !in_code;
            continue;
        }
        if in_code {
            let pad = vec![Piece::new(" ", CODE_BLOCK)];
            let body = vec![Piece::new(shown(line), base.patch(CODE_BLOCK))];
            lines.push(RichLine { lead: pad.clone(), cont: pad, body, code: true });
            continue;
        }
        let indent = " ".repeat((line.len() - trimmed.len()).min(8));
        let (lead, cont, rest) = if let Some(rest) = trimmed.strip_prefix('>') {
            let bar = vec![Piece::new(format!("{indent}\u{258C} "), MARK)];
            (bar.clone(), bar, rest.strip_prefix(' ').unwrap_or(rest))
        } else if let Some(rest) = ["- ", "* ", "+ "].iter().find_map(|b| trimmed.strip_prefix(b)) {
            let bullet = vec![Piece::new(format!("{indent}\u{2022} "), MARK)];
            (bullet, vec![Piece::new(format!("{indent}  "), Style::new())], rest)
        } else if let Some((num, rest)) = numbered(trimmed) {
            let lead = format!("{indent}{num} ");
            let cont = " ".repeat(lead.width());
            (vec![Piece::new(lead, MARK)], vec![Piece::new(cont, Style::new())], rest)
        } else {
            (Vec::new(), Vec::new(), line)
        };
        let chars: Vec<char> = rest.chars().collect();
        let mut body = Vec::new();
        inline(&chars, base, &mut links, &mut body);
        lines.push(RichLine { lead, cont, body, code: false });
    }
    if lines.is_empty() {
        lines.push(RichLine { lead: vec![], cont: vec![], body: vec![], code: false });
    }
    Rich { lines, links }
}

/// `"3. rest"` or `"3) rest"` -> `("3.", "rest")`.
fn numbered(s: &str) -> Option<(&str, &str)> {
    let digits = s.find(|c: char| !c.is_ascii_digit())?;
    if !(1..=3).contains(&digits) {
        return None;
    }
    let after = &s[digits..];
    (after.starts_with(". ") || after.starts_with(") ")).then(|| (&s[..digits + 1], &after[2..]))
}

/// Formatting inside a line: code, links, bold, italics. Markers that don't
/// pair up stay as they are (`2*3*4`, `snake_case`, an unclosed `**`).
fn inline(s: &[char], style: Style, links: &mut Vec<Link>, out: &mut Vec<Piece>) {
    let mut plain = String::new();
    let flush = |plain: &mut String, out: &mut Vec<Piece>| {
        if !plain.is_empty() {
            out.push(Piece::new(shown(&std::mem::take(plain)), style));
        }
    };
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        let prev = i.checked_sub(1).map(|p| s[p]);
        let word_start = prev.is_none_or(|p| p.is_whitespace() || "([{<\"'".contains(p));
        let after_word = prev.is_none_or(|p| !p.is_alphanumeric());
        if word_start && let Some(end) = link_end(s, i) {
            flush(&mut plain, out);
            let url: String = s[i..end].iter().collect();
            let link = Link::new(url);
            out.push(Piece { text: shown(&link.url), style: style.patch(link.style()), link: Some(links.len()) });
            links.push(link);
            i = end;
            continue;
        }
        if c == '`' {
            let run = s[i..].iter().take_while(|&&b| b == '`').count();
            if let Some(close) = closing_ticks(s, i + run, run) {
                flush(&mut plain, out);
                let code: String = s[i + run..close].iter().collect();
                out.push(Piece::new(shown(&code), style.patch(CODE)));
                i = close + run;
            } else {
                plain.extend(&s[i..i + run]);
                i += run;
            }
            continue;
        }
        if c == '*' && s.get(i + 1) == Some(&'*') && after_word {
            if let Some(close) = closing(s, i + 2, &['*', '*']) {
                flush(&mut plain, out);
                inline(&s[i + 2..close], style.add_modifier(Modifier::BOLD), links, out);
                i = close + 2;
            } else {
                plain.push_str("**");
                i += 2;
            }
            continue;
        }
        if (c == '*' || c == '_')
            && after_word
            && let Some(close) = closing(s, i + 1, &[c])
        {
            flush(&mut plain, out);
            inline(&s[i + 1..close], style.add_modifier(Modifier::ITALIC), links, out);
            i = close + 1;
            continue;
        }
        plain.push(c);
        i += 1;
    }
    flush(&mut plain, out);
}

/// Where the text marked from `start` ends: the index of a closing `marker`
/// that follows something other than a space and isn't followed by a letter or
/// digit. The marked text can't start with a space or be empty.
fn closing(s: &[char], start: usize, marker: &[char]) -> Option<usize> {
    let first = *s.get(start)?;
    if first.is_whitespace() || first == marker[0] {
        return None;
    }
    let m = marker.len();
    (start + 1..=s.len().checked_sub(m)?).find(|&k| {
        s[k..k + m] == *marker
            && !s[k - 1].is_whitespace()
            && s.get(k + m).is_none_or(|n| !n.is_alphanumeric())
            // A single * or _ isn't half of a double one.
            && (m == 2 || (s[k - 1] != marker[0] && s.get(k + 1) != Some(&marker[0])))
    })
}

/// The start of the next run of exactly `run` backticks after `from`, with
/// something between.
fn closing_ticks(s: &[char], from: usize, run: usize) -> Option<usize> {
    let mut k = from + 1;
    while k < s.len() {
        if s[k] == '`' {
            let len = s[k..].iter().take_while(|&&b| b == '`').count();
            if len == run {
                return Some(k);
            }
            k += len;
        } else {
            k += 1;
        }
    }
    None
}

/// If a link starts at `i`: where it ends. Trailing punctuation isn't part of
/// it (`see https://example.com/a).` ends before the `)`), unless brackets in
/// the link pair up.
fn link_end(s: &[char], i: usize) -> Option<usize> {
    let starts = |prefix: &str| {
        prefix.chars().enumerate().all(|(k, p)| s.get(i + k).is_some_and(|c| c.eq_ignore_ascii_case(&p)))
    };
    let prefix = ["https://", "http://", "www."].into_iter().find(|p| starts(p))?.len();
    let mut end = i + prefix;
    while end < s.len() && !s[end].is_whitespace() && !matches!(s[end], '<' | '>' | '"' | '`') {
        end += 1;
    }
    let count = |c: char, end: usize| s[i..end].iter().filter(|&&x| x == c).count();
    while end > i + prefix {
        let last = s[end - 1];
        let unpaired = match last {
            ')' => count('(', end) < count(')', end),
            ']' => count('[', end) < count(']', end),
            '.' | ',' | ';' | ':' | '!' | '?' | '\'' | '*' | '_' => true,
            _ => false,
        };
        if !unpaired {
            break;
        }
        end -= 1;
    }
    (end > i + prefix).then_some(end)
}

/// One character on screen, with what it belongs to.
#[derive(Clone)]
struct Cell {
    c: char,
    style: Style,
    link: Option<usize>,
}

fn cells(pieces: &[Piece]) -> Vec<Cell> {
    pieces.iter().flat_map(|p| p.text.chars().map(|c| Cell { c, style: p.style, link: p.link })).collect()
}

fn width_of(cells: &[Cell]) -> usize {
    cells.iter().map(|c| c.c.width().unwrap_or(0)).sum()
}

/// Rows at most `width` wide. With `words`, rows break after a space where
/// possible (a word longer than a row still breaks inside); spaces at a break
/// are dropped.
fn wrap_cells(cells: Vec<Cell>, width: usize, words: bool) -> Vec<Vec<Cell>> {
    let width = width.max(1);
    let mut rows = Vec::new();
    let mut row: Vec<Cell> = Vec::new();
    let mut w = 0;
    for cell in cells {
        let cw = cell.c.width().unwrap_or(0);
        if w + cw > width && !row.is_empty() {
            if words && cell.c == ' ' {
                rows.push(std::mem::take(&mut row));
                w = 0;
                continue;
            }
            let space = if words { row.iter().rposition(|c| c.c == ' ').filter(|&p| p > 0) } else { None };
            match space {
                Some(p) => {
                    let rest = row.split_off(p + 1);
                    row.pop();
                    rows.push(std::mem::replace(&mut row, rest));
                }
                None => rows.push(std::mem::take(&mut row)),
            }
            w = width_of(&row);
        }
        row.push(cell);
        w += cw;
    }
    rows.push(row);
    rows
}

/// Runs of cells in the same style and link, as pieces.
fn group(cells: Vec<Cell>) -> Vec<Piece> {
    let mut out: Vec<Piece> = Vec::new();
    for c in cells {
        match out.last_mut() {
            Some(p) if p.style == c.style && p.link == c.link => p.text.push(c.c),
            _ => out.push(Piece { text: c.c.to_string(), style: c.style, link: c.link }),
        }
    }
    out
}

/// `rich` as screen rows at most `width` wide.
pub(super) fn wrap_rich(rich: &Rich, width: usize) -> Vec<Vec<Piece>> {
    let mut rows = Vec::new();
    for line in &rich.lines {
        let lead_w: usize = line.lead.iter().map(|p| p.text.width()).sum();
        let body_w = width.saturating_sub(lead_w).max(1);
        for (i, row) in wrap_cells(cells(&line.body), body_w, !line.code).into_iter().enumerate() {
            let fill = body_w.saturating_sub(width_of(&row));
            let mut pieces = if i == 0 { line.lead.clone() } else { line.cont.clone() };
            pieces.extend(group(row));
            if line.code && fill > 0 {
                pieces.push(Piece::new(" ".repeat(fill), CODE_BLOCK));
            }
            rows.push(pieces);
        }
    }
    rows
}

/// A row's pieces as spans; the link numbered `hover` (under the mouse) stands out.
pub(super) fn spans(row: &[Piece], hover: Option<usize>) -> Vec<Span<'static>> {
    row.iter()
        .map(|p| {
            let style = if p.link.is_some() && p.link == hover { hovered(p.style) } else { p.style };
            Span::styled(p.text.clone(), style)
        })
        .collect()
}

/// Where links are on a row: (column, width, link), columns counted from the
/// row's start.
pub(super) fn link_spots(row: &[Piece]) -> Vec<(usize, usize, usize)> {
    let mut spots: Vec<(usize, usize, usize)> = Vec::new();
    let mut x = 0;
    for p in row {
        let w = p.text.width();
        if let Some(l) = p.link {
            match spots.last_mut() {
                Some((sx, sw, sl)) if *sl == l && *sx + *sw == x => *sw += w,
                _ => spots.push((x, w, l)),
            }
        }
        x += w;
    }
    spots
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rows as text, with styles marked: *bold*, /italic/, `code`, <link>.
    fn marked(text: &str, width: usize) -> Vec<String> {
        let r = rich(text, Style::new());
        wrap_rich(&r, width)
            .iter()
            .map(|row| {
                row.iter()
                    .map(|p| {
                        let m = p.style.add_modifier;
                        if p.link.is_some() {
                            format!("<{}>", p.text)
                        } else if p.style.bg == Some(Color::Indexed(236)) && p.style.fg == Some(Color::Indexed(180)) {
                            format!("`{}`", p.text)
                        } else if m.contains(Modifier::BOLD) {
                            format!("*{}*", p.text)
                        } else if m.contains(Modifier::ITALIC) {
                            format!("/{}/", p.text)
                        } else {
                            p.text.clone()
                        }
                    })
                    .collect()
            })
            .collect()
    }

    fn one(text: &str) -> String {
        marked(text, 200).join("|")
    }

    #[test]
    fn bold_italics_and_code() {
        assert_eq!(one("a **big** deal"), "a *big* deal");
        assert_eq!(one("so *very* _nice_"), "so /very/ /nice/");
        assert_eq!(one("run `cargo test` now"), "run `cargo test` now");
        assert_eq!(one("``a ` b``"), "`a ` b`");
        // Code keeps everything inside as typed.
        assert_eq!(one("`**not bold**`"), "`**not bold**`");
        // Italics inside bold, bold inside italics.
        assert_eq!(one("*a **b** c*"), "/a /*b*/ c/");
    }

    #[test]
    fn markers_that_dont_pair_stay_as_typed() {
        for s in ["2*3*4", "snake_case_name", "an ** unclosed", "**", "a * not italic *", "a_b", "x *y", "`tick"] {
            assert_eq!(one(s), s, "{s}");
        }
    }

    #[test]
    fn quotes_lists_and_code_blocks() {
        assert_eq!(marked("> wise words", 80), vec!["\u{258C} wise words"]);
        assert_eq!(marked("- one\n- two", 80), vec!["\u{2022} one", "\u{2022} two"]);
        assert_eq!(marked("1. first", 80), vec!["1. first"]);
        // A wrapped list item stays indented.
        assert_eq!(marked("- aaa bbb ccc", 9), vec!["\u{2022} aaa bbb", "  ccc"]);
        // Code blocks: fences hidden, contents as typed, filled to the width.
        let rows = marked("look:\n```rust\nlet x = *y*;\n```\ndone", 20);
        assert_eq!(rows[0], "look:");
        assert!(rows[1].starts_with(" let x = *y*;") && rows[1].chars().count() == 20, "{:?}", rows[1]);
        assert_eq!(rows[2], "done");
    }

    #[test]
    fn links_are_found_without_trailing_punctuation() {
        assert_eq!(one("see https://example.com/a)."), "see <https://example.com/a>).");
        assert_eq!(
            one("(https://en.wikipedia.org/wiki/Rust_(programming_language))"),
            "(<https://en.wikipedia.org/wiki/Rust_(programming_language)>)"
        );
        assert_eq!(one("www.example.org, ok"), "<www.example.org>, ok");
        assert_eq!(one("**https://x.io/a_b_c**"), "<https://x.io/a_b_c>");
        // Not a link: inside a word, or nothing after the scheme.
        assert_eq!(one("xhttps://a.b"), "xhttps://a.b");
        assert_eq!(one("https:// x"), "https:// x");
        // Markdown links are shown as typed; the address inside is still a link.
        assert_eq!(one("[bank](https://evil.example)"), "[bank](<https://evil.example>)");
        let l = links("go to HTTPS://Example.com:8080/x?y and http://a.b");
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].url, "HTTPS://Example.com:8080/x?y");
        assert_eq!(l[0].host, "Example.com");
    }

    #[test]
    fn hosts_are_what_the_link_really_leads_to() {
        // Everything before an @ is a user name, not where it goes.
        let l = &links("https://bank.com@evil.example/login")[0];
        assert_eq!(l.host, "evil.example");
        assert_eq!(l.ascii, None);
        // Letters from other alphabets that look like Latin ones are spelled out.
        let l = &links("https://\u{0440}\u{0430}ypal.com/")[0];
        let ascii = l.ascii.as_deref().unwrap_or_default();
        assert!(ascii.starts_with("xn--") && ascii.ends_with(".com"), "{ascii}");
        // ...and such a link is drawn red, not like a normal one.
        let r = rich("https://\u{0440}\u{0430}ypal.com/ or https://paypal.com/", Style::new());
        let rows = wrap_rich(&r, 80);
        let link_colors: Vec<_> = rows[0].iter().filter(|p| p.link.is_some()).map(|p| p.style.fg).collect();
        assert_eq!(link_colors, vec![Some(Color::LightRed), Some(Color::Cyan)]);
        assert_eq!(links("http://[::1]:80/")[0].host, "[::1]");
    }

    #[test]
    fn rows_break_between_words_and_find_their_links() {
        assert_eq!(marked("hello big world", 9), vec!["hello big", "world"]);
        assert_eq!(marked("abcdefghij", 4), vec!["abcd", "efgh", "ij"]);
        let r = rich("open https://a.example/x now", Style::new());
        let rows = wrap_rich(&r, 30);
        assert_eq!(link_spots(&rows[0]), vec![(5, 19, 0)]);
        // A link wrapped onto the next row is still found there.
        let r = rich("https://a.example/very/long/path", Style::new());
        let rows = wrap_rich(&r, 10);
        assert!(rows.len() > 1 && rows.iter().all(|row| link_spots(row) == vec![(0, width_of(&cells(row)), 0)]));
    }

    #[test]
    fn escape_sequences_never_get_through() {
        let r = rich("**\x1b[2Jbold** `\x1b]0;x\x07`\nhttps://a.b/\x1b[31m", Style::new());
        for row in wrap_rich(&r, 80) {
            for p in row {
                assert!(!p.text.chars().any(|c| c.is_control()), "{:?}", p.text);
            }
        }
        assert!(!r.links[0].url.contains('\x1b'));
    }
}
