//! Display safety: every string that came from another person passes through
//! here before it is stored or drawn, so a contact cannot inject terminal escape
//! sequences, reorder text with bidi controls, or hide text with invisible chars.

/// Max characters in a display name.
pub const MAX_NAME_CHARS: usize = 64;

/// Bidi controls and invisible format characters (never shown).
pub fn is_invisible_or_bidi(c: char) -> bool {
    matches!(c,
        '\u{061C}'                  // arabic letter mark
        | '\u{200B}'..='\u{200F}'   // zero-width space/joiners, LRM, RLM
        | '\u{202A}'..='\u{202E}'   // bidi embeddings / overrides
        | '\u{2060}'..='\u{2064}'   // word joiner, invisible operators
        | '\u{2066}'..='\u{2069}'   // bidi isolates
        | '\u{206A}'..='\u{206F}'   // deprecated format chars
        | '\u{FEFF}'                // BOM / zero-width no-break space
        | '\u{FFF9}'..='\u{FFFB}'   // interlinear annotation
        | '\u{E0000}'..='\u{E007F}' // tag characters
    )
}

/// Sanitize message text: keeps newlines, turns tabs and Unicode line/paragraph
/// separators into plain whitespace, and drops every other control character
/// (C0, DEL, C1 - which includes ESC and the 8-bit CSI), bidi controls and
/// invisible format characters.
pub fn sanitize_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\n' => out.push('\n'),
            '\r' => {
                // CRLF -> LF, lone CR -> LF (a lone CR could overwrite the line).
                if chars.peek() != Some(&'\n') {
                    out.push('\n');
                }
            }
            '\t' => out.push_str("    "),
            '\u{2028}' | '\u{2029}' => out.push('\n'),
            c if c.is_control() => {}
            c if is_invisible_or_bidi(c) => {}
            c => out.push(c),
        }
    }
    out
}

/// Sanitize a single-line value such as a display name: like [`sanitize_text`]
/// but with newlines collapsed to spaces, trimmed and length-capped.
pub fn sanitize_line(s: &str, max_chars: usize) -> String {
    let t = sanitize_text(s).replace('\n', " ");
    let t = t.trim();
    t.chars().take(max_chars).collect()
}

/// Make a file name someone sent us safe to show and to save: no paths, no
/// characters Windows or Linux reject, no reserved device names, no hidden
/// leading dot, bounded length.
pub fn sanitize_file_name(s: &str) -> String {
    const MAX: usize = 120;
    let base = s.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = sanitize_line(base, MAX)
        .chars()
        .map(|c| if matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|') { '_' } else { c })
        .collect();
    // Any kind of space counts: a no-break space at the start looks like a space.
    let edge = |c: char| c == '.' || c.is_whitespace();
    let trimmed = cleaned.trim_matches(edge);
    let stem = trimmed.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
    match (trimmed.is_empty(), reserved) {
        (true, _) => "file".into(),
        // Still at most MAX characters, with no dot or space at the end.
        (false, true) => format!("_{trimmed}").chars().take(MAX).collect::<String>().trim_end_matches(edge).to_string(),
        (false, false) => trimmed.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_are_made_safe() {
        assert_eq!(sanitize_file_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_file_name(r"C:\Windows\evil.exe"), "evil.exe");
        assert_eq!(sanitize_file_name("..."), "file");
        assert_eq!(sanitize_file_name(".bashrc"), "bashrc");
        assert_eq!(sanitize_file_name("con.txt"), "_con.txt");
        assert_eq!(sanitize_file_name("COM1"), "_COM1");
        assert_eq!(sanitize_file_name("a:b*c?.txt"), "a_b_c_.txt");
        assert_eq!(sanitize_file_name("rep\u{202E}fdp.exe"), "repfdp.exe");
        assert_eq!(sanitize_file_name("\x1b[2Jx.png"), "[2Jx.png");
        assert!(sanitize_file_name(&"a".repeat(500)).chars().count() <= 120);
    }

    /// A dot can't hide a no-break space behind it to start the name with.
    /// Cleaning a clean name changes nothing.
    #[test]
    fn file_names_have_no_space_of_any_kind_at_the_ends() {
        assert_eq!(sanitize_file_name(".\u{a0}x.txt"), "x.txt");
        assert_eq!(sanitize_file_name("x.txt\u{3000}."), "x.txt");
        let long_reserved = format!("CON.{}", "a".repeat(200));
        let once = sanitize_file_name(&long_reserved);
        assert!(once.starts_with("_CON.") && once.chars().count() == 120, "{once}");
        let edge_after_cut = format!("CON.{} b", "a".repeat(114));
        assert_eq!(sanitize_file_name(&edge_after_cut), format!("_CON.{}", "a".repeat(114)));
        for s in [".\u{a0}x", "CON. . x", &long_reserved, &edge_after_cut, " \u{2003}.", "a\u{a0}.\u{a0}b"] {
            let once = sanitize_file_name(s);
            assert_eq!(sanitize_file_name(&once), once, "{s:?}");
        }
    }

    fn assert_clean(s: &str) {
        for c in s.chars() {
            assert!(c == '\n' || !c.is_control(), "control char {:?} survived in {:?}", c, s);
            assert!(!is_invisible_or_bidi(c), "invisible char {:?} survived", c);
        }
    }

    #[test]
    fn strips_escape_sequences() {
        let evil = "hi\x1b[2J\x1b]0;pwned\x07\x1b]52;c;ZXZpbA==\x07\u{9b}31mred\x1bP+q\x1b\\";
        let s = sanitize_text(evil);
        assert_clean(&s);
        assert!(!s.contains('\x1b'));
        assert!(s.starts_with("hi"));
        // The printable remnants stay visible so the user sees something odd happened.
        assert!(s.contains("[2J"));
    }

    #[test]
    fn strips_bidi_and_invisibles() {
        let s = sanitize_text("abc\u{202E}fed\u{2066}x\u{200B}y\u{E0041}z");
        assert_eq!(s, "abcfedxyz");
    }

    #[test]
    fn normalises_line_endings() {
        assert_eq!(sanitize_text("a\r\nb\rc\td"), "a\nb\nc    d");
    }

    #[test]
    fn keeps_normal_unicode() {
        let s = "héllo 👋 世界 — ok";
        assert_eq!(sanitize_text(s), s);
    }

    #[test]
    fn names_are_single_line_and_capped() {
        let long: String = "x".repeat(200);
        assert_eq!(sanitize_line(&long, MAX_NAME_CHARS).chars().count(), MAX_NAME_CHARS);
        assert_eq!(sanitize_line("  Bob\n\x1b[31mEvil  ", 64), "Bob [31mEvil");
    }
}
