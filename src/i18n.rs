//! Languages.
//!
//! English is written in the code itself and is the lookup key:
//! `tr!("Deleted {name}.", name)` looks the sentence up in the chosen
//! language's file (`lang/<code>.toml`, built into the exe) and fills in the
//! named parts. A sentence a language doesn't have yet stays English, so a
//! missing translation is never a blank.
//!
//! - `tr!(text)` / `tr!(text, name, count = n)`: a text, its parts filled in.
//! - `tr_n!(n, one, other, …)`: a text that depends on a number. Each language
//!   has its own forms (Polish three), chosen by
//!   [`Language::plural_form`].
//! - `en!(text)`: marks English kept in a table (help, keys); it's translated
//!   where it's shown, with [`lookup`].
//!
//! The languages themselves are whatever files `lang/` holds when smail is
//! built: `build.rs` reads each file's header (`language.code`, `.name`,
//! `.date`, `.plurals`, `.draft`) and lists them, so adding a language is
//! adding its file and removing one is deleting it. English is built in.
//!
//! Adding or changing English never needs the language files touched: a text
//! a language doesn't have shows in English until someone translates it. A
//! test reads the source for these marks and checks the translations a file
//! does have: the right number of forms and the same `{parts}` as the English.

use std::cell::Cell;
use std::collections::HashMap;
use std::fmt::Display;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};

use serde::{Deserialize, Serialize};

/// What a language is, from its file's header (English's is below).
struct LangInfo {
    /// As config.toml, `--lang` and /language write it; also the file's name.
    code: &'static str,
    /// Its name in itself.
    name: &'static str,
    /// How a time on another day is written (chrono's format).
    date: &'static str,
    plurals: Plurals,
    /// Not yet read by a native speaker: /language says "draft translation".
    draft: bool,
    /// The whole language file.
    source: &'static str,
}

/// How a language picks the form of a text that depends on a number (Unicode
/// CLDR's rules for whole numbers). A language file names its rule in kebab
/// case (`language.plurals = "one-other"`); a language whose rule isn't here
/// needs a new variant, or smail doesn't build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plurals {
    /// 1, everything else.
    OneOther,
    /// 1; 2–4, 22–24… but not 12–14 ("few"); the rest ("many").
    Polish,
}

impl Plurals {
    fn forms(self) -> usize {
        match self {
            Plurals::OneOther => 2,
            Plurals::Polish => 3,
        }
    }

    fn form(self, n: u64) -> usize {
        let (n10, n100) = (n % 10, n % 100);
        let few = (2..=4).contains(&n10) && !(12..=14).contains(&n100);
        match self {
            Plurals::OneOther | Plurals::Polish if n == 1 => 0,
            Plurals::OneOther => 1,
            Plurals::Polish if few => 1,
            Plurals::Polish => 2,
        }
    }
}

const ENGLISH: LangInfo =
    LangInfo { code: "en", name: "English", date: "%b %d %H:%M", plurals: Plurals::OneOther, draft: false, source: "" };

// `COUNT` (English and the files) and `FILES`, made by build.rs from lang/.
include!(concat!(env!("OUT_DIR"), "/languages.rs"));

/// A language smail can speak: English (the default), then the files in
/// `lang/` by code.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Language(u8);

impl Language {
    pub const EN: Language = Language(0);

    pub const ALL: [Language; COUNT] = {
        let mut all = [Language::EN; COUNT];
        let mut i = 0;
        while i < COUNT {
            all[i] = Language(i as u8);
            i += 1;
        }
        all
    };

    fn info(self) -> &'static LangInfo {
        match self.0 {
            0 => &ENGLISH,
            i => &FILES[i as usize - 1],
        }
    }

    /// As config.toml, `--lang` and /language write it.
    pub fn code(self) -> &'static str {
        self.info().code
    }

    /// Its name in itself.
    pub fn native_name(self) -> &'static str {
        self.info().name
    }

    /// Every language's code, for the help: `en, de, et…`.
    pub fn codes() -> String {
        Language::ALL.map(Language::code).join(", ")
    }

    /// The language with this code or name (`et`, `Eesti`).
    pub fn from_code(s: &str) -> Option<Language> {
        let s = s.trim().to_lowercase();
        Language::ALL.into_iter().find(|l| l.code() == s || l.native_name().to_lowercase() == s)
    }

    /// The language file.
    fn source(self) -> &'static str {
        self.info().source
    }

    /// How a time on another day is written (chrono's format): `Dec 03 14:05`
    /// in English, day and month as numbers elsewhere.
    pub fn date_format(self) -> &'static str {
        self.info().date
    }

    /// Whether smail has its texts in this language yet (a file with only its
    /// header is listed as coming).
    pub fn available(self) -> bool {
        self == Language::EN || !catalogue(self).is_empty()
    }

    /// Whether a native speaker has read it. Until then /language says "draft".
    pub fn reviewed(self) -> bool {
        !self.info().draft
    }

    /// How many forms a text that depends on a number has.
    pub fn plural_forms(self) -> usize {
        self.info().plurals.forms()
    }

    /// Which of those forms goes with `n`.
    pub fn plural_form(self, n: u64) -> usize {
        self.info().plurals.form(n)
    }
}

impl std::fmt::Debug for Language {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl Serialize for Language {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.code())
    }
}

impl<'de> Deserialize<'de> for Language {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let code = String::deserialize(d)?;
        Language::from_code(&code).ok_or_else(|| serde::de::Error::custom(format!("no language {code:?}")))
    }
}

impl clap::ValueEnum for Language {
    fn value_variants<'a>() -> &'a [Self] {
        &Language::ALL
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(clap::builder::PossibleValue::new(self.code()).help(self.native_name()))
    }
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

thread_local! {
    /// A test's own language, so tests in other threads keep English.
    static OVERRIDE: Cell<Option<Language>> = const { Cell::new(None) };
}

/// Speak `lang` from now on (the whole program).
pub fn set(lang: Language) {
    CURRENT.store(lang.0, Ordering::Relaxed);
}

/// Speak `lang` in this thread only (tests).
pub fn set_for_this_thread(lang: Option<Language>) {
    OVERRIDE.with(|o| o.set(lang));
}

pub fn current() -> Language {
    OVERRIDE
        .with(Cell::get)
        .unwrap_or_else(|| Language::ALL[CURRENT.load(Ordering::Relaxed) as usize % Language::ALL.len()])
}

/// A language file: each English text and its forms (one, or one per plural form).
pub type Catalogue = HashMap<String, Vec<String>>;

/// Read a language file's texts (its `language` header is build.rs's).
pub fn parse(src: &str) -> Result<Catalogue, String> {
    let table: toml::Table = src.parse().map_err(|e| format!("{e}"))?;
    let mut out = Catalogue::new();
    for (k, v) in table {
        if k == "language" {
            continue;
        }
        let forms = match v {
            toml::Value::String(s) => vec![s],
            toml::Value::Array(a) => a
                .into_iter()
                .map(|f| match f {
                    toml::Value::String(s) => Ok(s),
                    other => Err(format!("{k:?}: a form that isn't text: {other}")),
                })
                .collect::<Result<_, _>>()?,
            other => return Err(format!("{k:?}: not text: {other}")),
        };
        if forms.is_empty() {
            return Err(format!("{k:?}: no text"));
        }
        out.insert(k, forms);
    }
    Ok(out)
}

fn catalogue(lang: Language) -> &'static Catalogue {
    static CACHE: [OnceLock<Catalogue>; COUNT] = [const { OnceLock::new() }; COUNT];
    CACHE[lang.0 as usize].get_or_init(|| parse(lang.source()).unwrap_or_default())
}

/// `en` in the current language, or `en` itself if it has no translation.
pub fn lookup(en: &str) -> &str {
    match catalogue(current()).get(en) {
        Some(forms) => &forms[0],
        None => en,
    }
}

/// The form of a number-dependent text that goes with `n`.
pub fn plural(n: u64, one: &'static str, other: &'static str) -> &'static str {
    let lang = current();
    match catalogue(lang).get(other) {
        Some(forms) => &forms[lang.plural_form(n).min(forms.len() - 1)],
        None if n == 1 => one,
        None => other,
    }
}

/// `text` with each `{name}` replaced by its value.
pub fn fill(text: &str, parts: &[(&str, &dyn Display)]) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let part = after.find('}').and_then(|close| {
            let name = &after[..close];
            parts.iter().find(|(k, _)| *k == name).map(|(_, v)| (v, close))
        });
        match part {
            Some((v, close)) => {
                out.push_str(&v.to_string());
                rest = &after[close + 1..];
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Marks a text kept in the chat history (a group notice), so it's shown in
/// whatever language smail speaks then: [`stored`] reads it back.
const STORED: char = '\u{1}';
const PART: char = '\u{2}';
const VALUE: char = '\u{3}';

/// A history text: its English and its parts, for [`stored`].
pub fn store(en: &str, parts: &[(&str, &dyn Display)]) -> String {
    let mut s = String::from(STORED);
    s.push_str(en);
    for (k, v) in parts {
        s.push(PART);
        s.push_str(k);
        s.push(VALUE);
        // A name can't carry the markers.
        s.extend(v.to_string().chars().filter(|c| !matches!(*c, STORED | PART | VALUE)));
    }
    s
}

/// A history text in the current language: [`store`]d ones translated and
/// filled in, plain ones as they are.
pub fn stored(text: &str) -> String {
    let Some(rest) = text.strip_prefix(STORED) else { return text.to_string() };
    let mut pieces = rest.split(PART);
    let en = pieces.next().unwrap_or_default();
    let parts: Vec<(&str, &str)> = pieces.filter_map(|p| p.split_once(VALUE)).collect();
    let parts: Vec<(&str, &dyn Display)> = parts.iter().map(|(k, v)| (*k, v as &dyn Display)).collect();
    fill(lookup(en), &parts)
}

/// A text in the current language; with names, filled in (see the module).
#[macro_export]
macro_rules! tr {
    ($en:literal $(,)?) => {
        $crate::i18n::lookup($en)
    };
    ($en:literal, $($k:ident $(= $v:expr)?),+ $(,)?) => {
        $crate::i18n::fill(
            $crate::i18n::lookup($en),
            &[$((stringify!($k), &$crate::__tr_part!($k $(= $v)?) as &dyn ::std::fmt::Display)),+],
        )
    };
}

/// A number-dependent text: `tr_n!(n, "{n} person", "{n} people", …)`.
#[macro_export]
macro_rules! tr_n {
    ($n:expr, $one:literal, $other:literal $(, $k:ident $(= $v:expr)?)* $(,)?) => {{
        let n = ($n) as u64;
        $crate::i18n::fill(
            $crate::i18n::plural(n, $one, $other),
            &[("n", &n as &dyn ::std::fmt::Display) $(, (stringify!($k), &$crate::__tr_part!($k $(= $v)?) as &dyn ::std::fmt::Display))*],
        )
    }};
}

/// A text for the chat history, translated when it's shown ([`store`]).
#[macro_export]
macro_rules! notice {
    ($en:literal $(, $k:ident $(= $v:expr)?)* $(,)?) => {
        $crate::i18n::store($en, &[$((stringify!($k), &$crate::__tr_part!($k $(= $v)?) as &dyn ::std::fmt::Display)),*])
    };
}

/// English kept in a table, translated where it's shown ([`lookup`]).
#[macro_export]
macro_rules! en {
    ($en:literal) => {
        $en
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __tr_part {
    ($k:ident) => {
        $k
    };
    ($k:ident = $v:expr) => {
        $v
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn plural_forms_follow_each_languages_rules() {
        // Examples from Unicode CLDR's plural rules.
        let cases: [(Plurals, &[u64], usize); 4] = [
            (Plurals::OneOther, &[1], 0),
            (Plurals::OneOther, &[0, 2, 11, 21], 1),
            (Plurals::Polish, &[1], 0),
            (Plurals::Polish, &[2, 3, 4, 22, 24, 102], 1),
        ];
        for (rule, ns, form) in cases {
            for &n in ns {
                assert_eq!(rule.form(n), form, "{rule:?} {n}");
            }
        }
        for n in [0, 5, 11, 12, 14, 21, 25, 111, 112] {
            assert_eq!(Plurals::Polish.form(n), 2, "polish {n}");
        }
        assert_eq!(lang("pl").plural_forms(), 3);
        for l in ["en", "et", "fi", "de"] {
            assert_eq!((lang(l).plural_form(1), lang(l).plural_form(2), lang(l).plural_form(0)), (0, 1, 1), "{l}");
        }
    }

    fn lang(code: &str) -> Language {
        Language::from_code(code).unwrap_or_else(|| panic!("no {code}"))
    }

    #[test]
    fn the_languages_are_the_files_in_lang() {
        let mut files: Vec<String> = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/lang"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "toml"))
            .map(|p| p.file_stem().unwrap().to_string_lossy().into_owned())
            .collect();
        files.sort();
        let codes: Vec<&str> = Language::ALL.iter().map(|l| l.code()).collect();
        assert_eq!(codes[0], "en");
        assert_eq!(codes[1..], files.iter().map(String::as_str).collect::<Vec<_>>()[..]);
        assert_eq!(Language::codes(), codes.join(", "));
        assert_eq!((lang("Eesti"), lang("et").native_name()), (lang("et"), "Eesti"));
        assert_eq!(lang("de").date_format(), "%-d.%-m. %H:%M");
        assert!(Language::EN.reviewed() && !lang("et").reviewed());
        // Its header isn't one of its texts.
        assert!(!catalogue(lang("et")).contains_key("language"));
    }

    #[test]
    fn parts_are_filled_in_and_unknown_braces_kept() {
        let name = "Bob";
        assert_eq!(fill("Deleted {name}.", &[("name", &name)]), "Deleted Bob.");
        assert_eq!(fill("{a}{b} {c} {", &[("a", &1), ("b", &"x")]), "1x {c} {");
        // The macros: shorthand, explicit values, numbers.
        let count = 3;
        assert_eq!(tr!("Deleted {name}.", name), "Deleted Bob.");
        assert_eq!(tr!("{who}: {count}", who = "Ann", count), "Ann: 3");
        assert_eq!(tr_n!(1, "{n} person", "{n} people"), "1 person");
        assert_eq!(tr_n!(count, "{n} person is in {g}", "{n} people are in {g}", g = "Trip"), "3 people are in Trip");
    }

    #[test]
    fn a_thread_can_speak_its_own_language() {
        set_for_this_thread(Some(lang("et")));
        assert_eq!(current(), lang("et"));
        let other = std::thread::spawn(current).join().unwrap();
        assert_eq!(other, Language::EN);
        set_for_this_thread(None);
    }

    /// The texts the source marks for translation: `tr!`, `tr_n!` (the
    /// "other" form is the key) and `en!`.
    fn source_texts() -> (BTreeSet<String>, BTreeSet<String>) {
        fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    files(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        /// The string literal at the start of `s` (after spaces), unescaped,
        /// and what follows it.
        fn literal(s: &str) -> Option<(String, &str)> {
            let s = s.trim_start();
            let mut chars = s.strip_prefix('"')?.char_indices();
            let mut out = String::new();
            while let Some((i, c)) = chars.next() {
                match c {
                    '"' => return Some((out, &s[i + 2..])),
                    '\\' => match chars.next()?.1 {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        '\\' => out.push('\\'),
                        '"' => out.push('"'),
                        '\'' => out.push('\''),
                        '\n' | '\r' => {
                            // A line continuation: the next line's leading spaces go too.
                            while chars.clone().next().is_some_and(|(_, c)| c.is_whitespace()) {
                                chars.next();
                            }
                        }
                        'u' => {
                            let mut hex = String::new();
                            chars.next(); // {
                            for (_, c) in chars.by_ref() {
                                if c == '}' {
                                    break;
                                }
                                hex.push(c);
                            }
                            out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                        }
                        other => panic!("unexpected escape \\{other}"),
                    },
                    c => out.push(c),
                }
            }
            None
        }
        let mut list = Vec::new();
        files(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut list);
        let (mut texts, mut plurals) = (BTreeSet::new(), BTreeSet::new());
        for path in list {
            let src = std::fs::read_to_string(&path).unwrap();
            if path.ends_with("i18n.rs") {
                continue;
            }
            for (mark, is_plural) in [("tr!(", false), ("en!(", false), ("notice!(", false), ("tr_n!(", true)] {
                for (at, _) in src.match_indices(mark) {
                    let after = &src[at + mark.len()..];
                    if is_plural {
                        // Skip the number: up to the first comma outside brackets.
                        let mut depth = 0;
                        let start = after
                            .char_indices()
                            .find(|&(_, c)| {
                                match c {
                                    '(' | '[' => depth += 1,
                                    ')' | ']' => depth -= 1,
                                    ',' if depth == 0 => return true,
                                    _ => {}
                                }
                                false
                            })
                            .map(|(i, _)| i + 1)
                            .expect("tr_n! with a number");
                        let (_one, rest) = literal(&after[start..]).expect("tr_n!'s one form");
                        let rest = rest.trim_start().strip_prefix(',').expect("tr_n!'s other form");
                        let (other, _) = literal(rest).expect("tr_n!'s other form");
                        plurals.insert(other);
                    } else if let Some((text, _)) = literal(after) {
                        texts.insert(text);
                    }
                }
            }
        }
        (texts, plurals)
    }

    /// The `{parts}` of a text.
    fn parts(s: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut rest = s;
        while let Some(open) = rest.find('{') {
            let after = &rest[open + 1..];
            match after.find('}') {
                Some(close) if after[..close].chars().all(|c| c.is_ascii_alphanumeric() || c == '_') => {
                    out.insert(after[..close].to_string());
                    rest = &after[close + 1..];
                }
                _ => rest = after,
            }
        }
        out
    }

    /// The translations a file has must fit their English. A text it doesn't
    /// have (new English) or no longer needs (changed English) is fine: the
    /// first shows in English, the second is never looked up. Both are only
    /// counted (`cargo test -- --nocapture` shows them).
    #[test]
    fn translations_fit_their_english() {
        let (texts, plurals) = source_texts();
        assert!(texts.len() > 50, "only {} texts found", texts.len());
        for lang in Language::ALL.into_iter().filter(|l| *l != Language::EN && l.available()) {
            let cat = parse(lang.source()).unwrap_or_else(|e| panic!("{lang:?}: {e}"));
            let mut problems = Vec::new();
            let mut unused = 0;
            for (k, forms) in &cat {
                let want = if plurals.contains(k) {
                    lang.plural_forms()
                } else if texts.contains(k) {
                    1
                } else {
                    unused += 1;
                    continue;
                };
                if forms.len() != want {
                    problems.push(format!("{} forms instead of {want}: {k:?}", forms.len()));
                }
                let mut want_parts = parts(k);
                if plurals.contains(k) {
                    want_parts.insert("n".into());
                }
                for f in forms {
                    let got = parts(f);
                    // A form may leave out the number ("one message" for 1).
                    if !got.is_subset(&want_parts) || want_parts.difference(&got).any(|p| p != "n") {
                        problems.push(format!("parts {got:?} instead of {want_parts:?}: {k:?} = {f:?}"));
                    }
                }
            }
            let missing = texts.iter().chain(&plurals).filter(|k| !cat.contains_key(*k)).count();
            println!(
                "{lang:?}: {} translated, {missing} still in English, {unused} no longer used",
                cat.len() - unused
            );
            assert!(problems.is_empty(), "{lang:?} ({} problems):\n{}", problems.len(), problems.join("\n"));
        }
    }

    /// For translators: every text, one per line (`T` or `P` for a plural,
    /// a tab, the text with `\n` for line breaks), into $SMAIL_TEXTS_OUT.
    #[test]
    #[ignore]
    fn list_texts() {
        let (texts, plurals) = source_texts();
        let line = |kind: &str, t: &String| format!("{kind}\t{}\n", t.replace('\\', "\\\\").replace('\n', "\\n"));
        let out: String = texts.iter().map(|t| line("T", t)).chain(plurals.iter().map(|t| line("P", t))).collect();
        std::fs::write(std::env::var("SMAIL_TEXTS_OUT").expect("SMAIL_TEXTS_OUT"), out).unwrap();
    }

    #[test]
    fn history_texts_are_shown_in_the_language_of_the_moment() {
        let who = "Bob\u{2}x\u{3}y";
        let kept = notice!("{who} joined.", who);
        assert_eq!(stored(&kept), "Bobxy joined.", "the markers can't be smuggled in");
        assert_eq!(stored("An old plain notice."), "An old plain notice.");
        assert_eq!(stored(&notice!("You left the group.")), "You left the group.");
    }

    #[test]
    fn a_translated_text_and_its_plurals_are_used() {
        let cat = parse("\"Settings\" = \"Seaded\"\n\"{n} people\" = [\"{n} inimene\", \"{n} inimest\"]").unwrap();
        assert_eq!(cat["Settings"], ["Seaded"]);
        assert!(parse("\"x\" = 3").is_err());
        assert!(parse("\"x\" = []").is_err());
    }
}
