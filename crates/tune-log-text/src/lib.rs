//! Shared privacy and grouping rules on the collector and controller.
use regex::Regex;
use std::{borrow::Cow, sync::LazyLock};
pub const MAX_MESSAGE: usize = 1000;

/// JS の `\s`（と String.prototype.trim）が空白とみなす文字
pub const WS: &str = r"\t\n\x0B\x0C\r \x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}";

pub fn is_ws(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\x0B' | '\x0C' | '\r' | ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}' | '\u{FEFF}'
    )
}

/// String.prototype.trim
pub fn trim(s: &str) -> &str {
    s.trim_matches(is_ws)
}

/// UTF-16 単位の長さ（JS の length）
pub fn len16(s: &str) -> usize {
    s.chars().map(char::len_utf16).sum()
}

/// `s.slice(0, n)`（UTF-16 単位）。サロゲート対の途中で切れるときは U+FFFD にする
/// （JS の文字列を UTF-8 にしたとき＝ハッシュ・SQLite・画面と同じになる）
pub fn slice16(s: &str, n: usize) -> String {
    let mut out = String::new();
    let mut used = 0;
    for c in s.chars() {
        let w = c.len_utf16();
        if used + w > n {
            if used < n {
                out.push('\u{FFFD}');
            }
            break;
        }
        out.push(c);
        used += w;
    }
    out
}

fn re(p: &str) -> Regex {
    Regex::new(&p.replace("{WS}", WS)).expect("regex")
}

// 秘密らしいものを伏せる。ログは機体の外へ出る前提で扱う。
// JS の \b・\d・\s・大文字小文字無視（i）は ASCII／JS の空白の意味に合わせて書き換えてある
static REDACT: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    vec![
        (re(r"(?-u:\b)(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"), "<github-token>"),
        (re(r"(?-u:\b)sk-[A-Za-z0-9_-]{16,}"), "<api-key>"),
        (re(r"(?-u:\b)(AKIA|ASIA)[0-9A-Z]{16}(?-u:\b)"), "<aws-key>"),
        (re(r"(?-u:\b)ops_[A-Za-z0-9_-]{20,}"), "<op-token>"),
        (re(r"(?-u:\b)eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "<jwt>"),
        (re(r"((?i-u:Bearer|Basic))[{WS}]+[A-Za-z0-9._~+/=-]{12,}"), "${1} <redacted>"),
        (
            re(r#"(?-u:\b)((?i-u:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key))([{WS}]*[=:][{WS}]*)("[^"]*"|'[^']*'|[^{WS}]+)"#),
            "${1}${2}<redacted>",
        ),
    ]
});

/// 秘密らしい値を伏せ、1,000 文字（UTF-16 単位）で切る
pub fn redact(s: &str) -> String {
    let mut out = Cow::Borrowed(s);
    for (re, rep) in REDACT.iter() {
        // マッチしない規則では入力を借りたままにし、文字列全体のコピーを避ける。
        if let Cow::Owned(next) = re.replace_all(&out, *rep) {
            out = Cow::Owned(next);
        }
    }
    if len16(&out) > MAX_MESSAGE { slice16(&out, MAX_MESSAGE) + "…" } else { out.into_owned() }
}

static FP: LazyLock<[Regex; 6]> = LazyLock::new(|| {
    [
        re(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?"),
        re(r"0x[0-9a-f]+"),
        re(r#"[a-z]:\\[^{WS}"']+|/(?:users|home|private|var|tmp|applications|library|system)/[^{WS}"']*"#),
        re(r#""[^"]*"|'[^']*'"#),
        re(r"[0-9]+(\.[0-9]+)?"),
        re(r"[{WS}]+"),
    ]
});

pub fn normalized_message(message: &str) -> String {
    let lower = message.to_lowercase();
    let reps = ["<guid>", "<hex>", "<path>", "<q>", "<n>", " "];
    let mut norm = lower;
    for (re, rep) in FP.iter().zip(reps) {
        if let Cow::Owned(next) = re.replace_all(&norm, rep) {
            norm = next;
        }
    }
    slice16(trim(&norm), 400)
}
