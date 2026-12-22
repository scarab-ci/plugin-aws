//! Which text from outside is safe to log and to answer core with.
//!
//! AWS's answer to a signature it does not accept can hold the canonical
//! request, certificate included. So a text from AWS or the broker is quoted
//! only when it holds nothing that could be a certificate, a signature, a
//! hash or a token. Core has the same rule and leaves the plugin's
//! whole reason out of its log (`crates/scarab-server/src/exec/step_credential.rs` there).

/// The longest text quoted from an answer, in characters: it leaves room
/// for the error type and what to check in the 300 core keeps.
const MAX_QUOTED_CHARS: usize = 140;
/// The longest run of characters that is not taken for a secret
/// ([`holds_opaque_run`]). An error type name is held to it too.
pub const MAX_OPAQUE_RUN: usize = 31;

/// `text` on one line, without the characters that render as nothing.
pub fn one_line(text: &str) -> String {
    let visible: String = text
        .chars()
        .filter(|c| c.is_whitespace() || !is_invisible(*c))
        .collect();
    visible.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The first [`MAX_QUOTED_CHARS`] of [`one_line`] of `text`, or `None` when
/// it is empty, holds `exchange_token`, or holds an opaque run. The whole
/// line is checked, the part that is cut off included. It is checked as it
/// will be read: an invisible character may split a secret, and is gone from
/// the line.
pub fn quotable(text: &str, exchange_token: &str) -> Option<String> {
    let line = one_line(text);
    if line.is_empty() || line.contains(exchange_token) || holds_opaque_run(&line) {
        return None;
    }
    Some(line.chars().take(MAX_QUOTED_CHARS).collect())
}

/// Does `text` hold a run longer than [`MAX_OPAQUE_RUN`] that could be a
/// secret, as core judges it: any run of `[A-Za-z0-9+=]`, or one of
/// `[A-Za-z0-9+/=_-]` that mixes upper case, lower case and digits?
fn holds_opaque_run(text: &str) -> bool {
    let narrow = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '=');
    let wide = |c: char| narrow(c) || matches!(c, '/' | '_' | '-');
    let mixed = |run: &str| {
        run.bytes().any(|b| b.is_ascii_uppercase())
            && run.bytes().any(|b| b.is_ascii_lowercase())
            && run.bytes().any(|b| b.is_ascii_digit())
    };
    text.split(|c| !narrow(c))
        .any(|run| run.len() > MAX_OPAQUE_RUN)
        || text
            .split(|c| !wide(c))
            .any(|run| run.len() > MAX_OPAQUE_RUN && mixed(run))
}

/// Does `c` render as nothing, or rearrange the text around it? The set is
/// core's (`crates/scarab-server/src/base/text/mod.rs` there): controls,
/// format characters, separators and the other default-ignorable ones.
fn is_invisible(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061C}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFFB}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Kills: a secret that is whole again once the character that split it
    /// is gone, and the exchange token quoted because it has a short run.
    #[test]
    fn a_text_is_quoted_unless_it_holds_a_secret() {
        let token = "abc-def-ghi";
        let half = "A".repeat(20);
        let split = |by: &str| format!("key {half}{by}{half}");
        let rows = [
            (
                "plain",
                "Untrusted certificate.\n  Try again".into(),
                Some("Untrusted certificate. Try again"),
            ),
            ("empty", " \n\u{200b}".into(), None),
            ("a run of 40", split(""), None),
            ("split by a control character", split("\u{1}"), None),
            ("split by a zero-width space", split("\u{200b}"), None),
            ("split by a soft hyphen", split("\u{ad}"), None),
            (
                "two words of 20",
                format!("{half} {half}"),
                Some("AAAAAAAAAAAAAAAAAAAA AAAAAAAAAAAAAAAAAAAA"),
            ),
            ("mixed classes across `/` and `-`", "aB3/".repeat(8), None),
            (
                "a path of one class",
                "a-path/".repeat(6),
                Some("a-path/a-path/a-path/a-path/a-path/a-path/"),
            ),
            ("the exchange token", "no exchange abc-def-ghi".into(), None),
            (
                "the exchange token, split",
                "no exchange abc-\u{200b}def-ghi".into(),
                None,
            ),
            (
                "a run past the cut",
                format!("{}{}", "word ".repeat(40), split("")),
                None,
            ),
        ];
        for (row, text, expected) in rows {
            assert_eq!(quotable(&text, token).as_deref(), expected, "{row}");
        }
        assert_eq!(
            quotable(&"word ".repeat(40), token).unwrap().len(),
            MAX_QUOTED_CHARS
        );
    }
}
