//! Keeping local paths and account addresses out of the error text a
//! Library answer carries.

use super::*;

/// Whether the outermost error is itself a file system or parse error, whose
/// text is OS or parser output rather than a sentence for the caller.
pub(crate) fn is_raw_fault(error: &anyhow::Error) -> bool {
    error
        .chain()
        .next()
        .is_some_and(|outer| outer.is::<std::io::Error>() || outer.is::<serde_json::Error>())
}

/// Whether an error text must be replaced by a fixed sentence before it
/// reaches a caller: it names an absolute local path.
pub(crate) fn hides_a_local_path(text: &str) -> bool {
    text_names_a_local_path(text)
}

/// Whether `text` names an absolute local path: a `/` that starts a word
/// (after a space, quote or bracket) and is followed by a name, or a Windows
/// drive path such as `C:\`. A URI such as `localhost://Users/x` and a
/// relative name such as `Documents/a.txt` do not count.
pub(super) fn text_names_a_local_path(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.iter().enumerate().any(|(at, &byte)| {
        let before = at.checked_sub(1).map(|i| bytes[i]);
        let after = bytes.get(at + 1).copied();
        let starts_word = matches!(
            before,
            None | Some(
                b' ' | b'"'
                    | b'\''
                    | b'('
                    | b'['
                    | b'{'
                    | b'<'
                    | b'|'
                    | b'@'
                    | b'`'
                    | b'='
                    | b':'
                    | b','
                    | b';'
                    | b'\t'
                    | b'\n'
            )
        );
        let file_uri_path =
            bytes[..at].ends_with(b"file://") || bytes[..at].ends_with(b"file://localhost");
        let unix = byte == b'/'
            && (starts_word || file_uri_path)
            && after.is_some_and(|next| {
                next.is_ascii_alphanumeric() || matches!(next, b'.' | b'_' | b'~')
            });
        let windows = byte == b':'
            && after == Some(b'\\')
            && before.is_some_and(|letter| letter.is_ascii_alphabetic());
        unix || windows
    })
}

/// D14 for a Marketplace buy (R31): the page never learns this Home's account.
/// A node's own sentence can name it ("insufficient funds ... address 0x…"),
/// and `detail` carries such sentences, so every `0x` + 40-hex run in `message`
/// and `detail` becomes `0x…`. Typed fields (`code`, `current`,
/// `buy_progress`) are left exactly as they are: they are built to carry no
/// account, and `current` names a seller the page was already shown.
pub(super) fn redact_account_addresses(response: &mut Value) {
    for key in ["message", "detail"] {
        if let Some(Value::String(text)) = response.get_mut(key) {
            *text = redact_evm_address_runs(text);
        }
    }
}

/// Replace every `0x` followed by at least 40 hex digits with `0x…`.
pub(super) fn redact_evm_address_runs(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    while index < bytes.len() {
        let is_prefix = bytes[index] == b'0' && matches!(bytes.get(index + 1), Some(b'x' | b'X'));
        if is_prefix {
            let digits = bytes[index + 2..]
                .iter()
                .take_while(|byte| byte.is_ascii_hexdigit())
                .count();
            if digits >= 40 {
                out.push_str("0x\u{2026}");
                index += 2 + digits;
                continue;
            }
        }
        let ch = text[index..].chars().next().unwrap_or('\u{fffd}');
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}
