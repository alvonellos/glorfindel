//! Secret scrubbing. 2026-12-31 (Claude): alvonellos asked that high-entropy secrets stay out of records.

/// Replaces values that look like secrets in free text. It errs toward hiding:
/// losing part of a command line costs less than recording a password.
///
/// ```
/// use glorfindel_checks::redact::redact;
/// assert_eq!(redact("app --token=abc123 go"), "app --token=<redacted> go");
/// assert_eq!(redact("app --password \"two words\" go"), "app --password <redacted> go");
/// assert_eq!(redact("https://u:pw@host/x?k=1"), "https://<redacted>@host/x?<redacted>");
/// ```
pub fn redact(text: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut hide_next = false;
    // Set while inside a quoted secret that contains spaces.
    let mut closing: Option<char> = None;
    // `net use ... /user:name password` passes the password with no label.
    let lower = text.to_ascii_lowercase();
    let positional =
        lower.contains("net use ") || lower.contains("net.exe use ") || lower.contains("net user ");
    let mut seen_net_argument = false;
    for word in text.split(' ') {
        if let Some(quote) = closing {
            if word.contains(quote) {
                closing = None;
            }
            continue;
        }
        if word.is_empty() {
            out.push(String::new());
            continue;
        }
        let lower = word.to_ascii_lowercase();
        if hide_next {
            // "Authorization: Bearer X": keep the scheme, hide what follows it.
            if matches!(lower.trim_matches(['"', '\'']), "bearer" | "basic") {
                out.push(word.to_string());
                continue;
            }
            hide_next = false;
            closing = open_quote(word);
            out.push("<redacted>".into());
            continue;
        }
        let name = lower.trim_start_matches(['-', '/', '"', '\'']);
        if matches!(name, "bearer" | "basic") {
            hide_next = true;
            out.push(word.to_string());
            continue;
        }
        let flagged = word.starts_with(['-', '/']) || word.ends_with(':');
        if flagged
            && is_secret_name(name.trim_end_matches(':'))
            && !name.trim_end_matches(':').contains(['=', ':'])
        {
            hide_next = true;
            out.push(word.to_string());
            continue;
        }
        if positional {
            if lower.starts_with("/user:") {
                seen_net_argument = true;
            } else if seen_net_argument && !word.starts_with(['/', '\\']) {
                seen_net_argument = false;
                closing = open_quote(word);
                out.push("<redacted>".into());
                continue;
            }
            // `net user name password`
            if out.len() >= 3
                && out[out.len() - 2].eq_ignore_ascii_case("user")
                && !word.starts_with('/')
            {
                out.push("<redacted>".into());
                continue;
            }
        }
        if let Some((head, value)) = split_assignment(word)
            && is_secret_name(
                &head
                    .trim_start_matches(['-', '/', '"', '\''])
                    .to_ascii_lowercase(),
            )
        {
            closing = open_quote(value);
            out.push(format!(
                "{head}{}<redacted>",
                &word[head.len()..head.len() + 1]
            ));
            continue;
        }
        out.push(redact_word(word));
    }
    out.join(" ")
}

/// The quote character a value opens without closing.
fn open_quote(value: &str) -> Option<char> {
    let first = value.chars().next()?;
    (matches!(first, '"' | '\'') && !value[1..].contains(first)).then_some(first)
}

/// `name=value` or `name:value`, ignoring URLs and drive letters.
fn split_assignment(word: &str) -> Option<(&str, &str)> {
    if word.contains("://") {
        return None;
    }
    let at = word.find(['=', ':'])?;
    (at > 1 && at + 1 < word.len()).then(|| (&word[..at], &word[at + 1..]))
}

/// Matched by substring so that `--client-secret` and `AWS_SECRET_ACCESS_KEY` count.
fn is_secret_name(name: &str) -> bool {
    // Words that merely contain "key" or "pass".
    const HARMLESS: &[&str] = &[
        "keyfile",
        "keyboard",
        "keyring",
        "keychain",
        "keystore",
        "tokenizer",
        "passive",
        "bypass",
        "compass",
    ];
    if HARMLESS.iter().any(|h| name.contains(h)) {
        return false;
    }
    [
        "password",
        "passwd",
        "pwd",
        "pass",
        "token",
        "secret",
        "apikey",
        "api-key",
        "api_key",
        "access_key",
        "access-key",
        "authorization",
        "credential",
    ]
    .iter()
    .any(|k| name.contains(k))
        || name == "key"
        || name.ends_with("-key")
        || name.ends_with("_key")
}

fn redact_word(word: &str) -> String {
    if let Some(scheme) = word.find("://") {
        let (head, rest) = word.split_at(scheme + 3);
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        let authority = match authority.rfind('@') {
            Some(at) => format!("<redacted>{}", &authority[at..]),
            None => authority.to_string(),
        };
        let tail = match tail.find('?') {
            Some(q) => format!("{}?<redacted>", &tail[..q]),
            None => tail.to_string(),
        };
        return format!("{head}{authority}{tail}");
    }
    if looks_random(word) {
        return "<redacted>".into();
    }
    word.to_string()
}

/// Long, mixed-class, separator-free words are treated as keys. Paths and GUIDs are not.
fn looks_random(word: &str) -> bool {
    word.len() >= 32
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '_')
        && word.chars().any(|c| c.is_ascii_lowercase())
        && word.chars().any(|c| c.is_ascii_uppercase())
        && word.chars().any(|c| c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_means_long_and_mixed() {
        assert!(looks_random("aB3aB3aB3aB3aB3aB3aB3aB3aB3aB3aB"));
        // Each missing property alone is enough to leave a word readable.
        assert!(!looks_random("aB3aB3"));
        assert!(!looks_random("ab3ab3ab3ab3ab3ab3ab3ab3ab3ab3ab3a"));
        assert!(!looks_random("AB3AB3AB3AB3AB3AB3AB3AB3AB3AB3AB3A"));
        assert!(!looks_random("aBcaBcaBcaBcaBcaBcaBcaBcaBcaBcaBca"));
        assert!(!looks_random("aB3/aB3aB3aB3aB3aB3aB3aB3aB3aB3aB3"));
    }

    #[test]
    fn secret_names_are_exact() {
        assert!(is_secret_name("token"));
        assert!(!is_secret_name("tokenizer"));
        assert!(is_secret_name("client-secret"));
        assert!(is_secret_name("aws_secret_access_key"));
        assert!(!is_secret_name("keyfile"));
    }
}
