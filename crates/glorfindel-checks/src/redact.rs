//! Secret scrubbing. 2026-12-31 (Claude): alvonellos asked that high-entropy secrets stay out of records.

/// Replaces values that look like secrets in free text.
///
/// ```
/// use glorfindel_checks::redact::redact;
/// assert_eq!(redact("app --token=abc123 go"), "app --token=<redacted> go");
/// assert_eq!(redact("https://u:pw@host/x?k=1"), "https://<redacted>@host/x?<redacted>");
/// ```
pub fn redact(text: &str) -> String {
    let mut hide_next = false;
    text.split(' ')
        .map(|word| {
            if hide_next && !word.is_empty() {
                hide_next = false;
                return "<redacted>".to_string();
            }
            let lower = word.to_ascii_lowercase();
            if is_secret_name(lower.trim_start_matches(['-', '/'])) && !word.contains(['=', ':']) {
                // "--password hunter2" form: the value is the following word.
                hide_next = word.starts_with('-') || word.starts_with('/');
                return word.to_string();
            }
            redact_word(word)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_secret_name(name: &str) -> bool {
    [
        "password", "passwd", "pwd", "token", "secret", "apikey", "api-key", "api_key", "key",
    ]
    .contains(&name)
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
    if let Some(eq) = word.find(['=', ':']) {
        let name = word[..eq]
            .trim_start_matches(['-', '/'])
            .to_ascii_lowercase();
        if is_secret_name(&name) && eq + 1 < word.len() {
            return format!("{}<redacted>", &word[..=eq]);
        }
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
        assert!(!is_secret_name("keyfile"));
    }
}
