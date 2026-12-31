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
    let text: String = text
        .chars()
        .map(|c| {
            if matches!(c, '\t' | '\r' | '\n') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let lower = text.to_ascii_lowercase();
    let net_use = lower.contains("net use ") || lower.contains("net.exe use ");
    let net_user = lower.contains("net user ") || lower.contains("net.exe user ");
    let mysql = lower.contains("mysql") || lower.contains("mariadb");
    let sshpass = lower.contains("sshpass");
    // The quote that is open where the current word starts.
    let mut within: Option<char> = None;
    for word in text.split(' ') {
        let outer = within;
        for c in word.chars().filter(|c| matches!(c, '"' | '\'')) {
            match within {
                None => within = Some(c),
                Some(open) if open == c => within = None,
                Some(_) => {}
            }
        }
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
            if matches!(
                lower.trim_matches(['"', '\'']),
                "bearer" | "basic" | "token" | "apikey"
            ) {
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
        // `net use` takes the password anywhere, so everything that is not plainly
        // a drive, share or switch is hidden.
        if net_use
            && !matches!(lower.as_str(), "net" | "use" | "*")
            && !word.starts_with(['/', '\\', '"'])
            && !(word.len() == 2 && word.ends_with(':'))
            && !lower.ends_with("net.exe")
        {
            out.push("<redacted>".into());
            continue;
        }
        // `net user name password`
        if net_user
            && out.len() >= 3
            && out[out.len() - 2].eq_ignore_ascii_case("user")
            && !word.starts_with('/')
        {
            out.push("<redacted>".into());
            continue;
        }
        if mysql && word.len() > 2 && word.starts_with("-p") {
            out.push("-p<redacted>".into());
            continue;
        }
        if sshpass && word == "-p" {
            hide_next = true;
            out.push(word.to_string());
            continue;
        }
        // `curl -u name:password`
        if out.last().is_some_and(|p| p == "-u" || p == "--user")
            && let Some((name, _)) = word.split_once(':')
        {
            out.push(format!("{name}:<redacted>"));
            continue;
        }
        // Connection strings and URL fragments carry several assignments in one word.
        if word.contains(';') || word.contains('#') {
            let (shown, open) = redact_parts(word, outer);
            closing = open;
            out.push(shown);
            continue;
        }
        if let Some((head, value)) = split_assignment(word)
            && is_secret_name(
                &head
                    .trim_start_matches(['-', '/', '"', '\''])
                    .to_ascii_lowercase(),
            )
        {
            // The quote may open before the name: "--password=two words"
            closing = open_quote(value)
                .or_else(|| open_quote(word))
                .or(outer.filter(|q| !value.contains(*q)));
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

/// Redacts each `name=value` between `;`, `&` and `#` separators. A quoted
/// secret may contain separators itself. If it does not end in this word, the
/// quote to wait for is returned too. `outer` is a quote opened in an earlier word.
fn redact_parts(word: &str, outer: Option<char>) -> (String, Option<char>) {
    let outer = outer.or_else(|| open_quote(word));
    let mut out = String::new();
    let mut rest = word;
    while !rest.is_empty() {
        let end = rest.find([';', '&', '#']).unwrap_or(rest.len());
        let body = &rest[..end];
        let secret =
            split_assignment(body).filter(|(head, _)| is_secret_name(&head.to_ascii_lowercase()));
        let Some((head, value)) = secret else {
            out += &redact_word(body);
            let after = (end + 1).min(rest.len());
            out += &rest[end..after];
            rest = &rest[after..];
            continue;
        };
        out += head;
        out += "=<redacted>";
        // The quote opens with the value, or just before the name.
        let quote = [value, head]
            .iter()
            .filter_map(|text| text.chars().next())
            .find(|c| matches!(c, '"' | '\''));
        let start = head.len() + 1 + usize::from(value.starts_with(['"', '\'']));
        if let Some(quote) = quote {
            let Some(close) = rest[start..].find(quote) else {
                return (out, Some(quote));
            };
            rest = &rest[start + close + 1..];
            // Anything glued to the closing quote is still part of the value.
            rest = &rest[rest.find([';', '&', '#']).unwrap_or(rest.len())..];
        } else {
            rest = &rest[end..];
            if rest.is_empty() {
                // The value may go on after a space, up to the outer quote.
                return (out, outer.filter(|q| !value.contains(*q)));
            }
        }
        if let Some(separator) = rest.chars().next() {
            out.push(separator);
            rest = &rest[1..];
        }
    }
    (out, None)
}

/// Credentials recognisable by shape: GitHub, Slack, AWS, common API keys and JWTs.
fn known_token(word: &str) -> bool {
    let word = word.trim_matches(['"', '\'']);
    [
        "ghp_",
        "gho_",
        "ghs_",
        "github_pat_",
        "sk-",
        "xoxb-",
        "xoxp-",
        "AKIA",
    ]
    .iter()
    .any(|p| word.starts_with(p) && word.len() >= p.len() + 8)
        || (word.starts_with("eyJ") && word.matches('.').count() == 2)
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
    if looks_random(word) || known_token(word) {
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
