//! The bearer token that guards both servers.
//!
//! Web pages can send requests to local servers, so loopback alone is not
//! enough. The token lives in a file only the current user should read. On Unix
//! it is created with mode `0600`; on Windows, keep it under the user profile
//! (for example `%LOCALAPPDATA%\glorfindel\api.token`) so it inherits that ACL.
// 2026-12-31 Claude: a file is easy to swap for the OS keychain later.
use std::{fmt, fs, io, io::Write, path::Path};

/// Length of a token in hex characters (32 random bytes).
pub const TOKEN_LEN: usize = 64;

/// A secret shared by the server and its local callers.
///
/// ```
/// let t = glorfindel_api::Token::generate().unwrap();
/// assert!(t.matches(t.expose()));
/// assert_eq!(format!("{t:?}"), "Token(***)");
/// ```
#[derive(Clone)]
pub struct Token(String);

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(***)")
    }
}

impl Token {
    /// A new random token from the operating system.
    pub fn generate() -> io::Result<Self> {
        let mut bytes = [0u8; TOKEN_LEN / 2];
        getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Self(bytes.iter().map(|b| format!("{b:02x}")).collect()))
    }

    /// Parses a stored token; surrounding whitespace is ignored.
    pub fn parse(s: &str) -> io::Result<Self> {
        let s = s.trim();
        if s.len() == TOKEN_LEN && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(Self(s.to_string()))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not a glorfindel token",
            ))
        }
    }

    /// Reads an existing token file, refusing one other users can read.
    pub fn load(path: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "token file is readable by other users; run chmod 600 on it",
                ));
            }
        }
        Self::parse(&fs::read_to_string(path)?)
    }

    /// Loads the token, creating the file (and its folder) on first use.
    pub fn load_or_create(path: &Path) -> io::Result<Self> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir)?;
        }
        if path.exists() {
            return Self::load(path);
        }
        let token = Self::generate()?;
        // Write a private temporary file first, so a crash never leaves a
        // half-written token at `path`.
        let mut temp = path.as_os_str().to_owned();
        temp.push(format!(".{}.tmp", &token.0[..16]));
        let temp = std::path::PathBuf::from(temp);
        write_private(&temp, &token.0)?;
        // A hard link never overwrites, so two starting servers agree on one
        // token. File systems without hard links get a direct exclusive write.
        let published = match fs::hard_link(&temp, path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
            Err(_) => write_private(path, &token.0),
        };
        let _ = fs::remove_file(&temp);
        match published {
            Ok(()) => Ok(token),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Self::load(path),
            Err(e) => Err(e),
        }
    }

    /// The secret text, for putting in a request.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Compares without stopping at the first different byte.
    pub fn matches(&self, candidate: &str) -> bool {
        let (a, b) = (self.0.as_bytes(), candidate.as_bytes());
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
    }
}

/// Creates a new file only this user can read; fails if it exists.
fn write_private(path: &Path, text: &str) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_differ_and_have_the_right_shape() {
        let (a, b) = (Token::generate().unwrap(), Token::generate().unwrap());
        assert_ne!(a.expose(), b.expose());
        assert_eq!(a.expose().len(), TOKEN_LEN);
        assert!(!a.matches(b.expose()));
        assert!(!a.matches(""));
        assert!(!a.matches(&a.expose()[1..]));
    }

    #[test]
    fn debug_never_prints_the_secret() {
        let t = Token::generate().unwrap();
        assert!(!format!("{t:?}").contains(t.expose()));
    }

    #[test]
    fn parse_rejects_junk() {
        for bad in [
            "",
            "abc",
            &"z".repeat(TOKEN_LEN),
            &"a".repeat(TOKEN_LEN + 1),
        ] {
            assert!(Token::parse(bad).is_err());
        }
        assert!(Token::parse(&format!("  {}\n", "a".repeat(TOKEN_LEN))).is_ok());
    }

    #[test]
    fn create_then_reuse() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/api.token");
        let first = Token::load_or_create(&path).unwrap();
        let second = Token::load_or_create(&path).unwrap();
        assert_eq!(first.expose(), second.expose());
        assert_eq!(Token::load(&path).unwrap().expose(), first.expose());
    }

    #[test]
    fn no_temporary_files_are_left_and_racers_agree() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.token");
        let tokens: Vec<String> = std::thread::scope(|s| {
            let racers: Vec<_> = (0..8)
                .map(|_| s.spawn(|| Token::load_or_create(&path).unwrap()))
                .collect();
            racers
                .into_iter()
                .map(|r| r.join().unwrap().expose().to_owned())
                .collect()
        });
        assert!(tokens.iter().all(|t| t == &tokens[0]));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn corrupt_file_is_an_error_not_a_new_token() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.token");
        Token::load_or_create(&path).unwrap();
        fs::write(&path, "junk").unwrap();
        assert!(Token::load_or_create(&path).is_err());
    }

    #[test]
    fn missing_file_and_unusable_path() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Token::load(&dir.path().join("none")).is_err());
        let file = dir.path().join("f");
        fs::write(&file, "x").unwrap();
        assert!(Token::load_or_create(&file.join("t")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn file_is_private_and_loose_files_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.token");
        Token::load_or_create(&path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let e = Token::load(&path).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    }
}
