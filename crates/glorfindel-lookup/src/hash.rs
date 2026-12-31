//! Validated digests and the file classes that may be looked up.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Digest algorithm, inferred from the length of the hex string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgo {
    /// 32 hex characters.
    Md5,
    /// 40 hex characters.
    Sha1,
    /// 64 hex characters.
    Sha256,
}

impl HashAlgo {
    /// Lower-case name as used in URLs.
    pub fn name(self) -> &'static str {
        match self {
            HashAlgo::Md5 => "md5",
            HashAlgo::Sha1 => "sha1",
            HashAlgo::Sha256 => "sha256",
        }
    }
}

/// Why a string is not a digest.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HashError {
    /// Not 32, 40 or 64 characters.
    #[error("a digest has 32, 40 or 64 hex characters, got {0}")]
    Length(usize),
    /// Contains something other than 0-9a-f.
    #[error("digest contains a non-hex character")]
    NotHex,
}

/// A hex digest, always lower case.
///
/// 2026-12-31 (Claude): this is the *only* thing remote sources accept. Because
/// it can only hold hex, a path or file content can't be smuggled into a URL.
///
/// ```
/// use glorfindel_lookup::{Hash, HashAlgo};
/// let h: Hash = "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709".parse().unwrap();
/// assert_eq!(h.algo(), HashAlgo::Sha1);
/// assert_eq!(h.as_str(), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
/// assert!("../../etc/passwd".parse::<Hash>().is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, std::hash::Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Hash(String);

impl TryFrom<String> for Hash {
    type Error = HashError;
    fn try_from(s: String) -> Result<Self, HashError> {
        s.parse()
    }
}

impl From<Hash> for String {
    fn from(h: Hash) -> String {
        h.0
    }
}

impl Hash {
    /// The lower-case hex digest.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Which algorithm produced a digest of this length.
    pub fn algo(&self) -> HashAlgo {
        match self.0.len() {
            32 => HashAlgo::Md5,
            40 => HashAlgo::Sha1,
            _ => HashAlgo::Sha256,
        }
    }
}

impl FromStr for Hash {
    type Err = HashError;

    fn from_str(s: &str) -> Result<Self, HashError> {
        if !matches!(s.len(), 32 | 40 | 64) {
            return Err(HashError::Length(s.len()));
        }
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HashError::NotHex);
        }
        Ok(Hash(s.to_ascii_lowercase()))
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What kind of file a hash came from, as decided by MIME detection upstream.
///
/// alvonellos's rule (2026-12-31): only scripts and executables are sent anywhere.
///
/// ```
/// use glorfindel_lookup::FileKind;
/// assert!(FileKind::Script.may_query_remote());
/// assert!(!FileKind::Other.may_query_remote());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileKind {
    /// PE, ELF, Mach-O and friends.
    Executable,
    /// Anything an interpreter runs.
    Script,
    /// Documents, media, data. Looked up only in local sources.
    Other,
}

impl FileKind {
    /// Whether a hash of this kind of file may be sent to a remote service.
    pub fn may_query_remote(self) -> bool {
        matches!(self, FileKind::Executable | FileKind::Script)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MD5: &str = "d41d8cd98f00b204e9800998ecf8427e";

    #[test]
    fn algorithm_follows_length() {
        for (len, algo, name) in [
            (32, HashAlgo::Md5, "md5"),
            (40, HashAlgo::Sha1, "sha1"),
            (64, HashAlgo::Sha256, "sha256"),
        ] {
            let h: Hash = "a".repeat(len).parse().unwrap();
            assert_eq!(h.algo(), algo);
            assert_eq!(h.algo().name(), name);
        }
    }

    #[test]
    fn rejects_bad_lengths() {
        for len in [0, 1, 31, 33, 39, 41, 63, 65, 128] {
            assert_eq!("a".repeat(len).parse::<Hash>(), Err(HashError::Length(len)));
        }
    }

    #[test]
    fn rejects_non_hex_and_injection() {
        for bad in ["g".repeat(32), format!("{}/?", &MD5[..30]), " ".repeat(32)] {
            assert_eq!(bad.parse::<Hash>(), Err(HashError::NotHex));
        }
    }

    #[test]
    fn normalises_case_and_displays() {
        let h: Hash = MD5.to_uppercase().parse().unwrap();
        assert_eq!(h.to_string(), MD5);
    }

    #[test]
    fn serde_validates_on_the_way_in() {
        let h: Hash = serde_json::from_str(&format!("\"{}\"", MD5)).unwrap();
        assert_eq!(serde_json::to_string(&h).unwrap(), format!("\"{MD5}\""));
        assert!(serde_json::from_str::<Hash>("\"../etc\"").is_err());
        assert_eq!(
            serde_json::to_string(&FileKind::Script).unwrap(),
            "\"script\""
        );
    }

    #[test]
    fn only_code_goes_remote() {
        assert!(FileKind::Executable.may_query_remote());
        assert!(FileKind::Script.may_query_remote());
        assert!(!FileKind::Other.may_query_remote());
    }
}
