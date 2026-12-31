//! API keys: typed once per computer, kept in the OS credential store.
//!
//! Windows Credential Manager, macOS Keychain, or Secret Service on Linux. Keys
//! are never read from the config file, the environment or the command line.

use std::fmt;

use crate::SourceId;

/// An API key that can't be printed by accident.
///
/// ```
/// use glorfindel_lookup::secrets::ApiKey;
/// let key = ApiKey::new("  s3cret \n").unwrap();
/// assert_eq!(format!("{key:?}"), "ApiKey(***)");
/// assert_eq!(key.expose(), "s3cret");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKey(String);

impl ApiKey {
    /// Trim and validate. Control characters and spaces are refused because
    /// the key is placed in an HTTP header.
    pub fn new(raw: &str) -> Result<Self, SecretError> {
        let key = raw.trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(SecretError::Invalid);
        }
        Ok(ApiKey(key.to_owned()))
    }

    /// The raw key. Call only when building a request header.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey(***)")
    }
}

/// Why a key could not be stored or read.
#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    /// Empty, or contains spaces or control characters.
    #[error("that does not look like an API key")]
    Invalid,
    /// The OS store refused or is unavailable.
    #[error("credential store: {0}")]
    Store(String),
}

/// Somewhere keys live.
pub trait SecretStore {
    /// `Ok(None)` when no key has been saved.
    fn get(&self, source: SourceId) -> Result<Option<ApiKey>, SecretError>;
    /// Save or replace.
    fn set(&self, source: SourceId, key: &ApiKey) -> Result<(), SecretError>;
}

/// The operating system's credential store.
#[cfg(feature = "keyring")]
#[derive(Debug, Default, Clone, Copy)]
pub struct OsStore;

#[cfg(feature = "keyring")]
impl OsStore {
    fn entry(source: SourceId) -> Result<keyring::Entry, SecretError> {
        keyring::Entry::new("glorfindel", source.name())
            .map_err(|e| SecretError::Store(e.to_string()))
    }
}

#[cfg(feature = "keyring")]
impl SecretStore for OsStore {
    fn get(&self, source: SourceId) -> Result<Option<ApiKey>, SecretError> {
        match Self::entry(source)?.get_password() {
            Ok(raw) => ApiKey::new(&raw).map(Some),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(SecretError::Store(e.to_string())),
        }
    }

    fn set(&self, source: SourceId, key: &ApiKey) -> Result<(), SecretError> {
        Self::entry(source)?
            .set_password(key.expose())
            .map_err(|e| SecretError::Store(e.to_string()))
    }
}

/// The same made-up key for every source, so that a test never uses a real one.
#[cfg(feature = "fake-services")]
#[derive(Debug, Default, Clone, Copy)]
pub struct DummyKeys;

#[cfg(feature = "fake-services")]
impl SecretStore for DummyKeys {
    fn get(&self, _: SourceId) -> Result<Option<ApiKey>, SecretError> {
        ApiKey::new("dummy-key").map(Some)
    }

    fn set(&self, _: SourceId, _: &ApiKey) -> Result<(), SecretError> {
        Err(SecretError::Store("this is a test build".into()))
    }
}

/// Where the programs find their keys.
#[cfg(all(feature = "keyring", not(feature = "fake-services")))]
pub const KEYS: OsStore = OsStore;

/// Where the programs find their keys: never the real ones in a test build.
#[cfg(feature = "fake-services")]
pub const KEYS: DummyKeys = DummyKeys;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_junk() {
        for bad in ["", "   ", "a b", "a\r\nX-Evil: 1", "kéy"] {
            assert!(
                matches!(ApiKey::new(bad), Err(SecretError::Invalid)),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn debug_never_leaks() {
        let key = ApiKey::new("hunter2").unwrap();
        assert!(!format!("{key:#?}").contains("hunter2"));
    }

    #[test]
    fn errors_describe_themselves() {
        assert!(
            SecretError::Store("locked".into())
                .to_string()
                .contains("locked")
        );
    }
}
