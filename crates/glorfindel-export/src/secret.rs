//! Passwords live in the operating system's credential store, never in config.

use std::collections::HashMap;

use crate::Error;

/// Somewhere to look up a password.
pub trait SecretStore {
    /// The password for `account`, such as `user@nas`.
    fn get(&self, account: &str) -> Result<String, Error>;
    /// Save or replace it.
    fn set(&self, account: &str, password: &str) -> Result<(), Error>;
    /// Forget it.
    fn delete(&self, account: &str) -> Result<(), Error>;
}

/// Windows Credential Manager, macOS Keychain or the Linux kernel keyring.
///
/// The Linux keyring is cleared at reboot, so a Linux server must save the
/// password again after restarting.
pub struct Keychain;

impl Keychain {
    fn entry(account: &str) -> Result<keyring::Entry, Error> {
        keyring::Entry::new("glorfindel-export", account).map_err(|e| Error::Secret(e.to_string()))
    }
}

impl SecretStore for Keychain {
    fn get(&self, account: &str) -> Result<String, Error> {
        Self::entry(account)?
            .get_password()
            .map_err(|e| Error::Secret(e.to_string()))
    }

    fn set(&self, account: &str, password: &str) -> Result<(), Error> {
        Self::entry(account)?
            .set_password(password)
            .map_err(|e| Error::Secret(e.to_string()))
    }

    fn delete(&self, account: &str) -> Result<(), Error> {
        Self::entry(account)?
            .delete_credential()
            .map_err(|e| Error::Secret(e.to_string()))
    }
}

/// Keeps secrets in memory. For tests.
#[derive(Default)]
pub struct MemorySecrets(std::sync::Mutex<HashMap<String, String>>);

impl MemorySecrets {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl SecretStore for MemorySecrets {
    fn get(&self, account: &str) -> Result<String, Error> {
        self.map()
            .get(account)
            .cloned()
            .ok_or_else(|| Error::Secret(format!("no password saved for {account}")))
    }

    fn set(&self, account: &str, password: &str) -> Result<(), Error> {
        self.map().insert(account.into(), password.into());
        Ok(())
    }

    fn delete(&self, account: &str) -> Result<(), Error> {
        self.map().remove(account);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_get_replace_delete() {
        let s = MemorySecrets::default();
        assert!(matches!(s.get("a"), Err(Error::Secret(_))));
        s.set("a", "1").unwrap();
        s.set("a", "2").unwrap();
        assert_eq!(s.get("a").unwrap(), "2");
        s.delete("a").unwrap();
        assert!(s.get("a").is_err());
    }
}
