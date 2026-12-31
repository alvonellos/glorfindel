//! Uploading one file to VirusTotal, by hand and with consent.
//!
//! 2026-12-31 (Claude, for alvonellos): uploaded files are shared with VirusTotal's
//! community and partners and cannot be taken back. Nothing automatic calls
//! this: it needs a [`Consent`], which only the typed word creates.

use crate::sources::{SourceError, VirusTotal};

/// The largest file the plain upload endpoint takes.
pub const MAX_BYTES: u64 = 32 * 1024 * 1024;

/// What a person must be told before agreeing.
pub const WARNING: &str = "Uploading shares the whole file with VirusTotal, its partners and \
its paying users. It cannot be taken back. Never upload documents, work files or anything private.";

/// Proof that a person agreed to one upload.
///
/// ```
/// use glorfindel_lookup::submit::Consent;
/// assert!(Consent::from_typed("upload\n").is_some());
/// assert!(Consent::from_typed("y").is_none());
/// ```
#[derive(Debug)]
pub struct Consent(());

impl Consent {
    /// Agreement is the word `upload`, typed in full.
    pub fn from_typed(answer: &str) -> Option<Self> {
        (answer.trim() == "upload").then_some(Consent(()))
    }
}

/// Upload one file's contents and return VirusTotal's analysis id. The consent
/// is used up.
pub fn upload(
    virustotal: &VirusTotal,
    name: &str,
    contents: &[u8],
    _consent: Consent,
) -> Result<String, SourceError> {
    if contents.len() as u64 > MAX_BYTES {
        return Err(SourceError::Protocol("file is larger than 32 MB".into()));
    }
    virustotal.send_file(name, contents)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::ApiKey;
    use crate::sources::Http;

    #[test]
    fn only_the_full_word_is_consent() {
        for no in ["", "y", "yes", "UPLOAD", "upload it"] {
            assert!(Consent::from_typed(no).is_none(), "{no}");
        }
        assert!(Consent::from_typed("  upload  ").is_some());
    }

    #[test]
    fn oversized_files_are_refused_before_any_connection() {
        let vt = VirusTotal::new(
            Http::new("http://127.0.0.1:1").unwrap(),
            ApiKey::new("k").unwrap(),
            3,
        );
        let big = vec![0; MAX_BYTES as usize + 1];
        let consent = Consent::from_typed("upload").unwrap();
        let result = upload(&vt, "big", &big, consent);
        assert!(matches!(result, Err(SourceError::Protocol(_))));
    }
}
