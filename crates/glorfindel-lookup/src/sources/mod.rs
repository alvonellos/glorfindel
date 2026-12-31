//! The places a hash can be looked up.

mod circl;
pub mod clamav;
#[cfg(feature = "nsrl")]
mod hashlist;
mod http;
mod malwarebazaar;
#[cfg(feature = "nsrl")]
mod nsrl;
mod virustotal;

pub use circl::Circl;
#[cfg(feature = "nsrl")]
pub use hashlist::{HashList, Imported, Stats};
pub use http::Http;
pub use malwarebazaar::MalwareBazaar;
#[cfg(feature = "nsrl")]
pub use nsrl::Nsrl;
pub use virustotal::{Quota, VirusTotal};

use std::time::Duration;

use crate::{Finding, Hash, SourceId};

/// Why a source could not answer. None of these mean the file is fine.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, thiserror::Error)]
#[serde(rename_all = "snake_case", tag = "kind", content = "detail")]
pub enum SourceError {
    /// Local or remote quota reached.
    #[error("rate limited, retry in {}s", .0.as_secs())]
    RateLimited(Duration),
    /// The API key was rejected.
    #[error("API key rejected")]
    Unauthorized,
    /// Network or database failure.
    #[error("transport: {0}")]
    Transport(String),
    /// A reply we don't understand.
    #[error("unexpected reply: {0}")]
    Protocol(String),
}

/// Something that can be asked about a hash. It gets nothing but the hash.
pub trait Source: Send + Sync {
    /// Identity, for logs and findings.
    fn id(&self) -> SourceId;

    /// Whether asking sends the hash off this machine.
    fn is_remote(&self) -> bool {
        true
    }

    /// `false` if this source can't search by this kind of digest.
    fn supports(&self, _hash: &Hash) -> bool {
        true
    }

    /// For local sources whose contents change, such as imported lists: ask
    /// again about a hash that missed before, without counting it as a query.
    fn recheck(&self, _hash: &Hash) -> Option<Result<Finding, SourceError>> {
        None
    }

    /// Ask. "Not found" is `Ok` with [`crate::Verdict::Unknown`].
    fn query(&self, hash: &Hash) -> Result<Finding, SourceError>;
}
