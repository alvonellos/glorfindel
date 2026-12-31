//! The little state that must survive a restart.
//!
//! 2026-12-31, Claude (for alvonellos). Why: a computer that forgets who it
//! voted for can vote twice in one term and create two leaders; one that forgets
//! the quota log can overspend. Idea: write to a temporary file, flush, rename,
//! so a power cut leaves either the old state or the new one.

use crate::{identity::NodeId, quota::QuotaLog};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    io::Write,
    path::PathBuf,
    sync::{Arc, Mutex},
};

/// Persisted node state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Durable {
    /// Incremented at every start; lets receivers reject packets from old runs.
    pub boot: u64,
    /// Latest election term seen.
    pub term: u64,
    /// Who got this computer's vote in `term`.
    pub voted_for: Option<NodeId>,
    /// Digest of the member list every member has been seen to hold.
    pub activated: Option<[u8; 32]>,
    /// Spent outside-service quota.
    pub quota: QuotaLog,
}

/// Somewhere to keep [`Durable`].
pub trait StateStore {
    /// Reads the saved state, or the default if none was ever saved.
    fn load(&self) -> io::Result<Durable>;
    /// Saves; must be durable before returning.
    fn save(&mut self, state: &Durable) -> io::Result<()>;
}

/// Keeps state in memory. Clones share it, which lets tests "restart" a node.
#[derive(Clone, Debug, Default)]
pub struct MemStore {
    state: Arc<Mutex<Durable>>,
    /// Makes every save fail, to test disk trouble.
    pub broken: Arc<std::sync::atomic::AtomicBool>,
}

impl StateStore for MemStore {
    fn load(&self) -> io::Result<Durable> {
        Ok(self
            .state
            .lock()
            .map_err(|_| io::Error::other("poisoned"))?
            .clone())
    }

    fn save(&mut self, state: &Durable) -> io::Result<()> {
        if self.broken.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(io::Error::other("disk full"));
        }
        *self
            .state
            .lock()
            .map_err(|_| io::Error::other("poisoned"))? = state.clone();
        Ok(())
    }
}

/// Keeps state in one file.
///
/// ```
/// use glorfindel_net::store::{Durable, FileStore, StateStore};
/// let path = std::env::temp_dir().join(format!("glf-doc-{}", std::process::id()));
/// let mut store = FileStore::new(path.clone());
/// store.save(&Durable { term: 3, ..Durable::default() }).unwrap();
/// assert_eq!(FileStore::new(path.clone()).load().unwrap().term, 3);
/// std::fs::remove_file(path).unwrap();
/// ```
#[derive(Clone, Debug)]
pub struct FileStore {
    path: PathBuf,
}

impl FileStore {
    /// State lives at `path`; its directory must exist.
    pub fn new(path: PathBuf) -> Self {
        FileStore { path }
    }
}

impl StateStore for FileStore {
    fn load(&self) -> io::Result<Durable> {
        match fs::read(&self.path) {
            // A damaged file is an error, not a fresh start: forgetting a vote
            // or spent quota is worse than refusing to run.
            Ok(bytes) => postcard::from_bytes(&bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Durable::default()),
            Err(e) => Err(e),
        }
    }

    fn save(&mut self, state: &Durable) -> io::Result<()> {
        let bytes = postcard::to_stdvec(state).map_err(io::Error::other)?;
        let tmp = self.path.with_extension("tmp");
        let mut file = fs::File::create(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, &self.path)?;
        // On Unix the rename itself is durable only once the folder is flushed.
        #[cfg(unix)]
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    }
}
