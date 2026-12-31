//! What to scan first.
//!
//! NOTE(2026-12-31, Claude): from the owner's rule 15. Running programs come
//! first, then startup items, then desktop shortcuts. Executables changed in the
//! last 30, 60 or 90 days move ahead of older ones. This order matters more than
//! speed, because VirusTotal's free tier allows only 500 lookups a day.

use crate::meta::{FileMeta, Millis};
use serde::{Deserialize, Serialize};

const DAY: Millis = 24 * 60 * 60 * 1000;

/// Broad groups, scanned in this order.
///
/// Folders have their own tiers because a folder must be opened before anything
/// inside it can be ranked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// The program file of a running process.
    Running = 0,
    /// Starts by itself: startup entries, services, scheduled tasks.
    Startup = 1,
    /// Reached by a shortcut on a desktop.
    Shortcut = 2,
    /// Opening a folder the user marked as important.
    HotFolder = 3,
    /// A program in an important folder.
    HotProgram = 4,
    /// Opening any other folder.
    Folder = 5,
    /// Any other program.
    Program = 6,
    /// Everything else in an important folder.
    HotFile = 7,
    /// Everything else.
    File = 8,
}

impl Tier {
    /// Every tier in scan order.
    pub const ALL: [Self; 9] = [
        Self::Running,
        Self::Startup,
        Self::Shortcut,
        Self::HotFolder,
        Self::HotProgram,
        Self::Folder,
        Self::Program,
        Self::HotFile,
        Self::File,
    ];

    /// The tier of a file found by walking folders.
    ///
    /// ```
    /// use glorfindel_core::priority::Tier;
    /// assert!(Tier::of_file(true, true) < Tier::of_file(false, true));
    /// assert!(Tier::of_file(false, true) < Tier::of_file(true, false));
    /// ```
    pub fn of_file(hot: bool, program: bool) -> Self {
        match (hot, program) {
            (true, true) => Self::HotProgram,
            (false, true) => Self::Program,
            (true, false) => Self::HotFile,
            (false, false) => Self::File,
        }
    }

    /// The tier of a folder.
    pub fn of_folder(hot: bool) -> Self {
        if hot { Self::HotFolder } else { Self::Folder }
    }

    /// The number stored in the queue.
    pub fn number(self) -> i64 {
        self as i64
    }

    /// The reverse of [`Tier::number`]. Unknown numbers go last.
    pub fn from_number(number: i64) -> Self {
        usize::try_from(number)
            .ok()
            .and_then(|n| Self::ALL.get(n).copied())
            .unwrap_or(Self::File)
    }
}

/// How recent a file is, from 0 (older than 90 days) to 7 (new this month).
///
/// Creation and modification dates decide. The access date only breaks ties,
/// because backups and scanners touch it too. A date in the future counts as
/// recent, since a wrong date is itself suspicious.
///
/// ```
/// use glorfindel_core::{meta::FileMeta, priority::recency};
/// let day = 86_400_000;
/// let file = FileMeta { modified: Some(100 * day), ..Default::default() };
/// assert_eq!(recency(&file, 120 * day), 6);
/// assert_eq!(recency(&file, 150 * day), 4);
/// assert_eq!(recency(&file, 180 * day), 2);
/// assert_eq!(recency(&file, 300 * day), 0);
/// ```
pub fn recency(meta: &FileMeta, now: Millis) -> i64 {
    let age = |time: Option<Millis>| time.map(|t| now - t);
    let written = [age(meta.modified), age(meta.created)]
        .into_iter()
        .flatten()
        .min();
    let bucket = match written {
        Some(age) if age <= 30 * DAY => 3,
        Some(age) if age <= 60 * DAY => 2,
        Some(age) if age <= 90 * DAY => 1,
        _ => 0,
    };
    let read_lately = age(meta.accessed).is_some_and(|age| age <= 30 * DAY);
    bucket * 2 + i64::from(read_lately)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_follow_the_order_and_round_trip() {
        for (i, tier) in Tier::ALL.into_iter().enumerate() {
            assert_eq!(tier.number(), i as i64);
            assert_eq!(Tier::from_number(i as i64), tier);
        }
        assert!(Tier::ALL.is_sorted());
        assert_eq!(Tier::from_number(99), Tier::File);
        assert_eq!(Tier::from_number(-1), Tier::File);
    }

    #[test]
    fn important_folders_open_first() {
        assert_eq!(Tier::of_folder(true), Tier::HotFolder);
        assert_eq!(Tier::of_folder(false), Tier::Folder);
        assert_eq!(Tier::of_file(false, false), Tier::File);
    }

    #[test]
    fn the_newest_of_created_and_modified_counts() {
        // A downloaded program keeps its old modification date but is new here.
        let downloaded = FileMeta {
            modified: Some(0),
            created: Some(1000 * DAY),
            ..Default::default()
        };
        assert_eq!(recency(&downloaded, 1001 * DAY), 6);
    }

    #[test]
    fn access_breaks_ties_only() {
        let read = FileMeta {
            accessed: Some(1000 * DAY),
            ..Default::default()
        };
        let written = FileMeta {
            modified: Some(920 * DAY),
            ..Default::default()
        };
        assert_eq!(recency(&read, 1000 * DAY), 1);
        assert!(recency(&written, 1000 * DAY) > recency(&read, 1000 * DAY));
    }

    #[test]
    fn future_and_missing_dates() {
        let future = FileMeta {
            modified: Some(2000 * DAY),
            ..Default::default()
        };
        assert_eq!(recency(&future, 1000 * DAY), 6);
        assert_eq!(recency(&FileMeta::default(), 1000 * DAY), 0);
    }
}
