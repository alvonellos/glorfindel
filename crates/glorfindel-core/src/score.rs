//! One number from 0 to 100 for how much speaks against a file.
//!
//! NOTE(2026-12-31, alvonellos): files should be ticked for removal by a rule:
//! if a file's score is above some number, do something about it.
//!
//! NOTE(2026-12-31, Claude): the score is a plain sum that a person can check by
//! hand, not a model. Nothing ever lowers it. A source that finds nothing, or
//! lists a file as known, must not be able to hide what another source found,
//! because that is how someone would whitelist malware. Without any detection
//! the score is 0, so that being new or running is never held against a file.

use crate::filetype::disguised;
use crate::index::FileRecord;
use crate::meta::Millis;
use crate::paths::decode;
use crate::priority::Tier;
use crate::verdict::{Opinion, State};

/// For each source that calls the contents malware.
pub const MALICIOUS: u8 = 60;
/// For each source with doubts.
pub const SUSPICIOUS: u8 = 25;
/// For a program with a harmless-looking name, such as `invoice.pdf`.
pub const DISGUISED: u8 = 20;
/// For a program that is running or starts by itself.
pub const ACTIVE: u8 = 10;
/// For a file that changed in the 30 days before it was recorded.
pub const RECENT: u8 = 10;

const MONTH: Millis = 30 * 24 * 60 * 60 * 1000;

/// Add up what speaks against `file`, given every opinion about its contents.
///
/// ```
/// use glorfindel_core::{score::score, verdict::{Opinion, State}};
/// # use glorfindel_core::index::FileRecord;
/// # let file = FileRecord {
/// #     path: "/a".into(), content: None, problem: None, meta: None, tier: None, recorded: 0,
/// # };
/// # let opinion = |state| Opinion {
/// #     sha256: String::new(), source: "x".into(), state, detail: String::new(),
/// #     license: String::new(), checked: 0,
/// # };
/// assert_eq!(score(&file, &[opinion(State::NoDetections)]), 0);
/// assert_eq!(score(&file, &[opinion(State::Suspicious), opinion(State::Known)]), 25);
/// ```
pub fn score(file: &FileRecord, opinions: &[Opinion]) -> u8 {
    let against = opinions.iter().fold(0_u8, |sum, opinion| {
        sum.saturating_add(match opinion.state {
            State::Malicious => MALICIOUS,
            State::Suspicious => SUSPICIOUS,
            State::Known | State::NoDetections | State::NotFound => 0,
        })
    });
    if against == 0 {
        return 0;
    }
    let content = file.content.as_ref();
    let signs = [
        (
            content.is_some_and(|c| disguised(&decode(&file.path), &c.mime)),
            DISGUISED,
        ),
        (
            matches!(file.tier, Some(Tier::Running | Tier::Startup)),
            ACTIVE,
        ),
        (recent(file), RECENT),
    ];
    signs
        .iter()
        .filter(|(present, _)| *present)
        .fold(against, |sum, (_, points)| sum.saturating_add(*points))
        .min(100)
}

/// Measured from when the file was recorded and not from today, so that a score
/// does not drift while nobody looks.
fn recent(file: &FileRecord) -> bool {
    let changed = file.meta.as_ref().and_then(|m| m.changed.max(m.modified));
    changed.is_some_and(|at| file.recorded.saturating_sub(at) < MONTH)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashing::Digests;
    use crate::index::ContentRecord;
    use crate::meta::FileMeta;

    fn file(name: &str) -> FileRecord {
        FileRecord {
            path: format!("/home/me/{name}"),
            content: Some(ContentRecord {
                digests: Digests {
                    sha256: String::new(),
                    sha1: String::new(),
                    md5: String::new(),
                    ssdeep: None,
                },
                fast: String::new(),
                size: 1,
                mime: "application/vnd.microsoft.portable-executable".into(),
                secret: false,
            }),
            problem: None,
            meta: None,
            tier: Some(Tier::File),
            recorded: 100 * MONTH,
        }
    }

    fn says(states: &[State]) -> Vec<Opinion> {
        let opinion = |state: &State| Opinion {
            sha256: String::new(),
            source: "test".into(),
            state: *state,
            detail: String::new(),
            license: String::new(),
            checked: 0,
        };
        states.iter().map(opinion).collect()
    }

    fn changed(at: Millis) -> Option<FileMeta> {
        Some(FileMeta {
            size: 1,
            modified: Some(0),
            created: None,
            accessed: None,
            changed: Some(at),
            file_id: None,
        })
    }

    #[test]
    fn detections_add_up_and_stop_at_100() {
        let plain = file("tool.exe");
        for (states, expected) in [
            (&[][..], 0),
            (&[State::Suspicious], 25),
            (&[State::Suspicious, State::Suspicious], 50),
            (&[State::Malicious], 60),
            (&[State::Malicious, State::Suspicious], 85),
            (&[State::Malicious; 2], 100),
            (&[State::Malicious; 9], 100),
        ] {
            assert_eq!(score(&plain, &says(states)), expected, "{states:?}");
        }
    }

    #[test]
    fn a_good_word_never_lowers_it() {
        let plain = file("tool.exe");
        for good in [State::Known, State::NoDetections, State::NotFound] {
            assert_eq!(score(&plain, &says(&[State::Suspicious, good])), 25);
        }
    }

    #[test]
    fn each_sign_counts_once_a_source_has_doubts() {
        let doubt = says(&[State::Suspicious]);
        let mut bad = file("invoice.pdf");
        assert_eq!(score(&bad, &doubt), 45);
        bad.tier = Some(Tier::Startup);
        assert_eq!(score(&bad, &doubt), 55);
        bad.meta = changed(bad.recorded - MONTH + 1);
        assert_eq!(score(&bad, &doubt), 65);
        assert_eq!(score(&bad, &says(&[State::Malicious])), 100);
        assert_eq!(score(&bad, &[]), 0, "signs alone are not a detection");
    }

    #[test]
    fn old_files_are_not_recent_even_with_a_reset_date() {
        let doubt = says(&[State::Suspicious]);
        let mut old = file("tool.exe");
        old.meta = changed(old.recorded - MONTH);
        assert_eq!(score(&old, &doubt), 25);
        // `modified` was set back to 1970, but the change time gives it away.
        old.meta = changed(old.recorded);
        assert_eq!(score(&old, &doubt), 35);
        old.meta = None;
        assert_eq!(score(&old, &doubt), 25);
    }

    #[test]
    fn a_file_that_was_never_read_can_still_be_scored() {
        let mut unread = file("invoice.pdf");
        unread.content = None;
        assert_eq!(score(&unread, &says(&[State::Suspicious])), 25);
    }
}
