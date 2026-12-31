//! What outside sources say about a file's contents.
//!
//! NOTE(2026-12-31, Claude): there is deliberately no "clean" or "safe". A
//! source can know a file, find nothing wrong with it, or never have seen it,
//! and none of those proves it harmless. A file nobody was asked about has no
//! opinion at all, which people see as "unknown".

use crate::meta::Millis;
use serde::{Deserialize, Serialize};

/// What one source says, from least to most worrying.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// The source lists it as published software, as NSRL and CIRCL do. Their
    /// lists include hacking tools, so this means "known" and not "good".
    Known,
    /// The source examined it and reported nothing.
    NoDetections,
    /// The source has never seen it.
    NotFound,
    /// The source has doubts, such as a few detections among many.
    Suspicious,
    /// The source says it is malware.
    Malicious,
}

const DAY: Millis = 24 * 60 * 60 * 1000;

impl State {
    /// Every state.
    pub const ALL: [State; 5] = [
        State::Known,
        State::NoDetections,
        State::NotFound,
        State::Suspicious,
        State::Malicious,
    ];

    /// How long an answer counts before the source is asked again.
    ///
    /// NOTE(2026-12-31, Claude): new malware is often unknown on its first day
    /// and detected a few days later, so reassuring answers age quickest. A bad
    /// verdict is repeated too, since false alarms get corrected. It stays in
    /// force until a newer answer replaces it.
    ///
    /// ```
    /// use glorfindel_core::verdict::State;
    /// assert!(State::NotFound.lasts() < State::Known.lasts());
    /// ```
    pub fn lasts(self) -> Millis {
        match self {
            State::NotFound => DAY,
            State::Suspicious => 3 * DAY,
            State::NoDetections => 7 * DAY,
            State::Malicious => 30 * DAY,
            State::Known => 90 * DAY,
        }
    }
}

/// One source's opinion about one content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Opinion {
    /// SHA-256 of the contents, in lowercase hex.
    pub sha256: String,
    /// Short name of the source, such as `virustotal`.
    pub source: String,
    /// What it says.
    pub state: State,
    /// More for people to read, such as `3 of 72 engines`.
    pub detail: String,
    /// Terms the answer came under, such as `CC0-1.0`. This decides whether it
    /// may ever be shared.
    pub license: String,
    /// When the source was asked.
    pub checked: Millis,
}

impl Opinion {
    /// Whether the source should be asked again by now.
    pub fn is_stale(&self, now: Millis) -> bool {
        now.saturating_sub(self.checked) >= self.state.lasts()
    }
}

/// The most worrying state among several opinions, or `None` for unknown.
///
/// ```
/// use glorfindel_core::verdict::{State, worst};
/// assert_eq!(worst([State::Known, State::Malicious]), Some(State::Malicious));
/// assert_eq!(worst([]), None);
/// ```
pub fn worst(states: impl IntoIterator<Item = State>) -> Option<State> {
    states.into_iter().max()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn being_known_never_outweighs_a_warning() {
        use State::{Known, Malicious, NoDetections, NotFound, Suspicious};
        assert_eq!(worst([Known, Suspicious, NoDetections]), Some(Suspicious));
        assert_eq!(worst([Known, NotFound]), Some(NotFound));
        assert!(Malicious > Suspicious);
    }

    #[test]
    fn stored_names_are_stable() {
        let text = serde_json::to_string(&State::NoDetections).unwrap();
        assert_eq!(text, "\"no_detections\"");
    }
}
