//! Findings and the after-action list (goal item 13).
//! 2026-12-31 (Claude): one flat list, because the TUI and the ledger both only need rows.
use serde::{Deserialize, Serialize};

/// How urgently a person should look. Ordering is `Info < Review < Warn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Inventory only.
    Info,
    /// Legitimate software does this too; a person should confirm.
    Review,
    /// Rarely legitimate.
    Warn,
}

/// One observation from one check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Which check produced it, e.g. `browser`, `startup`, `firewall`, `power`.
    pub check: String,
    /// See [`Severity`].
    pub severity: Severity,
    /// The item concerned (profile, task name, port).
    pub subject: String,
    /// What was seen.
    pub detail: String,
    /// What the person should do, when something is needed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

impl Finding {
    /// Builds a finding with no action. Text is passed through [`crate::redact::redact`]
    /// so that a token in a task's command line never reaches the ledger.
    pub fn new(check: &str, severity: Severity, subject: &str, detail: &str) -> Self {
        Finding {
            check: check.into(),
            severity,
            subject: crate::redact::redact(subject),
            detail: crate::redact::redact(detail),
            action: None,
        }
    }

    /// Attaches the step a person should take.
    pub fn action(mut self, action: &str) -> Self {
        self.action = Some(action.into());
        self
    }
}

/// All findings from a run.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// Findings in the order the checks ran.
    pub findings: Vec<Finding>,
    /// Checks that could not run. A silent skip would read as "clean", so they are listed.
    pub not_checked: Vec<String>,
}

impl Report {
    /// Appends one finding.
    pub fn push(&mut self, finding: Finding) {
        self.findings.push(finding);
    }

    /// Appends many findings.
    pub fn extend(&mut self, findings: impl IntoIterator<Item = Finding>) {
        self.findings.extend(findings);
    }

    /// Records a check that did not run, with the reason.
    pub fn skipped(&mut self, what: &str, why: &str) {
        self.not_checked.push(format!("{what}: {why}"));
    }

    /// Findings that need a person, most severe first (stable within a severity).
    pub fn after_actions(&self) -> Vec<&Finding> {
        let mut list: Vec<&Finding> = self
            .findings
            .iter()
            .filter(|f| f.action.is_some())
            .collect();
        list.sort_by_key(|f| std::cmp::Reverse(f.severity));
        list
    }

    /// Markdown rendering of the after-actions and anything not checked.
    ///
    /// ```
    /// use glorfindel_checks::report::Report;
    /// assert!(Report::default().to_markdown().contains("Nothing needs action."));
    /// ```
    pub fn to_markdown(&self) -> String {
        let mut out = String::from("# After-actions\n\n");
        let actions = self.after_actions();
        if actions.is_empty() {
            out.push_str("Nothing needs action.\n");
        }
        for f in actions {
            out.push_str(&format!(
                "- [ ] **{:?}** {} `{}`: {} ({})\n",
                f.severity,
                f.check,
                one_line(&f.subject),
                f.action.as_deref().unwrap_or_default(),
                one_line(&f.detail)
            ));
        }
        if !self.not_checked.is_empty() {
            out.push_str("\n## Not checked\n\n");
            for line in &self.not_checked {
                out.push_str(&format!("- {}\n", one_line(line)));
            }
        }
        out
    }
}

/// Names come from untrusted files; newlines and backticks would forge list entries.
fn one_line(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() || c == '`' { ' ' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::one_line;

    #[test]
    fn control_characters_and_backticks_become_spaces() {
        assert_eq!(one_line("a\r\nb`c\td\u{1b}e"), "a  b c d e");
        assert_eq!(one_line("é ok"), "é ok");
    }
}
