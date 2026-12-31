//! Runs the real queries on a real Windows machine. 2026-12-31 (Claude).
//! Compiled only on Windows, so a Windows CI runner is what proves the
//! PowerShell works. Read-only: the power plan is queried, never set.
#![cfg(windows)]
use glorfindel_checks::collect::{self, Os, Roots};
use glorfindel_checks::report::Report;
use glorfindel_checks::runner::SystemRunner;

fn roots() -> Roots {
    Roots {
        os: Os::Windows,
        home: std::env::var_os("USERPROFILE").expect("USERPROFILE").into(),
        system: r"C:\".into(),
    }
}

#[test]
fn startup_query_runs_and_finds_services() {
    let mut report = Report::default();
    collect::startup(&roots(), &SystemRunner, &mut report);
    let failed: Vec<_> = report
        .not_checked
        .iter()
        .filter(|s| s.starts_with("startup items"))
        .collect();
    assert!(failed.is_empty(), "{failed:?}");
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.subject.starts_with("service:"))
    );
}

#[test]
fn firewall_and_connection_queries_run() {
    let mut report = Report::default();
    collect::firewall(&roots(), &SystemRunner, &mut report);
    for prefix in ["firewall profiles", "connections"] {
        assert!(
            !report.not_checked.iter().any(|s| s.starts_with(prefix)),
            "{:?}",
            report.not_checked
        );
    }
}

#[test]
fn policy_query_and_power_plan_run() {
    let report = collect::all(&roots(), &SystemRunner, &[]);
    for prefix in ["browser policies", "power plan"] {
        assert!(
            !report.not_checked.iter().any(|s| s.starts_with(prefix)),
            "{:?}",
            report.not_checked
        );
    }
}
