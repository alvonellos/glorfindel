//! Small command line front end, so the checks can be run before the TUI wires them in.
//! 2026-12-31 (Claude).
use glorfindel_checks::collect::{self, Os, Roots};
use glorfindel_checks::power;
use glorfindel_checks::runner::SystemRunner;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str =
    "usage: glorfindel-checks [--json | --set-high-performance | --restore-power | --help]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let os = Os::current();
    let home_var = if os == Os::Windows {
        "USERPROFILE"
    } else {
        "HOME"
    };
    let Some(home) = std::env::var_os(home_var).map(PathBuf::from) else {
        eprintln!("{home_var} is not set");
        return ExitCode::FAILURE;
    };
    let state = home.join(".glorfindel-power-plan");
    let system = if os == Os::Windows {
        PathBuf::from(std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()) + "\\")
    } else {
        PathBuf::from("/")
    };
    let changed = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] | ["--json"] => {
            let report = collect::all(&Roots { os, home, system }, &SystemRunner, &[]);
            if args.is_empty() {
                print!("{}", report.to_markdown());
            } else {
                match serde_json::to_string_pretty(&report) {
                    Ok(json) => println!("{json}"),
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            return ExitCode::SUCCESS;
        }
        ["--set-high-performance"] => power::set_high_performance(&SystemRunner, &state),
        ["--restore-power"] => power::restore(&SystemRunner, &state),
        ["--help"] => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => Err(USAGE.to_string()),
    };
    match changed {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
