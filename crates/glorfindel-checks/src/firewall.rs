//! Firewall state and traffic (goal item 7).
//! 2026-12-31 (Claude): reports only. Turning on firewall logging changes the
//! system, so it is offered as an after-action instead of done silently.
use crate::report::{Finding, Severity};
use crate::startup::{field, rows};
use std::collections::BTreeMap;

const CHECK: &str = "firewall";
const ENABLE: &str = "Turn the firewall on";

/// Grades `Get-NetFirewallProfile` rows (all values stringified by the query).
pub fn windows_profiles(json: &str) -> Result<Vec<Finding>, String> {
    let list = rows(json)?;
    if list.is_empty() {
        return Err("no firewall profiles returned".into());
    }
    let mut out = Vec::new();
    for row in &list {
        let name = field(row, "name");
        let inbound = field(row, "inbound");
        let detail = format!(
            "enabled={} inbound={} outbound={}",
            field(row, "enabled"),
            inbound,
            field(row, "outbound")
        );
        if !field(row, "enabled").eq_ignore_ascii_case("true") {
            out.push(Finding::new(CHECK, Severity::Warn, &name, &detail).action(ENABLE));
        } else if inbound.eq_ignore_ascii_case("allow") {
            out.push(
                Finding::new(CHECK, Severity::Warn, &name, &detail)
                    .action("Set the default for incoming connections to Block"),
            );
        } else {
            out.push(Finding::new(CHECK, Severity::Info, &name, &detail));
        }
        if !field(row, "logblocked").eq_ignore_ascii_case("true") {
            out.push(
                Finding::new(
                    CHECK,
                    Severity::Review,
                    &name,
                    "dropped packets are not logged",
                )
                .action("Enable firewall logging to record incoming and outgoing traffic"),
            );
        }
    }
    Ok(out)
}

/// A socket seen on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    /// `in` for a listener, `out` for a connection to elsewhere.
    pub direction: &'static str,
    /// Local `address:port`.
    pub local: String,
    /// Remote `address:port`, empty for listeners.
    pub remote: String,
    /// Owning process, when the OS tells us.
    pub process: String,
}

/// Parses the Windows connection query (`state`, `local`, `remote`, `process`).
pub fn windows_connections(json: &str) -> Result<Vec<Connection>, String> {
    Ok(rows(json)?
        .iter()
        .map(|r| {
            let listening = field(r, "state").eq_ignore_ascii_case("listen");
            Connection {
                direction: if listening { "in" } else { "out" },
                local: field(r, "local"),
                remote: if listening {
                    String::new()
                } else {
                    field(r, "remote")
                },
                process: field(r, "process"),
            }
        })
        .collect())
}

/// Parses Linux `ss -tunapH` output.
pub fn ss(text: &str) -> Vec<Connection> {
    text.lines()
        .filter_map(|line| {
            let w: Vec<&str> = line.split_whitespace().collect();
            if w.len() < 6 {
                return None;
            }
            let listening = matches!(w[1], "LISTEN" | "UNCONN");
            let process = w.get(6).and_then(|p| p.split('"').nth(1)).unwrap_or("");
            Some(Connection {
                direction: if listening { "in" } else { "out" },
                local: w[4].into(),
                remote: if listening {
                    String::new()
                } else {
                    w[5].into()
                },
                process: process.into(),
            })
        })
        .collect()
}

fn loopback(address: &str) -> bool {
    address.starts_with("127.") || address.starts_with("[::1]") || address.starts_with("::1:")
}

/// Listeners reachable from the network become one review item per program, so
/// the after-action list stays readable. Everything else is inventory.
pub fn judge_connections(connections: &[Connection]) -> Vec<Finding> {
    let mut exposed: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut out = Vec::new();
    for c in connections {
        let process = if c.process.is_empty() {
            "unknown process"
        } else {
            &c.process
        };
        let local = c.local.strip_prefix("udp ").unwrap_or(&c.local);
        if c.direction == "in" && !loopback(local) {
            exposed.entry(process).or_default().push(&c.local);
        } else {
            let detail = format!("{} {} {}", c.direction, c.local, c.remote);
            out.push(Finding::new(CHECK, Severity::Info, process, &detail));
        }
    }
    for (process, addresses) in exposed {
        let detail = format!("listening on {}", addresses.join(", "));
        out.push(
            Finding::new(CHECK, Severity::Review, process, &detail)
                .action("Confirm this program should accept connections from the network"),
        );
    }
    out
}

/// Totals from the Windows `pfirewall.log`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Traffic {
    /// Packets per `direction action protocol port`.
    pub counts: BTreeMap<String, u64>,
    /// Lines that did not parse.
    pub bad_lines: u64,
}

/// Reads the W3C-style firewall log, using its `#Fields:` header to find columns.
///
/// ```
/// use glorfindel_checks::firewall::parse_log;
/// let t = parse_log("#Fields: action protocol dst-port path\nDROP TCP 445 RECEIVE\n");
/// assert_eq!(t.counts["RECEIVE DROP TCP 445"], 1);
/// ```
pub fn parse_log(text: &str) -> Traffic {
    let mut columns: Vec<String> = Vec::new();
    let mut traffic = Traffic::default();
    for line in text.lines() {
        if let Some(names) = line.strip_prefix("#Fields:") {
            columns = names.split_whitespace().map(String::from).collect();
            continue;
        }
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let values: Vec<&str> = line.split_whitespace().collect();
        let get = |name: &str| {
            let i = columns.iter().position(|c| c == name)?;
            values.get(i).copied()
        };
        match (get("path"), get("action"), get("protocol"), get("dst-port")) {
            (Some(path), Some(action), Some(proto), Some(port)) => {
                *traffic
                    .counts
                    .entry(format!("{path} {action} {proto} {port}"))
                    .or_default() += 1;
            }
            _ => traffic.bad_lines += 1,
        }
    }
    traffic
}

/// Linux: `ufw status` output.
pub fn ufw_status(text: &str) -> Finding {
    if text
        .lines()
        .any(|l| l.trim().eq_ignore_ascii_case("status: active"))
    {
        Finding::new(CHECK, Severity::Info, "ufw", "active")
    } else {
        Finding::new(CHECK, Severity::Warn, "ufw", "not active").action(ENABLE)
    }
}

/// macOS: `socketfilterfw --getglobalstate` output.
pub fn mac_firewall(text: &str) -> Finding {
    // State 1 is on, 2 is block-all; both contain "enabled".
    if text.contains("enabled") {
        Finding::new(CHECK, Severity::Info, "application firewall", "enabled")
    } else {
        Finding::new(CHECK, Severity::Warn, "application firewall", "disabled").action(ENABLE)
    }
}
