//! DNS settings. 2026-12-31 (Claude): a changed resolver redirects every program,
//! not just the browser. Private and well-known public resolvers are expected.
use crate::report::{Finding, Severity};
use std::net::IpAddr;

/// Large public resolvers: Cloudflare, Google, Quad9, OpenDNS, AdGuard.
const PUBLIC: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "1.1.1.2",
    "1.0.0.2",
    "1.1.1.3",
    "1.0.0.3",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "94.140.14.14",
    "94.140.15.15",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2620:fe::fe",
    "2620:fe::9",
    "2620:119:35::35",
    "2620:119:53::53",
];

/// True for addresses that stay on this machine or its local network.
fn local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            // 100.64/10 is carrier-grade NAT, also used by VPNs such as Tailscale.
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || (a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback() || first & 0xffc0 == 0xfe80 || first & 0xfe00 == 0xfc00
        }
    }
}

/// Grades one configured resolver; `None` for Windows' unused IPv6 placeholders.
pub fn judge_server(adapter: &str, server: &str) -> Option<Finding> {
    let bare = server.split('%').next().unwrap_or(server).trim();
    if bare.to_ascii_lowercase().starts_with("fec0:0:0:ffff::") {
        return None;
    }
    let subject = format!("{adapter} uses {bare}");
    let Ok(ip) = bare.parse::<IpAddr>() else {
        return Some(
            Finding::new("dns", Severity::Review, &subject, "not an IP address")
                .action("Check the DNS setting of this network connection"),
        );
    };
    let known = PUBLIC.iter().any(|p| p.parse() == Ok(ip));
    Some(if known || local(ip) {
        Finding::new("dns", Severity::Info, &subject, "expected resolver")
    } else {
        Finding::new(
            "dns",
            Severity::Review,
            &subject,
            "public server that is not one of the well-known ones",
        )
        .action("Your internet provider's servers are normal; change it if you do not recognise it")
    })
}

/// Windows query rows (`adapter`, `server`).
pub fn windows(json: &str) -> Result<Vec<Finding>, String> {
    Ok(crate::startup::rows(json)?
        .iter()
        .filter_map(|r| {
            judge_server(
                &crate::startup::field(r, "adapter"),
                &crate::startup::field(r, "server"),
            )
        })
        .collect())
}

/// `/etc/resolv.conf`.
///
/// ```
/// use glorfindel_checks::dns::resolv_conf;
/// assert_eq!(resolv_conf("# x\nnameserver 192.168.1.1\nsearch lan\n").len(), 1);
/// ```
pub fn resolv_conf(text: &str) -> Vec<Finding> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next() == Some("nameserver")).then(|| w.next()).flatten()
        })
        .filter_map(|server| judge_server("system", server))
        .collect()
}

/// macOS `scutil --dns`, with repeats removed.
pub fn scutil(text: &str) -> Vec<Finding> {
    let mut servers: Vec<&str> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver["))
        .filter_map(|l| l.split_once(" : ").map(|(_, ip)| ip.trim()))
        .collect();
    servers.sort_unstable();
    servers.dedup();
    servers
        .iter()
        .filter_map(|s| judge_server("system", s))
        .collect()
}
