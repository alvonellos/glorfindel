//! Browser checks (goal item 6): search settings, extensions, redirects.
//! 2026-12-31 (Claude). Only settings and extension manifests are read, never
//! history, cookies or saved logins.
use crate::report::{Finding, Severity};
use serde_json::Value;

/// Search and home-page hosts treated as expected. Matched on whole DNS labels.
pub const TRUSTED_SEARCH: &[&str] = &[
    "google.com",
    "bing.com",
    "duckduckgo.com",
    "search.brave.com",
    "yahoo.com",
    "ecosia.org",
    "startpage.com",
    "kagi.com",
    "qwant.com",
];

/// Permissions that let an extension read or rewrite traffic.
const RISKY: &[&str] = &[
    "<all_urls>",
    "*://*/*",
    "http://*/*",
    "https://*/*",
    "webRequest",
    "webRequestBlocking",
    "proxy",
    "nativeMessaging",
    "debugger",
    "cookies",
    "history",
    "management",
];

const CHECK: &str = "browser";

/// Extracts the lower-case host from a URL, ignoring credentials and port.
///
/// ```
/// use glorfindel_checks::browsers::host_of;
/// assert_eq!(host_of("https://google.com@evil.test:8/x").as_deref(), Some("evil.test"));
/// assert_eq!(host_of("about:blank"), None);
/// ```
pub fn host_of(url: &str) -> Option<String> {
    // Chrome stores Google's URL as a template rather than a literal host.
    let url = url.replace("{google:baseURL}", "https://google.com/");
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    let host = authority.rsplit('@').next()?.split(':').next()?;
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// True when the URL's host is a trusted domain or a sub-domain of one.
///
/// ```
/// use glorfindel_checks::browsers::is_trusted;
/// assert!(is_trusted("https://www.google.com/search?q=x"));
/// assert!(!is_trusted("https://evilgoogle.com/"));
/// ```
pub fn is_trusted(url: &str) -> bool {
    host_of(url).is_some_and(|host| {
        TRUSTED_SEARCH
            .iter()
            .any(|d| host == *d || host.ends_with(&format!(".{d}")))
    })
}

fn text<'a>(root: &'a Value, pointer: &str) -> Option<&'a str> {
    root.pointer(pointer)?.as_str().filter(|s| !s.is_empty())
}

fn setting(subject: &str, what: &str, url: &str) -> Finding {
    Finding::new(CHECK, Severity::Warn, subject, &format!("{what} is {url}"))
        .action("Check this setting in the browser and reset it if you did not choose it")
}

/// Search, home page, startup pages and proxy settings from a Chromium
/// `Preferences` or `Secure Preferences` file (Chrome, Edge, Brave, Opera).
/// Errors on malformed JSON so the caller can report "not checked".
pub fn chromium_settings(profile: &str, json: &str) -> Result<Vec<Finding>, String> {
    let root: Value = serde_json::from_str(json).map_err(|e| format!("{profile}: {e}"))?;
    let mut out = Vec::new();
    for (what, pointer) in [
        (
            "search engine",
            "/default_search_provider_data/template_url_data/url",
        ),
        ("search engine", "/default_search_provider/search_url"),
        ("home page", "/homepage"),
    ] {
        if let Some(url) = text(&root, pointer) {
            let is_web = url.contains("://") && !url.starts_with("chrome://");
            // Home button pointing at the new-tab page means the URL is unused.
            let unused = what == "home page"
                && root
                    .pointer("/homepage_is_newtabpage")
                    .and_then(Value::as_bool)
                    == Some(true);
            if is_web && !unused && !is_trusted(url) {
                out.push(setting(profile, what, url));
            }
        }
    }
    // restore_on_startup 4 means "open these pages"; other values ignore the list.
    if root
        .pointer("/session/restore_on_startup")
        .and_then(Value::as_i64)
        == Some(4)
    {
        let urls = root
            .pointer("/session/startup_urls")
            .and_then(Value::as_array);
        for url in urls.into_iter().flatten().filter_map(Value::as_str) {
            if !is_trusted(url) {
                out.push(setting(profile, "startup page", url));
            }
        }
    }
    if let Some("fixed_servers" | "pac_script") = text(&root, "/proxy/mode") {
        let target = text(&root, "/proxy/server")
            .or_else(|| text(&root, "/proxy/pac_url"))
            .unwrap_or("unspecified");
        out.push(setting(profile, "browser proxy", target));
    }
    Ok(out)
}

/// One installed extension, as much as the manifest says about it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Extension {
    /// Store or add-on identifier.
    pub id: String,
    /// Display name (may be a `__MSG_` placeholder for Chromium).
    pub name: String,
    /// Version string.
    pub version: String,
    /// Declared permissions and host permissions.
    pub permissions: Vec<String>,
    /// Why it did not come through the store, if it did not.
    pub sideloaded: Option<String>,
}

fn strings(value: Option<&Value>) -> impl Iterator<Item = String> + '_ {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(String::from)
}

/// Extensions recorded in a Chromium preferences file under `extensions.settings`.
/// Component extensions that ship with the browser are left out.
pub fn chromium_extensions(json: &str) -> Result<Vec<Extension>, String> {
    let root: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let Some(all) = root
        .pointer("/extensions/settings")
        .and_then(Value::as_object)
    else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for (id, entry) in all {
        // Values are Chromium's ManifestLocation enum.
        let sideloaded = match entry.get("location").and_then(Value::as_i64) {
            Some(5 | 10) => continue,
            Some(2 | 6) => Some("added by another program (external file)"),
            Some(3) => Some("added through the Windows registry"),
            Some(4 | 8) => Some("loaded unpacked or from the command line"),
            Some(7 | 9) => Some("forced by policy"),
            _ => None,
        };
        let manifest = entry.get("manifest");
        // Stubs left behind by removed extensions carry neither; they are not installed.
        if manifest.is_none() && entry.get("location").is_none() {
            continue;
        }
        // Unpacked extensions have no stored manifest, so their folder is the best name.
        let path = entry.get("path").and_then(Value::as_str).unwrap_or("");
        let field = |name: &str| {
            manifest
                .and_then(|m| m.get(name))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let mut permissions: Vec<String> =
            strings(manifest.and_then(|m| m.get("permissions"))).collect();
        permissions.extend(strings(manifest.and_then(|m| m.get("host_permissions"))));
        // Content scripts read and rewrite pages without any listed permission.
        let scripts = manifest
            .and_then(|m| m.get("content_scripts"))
            .and_then(Value::as_array);
        for script in scripts.into_iter().flatten() {
            permissions.extend(strings(script.get("matches")));
        }
        // What the browser actually granted; the only record for unpacked extensions.
        for granted in ["active_permissions", "granted_permissions"] {
            for kind in ["api", "explicit_host", "scriptable_host"] {
                permissions.extend(strings(entry.get(granted).and_then(|g| g.get(kind))));
            }
        }
        permissions.sort();
        permissions.dedup();
        out.push(Extension {
            id: id.clone(),
            name: Some(field("name"))
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| path.into()),
            version: field("version"),
            permissions,
            sideloaded: sideloaded.map(String::from),
        });
    }
    Ok(out)
}

/// Extensions from Firefox's `extensions.json`; themes and built-ins are left out.
pub fn firefox_extensions(json: &str) -> Result<Vec<Extension>, String> {
    let root: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let addons = root.get("addons").and_then(Value::as_array);
    Ok(addons
        .into_iter()
        .flatten()
        .filter(|a| a.get("type").and_then(Value::as_str) == Some("extension"))
        .filter(|a| {
            let at = a.get("location").and_then(Value::as_str).unwrap_or("");
            !at.starts_with("app-builtin") && !at.starts_with("app-system")
        })
        .map(|a| {
            let get = |p: &str| text(a, p).unwrap_or("").to_string();
            let mut permissions: Vec<String> =
                strings(a.pointer("/userPermissions/permissions")).collect();
            permissions.extend(strings(a.pointer("/userPermissions/origins")));
            // signedState below 1 means missing or broken Mozilla signature.
            let unsigned = a
                .get("signedState")
                .and_then(Value::as_i64)
                .is_some_and(|s| s < 1);
            Extension {
                id: get("/id"),
                name: get("/defaultLocale/name"),
                version: get("/version"),
                permissions,
                sideloaded: if unsigned {
                    Some("not signed by Mozilla".to_string())
                } else if a.get("foreignInstall").and_then(Value::as_bool) == Some(true)
                    || get("/location").starts_with("winreg")
                {
                    Some("added by another program".to_string())
                } else {
                    None
                },
            }
        })
        .collect())
}

/// Grades one extension. `known_bad` comes from the caller's ledger; this crate
/// deliberately ships no block list of its own.
pub fn judge_extension(profile: &str, ext: &Extension, known_bad: &[String]) -> Finding {
    let subject = format!("{profile}: {} ({})", ext.name, ext.id);
    let risky: Vec<&str> = ext
        .permissions
        .iter()
        .map(String::as_str)
        .filter(|p| RISKY.contains(p))
        .collect();
    let detail = format!(
        "version {}; broad permissions [{}]",
        ext.version,
        risky.join(", ")
    );
    if known_bad.iter().any(|b| b.eq_ignore_ascii_case(&ext.id)) {
        Finding::new(
            CHECK,
            Severity::Warn,
            &subject,
            &format!("on the known-bad list; {detail}"),
        )
        .action("Remove this extension")
    } else if let Some(why) = &ext.sideloaded {
        Finding::new(CHECK, Severity::Warn, &subject, &format!("{why}; {detail}"))
            .action("Remove it unless you installed it on purpose")
    } else if !risky.is_empty() {
        Finding::new(CHECK, Severity::Review, &subject, &detail)
            .action("Confirm you use this extension")
    } else {
        Finding::new(CHECK, Severity::Info, &subject, &detail)
    }
}

/// Reads `user_pref("name", value);` lines from Firefox `prefs.js`.
pub fn firefox_prefs(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let body = line
                .trim()
                .strip_prefix("user_pref(\"")?
                .strip_suffix(");")?;
            let (name, value) = body.split_once("\",")?;
            Some((name.to_string(), value.trim().trim_matches('"').to_string()))
        })
        .collect()
}

/// Home page, search and proxy settings from `prefs.js`.
pub fn firefox_settings(profile: &str, prefs: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (name, value) in firefox_prefs(prefs) {
        match name.as_str() {
            // Several home pages are stored separated by '|'.
            "browser.startup.homepage" => {
                for url in value.split('|').filter(|u| u.contains("://")) {
                    if !is_trusted(url) {
                        out.push(setting(profile, "home page", url));
                    }
                }
            }
            "keyword.URL" | "browser.newtab.url" if value.contains("://") => {
                if !is_trusted(&value) {
                    out.push(setting(profile, &name, &value));
                }
            }
            // 1 = manual proxy, 2 = automatic configuration URL.
            "network.proxy.type" if value == "1" || value == "2" => {
                out.push(setting(profile, "proxy mode", &value));
            }
            "network.proxy.autoconfig_url" | "network.proxy.http" | "network.proxy.ssl"
                if !value.is_empty() =>
            {
                out.push(setting(profile, &name, &value));
            }
            _ => {}
        }
    }
    out
}

/// Redirect check on a hosts file (Windows, Linux and macOS share the format).
///
/// ```
/// use glorfindel_checks::browsers::hosts_file;
/// let found = hosts_file("127.0.0.1 localhost\n10.9.9.9 www.google.com # hi\n");
/// assert_eq!(found.len(), 1);
/// ```
pub fn hosts_file(content: &str) -> Vec<Finding> {
    const SENSITIVE: &[&str] = &[
        "google.com",
        "bing.com",
        "microsoft.com",
        "windowsupdate.com",
        "apple.com",
        "mozilla.org",
        "virustotal.com",
        "malwarebytes.com",
        "paypal.com",
        "github.com",
    ];
    const LOCAL: &[&str] = &[
        "localhost",
        "localhost.localdomain",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-localnet",
        "ip6-mcastprefix",
        "ip6-allnodes",
        "ip6-allrouters",
    ];
    let mut out = Vec::new();
    for line in content.trim_start_matches('\u{feff}').lines() {
        let mut parts = line.split('#').next().unwrap_or("").split_whitespace();
        let Some(address) = parts.next() else {
            continue;
        };
        for name in parts {
            let name = name.to_ascii_lowercase();
            if LOCAL.contains(&name.as_str()) {
                continue;
            }
            let sensitive = SENSITIVE
                .iter()
                .any(|d| name == *d || name.ends_with(&format!(".{d}")));
            // Ad blockers map thousands of names to a sink; that is not a redirect
            // unless the name is one a person or an updater needs.
            let sink = matches!(address, "0.0.0.0" | "127.0.0.1" | "::" | "::1");
            let severity = match (sensitive, sink) {
                (true, _) => Severity::Warn,
                (false, false) => Severity::Review,
                (false, true) => continue,
            };
            out.push(
                Finding::new(
                    "redirect",
                    severity,
                    &name,
                    &format!("hosts file sends it to {address}"),
                )
                .action("Remove the hosts entry unless you added it"),
            );
        }
    }
    out
}

/// Windows policy and system-proxy values (`source`, `name`, `value`): the usual way a
/// hijacker locks a search engine or redirects traffic without touching the profile.
pub fn windows_redirects(json: &str) -> Result<Vec<Finding>, String> {
    let list = crate::startup::rows(json)?;
    let get = crate::startup::field;
    let proxy_on = list
        .iter()
        .any(|r| get(r, "name") == "ProxyEnable" && get(r, "value") == "1");
    let mut out = Vec::new();
    for row in &list {
        let (source, name, value) = (get(row, "source"), get(row, "name"), get(row, "value"));
        let subject = format!("{source} {name}");
        let finding = match name.as_str() {
            "ProxyEnable" => continue,
            // Windows keeps the old server name after the proxy is switched off.
            "ProxyServer" if !proxy_on => continue,
            "ProxyServer" | "AutoConfigURL" => {
                Finding::new("redirect", Severity::Warn, &subject, &value)
                    .action("Turn the proxy off in Windows Settings unless you set it up")
            }
            _ => {
                let lower = format!("{source} {name}").to_ascii_lowercase();
                let steering = [
                    "search",
                    "homepage",
                    "newtab",
                    "startup",
                    "proxy",
                    "forcelist",
                ]
                .iter()
                .any(|k| lower.contains(k));
                let severity = if steering {
                    Severity::Warn
                } else {
                    Severity::Review
                };
                Finding::new("redirect", severity, &subject, &value)
                    .action("Remove this browser policy unless you or your employer set it")
            }
        };
        out.push(finding);
    }
    Ok(out)
}

/// A custom DNS-over-HTTPS server in Chromium's `Local State` file.
pub fn chromium_doh(browser: &str, json: &str) -> Result<Vec<Finding>, String> {
    const EXPECTED: &[&str] = &[
        "cloudflare-dns.com",
        "chrome.cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "one.one.one.one",
        "dns.google",
        "dns.quad9.net",
        "doh.opendns.com",
        "dns.adguard-dns.com",
    ];
    let root: Value = serde_json::from_str(json).map_err(|e| format!("{browser}: {e}"))?;
    let templates = text(&root, "/dns_over_https/templates").unwrap_or("");
    Ok(templates
        .split_whitespace()
        .filter(|t| !host_of(t).is_some_and(|h| EXPECTED.contains(&h.as_str())))
        .map(|t| {
            Finding::new(
                "dns",
                Severity::Review,
                browser,
                &format!("secure DNS server is {t}"),
            )
            .action("Check the browser's secure DNS setting")
        })
        .collect())
}

/// Firefox default search engine from `search.json.mozlz4`: an 8-byte magic,
/// the unpacked size (little-endian u32), then one LZ4 block.
pub fn firefox_search(profile: &str, bytes: &[u8]) -> Result<Vec<Finding>, String> {
    // The size field is untrusted; real files are a few hundred kilobytes.
    const LIMIT: usize = 16 * 1024 * 1024;
    let fail = |why: &str| format!("{profile}: {why}");
    let body = bytes
        .strip_prefix(b"mozLz40\0")
        .ok_or_else(|| fail("not a mozLz4 file"))?;
    let (size, block) = body
        .split_first_chunk::<4>()
        .ok_or_else(|| fail("truncated"))?;
    let size = u32::from_le_bytes(*size) as usize;
    if size > LIMIT {
        return Err(fail("unreasonably large"));
    }
    let json = lz4_flex::block::decompress(block, size).map_err(|e| fail(&e.to_string()))?;
    let root: Value = serde_json::from_slice(&json).map_err(|e| fail(&e.to_string()))?;
    // Newer versions store an id; older ones the engine's name.
    let wanted =
        text(&root, "/metaData/defaultEngineId").or_else(|| text(&root, "/metaData/current"));
    let Some(wanted) = wanted else {
        return Ok(Vec::new()); // never changed from the built-in default
    };
    let engine = root
        .get("engines")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|e| text(e, "/id") == Some(wanted) || text(e, "/_name") == Some(wanted));
    let Some(engine) = engine else {
        return Ok(Vec::new());
    };
    let built_in = engine.get("_isAppProvided").and_then(Value::as_bool) == Some(true)
        || engine.get("_isConfigEngine").and_then(Value::as_bool) == Some(true);
    if built_in {
        return Ok(Vec::new());
    }
    let template = text(engine, "/_urls/0/template").unwrap_or("");
    Ok(if is_trusted(template) {
        Vec::new()
    } else {
        let name = text(engine, "/_name").unwrap_or(wanted);
        vec![setting(
            profile,
            "default search engine",
            &format!("{name} {template}"),
        )]
    })
}

/// Safari extensions from `pluginkit -mAvvv -p <point>`: lines such as
/// `+    com.vendor.app.extension(1.2)`; a leading `-` means switched off.
pub fn safari_extensions(listing: &str) -> Vec<Finding> {
    listing
        .lines()
        .filter_map(|line| {
            let line = line.trim_start_matches(['+', '-', '!', ' ', '\t']);
            let (id, rest) = line.split_once('(')?;
            let plausible = id.contains('.') && !id.contains(['=', ' ', '/']);
            (plausible && rest.contains(')')).then(|| id.to_string())
        })
        .filter(|id| !id.starts_with("com.apple."))
        .map(|id| {
            Finding::new(
                CHECK,
                Severity::Review,
                &format!("Safari: {id}"),
                "Safari extension installed",
            )
            .action("Confirm you use this extension")
        })
        .collect()
}
