//! Startup commands in the Windows registry.

use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use winreg::{HKEY, RegKey};

const RUN_KEYS: &[(HKEY, &str)] = &[
    (
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
    ),
    (
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    ),
    (
        HKEY_LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
    ),
    (
        HKEY_LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    ),
    (
        HKEY_LOCAL_MACHINE,
        r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    ),
];

const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

/// Command lines of every startup entry, service and driver this user may read.
pub fn commands() -> Vec<String> {
    let mut found = Vec::new();
    for (hive, path) in RUN_KEYS {
        if let Ok(key) = RegKey::predef(*hive).open_subkey(path) {
            let names = key.enum_values().flatten().map(|(name, _)| name);
            found.extend(names.filter_map(|name| key.get_value::<String, _>(name).ok()));
        }
    }
    if let Ok(services) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(SERVICES) {
        for name in services.enum_keys().flatten() {
            let command = services
                .open_subkey(name)
                .and_then(|service| service.get_value::<String, _>("ImagePath"));
            found.extend(command);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    #[test]
    fn windows_always_has_services() {
        let commands = super::commands();
        let has = |name: &str| commands.iter().any(|c| c.to_lowercase().contains(name));
        assert!(has("svchost.exe"), "{} commands", commands.len());
    }
}
