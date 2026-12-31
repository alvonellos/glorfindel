//! This computer's load, for the top of the dashboard.

use std::time::{Duration, Instant};

use sysinfo::{Disks, Networks, System};

/// One reading.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct SystemStats {
    /// Processor use, 0 to 100.
    pub cpu_percent: f32,
    /// Memory in use, bytes.
    pub mem_used: u64,
    /// Memory fitted, bytes.
    pub mem_total: u64,
    /// Disk space in use, bytes, all disks.
    pub disk_used: u64,
    /// Disk space, bytes, all disks.
    pub disk_total: u64,
    /// Seconds since boot.
    pub uptime_secs: u64,
    /// Network bytes received per second.
    pub received_per_sec: u64,
    /// Network bytes sent per second.
    pub sent_per_sec: u64,
}

/// Something that can take a reading.
pub trait Monitor {
    /// A new reading, or `None` if it is too soon for another.
    fn sample(&mut self) -> Option<SystemStats>;
}

/// Reads the real computer, at most once a second.
pub struct SysMonitor {
    // Each part is optional: a platform may refuse one and still give the rest.
    system: Option<System>,
    disks: Option<Disks>,
    networks: Option<Networks>,
    last: Option<Instant>,
}

impl SysMonitor {
    /// Ready to take its first reading.
    pub fn new() -> Self {
        SysMonitor {
            system: System::new().ok(),
            disks: Disks::new_with_refreshed_list().ok(),
            networks: Networks::new_with_refreshed_list().ok(),
            last: None,
        }
    }
}

impl Default for SysMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl Monitor for SysMonitor {
    fn sample(&mut self) -> Option<SystemStats> {
        let now = Instant::now();
        let since = self.last.map(|t| now - t);
        if since.is_some_and(|d| d < Duration::from_secs(1)) {
            return None;
        }
        self.last = Some(now);
        let seconds = since.map_or(1.0, |d| d.as_secs_f64());
        let rate = |bytes: u64| (bytes as f64 / seconds) as u64;
        let mut stats = SystemStats {
            uptime_secs: System::uptime().unwrap_or(0),
            ..SystemStats::default()
        };
        if let Some(system) = self.system.as_mut() {
            system.refresh_cpu_usage();
            system.refresh_memory();
            stats.cpu_percent = system.global_cpu_usage();
            stats.mem_used = system.used_memory();
            stats.mem_total = system.total_memory();
        }
        if let Some(disks) = self.disks.as_mut() {
            disks.refresh(true);
            // One physical disk can be mounted many times; count it once.
            let mut seen = std::collections::HashSet::new();
            for disk in disks.iter() {
                if !seen.insert((disk.total_space(), disk.available_space())) {
                    continue;
                }
                let used = disk.total_space().saturating_sub(disk.available_space());
                stats.disk_total = stats.disk_total.saturating_add(disk.total_space());
                stats.disk_used = stats.disk_used.saturating_add(used);
            }
        }
        if let Some(networks) = self.networks.as_mut() {
            networks.refresh(true);
            stats.received_per_sec = rate(networks.values().map(|n| n.received()).sum());
            stats.sent_per_sec = rate(networks.values().map(|n| n.transmitted()).sum());
        }
        Some(stats)
    }
}
