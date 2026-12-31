//! Tunable timings and limits.
//!
//! 2026-12-31, Claude (for alvonellos). Why: alvonellos needs rate limits editable
//! without recompiling, and asked that a computer hearing nothing for a minute
//! start on its own. Idea: beat every 20 s so that 60 s of silence means three
//! missed beats rather than one dropped packet.

use serde::{Deserialize, Serialize};

/// Limits on calls to an outside service. Defaults are VirusTotal's free tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaLimits {
    /// Most calls in any 60-second window.
    pub per_minute: u32,
    /// Most calls in any 24-hour window (at most 1000, so a vote fits a packet).
    pub per_day: u32,
    /// Smallest gap between two calls, in milliseconds.
    pub min_spacing_ms: u64,
}

impl Default for QuotaLimits {
    fn default() -> Self {
        QuotaLimits {
            per_minute: 4,
            per_day: 500,
            min_spacing_ms: 15_500,
        }
    }
}

/// Cluster timings. All values are milliseconds.
///
/// ```
/// use glorfindel_net::config::NetConfig;
/// assert!(NetConfig::default().validate().is_ok());
/// let bad = NetConfig { leader_lease_ms: 90_000, ..NetConfig::default() };
/// assert!(bad.validate().is_err());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetConfig {
    /// How often status and leader beats are sent.
    pub heartbeat_ms: u64,
    /// How long a leader may act after a quorum last answered it.
    pub leader_lease_ms: u64,
    /// How long a follower stays loyal after hearing a leader. Must exceed the
    /// lease; the difference is the safety margin for clock-rate error.
    pub follower_timeout_ms: u64,
    /// Extra wait per better-ranked computer before standing for election.
    pub stagger_ms: u64,
    /// Silence from every other computer after which this one carries on alone.
    pub alone_after_ms: u64,
    /// How long a lookup waits for the server, then for the peers.
    pub query_timeout_ms: u64,
    /// Wall-clock difference that raises a warning.
    pub drift_warn_ms: u64,
    /// Copies of each database shard, besides the server's full copy.
    pub replicas: usize,
    /// Outside-service limits.
    pub quota: QuotaLimits,
}

impl Default for NetConfig {
    fn default() -> Self {
        NetConfig {
            heartbeat_ms: 20_000,
            leader_lease_ms: 50_000,
            follower_timeout_ms: 60_000,
            stagger_ms: 5_000,
            alone_after_ms: 300_000,
            query_timeout_ms: 500,
            drift_warn_ms: 5_000,
            replicas: 2,
            quota: QuotaLimits::default(),
        }
    }
}

/// Why a configuration was refused.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid configuration: {0}")]
pub struct ConfigError(pub &'static str);

impl NetConfig {
    /// Rejects settings that would break the safety guarantees.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let check = |ok: bool, why| if ok { Ok(()) } else { Err(ConfigError(why)) };
        check(self.heartbeat_ms > 0, "heartbeat must be positive")?;
        check(
            self.leader_lease_ms > self.heartbeat_ms,
            "lease must exceed heartbeat",
        )?;
        // At least 5% margin between the leader giving up and followers moving on.
        check(
            self.follower_timeout_ms >= self.leader_lease_ms + self.leader_lease_ms / 20,
            "follower timeout must exceed leader lease by 5% or more",
        )?;
        check(self.stagger_ms > 0, "stagger must be positive")?;
        check(
            self.alone_after_ms >= self.follower_timeout_ms,
            "alone delay must be at least the follower timeout",
        )?;
        check(self.replicas > 0, "at least one replica is required")?;
        check(
            (1..=1000).contains(&self.quota.per_day),
            "per_day must be 1..=1000",
        )?;
        check(self.quota.per_minute > 0, "per_minute must be positive")
    }
}
