//! Against the real VirusTotal. Ignored by default: it needs a key and spends
//! one request. Run with
//! `VIRUSTOTAL_API_KEY=... cargo test -p glorfindel-lookup --test live -- --ignored`
//! Only tests read the key from the environment; the program never does.

use glorfindel_lookup::secrets::ApiKey;
use glorfindel_lookup::sources::{Http, Source, VirusTotal};
use glorfindel_lookup::{Hash, Verdict};

/// SHA-256 of the EICAR antivirus test file, which every engine should flag.
const EICAR: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

fn live() -> VirusTotal {
    let raw = std::env::var("VIRUSTOTAL_API_KEY").expect("set VIRUSTOTAL_API_KEY");
    VirusTotal::new(
        Http::new(VirusTotal::URL).unwrap(),
        ApiKey::new(&raw).unwrap(),
        3,
    )
}

#[test]
#[ignore = "needs a real key and spends quota"]
fn eicar_is_reported_as_malicious() {
    let hash: Hash = EICAR.parse().unwrap();
    let finding = live().query(&hash).unwrap();
    assert!(
        matches!(finding.verdict, Verdict::Malicious { .. }),
        "{finding:?}"
    );
}

#[test]
#[ignore = "needs a real key"]
fn quota_can_be_read() {
    let quota = live().quota().unwrap();
    assert!(quota.allowed > 0, "{quota:?}");
}
