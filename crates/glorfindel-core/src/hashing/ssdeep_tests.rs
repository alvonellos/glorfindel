//! Checks against output captured from the official ssdeep 2.14 program on
//! 2026-12-31. The inputs are generated, so no sample files are needed.

use super::*;

/// The same xorshift stream that produced the reference inputs.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend(x.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn hash(data: &[u8]) -> String {
    let mut hasher = Hasher::default();
    hasher.update(data);
    hasher.finish().unwrap()
}

const BASE: &str = "1536:GLDGYKGITN+VpqrIaePxsiNHwsWuDm01kLgu:nJGU+VpbaePD5wsMmkL3";
const EDITED: &str = "1536:GLDGYKGITN+VpqrIuePxsiNHwsWuDm01kLgu:nJGU+VpbuePD5wsMmkL3";
const CUT: &str = "768:GLD43YdwWgGIT9j+VbODj49FWpVG7iQ9l1AveLDyaXYn0kon:GLDGYKGITN+VpqrIaePxs+";
const GROWN: &str = "3072:nJGU+VpbaePD5wsMmkLAlUMyJvhRCZMSKXiX:JLgDCslKB7RhgZMSKX2";

#[test]
fn matches_the_official_tool_on_random_data() {
    for (len, expected) in [
        (0, "3::"),
        (1, "3:n:n"),
        (6, "3:nrp:rp"),
        (7, "3:exll:ejl"),
        (100, "3:1ruqYdNCSCVe4/kcqr1GMN9FZ:1ru/NCS94nMNLZ"),
        (
            4096,
            "96:PJvmTjKmHirpxQHtD8/gqzrPMcTCTXbtdro:hKKMgQNIISrPMcUU",
        ),
        (
            10000,
            "192:rgX3gA3m7PU4xZbAPERB2gMVMsA7UXbml7lPDqnWSj+HzROcjpe94veee:4gPPhZgERB+nA7UXoSvj+HzR1Ne94ve3",
        ),
        (
            65536,
            "1536:Iu2drLE5+7mF6ziHank0QSC2UtQqDGNs+t:Iuv5+/wavC2fNt",
        ),
        (
            300000,
            "6144:5fgcRcoRPu+ricsHxa6jyZkvzEMU0Hd6hHboN/V9tivmpaGsbr:fcc2+ucsHQdSM0HgVoNNyO8Gsbr",
        ),
        (
            5000000,
            "98304:L41j+ntaB7XNEi3Gtw5gPM0gsfKuEJR7c4WWqug/1pGsD49RmEyCqJE5o:y0aMifKbfKuEJR7cZWqr/Nzb",
        ),
    ] {
        assert_eq!(hash(&noise(len as u64 + 1, len)), expected, "length {len}");
    }
}

#[test]
fn matches_the_official_tool_on_awkward_data() {
    assert_eq!(hash(&[0; 100_000]), "3::");
    let mut padded = noise(9, 50_000);
    padded.extend([0; 64]);
    assert_eq!(
        hash(&padded),
        "768:oIoy8K8Zb40ng/HXSNo9MIpDC8Vah6r48OIvahUYKEuDjkFLz7D+L6M7:o9xZsXCNo9zwYk8hAUYKHUDs"
    );
    let text = "the quick brown fox jumps over the lazy dog. ".repeat(400);
    assert_eq!(
        hash(text.as_bytes()),
        "12:mRARARARARARARARARARARARARARARARARARARARARARARARARARARARARARARAL:X"
    );
    let sparse: Vec<u8> = (0..20_000u64).map(|i| (i * i % 251) as u8).collect();
    assert_eq!(
        hash(&sparse),
        "192:FLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL3:J"
    );
}

#[test]
fn edited_files_match_the_official_hashes() {
    let base = noise(42, 60_000);
    assert_eq!(hash(&base), BASE);
    let mut edited = base.clone();
    edited[30_000..30_010].copy_from_slice(b"0123456789");
    assert_eq!(hash(&edited), EDITED);
    assert_eq!(hash(&base[..40_000]), CUT);
    let mut grown = base.clone();
    grown.extend(noise(43, 50_000));
    assert_eq!(hash(&grown), GROWN);
}

#[test]
fn chunk_boundaries_do_not_matter() {
    let data = noise(5, 30_000);
    let mut pieces = Hasher::new();
    for chunk in data.chunks(7) {
        pieces.update(chunk);
    }
    assert_eq!(pieces.finish().unwrap(), hash(&data));
}

#[test]
fn files_beyond_the_format_limit_have_no_hash() {
    let mut hasher = Hasher::new();
    hasher.update(b"x");
    hasher.size = 200 * 1024 * 1024 * 1024;
    assert_eq!(hasher.finish(), None);
}

#[test]
fn scores_match_the_official_tool() {
    for (a, b, expected) in [
        (BASE, EDITED, 99),
        (CUT, BASE, 74),
        (CUT, EDITED, 71),
        (GROWN, BASE, 69),
        (GROWN, EDITED, 66),
        (GROWN, CUT, 0),
    ] {
        assert_eq!(compare(a, b), expected, "{a} {b}");
        assert_eq!(compare(b, a), expected, "order must not matter");
    }
}

#[test]
fn unrelated_files_score_zero() {
    // Same block size, nothing in common.
    let (a, b) = (hash(&noise(1, 60_000)), hash(&noise(2, 60_000)));
    assert_eq!(compare(&a, &b), 0);
}

#[test]
fn short_signatures_are_capped() {
    // Block size 3 with eight characters can never score above 8.
    assert_eq!(compare("3:abcdefgh:x", "3:abcdefgh:y"), 8);
}

#[test]
fn malformed_hashes_never_match_or_panic() {
    let long = format!("3:{}:a", "a".repeat(65));
    for bad in ["", "3", "3:a", "4:a:b", "x:a:b", "-3:a:b", long.as_str()] {
        assert_eq!(parse(bad), None, "{bad}");
        assert_eq!(compare(bad, bad), 0);
    }
    assert_eq!(compare("3::", "3::"), 100, "two empty files are identical");
}

#[test]
fn long_runs_are_squashed() {
    assert_eq!(squash("aaaaabbbbc"), b"aaabbbc");
}
