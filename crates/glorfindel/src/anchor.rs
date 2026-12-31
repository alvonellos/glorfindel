//! Asks OpenTimestamps servers to timestamp the ledger's seals.
//!
//! NOTE(2026-12-31, Claude): this runs only when asked, never as part of a scan,
//! so that scanning works offline and nothing is sent without the user knowing.
//! Two servers are asked because a proof depends on the server that gave it until
//! Bitcoin has confirmed it, which takes some hours.

use glorfindel_core::Error;
use glorfindel_core::timestamp::{MAX_ANSWER, Stamp, check_answer};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The servers that the official client uses by default, less two.
pub const CALENDARS: [&str; 2] = [
    "https://a.pool.opentimestamps.org",
    "https://b.pool.opentimestamps.org",
];

/// `00000000.seal` becomes `00000000.seal.ots`, where the `ots` tool expects it.
fn proof_path(seal: &Path) -> PathBuf {
    seal.with_extension("seal.ots")
}

/// Stamp every seal that has no proof yet.
pub fn run(
    seals: &[PathBuf],
    calendars: &[String],
    out: &mut dyn Write,
    log: &mut dyn Write,
) -> Result<io::Result<u8>, Error> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into();
    let waiting: Vec<_> = seals.iter().filter(|s| !proof_path(s).exists()).collect();
    let mut stamped = 0;
    for seal in &waiting {
        let contents = fs::read(seal).map_err(|e| Error::io(seal, e))?;
        let stamp = Stamp::new(&contents)?;
        let mut answers = Vec::new();
        for calendar in calendars {
            match ask(&agent, calendar, &stamp.to_send()) {
                Ok(answer) => answers.push(answer),
                Err(reason) => {
                    let _ = writeln!(log, "{calendar}: {reason}");
                }
            }
        }
        let Some(proof) = stamp.proof(&answers) else {
            // The other seals would fail the same way.
            break;
        };
        save(&proof_path(seal), &proof)?;
        stamped += 1;
    }
    Ok(report(seals.len(), waiting.len(), stamped, out))
}

fn report(seals: usize, waiting: usize, stamped: usize, out: &mut dyn Write) -> io::Result<u8> {
    if seals == 0 {
        writeln!(
            out,
            "No part of the ledger is finished yet. Use --seal to finish one now."
        )?;
        return Ok(1);
    }
    writeln!(
        out,
        "stamped      {stamped} now, {} before",
        seals - waiting
    )?;
    if stamped < waiting {
        writeln!(
            out,
            "waiting      {}. No server could be reached, so try again later.",
            waiting - stamped
        )?;
    }
    Ok(u8::from(stamped < waiting))
}

fn ask(agent: &ureq::Agent, calendar: &str, hash: &[u8]) -> Result<Vec<u8>, String> {
    let answer = agent
        .post(format!("{}/digest", calendar.trim_end_matches('/')))
        .header("Accept", "application/vnd.opentimestamps.v1")
        .content_type("application/x-www-form-urlencoded")
        .send(hash)
        .and_then(|mut answer| {
            answer
                .body_mut()
                .with_config()
                .limit(MAX_ANSWER as u64)
                .read_to_vec()
        })
        .map_err(|e| e.to_string())?;
    check_answer(&answer).map_err(|e| e.to_string())?;
    Ok(answer)
}

/// Write under another name first, so that a crash can't leave half a proof.
fn save(path: &Path, proof: &[u8]) -> Result<(), Error> {
    let draft = path.with_extension("ots-draft");
    fs::write(&draft, proof)
        .and_then(|()| fs::rename(&draft, path))
        .map_err(|e| Error::io(path, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;
    use std::sync::mpsc;

    /// A pretend calendar on this computer. Hands over every body it receives.
    fn server(status: &'static str, answer: Vec<u8>) -> (String, mpsc::Receiver<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}/", listener.local_addr().unwrap());
        let (send, received) = mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut reader = BufReader::new(stream.unwrap());
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let line = line.to_ascii_lowercase();
                    if let Some(value) = line.strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                    if line.trim().is_empty() {
                        break;
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                send.send(body).unwrap();
                let size = answer.len();
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n"
                );
                let mut stream = reader.into_inner();
                stream.write_all(head.as_bytes()).unwrap();
                stream.write_all(&answer).unwrap();
            }
        });
        (address, received)
    }

    /// A finished Bitcoin proof for block 42, the shortest valid answer.
    const ANSWER: [u8; 11] = [0, 5, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 1, 1, 42];

    fn stamp(seals: &[PathBuf], calendars: &[String]) -> (u8, String) {
        let (mut out, mut log) = (Vec::new(), Vec::new());
        let code = run(seals, calendars, &mut out, &mut log).unwrap().unwrap();
        (code, String::from_utf8([log, out].concat()).unwrap())
    }

    fn seal(folder: &Path, contents: &str) -> PathBuf {
        let path = folder.join(format!("{contents}.seal"));
        fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn each_seal_is_stamped_once_and_only_a_salted_hash_is_sent() {
        let dir = tempfile::tempdir().unwrap();
        let seals = [seal(dir.path(), "one"), seal(dir.path(), "two")];
        let (address, received) = server("200 OK", ANSWER.to_vec());
        let (code, text) = stamp(&seals, std::slice::from_ref(&address));
        assert_eq!(
            (code, text.contains("2 now, 0 before")),
            (0, true),
            "{text}"
        );
        let sent: Vec<_> = received.try_iter().collect();
        assert!(sent.len() == 2 && sent[0] != sent[1]);
        assert!(sent.iter().all(|body| body.len() == 32));
        assert!(dir.path().join("one.seal.ots").is_file());
        // Asking again changes nothing and sends nothing.
        let (code, text) = stamp(&seals, &[address]);
        assert_eq!(
            (code, text.contains("0 now, 2 before")),
            (0, true),
            "{text}"
        );
        assert_eq!(received.try_iter().count(), 0);
    }

    #[test]
    fn one_working_server_is_enough() {
        let dir = tempfile::tempdir().unwrap();
        let seals = [seal(dir.path(), "one")];
        let (bad, _requests) = server("502 Bad Gateway", b"<html>".to_vec());
        let (page, _pages) = server("200 OK", b"<html>".to_vec());
        let (good, _answers) = server("200 OK", ANSWER.to_vec());
        let (code, text) = stamp(&seals, &[bad.clone(), page.clone(), good]);
        assert_eq!(code, 0);
        assert!(text.contains(&bad) && text.contains("502"), "{text}");
        assert!(
            text.contains(&page) && text.contains("not an OpenTimestamps"),
            "{text}"
        );
    }

    #[test]
    fn without_any_answer_no_proof_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let seals = [seal(dir.path(), "one")];
        let (huge, _requests) = server("200 OK", vec![8; MAX_ANSWER + 1]);
        let (code, text) = stamp(&seals, &[huge, "http://127.0.0.1:1".into()]);
        assert_eq!((code, text.contains("waiting      1")), (1, true), "{text}");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn an_unwritable_proof_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(save(&dir.path().join("missing/one.seal.ots"), b"x").is_err());
    }
}
