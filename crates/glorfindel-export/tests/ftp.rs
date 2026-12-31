//! FTP and FTPS against a small in-process server.

use std::collections::{BTreeMap, btree_map::Entry};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use glorfindel_export::*;

type Files = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;

trait Stream: Read + Write + Send {
    /// End the data connection the way a real server does.
    fn close(&mut self) {}
}
impl Stream for TcpStream {}
impl Stream for rustls::StreamOwned<rustls::ServerConnection, TcpStream> {
    fn close(&mut self) {
        self.conn.send_close_notify();
        let _ = self.flush();
    }
}

#[derive(Clone, Default)]
struct Server {
    files: Files,
    seen: Arc<Mutex<Vec<String>>>,
    tls: Option<Arc<rustls::ServerConfig>>,
    corrupt: bool,
}

impl Server {
    fn start(&self) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = self.clone();
        thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                let server = server.clone();
                thread::spawn(move || server.session(socket));
            }
        });
        port
    }

    fn wrap(&self, s: TcpStream) -> Box<dyn Stream> {
        let config = self.tls.clone().unwrap();
        let conn = rustls::ServerConnection::new(config).unwrap();
        Box::new(rustls::StreamOwned::new(conn, s))
    }

    fn session(&self, socket: TcpStream) {
        let mut control: Box<dyn Stream> = Box::new(socket.try_clone().unwrap());
        let (mut secure, mut protect, mut data, mut from) = (false, false, None, String::new());
        let _ = control.write_all(b"220 ready\r\n");
        loop {
            let mut line = String::new();
            // One byte at a time, so nothing is buffered across the TLS switch.
            let mut reader = BufReader::with_capacity(1, &mut control);
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            let (cmd, arg) = line
                .trim_end()
                .split_once(' ')
                .unwrap_or((line.trim_end(), ""));
            let tag = if secure { "tls " } else { "" };
            self.seen.lock().unwrap().push(format!("{tag}{cmd}"));
            let reply = match cmd {
                "AUTH" if self.tls.is_some() => {
                    let _ = control.write_all(b"234 go\r\n");
                    control = self.wrap(socket.try_clone().unwrap());
                    secure = true;
                    continue;
                }
                "PBSZ" => "200 ok".into(),
                "PROT" => {
                    protect = true;
                    "200 ok".into()
                }
                "USER" => "331 password".into(),
                "PASS" if arg == "hunter2" => "230 in".into(),
                "PASS" => "530 no".into(),
                "TYPE" => "200 ok".into(),
                "CWD" => "250 ok".into(),
                "RNFR" => {
                    from = arg.into();
                    "350 ok".into()
                }
                "RNTO" => {
                    let mut files = self.files.lock().unwrap();
                    let body = files.remove(&from).unwrap_or_default();
                    files.insert(arg.into(), body);
                    "250 ok".into()
                }
                "DELE" => {
                    self.files.lock().unwrap().remove(arg);
                    "250 ok".into()
                }
                // Folders live in the same map; all that matters is the refusal.
                "MKD" => match self.files.lock().unwrap().entry(arg.into()) {
                    Entry::Occupied(_) => "550 already there".into(),
                    Entry::Vacant(free) => {
                        free.insert(Vec::new());
                        "257 made".into()
                    }
                },
                "RMD" => {
                    self.files.lock().unwrap().remove(arg);
                    "250 ok".into()
                }
                "PASV" => {
                    let l = TcpListener::bind("127.0.0.1:0").unwrap();
                    let p = l.local_addr().unwrap().port();
                    data = Some(l);
                    format!("227 ok (127,0,0,1,{},{})", p / 256, p % 256)
                }
                "STOR" | "RETR" | "NLST" => {
                    let l: TcpListener = data.take().unwrap();
                    let (socket, _) = l.accept().unwrap();
                    let _ = control.write_all(b"150 data\r\n");
                    let mut d: Box<dyn Stream> = if protect {
                        self.wrap(socket)
                    } else {
                        Box::new(socket)
                    };
                    self.transfer(cmd, arg, &mut d);
                    d.close();
                    drop(d);
                    "226 done".into()
                }
                "QUIT" => "221 bye".into(),
                _ => "502 no".into(),
            };
            if control
                .write_all(format!("{reply}\r\n").as_bytes())
                .is_err()
            {
                return;
            }
        }
    }

    fn transfer(&self, cmd: &str, name: &str, d: &mut Box<dyn Stream>) {
        match cmd {
            "STOR" => {
                let mut body = Vec::new();
                // A TLS peer may close without a goodbye; the bytes still count.
                let _ = d.read_to_end(&mut body);
                if self.corrupt {
                    body.push(0);
                }
                self.files.lock().unwrap().insert(name.into(), body);
            }
            "RETR" => {
                let body = self.files.lock().unwrap()[name].clone();
                let _ = d.write_all(&body);
            }
            _ => {
                for k in self.files.lock().unwrap().keys() {
                    let _ = write!(d, "{k}\r\n");
                }
            }
        }
        let _ = d.flush();
    }
}

fn database() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("live.db");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch("CREATE TABLE t(x); INSERT INTO t VALUES (1);")
        .unwrap();
    (dir, db)
}

fn target(port: u16, password: &str, security: Security) -> Destination {
    let secrets = MemorySecrets::default();
    secrets.set("user@localhost", password).unwrap();
    Destination::Ftp(
        FtpTarget::new("localhost", port, "user", "backups", security, &secrets).unwrap(),
    )
}

#[test]
fn plain_ftp_publishes_verified_files_and_never_overwrites() {
    let server = Server::default();
    let to = target(server.start(), "hunter2", Security::PlainTextAllowed);
    let (_d, db) = database();
    let receipt = export(&db, "a.db", &to).unwrap();
    {
        let files = server.files.lock().unwrap();
        assert_eq!(files.keys().collect::<Vec<_>>(), ["a.db", "a.db.sha256"]);
        assert_eq!(files["a.db"].len() as u64, receipt.bytes);
        assert!(files["a.db.sha256"].starts_with(receipt.sha256.as_bytes()));
    }
    assert!(matches!(export(&db, "a.db", &to), Err(Error::Exists(_))));
}

/// 2026-12-31, Claude: from the code review of pull request 4.
#[test]
fn a_running_export_keeps_others_out() {
    let server = Server::default();
    let to = target(server.start(), "hunter2", Security::PlainTextAllowed);
    let (_d, db) = database();
    let theirs = BTreeMap::from([
        ("a.db.lock".to_string(), vec![]),
        ("a.db.partial".to_string(), b"half".to_vec()),
    ]);
    server.files.lock().unwrap().clone_from(&theirs);
    let err = export(&db, "a.db", &to).unwrap_err();
    assert!(matches!(err, Error::Reserved { .. }), "{err}");
    assert!(err.to_string().contains("a.db.lock"));
    assert_eq!(*server.files.lock().unwrap(), theirs, "left untouched");
}

#[test]
fn a_corrupted_upload_is_removed_and_never_published() {
    let server = Server {
        corrupt: true,
        ..Server::default()
    };
    let to = target(server.start(), "hunter2", Security::PlainTextAllowed);
    let (_d, db) = database();
    assert!(matches!(export(&db, "a.db", &to), Err(Error::Mismatch(_))));
    assert!(server.files.lock().unwrap().is_empty());
}

#[test]
fn a_wrong_password_fails_without_leaking_it() {
    let server = Server::default();
    let to = target(server.start(), "wrong-secret", Security::PlainTextAllowed);
    let (_d, db) = database();
    let err = export(&db, "a.db", &to).unwrap_err();
    assert!(!format!("{err} {err:?} {to:?}").contains("wrong-secret"));
}

#[allow(deprecated)]
fn certificate() -> (Vec<u8>, Arc<rustls::ServerConfig>) {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let der = made.cert.der().to_vec();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key.into())
        .unwrap();
    (der, Arc::new(config))
}

#[test]
fn ftps_encrypts_login_and_data() {
    let (der, config) = certificate();
    let server = Server {
        tls: Some(config),
        ..Server::default()
    };
    let to = target(server.start(), "hunter2", Security::TlsTrusting(der));
    let (_d, db) = database();
    export(&db, "a.db", &to).unwrap();
    assert_eq!(server.files.lock().unwrap().len(), 2);
    let seen = server.seen.lock().unwrap();
    for cmd in ["tls USER", "tls PASS", "tls PROT", "tls STOR"] {
        assert!(seen.iter().any(|s| s == cmd), "{cmd} missing in {seen:?}");
    }
    assert!(!seen.iter().any(|s| s == "USER" || s == "PASS"));
}

#[test]
fn ftps_refuses_an_unknown_certificate_before_sending_the_password() {
    let (_, config) = certificate();
    let server = Server {
        tls: Some(config),
        ..Server::default()
    };
    let to = target(server.start(), "hunter2", Security::Tls);
    let (_d, db) = database();
    assert!(export(&db, "a.db", &to).is_err());
    assert!(
        !server
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.ends_with("PASS"))
    );
}

#[test]
fn ftps_is_the_default_and_a_plain_server_is_not_accepted() {
    let server = Server::default();
    let to = target(server.start(), "hunter2", Security::default());
    let (_d, db) = database();
    assert!(export(&db, "a.db", &to).is_err());
    assert!(!server.seen.lock().unwrap().iter().any(|s| s == "PASS"));
}

#[test]
fn line_breaks_in_settings_are_refused() {
    let secrets = MemorySecrets::default();
    secrets.set("a@h", "p\r\nDELE x").unwrap();
    for (user, dir) in [("a", "."), ("a\r\nQUIT", "."), ("a", "x\ny")] {
        let made = FtpTarget::new("h", 21, user, dir, Security::Tls, &secrets);
        assert!(made.is_err(), "{user:?} {dir:?}");
    }
}
