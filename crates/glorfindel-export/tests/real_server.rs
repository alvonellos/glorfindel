//! Interoperability with a real FTP server. Ignored unless asked for:
//!
//! `GLORFINDEL_FTP_PORT=2121 GLORFINDEL_FTP_USER=u GLORFINDEL_FTP_PASSWORD=p
//!  GLORFINDEL_FTP_CERT=cert.der cargo test -p glorfindel-export --test real_server -- --ignored`

use glorfindel_export::*;

#[test]
#[ignore = "needs a running FTPS server"]
fn ftps_server_accepts_an_export() {
    let var = |n: &str| std::env::var(n).unwrap_or_else(|_| panic!("set {n}"));
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("live.db");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch("CREATE TABLE t(x);")
        .unwrap();
    let secrets = MemorySecrets::default();
    let user = var("GLORFINDEL_FTP_USER");
    secrets
        .set(
            &format!("{user}@localhost"),
            &var("GLORFINDEL_FTP_PASSWORD"),
        )
        .unwrap();
    let cert = std::fs::read(var("GLORFINDEL_FTP_CERT")).unwrap();
    let port = var("GLORFINDEL_FTP_PORT").parse().unwrap();
    let target = FtpTarget::new(
        "localhost",
        port,
        &user,
        "",
        Security::TlsTrusting(cert),
        &secrets,
    )
    .unwrap();
    let to = Destination::Ftp(target);
    let name = format!("t{}.db", std::process::id());
    export(&db, &name, &to).unwrap();
    assert!(matches!(export(&db, &name, &to), Err(Error::Exists(_))));
}
