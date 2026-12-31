# glorfindel-export

Publishes a consistent snapshot of the database with a `.sha256` file. Added 2026-12-31 (Claude, for alvonellos).

```rust
let name = default_name(std::time::SystemTime::now());
// SMB share (Windows signs in for you; on Linux or macOS mount it first)
export(&db, &name, &Destination::Folder(r"\\nas\glorfindel".into()))?;
// SFTP with a key; the host must already be in known_hosts
export(&db, &name, &Destination::Sftp(SftpTarget { host: "nas".into(), port: 22,
    user: "user".into(), key: None, directory: ".".into(), program: "sftp".into() }))?;
// FTPS; the password comes from the operating system's credential store
Keychain.set("user@nas", &typed_password)?;
let target = FtpTarget::new("nas", 21, "user", "backups", Security::Tls, &Keychain)?;
export(&db, &name, &Destination::Ftp(target))?;
```

A self-signed NAS certificate uses `Security::TlsTrusting(der_bytes)`. Plain FTP
needs `Security::PlainTextAllowed`, and a UI should warn that the password and
data travel unencrypted.

## Limits

* FTPS uses TLS 1.2 so data connections can reuse the session, which vsftpd requires.
* The existence check and rename are not one atomic step on FTP or SFTP.
* Snapshots are not encrypted. They list file paths, so choose a private share.
* The Linux kernel keyring forgets passwords at reboot.
* Tested against vsftpd and OpenSSH `sftp-server`. Not yet tested against a real
  SMB share or a Windows machine.
