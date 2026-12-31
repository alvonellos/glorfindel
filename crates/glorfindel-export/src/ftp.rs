//! FTPS (explicit TLS), and plain FTP only when asked for.

use std::fs::File;
use std::sync::Arc;

use rustls::pki_types::CertificateDer;
use suppaftp::types::FileType;
use suppaftp::{FtpError, RustlsConnector, RustlsFtpStream};

use crate::snapshot::digest;
use crate::{Error, SecretStore, Upload};

/// How the connection is protected.
#[derive(Debug, Clone, Default)]
pub enum Security {
    /// Explicit FTPS, trusting the public certificate authorities.
    #[default]
    Tls,
    /// Explicit FTPS, additionally trusting this DER certificate, for a NAS
    /// with a self-signed one. Certificate checks are never switched off.
    TlsTrusting(Vec<u8>),
    /// No encryption.
    PlainTextAllowed,
}

/// An FTP or FTPS server. The password is never stored in this struct.
#[derive(Clone)]
pub struct FtpTarget {
    /// Host name, also used to check the certificate.
    pub host: String,
    /// Usually 21.
    pub port: u16,
    /// Login name.
    pub user: String,
    /// Password, fetched by the caller from a [`SecretStore`].
    password: String,
    /// Remote directory, empty for the login directory.
    pub directory: String,
    /// Encryption.
    pub security: Security,
}

impl std::fmt::Debug for FtpTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FtpTarget({}@{}:{})", self.user, self.host, self.port)
    }
}

impl FtpTarget {
    /// Read the password for `user@host` from `secrets`.
    pub fn new(
        host: &str,
        port: u16,
        user: &str,
        directory: &str,
        security: Security,
        secrets: &dyn SecretStore,
    ) -> Result<Self, Error> {
        // A line break would smuggle extra commands onto the control channel.
        if [host, user, directory]
            .iter()
            .any(|s| s.contains(['\r', '\n', '\0']))
        {
            return Err(Error::Invalid("ftp setting"));
        }
        let password = secrets.get(&format!("{user}@{host}"))?;
        if password.contains(['\r', '\n', '\0']) {
            return Err(Error::Invalid("ftp password"));
        }
        Ok(Self {
            host: host.into(),
            port,
            user: user.into(),
            password,
            directory: directory.into(),
            security,
        })
    }

    fn connect(&self) -> Result<RustlsFtpStream, Error> {
        let mut ftp = RustlsFtpStream::connect((self.host.as_str(), self.port))?;
        let extra = match &self.security {
            Security::PlainTextAllowed => None,
            Security::Tls => Some(None),
            Security::TlsTrusting(der) => Some(Some(der.clone())),
        };
        if let Some(extra) = extra {
            ftp = ftp.into_secure(connector(extra)?, &self.host)?;
        }
        ftp.login(&self.user, &self.password)?;
        ftp.transfer_type(FileType::Binary)?;
        if !self.directory.is_empty() {
            ftp.cwd(&self.directory)?;
        }
        Ok(ftp)
    }
}

// 2026-12-31: rustls marks the `ring` provider deprecated because it has no
// post-quantum key exchange. It stays for now: the alternative needs CMake and
// NASM to build on Windows.
// TLS 1.2 only: vsftpd and many NAS boxes require the data connection to reuse
// the control session. TLS 1.3 tickets run out after a few transfers and the
// upload fails half way; TLS 1.2 sessions can be reused every time.
#[allow(deprecated)]
fn connector(extra: Option<Vec<u8>>) -> Result<RustlsConnector, Error> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(der) = extra {
        roots
            .add(CertificateDer::from(der))
            .map_err(|_| Error::Invalid("certificate"))?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .map_err(|_| Error::Invalid("tls setup"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(RustlsConnector::from(Arc::new(config)))
}

/// 2026-12-31, Claude: FTP can neither create a file only if it is new nor rename
/// without replacing, but it refuses to create a folder twice. So a folder marks a
/// running export, and only its owner touches the `.partial` files.
pub(crate) fn publish(target: &FtpTarget, files: &[Upload<'_>]) -> Result<(), Error> {
    let mut ftp = target.connect()?;
    let lock = crate::lock_name(files);
    ftp.mkdir(&lock).map_err(|why| Error::Reserved {
        lock: lock.clone(),
        why: why.to_string(),
    })?;
    let result = publish_reserved(target, &mut ftp, files);
    if ftp.rmdir(&lock).is_err() {
        // A broken transfer can leave the control channel out of step.
        if let Ok(mut fresh) = target.connect() {
            let _ = fresh.rmdir(&lock);
        }
    }
    // The outcome is settled; a failed goodbye changes nothing.
    let _ = ftp.quit();
    result
}

fn publish_reserved(
    target: &FtpTarget,
    ftp: &mut RustlsFtpStream,
    files: &[Upload<'_>],
) -> Result<(), Error> {
    let existing = ftp.nlst(None)?;
    for f in files {
        // Some servers list full paths, so compare the last component.
        if existing
            .iter()
            .any(|e| e.rsplit('/').next() == Some(f.name))
        {
            return Err(Error::Exists(f.name.to_string()));
        }
    }
    for f in files {
        let partial = format!("{}.partial", f.name);
        let result = (|| {
            ftp.put_file(&partial, &mut File::open(f.local)?)?;
            let mut remote = None;
            ftp.retr(&partial, |stream| {
                remote = Some(digest(stream).map_err(FtpError::ConnectionError)?);
                Ok(())
            })?;
            if remote != Some(digest(&mut File::open(f.local)?)?) {
                return Err(Error::Mismatch(f.name.to_string()));
            }
            ftp.rename(partial.as_str(), f.name)?;
            Ok(())
        })();
        if result.is_err() && ftp.rm(&partial).is_err() {
            // A broken transfer can leave the control channel out of step.
            if let Ok(mut fresh) = target.connect() {
                let _ = fresh.rm(&partial);
            }
        }
        result?;
    }
    Ok(())
}
