//! The one HTTP client, hardened so a key can't travel somewhere unexpected.

use std::time::Duration;

use super::SourceError;

/// Replies larger than this are refused.
const MAX_BODY: u64 = 4 * 1024 * 1024;

/// A base URL plus an agent that follows no redirects.
#[derive(Debug, Clone)]
pub struct Http {
    base: String,
    agent: ureq::Agent,
}

/// Status, body and the server's `Retry-After`.
#[derive(Debug)]
pub(crate) struct Reply {
    pub status: u16,
    pub body: String,
    pub retry_after: Option<Duration>,
}

impl Http {
    /// Require HTTPS, except for loopback addresses used by tests.
    ///
    /// ```
    /// use glorfindel_lookup::sources::Http;
    /// assert!(Http::new("https://www.virustotal.com").is_ok());
    /// assert!(Http::new("http://127.0.0.1:8080").is_ok());
    /// assert!(Http::new("http://example.com").is_err());
    /// ```
    pub fn new(base: &str) -> Result<Self, SourceError> {
        let base = base.trim_end_matches('/').to_owned();
        let loopback = base.strip_prefix("http://").is_some_and(|rest| {
            let authority = rest.split('/').next().unwrap_or_default();
            !authority.contains('@') && authority.split(':').next() == Some("127.0.0.1")
        });
        if !(base.starts_with("https://") || loopback) {
            return Err(SourceError::Transport(format!(
                "refusing non-HTTPS URL {base}"
            )));
        }
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .user_agent("glorfindel-lookup")
            .build()
            .into();
        Ok(Http { base, agent })
    }

    pub(crate) fn get(
        &self,
        path: &str,
        header: Option<(&str, &str)>,
    ) -> Result<Reply, SourceError> {
        let mut request = self.agent.get(format!("{}{path}", self.base));
        if let Some((name, value)) = header {
            request = request.header(name, value);
        }
        read(request.call())
    }

    pub(crate) fn post_bytes(
        &self,
        path: &str,
        header: (&str, &str),
        content_type: &str,
        body: &[u8],
    ) -> Result<Reply, SourceError> {
        let request = self
            .agent
            .post(format!("{}{path}", self.base))
            .header(header.0, header.1)
            .header("content-type", content_type);
        read(request.send(body))
    }

    pub(crate) fn post_form(
        &self,
        path: &str,
        header: (&str, &str),
        form: &[(&str, &str)],
    ) -> Result<Reply, SourceError> {
        let request = self
            .agent
            .post(format!("{}{path}", self.base))
            .header(header.0, header.1);
        read(request.send_form(form.iter().copied()))
    }
}

fn read(
    result: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<Reply, SourceError> {
    let mut response = result.map_err(|e| SourceError::Transport(e.to_string()))?;
    let retry_after = response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .map(Duration::from_secs);
    let status = response.status().as_u16();
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_BODY)
        .read_to_string()
        .map_err(|e| SourceError::Transport(e.to_string()))?;
    Ok(Reply {
        status,
        body,
        retry_after,
    })
}

/// Map the statuses every source treats the same way.
pub(crate) fn check(reply: Reply) -> Result<Reply, SourceError> {
    match reply.status {
        200 | 404 => Ok(reply),
        401 | 403 => Err(SourceError::Unauthorized),
        429 => Err(SourceError::RateLimited(
            reply.retry_after.unwrap_or(Duration::from_secs(60)),
        )),
        other => Err(SourceError::Protocol(format!("HTTP {other}"))),
    }
}

/// Parse a JSON body.
pub(crate) fn json(body: &str) -> Result<serde_json::Value, SourceError> {
    serde_json::from_str(body).map_err(|e| SourceError::Protocol(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(status: u16, retry: Option<u64>) -> Reply {
        Reply {
            status,
            body: String::new(),
            retry_after: retry.map(Duration::from_secs),
        }
    }

    #[test]
    fn statuses_map_to_errors() {
        assert!(check(reply(200, None)).is_ok());
        assert!(check(reply(404, None)).is_ok());
        for code in [401, 403] {
            assert_eq!(
                check(reply(code, None)).unwrap_err(),
                SourceError::Unauthorized
            );
        }
        for (retry, secs) in [(None, 60), (Some(7), 7)] {
            let expected = SourceError::RateLimited(Duration::from_secs(secs));
            assert_eq!(check(reply(429, retry)).unwrap_err(), expected);
        }
        for code in [301, 302, 500, 503] {
            assert!(matches!(
                check(reply(code, None)),
                Err(SourceError::Protocol(_))
            ));
        }
    }

    #[test]
    fn lookalike_loopback_urls_are_refused() {
        for bad in [
            "http://127.0.0.1.evil.example",
            "http://127.0.0.1:80@evil.example",
            "http://localhost",
            "ftp://127.0.0.1",
            "virustotal.com",
        ] {
            assert!(Http::new(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn bad_json_is_a_protocol_error() {
        assert!(matches!(json("<html>"), Err(SourceError::Protocol(_))));
        assert_eq!(json("{\"a\":1}").unwrap()["a"], 1);
    }

    #[test]
    fn closed_port_is_a_transport_error() {
        let http = Http::new("http://127.0.0.1:1").unwrap();
        assert!(matches!(
            http.get("/x", None),
            Err(SourceError::Transport(_))
        ));
    }
}
