//! Validation shared by HTTP and socket, so both enforce the same rules.
// 2026-12-31 Claude: add new operations here first.
use crate::{
    ApiError, Backend, HashReport, ScanInfo, ScanRequest, SearchPage, SearchQuery, normalize_hash,
};

/// Validate and start a scan.
pub async fn start_scan(b: &dyn Backend, r: ScanRequest) -> Result<ScanInfo, ApiError> {
    r.validate().map_err(ApiError::bad_request)?;
    Ok(b.start_scan(r).await?)
}

/// Validate and search.
pub async fn search(b: &dyn Backend, mut q: SearchQuery) -> Result<SearchPage, ApiError> {
    q.validate().map_err(ApiError::bad_request)?;
    q.limit = Some(q.page_size());
    Ok(b.search(q).await?)
}

/// Validate and look up a hash.
pub async fn lookup_hash(b: &dyn Backend, hash: &str) -> Result<HashReport, ApiError> {
    let hash = normalize_hash(hash)
        .ok_or_else(|| ApiError::bad_request("hash must be MD5, SHA-1 or SHA-256 hex"))?;
    Ok(b.lookup_hash(hash).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ErrorCode, MemoryBackend};

    #[tokio::test]
    async fn invalid_input_never_reaches_the_backend() {
        let b = MemoryBackend::new();
        let e = start_scan(&b, ScanRequest::new([""])).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::BadRequest);
        assert!(b.list_scans().await.unwrap().is_empty());
        assert!(search(&b, SearchQuery::new("")).await.is_err());
        assert!(lookup_hash(&b, "../etc").await.is_err());
    }

    #[tokio::test]
    async fn valid_input_passes_through() {
        let b = MemoryBackend::new();
        assert_eq!(start_scan(&b, ScanRequest::new(["/"])).await.unwrap().id, 1);
        assert!(
            search(&b, SearchQuery::new("a"))
                .await
                .unwrap()
                .items
                .is_empty()
        );
        let r = lookup_hash(&b, &"AB".repeat(16)).await.unwrap();
        assert_eq!(r.hash, "ab".repeat(16));
    }
}
