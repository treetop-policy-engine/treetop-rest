use reqwest::{Client, header};
use sha2::{Digest, Sha256};
use std::fmt::Write;
use std::{error::Error, io, time::Duration};
use tracing::{debug, error, info};

/// Trait for things that can apply a validated body from a successful remote response.
pub trait Fetchable {
    fn apply_successful_response(&mut self, body: &str) -> Result<(), Box<dyn Error>>;
    fn current_hash(&self) -> Option<&String>;
    fn set_hash(&mut self, new: String);
}

/// Generic fetcher: conditional GET + ETag/Last‑Modified + SHA checks
pub struct GenericFetcher<T: Fetchable + Send + 'static> {
    client: Client,
    inner: T,
    url: String,
    refresh_secs: u64,
    max_bytes: usize,
    etag: Option<String>,
    last_modified: Option<String>,
}

impl<T: Fetchable + Send + 'static> GenericFetcher<T> {
    pub fn new(inner: T, url: String, refresh_secs: u64, max_bytes: usize) -> Self {
        GenericFetcher {
            client: Client::new(),
            inner,
            url,
            refresh_secs,
            max_bytes,
            etag: None,
            last_modified: None,
        }
    }

    pub fn spawn(mut self) {
        tokio::spawn(async move {
            loop {
                if self.check_and_update().await.is_err() {
                    error!(
                        message = "remote component refresh failed",
                        component = std::any::type_name::<T>()
                    );
                }
                tokio::time::sleep(Duration::from_secs(self.refresh_secs)).await;
            }
        });
    }

    async fn check_and_update(&mut self) -> Result<(), Box<dyn Error>> {
        let mut request = self.client.get(&self.url).timeout(Duration::from_secs(60));
        if let Some(etag) = &self.etag {
            request = request.header(header::IF_NONE_MATCH, etag);
        }
        if let Some(modified) = &self.last_modified {
            request = request.header(header::IF_MODIFIED_SINCE, modified);
        }
        let mut resp = request.send().await?;
        if resp.status() == reqwest::StatusCode::NOT_MODIFIED
            && (self.etag.is_some() || self.last_modified.is_some())
        {
            debug!("remote component unchanged");
            return Ok(());
        }
        if resp.status() != reqwest::StatusCode::OK {
            return Err(io::Error::other(format!("GET returned HTTP {}", resp.status())).into());
        }
        let validator = |name| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        let etag = validator(header::ETAG);
        let last_modified = validator(header::LAST_MODIFIED);
        let too_large = || io::Error::other("remote component exceeds size limit");
        if resp
            .content_length()
            .is_some_and(|length| length > self.max_bytes as u64)
        {
            return Err(too_large().into());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if chunk.len() > self.max_bytes - bytes.len() {
                return Err(too_large().into());
            }
            bytes.extend_from_slice(&chunk);
        }
        let body = std::str::from_utf8(&bytes)?;
        let new_hash = {
            let mut hasher = Sha256::new();
            hasher.update(body.as_bytes());
            hasher
                .finalize()
                .iter()
                .fold(String::with_capacity(64), |mut s, b| {
                    let _ = write!(s, "{b:02x}");
                    s
                })
        };

        if self.inner.current_hash() != Some(&new_hash) {
            self.inner.apply_successful_response(body)?;
            info!(message = "fetched and applied update", sha256 = &new_hash);
            self.inner.set_hash(new_hash);
        }
        // A failed read or application must leave the previous validators intact.
        self.etag = etag;
        self.last_modified = last_modified;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetcher::PolicyFetchAdapter;
    use crate::state::{PolicyStore, RemoteSourceKind, SharedPolicyStore};
    use actix_web::{App, HttpResponse, HttpServer, dev::ServerHandle, http::StatusCode, web};
    use std::net::TcpListener;
    use std::sync::{Arc, RwLock};

    fn spawn_response_server(status: StatusCode, body: &'static str) -> (String, ServerHandle) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = HttpServer::new(move || {
            App::new().default_service(web::to(move || async move {
                HttpResponse::build(status).body(body)
            }))
        })
        .listen(listener)
        .unwrap()
        .run();
        let handle = server.handle();
        actix_web::rt::spawn(server);
        (format!("http://{address}/policies.cedar"), handle)
    }

    async fn fetch_policy_once(
        status: StatusCode,
        body: &'static str,
    ) -> (Result<(), String>, SharedPolicyStore) {
        let (url, server) = spawn_response_server(status, body);
        let endpoint = url.parse().unwrap();
        let store = Arc::new(RwLock::new(PolicyStore::new().unwrap()));
        store
            .write()
            .unwrap()
            .configure_remote_source(RemoteSourceKind::Policies, endpoint, 60);

        let adapter = PolicyFetchAdapter::new(store.clone());
        let mut fetcher = GenericFetcher::new(adapter, url, 60, 1024);
        let result = fetcher.check_and_update().await.map_err(|e| e.to_string());
        server.stop(false).await;
        (result, store)
    }

    #[actix_web::test]
    async fn non_success_response_is_not_applied_or_marked_loaded() {
        let (result, store) = fetch_policy_once(StatusCode::NOT_FOUND, "").await;

        assert!(result.unwrap_err().contains("404 Not Found"));
        let store = store.read().unwrap();
        assert!(store.policies.sha256.is_empty());
        assert!(!store.configured_sources_loaded());
    }

    #[actix_web::test]
    async fn invalid_success_response_is_not_marked_loaded() {
        let (result, store) = fetch_policy_once(StatusCode::OK, "not Cedar").await;

        assert!(result.is_err());
        assert!(!store.read().unwrap().configured_sources_loaded());
    }

    #[actix_web::test]
    async fn valid_success_response_is_applied_and_marked_loaded() {
        let (result, store) = fetch_policy_once(StatusCode::OK, "").await;

        assert!(result.is_ok());
        let store = store.read().unwrap();
        assert!(!store.policies.sha256.is_empty());
        assert!(store.configured_sources_loaded());
    }

    #[actix_web::test]
    async fn retry_rejected_version_without_adopting_its_validators() {
        use actix_web::HttpRequest;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let calls = web::Data::new(AtomicUsize::new(0));
        let server = HttpServer::new(move || {
            App::new()
                .app_data(calls.clone())
                .default_service(web::get().to(
                    |req: HttpRequest, calls: web::Data<AtomicUsize>| async move {
                        let attempt = calls.fetch_add(1, Ordering::SeqCst);
                        let etag = req
                            .headers()
                            .get("if-none-match")
                            .and_then(|v| v.to_str().ok());
                        let expected = match attempt {
                            0 => None,
                            1 | 2 => Some("v1"),
                            _ => Some("v2"),
                        };
                        if etag != expected {
                            return HttpResponse::BadRequest().finish();
                        }
                        if attempt == 3 {
                            return HttpResponse::NotModified().finish();
                        }
                        let body = match attempt {
                            0 => "permit(principal, action, resource);",
                            1 => "invalid Cedar",
                            _ => "forbid(principal, action, resource);",
                        };
                        HttpResponse::Ok()
                            .insert_header(("etag", if attempt == 0 { "v1" } else { "v2" }))
                            .body(body)
                    },
                ))
        })
        .workers(1)
        .listen(listener)
        .unwrap()
        .run();
        let handle = server.handle();
        actix_web::rt::spawn(server);
        let store = Arc::new(RwLock::new(PolicyStore::new().unwrap()));
        let mut fetcher = GenericFetcher::new(
            PolicyFetchAdapter::new(store.clone()),
            format!("http://{address}/"),
            60,
            1024,
        );
        fetcher.check_and_update().await.unwrap();
        let initial = store.read().unwrap().policies.sha256.clone();
        assert!(fetcher.check_and_update().await.is_err());
        assert_eq!(store.read().unwrap().policies.sha256, initial);
        fetcher.check_and_update().await.unwrap();
        assert_ne!(store.read().unwrap().policies.sha256, initial);
        fetcher.check_and_update().await.unwrap();
        handle.stop(false).await;
    }

    #[actix_web::test]
    async fn oversized_or_partial_components_cannot_replace_policies() {
        for (status, limit) in [(StatusCode::OK, 3), (StatusCode::PARTIAL_CONTENT, 1024)] {
            let (url, server) =
                spawn_response_server(status, "permit(principal, action, resource);");
            let store = Arc::new(RwLock::new(PolicyStore::new().unwrap()));
            let mut fetcher =
                GenericFetcher::new(PolicyFetchAdapter::new(store.clone()), url, 60, limit);
            assert!(fetcher.check_and_update().await.is_err());
            assert!(store.read().unwrap().policies.sha256.is_empty());
            server.stop(false).await;
        }
    }
}
