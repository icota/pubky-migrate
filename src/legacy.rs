//! Minimal client for the legacy (pre-grant-auth) homeserver protocol:
//! `POST /session` with a signed auth token yields a session cookie, and the
//! tenant is addressed via the `pubky-host` query parameter. Works with both
//! pre-v0.10 homeservers and current ones (the legacy routes are kept for
//! compatibility).

use anyhow::{bail, Context, Result};
use pubky::{AuthToken, Capabilities, Capability, Keypair};
use reqwest::{header, Client, StatusCode};
use url::Url;

pub struct LegacyClient {
    http: Client,
    /// Base URL without trailing slash.
    base: String,
    user_z32: String,
    /// Session cookie as `name=value` (the cookie name is the user's pubkey).
    cookie: String,
}

impl LegacyClient {
    /// `POST /session` with a root-capability auth token.
    pub async fn signin(base: Url, keypair: &Keypair) -> Result<Self> {
        let user_z32 = keypair.public_key().z32();
        let token = AuthToken::sign(
            keypair,
            Capabilities::builder().cap(Capability::root()).finish(),
        );
        let base = base.to_string();
        let base = base.trim_end_matches('/').to_string();
        let resp = Client::new()
            .post(format!("{base}/session"))
            .body(token.serialize())
            .send()
            .await
            .context("legacy signin request")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("legacy signin failed: {status} {body}");
        }
        let cookie = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|v| v.split(';').next().map(str::trim))
            .find(|pair| pair.starts_with(user_z32.as_str()))
            .map(str::to_owned)
            .context("no session cookie in signin response")?;
        Ok(Self {
            http: Client::new(),
            base,
            user_z32,
            cookie,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}?pubky-host={}", self.base, path, self.user_z32)
    }

    /// Recursively list files under `root` (e.g. `/pub/`).
    pub async fn list(&self, root: &str) -> Result<Vec<String>> {
        const PAGE: usize = 500;
        let mut paths = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut url = format!("{}&limit={PAGE}", self.url(root));
            if let Some(c) = &cursor {
                let encoded: String = url::form_urlencoded::byte_serialize(c.as_bytes()).collect();
                url = format!("{url}&cursor={encoded}");
            }
            let resp = self
                .http
                .get(&url)
                .header(header::COOKIE, &self.cookie)
                .send()
                .await?;
            if resp.status() == StatusCode::NOT_FOUND {
                break; // no such directory
            }
            let resp = resp.error_for_status()?;
            let text = resp.text().await?;
            let lines: Vec<String> = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .filter_map(extract_path)
                .filter(|p| !p.ends_with('/'))
                .collect();
            let page_len = lines.len();
            if let Some(last) = lines.last() {
                cursor = Some(last.clone());
            }
            paths.extend(lines);
            if page_len < PAGE {
                break;
            }
        }
        Ok(paths)
    }

    pub async fn get(&self, path: &str) -> Result<Vec<u8>> {
        let resp = self
            .http
            .get(self.url(path))
            .header(header::COOKIE, &self.cookie)
            .send()
            .await?
            .error_for_status()?;
        Ok(resp.bytes().await?.to_vec())
    }

    /// Delete a file. A 404 is treated as already deleted.
    pub async fn delete(&self, path: &str) -> Result<()> {
        let resp = self
            .http
            .delete(self.url(path))
            .header(header::COOKIE, &self.cookie)
            .send()
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(());
        }
        resp.error_for_status()?;
        Ok(())
    }
}

/// Turn a listing line (`pubky://<user>/pub/...` or a transport URL) into an
/// absolute storage path (`/pub/...`).
fn extract_path(line: &str) -> Option<String> {
    for root in ["/pub/", "/priv/"] {
        if let Some(idx) = line.find(root) {
            return Some(line[idx..].to_string());
        }
    }
    None
}
