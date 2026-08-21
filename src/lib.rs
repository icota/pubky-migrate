//! Migrate a Pubky identity from one homeserver to another.
//!
//! Your identity is your keypair — it never lives on any homeserver.
//! The migration:
//!   1. signs in to the CURRENT homeserver (resolved from your pkarr record),
//!   2. downloads all files under /pub/ and /priv/,
//!   3. signs up the same keypair on the NEW homeserver (this republishes
//!      your pkarr record to point at it),
//!   4. uploads every file via a FRESH client (a reused client's resolution
//!      cache would keep routing to the old homeserver),
//!   5. verifies the record via a fresh client.
//!
//! App sessions/grants are not migrated; apps re-authorize on next use.

use anyhow::{bail, Context, Result};
use pubky::{ClientId, Keypair, Pubky, PubkySession, PublicKey};

/// Storage roots mirrored by the migration.
pub const ROOTS: [&str; 2] = ["/pub/", "/priv/"];
/// Files per LIST page.
const PAGE: u16 = 500;

pub struct Outcome {
    pub old_homeserver: PublicKey,
    pub new_homeserver: PublicKey,
    pub files: Vec<String>,
    pub bytes: u64,
}

/// Recursively list every file under `root`, paginating with the cursor.
pub async fn list_all(session: &PubkySession, root: &str) -> Result<Vec<String>> {
    let mut paths = Vec::new();
    let mut cursor: Option<String> = None;
    let storage = session.storage();
    loop {
        let mut builder = storage.list(root)?.limit(PAGE);
        if let Some(c) = &cursor {
            builder = builder.cursor(c);
        }
        let entries = builder.send().await?;
        let page_len = entries.len();
        for entry in &entries {
            let path = entry.path.as_str();
            if !path.ends_with('/') {
                paths.push(path.to_string());
            }
        }
        match entries.last() {
            Some(last) if page_len == PAGE as usize => {
                cursor = Some(last.to_pubky_url());
            }
            _ => break,
        }
    }
    Ok(paths)
}

/// Run the migration. With `dry_run`, only the inventory is performed.
///
/// `new_client` must build clients for the network the homeservers live on
/// (`Pubky::new` for mainnet, `testnet.sdk` for a local testnet). Fresh
/// clients are constructed after the record switch because a client's
/// resolution cache keeps routing to the old homeserver otherwise.
pub async fn migrate<F>(
    new_client: F,
    keypair: Keypair,
    new_homeserver: PublicKey,
    signup_token: Option<&str>,
    dry_run: bool,
) -> Result<Outcome>
where
    F: Fn() -> Result<Pubky>,
{
    let user = keypair.public_key();
    let client_old = new_client()?;
    let signer_old = client_old.signer(keypair.clone());

    let old_homeserver = signer_old
        .pkdns()
        .get_homeserver()
        .await?
        .context("no homeserver record found for this identity")?;

    println!("identity: {user}");
    println!("current homeserver: {old_homeserver}");
    println!("new homeserver:     {new_homeserver}");

    if old_homeserver == new_homeserver {
        bail!("identity already points at the new homeserver");
    }

    // Sign in on the CURRENT homeserver (the record still points there).
    let old = signer_old.signin(ClientId::new("pubky.migrate")?).await?;

    // Inventory, then download everything BEFORE the record switch:
    // afterwards, this client's cache may resolve the identity to the
    // new homeserver, making reads from the old one impossible.
    let mut paths: Vec<String> = Vec::new();
    for root in ROOTS {
        match list_all(&old, root).await {
            Ok(found) => {
                println!("{root} {} files", found.len());
                paths.extend(found);
            }
            Err(e) => eprintln!("warning: could not list {root}: {e:#}"),
        }
    }
    if paths.is_empty() {
        eprintln!("warning: no files found on the old homeserver");
    }

    if dry_run {
        for path in &paths {
            println!("  {path}");
        }
        return Ok(Outcome {
            old_homeserver,
            new_homeserver,
            files: paths,
            bytes: 0,
        });
    }

    let mut files: Vec<(String, Vec<u8>)> = Vec::with_capacity(paths.len());
    let mut total_bytes = 0u64;
    for (i, path) in paths.iter().enumerate() {
        let bytes = old
            .storage()
            .get(path)
            .await
            .with_context(|| format!("reading {path} from old homeserver"))?
            .bytes()
            .await?
            .to_vec();
        total_bytes += bytes.len() as u64;
        println!("[{}/{}] downloaded {path} ({} bytes)", i + 1, paths.len(), bytes.len());
        files.push((path.clone(), bytes));
    }

    // Switch: sign up on the NEW homeserver (publishes the pkarr record),
    // using a fresh client so no stale resolution lingers.
    let client_new = new_client()?;
    let signer_new = client_new.signer(keypair);
    signer_new
        .signup(&new_homeserver, signup_token)
        .await
        .context("signup on new homeserver")?;

    // The record is switched, but relays/DHT views along the request path can
    // lag a few seconds, which surfaces as PoP audience errors. Retry briefly.
    let mut last_err = None;
    let mut new = None;
    for attempt in 1..=10 {
        match signer_new.signin(ClientId::new("pubky.migrate")?).await {
            Ok(session) => {
                new = Some(session);
                break;
            }
            Err(e) => {
                eprintln!("signin attempt {attempt}/10 failed: {e:#}");
                last_err = Some(e);
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        }
    }
    let new = match new {
        Some(session) => session,
        None => return Err(last_err.unwrap()).context("signin on new homeserver"),
    };

    // Upload everything.
    for (i, (path, bytes)) in files.iter().enumerate() {
        new.storage()
            .put(path, bytes.clone())
            .await
            .with_context(|| format!("writing {path} to new homeserver"))?;
        println!("[{}/{}] uploaded {path}", i + 1, files.len());
    }

    // Verify via a fresh client that the identity resolves to the new
    // homeserver from the network's point of view.
    let verifier = new_client()?;
    for _ in 0..30 {
        let resolved = verifier.get_homeserver_of(&user).await?;
        if resolved.as_ref() == Some(&new_homeserver) {
            return Ok(Outcome {
                old_homeserver,
                new_homeserver,
                files: paths,
                bytes: total_bytes,
            });
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
    bail!("identity record did not converge on the new homeserver within 60s; data was copied, and the record will settle shortly")
}
