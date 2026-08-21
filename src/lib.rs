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
use pubky::{
    AuthFlowKind, Capabilities, ClientId, Keypair, Pubky, PubkyGrantAuthFlow, PubkySession,
    PubkySigner, PublicKey,
};
use url::Url;

pub mod legacy;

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

/// Sign in to the old homeserver, preferring read-only capabilities.
///
/// The plain `signin()` requests a root grant, which restricted homeservers
/// (e.g. accounts with `allowed_write_paths`) reject — so try an auth flow
/// with explicit read-only capabilities first, falling back to `/pub/` only.
/// Legacy (pre-grant-auth) homeservers reject all of that; for those, fall
/// back to the deprecated cookie signin.
async fn signin_read_only(
    pubky: &Pubky,
    signer: &PubkySigner,
    auth_relay: Option<&Url>,
) -> Result<PubkySession> {
    let mut last_err = None;
    for caps_str in ["/pub/:r,/priv/:r", "/pub/:r"] {
        let caps = caps_str.parse::<Capabilities>()?.normalize();
        let mut builder = PubkyGrantAuthFlow::builder(
            &caps,
            AuthFlowKind::signin(),
            ClientId::new("pubky.migrate")?,
        )
        .client(pubky.client().clone());
        if let Some(relay) = auth_relay {
            builder = builder.relay(relay.clone());
        }
        let flow = builder.start()?;
        signer.approve_auth(flow.authorization_url()).await?;
        match flow.await_approval().await {
            Ok(session) => return Ok(session),
            Err(e) => {
                eprintln!("warning: signin with capabilities {caps_str} failed: {e:#}");
                last_err = Some(e);
            }
        }
    }

    eprintln!("grant auth failed; trying legacy cookie signin");
    #[allow(deprecated)]
    match signer.signin_cookie().await {
        Ok(session) => Ok(session),
        Err(e) => Err(last_err.unwrap_or(e)).context("signin on old homeserver"),
    }
}

pub struct DeleteOutcome {
    /// Files deleted from the old homeserver (identical copy verified on the new one).
    pub deleted: Vec<String>,
    /// Files left on the old homeserver (missing or different on the new one).
    pub skipped: Vec<String>,
    pub bytes: u64,
}

/// Delete the identity's files from the old homeserver, after verifying that
/// an identical copy exists on the new one.
///
/// Safety properties:
/// - refuses to run unless the identity's pkarr record currently points at
///   `new_homeserver` (i.e. the migration already happened),
/// - a file is only deleted when its bytes on the new homeserver are
///   identical to the old ones; anything else is skipped and reported,
/// - the account itself is left in place (there is no account-deletion API).
///
/// `old_homeserver_url` is the old homeserver's ICANN base URL
/// (e.g. `https://homeserver.pubky.app`). The old server is talked to with
/// the legacy cookie protocol because its address can no longer be resolved
/// from the identity record (that now points at the new homeserver).
pub async fn delete_old<F>(
    new_client: F,
    keypair: Keypair,
    new_homeserver: PublicKey,
    old_homeserver_url: Url,
    dry_run: bool,
) -> Result<DeleteOutcome>
where
    F: Fn() -> Result<Pubky>,
{
    let user = keypair.public_key();

    // Safety anchor: the record must point at the new homeserver.
    let client = new_client()?;
    let current = client
        .get_homeserver_of(&user)
        .await?
        .context("no homeserver record found for this identity")?;
    if current != new_homeserver {
        bail!(
            "identity record points at {current}, not the new homeserver {new_homeserver}; \
             refusing to delete (run the migration first)"
        );
    }
    println!("identity: {user}");
    println!("record points at new homeserver: {current}");

    // New side: root session (the record resolves to the new homeserver).
    let new = client
        .signer(keypair.clone())
        .signin(ClientId::new("pubky.migrate")?)
        .await
        .context("signin on new homeserver")?;

    // Old side: legacy cookie session over plain HTTP.
    let old = legacy::LegacyClient::signin(old_homeserver_url, &keypair).await?;
    let mut old_files = Vec::new();
    for root in ROOTS {
        match old.list(root).await {
            Ok(paths) => {
                println!("{root} {} files on old homeserver", paths.len());
                old_files.extend(paths);
            }
            Err(e) => eprintln!("warning: could not list {root} on old homeserver: {e:#}"),
        }
    }

    let mut outcome = DeleteOutcome {
        deleted: Vec::new(),
        skipped: Vec::new(),
        bytes: 0,
    };
    for path in &old_files {
        let old_bytes = old.get(path).await?;
        let new_bytes = match new.storage().get(path).await {
            Ok(resp) => Some(resp.bytes().await?),
            Err(_) => None,
        };
        match new_bytes {
            Some(new_bytes) if new_bytes.as_ref() == old_bytes.as_slice() => {
                if dry_run {
                    println!("would delete {path} ({} bytes)", old_bytes.len());
                } else {
                    old.delete(path).await?;
                    println!("deleted {path}");
                }
                outcome.bytes += old_bytes.len() as u64;
                outcome.deleted.push(path.clone());
            }
            _ => {
                eprintln!("skipping {path}: missing or different on the new homeserver");
                outcome.skipped.push(path.clone());
            }
        }
    }

    Ok(outcome)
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
    auth_relay: Option<Url>,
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
    // Read-only grant: the public homeserver rejects root-capability signins.
    let old = signin_read_only(&client_old, &signer_old, auth_relay.as_ref()).await?;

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
