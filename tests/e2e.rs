//! End-to-end: migrate an identity between two local testnet homeservers.
//!
//! Needs a scratch PostgreSQL (trust auth), e.g.:
//!   initdb -D pg -U postgres --auth=trust
//!   pg_ctl -D pg start  (with unix_socket_directories set)
//!   TEST_PUBKY_CONNECTION_STRING="postgres://postgres@%2Fpath%2Fto%2Fsock/postgres?pubky-test=true"

use anyhow::Result;
use pubky::{ClientId, Keypair, Pubky};
use pubky_common::recovery_file::create_recovery_file;
use pubky_testnet::{
    pubky_homeserver::{ConfigToml, ConnectionString},
    EphemeralTestnet,
};

#[tokio::test]
async fn migrates_identity_between_homeservers() -> Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("pubky_homeserver=debug".parse()?),
        )
        .try_init();

    let conn: ConnectionString = std::env::var("TEST_PUBKY_CONNECTION_STRING")?.parse()?;
    let mut testnet = EphemeralTestnet::builder()
        .with_http_relay()
        .postgres(conn)
        .config(ConfigToml::default_test_config())
        .build()
        .await?;
    let old_hs = testnet.homeserver_app().public_key();
    let old_url = testnet
        .homeserver_app()
        .client_server()
        .icann_http_url_string();
    let new_hs = testnet.create_random_homeserver().await?.public_key();

    // Client wired to THIS testnet's bootstrap nodes and relays.
    let sdk = testnet.sdk()?;
    let relay = testnet.http_relay().local_link_url();

    // An identity living on the OLD homeserver, with public and private data.
    let keypair = Keypair::random();
    let user = keypair.public_key();
    let signer = sdk.signer(keypair.clone());
    signer.signup(&old_hs, None).await?;
    let session = signer.signin(ClientId::new("pubky.migrate")?).await?;
    session
        .storage()
        .put("/pub/pubky.app/profile.json", br#"{"name":"test"}"#.to_vec())
        .await?;
    session
        .storage()
        .put("/pub/pubky.app/posts/1.json", b"hello world".to_vec())
        .await?;
    session
        .storage()
        .put("/priv/my-app/settings.json", b"private-stuff".to_vec())
        .await?;

    // Recovery-file roundtrip, same as the CLI does.
    let file = create_recovery_file(&keypair, "test-passphrase");
    let restored = pubky::recovery_file::decrypt_recovery_file(&file, "test-passphrase")?;
    assert_eq!(restored.public_key(), user);

    // Dry run: inventory only, record untouched.
    let dry = pubky_migrate::migrate(|| testnet.sdk().map_err(anyhow::Error::from), restored, new_hs.clone(), None, true, Some(relay.clone())).await?;
    assert_eq!(dry.files.len(), 3);
    assert_eq!(sdk.get_homeserver_of(&user).await?.as_ref(), Some(&old_hs));

    // Real migration.
    let keypair2 = pubky::recovery_file::decrypt_recovery_file(&file, "test-passphrase")?;
    let outcome = pubky_migrate::migrate(|| testnet.sdk().map_err(anyhow::Error::from), keypair2, new_hs.clone(), None, false, Some(relay.clone())).await?;
    assert_eq!(outcome.files.len(), 3);
    assert_eq!(outcome.old_homeserver, old_hs);
    assert_eq!(outcome.new_homeserver, new_hs);

    // The record now resolves to the NEW homeserver for a fresh client...
    let resolved = testnet.sdk()?.get_homeserver_of(&user).await?;
    assert_eq!(resolved.as_ref(), Some(&new_hs));

    // ...and the data is served publicly from there.
    let body = testnet
        .sdk()?
        .public_storage()
        .get(format!("pubky://{}/pub/pubky.app/posts/1.json", user.z32()))
        .await?
        .text()
        .await?;
    assert_eq!(body, "hello world");

    // Private data came over too (readable via a session on the new homeserver).
    let new_session = sdk
        .signer(keypair)
        .signin(ClientId::new("pubky.migrate")?)
        .await?;
    let private = new_session
        .storage()
        .get("/priv/my-app/settings.json")
        .await?
        .text()
        .await?;
    assert_eq!(private, "private-stuff");

    // ── delete_old ──────────────────────────────────────────────────────
    let keypair3 = pubky::recovery_file::decrypt_recovery_file(&file, "test-passphrase")?;
    let old_url = url::Url::parse(&old_url)?;

    // dry run: deletes nothing.
    let dry = pubky_migrate::delete_old(
        || testnet.sdk().map_err(anyhow::Error::from),
        keypair3.clone(),
        new_hs.clone(),
        old_url.clone(),
        true,
    )
    .await?;
    assert_eq!(dry.deleted.len(), 3);
    assert!(dry.skipped.is_empty());
    let probe = pubky_migrate::legacy::LegacyClient::signin(old_url.clone(), &keypair3).await?;
    assert_eq!(probe.list("/pub/").await?.len(), 2, "dry run must not delete");
    assert_eq!(probe.list("/priv/").await?.len(), 1, "dry run must not delete");

    // real run: deletes everything from the old homeserver.
    let outcome = pubky_migrate::delete_old(
        || testnet.sdk().map_err(anyhow::Error::from),
        keypair3.clone(),
        new_hs.clone(),
        old_url.clone(),
        false,
    )
    .await?;
    assert_eq!(outcome.deleted.len(), 3);
    assert!(outcome.skipped.is_empty());
    assert_eq!(probe.list("/pub/").await?.len(), 0, "old homeserver must be empty");
    assert_eq!(probe.list("/priv/").await?.len(), 0, "old homeserver must be empty");

    // ...and is refused when the record points at the homeserver being cleaned.
    let refused = pubky_migrate::delete_old(
        || testnet.sdk().map_err(anyhow::Error::from),
        keypair3,
        old_hs.clone(), // wrong anchor: record points at new_hs
        old_url,
        true,
    )
    .await;
    assert!(refused.is_err());

    // The new homeserver still serves everything.
    let body = testnet
        .sdk()?
        .public_storage()
        .get(format!("pubky://{}/pub/pubky.app/profile.json", user.z32()))
        .await?
        .text()
        .await?;
    assert_eq!(body, r#"{"name":"test"}"#);

    Ok(())
}
