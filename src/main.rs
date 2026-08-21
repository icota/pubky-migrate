use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use pubky::{Keypair, PublicKey};

#[derive(Parser)]
#[command(version, about = "Migrate a Pubky identity (data + pkarr record) to a new homeserver")]
struct Cli {
    /// Public key of the new homeserver (z-base32, e.g. 5kci6da9...)
    new_homeserver: String,

    /// Recovery file of the identity (exported from pubky-app / pubky-ring)
    #[arg(long)]
    recovery_file: PathBuf,

    /// Signup token, if the new homeserver requires one
    #[arg(long)]
    signup_token: Option<String>,

    /// Only list what would be migrated/deleted; change nothing
    #[arg(long)]
    dry_run: bool,

    /// Delete the identity's files from the OLD homeserver instead of
    /// migrating. Only files with a byte-identical copy on the new
    /// homeserver are deleted. Requires --old-homeserver-url.
    #[arg(long)]
    delete_old: bool,

    /// ICANN base URL of the old homeserver (e.g. https://homeserver.pubky.app)
    #[arg(long, requires = "delete_old")]
    old_homeserver_url: Option<String>,

    /// Use a local testnet instead of the main network
    #[arg(long)]
    testnet: bool,
}

fn load_keypair(path: &PathBuf) -> Result<Keypair> {
    let bytes = std::fs::read(path).context("reading recovery file")?;
    if let Ok(keypair) = pubky::recovery_file::decrypt_recovery_file(&bytes, "") {
        return Ok(keypair);
    }
    // Non-interactive fallback for scripts; prompts on the TTY otherwise.
    let passphrase = match std::env::var("PUBKY_MIGRATE_PASSPHRASE") {
        Ok(p) => p,
        Err(_) => rpassword::prompt_password("Recovery file passphrase: ")?,
    };
    Ok(pubky::recovery_file::decrypt_recovery_file(
        &bytes,
        &passphrase,
    )?)
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let keypair = load_keypair(&cli.recovery_file)?;
    let new_homeserver =
        PublicKey::try_from(cli.new_homeserver.as_str()).context("new homeserver key")?;

    let new_client = move || {
        if cli.testnet {
            pubky::Pubky::testnet()
        } else {
            pubky::Pubky::new()
        }
        .map_err(anyhow::Error::from)
    };

    let outcome = if cli.delete_old {
        let old_url = url::Url::parse(cli.old_homeserver_url.as_deref().unwrap_or_default())
            .context("invalid --old-homeserver-url")?;
        let outcome = pubky_migrate::delete_old(
            new_client,
            keypair,
            new_homeserver,
            old_url,
            cli.dry_run,
        )
        .await?;
        if cli.dry_run {
            println!(
                "dry run: {} files would be deleted from the old homeserver, {} kept; nothing was changed",
                outcome.deleted.len(),
                outcome.skipped.len(),
            );
        } else {
            println!(
                "done: deleted {} files ({} bytes) from the old homeserver, {} skipped",
                outcome.deleted.len(),
                outcome.bytes,
                outcome.skipped.len(),
            );
        }
        return Ok(());
    } else {
        pubky_migrate::migrate(
            new_client,
            keypair,
            new_homeserver,
            cli.signup_token.as_deref(),
            cli.dry_run,
            None,
        )
        .await?
    };

    if cli.dry_run {
        println!(
            "dry run: {} files would be migrated; nothing was changed",
            outcome.files.len()
        );
    } else {
        println!(
            "done: migrated {} files ({} bytes) {} -> {}",
            outcome.files.len(),
            outcome.bytes,
            outcome.old_homeserver,
            outcome.new_homeserver,
        );
        println!(
            "note: the account on the old homeserver still exists; \
             it is unreachable via your identity now and can be left dormant."
        );
    }
    Ok(())
}
