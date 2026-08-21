# pubky-migrate

Migrate a [Pubky](https://pubky.org) identity — all files plus the pkarr
record — from one homeserver to another.

Your identity is your keypair; it never lives on any homeserver. This tool
moves the rest:

1. signs in to the current homeserver (resolved from your pkarr record),
2. downloads every file under `/pub/` and `/priv/`,
3. signs up the same keypair on the new homeserver (this republishes your
   pkarr record to point at it),
4. uploads every file via a fresh client (a reused client's resolution cache
   would keep routing to the old homeserver),
5. verifies via a fresh client that the network resolves you to the new
   homeserver.

## Usage

You need:

- Your identity's **recovery file** (exported from
  [pubky-app](https://github.com/pubky/pubky-app) or
  [pubky-ring](https://github.com/pubky/pubky-ring); passphrase prompt if set).
- The new homeserver's **public key** (z-base32).
- A **signup token**, if the new homeserver requires one.

```bash
# Inventory only — lists what would be migrated, changes nothing:
cargo run -- <NEW_HOMESERVER_PUBKEY> --recovery-file ./my.pkarr --dry-run

# Migrate:
cargo run -- <NEW_HOMESERVER_PUBKEY> \
  --recovery-file ./my.pkarr \
  --signup-token XXXX-XXXX-XXXX
```

## Deleting the old copy

After a successful migration, the old homeserver still holds a copy of your
data. Delete it with `--delete-old`:

```bash
cargo run -- <NEW_HOMESERVER_PUBKEY> \
  --recovery-file ./my.pkarr \
  --delete-old --old-homeserver-url https://homeserver.pubky.app
```

Safety properties:

- refuses to run unless your pkarr record points at the new homeserver,
- a file is deleted only when the new homeserver serves a **byte-identical**
  copy; anything missing or different is skipped and reported,
- `--dry-run` shows what would be deleted without changing anything,
- the account itself is left in place (homeservers have no account-deletion
  API); it is dormant and unreachable via your identity.

The old homeserver is talked to with the legacy cookie protocol
(`POST /session` + `pubky-host` addressing), which works with both pre-v0.10
and current homeservers.

## Notes

- Files are buffered in memory during the move.
- App sessions/grants are not migrated; apps re-authorize on next use.
- The account on the old homeserver is left dormant (there is no
  account-deletion API yet).
- Safe to re-run: if it fails mid-copy, run it again.

## Development

The end-to-end test spins up two local homeservers and migrates an identity
between them. It needs a scratch PostgreSQL with trust auth:

```bash
initdb -D /tmp/pg -U postgres --auth=trust
# set unix_socket_directories in /tmp/pg/postgresql.conf, then:
pg_ctl -D /tmp/pg start

TEST_PUBKY_CONNECTION_STRING="postgres://postgres@%2Ftmp%2Fsockdir/postgres?pubky-test=true" \
  cargo test --test e2e
```

(Building the test dependencies requires `cmake` and a C toolchain for
aws-lc-sys.)

## License

MIT
