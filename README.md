# bf-central

Central registry for the bf-network sites: users and devices registered at one
site are known at the others. Each site talks to it with its own API key.

Installed and registered by `bf-network/installer/installer.sh`; configuration
is in `.env` (see `.env.example`).

## Backups

Central is one half of the sites' disaster-recovery scheme (full runbook:
`docs/RECOVERY.md` in the bf-network repository).

- **Sites' bundles.** Every site uploads an encrypted bundle each night
  (`PUT /api/v1/backup/site/<file>`) and downloads the newest bundles of every
  other site and of central (`GET /api/v1/backup/index`, `/api/v1/backup/file/…`).
  Central only stores them: they are encrypted to the organisation's recovery
  public key and central has no key that opens them. Uploads that are not
  public-key-encrypted OpenPGP messages are refused.
- **Central's own backup.** With `BACKUP_PUBLIC_KEY` set in `.env`, central
  writes an encrypted copy of its database and settings once a day. The sites
  download it, so central can be rebuilt from any site.
  Make one immediately:
  `curl -X POST -H "X-Admin-Key: $ADMIN_KEY" http://<domain>/api/v1/admin/backup/run`
- Files live in the `bf-central_backups` Docker volume
  (`/data/backups` in the `central-api` container).

### Rebuilding central

Use the installer; it installs this repository on a new server with the old
`.env` and loads the data, so no site has to be re-registered:

```
sudo ./installer.sh --restore-central bfbackup-central-<domain>-<date>.tar.gz.gpg
```

What it runs for the data, should you ever need to do it by hand on a server
whose database is **empty**:

```
docker compose exec -T central-api python restore_backup.py < central.json
```

`central.json` is `db/central.json` from a decrypted central bundle. The tool
refuses to touch a database that already has rows unless given `--force`,
which deletes them first.

## Turning on HTTPS

By default central is served over plain HTTP, so site API keys and password
hashes cross the internet unencrypted. `.env.example` describes
`CENTRAL_SITE_ADDRESSES`, which lets Caddy serve HTTPS alongside HTTP while the
sites are switched over one at a time.
