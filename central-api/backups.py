"""Encrypted backup store and central self-backup.

Sites upload an OpenPGP-encrypted bundle every night and download the newest
bundles of every other site and of central itself, so that each site holds a
copy of everything needed to rebuild any other part of the network.

Central never sees plaintext: bundles are encrypted to the organisation's
recovery PUBLIC key (BACKUP_PUBLIC_KEY). The private key is kept offline by the
administrator and is needed only by the installer's recovery modes.

Endpoints (all need a site X-API-Key unless stated):
  PUT  /api/v1/backup/site/<filename>               store the caller's bundle
  GET  /api/v1/backup/index                         list every stored bundle
  GET  /api/v1/backup/file/<kind>/<owner>/<filename> download one bundle
  POST /api/v1/admin/backup/run   (X-Admin-Key)     make a central backup now
"""

import base64
import fcntl
import hashlib
import hmac
import io
import json
import logging
import os
import random
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
from datetime import date, datetime, timezone

from flask import Blueprint, g, jsonify, request, send_file
from sqlalchemy.engine import make_url

logger = logging.getLogger("backups")

BACKUP_DIR = os.environ.get("BACKUP_DIR", "/data/backups")
MAX_BYTES = int(os.environ.get("BACKUP_MAX_BYTES", str(256 * 1024 * 1024)))
KEEP_PER_SITE = max(1, int(os.environ.get("BACKUP_KEEP_PER_SITE", "7")))
KEEP_CENTRAL = max(1, int(os.environ.get("BACKUP_KEEP_CENTRAL", "14")))
INTERVAL_HOURS = float(os.environ.get("BACKUP_INTERVAL_HOURS", "24"))

NAME_RE = re.compile(r"^bfbackup-(site|central)-([A-Za-z0-9._-]+)-(\d{8}T\d{6}Z)\.tar\.gz\.gpg$")
ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
# First byte of a public-key-encrypted OpenPGP message (PKESK packet).
PKESK_FIRST_BYTES = (0x84, 0x85, 0xC1)

# Keys written to env/central.env inside a central bundle, i.e. what a rebuilt
# central needs in its .env to be the same server as far as the sites can tell.
ENV_KEYS = (
    "ADMIN_KEY", "CENTRAL_DOMAIN", "CENTRAL_SITE_ADDRESSES", "GUNICORN_WORKERS",
    "BACKUP_PUBLIC_KEY", "BACKUP_KEEP_PER_SITE", "BACKUP_KEEP_CENTRAL",
    "SITE_MONITOR_ENABLED", "SITE_MONITOR_INTERVAL_SEC",
    "SITE_MONITOR_TIMEOUT_SEC", "SITE_MONITOR_FAIL_THRESHOLD",
    "GRAPH_TENANT_ID", "GRAPH_CLIENT_ID", "GRAPH_CLIENT_SECRET",
    "GRAPH_FROM_EMAIL", "ADMIN_EMAIL", "SITE_MONITOR_ALERT_EMAILS",
)


def safe_id(value: str) -> str:
    """Same normalisation the site backup script applies to its site id."""
    out = re.sub(r"[^A-Za-z0-9._-]", "-", value or "")
    return out.lstrip(".-").rstrip("-")


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _owner_dir(kind: str, owner: str) -> str:
    if kind == "central":
        return os.path.join(BACKUP_DIR, "central")
    return os.path.join(BACKUP_DIR, "sites", owner)


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _meta(path: str) -> dict:
    """Checksum/size for a stored bundle; cached in a sidecar file."""
    side = path + ".json"
    try:
        with open(side) as f:
            meta = json.load(f)
        if meta.get("size") == os.path.getsize(path) and meta.get("sha256"):
            return meta
    except (OSError, ValueError):
        pass
    meta = {"sha256": _sha256_file(path), "size": os.path.getsize(path), "stored_utc": _utcnow()}
    try:
        with open(side + ".tmp", "w") as f:
            json.dump(meta, f)
        os.replace(side + ".tmp", side)
    except OSError:
        pass
    return meta


def _bundles_in(directory: str) -> list:
    try:
        names = [n for n in os.listdir(directory) if NAME_RE.match(n)]
    except OSError:
        return []
    return sorted(names, reverse=True)


def _prune(directory: str, keep: int) -> None:
    for name in _bundles_in(directory)[keep:]:
        for path in (os.path.join(directory, name), os.path.join(directory, name + ".json")):
            try:
                os.remove(path)
            except OSError:
                pass
        logger.info("pruned %s", name)


def _index() -> list:
    out = []
    dirs = [("central", None, os.path.join(BACKUP_DIR, "central"))]
    sites_root = os.path.join(BACKUP_DIR, "sites")
    try:
        for owner in sorted(os.listdir(sites_root)):
            if ID_RE.match(owner) and owner not in (".", ".."):
                dirs.append(("site", owner, os.path.join(sites_root, owner)))
    except OSError:
        pass
    for kind, owner, directory in dirs:
        for name in _bundles_in(directory):
            m = NAME_RE.match(name)
            meta = _meta(os.path.join(directory, name))
            out.append({
                "kind": kind,
                "site_id": owner or m.group(2),
                "filename": name,
                "created": m.group(3),
                "size": meta["size"],
                "sha256": meta["sha256"],
                "stored_utc": meta.get("stored_utc"),
            })
    return out


# ── Recovery key ──────────────────────────────────────────────────────────────

def _load_recovery_key(workdir: str):
    """Return (key_path, fingerprint). Raises ValueError with a usable message."""
    b64 = "".join((os.environ.get("BACKUP_PUBLIC_KEY") or "").split())
    if not b64:
        raise ValueError("BACKUP_PUBLIC_KEY is not set")
    try:
        raw = base64.b64decode(b64, validate=True)
    except Exception:
        raise ValueError("BACKUP_PUBLIC_KEY is not valid base64")
    if b"PRIVATE KEY" in raw:
        raise ValueError("BACKUP_PUBLIC_KEY contains a PRIVATE key; remove it and issue a new recovery key")
    key_path = os.path.join(workdir, "recovery.pub")
    with open(key_path, "wb") as f:
        f.write(raw)
    home = os.path.join(workdir, "gnupg")
    os.makedirs(home, mode=0o700, exist_ok=True)
    res = subprocess.run(
        ["gpg", "--homedir", home, "--batch", "--no-tty", "--with-colons", "--show-keys", key_path],
        capture_output=True, text=True, timeout=30,
    )
    if res.returncode != 0:
        raise ValueError("BACKUP_PUBLIC_KEY is not an OpenPGP public key")
    fingerprint, can_encrypt = "", False
    for line in res.stdout.splitlines():
        f = line.split(":")
        if f[0] == "sec":
            raise ValueError("BACKUP_PUBLIC_KEY contains a PRIVATE key; remove it and issue a new recovery key")
        if f[0] in ("pub", "sub") and len(f) > 11 and "e" in f[11] and f[1] not in ("r", "e", "d", "i"):
            can_encrypt = True
        if f[0] == "fpr" and not fingerprint and len(f) > 9:
            fingerprint = f[9]
    if not can_encrypt:
        raise ValueError("BACKUP_PUBLIC_KEY has no usable encryption key (expired or revoked?)")
    return key_path, fingerprint


def recovery_key_status() -> dict:
    work = tempfile.mkdtemp(prefix="bfkey-")
    try:
        _, fpr = _load_recovery_key(work)
        return {"configured": True, "fingerprint": fpr}
    except ValueError as exc:
        return {"configured": False, "error": str(exc)}
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ── Central self-backup ───────────────────────────────────────────────────────

def _json_value(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(bytes(value)).decode()
    if value is None or isinstance(value, (bool, int, float, str, list, dict)):
        return value
    return str(value)


def export_database(db) -> dict:
    """Every model table as plain JSON, read in one consistent snapshot."""
    tables = {}
    with db.engine.connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        for table in db.metadata.sorted_tables:
            rows = conn.execute(table.select()).mappings().all()
            tables[table.name] = [{k: _json_value(v) for k, v in row.items()} for row in rows]
    return {"format": 1, "exported_utc": _utcnow(), "tables": tables}


def _env_snapshot(app) -> str:
    lines = ["# bf-central .env recovered from a backup bundle"]
    try:
        url = make_url(app.config["SQLALCHEMY_DATABASE_URI"])
        lines += [f"DB_NAME={url.database or ''}", f"DB_USER={url.username or ''}",
                  f"DB_PASSWORD={url.password or ''}"]
    except Exception:
        logger.warning("could not parse DATABASE_URL for the env snapshot")
    for key in ENV_KEYS:
        value = os.environ.get(key)
        if value:
            lines.append(f"{key}={value}")
    return "\n".join(lines) + "\n"


def _add_bytes(tar: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mtime = int(time.time())
    info.mode = 0o600
    tar.addfile(info, io.BytesIO(data))


def run_central_backup(app, db) -> dict:
    """Create one encrypted central bundle. Returns its index entry."""
    work = tempfile.mkdtemp(prefix="bfbackup-")
    try:
        key_path, fingerprint = _load_recovery_key(work)
        with app.app_context():
            export = export_database(db)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        owner = safe_id(os.environ.get("CENTRAL_DOMAIN") or "central") or "central"
        name = f"bfbackup-central-{owner}-{stamp}.tar.gz.gpg"
        manifest = {
            "format": 1, "kind": "central", "site_id": owner, "created_utc": stamp,
            "recovery_key_fingerprint": fingerprint,
            "database": {"file": "db/central.json", "format": "bf-central JSON export v1"},
            "row_counts": {t: len(rows) for t, rows in export["tables"].items()},
            "sites": sorted(r.get("site_id") for r in export["tables"].get("sites", [])),
        }
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            _add_bytes(tar, "manifest.json", json.dumps(manifest, indent=2).encode())
            _add_bytes(tar, "db/central.json", json.dumps(export).encode())
            _add_bytes(tar, "env/central.env", _env_snapshot(app).encode())

        directory = _owner_dir("central", owner)
        os.makedirs(directory, exist_ok=True)
        tmp = os.path.join(directory, f".{name}.partial")
        res = subprocess.run(
            ["gpg", "--homedir", os.path.join(work, "gnupg"), "--batch", "--no-tty", "--yes", "--quiet",
             "--trust-model", "always", "--compress-algo", "none",
             "--recipient-file", key_path, "--output", tmp, "--encrypt"],
            input=buf.getvalue(), capture_output=True, timeout=300,
        )
        if res.returncode != 0 or not os.path.exists(tmp) or os.path.getsize(tmp) == 0:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise RuntimeError("gpg encryption failed: " + res.stderr.decode(errors="replace")[:300])
        final = os.path.join(directory, name)
        os.replace(tmp, final)
        meta = _meta(final)
        _prune(directory, KEEP_CENTRAL)
        logger.info("central backup written: %s (%d bytes)", name, meta["size"])
        return {"filename": name, "size": meta["size"], "sha256": meta["sha256"],
                "row_counts": manifest["row_counts"]}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _newest_central_age_hours() -> float:
    names = _bundles_in(os.path.join(BACKUP_DIR, "central"))
    if not names:
        return float("inf")
    stamp = NAME_RE.match(names[0]).group(3)
    made = datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - made).total_seconds() / 3600.0


def _locked_central_backup(app, db, only_if_due: bool, wait: bool):
    """Serialise across gunicorn workers with a file lock."""
    os.makedirs(BACKUP_DIR, exist_ok=True)
    with open(os.path.join(BACKUP_DIR, ".lock"), "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return None
        if only_if_due and _newest_central_age_hours() < INTERVAL_HOURS:
            return None
        return run_central_backup(app, db)


def _scheduler(app, db) -> None:
    time.sleep(random.uniform(20, 60))
    warned = False
    while True:
        try:
            _locked_central_backup(app, db, only_if_due=True, wait=False)
            warned = False
        except ValueError as exc:
            if not warned:
                logger.warning("central self-backup is OFF: %s", exc)
                warned = True
        except Exception:
            logger.exception("central self-backup failed")
        time.sleep(600)


# ── HTTP API ──────────────────────────────────────────────────────────────────

def init_backups(app, db, require_site_key) -> None:
    bp = Blueprint("backups", __name__)

    @bp.route("/api/v1/backup/site/<filename>", methods=["PUT"])
    @require_site_key
    def upload_site_backup(filename):
        owner = safe_id(g.site.site_id)
        m = NAME_RE.match(filename)
        if not m or m.group(1) != "site" or not owner or m.group(2) != owner:
            return jsonify({"error": "filename must be bfbackup-site-<your site id>-<UTC stamp>.tar.gz.gpg"}), 400
        if request.content_length is not None and request.content_length > MAX_BYTES:
            return jsonify({"error": f"bundle larger than {MAX_BYTES} bytes"}), 413

        directory = _owner_dir("site", owner)
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".upload-")
        digest, size, first = hashlib.sha256(), 0, None
        error = None
        try:
            with os.fdopen(fd, "wb") as out:
                while True:
                    chunk = request.stream.read(1 << 20)
                    if not chunk:
                        break
                    if first is None:
                        first = chunk[0]
                    size += len(chunk)
                    if size > MAX_BYTES:
                        error = (jsonify({"error": f"bundle larger than {MAX_BYTES} bytes"}), 413)
                        break
                    digest.update(chunk)
                    out.write(chunk)
            if error is None and (size == 0 or first not in PKESK_FIRST_BYTES):
                error = (jsonify({"error": "not an OpenPGP public-key-encrypted message; refusing to store it"}), 400)
            declared = request.headers.get("X-Backup-SHA256", "").strip().lower()
            if error is None and declared and not hmac.compare_digest(declared, digest.hexdigest()):
                error = (jsonify({"error": "checksum mismatch"}), 400)
            if error is not None:
                return error
            final = os.path.join(directory, filename)
            os.replace(tmp, final)
            tmp = None
            with open(final + ".json", "w") as f:
                json.dump({"sha256": digest.hexdigest(), "size": size, "stored_utc": _utcnow()}, f)
            _prune(directory, KEEP_PER_SITE)
            logger.info("stored backup %s from site %s (%d bytes)", filename, g.site.site_id, size)
            return jsonify({"stored": filename, "size": size, "sha256": digest.hexdigest()}), 201
        finally:
            if tmp:
                try:
                    os.remove(tmp)
                except OSError:
                    pass

    @bp.route("/api/v1/backup/index", methods=["GET"])
    @require_site_key
    def backup_index():
        return jsonify({
            "generated_utc": _utcnow(),
            "recovery_key": recovery_key_status(),
            "backups": _index(),
        })

    @bp.route("/api/v1/backup/file/<kind>/<owner>/<filename>", methods=["GET"])
    @require_site_key
    def download_backup(kind, owner, filename):
        m = NAME_RE.match(filename)
        if (kind not in ("site", "central") or not ID_RE.match(owner) or owner in (".", "..")
                or not m or m.group(1) != kind or m.group(2) != owner):
            return jsonify({"error": "not found"}), 404
        path = os.path.join(_owner_dir(kind, owner), filename)
        if not os.path.isfile(path):
            return jsonify({"error": "not found"}), 404
        return send_file(path, mimetype="application/octet-stream",
                         as_attachment=True, download_name=filename)

    @bp.route("/api/v1/admin/backup/run", methods=["POST"])
    def admin_run_backup():
        supplied = request.headers.get("X-Admin-Key", "").strip()
        expected = os.environ.get("ADMIN_KEY", "")
        if not supplied or not expected or not hmac.compare_digest(supplied, expected):
            return jsonify({"error": "Unauthorized"}), 401
        try:
            result = _locked_central_backup(app, db, only_if_due=False, wait=True)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 409
        except Exception as exc:
            logger.exception("manual central backup failed")
            return jsonify({"error": str(exc)}), 500
        return jsonify(result), 201

    app.register_blueprint(bp)

    if os.environ.get("BF_CENTRAL_NO_WORKERS") != "1":
        threading.Thread(target=_scheduler, args=(app, db), daemon=True, name="central-backup").start()
