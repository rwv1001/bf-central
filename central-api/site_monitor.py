"""Periodic health monitoring of registered bf-network sites.

Checks every active site's ``<api_url>/health`` endpoint on a fixed interval.
If a site fails ``SITE_MONITOR_FAIL_THRESHOLD`` consecutive checks (default: 3
checks at 60 s intervals = ~3 minutes), central emails the configured
administrators via Microsoft Graph API.  When the site returns HTTP 200 again,
central sends a recovery email including the outage duration.

State is persisted to ``SITE_MONITOR_STATE_FILE`` (default:
``/data/backups/site_monitor_state.json``) and serialised across Gunicorn
workers with an ``fcntl.flock`` lock so alerts are never duplicated and outage
state survives central restarts.

Admin endpoints (require ``X-Admin-Key``):
  GET  /api/v1/admin/site-monitor/status      current config + per-site state
  POST /api/v1/admin/site-monitor/check       run a check cycle immediately
  POST /api/v1/admin/site-monitor/test-email  send a test alert email
"""

import fcntl
import hmac
import html
import json
import logging
import os
import threading
import time
from datetime import datetime, timezone

import requests
from flask import Blueprint, jsonify, request
from models import Site

logger = logging.getLogger("site_monitor")

_graph_token_cache = {"token": None, "expires": 0.0}
_warned_unconfigured = False


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso_utc(dt: datetime | None = None) -> str:
    return (dt or _utcnow()).strftime("%Y-%m-%dT%H:%M:%SZ")


def _format_duration(seconds: float) -> str:
    total = max(0, int(round(seconds)))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if minutes:
        parts.append(f"{minutes}m")
    if secs or not parts:
        parts.append(f"{secs}s")
    return " ".join(parts)


def load_config() -> dict:
    backup_dir = os.environ.get("BACKUP_DIR", "/data/backups")
    state_file = os.environ.get(
        "SITE_MONITOR_STATE_FILE",
        os.path.join(backup_dir, "site_monitor_state.json"),
    )
    raw_recipients = (
        os.environ.get("SITE_MONITOR_ALERT_EMAILS", "").strip()
        or os.environ.get("ADMIN_EMAIL", "").strip()
    )
    recipients = []
    seen = set()
    for part in raw_recipients.split(","):
        addr = part.strip()
        if addr and addr.lower() not in seen:
            seen.add(addr.lower())
            recipients.append(addr)

    return {
        "enabled": os.environ.get("SITE_MONITOR_ENABLED", "true").strip().lower() != "false",
        "interval_sec": max(10, int(os.environ.get("SITE_MONITOR_INTERVAL_SEC", "60"))),
        "timeout_sec": max(3, int(os.environ.get("SITE_MONITOR_TIMEOUT_SEC", "15"))),
        "fail_threshold": max(1, int(os.environ.get("SITE_MONITOR_FAIL_THRESHOLD", "3"))),
        "state_file": state_file,
        "graph_tenant_id": os.environ.get("GRAPH_TENANT_ID", "").strip(),
        "graph_client_id": os.environ.get("GRAPH_CLIENT_ID", "").strip(),
        "graph_client_secret": os.environ.get("GRAPH_CLIENT_SECRET", "").strip(),
        "graph_from_email": os.environ.get("GRAPH_FROM_EMAIL", "").strip(),
        "recipients": recipients,
        "central_domain": os.environ.get("CENTRAL_DOMAIN", "").strip() or "bf-central",
    }


def _email_configured(cfg: dict) -> bool:
    return bool(
        cfg["graph_tenant_id"]
        and cfg["graph_client_id"]
        and cfg["graph_client_secret"]
        and cfg["graph_from_email"]
        and cfg["recipients"]
    )


# ── Microsoft Graph email ─────────────────────────────────────────────────────

def _get_graph_token(cfg: dict) -> str | None:
    now = time.time()
    if _graph_token_cache["token"] and _graph_token_cache["expires"] > now + 60:
        return _graph_token_cache["token"]

    tid = cfg["graph_tenant_id"]
    cid = cfg["graph_client_id"]
    secret = cfg["graph_client_secret"]
    if not (tid and cid and secret):
        return None

    url = f"https://login.microsoftonline.com/{tid}/oauth2/v2.0/token"
    try:
        resp = requests.post(
            url,
            data={
                "client_id": cid,
                "client_secret": secret,
                "scope": "https://graph.microsoft.com/.default",
                "grant_type": "client_credentials",
            },
            timeout=15,
        )
        if resp.status_code != 200:
            logger.error("Graph token request HTTP %d: %s", resp.status_code, resp.text[:300])
            return None
        body = resp.json()
        token = body.get("access_token")
        expires_in = int(body.get("expires_in", 3600))
        if not token:
            logger.error("Graph token response missing access_token")
            return None
        _graph_token_cache["token"] = token
        _graph_token_cache["expires"] = now + expires_in
        return token
    except Exception as exc:
        logger.error("Failed to obtain Graph token: %s", exc)
        return None


def send_email(cfg: dict, subject: str, html_body: str) -> tuple[bool, str | None]:
    """Send an HTML email via Microsoft Graph API. Returns (ok, error_message)."""
    global _warned_unconfigured

    if not _email_configured(cfg):
        if not _warned_unconfigured:
            logger.warning(
                "Site monitor email alerts disabled: set GRAPH_TENANT_ID, GRAPH_CLIENT_ID, "
                "GRAPH_CLIENT_SECRET, GRAPH_FROM_EMAIL, and ADMIN_EMAIL (or SITE_MONITOR_ALERT_EMAILS)"
            )
            _warned_unconfigured = True
        return False, "Graph email credentials or recipients not configured"

    _warned_unconfigured = False
    token = _get_graph_token(cfg)
    if not token:
        return False, "Failed to obtain Microsoft Graph access token"

    from_email = cfg["graph_from_email"]
    recipients = cfg["recipients"]
    payload = {
        "message": {
            "subject": subject,
            "body": {"contentType": "HTML", "content": html_body},
            "toRecipients": [{"emailAddress": {"address": addr}} for addr in recipients],
        },
        "saveToSentItems": "true",
    }
    url = f"https://graph.microsoft.com/v1.0/users/{from_email}/sendMail"
    try:
        resp = requests.post(
            url,
            json=payload,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            timeout=30,
        )
        if resp.status_code == 202:
            logger.info("Email sent: %s -> %s", subject, ", ".join(recipients))
            return True, None
        if resp.status_code == 401:
            _graph_token_cache["token"] = None
        err = f"Graph sendMail HTTP {resp.status_code}: {resp.text[:300]}"
        logger.error("%s", err)
        return False, err
    except Exception as exc:
        logger.error("Graph sendMail failed: %s", exc)
        return False, str(exc)


# ── Email formatting ──────────────────────────────────────────────────────────

def _build_down_email(
    site_id: str,
    display_name: str,
    health_url: str,
    error_detail: str,
    fail_count: int,
    down_since: str,
    last_seen_at: str | None,
    central_domain: str,
) -> tuple[str, str]:
    label = display_name or site_id
    subject = f"[bf-central] ALERT: Site DOWN — {label}"
    body = f"""
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif; color: #222; max-width: 640px;">
        <div style="background: #8B0000; color: #fff; padding: 14px 18px; border-radius: 6px 6px 0 0;">
            <h2 style="margin: 0; font-size: 18px;">Site Unreachable: {html.escape(label)}</h2>
        </div>
        <div style="border: 1px solid #ddd; border-top: none; padding: 16px 18px; border-radius: 0 0 6px 6px;">
            <p style="margin-top: 0;">
                <strong>{html.escape(central_domain)}</strong> has been unable to reach
                <strong>{html.escape(label)}</strong> (<code>{html.escape(site_id)}</code>)
                for <strong>{fail_count}</strong> consecutive health checks.
            </p>
            <table style="border-collapse: collapse; width: 100%; font-size: 14px; margin: 12px 0;">
                <tr><td style="padding: 6px 10px; border-bottom: 1px solid #eee; color: #555; width: 160px;">Site ID</td>
                    <td style="padding: 6px 10px; border-bottom: 1px solid #eee;"><code>{html.escape(site_id)}</code></td></tr>
                <tr><td style="padding: 6px 10px; border-bottom: 1px solid #eee; color: #555;">Health URL</td>
                    <td style="padding: 6px 10px; border-bottom: 1px solid #eee;"><code>{html.escape(health_url)}</code></td></tr>
                <tr><td style="padding: 6px 10px; border-bottom: 1px solid #eee; color: #555;">Error</td>
                    <td style="padding: 6px 10px; border-bottom: 1px solid #eee; color: #8B0000;"><strong>{html.escape(error_detail)}</strong></td></tr>
                <tr><td style="padding: 6px 10px; border-bottom: 1px solid #eee; color: #555;">Failing Since (UTC)</td>
                    <td style="padding: 6px 10px; border-bottom: 1px solid #eee;">{html.escape(down_since)}</td></tr>
                <tr><td style="padding: 6px 10px; border-bottom: 1px solid #eee; color: #555;">Last API Contact</td>
                    <td style="padding: 6px 10px; border-bottom: 1px solid #eee;">{html.escape(last_seen_at or 'Never')}</td></tr>
            </table>
            <p style="font-size: 13px; color: #555; margin-bottom: 0;">
                This alert was sent by <strong>bf-central</strong> because a sudden internet or power
                outage prevents the site's local watchdog from sending alerts. Check the site's
                internet connection, router/power, tunnel VPS, or captive-portal container.
            </p>
        </div>
    </div>
    """
    return subject, body


def _build_recovered_email(
    site_id: str,
    display_name: str,
    health_url: str,
    recovered_at: str,
    down_since: str | None,
    duration_str: str | None,
    central_domain: str,
) -> tuple[str, str]:
    label = display_name or site_id
    subject = f"[bf-central] RECOVERED: Site UP — {label}"
    duration_row = ""
    if duration_str:
        duration_row = (
            f'<tr><td style="padding: 6px 10px; border-bottom: 1px solid #eee; color: #555;">Outage Duration</td>'
            f'<td style="padding: 6px 10px; border-bottom: 1px solid #eee;"><strong>{html.escape(duration_str)}</strong></td></tr>'
        )
    down_since_row = ""
    if down_since:
        down_since_row = (
            f'<tr><td style="padding: 6px 10px; border-bottom: 1px solid #eee; color: #555;">Down Since (UTC)</td>'
            f'<td style="padding: 6px 10px; border-bottom: 1px solid #eee;">{html.escape(down_since)}</td></tr>'
        )
    body = f"""
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif; color: #222; max-width: 640px;">
        <div style="background: #28a745; color: #fff; padding: 14px 18px; border-radius: 6px 6px 0 0;">
            <h2 style="margin: 0; font-size: 18px;">Site Recovered: {html.escape(label)}</h2>
        </div>
        <div style="border: 1px solid #ddd; border-top: none; padding: 16px 18px; border-radius: 0 0 6px 6px;">
            <p style="margin-top: 0;">
                <strong>{html.escape(label)}</strong> (<code>{html.escape(site_id)}</code>) is
                responding normally again to health checks from <strong>{html.escape(central_domain)}</strong>.
            </p>
            <table style="border-collapse: collapse; width: 100%; font-size: 14px; margin: 12px 0;">
                <tr><td style="padding: 6px 10px; border-bottom: 1px solid #eee; color: #555; width: 160px;">Site ID</td>
                    <td style="padding: 6px 10px; border-bottom: 1px solid #eee;"><code>{html.escape(site_id)}</code></td></tr>
                <tr><td style="padding: 6px 10px; border-bottom: 1px solid #eee; color: #555;">Health URL</td>
                    <td style="padding: 6px 10px; border-bottom: 1px solid #eee;"><code>{html.escape(health_url)}</code></td></tr>
                {down_since_row}
                <tr><td style="padding: 6px 10px; border-bottom: 1px solid #eee; color: #555;">Recovered At (UTC)</td>
                    <td style="padding: 6px 10px; border-bottom: 1px solid #eee;">{html.escape(recovered_at)}</td></tr>
                {duration_row}
            </table>
        </div>
    </div>
    """
    return subject, body


# ── State persistence ─────────────────────────────────────────────────────────

def _load_state(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            data.setdefault("sites", {})
            return data
    except FileNotFoundError:
        pass
    except Exception as exc:
        logger.warning("Could not read site monitor state %s: %s", path, exc)
    return {"last_run_epoch": 0, "sites": {}}


def _save_state(path: str, state: dict) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, sort_keys=True)
    os.replace(tmp, path)


# ── Site probing ──────────────────────────────────────────────────────────────

def probe_site(api_url: str, timeout_sec: int) -> tuple[bool, str | None]:
    """Probe ``<api_url>/health``. Returns ``(is_up, error_message)``."""
    health_url = f"{api_url.rstrip('/')}/health"
    try:
        resp = requests.get(health_url, timeout=timeout_sec)
        if resp.status_code == 200:
            try:
                body = resp.json()
                if isinstance(body, dict) and body.get("status") == "unhealthy":
                    return False, f"HTTP 200 but status=unhealthy ({body.get('db', '')})"
            except ValueError:
                pass
            return True, None
        detail = ""
        try:
            body = resp.json()
            if isinstance(body, dict):
                status = body.get("status") or body.get("error")
                db_info = body.get("db")
                parts = [str(p) for p in (status, db_info) if p]
                if parts:
                    detail = ": " + ", ".join(parts)
        except ValueError:
            snippet = (resp.text or "").strip().replace("\n", " ")[:120]
            if snippet:
                detail = f": {snippet}"
        return False, f"HTTP {resp.status_code}{detail}"
    except requests.exceptions.Timeout:
        return False, f"Timed out after {timeout_sec}s"
    except requests.exceptions.ConnectionError as exc:
        return False, f"Connection error: {exc}"
    except Exception as exc:
        return False, str(exc)


def run_check_cycle(app, cfg: dict | None = None, *, force: bool = False) -> dict | None:
    """Acquire the cross-worker lock and check every active site.

    Returns the updated state dict if this worker ran the cycle, or ``None`` if
    another worker already ran within the interval (when ``force=False``).
    """
    cfg = cfg or load_config()
    state_file = cfg["state_file"]
    parent = os.path.dirname(state_file)
    if parent:
        os.makedirs(parent, exist_ok=True)
    lock_path = state_file + ".lock"

    with open(lock_path, "w", encoding="utf-8") as lock_fh:
        flags = fcntl.LOCK_EX if force else (fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            fcntl.flock(lock_fh, flags)
        except BlockingIOError:
            return None

        state = _load_state(state_file)
        now_epoch = time.time()
        if not force and (now_epoch - float(state.get("last_run_epoch") or 0)) < (cfg["interval_sec"] - 1):
            return None

        with app.app_context():
            active_sites = Site.query.filter_by(active=True).order_by(Site.site_id).all()
            site_rows = [
                {
                    "site_id": s.site_id,
                    "display_name": s.display_name or s.site_id,
                    "api_url": (s.api_url or "").strip(),
                    "last_seen_at": s.last_seen_at.strftime("%Y-%m-%dT%H:%M:%SZ") if s.last_seen_at else None,
                }
                for s in active_sites
            ]

        sites_state = state.setdefault("sites", {})
        now_dt = _utcnow()
        now_iso = _iso_utc(now_dt)

        for row in site_rows:
            site_id = row["site_id"]
            api_url = row["api_url"]
            if not api_url:
                continue

            entry = sites_state.get(site_id) or {}
            entry["display_name"] = row["display_name"]
            entry["api_url"] = api_url
            entry["last_checked_at"] = now_iso

            is_up, error_detail = probe_site(api_url, cfg["timeout_sec"])
            health_url = f"{api_url.rstrip('/')}/health"

            if is_up:
                was_alerted = bool(entry.get("alerted_down"))
                down_since = entry.get("down_since")
                if was_alerted:
                    duration_str = None
                    if down_since:
                        try:
                            started = datetime.strptime(down_since, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                            duration_str = _format_duration((now_dt - started).total_seconds())
                        except ValueError:
                            pass
                    subject, body = _build_recovered_email(
                        site_id=site_id,
                        display_name=row["display_name"],
                        health_url=health_url,
                        recovered_at=now_iso,
                        down_since=down_since,
                        duration_str=duration_str,
                        central_domain=cfg["central_domain"],
                    )
                    send_email(cfg, subject, body)
                    logger.info("Site RECOVERED: %s (%s) after %s", site_id, api_url, duration_str or "unknown")
                elif entry.get("fail_count"):
                    logger.info(
                        "Site %s recovered before alert threshold (%d failure(s))",
                        site_id,
                        entry.get("fail_count"),
                    )

                entry["status"] = "up"
                entry["fail_count"] = 0
                entry["alerted_down"] = False
                entry["down_since"] = None
                entry["last_error"] = None
                entry["last_ok_at"] = now_iso
            else:
                fail_count = int(entry.get("fail_count") or 0) + 1
                if not entry.get("down_since"):
                    entry["down_since"] = now_iso
                entry["fail_count"] = fail_count
                entry["last_error"] = error_detail
                logger.warning(
                    "Site check failed (%d/%d): %s (%s) — %s",
                    fail_count,
                    cfg["fail_threshold"],
                    site_id,
                    health_url,
                    error_detail,
                )

                if fail_count >= cfg["fail_threshold"]:
                    entry["status"] = "down"
                    if not entry.get("alerted_down"):
                        subject, body = _build_down_email(
                            site_id=site_id,
                            display_name=row["display_name"],
                            health_url=health_url,
                            error_detail=error_detail or "Unknown error",
                            fail_count=fail_count,
                            down_since=entry["down_since"],
                            last_seen_at=row["last_seen_at"],
                            central_domain=cfg["central_domain"],
                        )
                        sent, _ = send_email(cfg, subject, body)
                        if sent:
                            entry["alerted_down"] = True
                        else:
                            entry["alerted_down"] = False
                else:
                    entry.setdefault("status", "up")
                    entry.setdefault("alerted_down", False)

            sites_state[site_id] = entry

        state["last_run_epoch"] = now_epoch
        state["last_run_at"] = now_iso
        _save_state(state_file, state)
        return state


def _monitor_loop(app) -> None:
    time.sleep(15)
    while True:
        cfg = load_config()
        if cfg["enabled"]:
            try:
                run_check_cycle(app, cfg=cfg, force=False)
            except Exception:
                logger.exception("Site monitor cycle failed")
        time.sleep(min(cfg["interval_sec"], 30))


# ── Admin HTTP API ────────────────────────────────────────────────────────────

def _require_admin_key():
    admin_key = request.headers.get("X-Admin-Key", "").strip()
    expected = os.environ.get("ADMIN_KEY", "")
    if not admin_key or not expected or not hmac.compare_digest(admin_key, expected):
        return jsonify({"error": "Forbidden"}), 403
    return None


def init_site_monitor(app, db) -> None:  # noqa: ARG001 - kept consistent with init_backups
    bp = Blueprint("site_monitor", __name__)

    @bp.route("/api/v1/admin/site-monitor/status", methods=["GET"])
    def site_monitor_status():
        denied = _require_admin_key()
        if denied:
            return denied
        cfg = load_config()
        state = _load_state(cfg["state_file"])
        return jsonify({
            "enabled": cfg["enabled"],
            "interval_sec": cfg["interval_sec"],
            "timeout_sec": cfg["timeout_sec"],
            "fail_threshold": cfg["fail_threshold"],
            "email_configured": _email_configured(cfg),
            "recipients": cfg["recipients"],
            "last_run_at": state.get("last_run_at"),
            "sites": state.get("sites", {}),
        })

    @bp.route("/api/v1/admin/site-monitor/check", methods=["POST"])
    def site_monitor_check_now():
        denied = _require_admin_key()
        if denied:
            return denied
        cfg = load_config()
        state = run_check_cycle(app, cfg=cfg, force=True) or _load_state(cfg["state_file"])
        return jsonify({
            "checked_at": state.get("last_run_at"),
            "sites": state.get("sites", {}),
        })

    @bp.route("/api/v1/admin/site-monitor/test-email", methods=["POST"])
    def site_monitor_test_email():
        denied = _require_admin_key()
        if denied:
            return denied
        cfg = load_config()
        now_iso = _iso_utc()
        subject = f"[bf-central] Test Alert Email ({cfg['central_domain']})"
        body = (
            f"<p>This is a test email from <strong>{html.escape(cfg['central_domain'])}</strong> "
            f"site monitoring sent at {html.escape(now_iso)}.</p>"
            f"<p>If you received this message, Microsoft Graph alerting is working correctly.</p>"
        )
        ok, err = send_email(cfg, subject, body)
        if not ok:
            return jsonify({"ok": False, "error": err}), 500
        return jsonify({"ok": True, "recipients": cfg["recipients"], "sent_at": now_iso})

    app.register_blueprint(bp)

    if os.environ.get("BF_CENTRAL_NO_WORKERS") != "1":
        cfg = load_config()
        if cfg["enabled"]:
            threading.Thread(
                target=_monitor_loop,
                args=(app,),
                daemon=True,
                name="site-monitor",
            ).start()
            logger.info(
                "Site monitor started (interval=%ds, threshold=%d, email=%s)",
                cfg["interval_sec"],
                cfg["fail_threshold"],
                "configured" if _email_configured(cfg) else "unconfigured",
            )
        else:
            logger.info("Site monitor disabled (SITE_MONITOR_ENABLED=false)")
