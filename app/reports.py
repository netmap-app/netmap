"""Daily reports: HTML pages another program writes and NetMap keeps.

A script on the network (a homelab agent, a cron job) renders a report once a
day and uploads it with the API token. NetMap stores it, keeps the newest
NETMAP_REPORTS_KEEP_DAYS days (60 by default) and shows them read-only under
Reports. One report per date: uploading the same date again replaces it.

The HTML is someone else's, so it is never put into NetMap's own page. It is
served on its own URL with a CSP that sandboxes it (no script, no forms, no
requests anywhere) and shown in a sandboxed <iframe>.
"""
import os
import re
from datetime import date, timedelta

from . import db, web_security

# The table is in db.SCHEMA (reports), so db.init() creates it.

MAX_BYTES = 2 * 1024 * 1024
STATUSES = ("ok", "warn", "crit", "")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


# Inline styles and data: images only. Nothing runs, nothing is fetched, and
# only this origin (and a site NetMap itself may be shown in) may frame it.
VIEW_CSP = ("sandbox; default-src 'none'; style-src 'unsafe-inline'; "
            "img-src data:; font-src data:; " + web_security.framed_by("'self'"))


def keep_days() -> int:
    try:
        return max(1, int(os.environ.get("NETMAP_REPORTS_KEEP_DAYS", "60")))
    except ValueError:
        return 60


def _day(raw) -> str:
    s = str(raw or "").strip()
    if not DATE_RE.match(s):
        raise ValueError("date must be YYYY-MM-DD")
    try:
        date.fromisoformat(s)
    except ValueError:
        raise ValueError("date must be a real date (YYYY-MM-DD)")
    return s


def save(payload: dict, actor: str) -> dict:
    """Store one report; returns its list row. Raises ValueError on bad input."""
    if not isinstance(payload, dict):
        raise ValueError("body must be a JSON object")
    day = _day(payload.get("date"))
    html = payload.get("html")
    if not isinstance(html, str) or not html.strip():
        raise ValueError("html is required")
    if len(html.encode("utf-8")) > MAX_BYTES:
        raise ValueError(f"html is larger than {MAX_BYTES // 1024 // 1024} MB")
    status = str(payload.get("status") or "").strip().lower()
    if status not in STATUSES:
        raise ValueError("status must be ok, warn or crit")
    title = " ".join(str(payload.get("title") or "").split())[:200]
    summary = " ".join(str(payload.get("summary") or "").split())[:300]
    db.conn().execute(
        "INSERT OR REPLACE INTO reports (day, title, status, summary, html, received_at, actor) "
        "VALUES (?,?,?,?,?,?,?)", (day, title, status, summary, html, db.now(), actor))
    prune()
    db.conn().commit()
    return get_meta(day)


def prune(today: date | None = None) -> int:
    cutoff = ((today or date.today()) - timedelta(days=keep_days() - 1)).isoformat()
    cur = db.conn().execute("DELETE FROM reports WHERE day < ?", (cutoff,))
    return cur.rowcount


_META = "day AS date, title, status, summary, length(CAST(html AS BLOB)) AS size, received_at"


def list_all() -> list[dict]:
    return [dict(r) for r in db.conn().execute(
        f"SELECT {_META} FROM reports ORDER BY day DESC").fetchall()]


def get_meta(day: str) -> dict | None:
    r = db.conn().execute(f"SELECT {_META} FROM reports WHERE day=?", (day,)).fetchone()
    return dict(r) if r else None


def get_html(day: str) -> str | None:
    r = db.conn().execute("SELECT html FROM reports WHERE day=?", (day,)).fetchone()
    return r["html"] if r else None
