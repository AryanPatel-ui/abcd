"""SQLite-backed visit sessions, signed cookies, and sliding rate limits."""

from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time

from fastapi import HTTPException
from fastapi.responses import Response

from . import config


@dataclass
class Visit:
    created_at: float
    requests: list[tuple[float, str, str, int, int]] = field(default_factory=list)
    moves: list[tuple[int, float, float]] = field(default_factory=list)
    last_event_time: float | None = None
    clicks: Counter = field(default_factory=Counter)
    touch_seen: bool = False
    keydown_seen: bool = False
    challenge_until: float = 0
    verified_until: float = 0
    local_code: str | None = None
    csrf_token: str | None = None
    attempts: int = 0


DB_PATH = config.DB_PATH
new_directory = not DB_PATH.parent.exists()
DB_PATH.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
if new_directory:
    os.chmod(DB_PATH.parent, 0o700)
descriptor = os.open(DB_PATH, os.O_RDWR | os.O_CREAT, 0o600)
os.close(descriptor)
os.chmod(DB_PATH, 0o600)
connection = sqlite3.connect(DB_PATH, timeout=5, isolation_level=None, check_same_thread=False)
connection.execute("PRAGMA journal_mode=WAL")
connection.execute("PRAGMA busy_timeout=5000")
connection.execute("PRAGMA synchronous=NORMAL")
connection.execute("CREATE TABLE IF NOT EXISTS visits (visit_id TEXT PRIMARY KEY, created_at REAL NOT NULL, data TEXT NOT NULL)")
connection.execute("CREATE INDEX IF NOT EXISTS visits_created_at ON visits(created_at)")
connection.execute("CREATE TABLE IF NOT EXISTS rate_events (id INTEGER PRIMARY KEY, bucket TEXT NOT NULL, ts REAL NOT NULL)")
connection.execute("CREATE INDEX IF NOT EXISTS rate_bucket_ts ON rate_events(bucket, ts)")
connection.execute("CREATE INDEX IF NOT EXISTS rate_ts ON rate_events(ts)")
connection.execute("CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
connection.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts REAL NOT NULL, event TEXT NOT NULL, record TEXT NOT NULL, source_fingerprint TEXT UNIQUE)")
connection.execute("CREATE INDEX IF NOT EXISTS events_ts ON events(ts)")
connection.execute("CREATE INDEX IF NOT EXISTS events_name_ts ON events(event, ts)")
db_lock = threading.RLock()

# Preserve local cookies across restarts when no explicit signing key is supplied.
if not os.environ.get("VISIT_SIGNING_KEY"):
    connection.execute("INSERT OR IGNORE INTO settings(name, value) VALUES ('signing_key', ?)",
                       (secrets.token_hex(32),))
    config.SIGNING_KEY = bytes.fromhex(connection.execute(
        "SELECT value FROM settings WHERE name='signing_key'").fetchone()[0])


def visit_to_json(visit: Visit) -> str:
    data = vars(visit).copy()
    data["clicks"] = dict(visit.clicks)
    return json.dumps(data, separators=(",", ":"))


def visit_from_json(raw: str) -> Visit:
    data = json.loads(raw)
    data["requests"] = [tuple(item) for item in data["requests"]]
    data["moves"] = [tuple(item) for item in data["moves"]]
    data["clicks"] = Counter(data["clicks"])
    return Visit(**data)


def signed_cookie(visit_id: str, issued: int) -> str:
    payload = f"{visit_id}.{issued}"
    signature = hmac.new(config.SIGNING_KEY, payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{signature}"


def visit_cookie_header(visit_id: str) -> bytes:
    response = Response()
    response.set_cookie(config.COOKIE_NAME, signed_cookie(visit_id, int(time.time())),
                        max_age=config.COOKIE_TTL_S, httponly=True, samesite="lax", path="/")
    return next(value for name, value in response.raw_headers if name == b"set-cookie")


def get_visit(visit_id: str) -> Visit | None:
    with db_lock:
        row = connection.execute("SELECT data FROM visits WHERE visit_id=?", (visit_id,)).fetchone()
    return visit_from_json(row[0]) if row else None


@contextmanager
def edit_visit(visit_id: str):
    """Commit in-place changes even when validation raises a handled HTTP error."""
    with db_lock:
        connection.execute("BEGIN IMMEDIATE")
        try:
            row = connection.execute("SELECT data FROM visits WHERE visit_id=?", (visit_id,)).fetchone()
            if row is None:
                raise HTTPException(403, "Visit expired; load a public page first")
            visit = visit_from_json(row[0])
            try:
                yield visit
            finally:
                connection.execute("UPDATE visits SET data=? WHERE visit_id=?",
                                   (visit_to_json(visit), visit_id))
                connection.commit()
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise


def evict_visit(visit_id: str):
    with db_lock, connection:
        connection.execute("DELETE FROM visits WHERE visit_id=?", (visit_id,))
        connection.execute("DELETE FROM rate_events WHERE bucket IN (?, ?)",
                           (f"telemetry:visit:{visit_id}", f"protected:visit:{visit_id}"))


def create_visit() -> str:
    now = time.time()
    with db_lock:
        connection.execute("BEGIN IMMEDIATE")
        try:
            connection.execute("DELETE FROM visits WHERE created_at <= ?", (now - config.COOKIE_TTL_S,))
            count = connection.execute("SELECT COUNT(*) FROM visits").fetchone()[0]
            excess = count - config.MAX_ACTIVE_VISITS + 1
            if excess > 0:
                connection.execute("DELETE FROM visits WHERE visit_id IN (SELECT visit_id FROM visits ORDER BY created_at, visit_id LIMIT ?)",
                                   (excess,))
            while True:
                visit_id = secrets.token_urlsafe(24)
                cursor = connection.execute("INSERT OR IGNORE INTO visits(visit_id, created_at, data) VALUES (?, ?, ?)",
                                            (visit_id, now, visit_to_json(Visit(created_at=now))))
                if cursor.rowcount:
                    connection.commit()
                    return visit_id
        except BaseException:
            connection.rollback()
            raise


def cookie_visit(value: str | None) -> str | None:
    if not value:
        return None
    try:
        visit_id, issued_text, signature = value.split(".")
        issued = int(issued_text)
    except (ValueError, AttributeError):
        return None
    if not visit_id or len(visit_id) > 80:
        return None
    expected = signed_cookie(visit_id, issued).rsplit(".", 1)[1]
    if not hmac.compare_digest(signature, expected):
        return None
    now = time.time()
    if issued > now + 5 or now - issued > config.COOKIE_TTL_S:
        return None
    visit = get_visit(visit_id)
    if visit is None:
        return None
    if now - visit.created_at > config.COOKIE_TTL_S:
        evict_visit(visit_id)
        return None
    return visit_id


def rate_allowed(ip: str, visit_id: str | None, group: str, now: float) -> bool:
    """Atomically enforce per-IP and per-visit counts over the past 60 seconds."""
    ip_limit = config.PAGE_RATE_LIMIT if group == "page" else config.IP_RATE_LIMIT
    ip_bucket = f"{group}:ip:{ip}"
    visit_bucket = f"{group}:visit:{visit_id}" if visit_id is not None else None
    with db_lock:
        connection.execute("BEGIN IMMEDIATE")
        try:
            connection.execute("DELETE FROM rate_events WHERE ts <= ?", (now - 60,))
            ip_count = connection.execute("SELECT COUNT(*) FROM rate_events WHERE bucket=?", (ip_bucket,)).fetchone()[0]
            visit_count = (connection.execute("SELECT COUNT(*) FROM rate_events WHERE bucket=?", (visit_bucket,)).fetchone()[0]
                           if visit_bucket else 0)
            if ip_count >= ip_limit or (visit_bucket and visit_count >= config.SESSION_RATE_LIMIT):
                connection.commit()
                return False
            connection.execute("INSERT INTO rate_events(bucket, ts) VALUES (?, ?)", (ip_bucket, now))
            if visit_bucket:
                connection.execute("INSERT INTO rate_events(bucket, ts) VALUES (?, ?)", (visit_bucket, now))
            connection.commit()
            return True
        except BaseException:
            connection.rollback()
            raise
