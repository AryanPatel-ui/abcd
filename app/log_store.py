"""Redacted structured events stored in the existing SQLite database."""

from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import time

from . import config, storage


SENSITIVE_KEYS = {"cookie", "raw_cookie", "local_code", "csrf_token", "authorization",
                  "headers", "secret", "token"}
last_prune = 0.0


def visit_ref(visit_id):
    if not visit_id:
        return None
    digest = hmac.new(config.SIGNING_KEY, str(visit_id).encode(), hashlib.sha256).hexdigest()
    return digest[:24]


def _safe(value):
    if isinstance(value, dict):
        return {key: (visit_ref(item) if key == "visit_id" else _safe(item))
                for key, item in value.items() if key.lower() not in SENSITIVE_KEYS}
    if isinstance(value, (list, tuple)):
        return [_safe(item) for item in value]
    return value


def _prune_if_due(now):
    global last_prune
    if now - last_prune >= 3600:
        storage.connection.execute("DELETE FROM events WHERE ts < ?",
                                   (now - config.EVENT_RETENTION_DAYS * 86400,))
        last_prune = now


def emit(event: str, **fields):
    now = time.time()
    record = {"ts": now, "timestamp": datetime.fromtimestamp(now, timezone.utc).isoformat(),
              "event": event, **_safe(fields)}
    encoded = json.dumps(record, separators=(",", ":"), allow_nan=False)
    with storage.db_lock:
        owns_transaction = not storage.connection.in_transaction
        if owns_transaction:
            storage.connection.execute("BEGIN IMMEDIATE")
        try:
            _prune_if_due(now)
            storage.connection.execute("INSERT INTO events(ts, event, record) VALUES (?, ?, ?)",
                                       (now, event, encoded))
            if owns_transaction:
                storage.connection.commit()
        except BaseException:
            if owns_transaction:
                storage.connection.rollback()
            raise


def migrate_legacy_jsonl(log_dir: str | Path | None = None):
    """Import old rotations once, then remove each unchanged source after commit."""
    directory = Path(log_dir) if log_dir is not None else config.BASE / "logs"
    current = directory / "events.jsonl"
    files = [Path(f"{current}.{number}") for number in range(5, 0, -1)] + [current]
    files = [file for file in files if file.is_file()]
    imported = 0
    repaired = 0
    snapshots = {}
    now = time.time()
    with storage.db_lock:
        storage.connection.execute("BEGIN IMMEDIATE")
        try:
            for file in files:
                before = file.stat()
                snapshots[file] = (before.st_size, before.st_mtime_ns)
                with file.open(encoding="utf-8") as stream:
                    for line_no, line in enumerate(stream, 1):
                        try:
                            item = json.loads(line)
                        except json.JSONDecodeError:
                            # Recover the one observed legacy write that lost the
                            # opening quote and 't' of its timestamp field.
                            fixed = line.replace(',imestamp":', ',"timestamp":', 1)
                            if fixed == line:
                                raise ValueError(f"Invalid JSONL event at {file}:{line_no}") from None
                            item = json.loads(fixed)
                            repaired += 1
                        if not isinstance(item, dict) or not isinstance(item.get("ts"), (int, float)) or not isinstance(item.get("event"), str):
                            raise ValueError(f"Invalid JSONL event at {file}:{line_no}")
                        fingerprint = hashlib.sha256(f"{file.name}:{line_no}:".encode() + line.encode()).hexdigest()
                        cursor = storage.connection.execute(
                            "INSERT OR IGNORE INTO events(ts, event, record, source_fingerprint) VALUES (?, ?, ?, ?)",
                            (item["ts"], item["event"], json.dumps(item, separators=(",", ":")), fingerprint))
                        imported += cursor.rowcount
            storage.connection.execute("DELETE FROM events WHERE ts < ?",
                                       (now - config.EVENT_RETENTION_DAYS * 86400,))
            storage.connection.commit()
        except BaseException:
            storage.connection.rollback()
            raise
    removed = 0
    for file, snapshot in snapshots.items():
        if file.is_file():
            after = file.stat()
            if (after.st_size, after.st_mtime_ns) == snapshot:
                file.unlink()
                removed += 1
    if directory.is_dir() and not any(directory.iterdir()):
        directory.rmdir()
    return {"imported": imported, "repaired": repaired,
            "files_removed": removed, "files_found": len(files)}
