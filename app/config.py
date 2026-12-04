"""Configuration, security limits, and audit logger for the bot-detection demo."""

import json
import logging
import os
from pathlib import Path
import secrets

# --- Project root path and saved ML model location ---
BASE = Path(__file__).resolve().parent.parent
MODEL_PATH = BASE / "random_forest_mouse.joblib"
LEGACY_MODEL_PATH = BASE / "random_forest_both.joblib"
DB_PATH = Path(os.environ.get("BOT_DB_PATH", str(BASE / "data" / "bot_state.sqlite3")))
EVENT_RETENTION_DAYS = float(os.environ.get("BOT_EVENT_RETENTION_DAYS", "30"))
if EVENT_RETENTION_DAYS <= 0:
    raise RuntimeError("BOT_EVENT_RETENTION_DAYS must be positive")

# --- Cookie and session lifetimes (in seconds) ---
COOKIE_NAME = "visit_id"
COOKIE_TTL_S = 3600       # A visit session stays valid for 1 hour.
VERIFIED_TTL_S = 300      # Passing a challenge keeps the visitor verified for 5 minutes.
CHALLENGE_TTL_S = 300     # An unsolved challenge expires after 5 minutes.

# --- Payload caps to prevent memory or CPU abuse ---
MAX_JSON_BYTES = 64 * 1024
MAX_EVENTS_PER_BATCH = 60
MAX_MOVES_PER_VISIT = 10000
MAX_ACTIVE_VISITS = int(os.environ.get("MAX_ACTIVE_VISITS", "5000"))

# --- Speed limits (requests allowed per 60-second window) ---
PAGE_RATE_LIMIT = int(os.environ.get("BOT_PAGE_RATE_PER_MIN", "120"))
IP_RATE_LIMIT = int(os.environ.get("BOT_IP_RATE_PER_MIN", "120"))
SESSION_RATE_LIMIT = int(os.environ.get("BOT_SESSION_RATE_PER_MIN", "60"))

# --- Secret key for signing visit cookies so attackers cannot forge IDs ---
SIGNING_KEY = os.environ.get("VISIT_SIGNING_KEY", "").encode() or secrets.token_bytes(32)

# --- Demo mode: "challenge" (ask code), "block" (403 Not Allowed), or "observe" (log only) ---
DECISION_MODE = os.environ.get("BOT_DECISION_MODE", "challenge")

# --- Public GET routes that are allowed to hand out a fresh visit cookie ---
PUBLIC_GET_PATHS = {"/", "/page", "/signup", "/collector.js", "/site.css", "/favicon.ico"}

if DECISION_MODE not in {"challenge", "block", "observe"}:
    raise RuntimeError("BOT_DECISION_MODE must be challenge, block, or observe")
if MAX_ACTIVE_VISITS < 1 or PAGE_RATE_LIMIT < 1 or IP_RATE_LIMIT < 1 or SESSION_RATE_LIMIT < 1:
    raise RuntimeError("Visit cap and rate limits must be positive")

# --- Structured security log printed to the terminal for demo visibility ---
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
logger = logging.getLogger("bot_server")


def audit(ip: str, visit_id: str | None, score: float | None, reason: str, decision: str):
    """Log every rejected, challenged, blocked, or observed security decision."""
    logger.info("security_event %s", json.dumps({
        "ip": ip,
        "visit_id": visit_id,
        "score": score,
        "reason": reason,
        "decision": decision,
    }, separators=(",", ":")))
    from . import log_store
    log_store.emit("security.decision", ip=ip, visit_id=visit_id, score=score,
                   reason=reason, decision=decision)
    if decision == "reject":
        log_store.emit("security.rejected", ip=ip, visit_id=visit_id, reason=reason)
    if reason in {"rate_limit", "page_rate_limit"}:
        log_store.emit("security.rate_limited", ip=ip, visit_id=visit_id, reason=reason)
    if reason in {"out_of_order_timestamp", "mouse_duration_exceeds_session"}:
        log_store.emit("telemetry.spoof_rejected", ip=ip, visit_id=visit_id, reason=reason)
