"""HTTP and logging smoke checks for a locally running app.server."""

from http.cookiejar import CookieJar
import asyncio
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, Request, build_opener

from app import config, log_store, scorer
from inspect_logs import load_events, traffic_spikes, visit_history, visit_table


BASE = os.environ.get("BOT_TEST_BASE_URL", "http://127.0.0.1:8000")
MODE = os.environ.get("BOT_TEST_MODE", "challenge")
assert MODE in {"challenge", "block", "observe"}
TEST_STARTED = time.time()

# First 50 sampled mouse moves from AdSERP p004-b1-t1 (CC BY 4.0).
# Relative milliseconds, x, y. This genuine browser trace exercises the
# allowed HTTP path without treating a straight-line script as a human.
HUMAN_TRACE = json.loads('''[[0,1184,513],[224,1184,511],[393,1182,511],[528,1181,511],
[557,1178,511],[574,1177,511],[591,1176,512],[608,1174,513],[625,1172,516],
[641,1171,517],[657,1168,520],[674,1167,522],[691,1166,525],[707,1165,527],
[724,1164,528],[741,1162,533],[757,1161,535],[774,1158,538],[790,1156,543],
[808,1155,547],[824,1154,548],[840,1152,552],[857,1151,554],[874,1150,555],
[891,1150,557],[907,1147,561],[924,1146,563],[940,1145,566],[958,1143,571],
[974,1141,574],[990,1138,578],[1007,1136,583],[1024,1134,587],[1042,1133,588],
[1074,1126,602],[1090,1123,610],[1107,1121,612],[1123,1120,615],[1141,1117,618],
[1157,1116,620],[1174,1115,622],[1191,1114,624],[1207,1114,626],[1224,1113,628],
[1240,1111,631],[1257,1111,632],[1275,1110,633],[1291,1108,634],[1307,1107,635],
[1323,1106,638]]''')


def client():
    jar = CookieJar()
    opener = build_opener(HTTPCookieProcessor(jar))
    opener.cookie_jar = jar
    return opener


def call(opener, path, method="GET", payload=None, form=None):
    data, headers = None, {}
    if payload is not None:
        data, headers["Content-Type"] = json.dumps(payload).encode(), "application/json"
    if form is not None:
        data, headers["Content-Type"] = urlencode(form).encode(), "application/x-www-form-urlencoded"
    request = Request(BASE + path, data=data, headers=headers, method=method)
    try:
        response = opener.open(request, timeout=5)
    except HTTPError as exc:
        response = exc
    return response.status, response.read().decode(), response.headers


def check_http():
    assert call(client(), "/health")[0] == 200
    assert call(client(), "/login", "POST", form={})[0] == 403
    human = client()
    status, page, headers = call(human, "/signup")
    assert status == 200 and "HttpOnly" in headers.get("Set-Cookie", "")
    assert 'src="/collector.js"' in page and 'href="/site.css"' in page
    assert 'id="typing-demo"' in page and 'action="/login"' in page
    assert call(human, "/favicon.ico")[0] == 204
    assert call(human, "/site.css")[0] == 200
    assert call(human, "/collector.js")[0] == 200
    for path in ("/", "/page"):
        status, page, _ = call(client(), path)
        assert status == 200 and 'src="/collector.js"' in page and 'href="/site.css"' in page
    now = int(time.time() * 1000)
    moves = [{"type": "move", "t": now - 1500 + offset,
              "x": x, "y": y} for offset, x, y in HUMAN_TRACE]
    moves.append({"type": "click", "t": now, "button": 0})
    for start in range(0, len(moves), 50):
        assert call(human, "/telemetry", "POST", payload={"events": moves[start:start + 50]})[0] == 200
    status, body, _ = call(human, "/login", "POST", form={})
    assert (status, body) == (200, "Allowed (observed)" if MODE == "observe" else "Allowed"), (status, body)

    # A perfect scripted line should now be challenged.
    linear_bot = client()
    assert call(linear_bot, "/")[0] == 200
    now = int(time.time() * 1000)
    moves = [{"type": "move", "t": now - 1000 + index * 17,
              "x": 100 + index * 5, "y": 100 + index * 3}
             for index in range(50)]
    for start in range(0, len(moves), 50):
        assert call(linear_bot, "/telemetry", "POST",
                    payload={"events": moves[start:start + 50]})[0] == 200
    status, body, _ = call(linear_bot, "/login", "POST", form={})
    assert status == (200 if MODE == "observe" else 403), (status, body)

    bot = client()
    assert call(bot, "/")[0] == 200
    status, body, _ = call(bot, "/login", "POST", form={})
    if MODE == "challenge":
        assert status == 403 and "Challenge Required" in body
        _, page, _ = call(bot, "/challenge")
        code = re.search(r"<strong>(\d{6})</strong>", page).group(1)
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        assert call(bot, "/verify-bot", "POST", form={"code": code})[0] == 403
        assert call(bot, "/verify-bot", "POST", form={"csrf_token": csrf, "code": "wrong"})[0] == 403
        assert call(bot, "/verify-bot", "POST", form={"csrf_token": csrf, "code": code})[0] == 200
        assert call(bot, "/login", "POST", form={})[1] == "Allowed (verified)"

        brute = client()
        assert call(brute, "/")[0] == 200
        assert call(brute, "/login", "POST", form={})[0] == 403
        _, brute_page, _ = call(brute, "/challenge")
        brute_code = re.search(r"<strong>(\d{6})</strong>", brute_page).group(1)
        brute_csrf = re.search(r'name="csrf_token" value="([^"]+)"', brute_page).group(1)
        for _ in range(5):
            assert call(brute, "/verify-bot", "POST",
                        form={"csrf_token": brute_csrf, "code": "wrong"})[0] == 403
        assert call(brute, "/verify-bot", "POST",
                    form={"csrf_token": brute_csrf, "code": brute_code})[0] == 403
    elif MODE == "block":
        assert (status, body) == (403, "Not Allowed")
    else:
        assert (status, body) == (200, "Allowed (observed)")

    spoof = client()
    assert call(spoof, "/")[0] == 200
    now = int(time.time() * 1000)
    backwards = [{"type": "move", "t": now, "x": 1, "y": 1},
                 {"type": "move", "t": now - 1000, "x": 2, "y": 2}]
    assert call(spoof, "/telemetry", "POST", payload={"events": backwards})[0] == 403

    stationary = client()
    assert call(stationary, "/")[0] == 200
    assert call(stationary, "/collector.js")[0] == 200
    now = int(time.time() * 1000)
    moves = [{"type": "move", "t": now - 2600 + index * 17, "x": 200, "y": 200}
             for index in range(150)]
    moves += [{"type": "click", "t": now, "button": 0} for _ in range(2)]
    for start in range(0, len(moves), 50):
        assert call(stationary, "/telemetry", "POST", payload={"events": moves[start:start + 50]})[0] == 200
    status, body, _ = call(stationary, "/login", "POST", form={})
    assert status == (200 if MODE == "observe" else 403)
    if MODE == "observe":
        assert body == "Allowed (observed)"

    flood = client()
    assert call(flood, "/")[0] == 200
    statuses = [call(flood, "/telemetry", "POST", payload={"events": []})[0]
                for _ in range(config.SESSION_RATE_LIMIT + 1)]
    assert statuses[-1] == 429
    print(f"HTTP flow passed: {MODE}")


def check_logging():
    events, bad_lines = load_events(config.DB_PATH)
    events = [item for item in events if item["ts"] >= TEST_STARTED]
    assert bad_lines == 0
    names = {item["event"] for item in events}
    assert {"session.started", "http.request", "session.scored", "security.decision",
            "security.rejected", "security.rate_limited", "telemetry.spoof_rejected"} <= names
    assert "out_of_order_timestamp" in {item.get("reason") for item in events}
    assert "rate_limit" in {item.get("reason") for item in events}
    assert any(item.get("status_code") == 429 for item in events)
    scored = [item for item in events if item["event"] == "session.scored"]
    assert any(item.get("features") and len(item["features"]) == 30 for item in scored)
    assert any(item.get("score") is None and item.get("features") is None for item in scored)
    assert all(len(item.get("visit_id", "")) == 24 for item in scored)
    if MODE != "observe":
        assert any(item.get("reason") == "model_suspected_bot" and
                   item.get("score", 0) >= scorer.guard.challenge_threshold
                   for item in scored)
    if MODE == "challenge":
        assert {"session.challenge_issued", "session.verify_rejected",
                "session.verify_failed", "session.verify_passed"} <= names

    raw_id = "private-visit-id"
    safe = log_store._safe({"visit_id": raw_id, "local_code": "123456",
                            "csrf_token": "secret", "authorization": "Bearer secret",
                            "nested": {"cookie": "signed.cookie.value", "visit_id": raw_id}})
    serialized = json.dumps(safe)
    assert raw_id not in serialized and "123456" not in serialized and "Bearer" not in serialized
    assert "signed.cookie.value" not in serialized
    assert safe["visit_id"] == safe["nested"]["visit_id"]

    with tempfile.TemporaryDirectory() as directory:
        database = Path(directory) / "events.sqlite3"
        legacy = Path(directory) / "legacy"
        environment = os.environ.copy()
        environment.pop("VISIT_SIGNING_KEY", None)
        environment["BOT_DB_PATH"] = str(database)
        code = """
import json, time, sys
from pathlib import Path
from app import config, log_store, storage
from inspect_logs import load_events
directory = Path(sys.argv[1])
old = time.time() - 31 * 86400
storage.connection.execute('INSERT INTO events(ts, event, record) VALUES (?, ?, ?)',
                           (old, 'old.event', json.dumps({'ts': old, 'event': 'old.event'})))
log_store.emit('test.event', visit_id='raw-visit', local_code='123456', csrf_token='secret')
events, bad = load_events(config.DB_PATH)
assert bad == 0 and len(events) == 1 and events[0]['event'] == 'test.event'
assert events[0]['visit_id'] != 'raw-visit' and '123456' not in json.dumps(events)
directory.mkdir()
for number in (1, 2):
    item = {'ts': time.time(), 'timestamp': 'test', 'event': 'legacy.event', 'index': number}
    (directory / ('events.jsonl' if number == 2 else 'events.jsonl.1')).write_text(json.dumps(item) + '\\n')
damaged = {'ts': time.time(), 'timestamp': 'test', 'event': 'legacy.event', 'index': 3}
damaged_line = json.dumps(damaged, separators=(',', ':')).replace(',"timestamp":', ',imestamp":', 1)
(directory / 'events.jsonl.2').write_text(damaged_line + '\\n')
result = log_store.migrate_legacy_jsonl(directory)
assert result == {'imported': 3, 'repaired': 1, 'files_removed': 3, 'files_found': 3}
assert not directory.exists()
events, bad = load_events(config.DB_PATH)
assert bad == 0 and len(events) == 4
print('SQLite event retention, redaction, migration, and parsing passed')
"""
        result = subprocess.check_output([sys.executable, "-c", code, str(legacy)],
                                         env=environment, text=True)
        assert "SQLite event retention, redaction, migration, and parsing passed" in result

    synthetic = [{"ts": stamp, "event": "http.request", "status_code": status,
                  "duration_ms": 1} for stamp, status in [(59, 200), (60, 403), (61, 429), (62, 200)]]
    synthetic.append({"ts": 61.5, "event": "session.scored", "decision": "challenge"})
    peaks = traffic_spikes(synthetic, seconds=5, threshold=3)
    assert peaks["sliding_peak"]["requests"] == 4
    assert peaks["sliding_peak"]["http_4xx"] == 2
    assert peaks["sliding_peak"]["scored_attempts"] == 1
    assert peaks["sliding_peak"]["gated_percent"] == 100
    assert peaks["sliding_peak"]["threshold_exceeded"]
    assert peaks["fixed_peak"]["requests"] == 3

    visits = visit_history([
        {"ts": 1.0, "event": "session.started", "visit_id": "older-visit"},
        {"ts": 2.0, "event": "session.started", "visit_id": "newer-visit"},
        {"ts": 3.0, "event": "http.request", "visit_id": "older-visit",
         "path": "/page", "status_code": 200},
    ])
    assert visits[0]["visit_id_prefix"] == "older-visit"
    assert visits[0]["last_ts"] == 3.0 and visits[0]["http_requests"] == 1
    recent_table = visit_table(visits)
    assert "Latest time (IST)" in recent_table and "Started (IST)" not in recent_table

    from app.security import VisitMiddleware

    async def fails(scope, receive, send):
        raise RuntimeError("simulated failure")

    captured = []
    original_emit = log_store.emit
    log_store.emit = lambda event, **fields: captured.append(event)
    try:
        try:
            asyncio.run(VisitMiddleware(fails)({"type": "http", "method": "GET",
                                                "path": "/health", "headers": []},
                                               None, None))
        except RuntimeError:
            pass
    finally:
        log_store.emit = original_emit
    assert captured == ["http.error", "http.request"]
    print("redaction, SQLite event retention/migration, and sliding/fixed spikes passed")


def check_database():
    """A second process must read visits, cookies, and rate counters from SQLite."""
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "state.sqlite3"
        environment = os.environ.copy()
        environment.pop("VISIT_SIGNING_KEY", None)
        environment.update(BOT_DB_PATH=str(path), MAX_ACTIVE_VISITS="2",
                           BOT_PAGE_RATE_PER_MIN="1")
        first = subprocess.check_output([sys.executable, "-c", """
import json, time
from app import storage
a = storage.create_visit()
b = storage.create_visit()
c = storage.create_visit()
assert storage.get_visit(a) is None
with storage.edit_visit(c) as visit:
    visit.clicks['left'] = 2
assert storage.rate_allowed('test-ip', None, 'page', time.time())
print(json.dumps({'id': c, 'cookie': storage.signed_cookie(c, int(time.time()))}))
"""], env=environment, text=True)
        saved = json.loads(first)
        second = subprocess.check_output([sys.executable, "-c", """
import json, time, sys
from app import storage
saved = json.loads(sys.argv[1])
assert storage.cookie_visit(saved['cookie']) == saved['id']
assert storage.get_visit(saved['id']).clicks['left'] == 2
assert not storage.rate_allowed('test-ip', None, 'page', time.time())
print('SQLite persistence passed')
""", json.dumps(saved)], env=environment, text=True)
        assert "SQLite persistence passed" in second
        assert path.stat().st_mode & 0o777 == 0o600
    print("SQLite visits, signed cookies, rate limits, cap, and restart persistence passed")


if __name__ == "__main__":
    check_http()
    check_logging()
    check_database()
