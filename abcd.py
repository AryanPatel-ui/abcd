"""Run varied bot probes against this project's local web server.

Start the server, then run: .venv/bin/python abcd.py
Only loopback HTTP addresses are accepted. Each probe gets its own cookie and
visits /, optionally sends one small telemetry batch, then tries POST /login.
The script never solves challenges. It retries a 429 once after the rate-limit
window clears, then stops if the server still cannot accept the request.
"""

import argparse
from collections import Counter
from http.cookiejar import CookieJar
import json
import random
import sqlite3
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPCookieProcessor, Request, build_opener, urlopen


PROFILES = ("no_js", "keyboard_only", "stationary", "linear",
            "random_walk", "interactive")
# Change this one number to choose how many separate bot visits to test.
BOT_COUNT = 12000
RATE_LIMIT_WAIT_S = 61


def local_url(value):
    parsed = urlsplit(value)
    if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
            or parsed.username or parsed.password or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment):
        raise argparse.ArgumentTypeError("Use a local HTTP origin such as http://127.0.0.1:8000")
    return value.rstrip("/")


def request(opener, base_url, path, *, payload=None, post=False):
    data = json.dumps(payload).encode() if payload is not None else (b"" if post else None)
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = Request(base_url + path, data=data, headers=headers,
                  method="POST" if post else "GET")
    for attempt in range(2):
        try:
            response = opener.open(req, timeout=5)
        except HTTPError as exc:
            response = exc
        status = response.status
        body = response.read().decode("utf-8", errors="replace")
        response.close()
        if status != 429 or attempt:
            return status, body
        print(f"Rate limit reached on {path}; waiting {RATE_LIMIT_WAIT_S} seconds "
              "before one retry...", file=sys.stderr, flush=True)
        time.sleep(RATE_LIMIT_WAIT_S)


def telemetry(profile, rng):
    if profile == "no_js":
        return None
    if profile == "keyboard_only":
        return {"events": [], "keydown": True}

    count = rng.randint(38, 50)
    step_ms = rng.randint(16, 25)
    now = int(time.time() * 1000)
    x, y = rng.randint(100, 300), rng.randint(100, 300)
    dx, dy = rng.randint(3, 10), rng.randint(2, 8)
    events = []
    for index in range(count):
        if profile in {"linear", "interactive"}:
            x += dx + (rng.randint(-2, 2) if profile == "interactive" else 0)
            y += dy + (rng.randint(-2, 2) if profile == "interactive" else 0)
        elif profile == "random_walk":
            x = max(0, min(1000, x + rng.randint(-35, 35)))
            y = max(0, min(1000, y + rng.randint(-35, 35)))
        events.append({"type": "move", "t": now - (count - 1 - index) * step_ms,
                       "x": x, "y": y})
    if profile == "interactive":
        events += [{"type": "click", "t": now, "button": 0}
                   for _ in range(rng.randint(3, 6))]
    return {"events": events, "keydown": profile == "interactive"}


def recent_score(cookie_jar):
    """Read this visit's score from the local SQLite log when it is available."""
    cookie = next((item for item in cookie_jar if item.name == "visit_id"), None)
    if cookie is None:
        return None
    from app import config, log_store
    ref = log_store.visit_ref(cookie.value.split(".", 1)[0])
    if not config.DB_PATH.is_file():
        return None
    try:
        with sqlite3.connect(config.DB_PATH.resolve().as_uri() + "?mode=ro", uri=True) as db:
            rows = db.execute("SELECT record FROM events WHERE event='session.scored' ORDER BY id DESC LIMIT 100")
            for (raw,) in rows:
                event = json.loads(raw)
                if event.get("visit_id") == ref:
                    return event.get("score")
    except (OSError, sqlite3.Error):
        pass
    return None


def verdict(status, body):
    if status == 200:
        return "allowed"
    if status == 429:
        return "rate_limited"
    if status == 403 and "Challenge Required" in body:
        return "challenged"
    if status == 403 and body == "Not Allowed":
        return "blocked"
    return f"error_{status}"


def make_cases(count, rng):
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise ValueError("BOT_COUNT must be a positive whole number")
    full_rounds, remainder = divmod(count, len(PROFILES))
    cases = list(PROFILES) * full_rounds + rng.sample(PROFILES, remainder)
    rng.shuffle(cases)
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", type=local_url, default="http://127.0.0.1:8000")
    parser.add_argument("--seed", type=int, help="reproduce the same test patterns")
    args = parser.parse_args()
    rng = random.Random(args.seed)
    cases = make_cases(BOT_COUNT, rng)

    try:
        with urlopen(args.base_url + "/health", timeout=5) as response:
            if response.status != 200:
                parser.error("The local server did not return a healthy response")
    except (URLError, TimeoutError) as exc:
        parser.error(f"Cannot reach the local server: {exc}")

    totals = Counter()
    print("#   Profile         Score    HTTP  Result", flush=True)
    for number, profile in enumerate(cases, 1):
        jar = CookieJar()
        opener = build_opener(HTTPCookieProcessor(jar))
        opener.addheaders = [("User-Agent", f"abcd-local-bot/{number}-{rng.getrandbits(32):08x}")]
        try:
            page_status, _ = request(opener, args.base_url, "/")
            if page_status != 200:
                result, score, status = ("rate_limited" if page_status == 429
                                         else f"page_{page_status}"), None, page_status
            else:
                batch = telemetry(profile, rng)
                if batch is not None:
                    telemetry_status, _ = request(opener, args.base_url, "/telemetry",
                                                  payload=batch, post=True)
                else:
                    telemetry_status = 200
                if telemetry_status != 200:
                    result, score, status = ("rate_limited" if telemetry_status == 429
                                             else f"telemetry_{telemetry_status}"), None, telemetry_status
                else:
                    status, body = request(opener, args.base_url, "/login", post=True)
                    result, score = verdict(status, body), recent_score(jar)
        except (URLError, TimeoutError) as exc:
            result, score, status = f"connection_error ({exc})", None, "—"
        totals[result] += 1
        print(f"{number:02d}  {profile:<15} "
              f"{f'{score * 100:.1f}%' if score is not None else 'n/a':>6}  "
              f"{str(status):>4}  {result}", flush=True)
        if result == "rate_limited" or result.startswith(("page_", "telemetry_", "error_", "connection_error")):
            break

    print("\nSummary:", ", ".join(f"{name}={count}" for name, count in sorted(totals.items())))
    completed = sum(totals.values()) == len(cases) and not any(
        name == "rate_limited" or name.startswith(("page_", "telemetry_", "error_", "connection_error"))
        for name in totals)
    print(f"Completed {sum(totals.values())}/{BOT_COUNT} bot visits. "
          "A challenged bot gets HTTP 403, which is the expected result.")
    print("n/a means the model was skipped (for example, no mouse data), "
          "or the server uses a different SQLite database/signing key.")
    if not completed:
        print("Test incomplete. Check the server and its rate limits, then rerun.", file=sys.stderr)
        return 1
    print("Allowed synthetic bots are detection misses.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
