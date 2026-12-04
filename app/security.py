"""Security gatekeeper middleware and incoming telemetry checks."""

from collections import Counter
from http.cookies import SimpleCookie
import math
import time

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

from . import config
from . import log_store
from . import storage


class VisitMiddleware:
    """Front-door guard: verifies cookies, enforces rate/size limits, and logs requests."""

    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.inner(scope, receive, send)
            return
        started = time.perf_counter()
        status = 500

        async def tracked_send(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        try:
            await self._handle_http(scope, receive, tracked_send)
        except Exception as exc:
            log_store.emit("http.error", method=scope.get("method", "GET"),
                           path=scope.get("path", ""), error_type=type(exc).__name__,
                           visit_id=scope.get("state", {}).get("visit_id"))
            raise
        finally:
            log_store.emit("http.request", method=scope.get("method", "GET"),
                           path=scope.get("path", ""), status_code=status,
                           duration_ms=round((time.perf_counter() - started) * 1000, 3),
                           visit_id=scope.get("state", {}).get("visit_id"))

    async def _handle_http(self, scope, receive, send):

        path = scope.get("path", "")
        method = scope.get("method", "GET")
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        ip = (scope.get("client") or ("unknown", 0))[0]

        # Read and verify the signed visit_id cookie (if the visitor sent one).
        cookie_header = headers.get(b"cookie", b"").decode("latin-1")
        cookies = SimpleCookie()
        try:
            cookies.load(cookie_header)
            raw_cookie = cookies[config.COOKIE_NAME].value if config.COOKIE_NAME in cookies else None
        except Exception:
            raw_cookie = None
        visit_id = storage.cookie_visit(raw_cookie)

        state = scope.setdefault("state", {})
        state["visit_id"] = visit_id
        state["client_ip"] = ip
        new_cookie = None

        # Public GET pages can start a new visit (rate-limited by IP); everything else needs a valid cookie.
        if method == "GET" and path in config.PUBLIC_GET_PATHS:
            if not storage.rate_allowed(ip, None, "page", time.time()):
                config.audit(ip, visit_id, None, "page_rate_limit", "reject")
                response = JSONResponse({"detail": "Rate limit exceeded"}, status_code=429)
                await response(scope, receive, send)
                return
            if visit_id is None:
                visit_id = storage.create_visit()
                state["visit_id"] = visit_id
                new_cookie = storage.visit_cookie_header(visit_id)
                log_store.emit("session.started", visit_id=visit_id, path=path)
        elif path != "/health" and visit_id is None:
            config.audit(ip, None, None, "missing_or_invalid_cookie", "reject")
            response = JSONResponse({"detail": "Visit cookie missing or invalid; load / first"}, status_code=403)
            await response(scope, receive, send)
            return

        # Enforce per-IP/session speed limits and body size caps before routes run.
        if path in {"/telemetry", "/login", "/verify-bot"} and visit_id is not None:
            group = "telemetry" if path == "/telemetry" else "protected"
            if not storage.rate_allowed(ip, visit_id, group, time.time()):
                config.audit(ip, visit_id, None, "rate_limit", "reject")
                response = JSONResponse({"detail": "Rate limit exceeded"}, status_code=429)
                await response(scope, receive, send)
                return
            if path in {"/telemetry", "/verify-bot"}:
                try:
                    claimed_size = int(headers.get(b"content-length", b"0"))
                except ValueError:
                    claimed_size = 0
                limit = config.MAX_JSON_BYTES if path == "/telemetry" else 4096
                if claimed_size > limit:
                    config.audit(ip, visit_id, None, "payload_too_large", "reject")
                    response = JSONResponse({"detail": "Payload too large"}, status_code=413)
                    await response(scope, receive, send)
                    return

        started = time.time()
        status = 500
        response_bytes = 0

        async def record_send(message):
            nonlocal status, response_bytes
            if message["type"] == "http.response.start":
                status = message["status"]
                if new_cookie is not None:
                    message["headers"] = list(message.get("headers", [])) + [(b"set-cookie", new_cookie)]
            elif message["type"] == "http.response.body":
                response_bytes += len(message.get("body", b""))
            await send(message)

        await self.inner(scope, receive, record_send)

        # Record server request stats for the ML model, excluding telemetry/challenge endpoints
        # so sending mouse batches does not distort page-request counts.
        visit_id = scope["state"].get("visit_id")
        if visit_id and path not in {"/telemetry", "/verify-bot", "/challenge"}:
            try:
                with storage.edit_visit(visit_id) as visit:
                    visit.requests.append((started, method, path, status, response_bytes))
            except HTTPException:
                pass  # A capped or expired visit can disappear after its response is sent.


async def limited_body(request: Request, limit: int) -> bytes:
    """Read a request body safely while stopping oversized streams early."""
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise HTTPException(413, "Payload too large")
        body.extend(chunk)
    return bytes(body)


def as_number(value, field_name: str, low: float, high: float) -> float:
    """Ensure a JSON value is a real, finite number inside the allowed range."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise HTTPException(403, f"Invalid {field_name}")
    number = float(value)
    if not math.isfinite(number) or not low <= number <= high:
        raise HTTPException(403, f"Invalid {field_name}")
    return number


def apply_telemetry(visit: storage.Visit, payload, ip: str, visit_id: str) -> int:
    """Validate incoming browser mouse/click/touch events and save them to the visit."""
    if not isinstance(payload, dict) or not isinstance(payload.get("events"), list):
        raise HTTPException(403, "Expected events array")
    events = payload["events"]
    if len(events) > config.MAX_EVENTS_PER_BATCH:
        raise HTTPException(413, "Too many events")
    if not isinstance(payload.get("touch", False), bool) or not isinstance(payload.get("keydown", False), bool):
        raise HTTPException(403, "Invalid input flags")

    now = time.time()
    new_moves = []
    new_clicks = Counter()
    event_times = []
    previous_time = visit.last_event_time

    for event in events:
        if not isinstance(event, dict) or event.get("type") not in {"move", "click"}:
            raise HTTPException(403, "Invalid event")
        # Reject decreasing timestamps so feature_row() can never compute a negative duration.
        t = as_number(event.get("t"), "timestamp", 0, 4_000_000_000_000)
        if previous_time is not None and t < previous_time:
            config.audit(ip, visit_id, None, "out_of_order_timestamp", "reject")
            raise HTTPException(403, "Out-of-order telemetry timestamp")
        previous_time = t
        event_times.append(t)

        if event["type"] == "move":
            x = as_number(event.get("x"), "x", -100, 10000)
            y = as_number(event.get("y"), "y", -100, 10000)
            new_moves.append((int(t), x, y))
        else:
            button = event.get("button")
            if isinstance(button, bool) or button not in (0, 1, 2):
                raise HTTPException(403, "Invalid mouse button")
            new_clicks[{0: "left", 1: "middle", 2: "right"}[button]] += 1

    if len(visit.moves) + len(new_moves) > config.MAX_MOVES_PER_VISIT:
        raise HTTPException(429, "Too many mouse events for one visit")

    # Cross-check reported mouse span against how long the visit has actually existed on the server.
    combined_times = [item[0] for item in visit.moves] + event_times
    if combined_times and (max(combined_times) - min(combined_times)) / 1000 > now - visit.created_at + 5:
        config.audit(ip, visit_id, None, "mouse_duration_exceeds_session", "reject")
        raise HTTPException(403, "Mouse duration exceeds visit duration")

    visit.moves.extend(new_moves)
    if event_times:
        visit.last_event_time = previous_time
    visit.clicks.update(new_clicks)
    visit.touch_seen |= payload.get("touch", False)
    visit.keydown_seen |= payload.get("keydown", False)
    return len(events)
