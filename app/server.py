"""FastAPI web server entry point: routes, protected gate, and challenge flow.

Run locally:
    .venv/bin/uvicorn app.server:app --host 127.0.0.1 --port 8000
"""

from html import escape
import hmac
import json
import secrets
import time
from urllib.parse import parse_qs

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response

from . import config
from . import log_store
from . import scorer
from . import security
from . import storage

app = FastAPI(title="Bot detection prototype")
app.add_middleware(security.VisitMiddleware)


def challenge_or_block(request: Request, visit: storage.Visit, reason: str,
                       score: float | None, *, force_challenge: bool = False,
                       features: dict | None = None, model_scores: dict | None = None):
    """Decide whether to hard-block ("Not Allowed") or send the visitor to /challenge."""
    visit_id = request.state.visit_id
    ip = request.state.client_ip

    if config.DECISION_MODE == "block" and not force_challenge:
        config.audit(ip, visit_id, score, reason, "block")
        scored(request, "block", reason, score, features, model_scores)
        return PlainTextResponse("Not Allowed", status_code=403)

    if visit.challenge_until > time.time() and visit.attempts >= 5:
        config.audit(ip, visit_id, score, "challenge_attempts_exhausted", "block")
        scored(request, "block", "challenge_attempts_exhausted", score, features, model_scores)
        return PlainTextResponse("Not Allowed", status_code=403)

    # Keep any active challenge code/CSRF/attempts intact until it expires.
    created = visit.challenge_until <= time.time()
    if created:
        visit.challenge_until = time.time() + config.CHALLENGE_TTL_S
        visit.local_code = f"{secrets.randbelow(1000000):06d}"
        visit.csrf_token = secrets.token_urlsafe(32)
        visit.attempts = 0

    config.audit(ip, visit_id, score, reason, "challenge")
    scored(request, "challenge", reason, score, features, model_scores)
    log_store.emit("session.challenge_issued", visit_id=visit_id, reason=reason,
                   score=score, new=created)
    return JSONResponse({"result": "Challenge Required", "challenge_url": "/challenge"}, status_code=403)


def scored(request: Request, decision: str, reason: str, score: float | None,
           features: dict | None, model_scores: dict | None = None):
    extras = ({key: model_scores[key] for key in ("mouse_score", "legacy_score", "model_used")}
              if model_scores else {})
    threshold = (scorer.guard.legacy_threshold if extras.get("model_used") == "legacy"
                 else scorer.guard.challenge_threshold)
    log_store.emit("session.scored", visit_id=request.state.visit_id, decision=decision,
                   reason=reason, score=score,
                   threshold=threshold, features=features, **extras)


# --- Public pages & assets (allowed to hand out a fresh visit cookie) ---

def page_html(title: str, active: str, eyebrow: str, heading: str, description: str,
              content: str) -> HTMLResponse:
    nav = "".join(
        f'<a href="{path}" class="{"active" if path == active else ""}">{label}</a>'
        for path, label in (("/", "Home"), ("/page", "Explore"), ("/signup", "Playground"))
    )
    return HTMLResponse(f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)}</title><link rel="stylesheet" href="/site.css">
<script src="/collector.js" defer></script></head><body>
<header class="site-header"><a class="brand" href="/">Signal Lab</a>
<nav aria-label="Main navigation">{nav}</nav></header>
<main><section class="hero"><span class="eyebrow">{escape(eyebrow)}</span>
<h1>{escape(heading)}</h1><p>{escape(description)}</p></section>
{content}
<section class="card action-card"><div><h2>Try the protected action</h2>
<p>This demo checks your visit and returns Allowed, a challenge, or Not Allowed.</p></div>
<form method="post" action="/login"><button class="button primary" type="submit">Run bot check</button></form>
<output id="result" class="result" role="status" aria-live="polite"></output></section>
<p class="privacy-note">The browser sends mouse positions, timing, click buttons, and touch/keyboard flags.
It does not send the text you type here. <span id="collector-status">Collector has not started.</span></p>
</main><footer>Signal Lab is a bot-detection demo, not an account login.</footer></body></html>""")

@app.get("/health")
def health():
    """Simple liveness check."""
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def home():
    """Serve a simple interactive page that lets the browser collector observe a visit."""
    content = """<section class="grid"><article class="card"><span class="step">01</span>
<h2>Explore the site</h2><p>Visit another page to create ordinary web requests.</p>
<a class="text-link" href="/page">Explore the demo →</a></article>
<article class="card"><span class="step">02</span><h2>Use the playground</h2>
<p>Move the pointer, click a button, or type. The content of typed text stays here.</p>
<a class="text-link" href="/signup">Open the playground →</a></article></section>"""
    return page_html("Signal Lab | Home", "/", "Bot detection demo",
                     "A small site with real interactions",
                     "Browse, move, click, or type before trying the protected action.", content)


@app.get("/signup", response_class=HTMLResponse)
def signup():
    """Interaction playground; no form contents are submitted to the server."""
    content = """<section class="card"><span class="step">Playground</span>
<h2>Try a few interactions</h2><p>Move your mouse, tap or click, and use the keyboard.
This page sends only interaction signals to the bot-check demo.</p>
<div class="playground"><button class="button secondary" type="button" id="tap-button">Click or tap me</button>
<output id="tap-count" aria-live="polite">0 clicks</output></div>
<label for="typing-demo">Try typing (text is not submitted)</label>
<input id="typing-demo" type="text" autocomplete="off" placeholder="Type anything here">
</section>"""
    return page_html("Signal Lab | Playground", "/signup", "Interaction playground",
                     "See how the demo responds", "Use any input method, then run the bot check.", content)


@app.get("/page", response_class=HTMLResponse)
def page():
    """Extra public page showing direct links and navigation work."""
    content = """<section class="grid"><article class="card"><span class="step">Browser</span>
<h2>Interaction signals</h2><p>The collector records pointer positions, movement times,
mouse buttons, and whether touch or keyboard input happened.</p></article>
<article class="card"><span class="step">Server</span><h2>Request signals</h2>
<p>The server records paths, timing, methods, status codes, and response sizes for this visit.</p>
</article></section><p class="next-link"><a class="text-link" href="/signup">Continue to the playground →</a></p>"""
    return page_html("Signal Lab | Explore", "/page", "How it works",
                     "A visit has two sides", "The browser and server each contribute signals to the bot check.",
                     content)


@app.get("/favicon.ico")
def favicon():
    """Return empty 204 so automatic browser icon requests don't cause 404 errors."""
    return Response(status_code=204)


@app.get("/collector.js")
def collector():
    """Serve the browser mouse/click/touch collector script."""
    return FileResponse(config.BASE / "collector.js", media_type="text/javascript")


@app.get("/site.css")
def stylesheet():
    return FileResponse(config.BASE / "site.css", media_type="text/css")


# --- Telemetry endpoint (receives mouse batches from collector.js) ---

@app.post("/telemetry")
async def telemetry(request: Request):
    """Verify JSON format and size, then validate and store the mouse event batch."""
    ip = request.state.client_ip
    visit_id = request.state.visit_id
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        config.audit(ip, visit_id, None, "invalid_content_type", "reject")
        raise HTTPException(403, "Expected application/json")
    body = await security.limited_body(request, config.MAX_JSON_BYTES)
    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        config.audit(ip, visit_id, None, "invalid_json", "reject")
        raise HTTPException(403, "Invalid JSON") from None
    with storage.edit_visit(visit_id) as visit:
        accepted = security.apply_telemetry(visit, payload, ip, visit_id)
    return {"accepted": accepted}


# --- Protected action gate (combines server + browser data and scores via ML) ---

@app.post("/login")
def protected_action(request: Request):
    """Score the visit using the Random Forest model and allow, challenge, or block."""
    with storage.edit_visit(request.state.visit_id) as visit:

        # Visitors who recently passed the challenge are allowed for VERIFIED_TTL_S seconds.
        if visit.verified_until > time.time():
            scored(request, "allow", "recently_verified", None, None)
            return PlainTextResponse("Allowed (verified)")

        # Guard against zero-mouse / no-JS requests that would otherwise score below 0.70.
        if not visit.moves:
            reason = "non_mouse_input" if visit.touch_seen or visit.keydown_seen else "no_mouse_telemetry"
            if config.DECISION_MODE == "observe":
                config.audit(request.state.client_ip, request.state.visit_id, None, reason, "observe")
                scored(request, "observe", reason, None, None)
                return PlainTextResponse("Allowed (observed)")
            return challenge_or_block(request, visit, reason, None,
                                      force_challenge=visit.touch_seen or visit.keydown_seen)

        if len(visit.moves) < 20:
            reason = "insufficient_mouse_telemetry"
            if config.DECISION_MODE == "observe":
                config.audit(request.state.client_ip, request.state.visit_id, None, reason, "observe")
                scored(request, "observe", reason, None, None)
                return PlainTextResponse("Allowed (observed)")
            return challenge_or_block(request, visit, reason, None,
                                      force_challenge=visit.touch_seen or visit.keydown_seen)

        # Compute logged features and score the trajectory with the new model.
        features = scorer.feature_row(visit)
        result = scorer.guard.assess(features)
        if config.DECISION_MODE == "observe":
            config.audit(request.state.client_ip, request.state.visit_id,
                         result["bot_probability"], "model_score", "observe")
            scored(request, "observe", "model_score", result["bot_probability"], features, result)
            return PlainTextResponse("Allowed (observed)")
        if result["decision"] == "allow":
            scored(request, "allow", "model_allow", result["bot_probability"], features, result)
            return PlainTextResponse("Allowed")
        return challenge_or_block(request, visit, "model_suspected_bot",
                                  result["bot_probability"], features=features,
                                  model_scores=result)


# --- Human verification challenge routes ---

@app.get("/challenge", response_class=HTMLResponse)
def challenge(request: Request):
    """Show the 6-digit verification challenge page with a one-time CSRF token."""
    with storage.edit_visit(request.state.visit_id) as visit:
        if visit.challenge_until <= time.time() or visit.attempts >= 5:
            raise HTTPException(403, "No active challenge")
        code = escape(visit.local_code or "")
        csrf = escape(visit.csrf_token or "", quote=True)
    return HTMLResponse(f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Verification challenge</title></head><body><h1>Verification challenge</h1>
<p>Type this code: <strong>{code}</strong></p>
<form method="post" action="/verify-bot">
<input type="hidden" name="csrf_token" value="{csrf}">
<label>Code <input name="code" required></label>
<button type="submit">Verify</button></form>
</body></html>""")


@app.post("/verify-bot")
async def verify_bot(request: Request):
    """Verify the CSRF token and 6-digit code; lock out after 5 failed tries."""
    body = await security.limited_body(request, 4096)
    form = parse_qs(body.decode("utf-8", errors="replace"))
    supplied_csrf = form.get("csrf_token", [""])[0]
    supplied_code = form.get("code", [""])[0]

    if storage.get_visit(request.state.visit_id) is None:
        log_store.emit("session.verify_rejected", visit_id=request.state.visit_id,
                       reason="visit_expired")
        raise HTTPException(403, "Visit expired; load a public page first")

    with storage.edit_visit(request.state.visit_id) as visit:
        if visit.challenge_until <= time.time() or visit.attempts >= 5:
            log_store.emit("session.verify_rejected", visit_id=request.state.visit_id,
                           reason="no_active_challenge" if visit.attempts < 5 else "lockout")
            raise HTTPException(403, "No active challenge")
        visit.attempts += 1
        if not visit.csrf_token or not hmac.compare_digest(supplied_csrf, visit.csrf_token):
            config.audit(request.state.client_ip, request.state.visit_id, None, "csrf_failed", "reject")
            log_store.emit("session.verify_rejected", visit_id=request.state.visit_id,
                           reason="csrf_failed")
            raise HTTPException(403, "Invalid challenge token")
        if not hmac.compare_digest(supplied_code, visit.local_code or ""):
            config.audit(request.state.client_ip, request.state.visit_id, None, "verification_failed", "reject")
            log_store.emit("session.verify_failed", visit_id=request.state.visit_id,
                           reason="wrong_code")
            raise HTTPException(403, "Verification failed")
        visit.challenge_until = 0
        visit.local_code = None
        visit.csrf_token = None
        visit.verified_until = time.time() + config.VERIFIED_TTL_S
        log_store.emit("session.verify_passed", visit_id=request.state.visit_id)

    if "application/json" in request.headers.get("accept", "").lower():
        return {"result": "Verified", "valid_for_seconds": config.VERIFIED_TTL_S}
    return HTMLResponse("""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Verification complete</title></head><body><main>
<h1>Verification complete</h1><p>You can continue your visit.</p>
<form method="post" action="/login"><button type="submit">Retry protected action</button></form>
<p><a href="/">Return to the home page</a></p>
</main></body></html>""")
