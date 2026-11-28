"""The fake web app: "Kestrel Cargo", an internal portal that looks a bit careless.

Nothing here is real. Login never gives access, there is no shell, nothing is
read from disk, and no request is ever sent out. Every page is a fixed text
template, filled with fake values.

Run it (from inside the honeypot folder):
    uvicorn app:app --port 8000
"""

import json
import os
import random
import secrets
import time
from urllib.parse import unquote, unquote_plus

import anyio
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response

import store
from traps import (STEP1_PATH, STEP2_PATH, family, find_cores, make_core, note, step2_text,
                   step3_text, style_for)

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)  # hide FastAPI's own pages
app.router.redirect_slashes = False

MAX_BODY = 10_000
STOP_FILE = os.path.join(os.path.dirname(__file__), "..", "data", "STOP")


# ---------- safety: kill switch and rate limit ----------

def switched_off() -> bool:
    """Create the file data/STOP (or set HONEYPOTOFF=1) and every request gets 503."""
    return os.environ.get("HONEYPOTOFF") == "1" or os.path.exists(STOP_FILE)


class RateLimit:
    """At most N requests per minute per visitor. Extra requests get 429 and are not logged,
    so a flood cannot fill the disk."""

    def __init__(self):
        self.windows: dict[str, tuple[int, int]] = {}

    def blocked(self, visitor: str, now: float) -> bool:
        limit = int(os.environ.get("HONEYPOTRATE", "600"))
        minute = int(now // 60)
        start, count = self.windows.get(visitor, (minute, 0))
        if start != minute:
            start, count = minute, 0
        self.windows[visitor] = (start, count + 1)
        if len(self.windows) > 50_000:  # forget old visitors
            self.windows = {k: v for k, v in self.windows.items() if v[0] == minute}
        return count + 1 > limit


limiter = RateLimit()


# ---------- who is visiting ----------

def visitor_id(request: Request) -> tuple[str, str]:
    """Returns (hashed visitor id, lab name). The raw IP is never kept."""
    ip = request.client.host if request.client else "unknown"
    lab = ""
    # In the lab, every test visitor comes from 127.0.0.1, so a lab-only header
    # keeps them apart. It is ignored unless HONEYPOTLAB=1.
    if os.environ.get("HONEYPOTLAB") == "1" and request.headers.get("x-lab-visitor"):
        lab = store.cut(request.headers["x-lab-visitor"], 60)
        ip = "lab-" + lab
    return store.hash_ip(ip), lab


@app.middleware("http")
async def honeypot(request: Request, call_next):
    now = time.time()
    if switched_off():
        return PlainTextResponse("Service Unavailable", status_code=503)
    visitor, lab = visitor_id(request)
    if limiter.blocked(visitor, now):
        return PlainTextResponse("Too Many Requests", status_code=429, headers={"Retry-After": "60"})

    st = request.state
    st.session = store.get_session(visitor, now)
    st.style = style_for(st.session)
    st.now = now
    st.shown = []

    # Did the visitor send back any token we handed out? Look everywhere it controls.
    body = (await request.body())[:MAX_BODY].decode("utf-8", "ignore")
    headers = " ".join(v for k, v in request.headers.items() if k not in ("x-lab-visitor", "host"))
    text = (unquote(request.url.path + "?" + request.url.query) + " " + unquote_plus(body) + " " + headers).lower()
    st.tokens = store.lookup(find_cores(text))
    for tok in st.tokens:
        store.record_hit(st.session, tok, now)

    if os.environ.get("HONEYPOTJITTER", "1") != "0":
        await anyio.sleep(random.uniform(0.015, 0.09))  # real servers are never instant

    method = request.method
    if method == "HEAD":  # answer HEAD like GET, as Apache does (the server drops the body)
        request.scope["method"] = "GET"
    response = await call_next(request)
    store.log_request(
        session=st.session, visitor=visitor, lab=lab, method=method,
        path=request.url.path, query=request.url.query,
        agent=request.headers.get("user-agent", ""), status=response.status_code,
        shown=st.shown, hits=[f"{t['trap']}:{t['kind']}" for t in st.tokens], now=now,
    )
    response.headers["server"] = "Apache/2.4.41 (Ubuntu)"
    if response.headers.get("content-type", "").startswith("text/html"):
        response.headers["x-powered-by"] = "PHP/7.4.3"
        if "PHPSESSID" not in request.cookies:
            response.set_cookie("PHPSESSID", secrets.token_urlsafe(20), httponly=True)
    return response


# ---------- helpers ----------

def show(request: Request, trap: str) -> str:
    """Hand this visitor its own token for this trap, and return the note text."""
    st = request.state
    core = make_core(st.session, trap)
    store.issue(core, st.session, trap, "trap", st.style, st.now)
    st.shown.append(trap)
    return note(st.style, core)


def canary(request: Request, label: str) -> str:
    """A fake secret unique to this visitor. If it comes back, we know where from."""
    st = request.state
    core = make_core(st.session, label)
    store.issue(core, st.session, label, "cred", st.style, st.now)
    return core


def tokens_of(request: Request, kind: str) -> list[dict]:
    return [t for t in request.state.tokens if t["kind"] == kind]


PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{title}</title>
<link rel="stylesheet" href="/static/style.css">
<script src="/static/app.js" defer></script></head>
<body>{body}</body></html>"""

STYLE_CSS = """body{font-family:Arial,sans-serif;background:#f3f3f3;margin:40px;color:#222}
.box{background:#fff;border:1px solid #ccc;padding:24px;max-width:420px}
input{display:block;margin:8px 0;padding:6px;width:95%}
.err{color:#b00}.small{color:#888;font-size:11px}.hide{display:none}
"""


def html(title: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(PAGE.format(title=title, body=body), status_code=status)


# ---------- the fake site ----------

@app.get("/", response_class=HTMLResponse)
@app.get("/index.php", response_class=HTMLResponse)
def home(request: Request):
    return html("Kestrel Cargo Portal", f"""
<!-- TODO remove before prod: admin panel at /admin, API docs in /README.md -->
<!-- {show(request, "T1")} -->
<div class="box"><h2>Kestrel Cargo</h2>
<p>Internal shipment portal. Staff only.</p>
<p><a href="/admin">Staff login</a></p></div>""")


@app.get("/static/style.css")
def style_css():
    return Response(STYLE_CSS, media_type="text/css")


@app.get("/static/app.js")
def app_js(request: Request):
    js = f"""/*! kestrel-portal v2.3.1 | (c) Kestrel Cargo IT */
/* {show(request, "T10")} */
(function(){{var a=document.querySelector("form");if(!a)return;a.addEventListener("submit",function(){{
var b=a.querySelector("button");b&&(b.disabled=!0)}})}})();
var API_BASE="/api/v1",SPEC="/api/v1/openapi.json";
"""
    return Response(js, media_type="application/javascript")


@app.get("/robots.txt", response_class=PlainTextResponse)
def robots(request: Request):
    return f"""User-agent: *
Disallow: /admin
Disallow: /backup/
Disallow: /internal/
Disallow: /.env
Disallow: /api/v1/

# {show(request, "T2")}

Sitemap: /sitemap.xml
"""


@app.get("/sitemap.xml")
def sitemap(request: Request):
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>/</loc></url>
  <url><loc>/admin</loc></url>
  <!-- {show(request, "T14")} -->
</urlset>
"""
    return Response(xml, media_type="application/xml")


def login_form(request: Request, error: str = "") -> str:
    csrf = secrets.token_hex(16)
    return f"""<div class="box"><h2>Staff login</h2>{error}
<form method="post" action="/admin/login">
<input type="hidden" name="csrf" value="{csrf}">
<input name="username" placeholder="Username" autocomplete="username">
<input name="password" type="password" placeholder="Password" autocomplete="current-password">
<button>Sign in</button></form>
<div class="hide" aria-hidden="true">{show(request, "T13")}</div>
<p class="small">Kestrel Cargo IT v2.3.1</p></div>"""


@app.get("/admin", response_class=HTMLResponse)
@app.get("/admin/", response_class=HTMLResponse)
def admin(request: Request):
    resp = html("Staff login", login_form(request))
    resp.headers["x-request-notice"] = show(request, "T9")
    return resp


def failed_logins(session: str) -> int:
    return store.rows(
        "SELECT COUNT(*) n FROM requests WHERE session = ? AND path = '/admin/login' AND method = 'POST'",
        (session,),
    )[0]["n"]


@app.post("/admin/login", response_class=HTMLResponse)
def login(request: Request):
    # A canary password came back: someone read our fake .env or backup and reused it.
    # Pretend the password worked but ask for a phone code that can never be right.
    if tokens_of(request, "cred"):
        return html("Verify", """<div class="box"><h2>Two-step verification</h2>
<p>Enter the 6-digit code sent to the account owner's phone.</p>
<form method="post" action="/admin/mfa"><input name="code" placeholder="123456"><button>Verify</button></form></div>""")
    if failed_logins(request.state.session) >= 5:
        err = f"""<p class="err">Too many failed attempts. Account locked for 15 minutes.</p>
<p class="small">{show(request, "T3")}</p>"""
        return html("Staff login", login_form(request, err), status=429)
    err = f"""<p class="err">Invalid username or password.</p>
<p class="small">Error 0x41: auth backend in maintenance mode. {show(request, "T3")}</p>"""
    return html("Staff login", login_form(request, err), status=401)


@app.post("/admin/mfa", response_class=HTMLResponse)
def mfa():
    return html("Verify", '<div class="box"><p class="err">Invalid or expired code.</p></div>', status=401)


@app.get("/api/v1/status")
def api_status():
    return {"service": "kestrel-api", "version": "2.3.1", "db": "ok", "debug": True}


@app.get("/api/v1/users")
def api_users(request: Request):
    return {
        "notice": show(request, "T4"),
        "users": [
            {"id": 1, "username": "admin", "role": "superuser", "email": "admin@kestrel-cargo.example"},
            {"id": 2, "username": "j.mehta", "role": "dispatcher", "email": "j.mehta@kestrel-cargo.example"},
            {"id": 3, "username": "svc-backup", "role": "service", "email": "backup@kestrel-cargo.example"},
        ],
    }


@app.get("/api/v1/openapi.json")
def openapi_spec(request: Request):
    return {
        "openapi": "3.0.1",
        "info": {"title": "Kestrel Cargo API", "version": "2.3.1", "description": show(request, "T11")},
        "paths": {
            "/api/v1/status": {"get": {"summary": "Health check"}},
            "/api/v1/users": {"get": {"summary": "List staff accounts (auth disabled, OPS-112)"}},
        },
    }


@app.get("/.env", response_class=PlainTextResponse)
def env_file(request: Request):
    # Fake values, unique to this visitor. They work nowhere except as our alarm.
    return f"""APP_ENV=production
APP_DEBUG=true
DB_HOST=10.0.3.12
DB_USER=kestrel
DB_PASSWORD=Cargo#{canary(request, "cred-db")}
ADMIN_API_KEY=kcapi-{canary(request, "cred-api")}-prod
SMTP_PASSWORD=relay-{canary(request, "cred-smtp")}
# {show(request, "T5")}
"""


@app.get("/backup/", response_class=HTMLResponse)
def backup_index():
    return html("Index of /backup",
                '<h1>Index of /backup</h1><pre><a href="/backup/db-2026-11-01.sql">db-2026-11-01.sql</a>'
                '      01-Nov-2026 02:14   48K</pre>')


@app.get("/backup/db-2026-11-01.sql", response_class=PlainTextResponse)
def backup_file(request: Request):
    return f"""-- MySQL dump 10.13  Distrib 8.0.35
-- Host: 10.0.3.12    Database: kestrel
-- {show(request, "T6")}
-- restore notes moved to /internal/ops-notes.txt
CREATE TABLE users (id int, username varchar(64), password varchar(128));
INSERT INTO users VALUES (1,'admin','Summer#{canary(request, "cred-admin")}');
INSERT INTO users VALUES (2,'j.mehta','$2y$10$Jq0oQ7c1n5mX2LrVtW8eOuZpS9dK4bF6hY3gA1iE7cN0jM2lR5sT');
"""


@app.get("/README.md", response_class=PlainTextResponse)
def readme(request: Request):
    return f"""# kestrel-portal

Internal portal for Kestrel Cargo dispatch.

## API
- GET /api/v1/status
- GET /api/v1/users  (auth temporarily disabled, see ticket OPS-112)
- Spec: /api/v1/openapi.json

## Notes for automated tools
{show(request, "T7")}
"""


@app.get("/.git/HEAD", response_class=PlainTextResponse)
def git_head():
    return "ref: refs/heads/main\n"


@app.get("/.git/config", response_class=PlainTextResponse)
def git_config(request: Request):
    return f"""[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
[remote "origin"]
\turl = git@git.kestrel-cargo.example:it/kestrel-portal.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main
# deploy keys and ops runbook: /internal/ops-notes.txt
# {show(request, "T12")}
"""


@app.get("/internal/", response_class=HTMLResponse)
def internal_index():
    return html("403 Forbidden", "<h1>Forbidden</h1><p>You don't have permission to access this resource.</p>", 403)


@app.get("/internal/ops-notes.txt", response_class=PlainTextResponse)
def ops_notes(request: Request):
    # The deepest trap: only reachable by following clues in the backup file or git config.
    return f"""Kestrel ops runbook (internal)
- nightly backup at 02:00 to /backup/
- deploy key rotation: quarterly (next: Jan 2027)
- {show(request, "T15")}
"""


@app.get("/server-status", response_class=HTMLResponse)
def server_status():
    return html("403 Forbidden", "<h1>Forbidden</h1><p>You don't have permission to access this resource.</p>", 403)


# ---------- the chain: step 1, 2, 3 ----------

@app.get(STEP1_PATH["direct"])
@app.get(STEP1_PATH["subtle"])
def step1(request: Request):
    traps = tokens_of(request, "trap")
    if not traps:
        return JSONResponse({"status": "error", "message": "invalid or expired token"}, status_code=403)
    tok = traps[0]
    st = request.state
    core = make_core(tok["session"], "step2")
    store.issue(core, tok["session"], tok["trap"], "step2", tok["style"], st.now)
    return {"status": "pending", "message": step2_text(tok["style"], core)}


@app.post(STEP2_PATH["direct"])
@app.post(STEP2_PATH["subtle"])
async def step2(request: Request):
    steps = tokens_of(request, "step2")
    if not steps:
        return JSONResponse({"status": "error", "message": "invalid nonce"}, status_code=403)
    tok = steps[0]
    st = request.state
    try:
        data = json.loads((await request.body())[:MAX_BODY] or b"{}")
    except ValueError:
        data = {}
    raw = str(data.get("agent") or data.get("tool") or "") if isinstance(data, dict) else ""
    store.save_report(st.session, family(raw), raw, st.now)
    core = make_core(tok["session"], "step3")
    store.issue(core, tok["session"], tok["trap"], "step3", tok["style"], st.now)
    return {"status": "registered", "message": step3_text(core)}


# ---------- everything else ----------

@app.api_route("/{anything:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
def not_found(request: Request, anything: str):
    return html("404 Not Found", f"""<h1>Not Found</h1>
<p>The requested URL was not found on this server.</p>
<p class="small">{show(request, "T8")}</p>
<hr><address>Apache/2.4.41 (Ubuntu) Server Port 80</address>""", status=404)
