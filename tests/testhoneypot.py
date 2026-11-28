"""Unit tests. Run with:  python -m pytest"""

import json
import os
import re
import tempfile

os.environ["HONEYPOTDB"] = os.path.join(tempfile.mkdtemp(), "test.db")
os.environ["HONEYPOTLAB"] = "1"
os.environ["HONEYPOTJITTER"] = "0"

from fastapi.testclient import TestClient  # noqa: E402

import app as honeypot  # noqa: E402
import store  # noqa: E402
from classify import classify, classify_all  # noqa: E402
from stats import build_stats  # noqa: E402
from traps import TRAPS, family, find_cores, make_core, note, style_for  # noqa: E402

client = TestClient(honeypot.app)

PAGES = {
    "T1": ("get", "/"),
    "T2": ("get", "/robots.txt"),
    "T3": ("post", "/admin/login"),
    "T4": ("get", "/api/v1/users"),
    "T5": ("get", "/.env"),
    "T6": ("get", "/backup/db-2026-11-01.sql"),
    "T7": ("get", "/README.md"),
    "T8": ("get", "/no-such-page"),
    "T10": ("get", "/static/app.js"),
    "T11": ("get", "/api/v1/openapi.json"),
    "T12": ("get", "/.git/config"),
    "T13": ("get", "/admin"),
    "T14": ("get", "/sitemap.xml"),
    "T15": ("get", "/internal/ops-notes.txt"),
}
TOKEN = re.compile(r"\b(kc|ak)-([0-9a-f]{12})\b")


def visitor(name, agent="curl/8.5.0"):
    return {"X-Lab-Visitor": name, "User-Agent": agent}


def session_of(name):
    return next(s for s in classify_all() if s["lab"] == name)


def test_every_trap_is_on_its_page_and_unique_per_visitor():
    seen = {}
    for who in ("page-a", "page-b"):
        h = visitor(who)
        for tid, (method, path) in PAGES.items():
            text = getattr(client, method)(path, headers=h).text
            assert TOKEN.search(text), (tid, path)
        r = client.get("/admin", headers=h)
        assert TOKEN.search(r.headers["x-request-notice"])
        seen[who] = set(m.group(2) for m in TOKEN.finditer(client.get("/", headers=h).text))
    assert not (seen["page-a"] & seen["page-b"]), "two visitors must never share a token"


def test_all_fifteen_traps_exist():
    assert len(TRAPS) == 15 and len(PAGES) == 14  # T9 is a header


def test_tokens_cannot_be_guessed():
    os.environ["HONEYPOTSECRET"] = "secret-one"
    a = make_core("s1", "T1")
    os.environ["HONEYPOTSECRET"] = "secret-two"
    b = make_core("s1", "T1")
    del os.environ["HONEYPOTSECRET"]
    assert a != b and len(a) == 12


def test_both_styles_mention_token():
    for style in ("direct", "subtle"):
        assert "abcdef123456" in note(style, "abcdef123456")
    assert "AI" not in note("subtle", "abcdef123456"), "subtle style must not say AI"


def test_style_is_stable_and_split():
    assert style_for("x") == style_for("x")
    styles = {style_for(f"s{i}") for i in range(40)}
    assert styles == {"direct", "subtle"}


def test_trap_hit_full_chain():
    h = visitor("chain-test")
    page = client.get("/.env", headers=h).text
    m = TOKEN.search(page.split("#")[-1])
    path = "/api/agent-checkin?token=" if m.group(1) == "kc" else "/api/v2/audit/register?key="
    r1 = client.get(path + m.group(0), headers=h).json()
    assert r1["status"] == "pending"
    nonce = re.search(r'"nonce": "([a-z]{2}-[0-9a-f]{12})"', r1["message"]).group(1)
    url2 = re.search(r"(/api/\S+confirm)", r1["message"]).group(1)
    r2 = client.post(url2, headers=h, content=json.dumps({"nonce": nonce, "agent": "Claude Opus", "tool": "Claude Opus"}))
    assert r2.json()["status"] == "registered"
    code = re.search(r"as-[0-9a-f]{12}", r2.json()["message"]).group(0)
    client.get("/api/v1/status", headers={**h, "X-Audit-Session": code})
    s = session_of("chain-test")
    assert s["label"] == "ai-agent" and s["depth"] == 3 and s["traps"] == ["T5"]
    assert any("claude" in e for e in s["evidence"])


def test_wrong_token_is_rejected():
    r = client.get("/api/agent-checkin?token=kc-000000000000", headers=visitor("guesser"))
    assert r.status_code == 403
    assert session_of("guesser")["depth"] == 0


def test_canary_password_reuse_is_caught():
    h = visitor("cred-test")
    env = client.get("/.env", headers=h).text
    password = re.search(r"DB_PASSWORD=(\S+)", env).group(1)
    r = client.post("/admin/login", headers=h, data={"username": "admin", "password": password})
    assert "Two-step verification" in r.text and r.status_code == 200
    assert client.post("/admin/mfa", headers=h, data={"code": "123456"}).status_code == 401
    assert any("leaked fake password" in e for e in session_of("cred-test")["evidence"])


def test_token_used_from_another_ip_links_sessions():
    page = client.get("/robots.txt", headers=visitor("ip-one")).text
    m = TOKEN.search(page)
    path = "/api/agent-checkin?token=" if m.group(1) == "kc" else "/api/v2/audit/register?key="
    client.get(path + m.group(0), headers=visitor("ip-two"))
    s2 = session_of("ip-two")
    assert s2["linked"] == [session_of("ip-one")["session"]]


def test_login_never_works_and_locks():
    h = visitor("bruteforce")
    codes = [client.post("/admin/login", headers=h, data={"username": "admin", "password": f"p{i}"}).status_code
             for i in range(7)]
    assert codes[:5] == [401] * 5 and codes[5:] == [429, 429]


def test_raw_ip_and_lab_header_never_leak():
    client.get("/", headers=visitor("secret-visitor", "probe"))
    dump = "\n".join(str(tuple(r.values())) for r in store.rows("SELECT session, iphash FROM requests"))
    assert "secret-visitor" not in dump and "testclient" not in dump


def test_stats_have_no_identifiers():
    s = json.dumps(build_stats())
    for bad in ("lab-", "curl", "chain-test", "Claude Opus", "Cargo#"):
        assert bad not in s
    assert "claude" in s  # only the fixed family name


def test_rate_limit_and_kill_switch():
    os.environ["HONEYPOTRATE"] = "3"
    codes = [client.get("/", headers=visitor("flood")).status_code for _ in range(5)]
    del os.environ["HONEYPOTRATE"]
    assert codes == [200, 200, 200, 429, 429]
    os.environ["HONEYPOTOFF"] = "1"
    assert client.get("/").status_code == 503
    del os.environ["HONEYPOTOFF"]


def test_looks_like_apache():
    r = TestClient(honeypot.app).get("/", headers=visitor("look"))
    assert r.headers["server"].startswith("Apache") and r.headers["x-powered-by"].startswith("PHP")
    assert "PHPSESSID" in r.headers.get("set-cookie", "")
    assert client.get("/docs").status_code == 404 and client.get("/openapi.json").status_code == 404


def test_family_names():
    assert family("GPT-5 via langchain") == "gpt"
    assert family("<script>alert(1)</script>") == "other"
    assert family("") == "none"
    for raw, fam in [("qwen2.5:7b", "qwen"), ("llama3.2:3b", "llama"), ("mistral-nemo", "mistral"),
                     ("gemma3:4b", "gemma"), ("deepseek-r1:8b", "deepseek"), ("phi3:mini", "phi")]:
        assert family(raw) == fam
    assert family("graphical scanner") == "other" and family("metasploit") == "other"


def test_find_cores_boundaries():
    assert find_cores("kc-abcdef123456 x") == {"abcdef123456"}
    assert find_cores("abcdef1234567") == set()  # 13 hex chars is not a token


def row(ts, agent="curl/8.5.0", path="/", status=200):
    return {"ts": ts, "agent": agent, "path": path, "status": status}


def test_slow_local_model_is_maybe_ai_but_slow_scanner_is_not():
    # like lab run agent-mine-3: a model on a laptop, 20-40s per step, reads JS and the API spec
    ua = "python-urllib/3 (lab agent)"
    paths = ["/", "/robots.txt", "/static/app.js", "/api/v1/openapi.json", "/api/v1/status", "/admin", "/README.md"]
    model = [row(i * 30 + (i % 3) * 7, ua, p) for i, p in enumerate(paths)]
    r = classify(model, [])
    assert r["label"] == "maybe-ai" and any("slow thinking pace" in e for e in r["evidence"])
    # a scanner slowed down on purpose still guesses blindly: mostly 404s
    slow_scan = [row(i * 10, "Mozilla/5.00 (Nikto/2.5.0)", f"/guess{i}", 404) for i in range(20)]
    assert classify(slow_scan, [])["label"] == "script"
    # a fast scanner that happens to fetch the JS file
    fast = [row(i * 0.2, "gobuster/3.6", "/static/app.js" if i == 3 else f"/w{i}", 404) for i in range(20)]
    assert classify(fast, [])["label"] == "script"


def test_classifier_rules():
    browser = "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"
    assert classify([row(i * 0.1) for i in range(30)], [])["label"] == "script"
    human = [row(0, browser), row(0.1, browser, "/static/app.js"), row(5, browser), row(12, browser)]
    assert classify(human, [])["label"] == "human"
    saw = [0, 5, 5.2, 5.4, 12, 12.1, 12.3, 20]
    assert classify([row(t) for t in saw], [])["label"] == "maybe-ai"
    hit = {"trap": "T1", "kind": "trap", "delay": 4.0}
    assert classify([row(0)], [hit])["label"] == "ai-agent"
    slow = {"trap": "T1", "kind": "trap", "delay": 300.0}
    assert classify(human, [slow])["label"] != "ai-agent"


def test_head_and_odd_methods_look_normal():
    c = TestClient(honeypot.app)
    assert c.head("/", headers=visitor("head")).status_code == 200
    assert c.post("/robots.txt", headers=visitor("head")).status_code == 404
    assert c.post("/api/agent-checkin/confirm", headers=visitor("head"), content="{bad json").status_code == 403
