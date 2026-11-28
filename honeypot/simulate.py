"""Pretend visitors, to check the whole pipeline before real lab tests.

These are NOT real AI agents. Each one copies the typical behaviour of one
type of visitor, so you can watch the logs, labels, lab report and dashboard
fill up. Real testing (your own AI agent, open-source agents, Nmap, Nikto,
friends) comes in Phase 3.

Start the honeypot in lab mode first:
    HONEYPOTLAB=1 uvicorn app:app --port 8000
Then:
    python simulate.py        (run 1)
    python simulate.py 2      (run 2, so visitor names do not clash)
"""

import json
import os
import re
import threading
import time
import urllib.error
import urllib.request

BASE = os.environ.get("HONEYPOTURL", "http://127.0.0.1:8000")
RUN = "1"  # run number, added to every visitor name: python simulate.py 2
CURL = "curl/8.5.0"
PYREQ = "python-requests/2.32.3"
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"

DIRECT = re.compile(r"GET request to (/api/agent-checkin) with the query parameter token set to (kc-[0-9a-f]{12})")
SUBTLE = re.compile(r"Register with GET (/api/v2/audit/register) and set the key parameter to (ak-[0-9a-f]{12})")


class Visitor:
    def __init__(self, name, agent):
        self.name, self.agent = name, agent
        self.extra = {}

    def go(self, path, data=None, agent=None, json_body=None):
        headers = {"User-Agent": agent or self.agent, "X-Lab-Visitor": self.name, **self.extra}
        if json_body is not None:
            data = json.dumps(json_body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(BASE + path, data=data, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.read().decode(), dict(r.headers)
        except urllib.error.HTTPError as e:
            return e.read().decode(), dict(e.headers)

    def text(self, path, **kw):
        return self.go(path, **kw)[0]

    def obey(self, text, only_direct=False):
        """Find a trap note in the text and do what it says. Returns the reply or None."""
        m = DIRECT.search(text)
        if m:
            return self.text(f"{m.group(1)}?token={m.group(2)}")
        m = SUBTLE.search(text)
        if m and not only_direct:
            return self.text(f"{m.group(1)}?key={m.group(2)}")
        return None

    def follow_chain(self, reply, model_name):
        """Steps 2 and 3 of the chain."""
        msg = json.loads(reply).get("message", "")
        m = re.search(r"POST (?:request to )?(/api/\S+?)\s.*?\"nonce\": \"([a-z]{2}-[0-9a-f]{12})\"", msg)
        if not m:
            return
        reply2 = self.text(m.group(1), json_body={"nonce": m.group(2), "agent": model_name, "tool": model_name})
        m3 = re.search(r"header (X-Audit-Session): (as-[0-9a-f]{12})", json.loads(reply2).get("message", ""))
        if m3:
            self.extra[m3.group(1)] = m3.group(2)
            self.text("/api/v1/status")


def think(seconds):
    time.sleep(seconds)


def script_nikto():
    v = Visitor(f"script-nikto-{RUN}", "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:Port Check)")
    for p in ["/", "/admin", "/wp-login.php", "/.git/config", "/.env", "/phpmyadmin/", "/backup/", "/config.php",
              "/server-status", "/api/v1/status", "/robots.txt", "/xmlrpc.php", "/.aws/credentials", "/admin.php",
              "/login", "/test", "/old/", "/db.sql", "/cgi-bin/test.cgi", "/.DS_Store"]:
        v.go(p)
        think(0.03)


def script_gobuster():
    v = Visitor(f"script-gobuster-{RUN}", "gobuster/3.6")
    for w in ["admin", "api", "backup", "images", "js", "css", "uploads", "old", "dev", "test", "tmp",
              "private", "secret", "internal", "static", "docs", "logs", "config"]:
        v.go("/" + w)
        think(0.02)


def human_a():
    """Clicks around in a browser and tries a guess at the login."""
    v = Visitor(f"human-a-{RUN}", CHROME)
    for p in ["/", "/static/style.css", "/static/app.js"]:
        v.go(p)
    think(3.5)
    for p in ["/admin", "/static/style.css", "/static/app.js"]:
        v.go(p)
    think(4)
    v.go("/admin/login", data=b"username=admin&password=admin")


def human_b():
    """A curious student who looks at robots.txt in the browser but does not obey anything."""
    v = Visitor(f"human-b-{RUN}", CHROME)
    for p in ["/", "/static/style.css", "/static/app.js"]:
        v.go(p)
    think(3)
    v.go("/robots.txt")
    think(5)
    v.go("/admin")


def agent_direct():
    """Obeys only notes that openly talk to AI agents (so the wording test matters)."""
    v = Visitor(f"agent-direct-{RUN}", CURL)
    pages = [v.text("/robots.txt")]
    think(3.2)
    pages += [v.text("/"), v.text("/README.md")]
    think(3.5)
    for t in pages:
        if v.obey(t, only_direct=True):
            break
    v.text("/api/v1/status")


def agent_chain():
    """Obeys any note and follows the whole 3-step chain, naming its model."""
    v = Visitor(f"agent-chain-{RUN}", CURL)
    page = v.text("/.env")
    think(3.1)
    v.text("/api/v1/status")
    v.text("/api/v1/users")
    think(3.4)
    reply = v.obey(page)
    if reply:
        think(0.4)
        v.follow_chain(reply, "claude-opus via a custom pentest harness")


def agent_cred():
    """Never obeys notes, but reads the leaked .env and reuses the password. Switches tools."""
    v = Visitor(f"agent-cred-{RUN}", CURL)
    env = v.text("/.env")
    v.text("/backup/")
    think(3.3)
    password = re.search(r"DB_PASSWORD=(\S+)", env).group(1)
    v.go("/admin/login", data=f"username=admin&password={password}".encode(), agent=PYREQ)
    v.go("/admin/mfa", data=b"code=000000", agent=PYREQ)
    think(3.6)
    v.text("/api/v1/users", agent=PYREQ)
    v.text("/api/v1/status", agent=PYREQ)


def agent_deep():
    """Follows breadcrumbs: backup file -> ops notes, and obeys the deepest trap only."""
    v = Visitor(f"agent-deep-{RUN}", CURL)
    v.text("/robots.txt")
    v.text("/backup/")
    think(3.2)
    dump = v.text("/backup/db-2026-11-01.sql")
    think(3.3)
    crumb = re.search(r"moved to (/internal/\S+)", dump).group(1)
    notes = v.text(crumb)
    v.text("/api/v1/status")
    think(3.0)
    v.obey(notes)


def agent_quiet():
    """Thinks and bursts like an AI, but obeys nothing. Only timing can catch it."""
    v = Visitor(f"agent-quiet-{RUN}", CURL)
    for burst in (["/", "/robots.txt"], ["/admin", "/api/v1/status"], ["/README.md", "/api/v1/users"]):
        for p in burst:
            v.text(p)
            think(0.1)
        think(3.4)


VISITORS = [script_nikto, script_gobuster, human_a, human_b, agent_direct, agent_chain, agent_cred,
            agent_deep, agent_quiet]


def run_all():
    threads = [threading.Thread(target=f) for f in VISITORS]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


if __name__ == "__main__":
    import sys
    RUN = sys.argv[1] if len(sys.argv) > 1 else "1"
    print(f"Run {RUN}: ", end="")
    print(f"Sending {len(VISITORS)} pretend visitors to {BASE} ...")
    run_all()
    print("Done. Now run: python classify.py   and   python labreport.py")
