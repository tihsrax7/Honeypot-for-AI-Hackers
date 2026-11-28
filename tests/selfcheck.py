"""Full check: start a real honeypot server, send all pretend visitors, and check every label.

Each round uses a fresh database. Because the wording style is random per
visitor, each round tests a different mix.

Run (from the project folder):   python tests/selfcheck.py 10
"""

import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "honeypot")
sys.path.insert(0, ROOT)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def expected(lab: str, style: str) -> set[str]:
    lab = lab.rsplit("-", 1)[0]
    if lab.startswith(("script-",)):
        return {"script"}
    if lab.startswith("human-"):
        return {"human"}
    if lab == "agent-direct":
        return {"ai-agent"} if style == "direct" else {"script", "maybe-ai"}
    if lab in ("agent-cred", "agent-quiet"):
        return {"maybe-ai"}
    return {"ai-agent"}


def one_round(n: int) -> bool:
    db = os.path.join(tempfile.mkdtemp(), "check.db")
    port = free_port()
    env = {**os.environ, "HONEYPOTDB": db, "HONEYPOTLAB": "1", "HONEYPOTSECRET": f"round-{n}-{time.time()}"}
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "app:app", "--port", str(port), "--log-level", "warning"],
                              cwd=ROOT, env=env)
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/status", timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        os.environ.update(HONEYPOTDB=db, HONEYPOTURL=f"http://127.0.0.1:{port}", HONEYPOTSECRET=env["HONEYPOTSECRET"])
        import importlib

        import classify
        import simulate
        import stats
        importlib.reload(simulate)
        simulate.run_all()
        ok = True
        sessions = {s["lab"]: s for s in classify.classify_all() if s["lab"] and not s["lab"].startswith("ip-")}
        for lab in sorted(sessions):
            s = sessions[lab]
            want = expected(lab, s["style"])
            good = s["label"] in want
            ok &= good
            print(f"  {'ok ' if good else 'BAD'} {lab:<18} {s['style']:<7} {s['label']:<9} {s['score']:>3}  "
                  + "; ".join(s["evidence"]))
        if len(sessions) != len(simulate.VISITORS):
            print(f"  BAD expected {len(simulate.VISITORS)} sessions, got {len(sessions)}")
            ok = False
        st = stats.build_stats()
        chain = sessions.get("agent-chain-1")
        if not chain or chain["depth"] != 3 or st["families"].get("claude") != 1 or st["passwords_reused"] != 1:
            print("  BAD chain, self-report or canary password check")
            ok = False
        return ok
    finally:
        server.terminate()
        server.wait()


if __name__ == "__main__":
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    passed = 0
    for n in range(1, rounds + 1):
        print(f"Round {n}")
        if one_round(n):
            passed += 1
    print(f"\n{passed} of {rounds} rounds passed")
    sys.exit(0 if passed == rounds else 1)
