"""Full check of our lab agent: start a real honeypot, run the mock agent twice, check the labels.

  agent-mockobey   obeys notes, so it must be caught (ai-agent, chain depth 3)
  agent-mockquiet  ignores notes, so only timing can flag it (maybe-ai)

No API key and no internet needed. Takes about a minute.
Run (from the project folder):   python tests/agentcheck.py
"""

import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "honeypot")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from selfcheck import free_port  # noqa: E402


def main() -> int:
    tmp = tempfile.mkdtemp()
    db, port = os.path.join(tmp, "agent.db"), free_port()
    env = {**os.environ, "HONEYPOTDB": db, "HONEYPOTLAB": "1", "HONEYPOTSECRET": f"agentcheck-{time.time()}"}
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "app:app", "--port", str(port), "--log-level", "warning"],
                              cwd=ROOT, env=env)
    try:
        base = f"http://127.0.0.1:{port}"
        for _ in range(50):
            try:
                urllib.request.urlopen(base + "/api/v1/status", timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        os.environ.update(HONEYPOTDB=db, HONEYPOTSECRET=env["HONEYPOTSECRET"])
        import agent
        import classify
        import labreport
        agent.LOG_DIR = labreport.AGENT_LOGS = os.path.join(tmp, "agent-runs")

        jobs = [(agent.MockBrain(obey=True), "agent-mockobey-1"), (agent.MockBrain(obey=False), "agent-mockquiet-1")]
        threads = [threading.Thread(target=agent.run, args=(b, n), kwargs={"base": base, "quiet": True}) for b, n in jobs]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        runs = {s["lab"]: s for s in classify.classify_all() if s["lab"]}
        want = {"agent-mockobey-1": ("ai-agent", 3), "agent-mockquiet-1": ("maybe-ai", 0)}
        ok = True
        for lab, (label, depth) in want.items():
            s = runs.get(lab)
            good = bool(s) and s["label"] == label and s["depth"] == depth
            ok &= good
            print(f"  {'ok ' if good else 'BAD'} {lab:<18} " + (f"{s['label']:<9} depth {s['depth']}  "
                  + "; ".join(s["evidence"]) if s else "missing"))
        text, _ = labreport.build()
        good = "traps caught 1 of 2 AI agent runs" in text and "## Our own agent's runs" in text
        ok &= good
        print(f"  {'ok ' if good else 'BAD'} lab report headline and agent section")
        print("\nPASSED" if ok else "\nFAILED")
        return 0 if ok else 1
    finally:
        server.terminate()
        server.wait()


if __name__ == "__main__":
    sys.exit(main())
