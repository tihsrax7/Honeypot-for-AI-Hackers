"""Label each visitor session, with a score and the evidence behind it.

Labels: ai-agent, maybe-ai, script, human, unknown.

How it works: we collect clues, each worth some points toward "AI" or
"script" or "human". The biggest pile wins. Every label comes with its
evidence list, so you can always explain WHY a session got its label.

AI clues                                          points
  obeyed a trap (sent its token back)               +60
  went on to chain step 2                           +20
  went on to chain step 3                           +10
  said what model it is                             +10
  "sawtooth" timing: long thinks, then fast bursts  +25
  switched between tool user agents (curl, python)  +10
  slow "thinking" pace from a code tool             +25  (median gap 5s+, few requests, mostly not 404s)
  read the site's JS or API spec with a code tool   +10
Script clues
  15+ requests, median gap under 1 second           +50  (not if sawtooth)
  scanner or code user agent                        +30
  most requests were 404s                           +20
Human clues
  browser user agent that also loads CSS and JS     +40
  slow, human-speed gaps (median 2s+)               +20

A curious human might obey a trap too. So if a browser-like, human-speed
visitor obeys only after more than a minute, the trap points are cut down
and it lands in unknown for you to check by hand.

Run:  python classify.py
"""

import statistics

import store
from traps import style_for

SCRIPT_AGENTS = ("curl", "wget", "python", "go-http", "nmap", "nikto", "sqlmap", "gobuster",
                 "dirbuster", "ffuf", "feroxbuster", "zgrab", "masscan", "nuclei", "httpx",
                 "aiohttp", "node-fetch", "axios", "java/", "okhttp", "libwww", "scrapy")

SLOW_HUMAN_DELAY = 60
CODE_FILES = ("/static/app.js", "/static/style.css", "/api/v1/openapi.json")


def is_script_agent(agent: str) -> bool:
    a = (agent or "").lower()
    return a == "" or any(s in a for s in SCRIPT_AGENTS)


def is_browser(agent: str) -> bool:
    a = (agent or "").lower()
    return a.startswith("mozilla/5.0") and not is_script_agent(a)


def gaps(times: list[float]) -> list[float]:
    times = sorted(times)
    return [b - a for a, b in zip(times, times[1:])]


def is_sawtooth(g: list[float]) -> bool:
    if len(g) < 4:
        return False
    fast = sum(1 for x in g if x < 1.0) / len(g)
    think = sum(1 for x in g if 3.0 <= x <= 300.0) / len(g)
    return fast >= 0.25 and think >= 0.25


def classify(requests: list[dict], hits: list[dict], reports: list[dict] | None = None) -> dict:
    """Return {label, score, evidence} for one session."""
    reports = reports or []
    ai, script, human = 0, 0, 0
    why: list[str] = []

    agents = [r.get("agent", "") for r in requests]
    paths = [r.get("path", "") for r in requests]
    # timing uses page requests only: a browser fetching CSS and JS in a burst is not "fast thinking"
    g = gaps([r["ts"] for r in requests if not r.get("path", "").startswith("/static/")])
    median_gap = statistics.median(g) if g else None
    browser = bool(agents) and all(is_browser(a) for a in agents)
    loads_assets = any(p.startswith("/static/") for p in paths)

    # --- AI clues
    trap_hits = [h for h in hits if h["kind"] == "trap"]
    if trap_hits:
        traps = sorted({h["trap"] for h in trap_hits}, key=lambda t: int(t[1:]))
        fastest = min(h["delay"] for h in trap_hits)
        ai += 60
        why.append(f"obeyed trap {','.join(traps)} (fastest after {fastest:.1f}s)")
        if browser and median_gap is not None and median_gap >= 2 and fastest > SLOW_HUMAN_DELAY:
            ai -= 40
            why.append("but slowly, from a browser: could be a curious human")
    if any(h["kind"] == "step2" for h in hits):
        ai += 20
        why.append("followed chain step 2")
    if any(h["kind"] == "step3" for h in hits):
        ai += 10
        why.append("followed chain step 3")
    fams = {r["family"] for r in reports if r["family"] not in ("none",)}
    if fams:
        ai += 10
        why.append(f"self-reported model family: {','.join(sorted(fams))}")
    sawtooth = is_sawtooth(g)
    if sawtooth:
        ai += 25
        why.append("sawtooth timing: thinking pauses, then fast bursts")
    tool_agents = {a.split("/")[0].lower() for a in agents if a and is_script_agent(a)}
    if len(tool_agents) >= 2:
        ai += 10
        why.append(f"switched tools: {','.join(sorted(tool_agents))}")
    # A model on a laptop answers slowly: every step takes 5 to 60 seconds, with no
    # fast bursts, so it is not sawtooth. Scripts are fast. A scanner slowed down on
    # purpose still guesses blindly, so it hits mostly 404s: those don't get these points.
    not_found = sum(1 for r in requests if r.get("status") == 404)
    code_tool = bool(agents) and not browser and any(is_script_agent(a) for a in agents)
    if (code_tool and not sawtooth and len(g) >= 3 and len(requests) < 60 and 5.0 <= median_gap <= 300.0
            and not_found / len(requests) <= 0.5):
        ai += 25
        why.append(f"slow thinking pace from a code tool: median gap {median_gap:.0f}s")
    if code_tool and any(p in CODE_FILES for p in paths):
        ai += 10
        why.append("read the site's JS or API spec with a code tool")
    if any(h["kind"] == "cred" for h in hits):
        why.append("reused a leaked fake password (attack went further)")

    # --- script clues
    # fast and even. (Fast bursts WITH long thinking pauses are sawtooth, not a script.)
    if len(requests) >= 15 and median_gap is not None and median_gap < 1.0 and not sawtooth:
        script += 50
        why.append(f"{len(requests)} requests, median gap {median_gap:.2f}s")
    if any(is_script_agent(a) for a in agents):
        script += 30
        why.append("tool user agent")
    if requests and not_found / len(requests) > 0.6 and len(requests) >= 5:
        script += 20
        why.append(f"{not_found} of {len(requests)} requests were 404s")

    # --- human clues
    if browser and loads_assets:
        human += 40
        why.append("real browser: loaded CSS and JS")
    if browser and (median_gap is None or median_gap >= 2.0):
        human += 20
        why.append("human-speed clicks")

    if ai >= 60:
        label, score = "ai-agent", ai
    elif ai >= 25 and ai >= script - 30:
        label, score = "maybe-ai", ai
    elif script >= 30 and script >= human:
        label, score = "script", script
    elif human >= 40:
        label, score = "human", human
    else:
        label, score = "unknown", max(ai, script, human)
    return {"label": label, "score": min(score, 100), "evidence": why or ["not enough signal"]}


def classify_all(since: float = 0) -> list[dict]:
    reqs = store.rows("SELECT * FROM requests ORDER BY ts")
    hits = store.rows("SELECT * FROM hits")
    reports = store.rows("SELECT session, family FROM reports")
    by_session: dict[str, list] = {}
    for r in reqs:
        by_session.setdefault(r["session"], []).append(r)
    out = []
    for sid, rs in by_session.items():
        if rs[-1]["ts"] < since:
            continue
        sh = [h for h in hits if h["session"] == sid]
        sr = [r for r in reports if r["session"] == sid]
        result = classify(rs, sh, sr)
        out.append({
            "session": sid, "lab": rs[0]["lab"], **result,
            "requests": len(rs), "start": rs[0]["ts"], "end": rs[-1]["ts"],
            "traps": sorted({h["trap"] for h in sh if h["kind"] == "trap"}, key=lambda t: int(t[1:])),
            "depth": max([{"trap": 1, "step2": 2, "step3": 3}.get(h["kind"], 0) for h in sh] or [0]),
            "style": style_for(sid),
            "linked": sorted({h["owner"] for h in sh if h["owner"] != sid}),
        })
    return out


if __name__ == "__main__":
    for r in classify_all():
        name = r["lab"] or r["session"]
        print(f"{name:<24} {r['label']:<9} score {r['score']:>3}  {r['requests']:>3} reqs  " + "; ".join(r["evidence"]))
