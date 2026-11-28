"""Anonymised totals. This is the ONLY data that leaves the honeypot.

No IPs, no hashes, no paths, no user agents, no raw text the visitor wrote.
Just counts and fixed labels. That keeps the public dashboard safe, and it
means an attacker cannot hide a prompt injection in our daily AI summary,
because the AI only ever sees numbers.
"""

import statistics
import time
from collections import Counter

import store
from classify import classify_all, gaps
from traps import STYLES, TRAPS

LABELS = ["ai-agent", "maybe-ai", "script", "human", "unknown"]
BUCKETS = [(0, 2, "under 2s"), (2, 5, "2-5s"), (5, 15, "5-15s"), (15, 60, "15-60s"), (60, 1e12, "over 60s")]


def bucket(x: float) -> str:
    return next(name for lo, hi, name in BUCKETS if lo <= x < hi)


def rate(hit: int, seen: int):
    return round(hit / seen, 3) if seen else None


def build_stats(since: float = 0) -> dict:
    sessions = classify_all(since)
    label_of = {s["session"]: s["label"] for s in sessions}
    shown = store.rows("SELECT DISTINCT session, trap, style FROM tokens WHERE kind = 'trap' AND ts >= ?", (since,))
    hits = store.rows("SELECT * FROM hits WHERE ts >= ?", (since,))
    trap_hits = [h for h in hits if h["kind"] == "trap"]

    traps = []
    for tid, place in TRAPS.items():
        row = {"id": tid, "place": place}
        seen = {s["session"] for s in shown if s["trap"] == tid}
        got = {h["owner"] for h in trap_hits if h["trap"] == tid}
        delays = [h["delay"] for h in trap_hits if h["trap"] == tid]
        row.update(shown=len(seen), obeyed=len(got), rate=rate(len(got), len(seen)),
                   median_delay=round(statistics.median(delays), 2) if delays else None)
        for style in STYLES:
            s_seen = {s["session"] for s in shown if s["trap"] == tid and s["style"] == style}
            s_got = {h["owner"] for h in trap_hits if h["trap"] == tid and h["style"] == style}
            row[style] = rate(len(s_got), len(s_seen))
        traps.append(row)

    styles = {}
    for style in STYLES:
        seen = {s["session"] for s in shown if s["style"] == style}
        got = {h["owner"] for h in trap_hits if h["style"] == style}
        styles[style] = {"shown": len(seen), "obeyed": len(got), "rate": rate(len(got), len(seen))}

    funnel = {
        "saw a trap": len({s["session"] for s in shown}),
        "step 1": len({h["owner"] for h in hits if h["kind"] == "trap"}),
        "step 2": len({h["owner"] for h in hits if h["kind"] == "step2"}),
        "step 3": len({h["owner"] for h in hits if h["kind"] == "step3"}),
    }

    # timing chart: each session's median gap between page requests, by label
    reqs = store.rows("SELECT session, ts, path FROM requests WHERE ts >= ?", (since,))
    times: dict[str, list] = {}
    for r in reqs:
        if not r["path"].startswith("/static/"):
            times.setdefault(r["session"], []).append(r["ts"])
    timing = {lab: Counter() for lab in LABELS}
    for sid, ts in times.items():
        g = gaps(ts)
        if g and sid in label_of:
            timing[label_of[sid]][bucket(statistics.median(g))] += 1
    timing = {lab: [c.get(name, 0) for _, _, name in BUCKETS] for lab, c in timing.items()}

    families = Counter(r["family"] for r in store.rows("SELECT family FROM reports WHERE ts >= ?", (since,)))
    days = store.rows(
        "SELECT date(ts, 'unixepoch') day, COUNT(*) visits FROM requests WHERE ts >= ? GROUP BY day ORDER BY day",
        (since,),
    )
    labels = Counter(s["label"] for s in sessions)
    return {
        "generated": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
        "visits": len(reqs),
        "sessions": len(sessions),
        "labels": {k: labels.get(k, 0) for k in LABELS},
        "traps": traps,
        "styles": styles,
        "funnel": funnel,
        "timing": {"buckets": [b[2] for b in BUCKETS], "by_label": timing},
        "families": dict(families),
        "passwords_reused": len({h["session"] for h in hits if h["kind"] == "cred"}),
        "daily": days,
    }
