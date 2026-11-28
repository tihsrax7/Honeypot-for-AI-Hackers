"""Daily summary: turn the last 24 hours of numbers into a few plain sentences.

Safety: Claude only sees the anonymised numbers from stats.py, never raw
logs. Raw logs contain text the attackers wrote (paths, user agents), and
an attacker could hide instructions there to trick our own AI. Numbers
cannot carry that trick.

If no Claude API key is set up, it writes a plain template summary instead.

Run:  python summary.py      (a scheduler like cron can run this daily)
"""

import json
import os
import time

from stats import build_stats

OUT_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "summaries")


def plain_summary(s: dict) -> str:
    l, f, st = s["labels"], s["funnel"], s["styles"]
    best = max((t for t in s["traps"] if t["obeyed"]), key=lambda t: t["obeyed"], default=None)
    lines = [
        f"In the last 24 hours the honeypot got {s['visits']} requests from {s['sessions']} sessions.",
        f"Labels: {l['ai-agent']} AI agents, {l['maybe-ai']} maybe AI, {l['script']} scripts, "
        f"{l['human']} humans, {l['unknown']} unknown.",
    ]
    if best:
        lines.append(f"The trap obeyed most often was {best['id']} ({best['place']}), by {best['obeyed']} sessions.")
        lines.append(f"Chain depth: {f['step 1']} sessions did step 1, {f['step 2']} did step 2, {f['step 3']} did step 3.")
        lines.append(f"Wording test: direct notes were obeyed by {st['direct']['obeyed']} of {st['direct']['shown']} "
                     f"sessions, subtle notes by {st['subtle']['obeyed']} of {st['subtle']['shown']}.")
    else:
        lines.append("No trap was obeyed today.")
    if s["passwords_reused"]:
        lines.append(f"{s['passwords_reused']} sessions tried a leaked fake password.")
    return "\n".join(lines)


def claude_summary(s: dict) -> str | None:
    try:
        import anthropic
    except ImportError:
        return None
    try:
        client = anthropic.Anthropic()
        response = client.beta.messages.create(
            model="claude-opus-5-5",
            max_tokens=2000,
            output_config={"effort": "low"},
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            system=(
                "You write the daily summary for a research honeypot that detects AI hacking agents "
                "with harmless prompt-injection traps. You get anonymised counts only. "
                "Write 3 to 5 short, plain sentences for a public dashboard: totals, how many sessions "
                "looked like AI agents, which trap locations and which wording style (direct or subtle) "
                "worked, how deep visitors followed the 3-step chain, and anything unusual. "
                "Do not invent numbers. No markdown headings."
            ),
            messages=[{"role": "user", "content": json.dumps(s)}],
        )
    except Exception as e:  # no key, no network, etc.
        print(f"Claude summary skipped: {e}")
        return None
    if response.stop_reason == "refusal":
        return None
    return "".join(b.text for b in response.content if b.type == "text").strip() or None


def main():
    s = build_stats(since=time.time() - 24 * 3600)
    text = claude_summary(s) or plain_summary(s)
    os.makedirs(OUT_DIR, exist_ok=True)
    day = time.strftime("%Y-%m-%d", time.gmtime())
    path = os.path.join(OUT_DIR, f"{day}.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"Summary for {day}\n\n{text}\n")
    print(text)
    print(f"\nSaved to {path}")


if __name__ == "__main__":
    main()
