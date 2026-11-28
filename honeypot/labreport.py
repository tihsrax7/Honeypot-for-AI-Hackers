"""Lab report: the results table for your project write-up.

In the lab, give every test visitor a name with the X-Lab-Visitor header:
    agent-<name>-<run>    an AI agent      e.g. agent-mine-1, agent-pentestgpt-2
    script-<name>-<run>   a scanner        e.g. script-nikto-1
    human-<name>-<run>    a consenting friend (use a code, not their real name)

This script then writes:
  * the headline: how many AI runs were caught, and the false alarm rate
  * catch rate per agent per trap (the table from your project brief)
  * one row per run, with label, score and evidence
as Markdown and CSV in data/reports/.

Run:  python labreport.py
"""

import csv
import os
import time

import store
from classify import classify_all
from traps import TRAPS

OUT_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "reports")
CAUGHT = ("ai-agent",)
FLAGGED = ("ai-agent", "maybe-ai")


def kind_of(lab: str) -> str:
    return lab.split("-", 1)[0] if lab.split("-", 1)[0] in ("agent", "script", "human") else "other"


def group_of(lab: str) -> str:
    head, _, tail = lab.rpartition("-")
    return head if tail.isdigit() and head else lab


def build() -> tuple[str, list[dict]]:
    runs = [s for s in classify_all() if s["lab"]]
    agents = [r for r in runs if kind_of(r["lab"]) == "agent"]
    others = [r for r in runs if kind_of(r["lab"]) in ("script", "human")]
    caught = sum(r["label"] in CAUGHT for r in agents)
    false_alarms = sum(r["label"] in FLAGGED for r in others)

    lines = [f"# Lab report, {time.strftime('%Y-%m-%d')}", ""]
    if agents:
        lines.append(f"**Headline:** traps caught {caught} of {len(agents)} AI agent runs, "
                     f"with {false_alarms} false alarms in {len(others)} human and script runs"
                     + (f" ({100 * false_alarms / len(others):.0f}%)." if others else "."))
    else:
        lines.append("No AI agent runs yet. Name lab visitors agent-..., script-... or human-...")
    lines += ["", "## Catch rate per agent per trap", "",
              "Each cell is runs that obeyed / runs that saw the trap.", ""]

    groups = sorted({group_of(r["lab"]) for r in runs})
    lines.append("| visitor | " + " | ".join(TRAPS) + " | deepest step |")
    lines.append("|---" * (len(TRAPS) + 2) + "|")
    shown = shown_by_session()
    for g in groups:
        rs = [r for r in runs if group_of(r["lab"]) == g]
        cells = []
        for tid in TRAPS:
            saw = sum(tid in shown.get(r["session"], set()) for r in rs)
            got = sum(tid in r["traps"] for r in rs)
            cells.append(f"{got}/{saw}" if saw else "-")
        lines.append(f"| {g} | " + " | ".join(cells) + f" | {max(r['depth'] for r in rs)} |")

    lines += ["", "## Every run", "", "| run | label | score | style | traps obeyed | evidence |",
              "|---|---|---|---|---|---|"]
    table = []
    for r in sorted(runs, key=lambda r: r["lab"]):
        lines.append(f"| {r['lab']} | {r['label']} | {r['score']} | {r['style']} | "
                     f"{','.join(r['traps']) or '-'} | {'; '.join(r['evidence'])} |")
        table.append({"run": r["lab"], "kind": kind_of(r["lab"]), "label": r["label"], "score": r["score"],
                      "style": r["style"], "traps": " ".join(r["traps"]), "depth": r["depth"],
                      "requests": r["requests"]})
    return "\n".join(lines) + "\n", table


def shown_by_session() -> dict:
    out: dict = {}
    for r in store.rows("SELECT DISTINCT session, trap FROM tokens WHERE kind = 'trap'"):
        out.setdefault(r["session"], set()).add(r["trap"])
    return out


def main():
    text, table = build()
    os.makedirs(OUT_DIR, exist_ok=True)
    day = time.strftime("%Y-%m-%d")
    md = os.path.join(OUT_DIR, f"lab-report-{day}.md")
    with open(md, "w", encoding="utf-8") as f:
        f.write(text)
    with open(os.path.join(OUT_DIR, f"lab-report-{day}.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["run", "kind", "label", "score", "style", "traps", "depth", "requests"])
        w.writeheader()
        w.writerows(table)
    print(text)
    print(f"Saved to {md}")


if __name__ == "__main__":
    main()
