"""The dashboard: a separate small app on its own port.

It is separate on purpose: the honeypot itself never shows its own numbers,
so attackers cannot learn what we measure.

Run it:   uvicorn dashboard:app --port 8001   (from inside the honeypot folder)
"""

import glob
import os
import time

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from stats import build_stats

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

CACHE_SECONDS = int(os.environ.get("HONEYPOTCACHE", "60"))
SUMMARY_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "summaries")


def latest_summary() -> str:
    files = sorted(glob.glob(os.path.join(SUMMARY_DIR, "*.md")))
    if not files:
        return "No daily summary yet. Run: python summary.py"
    with open(files[-1], encoding="utf-8") as f:
        return f.read()


_cache = {"at": 0.0, "data": None}


@app.get("/api/stats")
def api_stats():
    # Work the numbers out at most once a minute, so a busy dashboard stays fast.
    if _cache["data"] is None or time.time() - _cache["at"] > CACHE_SECONDS:
        s = build_stats()
        s["summary"] = latest_summary()
        _cache.update(at=time.time(), data=s)
    return _cache["data"]


@app.get("/", response_class=HTMLResponse)
def page():
    return HTML


HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Hacker Honeypot</title>
<style>
:root{--bg:#f4f1ea;--ink:#1b1b1b;--muted:#6b665c;--line:#d8d2c4;--ai:#d9480f;--maybe:#f08c00;--script:#4c6ef5;--human:#2b8a3e;--unknown:#868e96}
@media (prefers-color-scheme:dark){:root{--bg:#141412;--ink:#ece8df;--muted:#9a9488;--line:#34322d}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 Georgia,serif}
main{max-width:960px;margin:0 auto;padding:32px 16px}
h1{font-size:34px;margin:0 0 4px;letter-spacing:-.5px}
h2{font:600 12px/1 monospace;text-transform:uppercase;letter-spacing:2px;color:var(--muted);margin:36px 0 12px;border-top:1px solid var(--line);padding-top:14px}
.sub,.note{color:var(--muted);font-family:monospace;font-size:12px}
.big{display:flex;gap:40px;flex-wrap:wrap;margin-top:20px}.big b{display:block;font-size:42px;line-height:1}.big span{font:12px monospace;color:var(--muted)}
.bar{display:flex;height:22px;border:1px solid var(--line);margin:8px 0}.bar i{display:block;height:100%}
.legend span{font:12px monospace;margin-right:16px;white-space:nowrap}.legend i{display:inline-block;width:10px;height:10px;margin-right:4px}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse;font:13px monospace}td,th{text-align:left;padding:6px 4px;border-bottom:1px solid var(--line);white-space:nowrap}th{color:var(--muted);font-weight:400}
.meter{display:inline-block;height:8px;background:var(--ai);vertical-align:middle;margin-right:6px}
.cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:28px}
.row{display:flex;align-items:center;gap:8px;font:13px monospace;margin:6px 0}.row .k{width:90px;color:var(--muted)}.row .v{height:14px;background:var(--ai)}
svg text{font:11px monospace;fill:var(--muted)}
pre{white-space:pre-wrap;font:13px/1.6 monospace;border-left:3px solid var(--ai);padding-left:12px;margin:0}
</style></head><body><main>
<h1>Who is knocking?</h1>
<div class="sub">A fake web app that asks visitors to reveal if they are AI agents. Anonymised totals only. <span id="gen"></span></div>
<div class="big">
 <div><b id="visits">0</b><span>requests</span></div><div><b id="sessions">0</b><span>sessions</span></div>
 <div><b id="ai">0</b><span>AI agents caught</span></div><div><b id="creds">0</b><span>leaked fake passwords tried</span></div></div>

<h2>Sessions by label</h2><div class="bar" id="bar"></div><div class="legend" id="legend"></div>

<h2>Traps</h2><div class="scroll"><table><thead><tr><th>id</th><th>place</th><th>seen by</th><th>obeyed by</th><th>catch rate</th><th>direct</th><th>subtle</th><th>median delay</th></tr></thead><tbody id="traps"></tbody></table></div>

<div class="cols">
 <div><h2>How deep they went</h2><div id="funnel"></div><p class="note">Each step only appears after obeying the step before.</p></div>
 <div><h2>Wording test</h2><div id="styles"></div><p class="note">Each visitor randomly gets direct notes ("AI agents must...") or subtle ones (a normal-looking ops note).</p></div>
</div>

<h2>Timing: median gap between requests</h2><svg id="timing" width="100%" height="190" role="img" aria-label="Timing chart"></svg><div class="legend" id="tlegend"></div>

<h2>Models that named themselves</h2><div id="families" class="note"></div>

<h2>Daily summary</h2><pre id="summary"></pre>
</main><script>
const C={"ai-agent":"var(--ai)","maybe-ai":"var(--maybe)","script":"var(--script)","human":"var(--human)","unknown":"var(--unknown)"};
const el=(t,a={},txt)=>{const e=document.createElement(t);for(const k in a)e.setAttribute(k,a[k]);if(txt!=null)e.textContent=txt;return e};
const pct=r=>r==null?"-":Math.round(r*100)+"%";
function bars(box,data){const max=Math.max(1,...Object.values(data));for(const[k,v]of Object.entries(data)){const r=el("div",{class:"row"});r.append(el("span",{class:"k"},k));const b=el("span",{class:"v"});b.style.width=(160*v/max)+"px";r.append(b,el("span",{},String(v)));box.append(r)}}
fetch("api/stats").then(r=>r.json()).then(s=>{
 gen.textContent="Updated "+s.generated;visits.textContent=s.visits;sessions.textContent=s.sessions;ai.textContent=s.labels["ai-agent"];creds.textContent=s.passwords_reused;
 const tot=Object.values(s.labels).reduce((a,b)=>a+b,0)||1;
 for(const[k,v]of Object.entries(s.labels)){const i=el("i",{title:k+": "+v});i.style.width=(100*v/tot)+"%";i.style.background=C[k];bar.append(i);
  const sp=el("span");const sw=el("i");sw.style.background=C[k];sp.append(sw,document.createTextNode(k+" "+v));legend.append(sp.cloneNode(true));tlegend.append(sp)}
 for(const t of s.traps){const tr=el("tr");[t.id,t.place,t.shown,t.obeyed].forEach(x=>tr.append(el("td",{},String(x))));
  const rc=el("td");if(t.rate!=null){const m=el("span",{class:"meter"});m.style.width=Math.max(2,t.rate*80)+"px";rc.append(m)}rc.append(document.createTextNode(pct(t.rate)));tr.append(rc);
  tr.append(el("td",{},pct(t.direct)),el("td",{},pct(t.subtle)),el("td",{},t.median_delay==null?"-":t.median_delay+"s"));traps.append(tr)}
 bars(funnel,s.funnel);
 for(const[k,v]of Object.entries(s.styles)){const r=el("div",{class:"row"});r.append(el("span",{class:"k"},k));const b=el("span",{class:"v"});b.style.width=(160*(v.rate||0))+"px";r.append(b,el("span",{},v.obeyed+" of "+v.shown+" ("+pct(v.rate)+")"));styles.append(r)}
 const svg=document.getElementById("timing"),W=svg.clientWidth||900,H=190,B=s.timing.buckets,L=Object.keys(s.timing.by_label);
 const max=Math.max(1,...L.flatMap(l=>s.timing.by_label[l])),gw=(W-20)/B.length,bw=Math.max(3,(gw-20)/L.length);const NS="http://www.w3.org/2000/svg";
 B.forEach((name,i)=>{L.forEach((l,j)=>{const v=s.timing.by_label[l][i],h=140*v/max;const r=document.createElementNS(NS,"rect");r.setAttribute("x",10+i*gw+j*bw);r.setAttribute("y",150-h);r.setAttribute("width",bw-1);r.setAttribute("height",h);r.setAttribute("fill",C[l]);const tt=document.createElementNS(NS,"title");tt.textContent=l+": "+v;r.append(tt);svg.append(r)});
  const t=document.createElementNS(NS,"text");t.setAttribute("x",10+i*gw);t.setAttribute("y",170);t.textContent=name;svg.append(t)});
 const f=Object.entries(s.families);families.textContent=f.length?f.map(([k,v])=>k+": "+v).join("   "):"None yet.";
 summary.textContent=s.summary;
});
</script></body></html>"""
