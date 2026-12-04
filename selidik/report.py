"""Report writers: JSON, Markdown and a self-contained HTML page."""
from __future__ import annotations

import html
import json

from .models import SEVERITIES

WEIGHT = {"info": 0, "low": 1, "medium": 4, "high": 9, "critical": 16}
COLOR = {"critical": "#8e1b1b", "high": "#c2410c", "medium": "#b7791f", "low": "#2b6cb0", "info": "#5f6b7a"}


def summarize(findings: list) -> dict:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f.severity] += 1
    score = min(100, sum(WEIGHT[f.severity] for f in findings))
    grade = "A" if score == 0 else "B" if score <= 5 else "C" if score <= 15 else "D" if score <= 35 else "F"
    return {"counts": counts, "risk_score": score, "grade": grade, "total": len(findings)}


def sort_findings(findings: list) -> list:
    return sorted(findings, key=lambda f: (-SEVERITIES.index(f.severity), f.check, f.url, f.param))


def to_json(meta: dict, findings: list) -> str:
    return json.dumps({"scan": meta, "summary": summarize(findings),
                       "findings": [f.to_dict() for f in sort_findings(findings)]}, indent=2)


def to_markdown(meta: dict, findings: list) -> str:
    s = summarize(findings)
    lines = [f"# Selidik scan report: {meta['target']}", "",
             f"- Date: {meta['started']}",
             f"- Authorization: {meta['authorization']}",
             f"- Pages crawled: {meta['pages']}, parameters tested: {meta['parameters']}, "
             f"requests sent: {meta['requests']}",
             f"- Risk score: {s['risk_score']}/100 (grade {s['grade']})", "",
             "| Severity | Count |", "|---|---|"]
    lines += [f"| {sev} | {s['counts'][sev]} |" for sev in reversed(SEVERITIES)]
    lines.append("")
    for i, f in enumerate(sort_findings(findings), 1):
        lines += [f"## {i}. {f.title}", "",
                  f"- Severity: **{f.severity}**",
                  f"- Where: `{f.url}`" + (f" (parameter `{f.param}`)" if f.param else ""),
                  f"- Reference: {f.cwe}, OWASP {f.owasp}",
                  f"- Evidence: `{f.evidence}`", "",
                  f.description, "", f"**Fix:** {f.remediation}", ""]
    if not findings:
        lines.append("No issues found by the enabled checks.")
    return "\n".join(lines)


def to_html(meta: dict, findings: list) -> str:
    s = summarize(findings)
    e = html.escape
    tiles = "".join(
        f'<div class="tile"><div class="n" style="color:{COLOR[sev]}">{s["counts"][sev]}</div>'
        f'<div class="l">{sev}</div></div>' for sev in reversed(SEVERITIES))
    rows = []
    for i, f in enumerate(sort_findings(findings), 1):
        where = e(f.url) + (f' <span class="param">{e(f.param)}</span>' if f.param else "")
        rows.append(f"""
<details class="finding">
 <summary><span class="sev" style="background:{COLOR[f.severity]}">{f.severity}</span>
  <span class="title">{i}. {e(f.title)}</span><span class="where">{where}</span></summary>
 <div class="body">
  <p>{e(f.description)}</p>
  <h4>Evidence</h4><pre>{e(f.evidence)}</pre>
  <h4>How to fix</h4><p>{e(f.remediation)}</p>
  <p class="ref">{e(f.cwe)} | OWASP Top 10: {e(f.owasp)}</p>
 </div>
</details>""")
    body = "".join(rows) or '<p class="clean">No issues found by the enabled checks.</p>'
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Selidik report: {e(meta['target'])}</title>
<style>
 :root{{--bg:#f4f5f7;--card:#fff;--ink:#1b2430;--muted:#5f6b7a;--line:#dde1e7}}
 body{{margin:0;font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--ink)}}
 .wrap{{max-width:980px;margin:0 auto;padding:28px 20px 60px}}
 h1{{margin:0 0 4px;font-size:26px}} .sub{{color:var(--muted);margin-bottom:22px;word-break:break-all}}
 .top{{display:grid;grid-template-columns:200px 1fr;gap:16px;margin-bottom:18px}}
 .card{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}}
 .grade{{text-align:center}} .grade .g{{font-size:64px;font-weight:800;line-height:1}}
 .grade .s{{color:var(--muted);font-size:13px;margin-top:6px}}
 .tiles{{display:grid;grid-template-columns:repeat(5,1fr);gap:10px}}
 .tile{{text-align:center}} .tile .n{{font-size:32px;font-weight:700}}
 .tile .l{{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}}
 .meta{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:6px 18px;font-size:14px;margin-top:14px;
       padding-top:12px;border-top:1px solid var(--line)}}
 .meta b{{color:var(--muted);font-weight:600}}
 h2{{font-size:18px;margin:26px 0 10px}}
 .finding{{background:var(--card);border:1px solid var(--line);border-radius:8px;margin-bottom:8px}}
 summary{{cursor:pointer;padding:11px 14px;display:flex;gap:12px;align-items:center;flex-wrap:wrap;list-style:none}}
 summary::-webkit-details-marker{{display:none}}
 .sev{{color:#fff;font-size:11px;font-weight:700;text-transform:uppercase;padding:3px 8px;border-radius:4px;min-width:58px;text-align:center}}
 .title{{font-weight:600}} .where{{color:var(--muted);font-size:13px;margin-left:auto;word-break:break-all}}
 .param{{background:#eef1f5;border-radius:4px;padding:1px 6px;font-family:ui-monospace,monospace}}
 .body{{padding:0 16px 14px;border-top:1px solid var(--line)}} .body h4{{margin:12px 0 4px;font-size:13px;color:var(--muted)}}
 pre{{background:#10161f;color:#d7e0ea;padding:10px 12px;border-radius:6px;white-space:pre-wrap;word-break:break-word;font-size:13px;margin:0}}
 .ref{{color:var(--muted);font-size:13px}} .clean{{background:#e7f6ec;border:1px solid #b7e0c4;padding:14px;border-radius:8px}}
 footer{{color:var(--muted);font-size:12px;margin-top:26px}}
 @media(max-width:640px){{.top{{grid-template-columns:1fr}}}}
</style></head><body><div class="wrap">
<h1>Selidik scan report</h1>
<div class="sub">{e(meta['target'])}</div>
<div class="top">
 <div class="card grade"><div class="g">{s['grade']}</div><div class="s">risk score {s['risk_score']} / 100</div></div>
 <div class="card"><div class="tiles">{tiles}</div>
  <div class="meta">
   <div><b>Date</b> {e(meta['started'])}</div>
   <div><b>Duration</b> {meta['duration']}s</div>
   <div><b>Pages crawled</b> {meta['pages']}</div>
   <div><b>Parameters tested</b> {meta['parameters']}</div>
   <div><b>Requests sent</b> {meta['requests']} (limit {meta['max_requests']}, {meta['rate']}/s)</div>
   <div><b>Authorization</b> {e(meta['authorization'])}</div>
  </div></div>
</div>
<h2>Findings ({s['total']})</h2>
{body}
<footer>Checks are non-destructive: marker values only, no data taken or changed.
A clean report means these checks found nothing, not that the site has no flaws.</footer>
</div></body></html>"""
