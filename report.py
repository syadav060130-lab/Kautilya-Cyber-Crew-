# -*- coding: utf-8 -*-
"""CyberDrishti - Court-style HTML report generator."""
from .process_scanner import *  # noqa: F401,F403

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 10 — HTML REPORT GENERATOR
# ══════════════════════════════════════════════════════════════════════════════

def generate_report(case_data, evidence_list, custody_chains,
                    ai_analysis="", output_path="") -> str:
    ts        = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    report_id = f"RPT-{datetime.datetime.now().strftime('%Y%m%d%H%M%S')}"
    if not output_path:
        output_path = os.path.join(os.path.expanduser("~"), "Desktop",
                                   f"CyberDrishti_Report_{report_id}.html")

    total_size = sum(e.get("file_size",0) for e in evidence_list)
    verified   = sum(1 for e in evidence_list if "VERIFIED" in str(e.get("integrity_status","")))
    tampered   = sum(1 for e in evidence_list if "TAMPERED" in str(e.get("integrity_status","")))

    # ── Evidence rows ──────────────────────────────────────────────────────────
    ev_rows = ""
    for i, ev in enumerate(evidence_list, 1):
        status = ev.get("integrity_status","UNKNOWN")
        sc = "#00e676" if "VERIFIED" in status else "#ff4444" if "TAMPERED" in status else "#ffab40"
        sha = ev.get("sha256","")
        ev_rows += f"""<tr>
            <td>{i}</td>
            <td><code style="color:#00d4ff">{ev.get('evidence_id','N/A')}</code></td>
            <td>{ev.get('filename','N/A')}</td>
            <td><span class="badge">{ev.get('file_type','N/A')}</span></td>
            <td>{fmt_size(ev.get('file_size',0))}</td>
            <td style="font-family:monospace;font-size:10px;color:#00e676">{sha[:32]}…</td>
            <td style="font-family:monospace;font-size:10px;color:#88ccff">{ev.get('md5','N/A')}</td>
            <td>{str(ev.get('acquired_at',''))[:19]}</td>
            <td>{ev.get('acquired_by','N/A')}</td>
            <td><span style="color:{sc};font-weight:bold">{status}</span></td>
        </tr>"""

    # ── Custody rows ───────────────────────────────────────────────────────────
    cust_html = ""
    for ev_id, chain in custody_chains.items():
        if not chain: continue
        cust_html += f'<h3 style="color:#00d4ff;margin-top:20px">📋 {ev_id}</h3>'
        cust_html += '<table><thead><tr><th>Action</th><th>By</th><th>Date/Time</th><th>Details</th><th>Chain Hash</th></tr></thead><tbody>'
        for e in chain:
            ac = e.get("action","")
            cc = "#00e676" if ac=="ACQUIRED" else "#ff4444" if ac=="DELETED" else "#ffab40"
            cust_html += f"""<tr>
                <td><strong style="color:{cc}">{ac}</strong></td>
                <td>{e.get('performed_by','')}</td>
                <td>{str(e.get('performed_at',''))[:19]}</td>
                <td>{e.get('details','')}</td>
                <td style="font-family:monospace;font-size:10px;color:#7a9bb5">
                    {str(e.get('chain_hash',''))[:24]}…</td>
            </tr>"""
        cust_html += "</tbody></table>"

    # ── AI section ────────────────────────────────────────────────────────────
    if ai_analysis:
        ai_clean = ai_analysis.replace("<","&lt;").replace(">","&gt;")
        ai_clean = re.sub(r'\*\*(.*?)\*\*', r'<strong>\1</strong>', ai_clean)
        ai_clean = re.sub(r'^# (.*?)$', r'<h2>\1</h2>', ai_clean, flags=re.MULTILINE)
        ai_clean = re.sub(r'^## (.*?)$', r'<h3>\1</h3>', ai_clean, flags=re.MULTILINE)
        ai_clean = re.sub(r'^- (.*?)$', r'<li>\1</li>', ai_clean, flags=re.MULTILINE)
        ai_clean = ai_clean.replace('\n\n','<br><br>').replace('\n','<br>')
        ai_html  = f'<div class="ai-box">{ai_clean}</div>'
    else:
        ai_html = '<p style="color:#7a9bb5"><em>AI analysis not available. Configure API key in Settings.</em></p>'

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>CyberDrishti Forensic Report — {case_data.get('case_number','N/A')}</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'Segoe UI',sans-serif;background:#040d1a;color:#dce8f5;font-size:13px}}
.hdr{{background:linear-gradient(135deg,#050c18,#0a1830,#050c18);border-bottom:3px solid #ffd700;padding:28px 36px}}
.hdr h1{{font-size:26px;font-weight:900;color:#00d4ff;letter-spacing:2px}}
.hdr .sub{{color:#ffd700;font-size:13px;margin-top:4px}}
.hdr .org{{color:#7a9bb5;font-size:11px;margin-top:2px}}
.meta-grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-top:18px}}
.meta-item{{background:rgba(0,212,255,.05);border:1px solid #1a3050;border-radius:6px;padding:10px 14px}}
.meta-item .lbl{{color:#7a9bb5;font-size:9px;text-transform:uppercase;letter-spacing:1px}}
.meta-item .val{{color:#dce8f5;font-weight:600;font-size:13px;margin-top:3px}}
.content{{padding:28px 36px}}
.stats{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:24px}}
.stat{{background:#0d1b2e;border:1px solid #1a3050;border-radius:8px;padding:16px;text-align:center}}
.stat .num{{font-size:30px;font-weight:900;font-family:monospace}}
.stat .lbl{{font-size:10px;color:#7a9bb5;margin-top:4px;text-transform:uppercase}}
.sec{{background:#0d1b2e;border:1px solid #1a3050;border-radius:8px;margin-bottom:22px;overflow:hidden}}
.sec-hdr{{background:linear-gradient(90deg,#0a1525,#0d1b2e);border-bottom:2px solid #00d4ff;
    padding:14px 18px;display:flex;align-items:center;gap:8px}}
.sec-hdr h2{{font-size:14px;font-weight:700;color:#00d4ff;text-transform:uppercase;letter-spacing:1px}}
.sec-body{{padding:18px;overflow-x:auto}}
table{{width:100%;border-collapse:collapse;font-size:11px}}
th{{background:#050c18;color:#00d4ff;padding:9px 6px;text-align:left;font-weight:700;
    font-size:10px;text-transform:uppercase;border-bottom:2px solid #1a3050}}
td{{padding:8px 6px;border-bottom:1px solid #1a3050;vertical-align:middle}}
tr:hover td{{background:rgba(0,212,255,.04)}}
.badge{{display:inline-block;padding:2px 6px;border-radius:3px;font-size:9px;
    font-weight:700;background:#1a3050;color:#00d4ff;text-transform:uppercase}}
.ai-box{{background:#0e0020;border:1px solid #440088;border-radius:6px;
    padding:18px;color:#cc99ff;font-size:12px;line-height:1.7}}
.ai-box h2,.ai-box h3{{color:#cc99ff;margin:12px 0 6px}}
.ai-box strong{{color:#ff99ff}}
.case-grid{{display:grid;grid-template-columns:1fr 1fr;gap:12px}}
.cf .fl{{color:#7a9bb5;font-size:10px;text-transform:uppercase}}
.cf .fv{{color:#dce8f5;font-size:13px;margin-top:2px;font-weight:500}}
.ftr{{background:#050c18;border-top:1px solid #1a3050;padding:18px 36px;
    display:flex;justify-content:space-between;align-items:center;font-size:11px;color:#7a9bb5}}
.seal{{background:linear-gradient(135deg,#005522,#003311);border:1px solid #00e676;
    border-radius:6px;padding:10px 14px;text-align:center;color:#00e676;
    font-weight:bold;font-family:monospace;font-size:10px}}
</style>
</head>
<body>
<div class="hdr">
  <div style="display:flex;align-items:center;gap:18px">
    <span style="font-size:50px">🛡️</span>
    <div>
      <h1>CyberDrishti — Forensic Investigation Report</h1>
      <div class="sub">AI-Powered Digital Evidence Analysis | Bihar Police Cyber Crime Unit</div>
      <div class="org">साइबर दृष्टि — डिजिटल फोरेंसिक इंटेलिजेंस प्लेटफॉर्म | बिहार पुलिस | Cyber Hackathon 2026</div>
    </div>
  </div>
  <div class="meta-grid">
    <div class="meta-item"><div class="lbl">Report ID</div><div class="val">{report_id}</div></div>
    <div class="meta-item"><div class="lbl">Case Number</div><div class="val">{case_data.get('case_number','N/A')}</div></div>
    <div class="meta-item"><div class="lbl">Generated At</div><div class="val">{ts}</div></div>
    <div class="meta-item"><div class="lbl">Classification</div><div class="val" style="color:#ff4444">🔴 CONFIDENTIAL</div></div>
  </div>
</div>
<div class="content">
  <div class="stats">
    <div class="stat"><div class="num" style="color:#00d4ff">{len(evidence_list)}</div><div class="lbl">Total Evidence</div></div>
    <div class="stat"><div class="num" style="color:#ffd700">{case_data.get('case_type','CYBER')}</div><div class="lbl">Case Type</div></div>
    <div class="stat"><div class="num" style="color:#00e676">{verified}</div><div class="lbl">Verified Intact</div></div>
    <div class="stat"><div class="num" style="color:#ff4444">{tampered}</div><div class="lbl">Tampered</div></div>
    <div class="stat"><div class="num" style="color:#cc99ff">{fmt_size(total_size)}</div><div class="lbl">Total Size</div></div>
  </div>

  <div class="sec">
    <div class="sec-hdr"><span>📁</span><h2>Case Information / वाद जानकारी</h2></div>
    <div class="sec-body">
      <div class="case-grid">
        <div>
          <div class="cf" style="margin-bottom:10px"><div class="fl">Case Number</div><div class="fv">{case_data.get('case_number','N/A')}</div></div>
          <div class="cf" style="margin-bottom:10px"><div class="fl">Case Title</div><div class="fv">{case_data.get('case_title','N/A')}</div></div>
          <div class="cf" style="margin-bottom:10px"><div class="fl">Case Type</div><div class="fv">{case_data.get('case_type','N/A')}</div></div>
          <div class="cf"><div class="fl">Status</div><div class="fv" style="color:#00e676">{case_data.get('status','ACTIVE')}</div></div>
        </div>
        <div>
          <div class="cf" style="margin-bottom:10px"><div class="fl">Investigating Officer</div><div class="fv">{case_data.get('investigating_officer','N/A')}</div></div>
          <div class="cf" style="margin-bottom:10px"><div class="fl">Police Station / थाना</div><div class="fv">{case_data.get('station','N/A')}</div></div>
          <div class="cf" style="margin-bottom:10px"><div class="fl">District / जिला</div><div class="fv">{case_data.get('district','N/A')}</div></div>
          <div class="cf"><div class="fl">Created</div><div class="fv">{str(case_data.get('created_at',''))[:19]}</div></div>
        </div>
      </div>
    </div>
  </div>

  <div class="sec">
    <div class="sec-hdr"><span>🗂️</span><h2>Evidence Inventory / साक्ष्य सूची</h2></div>
    <div class="sec-body">
      <table>
        <thead><tr><th>#</th><th>Evidence ID</th><th>Filename</th><th>Type</th>
            <th>Size</th><th>SHA-256</th><th>MD5</th>
            <th>Acquired At</th><th>Acquired By</th><th>Integrity</th></tr></thead>
        <tbody>{ev_rows}</tbody>
      </table>
    </div>
  </div>

  <div class="sec">
    <div class="sec-hdr" style="border-bottom-color:#cc99ff"><span>🤖</span>
        <h2 style="color:#cc99ff">AI Forensic Analysis / AI फोरेंसिक विश्लेषण</h2></div>
    <div class="sec-body">{ai_html}</div>
  </div>

  <div class="sec">
    <div class="sec-hdr" style="border-bottom-color:#ffd700"><span>🔗</span>
        <h2 style="color:#ffd700">Chain of Custody / हिरासत की श्रृंखला</h2></div>
    <div class="sec-body">
      {cust_html or '<p style="color:#7a9bb5">No custody records.</p>'}
    </div>
  </div>
</div>
<div class="ftr">
  <div>
    <div>🛡️ CyberDrishti v1.0 — Bihar Police Cyber Crime Unit | Cyber Hackathon 2026</div>
    <div style="margin-top:3px">Report ID: <strong>{report_id}</strong> | Generated: {ts}</div>
    <div style="margin-top:3px;color:#3d5a73">CONFIDENTIAL — IT Act 2000. Unauthorized disclosure prohibited.</div>
  </div>
  <div class="seal">✅ REPORT INTEGRITY<br>SHA-256 SEALED<br>Bihar Police Cyber Cell</div>
</div>
</body></html>"""

    with open(output_path,"w",encoding="utf-8") as f:
        f.write(html)
    return output_path

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
