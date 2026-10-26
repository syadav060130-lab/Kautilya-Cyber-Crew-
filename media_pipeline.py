# -*- coding: utf-8 -*-
"""CyberDrishti - analyze_media dispatcher, cross-file analysis, media HTML report."""
from .multiformat import *  # noqa: F401,F403

def analyze_media(path: str, progress=None, out_dir: str = "") -> Dict:
    """Analyse any evidence file by its REAL content type. Never silently returns a 'clean' result when a check
    could not run: skipped checks are listed in the findings and flagged in the risk label."""
    _SKIPPED.clear()
    kind = detect_media_type(path)
    if kind in NON_MEDIA_KINDS:
        res = _non_media_result(path, kind)
    else:
        if kind == "image": res = analyze_image_advanced(path, out_dir)
        elif kind == "video": res = analyze_video_advanced(path, progress)
        elif kind == "audio":
            try: res = analyze_audio_advanced(path, progress)
            except RuntimeError as e:
                if "decode" not in str(e).lower(): raise
                _skip("Audio analysis (voice authenticity, edits, spectrum): " + str(e))
                h = compute_hashes(path)
                res = {"media_type": "audio", "path": os.path.abspath(path), "sha256": h.get("sha256", ""),
                       "metadata": {"File name": os.path.basename(path), "File size": fmt_size(os.path.getsize(path)), "SHA-256": h.get("sha256", "")},
                       "findings": [_mf("Integrity", "Review", "High", "Audio could not be decoded on this machine", str(e))],
                       "timestamps": {}, "limitations": ["No audio decoder available — only file-level checks ran."]}
                res["risk"] = forensic_risk_score(res["findings"])
        else: raise RuntimeError(f"Unsupported file type: {os.path.splitext(path)[1]}")
        mm = detect_mismatches(path)
        if mm:
            res["findings"] = mm + res["findings"]
            res["risk"] = _audio_risk(res) if res.get("media_type") == "audio" and res.get("voice_assessment") else forensic_risk_score(res["findings"])
    if _SKIPPED:
        res["skipped_checks"] = list(_SKIPPED)
        res["findings"].append(_mf("Environment", "Informational", "High",
            f"⚠ Incomplete analysis — {len(_SKIPPED)} check(s) could not run on this machine",
            " • ".join(_SKIPPED) + ". Results below are valid for the checks that ran, but absence of a finding does NOT mean the file is clean."))
        res["risk"] = dict(res["risk"]); res["risk"]["label"] = res["risk"]["label"] + " (INCOMPLETE ANALYSIS)"
    res["analyzed_at"] = datetime.datetime.now().isoformat(sep=" ", timespec="seconds")
    res["tool"] = f"{APP_NAME} v{VERSION}"
    return res


def _norm_rows(v):
    v = v - v.mean(axis=1, keepdims=True)
    return v / (np.linalg.norm(v, axis=1, keepdims=True) + 1e-9)


def cross_file_analysis(results: List[Dict]) -> List[Dict]:
    """Relationships BETWEEN evidence files: exact duplicates, shared footage (clips / filtered copies),
    shared audio passages, common export pipeline, creation-time sequence."""
    out = []
    names = {id(r): os.path.basename(r["path"]) for r in results}
    # 1. exact duplicates
    by_hash = {}
    for r in results:
        if r.get("sha256") and r["media_type"] in ("image", "audio", "video", "document"): by_hash.setdefault(r["sha256"], []).append(names[id(r)])
    for h, fl in by_hash.items():
        if len(fl) > 1:
            out.append(_mf("Cross-file", "High", "High", "Exact duplicate files",
                           f"{', '.join(fl)} are byte-for-byte identical (SHA-256 {h[:16]}…)."))
    # 2. shared footage between videos (survives clipping, colour/brightness grading)
    vids = [r for r in results if r.get("media_type") == "video" and r.get("_fp") and len(r["_fp"]["v"])]
    shared_any = False
    for i in range(len(vids)):
        for j in range(i + 1, len(vids)):
            A, B = vids[i], vids[j]
            if len(A["_fp"]["v"]) > len(B["_fp"]["v"]): A, B = B, A          # A = shorter
            a = _norm_rows(A["_fp"]["v"]); b = _norm_rows(B["_fp"]["v"])
            if len(a) < 3: continue
            C = a @ b.T
            best = C.argmax(axis=1); bc = C.max(axis=1)
            ok = bc >= 0.93
            if ok.sum() >= max(3, 0.3 * len(a)):
                offs = np.array([B["_fp"]["t"][best[k]] - A["_fp"]["t"][k] for k in range(len(a)) if ok[k]])
                if np.std(offs) < 2.0:
                    shared_any = True
                    ta = [A["_fp"]["t"][k] for k in range(len(a)) if ok[k]]; tb = [B["_fp"]["t"][best[k]] for k in range(len(a)) if ok[k]]
                    out.append(_mf("Cross-file", "High", "Moderate", "Shared footage between two videos",
                        f"{names[id(A)]} (t={min(ta):.1f}–{max(ta):.1f}s) matches {names[id(B)]} (t={min(tb):.1f}–{max(tb):.1f}s): "
                        f"{int(ok.sum())} of {len(a)} sampled frames agree (≥0.93 correlation). One file is a clip of, or was "
                        "derived from, the same recording as the other."))
    if len(vids) > 1 and not shared_any:
        out.append(_mf("Cross-file", "Informational", "Moderate", "No shared footage between the videos",
            f"None of the {len(vids)} videos contains frames matching another (sampled at 1 frame/s; colour/brightness-"
            "invariant comparison). They appear to come from different recordings."))
    # 3. shared audio passages
    auds = [r for r in results if r.get("media_type") == "audio" and r.get("_fp") and len(r["_fp"]["v"]) >= 40]
    shared_a = False
    W = 30
    for i in range(len(auds)):
        for j in range(i + 1, len(auds)):
            A, B = auds[i]["_fp"]["v"], auds[j]["_fp"]["v"]
            wa = np.stack([A[k:k+W].flatten() for k in range(0, len(A) - W, 3)]); wb = np.stack([B[k:k+W].flatten() for k in range(0, len(B) - W, 3)])
            va_ = wa.std(axis=1) > 0.4; vb_ = wb.std(axis=1) > 0.4
            if not va_.any() or not vb_.any(): continue
            C = _norm_rows(wa[va_]) @ _norm_rows(wb[vb_]).T
            if C.max() >= 0.985:
                shared_a = True
                ia, ib = np.unravel_index(C.argmax(), C.shape)
                ta = np.where(va_)[0][ia] * 3 * 0.1; tb = np.where(vb_)[0][ib] * 3 * 0.1
                out.append(_mf("Cross-file", "High", "Moderate", "Shared audio passage between two recordings",
                    f"{names[id(auds[i])]} @≈{ta:.1f}s and {names[id(auds[j])]} @≈{tb:.1f}s contain a near-identical 3-second "
                    f"spectrogram pattern (correlation {C.max():.3f}). Natural speech never repeats itself that closely."))
    if len(auds) > 1 and not shared_a:
        out.append(_mf("Cross-file", "Informational", "Moderate", "No shared audio passages between recordings",
            f"No 3-second passage of any of the {len(auds)} audio files matches another file."))
    # 4. common export pipeline / provenance groups
    def group(kind, keyfn, label):
        g = {}
        for r in results:
            if r.get("media_type") == kind:
                g.setdefault(keyfn(r["metadata"]), []).append(r)
        for k, rs in g.items():
            if len(rs) >= 2 and k is not None:
                out.append(_mf("Cross-file", "Informational", "Moderate", f"{len(rs)} {label} share one encoding pipeline",
                    f"{', '.join(names[id(r)] for r in rs)} have identical technical fingerprints ({k}). Files produced by "
                    "the same tool/service batch look alike" + ("; none is a native DVR/camera export." if kind == "video" else
                    " (for voice clips: typical of one TTS service / batch job).")))
    group("video", lambda m: (f"{m.get('Video codec')}, {m.get('Resolution')}, {m.get('Frame rate')} fps, encoder {m.get('Encoder')}, "
                              f"{m.get('Export signature', 'no export signature')}") if m.get("Export signature") else None, "videos")
    group("audio", lambda m: f"{m.get('Codec')}, {m.get('Channels (source)')} ch, {m.get('Bit rate (kb/s)')} kb/s, "
                             f"{m.get('Sample rate (Hz)')} Hz, encoder {m.get('Encoder tag', 'n/a')}", "audio files")
    # 5. creation-time sequence
    seq = []
    for r in results:
        ts = r.get("timestamps") or {}
        for key in ("Container creation", "DateTimeOriginal", "Document created"):
            v = ts.get(key)
            if v and v != "n/a":
                d = _parse_exif_dt(str(v).replace("T", " ").replace("Z", "")[:19])
                if d: seq.append((d, names[id(r)], key)); break
    if len(seq) >= 2:
        seq.sort()
        out.append(_mf("Cross-file", "Informational", "High", "Creation-time sequence (all evidence types)",
            " → ".join(f"{n} ({d:%Y-%m-%d %H:%M})" for d, n, _ in seq) +
            ". Compare with the claimed order of events: a file described as the original should not have been created "
            "after copies derived from it."))
    return out


def media_report_html(results: List[Dict], case_label: str = "", examiner: str = "", cross=None) -> str:
    """Self-contained forensic findings report (HTML) with scores, evidence and limitations."""
    esc = html.escape
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sev_col = {"Critical": "#ff1744", "High": "#ff5252", "Review": "#ffab40",
               "Informational": "#4fc3f7", "Not determined": "#9e9e9e"}
    parts = [f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>CyberDrishti Media Forensic Report</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;background:#f4f6fa;color:#1c2733;margin:0}}
.wrap{{max-width:1100px;margin:auto;padding:24px}}h1{{margin:0;color:#0b3d6e}}h2{{color:#0b3d6e;border-bottom:2px solid #0b3d6e;padding-bottom:4px}}
.card{{background:#fff;border:1px solid #d0d7e2;border-radius:8px;padding:16px;margin:16px 0;box-shadow:0 1px 3px rgba(0,0,0,.06)}}
table{{border-collapse:collapse;width:100%;font-size:13px}}td,th{{border:1px solid #dde3ec;padding:6px 8px;text-align:left;vertical-align:top}}th{{background:#eaf0f8}}
.badge{{display:inline-block;padding:2px 8px;border-radius:10px;color:#fff;font-size:12px;font-weight:600}}
.score{{font-size:36px;font-weight:800}}.bar{{background:#e3e9f1;border-radius:6px;height:12px;overflow:hidden}}.bar>div{{height:100%}}
code{{background:#eef2f7;padding:1px 4px;border-radius:3px;font-size:12px;word-break:break-all}}
.warn{{background:#fff8e1;border-left:4px solid #ffab40;padding:10px;font-size:13px}}img{{max-width:100%;border:1px solid #ccd}}
</style></head><body><div class="wrap">
<h1>🛡️ CyberDrishti — Digital Media Forensic Report</h1>
<div>{esc(ORG_NAME)} • Generated {now}{(' • Case: ' + esc(case_label)) if case_label else ''}{(' • Examiner: ' + esc(examiner)) if examiner else ''}</div>
<div class="card" style="font-size:12px"><b>Analysis engines:</b> {esc(environment_summary())}</div>
<div class="warn card"><b>Important:</b> automated findings are <i>indicators</i> with stated confidence levels, not
proof of manipulation or of authenticity. They must be reviewed and corroborated by a qualified forensic examiner
before use in judicial proceedings.</div>"""]
    # summary
    parts.append("<h2>Summary</h2><div class='card'><table><tr><th>File</th><th>Type</th><th>SHA-256</th><th>Risk score</th><th>Assessment</th><th>Findings ≥ Review</th></tr>")
    for r in results:
        k = r["risk"]; col = "#d32f2f" if k["score"] >= 60 else "#f57c00" if k["score"] >= 30 else "#388e3c"
        n_f = sum(1 for f in r["findings"] if SEV_ORDER.get(f["severity"], 0) >= 2)
        parts.append(f"<tr><td>{esc(os.path.basename(r['path']))}</td><td>{r['media_type']}</td>"
                     f"<td><code>{esc(r.get('sha256',''))}</code></td><td><b style='color:{col}'>{k['score']}/100</b></td>"
                     f"<td>{k['label']}</td><td>{n_f}</td></tr>")
    parts.append("</table></div>")
    if cross is None: cross = cross_file_analysis(results) if len(results) > 1 else []
    if cross:
        parts.append("<h2>Cross-file analysis</h2><div class='card'><table><tr><th>Severity</th><th>Confidence</th><th>Finding</th><th>Evidence</th></tr>")
        for f in cross:
            c = sev_col.get(f["severity"], "#777")
            parts.append(f"<tr><td><span class='badge' style='background:{c}'>{esc(f['severity'])}</span></td><td>{esc(f['confidence'])}</td>"
                         f"<td><b>{esc(f['finding'])}</b></td><td>{esc(f['evidence'])}</td></tr>")
        parts.append("</table></div>")
    corr = correlate_timestamps(results)
    if corr and len(results) > 1:
        parts.append("<h2>Cross-artifact timeline</h2><div class='card'><table><tr><th>From</th><th>To</th><th>Gap</th></tr>")
        for c in corr: parts.append(f"<tr><td>{esc(c['from'])}</td><td>{esc(c['to'])}</td><td>{c['gap_s']/60:.1f} min</td></tr>")
        parts.append("</table></div>")
    for r in results:
        k = r["risk"]; col = "#d32f2f" if k["score"] >= 60 else "#f57c00" if k["score"] >= 30 else "#388e3c"
        parts.append(f"<h2>{esc(os.path.basename(r['path']))} <small>({r['media_type']})</small></h2><div class='card'>")
        parts.append(f"<div class='score' style='color:{col}'>{k['score']}/100 <small style='font-size:16px'>{k['label']}</small></div>"
                     f"<div class='bar'><div style='width:{k['score']}%;background:{col}'></div></div>")
        parts.append(f"<p>SHA-256: <code>{esc(r.get('sha256',''))}</code> • analysed {esc(r.get('analyzed_at',''))}</p>")
        parts.append("<h3>Findings</h3><table><tr><th>Severity</th><th>Confidence</th><th>Category</th><th>Finding</th><th>Supporting evidence</th></tr>")
        for f in sorted(r["findings"], key=lambda f: -SEV_ORDER.get(f["severity"], 0)):
            c = sev_col.get(f["severity"], "#777")
            parts.append(f"<tr><td><span class='badge' style='background:{c}'>{esc(f['severity'])}</span></td><td>{esc(f['confidence'])}</td>"
                         f"<td>{esc(f['category'])}</td><td><b>{esc(f['finding'])}</b></td><td>{esc(f['evidence'])}</td></tr>")
        parts.append("</table>")
        if r.get("suspicious_segments"):
            parts.append("<h3>Suspicious audio segments</h3><table><tr><th>Start (s)</th><th>End (s)</th><th>Score</th><th>Reason</th></tr>")
            for s in r["suspicious_segments"]: parts.append(f"<tr><td>{s['start']}</td><td>{s['end']}</td><td>{s['score']}</td><td>{esc(s['reason'])}</td></tr>")
            parts.append("</table>")
        if r.get("voice_assessment"):
            va_ = r["voice_assessment"]
            parts.append(f"<h3>Voice assessment (heuristic): <b>{esc(va_['verdict'])}</b> — synthetic likelihood {va_['likelihood']:.2f}</h3>")
        if r.get("clock_jumps"):
            parts.append("<h3>Burned-in clock jumps</h3><table><tr><th>Video time</th><th>Clock before</th><th>Clock after</th><th>Jump</th></tr>")
            for j in r["clock_jumps"]:
                parts.append(f"<tr><td>{j['video_t_before']}–{j['video_t_after']} s</td><td>{esc(j['clock_before'])}</td><td>{esc(j['clock_after'])}</td><td>{j['delta_s']:+.0f} s</td></tr>")
            parts.append("</table>")
        if r.get("ai_voice_indicators"):
            parts.append("<h3>Synthetic-voice indicators (weak)</h3><table><tr><th>Indicator</th><th>Value</th><th>Flagged</th><th>Note</th></tr>")
            for i in r["ai_voice_indicators"]:
                parts.append(f"<tr><td>{esc(i['indicator'])}</td><td>{esc(i['value'])}</td><td>{'⚠️' if i['flagged'] else '—'}</td><td>{esc(i['note'])}</td></tr>")
            parts.append("</table>")
        if r.get("timeline_events"):
            parts.append("<h3>Event timeline</h3><table><tr><th>Time (s)</th><th>Event</th><th>Severity</th></tr>")
            for e in r["timeline_events"][:80]: parts.append(f"<tr><td>{e['t']:.1f}</td><td>{esc(e['type'])}</td><td>{esc(e['severity'])}</td></tr>")
            parts.append("</table>")
        if r.get("voice_windows"):
            parts.append("<h3>Voice provenance by window</h3><table><tr><th>Start</th><th>End</th><th>Label</th><th>Pause floor (dB)</th><th>Contrast (dB)</th></tr>")
            for w_ in r["voice_windows"]: parts.append(f"<tr><td>{w_['start']}</td><td>{w_['end']}</td><td>{esc(w_['label'])}</td><td>{w_['floor_db']}</td><td>{w_['contrast_db']}</td></tr>")
            parts.append("</table>")
        if r.get("gaps"):
            parts.append("<h3>Timeline gaps (missing frames)</h3><table><tr><th>Before frame</th><th>At (s)</th><th>Gap ms</th><th>≈ missing frames</th></tr>")
            for g in r["gaps"][:60]: parts.append(f"<tr><td>{g['before_frame']}</td><td>{g['at_time_s']}</td><td>{g['gap_ms']}</td><td>{g['estimated_missing_frames']}</td></tr>")
            parts.append("</table>")
        if r.get("heatmap") and os.path.exists(r["heatmap"]):
            import base64
            with open(r["heatmap"], "rb") as fh: b64 = base64.b64encode(fh.read()).decode()
            parts.append(f"<h3>ELA heat-map (white boxes = outlier tiles)</h3><img src='data:image/png;base64,{b64}'>")
        if r.get("standard_metadata"):
            parts.append("<h3>Standard metadata record</h3><table>")
            for kx, vx in r["standard_metadata"].items():
                parts.append(f"<tr><th style='width:240px'>{esc(kx)}</th><td>{esc(str(vx)) or '—'}</td></tr>")
            parts.append("</table>")
        parts.append("<h3>Metadata</h3><table>")
        for kx, vx in r["metadata"].items(): parts.append(f"<tr><th style='width:240px'>{esc(str(kx))}</th><td>{esc(str(vx))}</td></tr>")
        parts.append("</table>")
        if r.get("compression"):
            parts.append("<h3>JPEG compression analysis</h3><table>")
            for kx, vx in r["compression"].items(): parts.append(f"<tr><th style='width:240px'>{esc(str(kx))}</th><td>{esc(str(vx))}</td></tr>")
            parts.append("</table>")
        parts.append("<h3>Limitations</h3><ul>" + "".join(f"<li>{esc(l)}</li>" for l in r.get("limitations", [])) + "</ul></div>")
    parts.append("<p style='color:#667;font-size:12px'>Generated by CyberDrishti. All hashes computed with SHA-256 at analysis time.</p></div></body></html>")
    return "".join(parts)

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
