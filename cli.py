# -*- coding: utf-8 -*-
"""CyberDrishti - Command-line batch mode."""
from .main_window import *  # noqa: F401,F403

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 13B — COMMAND-LINE MODE (batch analysis without the GUI)
#   python main.py --cli  FILE [FILE ...] [--html R.html] [--json R.json] [--csv M.csv]
#   python main.py --mismatch FILE [FILE ...]
# ══════════════════════════════════════════════════════════════════════════════
def cli_main(argv: List[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="cyberdrishti", description=f"{APP_NAME} v{VERSION} — batch media forensics")
    ap.add_argument("files", nargs="+", help="evidence files or folders")
    ap.add_argument("--cli", action="store_true", help="run full analysis (image/audio/video/document)")
    ap.add_argument("--mismatch", action="store_true", help="only run mismatch detection (extension/content/codec/payload)")
    ap.add_argument("--html", help="write HTML report"); ap.add_argument("--json", help="write JSON findings")
    ap.add_argument("--csv", help="write standard image-metadata CSV"); ap.add_argument("--out-dir", default="", help="folder for heat-maps")
    a = ap.parse_args(argv)
    paths = []
    for p in a.files:
        if os.path.isdir(p): paths += [os.path.join(p, f) for f in sorted(os.listdir(p)) if os.path.isfile(os.path.join(p, f))]
        elif os.path.isfile(p): paths.append(p)
        else: print(f"[skip] not found: {p}")
    if a.mismatch:
        n = 0
        for p in paths:
            kind, label = sniff_file_type(p)
            mm = detect_mismatches(p)
            print(f"\n{os.path.basename(p)}  ->  actual: {label}")
            if not mm: print("   no mismatch detected")
            for f in mm: print(f"   [{f['severity']}/{f['confidence']}] {f['finding']} — {f['evidence']}")
            n += len(mm)
        print(f"\n{len(paths)} file(s) checked, {n} mismatch finding(s).")
        return 0
    results = []
    for p in paths:
        try:
            r = analyze_media(p, out_dir=a.out_dir)
        except Exception as e:
            print(f"[error] {os.path.basename(p)}: {e}"); continue
        results.append(r)
        extra = ""
        if r.get("voice_assessment"): extra = f" | voice: {r['voice_assessment']['verdict']} ({r['voice_assessment']['likelihood']})"
        print(f"{os.path.basename(p):<34} {r['media_type']:<9} risk {r['risk']['score']:>3}/100  {r['risk']['label']}{extra}")
        for f in sorted(r["findings"], key=lambda f: -SEV_ORDER.get(f["severity"], 0)):
            if SEV_ORDER.get(f["severity"], 0) >= 2: print(f"      [{f['severity']}/{f['confidence']}] {f['finding']}")
    cross = cross_file_analysis(results) if len(results) > 1 else []
    for c in cross: print(f"  [cross-file {c['severity']}] {c['finding']}: {c['evidence'][:160]}")
    if a.html:
        with open(a.html, "w", encoding="utf-8") as f: f.write(media_report_html(results, "", cross=cross))
        print("HTML report:", a.html)
    if a.json:
        slim = [{k: v for k, v in r.items() if k not in ("envelope", "series", "_fp")} for r in results]
        slim.append({"cross_file_analysis": cross})
        with open(a.json, "w", encoding="utf-8") as f: json.dump(slim, f, indent=2, default=str, ensure_ascii=False)
        print("JSON findings:", a.json)
    if a.csv:
        standard_metadata_csv([r for r in results if r.get("standard_metadata")], a.csv); print("Metadata CSV:", a.csv)
    return 0

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
