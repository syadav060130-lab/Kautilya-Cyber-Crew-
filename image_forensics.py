# -*- coding: utf-8 -*-
"""CyberDrishti - Image metadata, JPEG compression, ELA, noise, copy-move, advanced image analysis."""
from .basic_media import *  # noqa: F401,F403

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 6B — ADVANCED MEDIA FORENSIC ENGINES
#   Image splicing • Metadata • JPEG recompression • ELA • CCTV frame integrity
#   Timestamp anomalies • Audio / voice tampering • Confidence scoring
# ══════════════════════════════════════════════════════════════════════════════
# All results are TRIAGE INDICATORS with confidence levels — not proof of
# manipulation. Findings must be corroborated by a qualified examiner.

SEV_ORDER = {"Critical": 4, "High": 3, "Review": 2, "Informational": 1, "Not determined": 0}
CONF_SCORE = {"High": 0.85, "Moderate": 0.6, "Low": 0.3, "None": 0.0}


def _mf(category, severity, confidence, title, evidence, region=None, time_range=None):
    """Extended finding record (superset of _media_finding)."""
    f = _media_finding(category, severity, confidence, title, evidence)
    if region: f["region"] = region
    if time_range: f["time_range"] = time_range
    return f


def forensic_risk_score(findings: List[Dict]) -> Dict:
    """Combine findings into an overall suspicion score (0-100) with a label.
    Heuristic aggregation: weighted by severity x confidence, saturating."""
    w = {"Critical": 40, "High": 22, "Review": 9, "Informational": 0, "Not determined": 0}
    total = sum(w.get(f["severity"], 0) * CONF_SCORE.get(f["confidence"], 0.3) for f in findings)
    score = int(round(100 * (1 - math.exp(-total / 45.0))))
    label = ("HIGH SUSPICION" if score >= 60 else "MODERATE SUSPICION" if score >= 30
             else "LOW SUSPICION" if score >= 10 else "NO AUTOMATED INDICATORS")
    return {"score": score, "label": label}


def _parse_exif_dt(s):
    for fmt in ("%Y:%m:%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try: return datetime.datetime.strptime(str(s).strip()[:19], fmt)
        except ValueError: continue
    return None


def _gps_to_decimal(gps: Dict):
    try:
        def conv(v):
            d, m, s = [float(x) for x in v]
            return d + m / 60.0 + s / 3600.0
        lat = conv(gps["GPSLatitude"]); lon = conv(gps["GPSLongitude"])
        if str(gps.get("GPSLatitudeRef", "N")).upper().startswith("S"): lat = -lat
        if str(gps.get("GPSLongitudeRef", "E")).upper().startswith("W"): lon = -lon
        return lat, lon
    except Exception:
        return None


# ── Image: metadata ───────────────────────────────────────────────────────────
EDITING_SOFTWARE = ("photoshop", "gimp", "lightroom", "paint.net", "pixlr", "snapseed",
                    "canva", "affinity", "corel", "picsart", "facetune", "stable diffusion",
                    "midjourney", "dall-e", "firefly", "adobe", "photoscape")

def image_metadata_forensics(path: str) -> Tuple[Dict, List[Dict]]:
    meta, findings = {}, []
    stat = os.stat(path)
    with Image.open(path) as im:
        meta.update({"Format": str(im.format), "Dimensions": f"{im.width} x {im.height}",
                     "Mode": im.mode})
        exif = im.getexif()
        info = dict(im.info or {})
        raw = {}
        gps = {}
        for tid, val in exif.items():
            name = TAGS.get(tid, str(tid))
            if name == "GPSInfo":
                try: gd = exif.get_ifd(tid)
                except Exception: gd = {}
                for gid, gv in gd.items(): gps[GPSTAGS.get(gid, str(gid))] = gv
                continue
            if isinstance(val, bytes): val = val.decode("utf-8", "replace").strip("\x00")
            if isinstance(val, (str, int, float)): raw[name] = str(val)[:300]
        try:  # Exif sub-IFD (DateTimeOriginal etc. live here)
            for tid, val in exif.get_ifd(0x8769).items():
                name = TAGS.get(tid, str(tid))
                if isinstance(val, bytes): val = val.decode("utf-8", "replace").strip("\x00")
                if isinstance(val, (str, int, float)): raw.setdefault(name, str(val)[:300])
        except Exception: pass
        # PNG tEXt/iTXt chunks and XMP carry metadata for non-EXIF files (many evidence-export tools write these)
        text_meta = {}
        try:
            for k, v in (getattr(im, "text", None) or {}).items():
                if isinstance(v, (str, int, float)): text_meta[str(k)] = str(v)[:300]
        except Exception: pass
        try:
            xmp = im.getxmp() if hasattr(im, "getxmp") else {}
            if xmp:
                meta["XMP present"] = "yes"
        except Exception: pass
        ALIAS = {"CreateDate": "DateTimeDigitized", "ModifyDate": "DateTime", "Description": "ImageDescription"}
        for k, v in text_meta.items():
            raw.setdefault(k, v)                       # keep original key (e.g. CreateDate)
            if k in ALIAS: raw.setdefault(ALIAS[k], v) # and the EXIF-style alias used by the checks below
        text_gps_ll = None
        if text_meta.get("GPSLatitude") and text_meta.get("GPSLongitude"):
            def _dec(sv):
                m = re.match(r"\s*(-?\d+(?:\.\d+)?)\s*°?\s*([NSEWnsew])?", str(sv))
                if not m: return None
                x = float(m.group(1)); ref = (m.group(2) or "").upper()
                return -x if ref in ("S", "W") else x
            la, lo = _dec(text_meta["GPSLatitude"]), _dec(text_meta["GPSLongitude"])
            if la is not None and lo is not None: text_gps_ll = (la, lo)
        meta["Metadata source"] = ("EXIF" if (exif and len(exif)) else "") + \
            (" + " if (exif and len(exif) and text_meta) else "") + ("PNG text chunks" if text_meta else "")
        if not meta["Metadata source"]: meta["Metadata source"] = "none"
        if text_meta and not (exif and len(exif)):
            findings.append(_mf("Metadata", "Informational", "High", "Metadata stored as PNG text chunks (not EXIF)",
                "Fields such as capture time, GPS, make and software are plain-text PNG chunks. Unlike camera EXIF "
                "they are not written by a capture device, can be edited with any tool, and carry no integrity protection — "
                "treat them as claims to be corroborated, not as device-recorded facts."))
        meta.update(raw)
        for k, v in gps.items(): meta[f"GPS {k}"] = str(v)

        make, model, soft = raw.get("Make", ""), raw.get("Model", ""), raw.get("Software", "")
        if make or model: meta["Device"] = f"{make} {model}".strip()

        # No EXIF
        if not raw and not gps:
            findings.append(_mf("Metadata", "Informational", "High", "No EXIF metadata present",
                "No readable EXIF. Stripped by messaging apps/social media is common; "
                "also consistent with screenshots, renders, or deliberate scrubbing."))
        # Editing software
        if soft and any(t in soft.lower() for t in EDITING_SOFTWARE):
            findings.append(_mf("Metadata", "High", "Moderate", "Editing software recorded in metadata",
                f"Software tag = {soft!r}. The file was saved/processed by image-editing software."))
        # AI-generator markers in info chunks (PNG text etc.)
        blob = " ".join(f"{k}={str(v)[:400]}" for k, v in info.items() if isinstance(v, (str, bytes))).lower()
        for tag in ("stable diffusion", "midjourney", "dall-e", "comfyui", "automatic1111",
                    "novelai", "firefly", "c2pa", "jumbf", "parameters"):
            if tag in blob:
                findings.append(_mf("AI-generated", "High", "Moderate",
                    "Generator / provenance marker in file metadata",
                    f"Marker '{tag}' found in image text/info chunks."))
                break
        # Device consistency: model string should belong to the stated manufacturer
        if make and model:
            fam = {"iphone": "apple", "ipad": "apple", "galaxy": "samsung", "sm-": "samsung", "pixel": "google",
                   "redmi": "xiaomi", "mi ": "xiaomi", "oneplus": "oneplus", "eos": "canon", "powershot": "canon",
                   "nikon": "nikon", "dsc-": "sony", "ilce": "sony", "xperia": "sony", "hero": "gopro"}
            ml, kl = model.lower(), make.lower()
            for key, brand in fam.items():
                if key in ml and brand not in kl:
                    findings.append(_mf("Device", "High", "Moderate", "Camera make and model are inconsistent",
                        f"Make={make!r} but Model={model!r} belongs to {brand.title()} — typical of hand-edited EXIF."))
                    break
        # Thumbnail vs main image mismatch is a classic edit indicator
        try:
            data = open(path, "rb").read()
            if data[:2] == b"\xff\xd8":
                n_soi = data.count(b"\xff\xd8\xff")
                if n_soi > 1:
                    # embedded thumbnail → compare aspect ratio
                    s = data.find(b"\xff\xd8\xff", 3)
                    try:
                        with Image.open(io.BytesIO(data[s:])) as th:
                            if th.height and im.height:
                                ar_t, ar_m = th.width / th.height, im.width / im.height
                                if abs(ar_t - ar_m) / ar_m > 0.04 and th.width < im.width:
                                    findings.append(_mf("Metadata", "High", "Moderate",
                                        "Embedded EXIF thumbnail does not match main image",
                                        f"Thumbnail aspect {ar_t:.3f} vs image {ar_m:.3f}. "
                                        "Crops/edits that did not regenerate the thumbnail show this."))
                    except Exception: pass
                # trailing data after EOI
                eoi = data.rfind(b"\xff\xd9")
                if eoi != -1 and len(data) - (eoi + 2) > 16 and n_soi <= 2:
                    findings.append(_mf("Metadata", "Review", "Low", "Data appended after JPEG end marker",
                        f"{len(data) - eoi - 2} trailing bytes — may be hidden payload or editor residue."))
        except Exception: pass

        # Dimension vs EXIF pixel dimensions
        try:
            ew, eh = int(raw.get("ExifImageWidth", 0)), int(raw.get("ExifImageHeight", 0))
            if ew and eh and (ew, eh) != (im.width, im.height) and (eh, ew) != (im.width, im.height):
                findings.append(_mf("Metadata", "High", "Moderate", "Pixel dimensions differ from EXIF record",
                    f"EXIF says {ew}x{eh}; actual image is {im.width}x{im.height} — resized or cropped after capture."))
        except Exception: pass

    # Timestamps
    stamps = {}
    for k in ("DateTimeOriginal", "DateTimeDigitized", "DateTime"):
        if k in raw:
            d = _parse_exif_dt(raw[k])
            if d is None:
                findings.append(_mf("Timestamp", "Review", "Low", f"Unparseable {k}", f"Value {raw[k]!r}."))
            else: stamps[k] = d
    fs_m = datetime.datetime.fromtimestamp(stat.st_mtime)
    meta["Filesystem modified"] = fs_m.isoformat(sep=" ", timespec="seconds")
    now = datetime.datetime.now()
    for k, d in stamps.items():
        if d > now + datetime.timedelta(minutes=5):
            findings.append(_mf("Timestamp", "High", "High", f"{k} is in the future",
                f"{d} is later than the current system time."))
        if d.year < 1999:
            findings.append(_mf("Timestamp", "Review", "Moderate", f"{k} implausibly old", f"{d}"))
    if "DateTimeOriginal" in stamps and "DateTime" in stamps:
        dt = (stamps["DateTime"] - stamps["DateTimeOriginal"]).total_seconds()
        if dt > 60:
            findings.append(_mf("Timestamp", "High", "Moderate",
                "File modified long after original capture (EXIF)",
                f"ModifyDate is {dt/3600:.1f} h after DateTimeOriginal — consistent with later saving, export or editing. "
                "Check the Software field and the chain of custody for an authorised export step."))
        elif dt < -60:
            findings.append(_mf("Timestamp", "High", "Moderate", "Modification time precedes capture time",
                f"DateTime is {abs(dt):.0f}s BEFORE DateTimeOriginal — logically impossible without tampering or clock error."))
    if "DateTimeOriginal" in stamps and "DateTimeDigitized" in stamps:
        dd = (stamps["DateTimeDigitized"] - stamps["DateTimeOriginal"]).total_seconds()
        if dd < -60:
            findings.append(_mf("Timestamp", "Review", "Moderate", "CreateDate precedes DateTimeOriginal",
                f"CreateDate is {abs(dd):.0f}s before DateTimeOriginal; digitisation normally occurs at or after capture."))
        elif dd > 6 * 3600:
            findings.append(_mf("Timestamp", "Review", "Low", "CreateDate long after DateTimeOriginal",
                f"CreateDate is {dd/3600:.1f} h after DateTimeOriginal."))
    if "DateTimeOriginal" in stamps:
        diff = (fs_m - stamps["DateTimeOriginal"]).total_seconds()
        if diff < -86400:
            findings.append(_mf("Timestamp", "Review", "Low", "Filesystem time precedes capture time",
                "File's modification time is earlier than the embedded capture time (clock error or copied timestamps)."))
    # Sub-second / offset consistency
    off = raw.get("OffsetTimeOriginal") or raw.get("OffsetTime")
    if off: meta["Timezone offset"] = off
    # GPS
    if gps or text_gps_ll:
        ll = _gps_to_decimal(gps) if gps else text_gps_ll
        if ll:
            lat, lon = ll
            meta["GPS decimal"] = f"{lat:.6f}, {lon:.6f}"
            meta["GPS map"] = f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}"
            if not (-90 <= lat <= 90 and -180 <= lon <= 180) or (abs(lat) < 1e-6 and abs(lon) < 1e-6):
                findings.append(_mf("GPS", "High", "Moderate", "Invalid / null-island GPS coordinates",
                    f"{lat}, {lon}"))
        if gps and "GPSDateStamp" in gps and "GPSTimeStamp" in gps and stamps.get("DateTimeOriginal"):
            try:
                h, m, s = [float(x) for x in gps["GPSTimeStamp"]]
                gd = datetime.datetime.strptime(str(gps["GPSDateStamp"]), "%Y:%m:%d") + \
                     datetime.timedelta(hours=h, minutes=m, seconds=s)
                delta = abs((gd - stamps["DateTimeOriginal"]).total_seconds())
                # allow up to ±14h timezone offset
                if delta > 14 * 3600 + 300:
                    findings.append(_mf("GPS", "High", "Moderate", "GPS time inconsistent with capture time",
                        f"GPS UTC {gd} vs DateTimeOriginal {stamps['DateTimeOriginal']} differ by {delta/3600:.1f} h "
                        "(more than any timezone offset)."))
            except Exception: pass
    return meta, findings, stamps, raw, (gps if gps else None), text_gps_ll


# ── Image: JPEG compression structure ────────────────────────────────────────
def jpeg_compression_forensics(path: str) -> Tuple[Dict, List[Dict]]:
    """Quantisation table analysis, double-JPEG detection (DCT histogram periodicity),
    and 8x8 blocking-grid misalignment mapping."""
    findings, info = [], {}
    with Image.open(path) as im:
        if str(im.format).upper() != "JPEG":
            return {"JPEG": "not a JPEG"}, [_mf("Compression", "Informational", "High",
                "JPEG recompression analysis not applicable", f"File format is {im.format}.")]
        q = getattr(im, "quantization", None) or {}
        if q:
            tbl = list(q.get(0, []))
            if tbl:
                avg = sum(tbl) / len(tbl)
                # estimate quality (libjpeg luminance scaling)
                base = [16,11,10,16,24,40,51,61,12,12,14,19,26,58,60,55,14,13,16,24,40,57,69,56,
                        14,17,22,29,51,87,80,62,18,22,37,56,68,109,103,77,24,35,55,64,81,104,113,92,
                        49,64,78,87,103,121,120,101,72,92,95,98,112,100,103,99]
                if len(tbl) == 64:
                    # PIL returns zigzag order tables; compare scale on mean
                    scale = avg / (sum(base) / 64.0)
                    est_q = int(round(100 - scale * 50)) if scale <= 1 else int(round(5000 / (scale * 100)))
                    est_q = max(1, min(100, est_q))
                    info["Estimated JPEG quality"] = est_q
                info["Quantization tables"] = len(q)
                info["Luma table mean"] = round(avg, 2)
        info["Progressive"] = bool(im.info.get("progressive") or im.info.get("progression"))
        sub = None
        try:
            from PIL import JpegImagePlugin
            sub = JpegImagePlugin.get_sampling(im)
            info["Chroma subsampling"] = {0:"4:4:4",1:"4:2:2",2:"4:2:0"}.get(sub, str(sub))
        except Exception: pass
        soft = (im.getexif().get(305) or "")
        if q and len(q) >= 1 and not soft:
            # Photoshop-style tables often have unusual libjpeg-nonstandard values
            tbl = list(q.get(0, []))
            if tbl and min(tbl) == 1 and max(tbl) <= 12 and len(tbl) == 64:
                findings.append(_mf("Compression", "Informational", "Low",
                    "Very high-quality quantization table",
                    "Near-lossless table (quality ≥ ~95) — typical of editors' 'maximum' export or "
                    "re-save of an already decoded image."))
        gray = np.asarray(im.convert("L"), dtype=np.float32) if HAS_NUMPY else None

    if not HAS_NUMPY or gray is None:
        findings.append(_mf("Compression", "Informational", "High", "Double-JPEG analysis skipped",
            "NumPy is required. Install: pip install numpy"))
        return info, findings

    h, w = gray.shape
    if h < 64 or w < 64:
        return info, findings

    # (1) Double-quantisation: periodic gaps in DCT coefficient histogram
    H8, W8 = (h // 8) * 8, (w // 8) * 8
    blocks = gray[:H8, :W8].reshape(H8 // 8, 8, W8 // 8, 8).transpose(0, 2, 1, 3).reshape(-1, 8, 8) - 128.0
    # DCT-II via matrix
    n = np.arange(8)
    Cm = np.cos((2 * n[None, :] + 1) * n[:, None] * np.pi / 16.0) * np.sqrt(2 / 8.0)
    Cm[0, :] = np.sqrt(1 / 8.0)
    dct = np.einsum("ij,bjk,lk->bil", Cm, blocks, Cm)
    periodic_hits, tested = 0, 0
    for (u, v) in [(0,1),(1,0),(1,1),(0,2),(2,0),(2,1),(1,2)]:
        coeffs = np.round(dct[:, u, v]).astype(int)
        coeffs = coeffs[(coeffs > -60) & (coeffs < 60)]
        if len(coeffs) < 500: continue
        hist = np.bincount(coeffs + 60, minlength=121).astype(float)
        hist[60] = 0  # ignore DC-ish peak
        spec = np.abs(np.fft.rfft(hist - hist.mean()))
        if len(spec) > 6:
            peak = spec[2:].max(); mean = spec[2:].mean() + 1e-9
            tested += 1
            if peak / mean > 7.0: periodic_hits += 1
    info["DCT histogram periodicity"] = f"{periodic_hits}/{tested} coefficients"
    if tested >= 3 and periodic_hits >= max(3, tested // 2):
        findings.append(_mf("Compression", "High", "Moderate", "Double JPEG compression detected",
            f"{periodic_hits} of {tested} low-frequency DCT histograms show periodic peaks characteristic "
            "of two successive quantisations — the image was decoded and re-saved at least once "
            "(editing, resaving, or social-media recompression)."))

    # (2) Blocking artefact grid: find regions whose 8x8 grid is shifted vs the dominant grid
    dx = np.abs(np.diff(gray, axis=1)); dy = np.abs(np.diff(gray, axis=0))
    col_energy = np.array([dx[:, i::8].mean() for i in range(8)])
    row_energy = np.array([dy[i::8, :].mean() for i in range(8)])
    gx, gy = int(col_energy.argmax()), int(row_energy.argmax())
    info["Dominant block grid offset"] = f"x={ (gx+1)%8 }, y={ (gy+1)%8 }"
    bs = 64
    mism = []
    for top in range(0, h - bs, bs):
        for left in range(0, w - bs, bs):
            sx = dx[top:top+bs, left:left+bs-1]; sy = dy[top:top+bs-1, left:left+bs]
            ce = np.array([sx[:, i::8].mean() for i in range(8)])
            re_ = np.array([sy[i::8, :].mean() for i in range(8)])
            lx, ly = int((ce.argmax() - (left % 8)) % 8), int((re_.argmax() - (top % 8)) % 8)
            strength = (ce.max() - ce.mean()) / (ce.mean() + 1e-6)
            if strength > 0.12 and (lx != gx % 8 or ly != gy % 8):
                mism.append({"x": left, "y": top, "width": bs, "height": bs})
    total_tiles = max(1, (h // bs) * (w // bs))
    info["Grid-misaligned tiles"] = f"{len(mism)}/{total_tiles}"
    if 0 < len(mism) <= total_tiles * 0.45 and len(mism) >= 2:
        findings.append(_mf("Splicing", "High", "Low",
            "Local JPEG block-grid misalignment",
            f"{len(mism)} of {total_tiles} 64-px tiles have an 8x8 compression grid that does not align with the "
            "dominant grid — a pasted/resized/shifted region would show this.",
            region=mism[:20]))
    return info, findings


# ── Image: ELA + noise / copy-move splicing detection ───────────────────────
def _tile_mad_outliers(scores, k=3.5, floor=0.0):
    vals = np.array([s for s, _ in scores]); med = np.median(vals)
    mad = np.median(np.abs(vals - med)) + 1e-9
    cut = med + max(k * 1.4826 * mad, floor)
    return [(s, b) for s, b in scores if s > cut], med, cut


def ela_analysis(path: str, quality=90, scale=None, heatmap_path: str = ""):
    """Full ELA with tile statistics and optional heat-map output."""
    with Image.open(path) as im:
        rgb = im.convert("RGB")
    w0, h0 = rgb.size
    rgb.thumbnail((1600, 1600))
    buf = io.BytesIO(); rgb.save(buf, "JPEG", quality=quality); buf.seek(0)
    rec = Image.open(buf).convert("RGB")
    diff = ImageChops.difference(rgb, rec)
    arr = np.asarray(diff, dtype=np.float32).mean(axis=2)
    mean_err = float(arr.mean())
    ts = 24
    rows_n, cols_n = arr.shape[0] // ts, arr.shape[1] // ts
    grid = np.zeros((rows_n, cols_n), dtype=np.float32)
    for r_ in range(rows_n):
        for c_ in range(cols_n):
            grid[r_, c_] = arr[r_*ts:(r_+1)*ts, c_*ts:(c_+1)*ts].mean()
    tiles = [(float(grid[r_, c_]), (c_*ts, r_*ts, (c_+1)*ts, (r_+1)*ts))
             for r_ in range(rows_n) for c_ in range(cols_n)]
    out, med, cut = [], 0.0, 0.0
    if tiles:
        med = float(np.median(grid)); sig = float(np.median(np.abs(grid - med))) * 1.4826 + 1e-6
        cut = med + max(1.5 * sig, 0.2 * med, 0.1)
        hot = grid > cut
        # keep only spatially coherent clusters (>=5 connected tiles): edited regions are contiguous,
        # isolated high-texture tiles are not
        seen = np.zeros_like(hot)
        for r0 in range(rows_n):
            for c0 in range(cols_n):
                if not hot[r0, c0] or seen[r0, c0]: continue
                stack, comp = [(r0, c0)], []
                seen[r0, c0] = True
                while stack:
                    r_, c_ = stack.pop(); comp.append((r_, c_))
                    for dr, dc in ((1,0),(-1,0),(0,1),(0,-1),(1,1),(-1,-1),(1,-1),(-1,1)):
                        rr, cc = r_+dr, c_+dc
                        if 0 <= rr < rows_n and 0 <= cc < cols_n and hot[rr, cc] and not seen[rr, cc]:
                            seen[rr, cc] = True; stack.append((rr, cc))
                if len(comp) >= 5:
                    out += [(float(grid[r_, c_]), (c_*ts, r_*ts, (c_+1)*ts, (r_+1)*ts)) for r_, c_ in comp]
    sx = w0 / rgb.width; sy = h0 / rgb.height
    hotspots = [{"x": int(b[0]*sx), "y": int(b[1]*sy), "width": int((b[2]-b[0])*sx),
                 "height": int((b[3]-b[1])*sy), "mean_error": round(s, 2)}
                for s, b in sorted(out, reverse=True)[:40]]
    if heatmap_path:
        mx = max(float(arr.max()), 1.0)
        norm = np.clip(arr / (np.percentile(arr, 99.5) + 1e-6), 0, 1)
        r = (255 * np.clip(norm * 2, 0, 1)).astype(np.uint8)
        g = (255 * np.clip(norm * 2 - 0.5, 0, 1) * (1 - np.clip(norm*2-1.2,0,1))).astype(np.uint8)
        b = (255 * (1 - norm)).astype(np.uint8) // 2
        hm = Image.fromarray(np.dstack([r, g, b]), "RGB")
        blended = Image.blend(rgb, hm, 0.55)
        for s, bx in out[:15]:
            from PIL import ImageDraw
            ImageDraw.Draw(blended).rectangle(bx, outline=(255, 255, 255), width=2)
        blended.save(heatmap_path)
        hm.save(heatmap_path.replace(".png", "_raw.png"))
    return {"mean_error": mean_err, "median_tile": med, "cutoff": cut,
            "hotspots": hotspots, "tiles": len(tiles),
            "outlier_fraction": len(out) / max(1, len(tiles))}


def noise_inconsistency(path: str):
    """Compare high-frequency noise residual across blocks; spliced content from another
    camera/source usually has different noise statistics."""
    with Image.open(path) as im:
        g = np.asarray(im.convert("L"), dtype=np.float32)
    if g.shape[0] < 96 or g.shape[1] < 96: return [], 0.0
    # Laplacian-like residual
    res = (g[1:-1,1:-1]*4 - g[:-2,1:-1] - g[2:,1:-1] - g[1:-1,:-2] - g[1:-1,2:])
    bs = 48; tiles = []
    for t in range(0, res.shape[0]-bs, bs):
        for l in range(0, res.shape[1]-bs, bs):
            blk = res[t:t+bs, l:l+bs]
            smooth = g[t+1:t+1+bs, l+1:l+1+bs]
            if smooth.std() < 3:      # skip flat/saturated areas
                continue
            sigma = np.median(np.abs(blk - np.median(blk))) / 0.6745   # robust noise σ
            tiles.append((float(sigma), (l, t, l+bs, t+bs)))
    if len(tiles) < 12: return [], 0.0
    vals = np.array([s for s,_ in tiles]); med = np.median(vals)
    mad = np.median(np.abs(vals-med)) + 1e-6
    out = [{"x": b[0], "y": b[1], "width": bs, "height": bs, "noise_sigma": round(s,2)}
           for s,b in tiles if abs(s-med) > 4.0*1.4826*mad and abs(s-med) > 0.35*med]
    return out, len(out)/len(tiles)


def copy_move_detection(path: str):
    """Block-matching copy-move (clone) detection: coarse block features, random-projection
    sorting to find near neighbours, then shift-vector voting (a real clone yields many
    block pairs sharing one displacement)."""
    with Image.open(path) as im:
        im = im.convert("L"); scale = 1.0
        if max(im.size) > 800:
            scale = 800.0 / max(im.size); im = im.resize((int(im.width*scale), int(im.height*scale)))
        g = np.asarray(im, dtype=np.float32)
    h, w = g.shape
    if h < 64 or w < 64: return []
    B, step = 16, 4
    feats, pos = [], []
    for t in range(0, h - B, step):
        for l in range(0, w - B, step):
            blk = g[t:t+B, l:l+B]
            if blk.std() < 3.5: continue                     # flat areas match trivially
            f = blk.reshape(8, 2, 8, 2).mean(axis=(1, 3)).flatten()
            f = f - f.mean(); nrm = np.linalg.norm(f)
            if nrm < 3.0: continue
            feats.append(f / nrm); pos.append((l, t))
    if len(feats) < 50: return []
    feats = np.array(feats, dtype=np.float32); pos = np.array(pos)
    votes = {}

    def _add(a, b):
        dx, dy = pos[b] - pos[a]
        if abs(dx) + abs(dy) < 40: return
        if dx < 0 or (dx == 0 and dy < 0): dx, dy, a, b = -dx, -dy, b, a
        votes.setdefault((int(dx) // 3, int(dy) // 3), set()).add((tuple(pos[a]), tuple(pos[b])))

    pairs_idx = None
    try:                                                   # fast exact path when SciPy is present
        from scipy.spatial import cKDTree
        u, sv, vt = np.linalg.svd(feats - feats.mean(axis=0), full_matrices=False)
        low = (feats - feats.mean(axis=0)) @ vt[:10].T     # 10-D PCA keeps most variance
        tree = cKDTree(low)
        pairs_idx = tree.query_pairs(r=0.14, output_type="ndarray")
        if len(pairs_idx) > 400000: pairs_idx = pairs_idx[:400000]
        if len(pairs_idx):
            d = np.linalg.norm(feats[pairs_idx[:, 0]] - feats[pairs_idx[:, 1]], axis=1)
            pairs_idx = pairs_idx[d < 0.22]
        for a_, b_ in pairs_idx: _add(int(a_), int(b_))
    except ImportError:
        rng = np.random.default_rng(7)
        K = 60
        for _ in range(8):                                # many projections + wide window
            proj = feats @ rng.normal(size=feats.shape[1]).astype(np.float32)
            order = np.argsort(proj)
            for off in range(1, K + 1):
                a_idx, b_idx = order[:-off], order[off:]
                dist = np.linalg.norm(feats[a_idx] - feats[b_idx], axis=1)
                for k in np.where(dist < 0.22)[0]: _add(int(a_idx[k]), int(b_idx[k]))
    out = []
    img_area = float(h * w)
    for (dx, dy), pairs in sorted(votes.items(), key=lambda kv: -len(kv[1])):
        if len(pairs) < 20: break
        P = list(pairs)
        xs = [p[0][0] for p in P]; ys = [p[0][1] for p in P]
        xs2 = [p[1][0] for p in P]; ys2 = [p[1][1] for p in P]
        bw, bh = max(xs) - min(xs) + B, max(ys) - min(ys) + B
        fill = len(P) * step * step / float(bw * bh)
        # A real clone is a compact, densely matched patch. Matches scattered across the whole frame
        # (repeating edges, textures) are rejected.
        if bw * bh > 0.30 * img_area or fill < 0.25: continue
        if min(bw, bh) < 40: continue                      # thin strips = flat edges, not a clone
        if math.hypot(dx * 3, dy * 3) < 0.8 * max(bw, bh): continue   # overlap => periodic texture, not a copy
        inv = 1.0 / scale
        box = lambda x0, y0, x1, y1: [int(x0*inv), int(y0*inv), int((x1+B)*inv), int((y1+B)*inv)]
        out.append({"matches": len(P), "shift_px": (int(dx*3*inv), int(dy*3*inv)),
                    "source": box(min(xs), min(ys), max(xs), max(ys)),
                    "copy": box(min(xs2), min(ys2), max(xs2), max(ys2))})
        if len(out) >= 3: break
    return out


STD_META_FIELDS = ["File Name", "File Type", "Image Width", "Image Height", "Date Time Original", "CreateDate",
                   "ModifyDate", "GPSLatitude", "GPSLongitude", "Make", "Model", "Software", "Description",
                   "Artist", "Copyright"]


def standard_metadata_record(path, meta, raw, exif_gps=None, text_gps=None) -> Dict:
    """Normalised 15-field evidence metadata record (File Name … Copyright) used for tabular output."""
    def fmt_ll(v, pos, neg):
        return f"{abs(v):.4f} {pos if v >= 0 else neg}"
    lat = lon = ""
    ll = _gps_to_decimal(exif_gps) if exif_gps else text_gps
    if ll: lat, lon = fmt_ll(ll[0], "N", "S"), fmt_ll(ll[1], "E", "W")
    w, h = (str(meta.get("Dimensions", "")).replace(" ", "").split("x") + ["", ""])[:2]
    g = lambda *keys: next((raw[k] for k in keys if raw.get(k)), "")
    return {"File Name": os.path.basename(path), "File Type": str(meta.get("Format", "")),
            "Image Width": w, "Image Height": h,
            "Date Time Original": g("DateTimeOriginal"), "CreateDate": g("CreateDate", "DateTimeDigitized"),
            "ModifyDate": g("ModifyDate", "DateTime"), "GPSLatitude": lat, "GPSLongitude": lon,
            "Make": g("Make"), "Model": g("Model"), "Software": g("Software"),
            "Description": g("Description", "ImageDescription"), "Artist": g("Artist"), "Copyright": g("Copyright")}


def standard_metadata_csv(results: List[Dict], path: str):
    import csv
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        wr = csv.DictWriter(f, fieldnames=STD_META_FIELDS); wr.writeheader()
        for r in results:
            if r.get("standard_metadata"): wr.writerow(r["standard_metadata"])


def analyze_image_advanced(path: str, out_dir: str = "") -> Dict:
    """Complete image analysis: metadata, device, GPS, timestamps, JPEG structure,
    double compression, ELA heat-map, noise inconsistency, copy-move / splicing."""
    if not HAS_PIL: raise RuntimeError("Pillow required: pip install Pillow")
    hashes = compute_hashes(path)
    if hashes.get("error"): raise RuntimeError(hashes["error"])
    out_dir = out_dir or os.path.join(os.path.expanduser("~"), "CyberDrishti_Output")
    os.makedirs(out_dir, exist_ok=True)
    base = os.path.splitext(os.path.basename(path))[0]
    stamp = datetime.datetime.now().strftime("%H%M%S")

    meta, findings, stamps, raw_meta, exif_gps, text_gps = image_metadata_forensics(path)
    meta["File name"] = os.path.basename(path); meta["File size"] = fmt_size(os.path.getsize(path))
    jinfo, jf = jpeg_compression_forensics(path)
    findings += jf
    res = {"media_type": "image", "path": os.path.abspath(path), "sha256": hashes["sha256"],
           "md5": hashes["md5"], "sha1": hashes["sha1"], "metadata": meta,
           "compression": jinfo, "timestamps": {k: str(v) for k, v in stamps.items()},
           "ela": {}, "heatmap": "", "copy_move": [], "noise_regions": []}

    if HAS_NUMPY:
        try:
            if str(meta.get("Format")).upper() in ("JPEG", "JPG", "PNG", "WEBP", "BMP", "TIFF"):
                hp = os.path.join(out_dir, f"ELA_{base}_{stamp}.png")
                ela = ela_analysis(path, 90, heatmap_path=hp)
                res["ela"] = ela; res["heatmap"] = hp
                if str(meta.get("Format")).upper() != "JPEG" and ela["hotspots"]:
                    findings.append(_mf("Error Level Analysis", "Informational", "Low",
                        "ELA shown for reference only (lossless file)",
                        f"{len(ela['hotspots'])} high-error tiles, but ELA relies on JPEG compression history; in a PNG it "
                        "mainly reflects texture and edges. Not used as evidence of editing."))
                elif ela["hotspots"] and 0 < ela["outlier_fraction"] < 0.35:
                    sev = "Review"
                    findings.append(_mf("Error Level Analysis", sev, "Low",
                        "Localised ELA anomaly (possible edited region)",
                        f"Mean error {ela['mean_error']:.2f}; {len(ela['hotspots'])} tiles exceed robust threshold "
                        f"({ela['outlier_fraction']*100:.1f}% of image). Regions saved at a different quality than "
                        "the rest re-compress differently. Textured edges can cause similar results.",
                        region=ela["hotspots"][:10]))
                else:
                    findings.append(_mf("Error Level Analysis", "Informational", "Low",
                        "No localised ELA anomaly",
                        f"Mean error {ela['mean_error']:.2f}. Does not rule out editing (e.g. whole-image resave)."))
        except Exception as e:
            findings.append(_mf("Error Level Analysis", "Informational", "High", "ELA failed", str(e)))
        try:
            noise, frac = noise_inconsistency(path); res["noise_regions"] = noise
            if noise and frac < 0.3:
                findings.append(_mf("Splicing", "Review", "Low", "Noise-level inconsistency between regions",
                    f"{len(noise)} blocks ({frac*100:.1f}%) have noise statistics far from the image median — "
                    "content from a different source/camera commonly differs in noise.", region=noise[:10]))
        except Exception as e: logger.debug("noise: %s", e)
        try:
            cm = copy_move_detection(path); res["copy_move"] = cm
            if cm:
                top = cm[0]
                single = len(cm) == 1 and top["matches"] >= 100     # one consistent shift = clone-like
                findings.append(_mf("Splicing", "High" if single else "Review", "Moderate" if single else "Low",
                    "Copy-move (cloned region) pattern detected" if single else
                    "Repeated image content (possible clone or repetitive texture)",
                    f"{top['matches']} matching 16x16 blocks share a constant offset {top['shift_px']} px, "
                    "indicating a region duplicated inside the same image. "
                    + ("" if single else f"{len(cm)} different offsets were found, which is more typical of repeating "
                       "natural/man-made texture than a single clone. ") +
                    "Repetitive textures (grass, bricks, fences) can false-positive.",
                    region=cm))
        except Exception as e: logger.debug("copy-move: %s", e)
    else:
        findings.append(_mf("Error Level Analysis", "Informational", "High", "Advanced pixel analysis unavailable",
            "Install NumPy: pip install numpy"))

    if not findings:
        findings.append(_mf("Integrity", "Informational", "Low", "No automated anomaly flagged",
            "Manual examination remains necessary."))
    res["standard_metadata"] = standard_metadata_record(path, meta, raw_meta, exif_gps, text_gps)
    res["findings"] = findings
    res["risk"] = forensic_risk_score(findings)
    res["limitations"] = [
        "ELA, double-JPEG and noise checks are heuristics; recompression by messengers / social media "
        "produces many of the same signals.",
        "A clean result does not prove authenticity; a flagged result does not prove manipulation.",
        "Conclusions require corroboration by a qualified forensic examiner."]
    return res

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
