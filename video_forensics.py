# -*- coding: utf-8 -*-
"""CyberDrishti - CCTV / video integrity: frame analysis, overlay-clock OCR, compression history."""
from .toolchain import *  # noqa: F401,F403

# ── Video analyser v2: compression history, audio-track corroboration, unified event timeline ──
def _blockiness(g):
    """Ratio of luminance steps across 8-px column boundaries to steps elsewhere (>1 = visible block grid)."""
    d = np.abs(np.diff(g.astype(np.float32), axis=1)); idx = np.arange(d.shape[1])
    return float(d[:, idx % 8 == 7].mean() / (d[:, idx % 8 != 7].mean() + 1e-6))


def compression_history_segments(series):
    """series: [(t_s, blockiness, laplacian_variance)]. Finds contiguous stretches that are blockier AND softer than
    the rest with abrupt entry/exit — the signature of footage that went through heavier compression before the
    final export (spliced-in material). Conservative: needs both cues and >= 3 samples."""
    if len(series) < 12: return []
    t = np.array([s[0] for s in series]); b = np.array([s[1] for s in series]); ll = np.log(np.array([s[2] for s in series]) + 1.0)
    bm, lm = float(np.median(b)), float(np.median(ll))
    flag = (b > bm + 0.07) & (ll < lm - 0.35)
    segs, i = [], 0
    while i < len(flag):
        if flag[i]:
            j = i
            while j + 1 < len(flag) and flag[j + 1]: j += 1
            n = j - i + 1
            if 3 <= n <= 0.6 * len(flag):
                # abrupt edges: neighbouring samples must be clearly different from the stretch
                ok_in = i == 0 or abs(ll[i] - ll[i - 1]) > 0.25
                ok_out = j == len(flag) - 1 or abs(ll[j] - ll[j + 1]) > 0.25
                if ok_in and ok_out:
                    segs.append({"start": round(float(t[i]), 1), "end": round(float(t[j]), 1),
                                 "blockiness": round(float(b[i:j+1].mean()), 3), "baseline_blockiness": round(bm, 3),
                                 "sharpness_ratio": round(float(np.exp(ll[i:j+1].mean() - lm)), 2)})
            i = j + 1
        else: i += 1
    return segs


def video_audio_track(path: str, probe: Dict = None):
    """Decode the soundtrack and report: present?, silent?, and abrupt breaks (times) for A/V corroboration."""
    probe = probe if probe is not None else _ffprobe(path)
    streams = [s for s in (probe.get("streams", []) if probe else []) if s.get("codec_type") == "audio"]
    ff = find_ffmpeg()
    if not probe or ff is None:
        _skip("Soundtrack check (silent / cut points / A-V corroboration): ffmpeg not found — run `pip install imageio-ffmpeg`")
        return {"has_audio": None, "decoded": False}
    if not streams: return {"has_audio": False}
    tmp = os.path.join(tempfile.gettempdir(), f"cd_vaud_{uuid.uuid4().hex}.wav")
    try:
        r = subprocess.run([ff, "-y", "-v", "error", "-i", path, "-vn", "-ac", "1", "-ar", "16000", "-c:a", "pcm_s16le", tmp],
                           capture_output=True, timeout=300)
        if r.returncode != 0 or not os.path.exists(tmp): return {"has_audio": True, "decoded": False}
        with wave.open(tmp, "rb") as wf:
            sr = wf.getframerate(); raw = wf.readframes(wf.getnframes())
    except Exception: return {"has_audio": True, "decoded": False}
    finally:
        try: os.remove(tmp)
        except OSError: pass
    x = np.frombuffer(raw, np.int16).astype(np.float32) / 32768.0
    if len(x) < sr: return {"has_audio": True, "decoded": True, "duration": len(x) / sr, "silent": True, "breaks": []}
    rms = float(np.sqrt((x ** 2).mean()))
    out = {"has_audio": True, "decoded": True, "duration": round(len(x) / sr, 2), "rms": rms, "silent": rms < 1e-4, "breaks": []}
    if out["silent"]: return out
    fl = int(sr * 0.05); nfr = len(x) // fl
    db = 20 * np.log10(np.sqrt((x[:nfr * fl].reshape(nfr, fl) ** 2).mean(axis=1)) + 1e-7)
    for i in range(2, nfr - 2):
        if abs(db[i] - db[i - 1]) > 30 and abs(db[i + 1] - db[i]) < 15 and max(db[i], db[i - 1]) > -50:   # step, not a spike
            out["breaks"].append(round(i * 0.05, 2))
    z = np.abs(x) < 1.5e-4; zc = np.diff(np.concatenate([[0], z.astype(np.int8), [0]]))
    for s_, e_ in zip(np.where(zc == 1)[0], np.where(zc == -1)[0]):
        if 0.04 <= (e_ - s_) / sr < 3.0 and s_ > sr and e_ < len(x) - sr: out["breaks"].append(round(s_ / sr, 2))
    # spectral stationarity breaks: the sound's character changes abruptly (different source / room / tone)
    try:
        w = int(sr * 0.25); step = int(sr * 0.05)
        def lspec(seg):
            m = np.abs(np.fft.rfft(seg * np.hanning(len(seg)), 1024))[:512]
            return np.log(np.array([b.mean() for b in np.array_split(m, 48)]) + 1e-5)
        pos = list(range(w, len(x) - w, step)); dist = []
        for p in pos: dist.append(float(np.sqrt(((lspec(x[p - w:p]) - lspec(x[p:p + w])) ** 2).mean())))
        dist = np.array(dist)
        if len(dist) > 20:
            med = float(np.median(dist)); mad = float(np.median(np.abs(dist - med))) * 1.4826 + 1e-6
            for i in range(1, len(dist) - 1):
                if dist[i] > med + 10 * mad and dist[i] > 0.5 and dist[i] >= dist[i - 1] and dist[i] >= dist[i + 1]:
                    out["breaks"].append(round(pos[i] / sr, 2))
    except Exception as e: logger.debug("spectral breaks: %s", e)
    out["breaks"] = sorted(set(out["breaks"]))
    return out


def corroborate_video_events(events, aud):
    """Compare video-side events with audio breaks (±0.6 s). Returns findings."""
    out = []
    if not aud or not aud.get("has_audio"): return out
    if not aud.get("decoded", True): return out
    if aud.get("silent"):
        out.append(_mf("Audio track", "Review", "Moderate", "Audio track is present but completely silent",
            "The soundtrack decodes to digital silence for the whole clip (no microphone noise at all). Audio was muted, "
            "blanked or stripped before export; it also means audio cannot be used to corroborate any video edit."))
        return out
    br = aud.get("breaks", [])
    for ev in events:
        near = [b for b in br if abs(b - ev["t"]) <= 0.6]
        if near and ev["severity"] != "Informational":
            dense = len(br) > 6          # speech/music produce many spectral changes → weaker coincidence
            out.append(_mf("Corroboration", "High" if not dense else "Review", "High" if not dense else "Low",
                f"Audio and video break together at {ev['t']:.1f}s",
                f"Video event '{ev['type']}' at {ev['t']:.1f}s coincides with an abrupt audio discontinuity at {near[0]:.2f}s. "
                "Independent evidence streams agreeing on the same instant strongly supports a cut or splice there.",
                time_range=[(round(ev["t"] - 0.3, 2), round(ev["t"] + 0.3, 2))]))
        elif ev["type"] == "burned-in clock jump" and not near:
            out.append(_mf("Corroboration", "Review", "Low", f"Clock jumps at {ev['t']:.1f}s but the audio is continuous there",
                "No audio discontinuity at the clock jump: either the soundtrack was edited seamlessly, the jump is a DVR "
                "clock/recording artefact, or video-only footage was removed."))
    return out


def analyze_video_advanced(path: str, progress=None, max_frames: int = 60000, ocr_timestamps: bool = True) -> Dict:
    """CCTV integrity: missing / duplicated / inserted / reordered frames, PTS anomalies,
    scene-cut statistics, re-encoding signals and burned-in timestamp continuity."""
    if not HAS_CV2: raise RuntimeError("OpenCV required: pip install opencv-python-headless")
    if not HAS_NUMPY: raise RuntimeError("NumPy required: pip install numpy")
    hashes = compute_hashes(path)
    cap = cv2.VideoCapture(path)
    if not cap.isOpened(): raise RuntimeError("OpenCV could not open this video.")
    declared = int(cap.get(cv2.CAP_PROP_FRAME_COUNT)); fps = float(cap.get(cv2.CAP_PROP_FPS) or 0)
    W = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH)); H = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
    period = 1000.0 / fps if fps > 0 else 0.0

    pts, small_frames, ids = [], [], []
    hist_prev = None; hist_dist = []; frame_diff = []
    prev_small = None; ocr_samples = []
    samp_every = max(1, int(round(fps))) if fps else 25
    ocr_every = max(samp_every, int(declared // 150)) if declared > 0 else samp_every
    overlay = _OverlayReader() if ocr_timestamps else None
    if overlay is not None and not overlay.ok:
        _skip("Burned-in CCTV clock check: no OCR engine — run `pip install rapidocr-onnxruntime` (or install Tesseract + pytesseract)")
    elif overlay is not None and overlay.backend == "RapidOCR" and declared > 0:
        ocr_every = max(ocr_every, int(declared // 45))        # RapidOCR is slower per read: sample ~45 times
    app_frames, fp_t, fp_v, comp_hist = [], [], [], []
    n = 0
    try:
        while n < max_frames:
            ok, fr = cap.read()
            if not ok: break
            n += 1
            t = float(cap.get(cv2.CAP_PROP_POS_MSEC))
            if not math.isfinite(t) or t < 0 or (n > 1 and t == 0): t = (n - 1) * period
            pts.append(t)
            g = cv2.cvtColor(fr, cv2.COLOR_BGR2GRAY)
            sm = cv2.resize(g, (32, 32), interpolation=cv2.INTER_AREA).astype(np.float32)
            small_frames.append(sm)
            if prev_small is not None:
                frame_diff.append(float(np.abs(sm - prev_small).mean()))
            prev_small = sm
            hs = cv2.calcHist([g], [0], None, [32], [0, 256]).flatten(); hs /= (hs.sum() + 1e-9)
            if hist_prev is not None: hist_dist.append(float(0.5 * np.abs(hs - hist_prev).sum()))
            hist_prev = hs
            if overlay is not None and overlay.ok and n % ocr_every == 1:
                ts_ = overlay.read(fr)
                if ts_: ocr_samples.append((n, pts[-1], ts_))
            if n % samp_every == 1:
                app_frames.append(cv2.resize(fr, (160, 90), interpolation=cv2.INTER_AREA))
                fp_t.append(pts[-1] / 1000.0)
                fp_v.append(cv2.resize(g, (24, 24), interpolation=cv2.INTER_AREA).astype(np.float32).flatten())
                comp_hist.append((pts[-1] / 1000.0, _blockiness(g), float(cv2.Laplacian(g, cv2.CV_32F).var())))
            if progress and declared and n % 200 == 0:
                progress(int(n * 90 / max(declared, 1)), f"Frame {n}/{declared}")
    finally:
        cap.release()
    if n < 3: raise RuntimeError("Too few frames decoded for analysis.")
    ocr_samples = _repair_overlay_dates(ocr_samples)

    findings = []
    # 1) count mismatch
    if declared > 0 and abs(declared - n) > max(2, 0.002 * declared):
        findings.append(_mf("Frame integrity", "High" if abs(declared-n) > 0.02*declared else "Review",
            "Moderate", "Declared frame count ≠ decoded frames",
            f"Container header declares {declared}; {n} decoded ({declared-n:+d}). Truncation or removed/"
            "inserted frames can leave this mismatch; damaged indexes can too."))

    # 2) PTS analysis: gaps (missing frames), non-monotonic (reordering), jitter
    gaps, nonmono = [], []
    if period > 0:
        for i in range(1, n):
            d = pts[i] - pts[i-1]
            if d <= 0: nonmono.append(i + 1)
            elif d > period * 1.6:
                gaps.append({"before_frame": i + 1, "gap_ms": round(d, 1),
                             "estimated_missing_frames": max(1, int(round(d / period)) - 1),
                             "at_time_s": round(pts[i] / 1000.0, 2)})
    vfr = len(gaps) > max(10, 0.08 * n)
    if gaps and vfr:
        findings.append(_mf("Frame integrity", "Informational", "High",
            "Irregular frame timing (variable frame rate)",
            f"{len(gaps)} of {n} frame intervals are longer than the nominal {fps:.1f} fps period, in a regular pattern. "
            "This is how phones, screen recorders and messaging apps store variable-frame-rate video; it is not "
            "evidence of removed frames. Individual gaps were therefore not counted as missing footage."))
        gaps = []
    if gaps:
        miss = sum(g["estimated_missing_frames"] for g in gaps)
        findings.append(_mf("Frame integrity", "High", "High" if len(gaps) < 50 else "Moderate",
            "Missing frames / time gaps in timeline",
            f"{len(gaps)} timestamp gaps → ≈{miss} missing frames. First: "
            f"{gaps[:3]}. Variable-frame-rate cameras and dropped network packets also cause gaps.",
            time_range=[(g['at_time_s'], g['at_time_s']) for g in gaps[:30]]))
    if nonmono:
        findings.append(_mf("Frame integrity", "High", "Moderate", "Reordered / non-increasing timestamps",
            f"{len(nonmono)} frames have timestamps that do not increase (first at frames {nonmono[:10]}). "
            "Frame reordering or splicing of segments from other recordings."))

    # 3) Duplicate frames (exact / near-exact): consecutive freeze vs. replay of earlier frame
    arr = np.stack(small_frames)                         # (n,32,32)
    flat = arr.reshape(n, -1)
    fd = np.array(frame_diff) if frame_diff else np.zeros(1)
    consecutive_dups = [i + 2 for i, v in enumerate(frame_diff) if v < 0.02]
    # Static camera scenes can legitimately have tiny diffs → only flag when diff is exactly ~0
    # while surrounding frames show noise (sensor noise makes real consecutive frames differ)
    noise_floor = float(np.median(fd))
    dup_runs = []
    regular_cadence = False
    if len(consecutive_dups) >= max(8, 0.05 * n):
        sp = np.diff(consecutive_dups)
        if len(sp) > 4:
            mode_sp = int(np.bincount(np.clip(sp, 0, 40)).argmax())
            if mode_sp >= 2 and float(np.mean(np.abs(sp - mode_sp) <= 1)) >= 0.7:
                regular_cadence = True
                frac = len(consecutive_dups) / float(n)
                findings.append(_mf("Frame integrity", "Informational", "High",
                    "Regular repeated-frame cadence (frame-rate conversion)",
                    f"{len(consecutive_dups)} frames ({frac*100:.0f}%) repeat their predecessor about every {mode_sp} frames. "
                    f"This regular pattern means a ≈{fps*(1-frac):.0f} fps source was up-converted to {fps:.0f} fps — a "
                    "re-encoding trace, not hidden or removed footage."))
    if (not regular_cadence) and noise_floor > 0.15 and consecutive_dups:
        run = [consecutive_dups[0]]
        for f in consecutive_dups[1:]:
            if f == run[-1] + 1: run.append(f)
            else:
                dup_runs.append(run); run = [f]
        dup_runs.append(run)
        total = len(consecutive_dups)
        findings.append(_mf("Frame integrity", "High" if total > 3 else "Review", "Moderate",
            "Duplicated (frozen / repeated) frames",
            f"{total} frames are pixel-identical to their predecessor while typical inter-frame noise is "
            f"{noise_floor:.2f}. Longest run {max(len(r) for r in dup_runs)} frames. Frame duplication is used to "
            "hide removed content or loop footage.",
            time_range=[(round(pts[r[0]-1]/1000,2), round(pts[r[-1]-1]/1000,2)) for r in dup_runs[:30]]))
    # Non-adjacent duplicates (looped / copy-pasted segments)
    quantA = np.round(flat / 6.0).astype(np.int16)
    quantB = np.round((flat + 3.0) / 6.0).astype(np.int16)      # shifted grid → tolerant to rounding edges
    seen = {}; replays = []
    for i in range(n):
        if flat[i].std() < 2.0: continue                         # skip black / blank frames
        kA = hashlib.md5(quantA[i].tobytes()).digest(); kB = b"B" + hashlib.md5(quantB[i].tobytes()).digest()
        hit = seen.get(kA) if seen.get(kA) is not None else seen.get(kB)
        if hit is not None and i - hit > 3:
            replays.append({"frame": i + 1, "matches_frame": hit + 1})
        else:
            seen[kA] = i; seen[kB] = i
    if len(replays) >= 3:
        # check whether they come in contiguous blocks (a replayed segment)
        runs = 0
        for a, b in zip(replays, replays[1:]):
            if b["frame"] - a["frame"] == 1 and b["matches_frame"] - a["matches_frame"] == 1: runs += 1
        findings.append(_mf("Frame integrity", "High" if runs >= 3 else "Review", "Moderate" if runs >= 3 else "Low",
            "Repeated non-adjacent frames (possible looped / replayed footage)",
            f"{len(replays)} frames match earlier non-adjacent frames; {runs} sequential matching pairs. "
            f"First: {replays[:5]}. Static scenes can match without tampering.",
            time_range=[(round(pts[r['frame']-1]/1000,2),)*2 for r in replays[:20]]))

    # 4) Inserted frames / splices / removed footage
    inserted, cut_list, jump_list = [], [], []
    inserted_pairs = []
    if len(frame_diff) >= 20:
        nd = fd > 0.05                                  # ignore repeated frames when learning "normal" motion
        fd_ref = fd[nd] if nd.sum() >= 20 else fd
        med = float(np.median(fd_ref)); mad = float(np.median(np.abs(fd_ref - med))) * 1.4826 + 1e-6
        hd = np.array(hist_dist) if hist_dist else np.zeros_like(fd)
        hd_ref = hd[nd[:len(hd)]] if (len(hd) == len(nd) and nd.sum() >= 20) else hd
        hmed = float(np.median(hd_ref)); hmad = float(np.median(np.abs(hd_ref - hmed))) * 1.4826 + 1e-6
        for i in range(len(fd)):
            fno = i + 2                                   # frame number whose predecessor differs
            z = (fd[i] - med) / mad
            if fd[i] > max(8.0, 6 * med) and z > 10 and hd[min(i, len(hd)-1)] > hmed + 8 * hmad:
                cut_list.append(fno)                      # hard content change (scene-cut-like)
            elif z > 12 and fd[i] > 2.5 * med and fd[i] > 0.9:
                jump_list.append(fno)                     # softer abrupt jump (motion discontinuity)
        # (a) inserted segment: a hard cut IN followed shortly by a cut OUT that returns to the earlier scene
        used = set()
        for ai, a_ in enumerate(cut_list):
            for b_ in cut_list[ai + 1:]:
                if b_ - a_ > 120: break
                before = small_frames[a_ - 2]; after = small_frames[b_ - 1]
                d_ret = float(np.abs(before - after).mean())
                if d_ret < 0.4 * fd[a_ - 2]:
                    inserted.append((a_, b_ - 1)); used.update((a_, b_)); break
        for (a_, b_) in inserted[:20]:
            findings.append(_mf("Frame integrity", "High", "Moderate", "Inserted / foreign segment suspected",
                f"Frames {a_}–{b_} ({b_ - a_ + 1} frame(s), t={pts[a_-1]/1000:.2f}–{pts[b_-1]/1000:.2f}s) differ sharply from "
                f"surrounding footage, and the scene returns to its prior state after frame {b_}. Typical of a spliced-in clip.",
                time_range=[(round(pts[a_-1]/1000, 2), round(pts[b_-1]/1000, 2))]))
        cuts = [f for f in cut_list if f not in used]
        if cuts:
            findings.append(_mf("Frame integrity", "Review", "Low",
                "Abrupt scene discontinuities (possible splice points)",
                f"{len(cuts)} hard transitions at frames {cuts[:15]}. Continuous CCTV rarely has hard cuts; "
                "lighting flicker, PTZ moves and camera switching can also cause them.",
                time_range=[(round(pts[f-1]/1000, 2),)*2 for f in cuts[:20]]))
        jumps = [f for f in jump_list if f not in used]
        if jumps:
            findings.append(_mf("Frame integrity", "Review", "Low" if len(jumps) > 3 else "Moderate",
                "Abrupt motion / content jumps (possible removed or reordered footage)",
                f"{len(jumps)} transitions at frames {jumps[:15]} change far more than the normal frame-to-frame "
                f"variation (typical {med:.2f}). Footage removed or re-ordered at these points produces such jumps; "
                "so do fast-moving objects, lights switching, or auto-exposure changes.",
                time_range=[(round(pts[f-1]/1000, 2),)*2 for f in jumps[:20]]))
        inserted_pairs = list(inserted)
        inserted = [f for ab in inserted for f in range(ab[0], ab[1] + 1)] + jumps
    # 5) Periodic GOP/encoding irregularity — recompression signal
    gop_period = None
    if len(frame_diff) >= 60:
        d = fd - fd.mean()
        spec = np.abs(np.fft.rfft(d))
        if len(spec) > 4:
            k = int(spec[2:].argmax()) + 2
            if spec[k] > 6 * (spec[2:].mean() + 1e-9):
                gop_period = round(len(d) / k, 1)
    # Check whether GOP periodicity is broken midway (spliced re-encode)
    gop_break = None
    if gop_period and gop_period > 3 and len(fd) > 4 * gop_period:
        half = len(fd) // 2
        def dom(x):
            xx = x - x.mean(); s = np.abs(np.fft.rfft(xx)); kk = int(s[2:].argmax()) + 2
            return len(xx) / kk
        p1, p2 = dom(fd[:half]), dom(fd[half:])
        if abs(p1 - p2) / max(p1, p2) > 0.25:
            gop_break = (round(p1, 1), round(p2, 1))
            findings.append(_mf("Frame integrity", "Review", "Low", "Encoding (GOP) cadence changes mid-video",
                f"Dominant keyframe cadence is ~{p1:.1f} frames in the first half and ~{p2:.1f} in the second — "
                "segments from different encoders are sometimes joined this way."))

    # 6) Timestamp: container vs OCR burned-in overlay, drift
    probe = _ffprobe(path)
    container_ct = None; encoder = ""
    if probe:
        tags = (probe.get("format") or {}).get("tags") or {}
        container_ct = tags.get("creation_time"); encoder = tags.get("encoder", "") or tags.get("handler_name", "")
        for s in probe.get("streams", []):
            encoder = encoder or (s.get("tags") or {}).get("encoder", "")
    st = os.stat(path)
    ts_info = timestamp_anomaly_video(pts, fps, container_ct, ocr_samples, st, n, hashes)
    findings += ts_info["findings"]
    findings += _appearance_findings(_video_appearance(app_frames, W, H))
    vmeta = {}
    try:
        vs = [x for x in probe.get("streams", []) if x.get("codec_type") == "video"]
        au = [x for x in probe.get("streams", []) if x.get("codec_type") == "audio"]
        if vs: vmeta["Video codec"] = f"{vs[0].get('codec_name')} {vs[0].get('profile', '')}".strip()
        if au: vmeta["Audio codec"] = au[0].get("codec_name", "")
        else: vmeta["Audio codec"] = "none"
        ftags = (probe.get("format") or {}).get("tags") or {}
        vmeta["Container brand"] = ftags.get("major_brand", "n/a")
        if vs and au:
            vd = float(vs[0].get("duration") or 0); ad = float(au[0].get("duration") or 0)
            if vd and ad:
                vmeta["Video / audio track length (s)"] = f"{vd:.2f} / {ad:.2f}"
                if abs(vd - ad) > 0.5:
                    findings.append(_mf("Metadata", "Review", "Low", "Audio and video track lengths differ",
                        f"Video track {vd:.2f}s vs audio track {ad:.2f}s — typical of trimmed or re-timed exports."))
        if "iTunMOVI" in ftags:
            vmeta["Export signature"] = "iTunMOVI placeholder tags"
            findings.append(_mf("Metadata", "Review", "Moderate", "Container carries an editor/export-tool signature",
                "Generic 'iTunMOVI' placeholder metadata (studio / codirector) plus a bare 'h264' encoder tag are written by "
                "desktop/online video exporters, not by DVRs or cameras. The file was re-exported after capture."))
    except Exception as e: logger.debug("video container meta: %s", e)

    if encoder and any(t in encoder.lower() for t in ("ffmpeg", "lavf", "handbrake", "premiere", "final cut",
                                                      "davinci", "capcut", "kdenlive", "vegas")):
        findings.append(_mf("Metadata", "Review", "Moderate", "Video re-encoded by editing/transcoding software",
            f"Encoder tag = {encoder!r}. CCTV originals normally carry the DVR/camera vendor's muxer, not a "
            "general-purpose editor/transcoder."))
    # ---- Video v2: compression history, event timeline, audio corroboration
    events = []
    try:
        for j in ts_info.get("jumps", []):
            events.append({"t": float(j["video_t_after"]), "type": "burned-in clock jump", "severity": "High"})
        for f_ in cut_list: events.append({"t": pts[f_ - 1] / 1000.0, "type": "hard cut", "severity": "Review"})
        for f_ in jump_list: events.append({"t": pts[f_ - 1] / 1000.0, "type": "motion/content jump", "severity": "Review"})
        for g_ in gaps: events.append({"t": float(g_["at_time_s"]), "type": "timeline gap", "severity": "High"})
        for ab in inserted_pairs:
            events.append({"t": pts[ab[0] - 1] / 1000.0, "type": "inserted segment", "severity": "High"})
        csegs = compression_history_segments(comp_hist)
        for cs in csegs:
            events.append({"t": cs["start"], "type": "compression-history change", "severity": "Review"})
            findings.append(_mf("Compression history", "Review", "Low", "Segment with a different compression history",
                f"Between {cs['start']}s and {cs['end']}s the picture is blockier (grid ratio {cs['blockiness']} vs {cs['baseline_blockiness']}) "
                f"and softer ({cs['sharpness_ratio']}× the sharpness) than the rest, with abrupt entry and exit. Footage compressed "
                "harder before the final export — e.g. spliced-in material — behaves this way; so can a sudden bitrate starvation.",
                time_range=[(cs["start"], cs["end"])]))
        aud = video_audio_track(path, probe)
        for b_ in (aud.get("breaks") or [])[:50]: events.append({"t": float(b_), "type": "audio break", "severity": "Informational"})
        findings += corroborate_video_events([e for e in events if e["type"] != "audio break"], aud)
        if aud.get("has_audio") is False:
            vmeta["Audio track"] = "none"
        elif aud.get("silent"): vmeta["Audio track"] = "present, digitally silent"
        elif aud.get("has_audio"): vmeta["Audio track"] = f"present, {len(aud.get('breaks', []))} abrupt break(s)"
    except Exception as e: logger.debug("video v2: %s", e)
    events.sort(key=lambda e: e["t"])

    if not findings:
        findings.append(_mf("Frame integrity", "Informational", "Low", "No sequence anomaly flagged",
            "No gaps, duplicates, reordering, insertions or timeline inconsistencies were detected."))

    meta = {"Resolution": f"{W}x{H}", "Frame rate": round(fps, 3), "Declared frames": declared,
            "Decoded frames": n, "Duration (s)": round(pts[-1] / 1000, 2),
            "SHA-256": hashes.get("sha256", ""), "Container creation_time": container_ct or "n/a",
            "Encoder": encoder or "n/a", "Estimated GOP cadence": gop_period or "n/a"}
    meta.update(vmeta)
    if ocr_samples:
        meta["Burned-in timestamps read"] = len(ocr_samples)
        meta["Overlay position"] = overlay.name if overlay is not None else ""
    # Per-frame series for dashboard timeline
    series = {"frame_diff": [round(x, 3) for x in frame_diff[:20000]],
              "pts_ms": [round(x, 1) for x in pts[:20000]]}
    return {"media_type": "video", "path": os.path.abspath(path), "sha256": hashes.get("sha256", ""),
            "metadata": meta, "findings": findings, "risk": forensic_risk_score(findings),
            "gaps": gaps, "nonmonotonic": nonmono, "duplicate_runs": [(r[0], r[-1]) for r in dup_runs[:50]],
            "replayed_frames": replays[:100], "inserted_frames": sorted(set(inserted))[:100],
            "timestamps": ts_info["summary"], "series": series, "clock_jumps": ts_info.get("jumps", []), "timeline_events": events,
            "_fp": {"kind": "video", "t": fp_t, "v": np.array(fp_v, dtype=np.float32) if fp_v else np.zeros((0, 576), np.float32)},
            "limitations": ["Heuristic frame analysis, not a substitute for DVR-side logs or hash manifests.",
                            "Burned-in timestamp OCR requires pytesseract + Tesseract installed.",
                            "Lossy re-encoding by a DVR export can also change the frame timeline."]}


def timestamp_anomaly_video(pts, fps, container_ct, ocr_samples, stat, n, hashes):
    """Cross-check container metadata, burned-in overlay, filesystem time and decoded timeline."""
    findings, summary = [], {}
    dur_s = (pts[-1] - pts[0]) / 1000.0 if pts else 0
    ct = _parse_exif_dt((container_ct or "").replace("T", " ").replace("Z", "")[:19]) if container_ct else None
    fs_m = datetime.datetime.fromtimestamp(stat.st_mtime)
    summary["Container creation"] = str(ct) if ct else "n/a"
    summary["Filesystem modified"] = str(fs_m)
    if ct:
        if ct > datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(minutes=10):
            findings.append(_mf("Timestamp", "High", "High", "Container creation time is in the future", str(ct)))
        if (fs_m - ct).total_seconds() < -3600 * 26:
            findings.append(_mf("Timestamp", "Review", "Low", "Filesystem time precedes container creation time",
                f"File modified {fs_m} but recording claims {ct}."))
    jumps = []
    if len(ocr_samples) >= 5:
        oc = analyze_overlay_clock(ocr_samples); jumps = oc["jumps"]
        summary["Overlay clock start"] = _fmt_clock(oc["start"]); summary["Overlay clock end"] = _fmt_clock(oc["end"])
        summary["Overlay readings used"] = oc["used"]
        for j in jumps:
            d = j["delta_s"]
            if d > 0:
                findings.append(_mf("Timestamp", "High", "Moderate" if oc["used"] >= 8 else "Low",
                    "Burned-in clock jumps forward (footage possibly missing)",
                    f"Between video time {j['video_t_before']}s and {j['video_t_after']}s the on-screen clock moves from "
                    f"{j['clock_before']} to {j['clock_after']} — {d:.0f} s more than the video advanced. Consistent with "
                    "removed footage or a DVR clock/recording gap at that point.",
                    time_range=[(j["video_t_before"], j["video_t_after"])]))
            else:
                findings.append(_mf("Timestamp", "High", "Moderate",
                    "Burned-in clock jumps backwards / repeats",
                    f"At video time {j['video_t_after']}s the on-screen clock goes from {j['clock_before']} back to "
                    f"{j['clock_after']} ({abs(d):.0f} s) — out-of-order or spliced footage.",
                    time_range=[(j["video_t_before"], j["video_t_after"])]))
        if not jumps:
            summary["Overlay continuity"] = "continuous (advances 1 s per second of video)"
            findings.append(_mf("Timestamp", "Informational", "Moderate", "Burned-in clock is continuous",
                f"{oc['used']} clock readings from {_fmt_clock(oc['start'])} to {_fmt_clock(oc['end'])} advance in step with the video timeline."))
        if ct and oc["start"] and oc["start"].year != _PLACEHOLDER_YEAR and oc["start"] > ct + datetime.timedelta(days=1):
            findings.append(_mf("Timestamp", "High", "Moderate", "Overlay time is later than the file's creation time",
                f"Overlay starts at {oc['start']} but container metadata says the file was created {ct}: a recording cannot "
                "show a time after the file that holds it was made."))
    elif len(ocr_samples) == 0:
        summary["Overlay"] = "No burned-in clock read (none present, or Tesseract/pytesseract not installed)"
    # Duration vs frame count/fps self-consistency
    if fps and n:
        exp = n / fps
        if abs(exp - dur_s) > max(1.0, 0.03 * exp):
            findings.append(_mf("Timestamp", "Review", "Moderate", "Duration disagrees with frame count / FPS",
                f"{n} frames @ {fps:.2f} fps = {exp:.1f}s but timeline spans {dur_s:.1f}s."))
    return {"findings": findings, "summary": summary, "jumps": jumps}


def correlate_timestamps(results: List[Dict]) -> List[Dict]:
    """Cross-artifact timestamp correlation: images/video/audio submitted together for one case."""
    items = []
    for r in results:
        t = None
        ts = r.get("timestamps") or {}
        for key in ("DateTimeOriginal", "Container creation", "Document created", "DateTime"):
            if ts.get(key) and ts[key] != "n/a":
                t = _parse_exif_dt(ts[key]); 
                if t: break
        if t: items.append((os.path.basename(r["path"]), r["media_type"], t))
    out = []
    items.sort(key=lambda x: x[2])
    for a, b in zip(items, items[1:]):
        gap = (b[2] - a[2]).total_seconds()
        out.append({"from": a[0], "to": b[0], "gap_s": gap})
    return out

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
