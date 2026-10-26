# -*- coding: utf-8 -*-
"""CyberDrishti - Audio and voice tampering, ENF, AI-voice indicators, speaker change."""
from .video_forensics import *  # noqa: F401,F403

# ── Audio / voice tampering ──────────────────────────────────────────────────
def _read_audio_any(path: str):
    """Return (mono float32 ndarray, sr, meta). WAV natively; other formats via ffmpeg if present."""
    ext = os.path.splitext(path)[1].lower()
    meta = {}
    if ext in (".wav", ".wave"):
        try:
            with wave.open(path, "rb") as wf:
                ch, sw, sr, nf = wf.getnchannels(), wf.getsampwidth(), wf.getframerate(), wf.getnframes()
                if wf.getcomptype() != "NONE": raise wave.Error("compressed")
                raw = wf.readframes(nf)
            dt = {1: np.uint8, 2: np.int16, 4: np.int32}.get(sw)
            if sw == 3:
                a = np.frombuffer(raw, np.uint8).reshape(-1, 3)
                x = (a[:, 0].astype(np.int32) | (a[:, 1].astype(np.int32) << 8) | (a[:, 2].astype(np.int32) << 16))
                x = np.where(x & 0x800000, x - 0x1000000, x).astype(np.float32) / 8388608.0
            elif sw == 1: x = (np.frombuffer(raw, np.uint8).astype(np.float32) - 128) / 128.0
            else: x = np.frombuffer(raw, dt).astype(np.float32) / float(1 << (8 * sw - 1))
            x = x.reshape(-1, ch)
            meta = {"Encoding": "PCM WAV", "Channels": ch, "Bit depth": sw * 8}
            return x.mean(axis=1), sr, meta, x
        except wave.Error:
            pass
    # Non-WAV (or compressed WAV): ffmpeg → miniaudio → soundfile, always at the native sample rate
    x, sr, dec = decode_audio_native(path)
    meta = {"Encoding": f"{ext[1:].upper() or 'audio'} (decoded via {dec}, native sample rate, mixed to mono)"}
    return x, sr, meta, x[:, None]


def _stft_mag(x, n_fft=1024, hop=256):
    win = np.hanning(n_fft).astype(np.float32)
    if len(x) < n_fft: x = np.pad(x, (0, n_fft - len(x)))
    nfr = 1 + (len(x) - n_fft) // hop
    idx = np.arange(n_fft)[None, :] + hop * np.arange(nfr)[:, None]
    return np.abs(np.fft.rfft(x[idx] * win, axis=1)).astype(np.float32)


def _ai_voice_indicators(x, sr):
    """Spectral/temporal statistics that differ between neural vocoder output and natural recordings.
    Returns a list of (name, value, flagged, explanation). These are WEAK indicators — presented as such."""
    ind = []
    mag = _stft_mag(x)
    if mag.shape[0] < 20: return ind
    freqs = np.fft.rfftfreq(1024, 1.0 / sr)
    log = np.log(mag + 1e-8)
    # 1) High-frequency cutoff (band-limited TTS: sharp roll-off at 8k/11k/16k)
    avg = mag.mean(axis=0) + 1e-9
    db = 20 * np.log10(avg / avg.max())
    nyq = sr / 2
    cutoff = None
    for fc in (4000, 5500, 7000, 8000, 11025, 16000, 20000):
        if fc >= nyq * 0.98: continue
        lo = db[(freqs > fc * 0.85) & (freqs < fc * 0.97)].mean() if np.any((freqs > fc*0.85)&(freqs < fc*0.97)) else None
        hi = db[(freqs > fc * 1.03) & (freqs < min(fc * 1.2, nyq))].mean() if np.any((freqs > fc*1.03)&(freqs < min(fc*1.2, nyq))) else None
        if lo is not None and hi is not None and lo - hi > 25:
            cutoff = fc; break
    ind.append(("Hard spectral cutoff", f"{cutoff} Hz" if cutoff else "none", bool(cutoff and cutoff <= 11025),
                "Many TTS/vocoders emit band-limited audio; a brick-wall cut inside the nominal bandwidth is a weak AI/transcode marker."))
    # 2) Spectral flux regularity (over-smooth temporal dynamics)
    flux = np.sqrt((np.diff(mag, axis=0) ** 2).sum(axis=1))
    cv = float(flux.std() / (flux.mean() + 1e-9))
    ind.append(("Spectral-flux variation (CV)", round(cv, 3), cv < 0.35,
                "Natural speech has bursty spectral change; unusually uniform flux can indicate synthesis."))
    # 3) Noise floor in pauses — synthetic voices often have digital silence / unnaturally clean floor
    frame_e = (mag ** 2).mean(axis=1); thr = np.percentile(frame_e, 15)
    quiet = frame_e <= thr
    floor_db = 10 * np.log10(np.percentile(frame_e[quiet], 50) + 1e-12) if quiet.any() else -120
    digital_silence = float(np.mean(np.abs(x) < 1e-5))
    ind.append(("Noise floor in pauses", f"{floor_db:.0f} dB", digital_silence > 0.05 or floor_db < -95,
                f"Digital-silence fraction {digital_silence*100:.1f}%. Zero-noise gaps are rare in genuine microphone recordings."))
    # 4) Phase / harmonic regularity — pitch jitter (cycle-to-cycle F0 variation) too low
    try:
        seg = x[: sr * 30]; hop = int(sr * 0.01); win = int(sr * 0.04)
        f0s = []
        for s in range(0, len(seg) - win, hop):
            fr = seg[s:s+win] - seg[s:s+win].mean()
            if np.sqrt((fr**2).mean()) < 0.01: continue
            ac = np.correlate(fr, fr, "full")[win-1:]
            lo, hi = int(sr/400), int(sr/70)
            if hi >= len(ac): continue
            k = lo + int(ac[lo:hi].argmax())
            if ac[k] / (ac[0] + 1e-9) > 0.45: f0s.append(sr / k)
        if len(f0s) > 40:
            f0 = np.array(f0s); d = np.abs(np.diff(f0)) / f0[:-1]
            jitter = float(np.median(d))
            ind.append(("Pitch micro-variation (median Δf0)", f"{jitter*100:.2f}%", jitter < 0.003,
                "Real voices show natural micro-variation; ultra-stable pitch is a weak synthesis marker."))
    except Exception: pass
    return ind


def voice_authenticity_assessment(x, sr, meta=None):
    """Heuristic synthetic-vs-natural recording assessment from production-chain traces:
    digitally silent pauses, speech-to-pause contrast, absent room tone, export profile.
    Returns None if the clip is too short. NOT a speaker-level deepfake classifier."""
    n_fft, hop = 2048, 512
    if len(x) < n_fft * 8: return None
    nfr = 1 + (len(x) - n_fft) // hop
    idx = np.arange(n_fft)[None, :] + hop * np.arange(nfr)[:, None]
    rms = np.sqrt((x[idx] ** 2).mean(axis=1)); db = 20 * np.log10(rms + 1e-9)
    speech = db > (db.max() - 30)
    sp_med = float(np.median(db[speech])) if speech.any() else float(db.max())
    q = db <= np.percentile(db, 10)
    floor_db = float(np.median(db[q]))
    gap = sp_med - floor_db
    pause_frac = float((db < sp_med - 35).mean())
    # near-digital-silence runs (>= 80 ms with |x| below ~5 LSB)
    z = np.abs(x) < 1.5e-4
    zc = np.diff(np.concatenate([[0], z.astype(np.int8), [0]]))
    st, en = np.where(zc == 1)[0], np.where(zc == -1)[0]
    ds = sum(int(e - s_) for s_, e in zip(st, en) if (e - s_) / sr >= 0.08) / float(len(x))
    cues = []
    def cue(name, val, pts, direction, note): cues.append({"cue": name, "value": val, "points": pts, "direction": direction, "note": note})
    # synthetic-direction cues
    cue("Digitally silent pauses", f"{ds*100:.1f}% of samples", 0.35 if ds >= 0.02 else (0.15 if ds >= 0.01 else 0.0),
        "synthetic" if ds >= 0.01 else "neutral",
        "TTS engines and noise gates output exact-zero pauses; microphones always capture some room noise.")
    cue("Speech-to-pause contrast", f"{gap:.0f} dB", 0.30 if gap >= 30 else 0.0, "synthetic" if gap >= 30 else "neutral",
        "Real rooms keep pauses within ~10-25 dB of speech level; >30 dB means the background was removed or never existed.")
    cue("Pause noise floor", f"{floor_db:.0f} dBFS", 0.25 if floor_db <= -60 else 0.0, "synthetic" if floor_db <= -60 else "neutral",
        "Quieter than the ambient noise of virtually any real room (typically -50 to -35 dBFS): the background was removed or never existed.")
    # natural-direction cue
    natural = gap < 20 and ds < 0.005
    cue("Continuous ambient noise", f"pause fraction {pause_frac*100:.1f}%", -0.40 if natural else 0.0,
        "natural" if natural else "neutral",
        "Speech sits on an uninterrupted background — typical of a live microphone recording.")
    # export-profile cue (weak)
    m = meta or {}
    prof = (str(m.get("Codec", "")) == "mp3" and str(m.get("Channels (source)", "")) == "1" and
            str(m.get("Encoder tag", "")).lower().startswith("lavf") and 120 <= float(m.get("Bit rate (kb/s)", 0) or 0) <= 136)
    cue("Export profile", "mono MP3, ~128 kb/s, FFmpeg encoder" if prof else "no distinctive profile", 0.05 if prof else 0.0,
        "synthetic" if prof else "neutral",
        "Mono 128 kb/s libmp3lame exports are the typical output of online TTS / batch voice generators (weak, metadata only).")
    score = max(0.0, min(1.0, sum(c["points"] for c in cues)))
    verdict = ("LIKELY AI-GENERATED / SYNTHETIC" if score >= 0.55 else
               "LIKELY NATURAL RECORDING" if score <= 0.2 else "INCONCLUSIVE")
    return {"verdict": verdict, "likelihood": round(score, 2), "cues": cues,
            "gated": bool(ds >= 0.01 or gap >= 30),
            "metrics": {"speech_pause_gap_db": round(gap, 1), "digital_silence_pct": round(ds * 100, 2),
                        "floor_dbfs": round(floor_db, 1), "pause_fraction_pct": round(pause_frac * 100, 1)}}


# ── Voice analyser v2: per-window provenance, mixed-provenance and speaker-change detection ──
def _frame_db(x, sr, frame_s=0.032, hop_s=0.016):
    n = int(sr * frame_s); hop = int(sr * hop_s)
    if len(x) < n * 4: return np.array([]), hop
    nfr = 1 + (len(x) - n) // hop
    idx = np.arange(n)[None, :] + hop * np.arange(nfr)[:, None]
    return 20 * np.log10(np.sqrt((x[idx] ** 2).mean(axis=1)) + 1e-9), hop


def voice_provenance_windows(x, sr, win_s=4.0, hop_s=2.0):
    """Label each window 'synthetic-like' / 'natural-like' / 'uncertain' from production traces
    (digitally silent or extremely clean pauses vs continuous ambient noise)."""
    db, hop = _frame_db(x, sr)
    if len(db) == 0: return []
    fps = sr / hop; wf = int(win_s * fps); sf = int(hop_s * fps)
    z = np.abs(x) < 1.5e-4
    wins = []
    for s in range(0, max(1, len(db) - wf + 1), sf):
        seg = db[s:s + wf]
        if len(seg) < wf * 0.8: break
        floor = float(np.percentile(seg, 10)); peak = float(np.percentile(seg, 90)); contrast = peak - floor
        a, b = int(s * hop), int((s + wf) * hop)
        dsr = float(z[a:b].mean())
        if (floor <= -62 or dsr >= 0.01) and contrast >= 25: lab = "synthetic-like"
        elif floor >= -45 and contrast < 18: lab = "natural-like"      # speech sits on continuous background
        else: lab = "uncertain"
        wins.append({"start": round(s / fps, 2), "end": round((s + wf) / fps, 2), "label": lab,
                     "floor_db": round(floor, 1), "contrast_db": round(contrast, 1), "digital_silence_pct": round(dsr * 100, 1)})
    return wins


def _f0_envelope_track(x, sr, max_s=60):
    """Per-frame f0 (FFT autocorrelation) and 24-band log spectral envelope for voiced frames."""
    n = int(sr * 0.04); hop = int(sr * 0.02)
    x = x[: int(sr * max_s)]
    if len(x) < n * 10: return np.array([]), np.array([]), np.zeros((0, 24))
    lo, hi = int(sr / 400), int(sr / 70)
    t, f0, env = [], [], []
    win = np.hanning(n)
    for s in range(0, len(x) - n, hop):
        fr = x[s:s + n]
        if np.sqrt((fr ** 2).mean()) < 0.01: continue
        f = (fr - fr.mean()) * win
        spec = np.fft.rfft(f, 2 * n); ac = np.fft.irfft(spec * np.conj(spec))[:n]
        if hi >= len(ac) or ac[0] <= 0: continue
        k = lo + int(ac[lo:hi].argmax())
        if ac[k] / ac[0] > 0.5:
            mag = np.abs(np.fft.rfft(f, 1024))[:512]
            env.append(np.log(mag.reshape(24, -1)[:, :21].mean(axis=1) + 1e-6) if 512 % 24 == 0 else np.log(np.array([m.mean() for m in np.array_split(mag, 24)]) + 1e-6))
            t.append(s / sr); f0.append(sr / k)
    return np.array(t), np.array(f0), np.array(env) if env else np.zeros((0, 24))


def voice_change_detection(x, sr, win_s=4.0):
    """Detects a sustained change of pitch register + spectral envelope: different speaker or voice conversion."""
    t, f0, env = _f0_envelope_track(x, sr)
    if len(t) < 120: return None
    edges = np.arange(0, t.max() + win_s, win_s)
    feats = []
    for a, b in zip(edges[:-1], edges[1:]):
        m = (t >= a) & (t < b)
        if m.sum() >= 25:
            e = env[m].mean(axis=0); e = e - e.mean()
            feats.append((a, b, float(np.median(f0[m])), e))
    if len(feats) < 4: return None
    lf = np.array([np.log2(f[2]) for f in feats])
    order = np.argsort(lf); srt = lf[order]
    gaps = np.diff(srt); gi = int(gaps.argmax())
    out = {"windows": len(feats), "f0_median_hz": round(float(2 ** np.median(lf)), 1), "changed": [],
           "f0_by_window": [round(float(2 ** v), 1) for v in lf], "largest_pitch_gap_octaves": round(float(gaps[gi]), 2)}
    lo_idx, hi_idx = list(order[:gi + 1]), list(order[gi + 1:])
    # two coherent registers: each >= 2 windows, separated by > 0.45 octave (natural intonation stays well below this)
    if gaps[gi] > 0.45 and len(lo_idx) >= 2 and len(hi_idx) >= 2:
        e1 = np.mean([feats[i][3] for i in lo_idx], axis=0); e2 = np.mean([feats[i][3] for i in hi_idx], axis=0)
        dist = float(np.sqrt(((e1 - e2) ** 2).mean()))
        if dist > 0.15:
            minor = lo_idx if len(lo_idx) < len(hi_idx) else hi_idx if len(hi_idx) < len(lo_idx) else \
                    (lo_idx if feats[lo_idx[0]][0] > feats[hi_idx[0]][0] else hi_idx)     # tie → the later group
            out["changed"] = [{"start": round(feats[i][0], 2), "end": round(feats[i][1], 2), "f0_hz": round(feats[i][2], 1)} for i in sorted(minor)]
            out["envelope_distance"] = round(dist, 2)
            out["groups"] = {"low_register": len(lo_idx), "high_register": len(hi_idx)}
    return out


def effective_bandwidth(x, sr):
    n = 2048; hop = 1024
    if len(x) < n * 4: return None
    nfr = 1 + (len(x) - n) // hop; idx = np.arange(n)[None, :] + hop * np.arange(nfr)[:, None]
    S = np.abs(np.fft.rfft(x[idx] * np.hanning(n), axis=1)); le = np.log(S.sum(1) + 1e-9)
    act = le > np.percentile(le, 60)
    m = (S[act] ** 2).mean(axis=0); f = np.fft.rfftfreq(n, 1 / sr)
    c = np.cumsum(m) / m.sum()
    return float(f[min(len(f) - 1, np.searchsorted(c, 0.999))])


def _audio_risk(res: Dict) -> Dict:
    """Overall risk for audio: aggregated findings, overridden by the voice-authenticity verdict."""
    va = res.get("voice_assessment"); risk = forensic_risk_score(res["findings"])
    if va and va.get("mixed"):
        return {"score": max(risk["score"], 75), "label": "MIXED NATURAL + SYNTHETIC SPEECH"}
    if va and va["likelihood"] >= 0.55:         # a recording that is probably synthetic fails "genuine speech" outright
        return {"score": max(risk["score"], int(round(55 + 40 * (va["likelihood"] - 0.55) / 0.45))),
                "label": "LIKELY SYNTHETIC VOICE"}
    if va and va["verdict"].startswith("LIKELY NATURAL") and risk["score"] < 30:
        return {"score": risk["score"], "label": "NO STRONG INDICATORS (natural-recording cues)"}
    return risk


def analyze_audio_advanced(path: str, progress=None) -> Dict:
    """Detect edits, splices, re-recording, and indicators of synthetic voice.
    Highlights suspicious time segments."""
    if not HAS_NUMPY: raise RuntimeError("NumPy required: pip install numpy")
    hashes = compute_hashes(path)
    x, sr, meta, x_multi = _read_audio_any(path)
    if len(x) < sr: raise RuntimeError("Audio shorter than one second.")
    dur = len(x) / sr
    meta.update({"Sample rate (Hz)": sr, "Duration (s)": round(dur, 2), "SHA-256": hashes.get("sha256", ""),
                 "File size": fmt_size(os.path.getsize(path))})
    findings, segments = [], []        # segments: {start,end,reason,score}

    # ---- container / codec metadata and timestamps
    probe = _ffprobe(path)
    ts_info = {}
    try:
        st0 = next((st for st in probe.get("streams", []) if st.get("codec_type") == "audio"), {})
        fmt = probe.get("format", {}) or {}; tags = fmt.get("tags") or {}
        if st0.get("codec_name"): meta["Codec"] = st0["codec_name"]
        if st0.get("channels"): meta["Channels (source)"] = st0["channels"]
        br = st0.get("bit_rate") or fmt.get("bit_rate")
        if br: meta["Bit rate (kb/s)"] = round(int(br) / 1000)
        enc = tags.get("encoder") or tags.get("ENCODER") or ""
        if enc: meta["Encoder tag"] = enc
        for k in ("title", "artist", "album", "comment", "date", "creation_time", "software"):
            if tags.get(k): meta[f"Tag: {k}"] = str(tags[k])[:120]
        ct = tags.get("creation_time")
        if ct:
            ts_info["Container creation"] = str(ct)
            cdt = _parse_exif_dt(str(ct).replace("T", " ").replace("Z", "")[:19])
            if cdt and cdt > datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(minutes=10):
                findings.append(_mf("Timestamp", "High", "High", "Audio creation time is in the future", str(ct)))
    except Exception as e: logger.debug("audio meta: %s", e)
    ts_info["Filesystem modified"] = str(datetime.datetime.fromtimestamp(os.stat(path).st_mtime))
    va = voice_authenticity_assessment(x, sr, meta)
    gated = bool(va and va["gated"])

    # ---- framewise features
    n_fft, hop = 1024, 256
    mag = _stft_mag(x, n_fft, hop); t_axis = (np.arange(mag.shape[0]) * hop + n_fft / 2) / sr
    frame_rms = np.sqrt((mag ** 2).mean(axis=1) / n_fft)
    log_rms = 20 * np.log10(frame_rms + 1e-9)

    # (1) Digital silence / hard muting (edited gaps)
    z = np.abs(x) < 1e-5
    runs = []; i = 0
    zc = np.diff(np.concatenate([[0], z.astype(np.int8), [0]]))
    starts = np.where(zc == 1)[0]; ends = np.where(zc == -1)[0]
    for s, e in zip(starts, ends):
        if (e - s) / sr >= 0.05: runs.append((float(s / sr), float(e / sr)))
    if runs and gated:
        findings.append(_mf("Audio integrity", "Informational", "High", "Pauses are digitally silent (gated audio)",
            f"{len(runs)} pauses consist of exact/near-zero samples with no room tone. This is characteristic of "
            "synthetic speech or heavy noise-gating; it is treated as a voice-authenticity cue below, and "
            "cut-point / room-tone tests are not meaningful on such audio so they were skipped."))
    elif runs:
        for s, e in runs[:40]: segments.append({"start": float(s), "end": float(e), "reason": "Digital silence (exact zeros)", "score": 0.6})
        findings.append(_mf("Audio edit", "Review" if len(runs) < 4 else "High", "Moderate",
            "Digital silence / muted gaps",
            f"{len(runs)} stretch(es) of exactly-zero samples (≥50 ms), e.g. "
            f"{[(round(a,2), round(b,2)) for a,b in runs[:5]]}. Real microphones record room noise; exact zeros indicate cut or muted audio.",
            time_range=[(round(a,2), round(b,2)) for a, b in runs[:30]]))

    if not gated:
        # (2) Abrupt discontinuities (cut points): sample jump + sudden background change
        d = np.abs(np.diff(x)); thr = max(0.25, float(np.percentile(d, 99.99)) * 0.6)
        jump_idx = np.where(d > thr)[0]
        # cluster
        cuts = []
        for j in jump_idx:
            if not cuts or j - cuts[-1] > sr * 0.05: cuts.append(int(j))
        # Keep only jumps not inside loud/clipped speech: compare local RMS before vs after
        real_cuts = []
        for j in cuts:
            a = x[max(0, j - 800): j]; b = x[j + 1: j + 801]
            if len(a) < 200 or len(b) < 200: continue
            ra, rb = np.sqrt((a ** 2).mean()) + 1e-9, np.sqrt((b ** 2).mean()) + 1e-9
            if abs(20 * np.log10(ra / rb)) > 6 or d[j] > 0.6: real_cuts.append(j)
        if real_cuts:
            for j in real_cuts[:40]: segments.append({"start": j/sr - .05, "end": j/sr + .05, "reason": "Waveform discontinuity", "score": 0.6})
            findings.append(_mf("Audio edit", "Review", "Low", "Abrupt waveform discontinuities (possible cut points)",
                f"{len(real_cuts)} discontinuities at ~{[round(j/sr,2) for j in real_cuts[:8]]} s. Clipping or plosives mimic this.",
                time_range=[(round(j/sr-.05,2), round(j/sr+.05,2)) for j in real_cuts[:30]]))

        # (3) Background-noise (room tone) discontinuity across the file: noise-floor change points
        win = int(0.5 * sr / hop)       # 0.5 s windows of frames
        nf_t, nf_v = [], []
        for s in range(0, len(frame_rms) - win, max(1, win // 2)):
            w_ = log_rms[s:s+win]
            nf_v.append(float(np.percentile(w_, 10))); nf_t.append(float(t_axis[s]))
        if len(nf_v) >= 8:
            nf = np.array(nf_v); dn = np.abs(np.diff(nf))
            med = np.median(dn); mad = np.median(np.abs(dn - med)) + 1e-6
            pts = np.where((dn > med + 6 * 1.4826 * mad) & (dn > 6.0))[0]
            pts = np.array([p for p in pts if 1.0 < nf_t[p] < dur - 1.5], dtype=int)      # ignore start/end edge effects
            if len(pts):
                for p in pts[:30]: segments.append({"start": nf_t[p], "end": nf_t[p+1], "reason": "Background-noise level jump", "score": 0.55})
                findings.append(_mf("Audio edit", "Review", "Moderate" if len(pts) <= 6 else "Low",
                    "Background noise (room tone) changes abruptly",
                    f"{len(pts)} step changes in the noise floor at ≈{[round(nf_t[p],1) for p in pts[:8]]} s. "
                    "Splicing recordings from different places/times shows this; so does AGC / noise gating.",
                    time_range=[(round(nf_t[p],2), round(nf_t[p+1],2)) for p in pts[:30]]))

        # (4) Spectral-profile discontinuity (different mic/channel/codec across the clip)
        seg_len = int(1.0 * sr / hop)
        if mag.shape[0] > seg_len * 4:
            prof = []; times = []
            for s in range(0, mag.shape[0] - seg_len, seg_len):
                pm = np.log(mag[s:s+seg_len].mean(axis=0) + 1e-8)
                # coarse 32-band
                prof.append(pm[:512].reshape(32, 16).mean(axis=1)); times.append(float(t_axis[s]))
            prof = np.array(prof)
            dist = np.sqrt(((prof[1:] - prof[:-1]) ** 2).mean(axis=1))
            med = np.median(dist); mad = np.median(np.abs(dist - med)) + 1e-6
            pts = np.where((dist > med + 6 * 1.4826 * mad) & (dist > 1.2))[0]
            if len(pts):
                for p in pts[:20]: segments.append({"start": times[p], "end": times[p+1] + 1.0, "reason": "Spectral profile change", "score": 0.5})
                findings.append(_mf("Audio edit", "Review", "Low", "Spectral signature changes between segments",
                    f"Spectral envelope shifts at ≈{[round(times[p+1],1) for p in pts[:8]]} s — different microphone, "
                    "channel, codec chain or inserted segment. Speaker changes also alter spectra.",
                    time_range=[(round(times[p+1], 2), round(times[p+1]+1.0, 2)) for p in pts[:20]]))

    # (5) Electric-network-frequency (ENF) continuity (50/60 Hz hum phase/frequency) — a classic edit test
    try:
        enf_report = _enf_continuity(x, sr)
        if enf_report:
            meta["ENF (mains hum) base"] = f"{enf_report['base']} Hz"
            if enf_report["breaks"]:
                for b in enf_report["breaks"][:15]:
                    segments.append({"start": b - 0.5, "end": b + 0.5, "reason": "Mains-hum (ENF) discontinuity", "score": 0.75})
                findings.append(_mf("Audio edit", "High", "Moderate", "Mains-hum (ENF) frequency discontinuity",
                    f"The {enf_report['base']} Hz hum trace jumps at ≈{[round(b,1) for b in enf_report['breaks'][:6]]} s. "
                    "ENF should drift smoothly; sudden jumps indicate deleted/inserted audio.",
                    time_range=[(round(b-.5,2), round(b+.5,2)) for b in enf_report['breaks'][:15]]))
            else:
                meta["ENF continuity"] = "continuous"
    except Exception as e: logger.debug("ENF: %s", e)

    # (6) Re-encoding / bandwidth footprint
    mean_spec = mag.mean(axis=0); freqs = np.fft.rfftfreq(n_fft, 1.0 / sr)
    db = 20 * np.log10(mean_spec / (mean_spec.max() + 1e-9) + 1e-9)
    above = freqs > 15000
    if sr >= 44100 and above.any() and db[above].mean() < -75:
        findings.append(_mf("Audio edit", "Informational", "Moderate", "Spectrum cut at ~16 kHz (lossy-codec footprint)",
            "No energy above ~16 kHz in a 44.1/48 kHz file: typical of MP3/AAC transcoded to WAV, i.e. file "
            "has been re-encoded at least once after original capture."))

    # (7) Clipping / dynamic range
    clip = float(np.mean(np.abs(x) > 0.999))
    if clip > 0.005:
        findings.append(_mf("Audio quality", "Informational", "High", "Clipping present",
            f"{clip*100:.2f}% of samples at full scale — can produce false discontinuity alerts."))

    # (8) Repeated segments (copy-paste of audio): normalised cross-correlation on envelope + hash
    try:
        rep = _audio_repeats(x, sr)
        if rep:
            for a, b in rep[:10]:
                segments.append({"start": b, "end": b + 1.0, "reason": f"Identical to audio at {a:.2f}s", "score": 0.8})
            findings.append(_mf("Audio edit", "High", "Moderate", "Duplicated (copy-pasted) audio segments",
                f"{len(rep)} one-second blocks are near-identical to earlier blocks (e.g. {[(round(a,1), round(b,1)) for a,b in rep[:4]]}). "
                "Real ambient/speech audio never repeats sample-for-sample.",
                time_range=[(round(b,2), round(b+1.0,2)) for a, b in rep[:20]]))
    except Exception as e: logger.debug("repeat: %s", e)

    # (9) Synthetic-voice assessment (heuristic, explicitly labelled)
    ai_ind = [(n, v, bool(f_), e) for n, v, f_, e in _ai_voice_indicators(x, sr)]
    ai_score = 0.0
    if va:
        for c in va["cues"]:
            ai_ind.append((c["cue"], c["value"], c["direction"] == "synthetic", c["note"]))
        ai_score = va["likelihood"]
        sev, conf = (("High", "Moderate") if ai_score >= 0.7 else ("Review", "Moderate") if ai_score >= 0.55 else ("Review", "Low") if ai_score >= 0.4 else
                     ("Informational", "Low"))
        findings.append(_mf("Voice authenticity", sev, conf,
            f"Voice assessment: {va['verdict']} (synthetic likelihood {ai_score:.2f})",
            "; ".join(c["cue"] + " = " + str(c["value"]) for c in va["cues"] if c["direction"] == "synthetic") or
            "No synthetic-production cues; continuous natural background present.",
        ))
    findings.append(_mf("Voice authenticity", "Not determined", "None",
        "Heuristic only — not a validated deepfake classifier",
        "The assessment reads production-chain traces (silence gating, noise floor, export profile), not the speaker's "
        "voice. Clean studio recordings with a noise gate can look synthetic, and synthetic audio mixed with noise can "
        "look natural. For court use obtain an independently validated voice-forensics system and a human examiner."))

    # (9b) Voice v2: per-window provenance, mixed-provenance, speaker change, bandwidth
    voice_windows, voice_change = [], None
    try:
        bwh = effective_bandwidth(x, sr)
        if bwh: meta["Effective bandwidth (Hz)"] = int(bwh)
        voice_windows = voice_provenance_windows(x, sr)
        labelled = [w for w in voice_windows if w["label"] != "uncertain"]
        syn = [w for w in labelled if w["label"] == "synthetic-like"]; nat = [w for w in labelled if w["label"] == "natural-like"]
        if len(syn) >= 2 and len(nat) >= 2 and min(len(syn), len(nat)) >= 0.15 * len(labelled):
            minority, mname = (syn, "synthetic-like") if len(syn) < len(nat) else (nat, "natural-like")
            switches = [round(b["start"], 1) for a, b in zip(labelled, labelled[1:]) if a["label"] != b["label"]]
            for w in minority: segments.append({"start": w["start"], "end": w["end"], "score": 0.7,
                                                "reason": f"Minority provenance: {mname} window (floor {w['floor_db']} dB)"})
            findings.append(_mf("Voice authenticity", "High", "Moderate",
                "Mixed provenance: natural-recording and synthetic-speech sections in one file",
                f"{len(nat)} windows carry continuous ambient noise (natural-like) while {len(syn)} windows have silent, "
                f"noise-free pauses (synthetic-like); the character switches at ≈{switches[:6]} s. A genuine continuous "
                "recording keeps one noise character — consistent with spliced or partly AI-generated speech.",
                time_range=[(w["start"], w["end"]) for w in minority[:20]]))
            if va: va["mixed"] = True; va["verdict"] = "MIXED PROVENANCE (natural + synthetic sections)"
        voice_change = voice_change_detection(x, sr)
        if voice_change and voice_change["changed"]:
            ch = voice_change["changed"]
            for w in ch: segments.append({"start": w["start"], "end": w["end"], "score": 0.55,
                                          "reason": f"Different voice register (f0 {w['f0_hz']} Hz vs file median {voice_change['f0_median_hz']} Hz)"})
            findings.append(_mf("Voice authenticity", "Review", "Low", "Speaker / voice change within the recording",
                f"{len(ch)} windows sit in a different pitch register (≈{[w['f0_hz'] for w in ch][:4]} Hz vs file median "
                f"{voice_change['f0_median_hz']} Hz) with a distinct spectral envelope (distance {voice_change['envelope_distance']}). "
                "Indicates a second speaker, a pitch-shifted/voice-converted passage, or inserted audio. Dialogue also produces this.",
                time_range=[(w["start"], w["end"]) for w in ch[:20]]))
    except Exception as e: logger.debug("voice v2: %s", e)

    if not [f for f in findings if f["severity"] in ("Review", "High", "Critical")]:
        findings.insert(0, _mf("Audio integrity", "Informational", "Low", "No signal anomaly flagged",
            "No edit signatures found. Does not prove authenticity."))

    # ---- merge/sort suspicious segments
    segments.sort(key=lambda s: s["start"])
    merged = []
    for s in segments:
        s["start"] = max(0.0, s["start"]); s["end"] = min(dur, s["end"])
        if merged and s["start"] <= merged[-1]["end"] + 0.25:
            m = merged[-1]; m["end"] = max(m["end"], s["end"])
            if s["reason"] not in m["reason"]: m["reason"] += " + " + s["reason"]
            m["score"] = min(1.0, max(m["score"], s["score"]) + 0.1)
        else: merged.append(dict(s))
    for m in merged:
        m["start"] = round(m["start"], 2); m["end"] = round(m["end"], 2); m["score"] = round(m["score"], 2)

    # timeline series for dashboard waveform
    nbins = min(1200, len(x) // 100 or 1)
    chunk = len(x) // nbins
    envelope = [float(np.abs(x[i*chunk:(i+1)*chunk]).max()) for i in range(nbins)]
    risk = _audio_risk({"findings": findings, "voice_assessment": va})
    try:
        fh = max(1, int(0.1 * sr / hop)); nb = mag.shape[0] // fh
        fpv = np.log(mag[:nb * fh, :504].reshape(nb, fh, 24, 21).mean(axis=(1, 3)) + 1e-6).astype(np.float32)
    except Exception: fpv = np.zeros((0, 24), np.float32)
    return {"media_type": "audio", "path": os.path.abspath(path), "sha256": hashes.get("sha256", ""),
            "_fp": {"kind": "audio", "v": fpv},
            "metadata": meta, "findings": findings, "risk": risk,
            "suspicious_segments": merged, "voice_assessment": va, "timestamps": ts_info,
            "voice_windows": voice_windows, "voice_change": voice_change,
            "ai_voice_indicators": [
                {"indicator": n, "value": str(v), "flagged": bool(f_), "note": e} for n, v, f_, e in ai_ind],
            "ai_voice_indicator_score": round(ai_score, 2), "envelope": envelope, "duration": dur,
            "limitations": ["Segment highlights are triage pointers, not proof of editing.",
                            "AI-voice indicators are weak statistical cues; no validated deepfake classifier is bundled.",
                            "Non-WAV inputs are decoded through ffmpeg; the original file is never modified."]}


def _enf_continuity(x, sr):
    """Track ~50/60 Hz mains-hum frequency over time via STFT; detect sudden jumps."""
    if sr < 400: return None
    # decimate to 1 kHz for speed
    q = max(1, sr // 1000)
    y = x[: len(x) // q * q].reshape(-1, q).mean(axis=1); fs = sr / q
    if len(y) < fs * 8: return None
    n_fft = int(fs * 4); hop = int(fs * 0.5)
    win = np.hanning(n_fft)
    best = None
    for base in (50.0, 60.0):
        band = (base - 1.0, base + 1.0)
        freqs = np.fft.rfftfreq(n_fft * 8, 1 / fs)
        sel = (freqs >= band[0]) & (freqs <= band[1])
        track, energy = [], []
        for s in range(0, len(y) - n_fft, hop):
            sp = np.abs(np.fft.rfft(y[s:s+n_fft] * win, n=n_fft * 8))
            seg = sp[sel]
            if seg.size == 0: continue
            k = int(seg.argmax()); track.append(freqs[sel][k]); energy.append(seg[k] / (sp.mean() + 1e-12))
        if track:
            e = float(np.median(energy))
            if best is None or e > best[0]: best = (e, base, np.array(track))
    if best is None or best[0] < 6.0: return None     # no clear hum
    _, base, track = best
    dt = np.abs(np.diff(track))
    thr = max(0.08, np.median(dt) + 8 * 1.4826 * (np.median(np.abs(dt - np.median(dt))) + 1e-4))
    breaks = [(i + 1) * hop / fs + n_fft / fs / 2 for i in np.where(dt > thr)[0]]
    return {"base": base, "breaks": breaks}


def _audio_repeats(x, sr):
    """Find near-identical 1-second blocks (copy-paste) using hashed coarse waveform + correlation check."""
    L = sr; step = sr // 2
    sigs = []
    for s in range(0, len(x) - L, step):
        blk = x[s:s+L]
        if np.sqrt((blk ** 2).mean()) < 0.003: sigs.append(None); continue
        sigs.append(blk)
    out = []
    # bucket by coarse energy signature to avoid O(n^2) on long files
    buckets = {}
    for i, blk in enumerate(sigs):
        if blk is None: continue
        sub = blk[: L // 64 * 64].reshape(64, -1)
        key = tuple((np.sqrt((sub ** 2).mean(axis=1))[::8] * 40).astype(int))
        buckets.setdefault(key, []).append(i)
    for key, idxs in buckets.items():
        for a_i in range(len(idxs)):
            for b_i in range(a_i + 1, len(idxs)):
                a, b = idxs[a_i], idxs[b_i]
                if (b - a) * step < L * 1.5: continue
                A, B = sigs[a], sigs[b]
                c = float(np.dot(A, B) / (np.linalg.norm(A) * np.linalg.norm(B) + 1e-12))
                if c > 0.9995: out.append((a * step / sr, b * step / sr))
    return out

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
