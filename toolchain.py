# -*- coding: utf-8 -*-
"""CyberDrishti - ffmpeg/ffprobe/OCR/audio-decoder layer with automatic fallbacks."""
from .image_forensics import *  # noqa: F401,F403

# ── Video / CCTV frame integrity ─────────────────────────────────────────────
# ══════════════════════════════════════════════════════════════════════════════
# SECTION 6A — TOOLCHAIN LAYER (ffmpeg / ffprobe / OCR / audio decoders with automatic fallbacks)
#   Goal: identical results on any machine, and an explicit "incomplete analysis" warning whenever
#   a check cannot run — never a silently "clean" result.
# ══════════════════════════════════════════════════════════════════════════════
import shutil
_TOOL_CACHE: Dict[str, object] = {}
_SKIPPED: List[str] = []          # checks skipped during the current analysis


def _skip(msg: str):
    if msg not in _SKIPPED: _SKIPPED.append(msg)


def find_ffmpeg() -> Optional[str]:
    """System ffmpeg → pip-bundled ffmpeg (imageio-ffmpeg) → common Windows install folders."""
    if "ffmpeg" in _TOOL_CACHE: return _TOOL_CACHE["ffmpeg"]
    p = shutil.which("ffmpeg")
    if not p:
        try:
            import imageio_ffmpeg
            p = imageio_ffmpeg.get_ffmpeg_exe()
        except Exception: p = None
    if not p:
        for c in (r"C:\ffmpeg\bin\ffmpeg.exe", r"C:\Program Files\ffmpeg\bin\ffmpeg.exe",
                  r"C:\Program Files (x86)\ffmpeg\bin\ffmpeg.exe", "/usr/local/bin/ffmpeg", "/opt/homebrew/bin/ffmpeg"):
            if os.path.exists(c): p = c; break
    _TOOL_CACHE["ffmpeg"] = p
    return p


def find_ffprobe() -> Optional[str]:
    if "ffprobe" in _TOOL_CACHE: return _TOOL_CACHE["ffprobe"]
    p = shutil.which("ffprobe")
    if not p:
        ff = find_ffmpeg()
        if ff:
            cand = os.path.join(os.path.dirname(ff), "ffprobe" + (".exe" if ff.lower().endswith(".exe") else ""))
            if os.path.exists(cand): p = cand
    _TOOL_CACHE["ffprobe"] = p
    return p


def _parse_ffmpeg_info(text: str) -> Dict:
    """Build an ffprobe-like dict from `ffmpeg -i FILE` stderr (used when ffprobe is not installed)."""
    out = {"format": {"tags": {}}, "streams": []}
    fmt = out["format"]
    m = re.search(r"Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?),\s*start:\s*([\d.\-]+),\s*bitrate:\s*(\d+)\s*kb/s", text)
    if m:
        fmt["duration"] = str(int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3)))
        fmt["bit_rate"] = str(int(m.group(5)) * 1000)
    else:
        m = re.search(r"Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)", text)
        if m: fmt["duration"] = str(int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3)))
    fm = re.search(r"Input #0,\s*([^,]+(?:,[^,]+)*?),\s*from", text)
    if fm: fmt["format_name"] = fm.group(1).strip()
    # metadata blocks: top-level (indent 2) belongs to format; "Stream" blocks hold their own
    lines = text.splitlines(); cur = None; in_meta = False; streams = []
    for ln in lines:
        sm = re.match(r"\s*Stream #\d+:\d+(?:\[[^\]]*\])?(?:\(([^)]*)\))?[^:]*:\s*(Video|Audio|Subtitle|Data):\s*(.*)", ln)
        if sm:
            kind = sm.group(2).lower(); rest = sm.group(3)
            st = {"codec_type": kind, "tags": {}}
            st["codec_name"] = rest.split(" ")[0].strip(",")
            pm = re.match(r"[\w\-]+ \(([^)]*)\)", rest)
            if pm and kind == "video": st["profile"] = pm.group(1)
            if kind == "video":
                r = re.search(r"(\d{2,5})x(\d{2,5})", rest)
                if r: st["width"], st["height"] = int(r.group(1)), int(r.group(2))
                f = re.search(r"([\d.]+)\s*fps", rest); t = re.search(r"([\d.]+)\s*tbr", rest)
                if f: st["avg_frame_rate"] = f"{float(f.group(1))}/1"
                if t: st["r_frame_rate"] = f"{float(t.group(1))}/1"
                elif f: st["r_frame_rate"] = f"{float(f.group(1))}/1"
            if kind == "audio":
                r = re.search(r"(\d+)\s*Hz", rest)
                if r: st["sample_rate"] = r.group(1)
                ch = re.search(r"Hz,\s*([^,]+),", rest)
                if ch:
                    c = ch.group(1).strip().lower()
                    st["channels"] = {"mono": 1, "stereo": 2, "5.1": 6, "7.1": 8}.get(c, int(c.split()[0]) if c[:1].isdigit() else 2)
            b = re.search(r"(\d+)\s*kb/s", rest)
            if b: st["bit_rate"] = str(int(b.group(1)) * 1000)
            streams.append(st); cur = st; in_meta = False; continue
        if re.match(r"\s*Metadata:\s*$", ln): in_meta = True; continue
        km = re.match(r"\s{4,}([\w\-\.]+)\s*:\s?(.*)$", ln)
        if in_meta and km:
            (cur["tags"] if cur is not None else fmt["tags"])[km.group(1)] = km.group(2).strip()
        elif re.match(r"^\s*Input #0", ln): cur = None; in_meta = False
        elif re.match(r"^\s{2}\S", ln) and not ln.strip().startswith("Stream"): 
            if not re.match(r"\s*Metadata:", ln): in_meta = False if not ln.strip().startswith("Duration") else in_meta
    out["streams"] = streams
    return out


def _ffprobe(path):
    """ffprobe JSON if available; otherwise an equivalent dict parsed from `ffmpeg -i`; {} if neither exists."""
    fp = find_ffprobe()
    try:
        if fp:
            r = subprocess.run([fp, "-v", "quiet", "-print_format", "json", "-show_format", "-show_streams", path],
                               capture_output=True, text=True, timeout=60)
            if r.returncode == 0: return json.loads(r.stdout)
        ff = find_ffmpeg()
        if ff:
            r = subprocess.run([ff, "-hide_banner", "-i", path], capture_output=True, text=True, timeout=60)
            return _parse_ffmpeg_info(r.stderr or "")
    except Exception as e:
        logger.debug("probe: %s", e)
    _skip("Container metadata (codecs, creation time, encoder): ffmpeg/ffprobe not found — run `pip install imageio-ffmpeg`")
    return {}


def decode_audio_native(path: str):
    """Decode any supported audio to mono float32 at its native sample rate.
    Order: ffmpeg → miniaudio (pip, no binaries) → soundfile. Returns (x, sr, decoder_name)."""
    ff = find_ffmpeg()
    if ff:
        tmp = os.path.join(tempfile.gettempdir(), f"cd_dec_{uuid.uuid4().hex}.wav")
        try:
            r = subprocess.run([ff, "-y", "-v", "error", "-i", path, "-vn", "-ac", "1", "-c:a", "pcm_s16le", tmp],
                               capture_output=True, timeout=300)
            if r.returncode == 0 and os.path.exists(tmp):
                with wave.open(tmp, "rb") as wf:
                    sr = wf.getframerate(); raw = wf.readframes(wf.getnframes())
                return np.frombuffer(raw, np.int16).astype(np.float32) / 32768.0, sr, "ffmpeg"
        except Exception as e: logger.debug("ffmpeg decode: %s", e)
        finally:
            try: os.remove(tmp)
            except OSError: pass
    try:
        import miniaudio
        info = miniaudio.get_file_info(path)
        d = miniaudio.decode_file(path, output_format=miniaudio.SampleFormat.SIGNED16, nchannels=1, sample_rate=info.sample_rate)
        return np.asarray(d.samples, dtype=np.float32) / 32768.0, info.sample_rate, "miniaudio"
    except Exception as e: logger.debug("miniaudio: %s", e)
    try:
        import soundfile as sf
        x, sr = sf.read(path, dtype="float32", always_2d=True)
        return x.mean(axis=1), sr, "soundfile"
    except Exception as e: logger.debug("soundfile: %s", e)
    raise RuntimeError("Cannot decode this audio format. Install a decoder: `pip install imageio-ffmpeg miniaudio`")


def environment_report() -> Dict:
    """Which engines are available, with the install command for anything missing."""
    rep = {}
    def add(name, ok, detail, fix=""): rep[name] = {"ok": bool(ok), "detail": detail, "fix": fix}
    add("NumPy", HAS_NUMPY, "pixel / signal analysis", "pip install numpy")
    add("OpenCV", HAS_CV2, "video frame analysis", "pip install opencv-python-headless")
    add("Pillow", HAS_PIL, "image analysis", "pip install Pillow")
    ff = find_ffmpeg()
    add("ffmpeg", bool(ff), (("bundled via imageio-ffmpeg" if ff and "imageio" in ff else "system") + f": {ff}") if ff else "not found — audio/video decoding limited",
        "pip install imageio-ffmpeg")
    fp = find_ffprobe()
    add("ffprobe", bool(fp) or bool(ff), "system" if fp else ("emulated from ffmpeg" if ff else "not found"), "pip install imageio-ffmpeg")
    ocr = "none"
    try:
        import pytesseract; pytesseract.get_tesseract_version(); ocr = "Tesseract"
    except Exception:
        try:
            import rapidocr_onnxruntime; ocr = "RapidOCR"
        except Exception: pass
    add("Clock OCR", ocr != "none", ocr if ocr != "none" else "burned-in CCTV clock check unavailable", "pip install rapidocr-onnxruntime")
    try:
        import miniaudio; add("Audio decoder (no ffmpeg)", True, "miniaudio")
    except Exception: add("Audio decoder (no ffmpeg)", bool(ff), "ffmpeg only" if ff else "none", "pip install miniaudio")
    for mod, label, fix in (("pypdf", "PDF forensics", "pip install pypdf"), ("olefile", "Legacy .xls/.doc forensics", "pip install olefile"),
                            ("scipy", "Fast clone detection", "pip install scipy"), ("openpyxl", "Excel reading", "pip install openpyxl")):
        try: __import__(mod); add(label, True, mod)
        except Exception: add(label, False, f"{mod} missing (reduced detail)", fix)
    return rep


def environment_summary() -> str:
    rep = environment_report()
    return "  |  ".join(f"{'✓' if v['ok'] else '✗'} {k}" for k, v in rep.items())


_TS_RX = [
    ("ymd", re.compile(r"(20\d{2})\D{0,2}(\d{2})\D{0,2}(\d{2})\D{0,3}(\d{2})\D{0,2}(\d{2})\D{0,2}(\d{2})")),
    ("dmy", re.compile(r"(\d{2})\D{0,2}(\d{2})\D{0,2}(20\d{2})\D{0,3}(\d{2})\D{0,2}(\d{2})\D{0,2}(\d{2})")),
]

_PLACEHOLDER_YEAR = 1900

def _parse_overlay_ts(text):
    """Parse a burned-in clock. The HH:MM:SS part is trusted; if the date digits were mis-read by OCR the
    date is returned as a 1900-01-01 placeholder (repaired later from the majority of valid reads)."""
    t = (text or "").strip()
    tm = re.search(r"(\d{2})\s?[:;.]\s?(\d{2})\s?[:;.]\s?(\d{2})", t)
    if not tm: return None
    hh, mi, ss = int(tm.group(1)), int(tm.group(2)), int(tm.group(3))
    if hh > 23 or mi > 59 or ss > 59: return None
    prefix = re.sub(r"\s", "", t[:tm.start()])
    for kind, rx in (("ymd", re.compile(r"(20\d{2})\D{0,2}(\d{2})\D{0,2}(\d{2})\D*$")),
                     ("dmy", re.compile(r"(\d{2})\D{0,2}(\d{2})\D{0,2}(20\d{2})\D*$"))):
        m = rx.search(prefix)
        if not m: continue
        g = [int(v) for v in m.groups()]
        y, mo, d = (g[0], g[1], g[2]) if kind == "ymd" else (g[2], g[1], g[0])
        if mo > 12 and d <= 12: mo, d = d, mo
        try: return datetime.datetime(y, mo, d, hh, mi, ss)
        except ValueError: continue
    return datetime.datetime(_PLACEHOLDER_YEAR, 1, 1, hh, mi, ss)


def _repair_overlay_dates(samples):
    """Replace placeholder dates by the most common valid date among the readings."""
    valid = [dt.date() for _, _, dt in samples if dt.year != _PLACEHOLDER_YEAR]
    if not valid: return samples
    modal = max(set(valid), key=valid.count)
    return [(n, t, dt.replace(year=modal.year, month=modal.month, day=modal.day) if dt.year == _PLACEHOLDER_YEAR else dt)
            for n, t, dt in samples]


class _OverlayReader:
    """Reads a burned-in CCTV date/time overlay with Tesseract. Searches common overlay positions on the first
    samples, then locks onto the one that works. Silent no-op when pytesseract/Tesseract are not installed."""
    CFGS = [("top-left (large)", (0.0, 0.075, 0.03, 0.47), 0.6, "gray"),
            ("top-left (small)", (0.0, 0.12, 0.0, 0.40), 3.0, "otsu"),
            ("top-right (large)", (0.0, 0.075, 0.53, 0.97), 0.6, "gray"),
            ("top-right (small)", (0.0, 0.12, 0.60, 1.0), 3.0, "otsu"),
            ("bottom-left", (0.88, 1.0, 0.0, 0.42), 3.0, "otsu"),
            ("bottom-right", (0.88, 1.0, 0.58, 1.0), 3.0, "otsu"),
            ("bottom-left (large)", (0.925, 1.0, 0.03, 0.47), 0.6, "gray"),
            ("bottom-right (large)", (0.925, 1.0, 0.53, 0.97), 0.6, "gray")]

    CFGS_RAPID = [("top strip", (0.0, 0.14, 0.0, 1.0), 1.0, "rapid"), ("bottom strip", (0.86, 1.0, 0.0, 1.0), 1.0, "rapid")]

    def __init__(self):
        self.ok = False; self.cfg = None; self.hits = {}; self.tries = 0; self.name = ""; self.backend = ""
        self._tess = None; self._rapid = None
        try:
            import pytesseract; pytesseract.get_tesseract_version()
            self._tess = pytesseract; self.ok = True; self.backend = "Tesseract"
        except Exception: self._tess = None
        if not self.ok:                       # pip-only fallback, no external binary needed
            try:
                from rapidocr_onnxruntime import RapidOCR
                self._rapid = RapidOCR(); self.ok = True; self.backend = "RapidOCR"
            except Exception: self._rapid = None

    def _ocr(self, frame, cfg):
        _, (y0, y1, x0, x1), sc, mode = cfg
        H, W = frame.shape[:2]
        if mode == "rapid":
            res, _ = self._rapid(frame[int(H*y0):int(H*y1), int(W*x0):int(W*x1)])
            return _parse_overlay_ts(" ".join(r[1] for r in res) if res else "")
        g = cv2.cvtColor(frame[int(H*y0):int(H*y1), int(W*x0):int(W*x1)], cv2.COLOR_BGR2GRAY)
        if g.size == 0: return None
        g = cv2.resize(g, None, fx=sc, fy=sc, interpolation=cv2.INTER_AREA if sc < 1 else cv2.INTER_CUBIC)
        if mode == "otsu":
            _, g = cv2.threshold(g, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
            if g.mean() < 127: g = 255 - g
        g = cv2.copyMakeBorder(g, 10, 10, 10, 10, cv2.BORDER_CONSTANT, value=255)
        txt = self._tess.image_to_string(g, config="--psm 7 -c tessedit_char_whitelist=0123456789:/-. ")
        return _parse_overlay_ts(txt)

    def read(self, frame):
        if not self.ok: return None
        try:
            if self.cfg is not None: return self._ocr(frame, self.cfg)
            self.tries += 1; found = None
            for c in (self.CFGS_RAPID if self._rapid else self.CFGS):
                ts = self._ocr(frame, c)
                if ts:
                    # reads with a fully valid date are worth more than time-only reads
                    self.hits[c[0]] = self.hits.get(c[0], 0) + (3 if ts.year != _PLACEHOLDER_YEAR else 1)
                    found = found or ts
            if self.hits and self.tries >= 5:
                best = max(self.hits, key=self.hits.get)
                if self.hits[best] >= 4:
                    self.cfg = next(c for c in (self.CFGS_RAPID if self._rapid else self.CFGS) if c[0] == best); self.name = best
            elif self.tries >= 10 and not self.hits: self.ok = False
            return found
        except Exception as e:
            logger.debug("overlay OCR: %s", e); self.ok = False; return None


def _fmt_clock(dt):
    return dt.strftime("%H:%M:%S") + " (date not legible)" if dt.year == _PLACEHOLDER_YEAR else str(dt)


def analyze_overlay_clock(samples):
    """samples: [(frame_no, pts_ms, datetime)]. Finds forward/backward jumps of the burned-in clock relative to
    the video timeline. Robust to isolated OCR errors (median over neighbours)."""
    if len(samples) < 5: return {"jumps": [], "start": None, "end": None, "used": len(samples)}
    off = [((dt - samples[0][2]).total_seconds() - (t - samples[0][1]) / 1000.0) for _, t, dt in samples]
    med = float(np.median(off))
    keep = [i for i, o in enumerate(off) if abs(o - med) < 3600]
    samples = [samples[i] for i in keep]; off = [off[i] for i in keep]
    if len(samples) < 5: return {"jumps": [], "start": None, "end": None, "used": len(samples)}
    cands = []
    for i in range(2, len(off) - 1):
        before = float(np.median(off[max(0, i-3):i])); after = float(np.median(off[i:i+3]))
        delta = after - before
        if abs(delta) >= 1.5 and abs(off[i] - after) <= 1.2:
            cands.append((i, delta))
    jumps, last = [], -9
    for i, d in sorted(cands, key=lambda c: c[0]):
        if i - last <= 2 and jumps: 
            if abs(d) > abs(jumps[-1]["delta_s"]): jumps[-1].update(delta_s=round(d, 1))
            last = i; continue
        jumps.append({"video_t_before": round(samples[i-1][1] / 1000, 2), "video_t_after": round(samples[i][1] / 1000, 2),
                      "delta_s": round(d, 1), "clock_before": _fmt_clock(samples[i-1][2]).replace(" (date not legible)", ""), "clock_after": _fmt_clock(samples[i][2]).replace(" (date not legible)", "")})
        last = i
    return {"jumps": jumps, "start": samples[0][2], "end": samples[-1][2], "used": len(samples)}


def _video_appearance(app, W, H):
    """Colour/brightness/framing profile from sampled frames: monochrome, dark grade, colour cast, side/top bars."""
    if not app: return {}
    sats, vals, bgr, lum, chroma_px = [], [], [], [], []
    colmax = None; rowmax = None
    for f in app:
        hsv = cv2.cvtColor(f, cv2.COLOR_BGR2HSV)
        sats.append(float(hsv[..., 1].mean())); vals.append(float(hsv[..., 2].mean()))
        fi = f.astype(np.int16); chroma_px.append(float((fi.max(axis=2) - fi.min(axis=2)).mean()))
        bgr.append(f.reshape(-1, 3).mean(axis=0))
        g = cv2.cvtColor(f, cv2.COLOR_BGR2GRAY)
        cm = g.max(axis=0); rm = g.max(axis=1)
        colmax = cm if colmax is None else np.maximum(colmax, cm)
        rowmax = rm if rowmax is None else np.maximum(rowmax, rm)
    bgr = np.mean(bgr, axis=0)
    dark_cols = colmax < 24; dark_rows = rowmax < 24
    def edge(mask):
        a = 0
        while a < len(mask) and mask[a]: a += 1
        b = 0
        while b < len(mask) and mask[len(mask)-1-b]: b += 1
        return a / len(mask), b / len(mask)
    lf, rf = edge(dark_cols); tf, bf = edge(dark_rows)
    chroma = float(np.mean([abs(bgr[0]-bgr[1]), abs(bgr[1]-bgr[2]), abs(bgr[0]-bgr[2])]))
    return {"sat": float(np.mean(sats)), "val": float(np.mean(vals)), "bgr": bgr, "chroma": chroma, "chroma_px": float(np.mean(chroma_px)),
            "left": lf, "right": rf, "top": tf, "bottom": bf}


def _appearance_findings(ap):
    out = []
    if not ap: return out
    mono = ap["chroma_px"] < 8.0
    if mono and ap["val"] >= 85:
        out.append(_mf("Appearance", "Review", "Moderate", "Colour removed from a well-lit scene (monochrome grade)",
            f"Average per-pixel colour difference is only {ap['chroma_px']:.1f}/255 (brightness {ap['val']:.0f}/255): the picture has no colour but is "
            "brightly lit. Infrared night mode is monochrome only in low light, so a colour-removal / 'night' style filter "
            "applied in editing is the more likely explanation. Check the camera's native recording mode."))
    elif mono:
        out.append(_mf("Appearance", "Informational", "Low", "Monochrome picture (dark scene)",
            f"Average per-pixel colour difference {ap['chroma_px']:.1f}/255. Consistent with infrared night mode or a monochrome filter."))
    if (not mono) and ap["val"] < 70 and (ap["bgr"][0] - ap["bgr"][2]) > 12:
        out.append(_mf("Appearance", "Review", "Low", "Dark, blue-shifted grade ('night look')",
            f"Mean brightness {ap['val']:.0f}/255 with blue exceeding red by {ap['bgr'][0]-ap['bgr'][2]:.0f} levels — typical of a "
            "night/colour-grade preset, but also of genuine low-light capture."))
    elif (not mono) and ap["val"] < 55:
        out.append(_mf("Appearance", "Informational", "Low", "Very dark footage",
            f"Mean brightness {ap['val']:.0f}/255 — consistent with a darkening grade or genuine night footage."))
    side = ap["left"] + ap["right"]; tb = ap["top"] + ap["bottom"]
    if side >= 0.2:
        out.append(_mf("Appearance", "Review", "Moderate", "Picture does not fill the frame (black side bars)",
            f"{side*100:.0f}% of the frame width is permanently black (left {ap['left']*100:.0f}%, right {ap['right']*100:.0f}%). "
            "A portrait/narrow source was embedded in a wider canvas, i.e. the video was re-framed and re-exported, "
            "not exported straight from a camera or DVR."))
    elif tb >= 0.2:
        out.append(_mf("Appearance", "Review", "Moderate", "Picture does not fill the frame (black top/bottom bars)",
            f"{tb*100:.0f}% of the frame height is permanently black — letter-boxed re-export of a wider source."))
    return out

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
