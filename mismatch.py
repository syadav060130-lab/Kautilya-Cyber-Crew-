# -*- coding: utf-8 -*-
"""CyberDrishti - Mismatch detection engine (extension vs content, hidden payloads)."""
from .file_integrity import *  # noqa: F401,F403

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 6D — MISMATCH DETECTION ENGINE  &  DOCUMENT FORENSICS
#   Extension ↔ content • format-family • deceptive names • hidden payloads •
#   codec/container ↔ extension • declared ↔ actual stream properties •
#   Office-document metadata consistency (dates, app, revisions, macros, hidden parts)
# ══════════════════════════════════════════════════════════════════════════════
EXEC_EXT = (".exe", ".scr", ".bat", ".cmd", ".com", ".js", ".vbs", ".ps1", ".jar", ".apk", ".msi", ".dll", ".lnk", ".hta")

# extension → acceptable format families (family = token found in sniff_file_type label)
EXT_FAMILY = {
    ".jpg": ("JPEG",), ".jpeg": ("JPEG",), ".png": ("PNG",), ".gif": ("GIF",), ".bmp": ("BMP",),
    ".tif": ("TIFF",), ".tiff": ("TIFF",), ".webp": ("WebP",),
    ".mp3": ("MP3",), ".wav": ("WAV",), ".wave": ("WAV",), ".flac": ("FLAC",), ".ogg": ("Ogg",), ".opus": ("Ogg",),
    ".m4a": ("M4A", "MP4/MOV"), ".aac": ("MP3", "AAC"),
    ".mp4": ("MP4/MOV",), ".mov": ("MP4/MOV",), ".3gp": ("MP4/MOV",), ".m4v": ("MP4/MOV",),
    ".avi": ("AVI",), ".mkv": ("Matroska",), ".webm": ("Matroska",),
    ".xlsx": ("Excel workbook",), ".docx": ("Word document",), ".pptx": ("PowerPoint",),
    ".xls": ("legacy Office",), ".doc": ("legacy Office",), ".ppt": ("legacy Office",),
    ".pdf": ("PDF",), ".rtf": ("RTF",), ".odt": ("OpenDocument",), ".ods": ("OpenDocument",), ".odp": ("OpenDocument",),
    ".csv": ("CSV", "Plain text"), ".tsv": ("CSV", "Plain text"), ".json": ("JSON",), ".xml": ("XML",),
    ".html": ("HTML",), ".htm": ("HTML",), ".txt": ("Plain text", "CSV", "JSON", "XML", "HTML"),
    ".log": ("Plain text", "CSV"), ".md": ("Plain text",),
    ".zip": ("ZIP",), ".apk": ("APK", "ZIP"), ".jar": ("JAR", "ZIP"), ".rar": ("RAR",), ".7z": ("7-Zip",), ".gz": ("GZIP",),
    ".exe": ("executable",), ".dll": ("executable",), ".db": ("SQLite",), ".sqlite": ("SQLite",), ".sqlite3": ("SQLite",),
}
# ffprobe codec names acceptable for an extension
EXT_CODECS = {".mp3": ("mp3",), ".wav": ("pcm_s16le", "pcm_s24le", "pcm_s32le", "pcm_u8", "pcm_f32le", "adpcm_ima_wav", "adpcm_ms", "pcm_alaw", "pcm_mulaw"),
              ".flac": ("flac",), ".m4a": ("aac", "alac"), ".aac": ("aac",), ".ogg": ("vorbis", "opus", "flac"), ".opus": ("opus",)}

_PAYLOAD_SIGS = [(b"PK\x03\x04", "ZIP archive"), (b"Rar!\x1a\x07", "RAR archive"), (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
                 (b"MZ\x90\x00\x03", "Windows executable (PE)"), (b"\x7fELF", "Linux executable (ELF)"),
                 (b"%PDF-1.", "PDF document"), (b"<?php", "PHP script"), (b"#!/bin/", "shell script")]


def _find_appended_payload(path: str, kind: str):
    """Look for a second file hidden inside / after a media file (polyglots, steganographic carriers)."""
    size = os.path.getsize(path)
    hits = []
    try:
        with open(path, "rb") as f:
            head = f.read(min(size, 64 * 1024 * 1024))
        start = 4096 if kind in ("image", "audio", "video") else 64            # skip legitimate header area
        for sig, label in _PAYLOAD_SIGS:
            pos = head.find(sig, start)
            if pos != -1:
                if sig == b"PK\x03\x04" and kind == "video": continue                  # some MP4 muxers embed zip-like atoms rarely; ignore
                hits.append((label, pos))
        # data after logical end of file
        trailing = 0
        if head[:3] == b"\xff\xd8\xff":
            eoi = head.rfind(b"\xff\xd9")
            if eoi != -1: trailing = len(head) - (eoi + 2) if size <= len(head) else 0
        elif head[:4] == b"\x89PNG":
            iend = head.rfind(b"IEND")
            if iend != -1: trailing = len(head) - (iend + 8) if size <= len(head) else 0
        elif head[:4] == b"GIF8":
            t = head.rfind(b"\x3b"); trailing = len(head) - (t + 1) if (t != -1 and size <= len(head)) else 0
        if trailing > 32: hits.append((f"{trailing} bytes of data after the logical end of the file", len(head) - trailing))
    except Exception as e:
        logger.debug("payload scan: %s", e)
    return hits


def detect_mismatches(path: str, probe: Dict = None) -> List[Dict]:
    """Single entry point for every kind of mismatch: name vs content, format family, deceptive names,
    hidden payloads, codec vs extension, declared vs actual duration. Returns findings (category 'Mismatch')."""
    out = []
    name = os.path.basename(path)
    ext = os.path.splitext(name)[1].lower()
    kind, label = sniff_file_type(path)

    # 1 — empty file
    if kind == "empty":
        return [_mf("Mismatch", "High", "High", "File is empty (0 bytes)",
                    f"'{name}' claims to be {ext or 'a file'} but contains no data. Failed copy/export or placeholder; "
                    "nothing can be verified from it.")]

    # 2 — deceptive names
    low = name.lower()
    parts = low.split(".")
    if len(parts) > 2 and ("." + parts[-1]) in EXEC_EXT:
        out.append(_mf("Mismatch", "Critical", "High", "Double extension hides an executable",
                       f"'{name}' ends in {('.' + parts[-1])} but is presented as '.{parts[-2]}'. Classic malware disguise."))
    if "\u202e" in name:
        out.append(_mf("Mismatch", "Critical", "High", "Right-to-left override character in file name",
                       "The name contains U+202E which reverses the displayed extension to disguise the real file type."))
    if name != name.strip() or name.endswith("."):
        out.append(_mf("Mismatch", "Review", "Moderate", "File name has trailing space or dot",
                       "Trailing spaces/dots are used to hide or confuse the real extension."))

    # 3 — extension vs content kind
    claimed = _ext_kind(ext)
    if claimed != "unknown" and kind != "unknown" and claimed != kind:
        out.append(_mf("Mismatch", "High", "High", "File extension does not match its real content",
                       f"Named {ext} ({claimed}) but the bytes are a {label}. Renamed or mislabelled file — handle it as "
                       f"{kind}, confirm provenance, and note that the original name is not trustworthy."))
    elif claimed == kind and ext in EXT_FAMILY:
        # 4 — same kind, wrong format family (e.g. .jpg that is PNG, .xls that is xlsx, .mp3 that is WAV)
        fam = EXT_FAMILY[ext]
        if not any(tok.lower() in label.lower() for tok in fam):
            sev = "Review"
            msg = f"Named {ext} (expected {' / '.join(fam)}) but content is a {label}."
            if ext == ".xls" and "Excel workbook" in label:
                msg += " A modern .xlsx workbook saved under the legacy .xls name — Excel will show a format warning; "\
                       "often a manual rename or an export tool writing the wrong extension."
            if ext == ".doc" and "Word document" in label:
                msg += " Modern .docx content saved under the legacy .doc name."
            out.append(_mf("Mismatch", sev, "High", "File extension does not match its format family", msg))

    # 5 — MP4 vs MOV brand
    try:
        with open(path, "rb") as f: h = f.read(16)
        if h[4:8] == b"ftyp":
            brand = h[8:12]
            if ext == ".mp4" and brand == b"qt  ":
                out.append(_mf("Mismatch", "Review", "Moderate", "Named .mp4 but container brand is QuickTime (qt)",
                               "Container major brand 'qt  ' indicates a MOV file renamed to .mp4."))
            if ext == ".mov" and brand in (b"isom", b"mp42", b"mp41"):
                out.append(_mf("Mismatch", "Informational", "Moderate", "Named .mov but container brand is MP4",
                               f"Major brand {brand.decode('latin1').strip()!r}."))
    except Exception: pass

    # 6 — hidden payload / polyglot
    if kind in ("image", "audio", "video"):
        for lab, pos in _find_appended_payload(path, kind):
            out.append(_mf("Mismatch", "High", "Moderate", "Hidden or appended data inside a media file",
                           f"{lab} found at byte offset {pos:,}. A media file should contain only media; this may be "
                           "a steganographic carrier, polyglot or malware dropper. Extract and examine separately."))

    # 7 — codec ↔ extension, declared ↔ actual stream properties (needs ffprobe)
    if kind in ("audio", "video"):
        probe = probe if probe is not None else _ffprobe(path)
        try:
            streams = probe.get("streams", []) if probe else []
            fmt = (probe.get("format") or {}) if probe else {}
            a = next((s for s in streams if s.get("codec_type") == "audio"), None)
            v = next((s for s in streams if s.get("codec_type") == "video"), None)
            if kind == "audio" and a and ext in EXT_CODECS:
                if a.get("codec_name") not in EXT_CODECS[ext]:
                    out.append(_mf("Mismatch", "Review", "High", "Audio codec does not match the file extension",
                                   f"Named {ext} but the audio stream is {a.get('codec_name')!r}. Re-wrapped or renamed audio."))
            if kind == "video" and v is None and a is not None:
                out.append(_mf("Mismatch", "Review", "High", "Named as video but contains no video stream",
                               f"Only an audio stream ({a.get('codec_name')}) is present."))
            if kind == "audio" and v and v.get("codec_name") not in ("mjpeg", "png", "bmp"):
                out.append(_mf("Mismatch", "Review", "Moderate", "Named as audio but contains a video stream",
                               f"Video stream {v.get('codec_name')} found inside {ext}."))
            # duration declared in container vs longest stream
            fd = float(fmt.get("duration") or 0)
            sd = max([float(s.get("duration") or 0) for s in streams] + [0.0])
            if fd and sd and abs(fd - sd) > max(1.0, 0.05 * fd):
                out.append(_mf("Mismatch", "Review", "Moderate", "Container duration differs from stream duration",
                               f"Container says {fd:.2f}s, longest stream {sd:.2f}s — truncated, trimmed or damaged container."))
            # average vs nominal frame rate
            if v and v.get("r_frame_rate") and v.get("avg_frame_rate"):
                def fr(s):
                    try: n, d = s.split("/"); return float(n) / float(d) if float(d) else 0.0
                    except Exception: return 0.0
                r_, a_ = fr(v["r_frame_rate"]), fr(v["avg_frame_rate"])
                if r_ and a_ and abs(r_ - a_) / r_ > 0.15:
                    out.append(_mf("Mismatch", "Informational", "Moderate", "Declared and average frame rate differ",
                                   f"Nominal {r_:.2f} fps vs measured average {a_:.2f} fps (variable frame rate or retiming)."))
        except Exception as e:
            logger.debug("mismatch probe: %s", e)
    return out

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
