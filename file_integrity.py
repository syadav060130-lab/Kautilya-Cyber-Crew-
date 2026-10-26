# -*- coding: utf-8 -*-
"""CyberDrishti - File-type sniffing and signature checks."""
from .audio_forensics import *  # noqa: F401,F403

# ── Evidence integrity (file-level) ─────────────────────────────────────────
MEDIA_EXT = {"image": (".jpg", ".jpeg", ".png", ".tif", ".tiff", ".bmp", ".webp", ".gif"),
             "audio": (".wav", ".wave", ".mp3", ".m4a", ".aac", ".flac", ".ogg", ".opus", ".amr"),
             "video": (".mp4", ".avi", ".mov", ".mkv", ".webm", ".dav", ".asf", ".wmv", ".3gp", ".mpg", ".mpeg")}
DOC_EXT = (".xls", ".xlsx", ".doc", ".docx", ".ppt", ".pptx", ".pdf", ".rtf", ".odt", ".ods", ".odp")
TEXT_EXT = (".txt", ".csv", ".tsv", ".json", ".xml", ".html", ".htm", ".log", ".md", ".ini", ".cfg", ".yaml", ".yml", ".eml")
ARCHIVE_EXT = (".zip", ".rar", ".7z", ".gz", ".bz2", ".tar", ".apk", ".jar")
EXECUTABLE_EXT = (".exe", ".dll", ".msi", ".scr", ".sys", ".elf")
DATABASE_EXT = (".db", ".sqlite", ".sqlite3")


def _text_encoding(raw: bytes):
    if raw[:3] == b"\xef\xbb\xbf": return "utf-8-sig", "UTF-8 with BOM"
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"): return "utf-16", "UTF-16"
    try: raw.decode("utf-8"); return "utf-8", "UTF-8"
    except UnicodeDecodeError: pass
    return "latin-1", "single-byte (Latin-1 / Windows-1252)"


def _sniff_text(path: str, h: bytes):
    """Return a label if the file is text (CSV/JSON/XML/HTML/plain), else None."""
    try:
        with open(path, "rb") as f: raw = f.read(1024 * 1024)
    except OSError: return None
    if b"\x00" in raw[:4096] and raw[:2] not in (b"\xff\xfe", b"\xfe\xff"): return None
    enc, _ = _text_encoding(raw)
    txt = raw.decode(enc, "replace")
    printable = sum(1 for c in txt[:20000] if c.isprintable() or c in "\r\n\t") / max(1, len(txt[:20000]))
    if printable < 0.93: return None
    t = txt.lstrip()
    tl = t[:300].lower()
    if tl.startswith(("<!doctype html", "<html")) or "<html" in tl: return "HTML document"
    if tl.startswith("<?xml") or (tl.startswith("<") and re.match(r"<[\w:\-]+[\s>]", tl)): return "XML document"
    if t[:1] in "{[":
        try: json.loads(txt); return "JSON data"
        except Exception: pass
    lines = [ln for ln in txt.splitlines()[:50] if ln.strip()]
    if len(lines) >= 2:
        for d in (",", ";", "\t", "|"):
            counts = [ln.count(d) for ln in lines]
            if counts[0] >= 1 and sum(1 for c in counts if c == counts[0]) >= 0.8 * len(counts): return "CSV / delimited text"
    return "Plain text"


def sniff_file_type(path: str) -> Tuple[str, str]:
    """Identify what a file REALLY is from its bytes (not its name).
    Returns (kind, label); kind ∈ image/audio/video/document/text/archive/executable/database/empty/unknown."""
    try: sz = os.path.getsize(path)
    except OSError: return "unknown", "unreadable"
    if sz == 0: return "empty", "empty file (0 bytes)"
    with open(path, "rb") as f: h = f.read(4096)
    if h[4:8] == b"ftyp":
        brand = h[8:12]
        if brand.startswith(b"M4A") or brand == b"M4B ": return "audio", "MPEG-4 audio (M4A)"
        if brand in (b"heic", b"heix", b"mif1", b"avif"): return "image", "HEIF/AVIF image"
        return "video", "MP4/MOV video (ISO base media)"
    if h[:4] == b"RIFF":
        if h[8:12] == b"WAVE": return "audio", "WAV audio"
        if h[8:12] == b"AVI ": return "video", "AVI video"
        if h[8:12] == b"WEBP": return "image", "WebP image"
    if h[:3] == b"ID3" or (len(h) > 2 and h[0] == 0xFF and (h[1] & 0xE0) == 0xE0): return "audio", "MP3/MPEG audio"
    if h[:4] == b"fLaC": return "audio", "FLAC audio"
    if h[:4] == b"OggS": return "audio", "Ogg audio"
    if h[:4] == b"\x1a\x45\xdf\xa3": return "video", "Matroska/WebM video"
    if h[:3] == b"\xff\xd8\xff": return "image", "JPEG image"
    if h[:4] == b"\x89PNG": return "image", "PNG image"
    if h[:4] == b"GIF8": return "image", "GIF image"
    if h[:2] == b"BM" and sz > 54: return "image", "BMP image"
    if h[:4] in (b"II*\x00", b"MM\x00*"): return "image", "TIFF image"
    if b"%PDF-" in h[:1024]: return "document", "PDF document"
    if h[:5] == b"{\\rtf": return "document", "RTF document"
    if h[:4] == b"\xd0\xcf\x11\xe0": return "document", "legacy Office (OLE) document"
    if h[:16] == b"SQLite format 3\x00": return "database", "SQLite database"
    if h[:2] == b"MZ": return "executable", "Windows executable (PE)"
    if h[:4] == b"\x7fELF": return "executable", "Linux executable (ELF)"
    if h[:2] == b"\x1f\x8b": return "archive", "GZIP archive"
    if h[:6] == b"Rar!\x1a\x07": return "archive", "RAR archive"
    if h[:6] == b"7z\xbc\xaf\x27\x1c": return "archive", "7-Zip archive"
    if h[:3] == b"BZh": return "archive", "BZIP2 archive"
    if h[:4] == b"PK\x03\x04" or h[:4] == b"PK\x05\x06":
        try:
            import zipfile
            names = zipfile.ZipFile(path).namelist()
            if any(n.startswith("xl/") for n in names): return "document", "Excel workbook (.xlsx)"
            if any(n.startswith("word/") for n in names): return "document", "Word document (.docx)"
            if any(n.startswith("ppt/") for n in names): return "document", "PowerPoint (.pptx)"
            if "mimetype" in names and any(n.startswith("content.xml") for n in names): return "document", "OpenDocument file"
            if "AndroidManifest.xml" in names: return "archive", "Android APK (ZIP)"
            if "META-INF/MANIFEST.MF" in names: return "archive", "Java JAR (ZIP)"
        except Exception: pass
        return "archive", "ZIP archive"
    tl = _sniff_text(path, h)
    if tl: return "text", tl
    return "unknown", "unrecognised binary content"


def _ext_kind(ext: str) -> str:
    for k, v in MEDIA_EXT.items():
        if ext in v: return k
    if ext in DOC_EXT: return "document"
    if ext in TEXT_EXT: return "text"
    if ext in ARCHIVE_EXT: return "archive"
    if ext in EXECUTABLE_EXT: return "executable"
    if ext in DATABASE_EXT: return "database"
    return "unknown"


def file_signature_check(path: str) -> List[Dict]:
    """Compare the claimed extension with the real content type."""
    kind, label = sniff_file_type(path)
    ext = os.path.splitext(path)[1].lower()
    if kind == "empty":
        return [_mf("Integrity", "High", "High", "File is empty (0 bytes)",
                    "The file contains no data — nothing can be analysed. Possible failed copy/export or placeholder.")]
    claimed = _ext_kind(ext)
    if claimed != "unknown" and kind != "unknown" and claimed != kind:
        return [_mf("Integrity", "High", "High", "File extension does not match its real content",
                    f"Named {ext} ({claimed}) but the bytes are a {label}. Renamed or mislabelled file; "
                    "confirm provenance and handle by its true type.")]
    return []


def detect_media_type(path: str) -> str:
    """Content-based first (so a renamed file is analysed as what it really is), extension as fallback."""
    kind, _ = sniff_file_type(path)
    if kind != "unknown": return kind
    return _ext_kind(os.path.splitext(path)[1].lower())

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
