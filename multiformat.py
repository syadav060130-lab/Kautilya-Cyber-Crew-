# -*- coding: utf-8 -*-
"""CyberDrishti - PDF, legacy Office, RTF, text, archives, EXE, SQLite forensics."""
from .documents import *  # noqa: F401,F403

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 6E — MULTI-FORMAT EVIDENCE (PDF • legacy Office • RTF • text/CSV/JSON/HTML • archives • EXE • SQLite)
# ══════════════════════════════════════════════════════════════════════════════
import struct
NON_MEDIA_KINDS = ("empty", "document", "text", "archive", "executable", "database", "unknown")

EDIT_TOOLS_PDF = ("photoshop", "illustrator", "canva", "pdf-xchange", "foxit", "sejda", "ilovepdf", "smallpdf", "pdfescape",
                  "nitro", "acrobat", "pdfsam", "pdfill", "pdf24", "soda", "lightpdf", "docfly", "pdffiller")
ONLINE_PDF_TOOLS = ("sejda", "ilovepdf", "smallpdf", "pdfescape", "canva", "pdf24", "soda", "lightpdf", "docfly", "pdffiller")


def _pdf_date(s: str):
    m = re.match(r"D?:?(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?", (s or "").strip())
    if not m: return None
    g = [int(v) if v else d for v, d in zip(m.groups(), (1970, 1, 1, 0, 0, 0))]
    try: return datetime.datetime(*g)
    except ValueError: return None


def _generic_date_findings(created, modified, fs_mtime, era_year: int, fmt: str) -> List[Dict]:
    out = []
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    for lbl, d in (("created", created), ("modified", modified)):
        if d and d > now + datetime.timedelta(days=1):
            out.append(_mf("Document", "High", "High", f"Document {lbl} date is in the future", str(d)))
    if created and modified and modified < created:
        out.append(_mf("Document", "High", "High", "Modified date precedes created date", f"created {created}, modified {modified}."))
    if created and created.year < era_year:
        out.append(_mf("Document", "Review", "Moderate", f"Creation date predates the {fmt} format",
                       f"Claims creation on {created}, before {fmt} existed ({era_year}). Placeholder or edited metadata."))
    if created and modified and created == modified and created.hour == created.minute == created.second == 0:
        out.append(_mf("Document", "Review", "Moderate", "Placeholder timestamps (midnight, created = modified)", f"Both dates are exactly {created}."))
    if modified and fs_mtime and (fs_mtime - datetime.timedelta(hours=14)) < modified - datetime.timedelta(days=1):
        out.append(_mf("Mismatch", "Review", "Low", "File-system time is earlier than the document's own modified time",
                       f"Filesystem {fs_mtime} vs document {modified}."))
    return out


def analyze_pdf_forensics(path: str):
    meta, findings, ts = {}, [], {}
    with open(path, "rb") as f: data = f.read()
    head = data.find(b"%PDF-")
    if head > 0:
        findings.append(_mf("Mismatch", "Review", "Moderate", "Junk bytes before the PDF header",
                            f"{head} bytes precede '%PDF-'. Used to hide PDFs inside other files or to evade scanners."))
    vm = re.match(rb"%PDF-(\d\.\d)", data[max(head, 0):max(head, 0) + 10])
    if vm: meta["PDF version"] = vm.group(1).decode()
    info = {}
    logging.getLogger("pypdf").setLevel(logging.CRITICAL)
    try:
        from pypdf import PdfReader
        rd = PdfReader(path, strict=False)
        meta["Pages"] = len(rd.pages)
        if rd.is_encrypted:
            meta["Encrypted"] = "yes"
            findings.append(_mf("Document", "Informational", "High", "PDF is encrypted", "Content and metadata may be unreadable without the password."))
            try: rd.decrypt("")
            except Exception: pass
        md = rd.metadata or {}
        for k in ("/Title", "/Author", "/Subject", "/Creator", "/Producer", "/CreationDate", "/ModDate", "/Keywords"):
            if md.get(k): info[k[1:]] = str(md.get(k))
        try:
            txt = (rd.pages[0].extract_text() or "").strip() if len(rd.pages) else ""
            if txt: meta["Text preview"] = re.sub(r"\s+", " ", txt)[:260] + ("…" if len(txt) > 260 else "")
            else: meta["Text preview"] = "(no extractable text on page 1 — scanned image or blank)"
        except Exception: pass
    except ImportError:
        _skip("PDF page count / text / metadata: `pip install pypdf` (basic raw scan used instead)")
        for k in ("Title", "Author", "Subject", "Creator", "Producer", "CreationDate", "ModDate"):
            m = re.search(rb"/%s\s*\(((?:\\.|[^\\)])*)\)" % k.encode(), data)
            if m: info[k] = m.group(1).decode("latin-1", "replace")
        meta["Pages"] = len(re.findall(rb"/Type\s*/Page[^s]", data)) or ""
    except Exception as e:
        findings.append(_mf("Document", "Review", "Moderate", "PDF structure is damaged or non-standard", f"Parser error: {e}"))
    for k, v in info.items(): meta[k] = v
    created, modified = _pdf_date(info.get("CreationDate")), _pdf_date(info.get("ModDate"))
    if created: ts["Document created"] = str(created)
    if modified: ts["Document modified"] = str(modified)
    # XMP packet dates
    xm = re.search(rb"<x:xmpmeta.*?</x:xmpmeta>", data, re.S)
    if xm:
        x = xm.group(0).decode("utf-8", "replace")
        xc = re.search(r"xmp:CreateDate(?:>|=\")([^<\"]+)", x); xmod = re.search(r"xmp:ModifyDate(?:>|=\")([^<\"]+)", x)
        tool = re.search(r"xmp:CreatorTool(?:>|=\")([^<\"]+)", x)
        if tool: meta["XMP creator tool"] = tool.group(1)
        xcd = _w3c_dt(xc.group(1)[:19]) if xc else None; xmd = _w3c_dt(xmod.group(1)[:19]) if xmod else None
        for lbl, a, b in (("creation", created, xcd), ("modification", modified, xmd)):
            if a and b and abs((a - b).total_seconds()) > 24 * 3600 + 300:     # allow time-zone differences
                findings.append(_mf("Mismatch", "Review", "Moderate", f"Info-dictionary and XMP {lbl} dates disagree",
                                    f"Info says {a}, XMP says {b}. One metadata block was edited independently of the other."))
    # edit history
    eofs = [m.start() for m in re.finditer(rb"%%EOF", data)]
    lin = b"/Linearized" in data[:2048]
    revs = max(0, len(eofs) - (2 if lin else 1))
    meta["Revisions (incremental saves)"] = revs
    if revs > 0:
        findings.append(_mf("Document", "Review", "Moderate", f"PDF was saved incrementally {revs} time(s) after its first version",
            f"{len(eofs)} end-of-file markers (at bytes {eofs[:6]}). Each later save appends changes while keeping the earlier "
            "version inside the file — previous revisions can often be recovered and compared to see what was changed."))
    # active / risky content
    risky = [(b"/JavaScript", "JavaScript"), (b"/JS ", "JavaScript"), (b"/JS(", "JavaScript"), (b"/Launch", "Launch action"),
             (b"/EmbeddedFile", "Embedded file"), (b"/OpenAction", "OpenAction (runs on open)"), (b"/AA", "Additional actions"),
             (b"/XFA", "XFA form"), (b"/RichMedia", "Rich media")]
    seen = []
    for sig, lab in risky:
        if sig in data and lab not in seen: seen.append(lab)
    for lab in seen:
        sev = "High" if lab in ("JavaScript", "Launch action") else "Review"
        findings.append(_mf("Document", sev, "Moderate", f"PDF contains {lab}", "Active content can execute or fetch data when the document is opened."))
    uris = len(re.findall(rb"/URI", data))
    if uris: meta["Links (URI actions)"] = uris
    # producer / creator
    prod, cre = info.get("Producer", ""), info.get("Creator", "")
    if prod: meta["Producer"] = prod
    if cre and prod and cre.split()[0].lower() != prod.split()[0].lower():
        findings.append(_mf("Document", "Informational", "High", "Created and last processed by different software",
                            f"Creator = {cre!r}; Producer = {prod!r}: the file was converted or re-saved after authoring."))
    low = (prod + " " + cre).lower()
    hit = next((t for t in EDIT_TOOLS_PDF if t in low), "")
    if hit:
        online = hit in ONLINE_PDF_TOOLS
        findings.append(_mf("Document", "Review" if online else "Informational", "Moderate" if online else "Low",
            "Processed by a PDF editing tool" + (" (online service)" if online else ""),
            f"Software tag mentions '{hit}'. PDF editors can alter text, images and metadata; compare with the original."))
    findings += _generic_date_findings(created, modified, datetime.datetime.fromtimestamp(os.stat(path).st_mtime), 1993, "PDF")
    ts["Filesystem modified"] = str(datetime.datetime.fromtimestamp(os.stat(path).st_mtime))
    return meta, findings, ts


def analyze_ole_forensics(path: str):
    """Legacy Office (.xls/.doc/.ppt) via the OLE compound-file structure."""
    meta, findings, ts = {}, [], {}
    try:
        import olefile
    except ImportError:
        _skip("Legacy .xls/.doc/.ppt metadata, macros and embedded objects: `pip install olefile`")
        return meta, findings, ts
    try:
        ole = olefile.OleFileIO(path)
    except Exception as e:
        findings.append(_mf("Document", "Review", "Moderate", "OLE container is damaged", str(e)))
        return meta, findings, ts
    streams = ["/".join(s) for s in ole.listdir()]
    app = ("Excel" if any(s in ("Workbook", "Book") for s in streams) else "Word" if "WordDocument" in streams
           else "PowerPoint" if "PowerPoint Document" in streams else "unknown")
    meta["Application (from structure)"] = app; meta["OLE streams"] = len(streams)
    created = modified = None
    try:
        md = ole.get_metadata()
        for attr, lbl in (("author", "Author"), ("last_saved_by", "Last saved by"), ("creating_application", "Created with"),
                          ("title", "Title"), ("subject", "Subject"), ("company", "Company"), ("revision_number", "Revision"),
                          ("total_edit_time", "Editing time"), ("num_pages", "Pages"), ("num_words", "Words")):
            v = getattr(md, attr, None)
            if v not in (None, b"", ""): meta[lbl] = v.decode("latin-1", "replace") if isinstance(v, bytes) else v
        created, modified = getattr(md, "create_time", None), getattr(md, "last_saved_time", None)
        if created: ts["Document created"] = str(created)
        if modified: ts["Document modified"] = str(modified)
    except Exception as e: logger.debug("ole metadata: %s", e)
    if any("VBA" in s or s.startswith("Macros") for s in streams):
        findings.append(_mf("Document", "High", "High", "Document contains VBA macros", "VBA project streams present — executable content."))
    if any(("ObjectPool" in s or "Ole10Native" in s or s.endswith("Package")) for s in streams):
        findings.append(_mf("Document", "Review", "Moderate", "Embedded OLE objects present", "Embedded objects can carry hidden files or payloads."))
    ext = os.path.splitext(path)[1].lower()
    want = {".xls": "Excel", ".doc": "Word", ".ppt": "PowerPoint"}.get(ext)
    if want and app != "unknown" and app != want:
        findings.append(_mf("Mismatch", "High", "High", "File extension does not match the Office application inside",
                            f"Named {ext} (expected {want}) but the compound file is a {app} document."))
    ca = str(meta.get("Created with", "")).lower()
    if ca and app != "unknown" and ((app == "Excel" and "excel" not in ca and "libre" not in ca and "xlwt" not in ca and "microsoft" not in ca) or
                                    (app == "Word" and "word" not in ca and "libre" not in ca and "microsoft" not in ca)):
        findings.append(_mf("Mismatch", "Review", "Moderate", "Application tag does not match the document type",
                            f"Structure says {app} but 'Created with' = {meta.get('Created with')!r}."))
    author, last = str(meta.get("Author", "")), str(meta.get("Last saved by", ""))
    if author and last and author != last:
        findings.append(_mf("Document", "Informational", "High", "Author and last-saver differ", f"Author {author!r}, last saved by {last!r}."))
    findings += _generic_date_findings(created, modified, datetime.datetime.fromtimestamp(os.stat(path).st_mtime), 1996, "Office 97")
    ts["Filesystem modified"] = str(datetime.datetime.fromtimestamp(os.stat(path).st_mtime))
    if not meta.get("Author") and not created:
        findings.append(_mf("Document", "Informational", "Moderate", "No author or date metadata in the file",
                            "Created by a library/export tool that writes no summary properties, or metadata was stripped."))
    return meta, findings, ts


def analyze_rtf_forensics(path: str):
    meta, findings, ts = {}, [], {}
    t = open(path, "rb").read().decode("latin-1", "replace")
    for key, lbl in (("author", "Author"), ("operator", "Last saved by"), ("company", "Company"), ("title", "Title")):
        m = re.search(r"\\%s\s+([^\\}]+)" % key, t)
        if m: meta[lbl] = m.group(1).strip()
    def dt(tag):
        m = re.search(r"\\%s\\yr(\d+)\\mo(\d+)\\dy(\d+)(?:\\hr(\d+))?(?:\\min(\d+))?" % tag, t)
        if m:
            try: return datetime.datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4) or 0), int(m.group(5) or 0))
            except ValueError: return None
    created, modified = dt("creatim"), dt("revtim")
    if created: ts["Document created"] = str(created)
    if modified: ts["Document modified"] = str(modified)
    if "\\objdata" in t or "\\objemb" in t:
        findings.append(_mf("Document", "High", "Moderate", "RTF contains embedded objects", "\\objdata blocks are a common malware/exploit carrier."))
    if "\\objupdate" in t:
        findings.append(_mf("Document", "High", "Moderate", "RTF forces object update on open", "\\objupdate is abused to trigger payloads."))
    findings += _generic_date_findings(created, modified, datetime.datetime.fromtimestamp(os.stat(path).st_mtime), 1987, "RTF")
    return meta, findings, ts


def analyze_text_forensics(path: str):
    """CSV / TXT / JSON / XML / HTML / log files."""
    meta, findings, ts = {}, [], {}
    size = os.path.getsize(path)
    raw = open(path, "rb").read(8 * 1024 * 1024)
    enc, enc_label = _text_encoding(raw)
    txt = raw.decode(enc, "replace")
    meta["Encoding"] = enc_label; meta["Size"] = fmt_size(size)
    lines = txt.splitlines(); meta["Lines"] = len(lines) if size <= len(raw) else f">{len(lines)}"
    crlf, lf = txt.count("\r\n"), txt.count("\n") - txt.count("\r\n")
    if crlf and lf: findings.append(_mf("Document", "Review", "Low", "Mixed line endings",
        f"{crlf} Windows (CRLF) and {lf} Unix (LF) line endings: the text was assembled or edited on more than one system."))
    if "\x00" in txt and enc != "utf-16":
        findings.append(_mf("Mismatch", "Review", "Moderate", "NUL bytes inside a text file", "Binary data embedded in text — damaged, packed or hiding content."))
    label = sniff_file_type(path)[1]
    meta["Detected as"] = label
    head = txt.lstrip()[:2000].lower()
    if "CSV" in label or os.path.splitext(path)[1].lower() == ".csv":
        import csv as _csv
        try:
            try: dia = _csv.Sniffer().sniff(txt[:20000], delimiters=",;\t|"); delim = dia.delimiter
            except Exception:
                sample = txt[:20000]; delim = max(",;\t|", key=lambda d: sample.count(d))     # irregular file: most frequent delimiter
            rows = list(_csv.reader(io.StringIO(txt), delimiter=delim))
            meta["Delimiter"] = repr(delim); meta["Rows"] = len(rows); meta["Columns"] = max((len(r) for r in rows), default=0)
            widths = {len(r) for r in rows if r}
            if len(widths) > 1:
                findings.append(_mf("Document", "Review", "Low", "Rows have inconsistent column counts",
                                    f"Column counts seen: {sorted(widths)[:8]} — manual editing or a broken export."))
            inj = [(i + 1, c[:40]) for i, r in enumerate(rows[:20000]) for c in r if re.match(r"^[=+\-@]\s*[A-Za-z(]", c or "") and
                   re.search(r"(?i)(cmd|powershell|hyperlink|dde|webservice|importxml|mshta|\||\bhttp)", c)]
            if inj:
                findings.append(_mf("Document", "High", "Moderate", "Possible CSV formula injection",
                                    f"{len(inj)} cell(s) start with =,+,-,@ and contain command/link keywords, e.g. line {inj[0][0]}: {inj[0][1]!r}."))
            if rows: meta["Header row"] = ", ".join(rows[0])[:200]
        except Exception: pass
    if head.startswith(("<!doctype html", "<html")) or "<script" in head:
        scripts = len(re.findall(r"(?i)<script", txt)); handlers = len(re.findall(r"(?i)\bon(?:error|load|click)\s*=", txt))
        iframes = len(re.findall(r"(?i)<iframe", txt)); forms = len(re.findall(r"(?i)<form", txt))
        meta["Scripts / iframes / forms"] = f"{scripts} / {iframes} / {forms}"
        if scripts or handlers or iframes:
            findings.append(_mf("Document", "Review", "Moderate", "HTML contains active content",
                                f"{scripts} <script>, {handlers} inline event handler(s), {iframes} <iframe>. Review before opening in a browser."))
        if forms and re.search(r"(?i)type=[\"']?password", txt):
            findings.append(_mf("Document", "High", "Moderate", "HTML contains a password form", "Possible phishing page / credential harvester."))
    b64 = re.findall(r"[A-Za-z0-9+/]{400,}={0,2}", txt)
    if b64: findings.append(_mf("Document", "Review", "Low", "Large base64-like blob(s)", f"{len(b64)} block(s) ≥400 chars — may hold an encoded payload or file."))
    urls = re.findall(r"https?://[^\s\"'<>)]+", txt); 
    if urls: meta["URLs found"] = len(set(urls))
    ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", txt)
    if ips: meta["IP addresses"] = len(set(ips))
    meta["Preview"] = re.sub(r"\s+", " ", txt[:240]) + ("…" if len(txt) > 240 else "")
    ts["Filesystem modified"] = str(datetime.datetime.fromtimestamp(os.stat(path).st_mtime))
    return meta, findings, ts


def analyze_archive_forensics(path: str):
    meta, findings, ts = {}, [], {}
    import zipfile
    label = sniff_file_type(path)[1]
    meta["Archive type"] = label
    if not zipfile.is_zipfile(path):
        findings.append(_mf("Integrity", "Informational", "High", f"{label}: contents not inspected",
                            "Only ZIP-based archives are opened. Extract in an isolated environment to examine contents."))
        return meta, findings, ts
    z = zipfile.ZipFile(path); infos = z.infolist()
    total = sum(i.file_size for i in infos); comp = sum(i.compress_size for i in infos) or 1
    meta["Entries"] = len(infos); meta["Uncompressed size"] = fmt_size(total)
    if total / comp > 100 and total > 100 * 1024 * 1024:
        findings.append(_mf("Document", "High", "Moderate", "Possible zip bomb", f"Expands {total/comp:.0f}× ({fmt_size(total)})."))
    execs = [i.filename for i in infos if i.filename.lower().endswith(EXEC_EXT + (".dex", ".so"))]
    if execs: findings.append(_mf("Document", "Review", "Moderate", "Archive contains executable/script files", ", ".join(execs[:8])))
    trav = [i.filename for i in infos if ".." in i.filename.replace("\\", "/").split("/") or i.filename.startswith(("/", "\\"))]
    if trav: findings.append(_mf("Document", "High", "High", "Path traversal in archive entry names", ", ".join(trav[:5])))
    enc = [i.filename for i in infos if i.flag_bits & 0x1]
    if enc: findings.append(_mf("Document", "Review", "High", "Password-protected entries", f"{len(enc)} encrypted entr(y/ies), e.g. {enc[0]}."))
    nested = [i.filename for i in infos if i.filename.lower().endswith((".zip", ".rar", ".7z", ".jar", ".apk"))]
    if nested: findings.append(_mf("Document", "Review", "Low", "Nested archives", ", ".join(nested[:6])))
    names = [i.filename for i in infos]
    if "AndroidManifest.xml" in names and any(n.endswith(".dex") for n in names):
        findings.append(_mf("Integrity", "Informational", "High", "Android application package (APK)",
                            "Analyse it with the APK Analyzer tab for permissions and certificate details."))
    dts = [datetime.datetime(*i.date_time) for i in infos if i.date_time[0] > 1980]
    if dts:
        ts["Document created"] = str(min(dts)); ts["Document modified"] = str(max(dts))
        meta["Entry dates"] = f"{min(dts)} → {max(dts)}"
    ts["Filesystem modified"] = str(datetime.datetime.fromtimestamp(os.stat(path).st_mtime))
    meta["Sample entries"] = ", ".join(names[:8])
    return meta, findings, ts


def analyze_executable_forensics(path: str):
    meta, findings, ts = {}, [], {}
    d = open(path, "rb").read(65536)
    findings.append(_mf("Integrity", "Review", "High", "Executable program",
                        "Executable content is not analysed for malware here — use the Malware Scanner tab and an isolated sandbox."))
    try:
        if d[:2] == b"MZ":
            pe = struct.unpack_from("<I", d, 0x3C)[0]
            if d[pe:pe + 4] == b"PE\0\0":
                machine, nsec, stamp = struct.unpack_from("<HHI", d, pe + 4)
                meta["Format"] = "Windows PE"; meta["Architecture"] = {0x14c: "x86", 0x8664: "x64", 0x1c0: "ARM", 0xaa64: "ARM64"}.get(machine, hex(machine))
                meta["Sections"] = nsec
                ct = datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).replace(tzinfo=None)
                meta["Compile timestamp"] = str(ct)
                if stamp == 0 or ct.year < 1995:
                    findings.append(_mf("Document", "Review", "Moderate", "Compile timestamp is zeroed / implausible",
                                        f"{ct}: normalised by a reproducible build or deliberately scrubbed."))
                elif ct > datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(days=1):
                    findings.append(_mf("Document", "High", "High", "Compile timestamp is in the future", str(ct)))
                else: ts["Document created"] = str(ct)
        elif d[:4] == b"\x7fELF":
            meta["Format"] = "Linux ELF"
    except Exception as e: logger.debug("PE parse: %s", e)
    return meta, findings, ts


def analyze_sqlite_forensics(path: str):
    meta, findings, ts = {}, [], {}
    import sqlite3
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        tabs = [r[0] for r in con.execute("select name from sqlite_master where type='table'")]
        meta["Tables"] = ", ".join(tabs[:20]); meta["Table count"] = len(tabs)
        total = 0
        for t in tabs[:30]:
            try:
                n = con.execute(f'select count(*) from "{t}"').fetchone()[0]; total += n; meta[f"Rows in {t}"] = n
            except Exception: pass
        meta["Total rows (first 30 tables)"] = total
        con.close()
    except Exception as e:
        findings.append(_mf("Document", "Review", "Moderate", "SQLite database cannot be opened", str(e)))
    ts["Filesystem modified"] = str(datetime.datetime.fromtimestamp(os.stat(path).st_mtime))
    return meta, findings, ts


def _non_media_result(path: str, kind: str) -> Dict:
    hashes = compute_hashes(path) if os.path.getsize(path) else {"sha256": hashlib.sha256(b"").hexdigest()}
    label = sniff_file_type(path)[1]
    meta = {"File name": os.path.basename(path), "File size": fmt_size(os.path.getsize(path)),
            "Actual content type": label, "SHA-256": hashes.get("sha256", "")}
    findings = detect_mismatches(path)
    ts = {}
    try:
        if kind == "empty": m2, f2, ts = {}, [], {}
        elif "PDF" in label: m2, f2, ts = analyze_pdf_forensics(path)
        elif "legacy Office" in label: m2, f2, ts = analyze_ole_forensics(path)
        elif "RTF" in label: m2, f2, ts = analyze_rtf_forensics(path)
        elif any(k in label for k in ("Excel workbook", "Word document", "PowerPoint")): m2, f2, ts = analyze_document_forensics(path)
        elif kind == "text": m2, f2, ts = analyze_text_forensics(path)
        elif kind == "archive": m2, f2, ts = analyze_archive_forensics(path)
        elif kind == "executable": m2, f2, ts = analyze_executable_forensics(path)
        elif kind == "database": m2, f2, ts = analyze_sqlite_forensics(path)
        else: m2, f2, ts = {}, [], {}
        meta.update(m2); findings += f2
    except Exception as e:
        findings.append(_mf("Document", "Review", "Moderate", "File-level analysis failed", f"{type(e).__name__}: {e}"))
    if kind == "unknown":
        try:
            raw = open(path, "rb").read(1024 * 1024)
            cnt = np.bincount(np.frombuffer(raw, np.uint8), minlength=256).astype(float) if HAS_NUMPY else None
            if cnt is not None:
                p = cnt[cnt > 0] / cnt.sum(); ent = float(-(p * np.log2(p)).sum()); meta["Byte entropy (bits/byte)"] = round(ent, 2)
                if ent > 7.5:
                    findings.append(_mf("Document", "Review", "Moderate", "High-entropy content (encrypted or compressed)",
                                        f"Entropy {ent:.2f}/8 — typical of encrypted containers, packed malware or already-compressed data."))
        except Exception: pass
        findings.append(_mf("Integrity", "Review", "Moderate", "Unrecognised file format",
                            f"Header bytes: {open(path, 'rb').read(16).hex(' ')}. Identify with a dedicated tool; hash and name recorded."))
    elif kind == "empty":
        findings.append(_mf("Integrity", "Informational", "High", "Not a media file — no media forensics applicable", f"Content type: {label}."))
    else:
        findings.append(_mf("Integrity", "Informational", "High", f"Handled as {kind} evidence (not image/audio/video)",
                            f"Content type: {label}. File-structure, metadata and consistency checks were applied."))
    return {"media_type": kind, "path": os.path.abspath(path), "sha256": hashes.get("sha256", ""),
            "metadata": meta, "findings": findings, "risk": forensic_risk_score(findings),
            "timestamps": ts, "limitations": ["Not image/audio/video evidence; file-level and metadata checks only."]}

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
