# -*- coding: utf-8 -*-
"""CyberDrishti - Office document forensics (.docx/.xlsx)."""
from .mismatch import *  # noqa: F401,F403

# ── Office / document forensics ──────────────────────────────────────────────
def _xml_tag(xml: str, tag: str) -> str:
    m = re.search(r"<(?:[\w\-]+:)?%s[^>]*>(.*?)</(?:[\w\-]+:)?%s>" % (tag, tag), xml, re.S)
    return html.unescape(re.sub(r"<[^>]+>", "", m.group(1))).strip() if m else ""


def _w3c_dt(s: str):
    s = (s or "").strip().replace("Z", "")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try: return datetime.datetime.strptime(s[:19], fmt)
        except ValueError: continue
    return None


def analyze_document_forensics(path: str):
    """Metadata/consistency checks for OOXML documents (.docx/.xlsx/.pptx). Returns (meta, findings, timestamps)."""
    import zipfile
    meta, findings, ts = {}, [], {}
    try:
        z = zipfile.ZipFile(path)
    except Exception:
        return meta, findings, ts
    names = z.namelist()
    pkg = ("Word" if any(n.startswith("word/") for n in names) else "Excel" if any(n.startswith("xl/") for n in names)
           else "PowerPoint" if any(n.startswith("ppt/") for n in names) else "")
    core = z.read("docProps/core.xml").decode("utf-8", "replace") if "docProps/core.xml" in names else ""
    app = z.read("docProps/app.xml").decode("utf-8-sig", "replace") if "docProps/app.xml" in names else ""
    creator, last = _xml_tag(core, "creator"), _xml_tag(core, "lastModifiedBy")
    created, modified = _w3c_dt(_xml_tag(core, "created")), _w3c_dt(_xml_tag(core, "modified"))
    revision, appname, appver = _xml_tag(core, "revision"), _xml_tag(app, "Application"), _xml_tag(app, "AppVersion")
    total_min = _xml_tag(app, "TotalTime")
    for k, v in (("Document creator", creator), ("Last modified by", last), ("Revision", revision),
                 ("Application", appname), ("App version", appver), ("Editing time (min)", total_min),
                 ("Template", _xml_tag(app, "Template")), ("Company", _xml_tag(app, "Company")),
                 ("Pages", _xml_tag(app, "Pages")), ("Words", _xml_tag(app, "Words"))):
        if v: meta[k] = v
    if created: ts["Document created"] = str(created)
    if modified: ts["Document modified"] = str(modified)
    meta["Package type"] = pkg or "unknown"
    meta["Package parts"] = len(names)

    # content preview
    try:
        if pkg == "Word" and "word/document.xml" in names:
            t = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html.unescape(z.read("word/document.xml").decode("utf-8", "replace")))).strip()
            meta["Text preview"] = t[:240] + ("…" if len(t) > 240 else "")
            meta["Embedded images"] = sum(1 for n in names if n.startswith("word/media/"))
        if pkg == "Excel" and "xl/workbook.xml" in names:
            wb = z.read("xl/workbook.xml").decode("utf-8", "replace")
            sheets = re.findall(r"<sheet\b[^>]*name=\"([^\"]*)\"([^>]*)>", wb)
            meta["Worksheets"] = ", ".join(s[0] for s in sheets)
            hidden = [s[0] for s in sheets if "state=\"hidden\"" in s[1] or "state=\"veryHidden\"" in s[1]]
            if hidden:
                findings.append(_mf("Document", "Review", "High", "Hidden worksheet(s)", f"Hidden sheets: {', '.join(hidden)}."))
            cells = 0
            for n in names:
                if n.startswith("xl/worksheets/sheet"):
                    cells += len(re.findall(r"<c\b[^>]*>\s*<v>", z.read(n).decode("utf-8", "replace")))
            ss = z.read("xl/sharedStrings.xml").decode("utf-8", "replace") if "xl/sharedStrings.xml" in names else ""
            cells += len(re.findall(r"<si>", ss))
            meta["Non-empty cells"] = cells
    except Exception as e: logger.debug("doc preview: %s", e)

    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    # date logic
    if created and created > now + datetime.timedelta(days=1):
        findings.append(_mf("Document", "High", "High", "Document creation date is in the future", str(created)))
    if created and modified and modified < created:
        findings.append(_mf("Document", "High", "High", "Modified date precedes created date",
                            f"created {created}, modified {modified}."))
    if created and created.year < 2006 + (1 if created.month < 11 else 0) and created.year <= 2006:
        findings.append(_mf("Document", "Review", "Moderate", "Creation date predates the Office Open XML format",
            f"The package is OOXML (first written by Office 2007, released Nov 2006) but claims creation on {created}. "
            "The date is a default/placeholder or was edited; do not rely on it for timeline reconstruction."))
    if created and modified and created == modified and created.hour == created.minute == created.second == 0:
        findings.append(_mf("Document", "Review", "Moderate", "Placeholder timestamps (midnight, created = modified)",
            f"Both dates are exactly {created}. Genuine saves record the time of day; this pattern comes from libraries "
            "that write default values or from deliberate metadata editing."))
    if created and modified and total_min.isdigit():
        span = (modified - created).total_seconds() / 60.0
        if int(total_min) > span + 15 and span >= 0:
            findings.append(_mf("Document", "Review", "Low", "Editing time exceeds the created→modified span",
                f"App reports {total_min} min of editing but only {span:.0f} min elapsed between created and modified — "
                "dates may have been rewritten."))
    if creator and last and creator != last:
        findings.append(_mf("Document", "Informational", "High", "Author and last-modifier differ",
                            f"Created by {creator!r}, last modified by {last!r}."))
    # app / package consistency
    if appname and pkg:
        a = appname.lower()
        if (pkg == "Word" and "word" not in a and "office" not in a and "libre" not in a) or \
           (pkg == "Excel" and "excel" not in a and "office" not in a and "libre" not in a):
            findings.append(_mf("Mismatch", "Review", "Moderate", "Application name does not match the package type",
                                f"Package is {pkg} but Application = {appname!r}."))
    # non-standard parts
    odd = [n for n in names if n.startswith("[trash]") or "vbaProject" in n or n.startswith("xl/externalLinks")
           or "embeddings/" in n or n.endswith(".bin") and "vbaProject" not in n]
    if any("vbaProject" in n for n in odd):
        findings.append(_mf("Document", "High", "High", "Document contains VBA macros", "vbaProject.bin present — executable content."))
    if any(n.startswith("[trash]") for n in odd):
        findings.append(_mf("Document", "Review", "Low", "Non-standard '[trash]' package part",
            "Orphaned parts left behind after an edit/repair; may hold residue of removed content."))
    if any("embeddings/" in n for n in odd):
        findings.append(_mf("Document", "Review", "Moderate", "Embedded OLE objects present", "Embedded objects can carry hidden files."))
    if any(n.startswith("xl/externalLinks") for n in odd):
        findings.append(_mf("Document", "Review", "Moderate", "External workbook links present", "Content may pull data from other files/URLs."))
    # zip member dates vs metadata
    try:
        zdates = [datetime.datetime(*i.date_time) for i in z.infolist() if i.date_time[0] > 1980]
        if zdates and modified:
            zmax = max(zdates)
            if abs((zmax - modified).total_seconds()) > 86400 * 2:
                findings.append(_mf("Mismatch", "Review", "Moderate", "ZIP member timestamps disagree with document metadata",
                    f"Package entries are dated {zmax} but core.xml says modified {modified}."))
    except Exception: pass
    # filesystem
    fs = datetime.datetime.fromtimestamp(os.stat(path).st_mtime)
    ts["Filesystem modified"] = str(fs)
    if modified and (fs - datetime.timedelta(hours=14)) < modified - datetime.timedelta(days=1):
        findings.append(_mf("Mismatch", "Review", "Low", "File-system time is earlier than the document's own modified time",
            f"Filesystem {fs} vs document {modified} (clock error, copied timestamps or metadata edit)."))
    return meta, findings, ts

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
