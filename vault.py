# -*- coding: utf-8 -*-
"""CyberDrishti - Evidence Vault (SQLite) with chain of custody."""
from .media_pipeline import *  # noqa: F401,F403

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 7 — EVIDENCE VAULT (SQLite)
# ══════════════════════════════════════════════════════════════════════════════

class EvidenceVault:
    """Tamper-evident digital evidence management with chain-of-custody."""

    def __init__(self, vault_dir: str = ""):
        if not vault_dir:
            vault_dir = os.path.join(os.path.expanduser("~"), "CyberDrishti_Vault")
        self.vault_dir     = vault_dir
        self.db_path       = os.path.join(vault_dir, "evidence.db")
        self.store_dir     = os.path.join(vault_dir, "files")
        os.makedirs(self.store_dir, exist_ok=True)
        self._init_db()

    # ── DB Init ───────────────────────────────────────────────────────────────
    def _init_db(self):
        c = self._conn()
        cur = c.cursor()
        cur.executescript("""
            CREATE TABLE IF NOT EXISTS evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id TEXT UNIQUE NOT NULL,
                case_number TEXT, filename TEXT, original_path TEXT, stored_path TEXT,
                file_size INTEGER, sha256 TEXT, md5 TEXT, sha1 TEXT,
                file_type TEXT, mime_type TEXT,
                acquired_at TEXT, acquired_by TEXT,
                integrity_status TEXT DEFAULT 'VERIFIED', last_verified TEXT,
                metadata JSON, tags TEXT, notes TEXT,
                chain_hash TEXT, prev_chain_hash TEXT
            );
            CREATE TABLE IF NOT EXISTS custody_chain (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id TEXT, action TEXT, performed_by TEXT,
                performed_at TEXT, details TEXT, chain_hash TEXT, prev_hash TEXT
            );
            CREATE TABLE IF NOT EXISTS cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_number TEXT UNIQUE, case_title TEXT, case_type TEXT,
                investigating_officer TEXT, station TEXT, district TEXT,
                created_at TEXT, status TEXT DEFAULT 'ACTIVE', notes TEXT
            );
        """)
        c.commit(); c.close()

    def _conn(self) -> sqlite3.Connection:
        cn = sqlite3.connect(self.db_path)
        cn.row_factory = sqlite3.Row
        return cn

    def _last_chain_hash(self) -> str:
        cn = self._conn(); cur = cn.cursor()
        cur.execute("SELECT chain_hash FROM custody_chain ORDER BY id DESC LIMIT 1")
        row = cur.fetchone(); cn.close()
        return row["chain_hash"] if row else "GENESIS"

    def _chain_hash(self, ev_id, prev, data) -> str:
        raw = f"{ev_id}|{prev}|{data}|{time.time()}"
        return hashlib.sha256(raw.encode()).hexdigest()

    # ── Add Evidence ──────────────────────────────────────────────────────────
    def add_evidence(self, filepath, case_number, acquired_by,
                     tags="", notes="", copy_to_vault=True, cb=None) -> Dict:
        if not os.path.exists(filepath):
            return {"success": False, "error": f"File not found: {filepath}"}
        try:
            if cb: cb(5, "Computing hashes…")
            hashes = compute_hashes(filepath, cb)
            if cb: cb(55, "Extracting metadata…")
            meta   = self._extract_meta(filepath)

            ts = datetime.datetime.now()
            fn = os.path.basename(filepath)
            ts_str = ts.strftime("%Y%m%d%H%M%S")
            raw_id = f"{case_number}_{fn}_{ts_str}_{hashes['sha256'][:8]}"
            short  = hashlib.md5(raw_id.encode()).hexdigest()[:8].upper()
            ev_id  = f"EV-{ts_str[:8]}-{short}"

            stored = filepath
            if copy_to_vault:
                if cb: cb(70, "Copying to vault…")
                stored = os.path.join(self.store_dir, f"{ev_id}_{fn}")
                shutil.copy2(filepath, stored)

            acquired_at = ts.isoformat()
            prev_hash   = self._last_chain_hash()
            c_hash      = self._chain_hash(ev_id, prev_hash, f"{ev_id}|{hashes['sha256']}|{acquired_at}")

            size  = os.path.getsize(filepath)
            mime, _ = mimetypes.guess_type(filepath)
            ext   = os.path.splitext(filepath)[1].lower()
            ftype = self._categorize(ext, mime or "")

            cn = self._conn(); cur = cn.cursor()
            cur.execute("""INSERT INTO evidence
                (evidence_id,case_number,filename,original_path,stored_path,
                 file_size,sha256,md5,sha1,file_type,mime_type,
                 acquired_at,acquired_by,integrity_status,last_verified,
                 metadata,tags,notes,chain_hash,prev_chain_hash)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,'VERIFIED ✅',?,?,?,?,?,?)""",
                (ev_id,case_number,fn,filepath,stored,size,
                 hashes["sha256"],hashes["md5"],hashes["sha1"],ftype,mime or "unknown",
                 acquired_at,acquired_by,acquired_at,
                 json.dumps(meta),tags,notes,c_hash,prev_hash))
            cur.execute("""INSERT INTO custody_chain
                (evidence_id,action,performed_by,performed_at,details,chain_hash,prev_hash)
                VALUES(?,?,?,?,?,?,?)""",
                (ev_id,"ACQUIRED",acquired_by,acquired_at,
                 f"Evidence acquired from: {filepath}",c_hash,prev_hash))
            cn.commit(); cn.close()
            if cb: cb(100, "Evidence added!")
            return {"success":True,"evidence_id":ev_id,**hashes,
                    "file_type":ftype,"file_size":size,"acquired_at":acquired_at}
        except Exception as e:
            return {"success": False, "error": str(e)}

    # ── Verify Evidence ───────────────────────────────────────────────────────
    def verify_evidence(self, ev_id: str, by: str = "System") -> Dict:
        cn = self._conn(); cur = cn.cursor()
        cur.execute("SELECT * FROM evidence WHERE evidence_id=?", (ev_id,))
        row = cur.fetchone()
        if not row: cn.close(); return {"success":False,"error":"Not found"}
        path = row["stored_path"]
        if not os.path.exists(path):
            cn.close(); return {"success":False,"error":"File missing!","integrity_status":"MISSING ⚠️"}
        h = compute_hashes(path)
        intact = h["sha256"] == row["sha256"]
        status = "VERIFIED ✅" if intact else "TAMPERED ❌"
        now = datetime.datetime.now().isoformat()
        cur.execute("UPDATE evidence SET integrity_status=?,last_verified=? WHERE evidence_id=?",
                    (status,now,ev_id))
        prev = self._last_chain_hash()
        ch = self._chain_hash(ev_id,prev,f"VERIFY|{status}|{now}")
        cur.execute("""INSERT INTO custody_chain
            (evidence_id,action,performed_by,performed_at,details,chain_hash,prev_hash)
            VALUES(?,?,?,?,?,?,?)""",
            (ev_id,"INTEGRITY_CHECK",by,now,
             f"Integrity {'PASSED' if intact else 'FAILED'}. Hash: {h['sha256'][:16]}…",ch,prev))
        cn.commit(); cn.close()
        return {"success":True,"evidence_id":ev_id,"is_intact":intact,"status":status,
                "original_sha256":row["sha256"],"current_sha256":h["sha256"],"verified_at":now}

    # ── CRUD helpers ──────────────────────────────────────────────────────────
    def get_all_evidence(self, case_number="") -> List[Dict]:
        cn = self._conn(); cur = cn.cursor()
        if case_number:
            cur.execute("SELECT * FROM evidence WHERE case_number=? ORDER BY acquired_at DESC",(case_number,))
        else:
            cur.execute("SELECT * FROM evidence ORDER BY acquired_at DESC")
        rows = [dict(r) for r in cur.fetchall()]; cn.close(); return rows

    def get_custody_chain(self, ev_id: str) -> List[Dict]:
        cn = self._conn(); cur = cn.cursor()
        cur.execute("SELECT * FROM custody_chain WHERE evidence_id=? ORDER BY id ASC",(ev_id,))
        rows = [dict(r) for r in cur.fetchall()]; cn.close(); return rows

    def get_all_custody(self, ev_id_filter="") -> List[Dict]:
        cn = self._conn(); cur = cn.cursor()
        if ev_id_filter:
            cur.execute("SELECT * FROM custody_chain WHERE evidence_id LIKE ? ORDER BY id DESC LIMIT 500",
                        (f"%{ev_id_filter}%",))
        else:
            cur.execute("SELECT * FROM custody_chain ORDER BY id DESC LIMIT 500")
        rows = [dict(r) for r in cur.fetchall()]; cn.close(); return rows

    def add_case(self, number, title, ctype, officer, station, district, notes="") -> bool:
        try:
            cn = self._conn(); cur = cn.cursor()
            cur.execute("""INSERT OR IGNORE INTO cases
                (case_number,case_title,case_type,investigating_officer,station,district,created_at,notes)
                VALUES(?,?,?,?,?,?,?,?)""",
                (number,title,ctype,officer,station,district,
                 datetime.datetime.now().isoformat(),notes))
            cn.commit(); cn.close(); return True
        except Exception: return False

    def get_all_cases(self) -> List[Dict]:
        cn = self._conn(); cur = cn.cursor()
        cur.execute("SELECT * FROM cases ORDER BY created_at DESC")
        rows = [dict(r) for r in cur.fetchall()]; cn.close(); return rows

    def delete_evidence(self, ev_id: str) -> Dict:
        cn = self._conn()
        try:
            cur = cn.cursor()
            cur.execute("SELECT * FROM evidence WHERE evidence_id=?", (ev_id,))
            evidence = cur.fetchone()
            if not evidence:
                return {"success": False, "error": "Evidence not found."}

            now = datetime.datetime.now().isoformat()
            cur.execute("SELECT chain_hash FROM custody_chain ORDER BY id DESC LIMIT 1")
            row = cur.fetchone()
            prev = row["chain_hash"] if row else "GENESIS"
            chain_hash = self._chain_hash(ev_id, prev, f"DELETED|{now}")
            cur.execute("""INSERT INTO custody_chain
                (evidence_id,action,performed_by,performed_at,details,chain_hash,prev_hash)
                VALUES(?,?,?,?,?,?,?)""",
                (ev_id, "DELETED", "User", now,
                 "Evidence record deleted; prior custody history retained.",
                 chain_hash, prev))
            cur.execute("DELETE FROM evidence WHERE evidence_id=?", (ev_id,))
            cn.commit()
        except sqlite3.Error as exc:
            cn.rollback()
            return {"success": False, "error": str(exc)}
        finally:
            cn.close()

        warning = self._remove_vault_copy(evidence["stored_path"])
        return {"success": True, "warning": warning}

    def delete_case(self, case_number: str) -> Dict:
        cn = self._conn()
        stored_paths = []
        try:
            cur = cn.cursor()
            cur.execute("SELECT case_number FROM cases WHERE case_number=?", (case_number,))
            if not cur.fetchone():
                return {"success": False, "error": "Case not found."}

            cur.execute("SELECT evidence_id,stored_path FROM evidence WHERE case_number=?",
                        (case_number,))
            evidence_rows = cur.fetchall()
            now = datetime.datetime.now().isoformat()
            cur.execute("SELECT chain_hash FROM custody_chain ORDER BY id DESC LIMIT 1")
            row = cur.fetchone()
            prev = row["chain_hash"] if row else "GENESIS"
            for evidence in evidence_rows:
                ev_id = evidence["evidence_id"]
                chain_hash = self._chain_hash(
                    ev_id, prev, f"DELETED_WITH_CASE|{case_number}|{now}")
                cur.execute("""INSERT INTO custody_chain
                    (evidence_id,action,performed_by,performed_at,details,chain_hash,prev_hash)
                    VALUES(?,?,?,?,?,?,?)""",
                    (ev_id, "DELETED_WITH_CASE", "User", now,
                     f"Case {case_number} and its evidence record deleted; "
                     "prior custody history retained.",
                     chain_hash, prev))
                prev = chain_hash
                stored_paths.append(evidence["stored_path"])

            cur.execute("DELETE FROM evidence WHERE case_number=?", (case_number,))
            cur.execute("DELETE FROM cases WHERE case_number=?", (case_number,))
            cn.commit()
        except sqlite3.Error as exc:
            cn.rollback()
            return {"success": False, "error": str(exc)}
        finally:
            cn.close()

        warnings = [warning for path in stored_paths
                    if (warning := self._remove_vault_copy(path))]
        return {"success": True, "deleted_evidence": len(stored_paths),
                "warnings": warnings}

    def _remove_vault_copy(self, filepath: str) -> str:
        if not filepath:
            return ""
        vault_root = os.path.normcase(os.path.abspath(self.store_dir))
        target = os.path.normcase(os.path.abspath(filepath))
        try:
            if os.path.commonpath([vault_root, target]) != vault_root:
                return ""
            if os.path.isfile(target):
                os.remove(target)
        except (OSError, ValueError) as exc:
            return f"Could not remove stored vault copy '{filepath}': {exc}"
        return ""

    def log_custody(self, ev_id, action, by, details="") -> bool:
        try:
            cn = self._conn(); cur = cn.cursor()
            now = datetime.datetime.now().isoformat()
            prev = self._last_chain_hash()
            ch = self._chain_hash(ev_id,prev,f"{action}|{details}|{now}")
            cur.execute("""INSERT INTO custody_chain
                (evidence_id,action,performed_by,performed_at,details,chain_hash,prev_hash)
                VALUES(?,?,?,?,?,?,?)""",(ev_id,action,by,now,details,ch,prev))
            cn.commit(); cn.close(); return True
        except Exception: return False

    def get_stats(self) -> Dict:
        cn = self._conn(); cur = cn.cursor()
        def q(sql,p=()):
            cur.execute(sql,p); r=cur.fetchone(); return list(r)[0] if r else 0
        stats = {
            "total_evidence": q("SELECT COUNT(*) FROM evidence"),
            "total_cases":    q("SELECT COUNT(*) FROM cases"),
            "verified":       q("SELECT COUNT(*) FROM evidence WHERE integrity_status LIKE 'VERIFIED%'"),
            "tampered":       q("SELECT COUNT(*) FROM evidence WHERE integrity_status LIKE 'TAMPERED%'"),
            "total_size_mb":  round((q("SELECT SUM(file_size) FROM evidence") or 0)/(1<<20),2),
            "custody_entries":q("SELECT COUNT(*) FROM custody_chain"),
        }
        cn.close(); return stats

    # ── Metadata helpers ──────────────────────────────────────────────────────
    def _extract_meta(self, filepath) -> Dict:
        meta = {}
        try:
            st = os.stat(filepath)
            meta["size_bytes"] = st.st_size
            meta["created"]    = datetime.datetime.fromtimestamp(st.st_ctime).isoformat()
            meta["modified"]   = datetime.datetime.fromtimestamp(st.st_mtime).isoformat()
            meta["accessed"]   = datetime.datetime.fromtimestamp(st.st_atime).isoformat()
            ext = os.path.splitext(filepath)[1].lower()
            if HAS_PIL and ext in {".jpg",".jpeg",".png",".tiff",".bmp"}:
                try:
                    img = Image.open(filepath)
                    meta["image_size"] = f"{img.width}x{img.height}"
                    meta["mode"] = img.mode
                    exif = img._getexif() if hasattr(img,"_getexif") else None
                    if exif:
                        exm = {}
                        for tid,val in exif.items():
                            tag = TAGS.get(tid,tid)
                            if isinstance(val,(str,int,float)):
                                exm[str(tag)] = str(val)[:200]
                        meta["exif"] = exm
                except Exception: pass
        except Exception as e:
            meta["error"] = str(e)
        return meta

    def _categorize(self, ext, mime) -> str:
        cats = {
            "IMAGE": {".jpg",".jpeg",".png",".bmp",".tiff",".gif",".webp",".heic"},
            "VIDEO": {".mp4",".avi",".mov",".mkv",".wmv",".3gp",".flv"},
            "AUDIO": {".mp3",".wav",".aac",".ogg",".m4a",".flac"},
            "DOCUMENT":{".pdf",".doc",".docx",".xls",".xlsx",".ppt",".pptx",".txt",".csv"},
            "APK":   {".apk",".xapk",".apks"},
            "EXECUTABLE":{".exe",".dll",".sys",".bat",".ps1",".sh"},
            "ARCHIVE":{".zip",".rar",".7z",".tar",".gz"},
            "DATABASE":{".db",".sqlite",".sqlite3"},
        }
        for cat,exts in cats.items():
            if ext in exts: return cat
        if "text" in mime: return "TEXT"
        return "BINARY"


# Singleton vault
_VAULT = EvidenceVault()

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
