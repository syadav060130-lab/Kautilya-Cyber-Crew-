# -*- coding: utf-8 -*-
"""CyberDrishti - Running-process malware scanner."""
from .apk_analyzer import *  # noqa: F401,F403

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 9 — PROCESS SCANNER
# ══════════════════════════════════════════════════════════════════════════════

SUSPICIOUS_PROCESS_NAMES = {
    "mimikatz","meterpreter","cobalt","empire","netcat","ncat","nc","nmap",
    "psexec","wce","fgdump","pwdump","winenum","lazagne","sharpdump",
    "rubeus","bloodhound","crackmapexec","havoc","brute","keylog",
}
SUSPICIOUS_DIRS = {
    "\\appdata\\local\\temp\\", "\\windows\\temp\\",
    "\\programdata\\", "\\users\\public\\",
}

def scan_processes(cb=None) -> List[Dict]:
    """Scan running processes for suspicious indicators."""
    results = []
    if not HAS_PSUTIL:
        return [{"pid":0,"name":"psutil not installed",
                 "exe_path":"pip install psutil","threat_level":"INFO",
                 "risk_score":0,"threat_reasons":[]}]
    procs = list(psutil.process_iter(["pid","name","exe","cmdline","username","create_time"]))
    total = len(procs)
    for i, proc in enumerate(procs):
        if cb: cb(int(i*100/total), f"Scanning: {proc.info.get('name','?')}")
        try:
            name  = (proc.info.get("name") or "").lower()
            exe   = (proc.info.get("exe")  or "").lower()
            cmd   = " ".join(proc.info.get("cmdline") or []).lower()
            reasons = []
            score   = 0
            # Name check
            for s in SUSPICIOUS_PROCESS_NAMES:
                if s in name:
                    reasons.append(f"Suspicious name: {s}")
                    score += 40
            # Location check
            for d in SUSPICIOUS_DIRS:
                if d in exe:
                    reasons.append(f"Running from suspicious dir: {d}")
                    score += 25
            # No exe path
            if not exe and proc.info.get("pid",0) > 4:
                reasons.append("No executable path (hidden?)")
                score += 20
            # Cmd suspicious flags
            for flag in ["-enc","-encodedcommand","-nop","-exec bypass","invoke-expression","iex "]:
                if flag in cmd:
                    reasons.append(f"Suspicious cmdline flag: {flag}")
                    score += 30
            score = min(100, score)
            lvl = ("CRITICAL" if score>80 else "HIGH" if score>60
                   else "MEDIUM" if score>30 else "LOW")
            results.append({
                "pid": proc.info.get("pid","?"),
                "name": proc.info.get("name","Unknown"),
                "exe_path": proc.info.get("exe") or "N/A",
                "threat_level": lvl, "risk_score": score,
                "threat_reasons": reasons,
                "username": proc.info.get("username","?"),
            })
        except Exception: pass
    return sorted(results, key=lambda x: -x["risk_score"])

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
