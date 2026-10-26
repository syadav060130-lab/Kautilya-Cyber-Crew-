# -*- coding: utf-8 -*-
"""CyberDrishti - Standalone APK analyzer."""
from .vault import *  # noqa: F401,F403

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 8 — APK ANALYZER (Standalone, no androguard required)
# ══════════════════════════════════════════════════════════════════════════════

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS":               {"cat":"SMS Surveillance","risk":90,"label":"CRITICAL"},
    "android.permission.RECEIVE_SMS":            {"cat":"SMS Intercept","risk":90,"label":"CRITICAL"},
    "android.permission.SEND_SMS":               {"cat":"SMS Fraud","risk":85,"label":"CRITICAL"},
    "android.permission.READ_CALL_LOG":          {"cat":"Call Surveillance","risk":85,"label":"CRITICAL"},
    "android.permission.PROCESS_OUTGOING_CALLS": {"cat":"Call Hijack","risk":95,"label":"CRITICAL"},
    "android.permission.RECORD_AUDIO":           {"cat":"Microphone Access","risk":80,"label":"HIGH"},
    "android.permission.CAMERA":                 {"cat":"Camera Access","risk":75,"label":"HIGH"},
    "android.permission.ACCESS_FINE_LOCATION":   {"cat":"GPS Tracking","risk":80,"label":"HIGH"},
    "android.permission.ACCESS_COARSE_LOCATION": {"cat":"Location Tracking","risk":60,"label":"MEDIUM"},
    "android.permission.READ_CONTACTS":          {"cat":"Contact Harvest","risk":70,"label":"HIGH"},
    "android.permission.READ_PHONE_STATE":       {"cat":"Device ID Theft","risk":65,"label":"HIGH"},
    "android.permission.READ_PHONE_NUMBERS":     {"cat":"Phone# Harvest","risk":70,"label":"HIGH"},
    "android.permission.READ_EXTERNAL_STORAGE":  {"cat":"File Access","risk":60,"label":"MEDIUM"},
    "android.permission.WRITE_EXTERNAL_STORAGE": {"cat":"File Tampering","risk":65,"label":"HIGH"},
    "android.permission.BIND_DEVICE_ADMIN":      {"cat":"Device Admin Abuse","risk":95,"label":"CRITICAL"},
    "android.permission.BIND_ACCESSIBILITY_SERVICE":{"cat":"Keylogger/Overlay","risk":90,"label":"CRITICAL"},
    "android.permission.SYSTEM_ALERT_WINDOW":    {"cat":"UI Overlay Attack","risk":85,"label":"CRITICAL"},
    "android.permission.REQUEST_INSTALL_PACKAGES":{"cat":"Dropper","risk":80,"label":"CRITICAL"},
    "android.permission.INTERNET":               {"cat":"Internet Access","risk":10,"label":"INFO"},
    "android.permission.CHANGE_NETWORK_STATE":   {"cat":"Network Manip","risk":40,"label":"MEDIUM"},
    "android.permission.READ_CALENDAR":          {"cat":"Calendar Spy","risk":55,"label":"MEDIUM"},
    "android.permission.GET_ACCOUNTS":           {"cat":"Account Harvest","risk":65,"label":"HIGH"},
    "android.permission.USE_BIOMETRIC":          {"cat":"Biometric Access","risk":75,"label":"HIGH"},
}

def analyze_apk_basic(filepath: str) -> Dict:
    """Basic APK analysis using zipfile (no androguard needed)."""
    result = {
        "filename": os.path.basename(filepath),
        "sha256": "", "md5": "", "sha1": "",
        "size_mb": 0, "package_name": "N/A", "permissions": [],
        "dangerous_permissions": [], "risk_score": 0,
        "threat_level": "LOW", "iocs": [], "error": "",
    }
    try:
        import zipfile
        hashes = compute_hashes(filepath)
        result["sha256"] = hashes["sha256"]
        result["md5"]    = hashes["md5"]
        result["sha1"]   = hashes["sha1"]
        result["size_mb"] = round(os.path.getsize(filepath)/(1<<20), 2)

        if not zipfile.is_zipfile(filepath):
            result["error"] = "Not a valid APK (ZIP) file"; return result

        with zipfile.ZipFile(filepath,"r") as z:
            names = z.namelist()
            result["file_count"] = len(names)

            # Parse AndroidManifest.xml (binary XML — simple heuristic)
            if "AndroidManifest.xml" in names:
                raw = z.read("AndroidManifest.xml")
                text = raw.decode("utf-8","ignore") + raw.decode("latin-1","ignore")
                # Extract permissions via regex on raw bytes (string form)
                perms_found = re.findall(
                    r'android\.permission\.[A-Z_]+', text)
                result["permissions"] = list(set(perms_found))

            # Extract IOCs from all files
            iocs = set()
            ip_re  = re.compile(rb'\b(?:\d{1,3}\.){3}\d{1,3}\b')
            url_re = re.compile(rb'https?://[^\s<>"\']{8,100}')
            for name in names[:200]:
                try:
                    data = z.read(name)
                    iocs.update(m.decode("ascii","ignore") for m in ip_re.findall(data))
                    iocs.update(m.decode("ascii","ignore") for m in url_re.findall(data))
                except Exception: pass
            result["iocs"] = [i for i in iocs
                              if not i.startswith("0.") and not i.startswith("127.")][:30]

        # Dangerous permission scoring
        dp = []
        score = 0
        for perm in result["permissions"]:
            if perm in DANGEROUS_PERMISSIONS:
                info = DANGEROUS_PERMISSIONS[perm]
                dp.append({"permission": perm, "risk": info["risk"],
                           "category": info["cat"], "label": info["label"]})
                score += info["risk"]
        result["dangerous_permissions"] = sorted(dp, key=lambda x: -x["risk"])
        score = min(100, score // max(1, len(dp)) if dp else 0)
        result["risk_score"] = score
        result["threat_level"] = (
            "CRITICAL" if score>80 else "HIGH" if score>60
            else "MEDIUM" if score>40 else "LOW")
    except Exception as e:
        result["error"] = str(e)
    return result

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
