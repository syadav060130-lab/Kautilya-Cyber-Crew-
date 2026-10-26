# -*- coding: utf-8 -*-
"""CyberDrishti - CyberDrishtiAI - Google Gemini forensic analyst."""
from .prompts import *  # noqa: F401,F403

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 5 — AI ENGINE
# ══════════════════════════════════════════════════════════════════════════════

class CyberDrishtiAI:
    """Google Gemini-powered forensic AI analyst."""

    MODELS = [
        "gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.0-flash",
    ]

    def __init__(self):
        self._client       = None
        self._model_name   = ""
        self.is_configured = False
        self.last_error    = ""
        self.api_key       = ""

    # ── Configuration ─────────────────────────────────────────────────────────
    def configure(self, api_key: str) -> bool:
        if not GEMINI_AVAILABLE:
            self.last_error = (
                "Gemini SDK is unavailable in this Python environment. "
                f'Run: "{sys.executable}" -m pip install google-genai'
            )
            if GEMINI_IMPORT_ERROR:
                self.last_error += f" ({GEMINI_IMPORT_ERROR})"
            return False
        if not api_key.strip():
            self.last_error = "API key is empty"
            return False
        try:
            client = _google_genai.Client(api_key=api_key.strip())
            available = []
            discovery_error = ""
            try:
                for model in client.models.list():
                    actions = model.supported_actions or []
                    name = (model.name or "").rsplit("/", 1)[-1]
                    if name and "generateContent" in actions:
                        available.append(name)
            except Exception as exc:
                discovery_error = str(exc).replace(api_key.strip(), "[redacted]")

            candidates = [name for name in self.MODELS if name in available]
            candidates.extend(name for name in available if name not in candidates)
            if not candidates:
                candidates = self.MODELS

            errors = []
            for model_name in candidates:
                try:
                    r = client.models.generate_content(
                        model=model_name, contents="Reply: READY")
                    if r and r.text:
                        used = model_name
                        break
                    errors.append(f"{model_name}: empty response")
                except Exception as exc:
                    detail = str(exc).replace(api_key.strip(), "[redacted]")
                    errors.append(f"{model_name}: {detail}")
            else:
                self.last_error = (
                    "Gemini connection failed. "
                    + (f"Model discovery: {discovery_error}. " if discovery_error else "")
                    + ("; ".join(errors[-3:]) or "No usable text-generation model was found.")
                )
                return False

            if not used:
                self.last_error = "Gemini connection failed: no model returned a text response."
                return False
            self._client       = client
            self._model_name   = used
            self.is_configured = True
            self.api_key       = api_key.strip()
            self.last_error    = ""
            return True
        except Exception as e:
            self.last_error = str(e).replace(api_key.strip(), "[redacted]")
            return False

    # ── Internal call ─────────────────────────────────────────────────────────
    def _ask(self, prompt: str) -> str:
        full = AI_SYSTEM_PROMPT + "\n\n" + prompt
        r = self._client.models.generate_content(model=self._model_name, contents=full)
        if not r or not r.text:
            raise RuntimeError(f"Gemini model {self._model_name} returned an empty response.")
        return r.text

    # ── Public analysis methods ───────────────────────────────────────────────
    def analyze_evidence(self, data: Dict, cb=None) -> str:
        if not self.is_configured:
            return self._offline_evidence(data)
        self.last_error = ""
        try:
            if cb: cb("🤖 AI analyzing evidence...", 10)
            result = self._ask(EVIDENCE_ANALYSIS_PROMPT.format(
                evidence_json=json.dumps(data, indent=2, default=str)[:8000]))
            if cb: cb("✅ Done", 100)
            return result
        except Exception as e:
            self.last_error = str(e)
            return self._offline_evidence(data)

    def analyze_cdr(self, data: Dict, cb=None) -> str:
        if not self.is_configured:
            return self._offline_cdr(data)
        self.last_error = ""
        try:
            if cb: cb("🤖 AI analyzing CDR...", 10)
            result = self._ask(CDR_ANALYSIS_PROMPT.format(
                cdr_json=json.dumps(data, indent=2, default=str)[:8000]))
            if cb: cb("✅ Done", 100)
            return result
        except Exception as e:
            self.last_error = str(e)
            return self._offline_cdr(data)

    def analyze_apk(self, data: Dict, cb=None) -> str:
        if not self.is_configured:
            return self._offline_apk(data)
        self.last_error = ""
        try:
            if cb: cb("🤖 AI analyzing APK...", 10)
            result = self._ask(APK_ANALYSIS_PROMPT.format(
                apk_json=json.dumps(data, indent=2, default=str)[:8000]))
            if cb: cb("✅ Done", 100)
            return result
        except Exception as e:
            self.last_error = str(e)
            return self._offline_apk(data)

    def detect_anomalies(self, items: List, cb=None) -> str:
        if not self.is_configured:
            return self._offline_anomaly(items)
        self.last_error = ""
        try:
            if cb: cb("🤖 Detecting anomalies...", 10)
            result = self._ask(ANOMALY_DETECTION_PROMPT.format(
                collection_json=json.dumps(items, indent=2, default=str)[:8000]))
            if cb: cb("✅ Done", 100)
            return result
        except Exception as e:
            self.last_error = str(e)
            return self._offline_anomaly(items)

    def investigation_summary(self, case: Dict) -> str:
        if not self.is_configured:
            return self._offline_summary(case)
        self.last_error = ""
        try:
            p = f"""Generate Bihar Police cyber investigation summary:\n
CASE: {json.dumps(case, indent=2, default=str)[:5000]}

Write:
- Case overview in HINDI (2-3 sentences)
- 5 key digital evidence bullet points
- Suspect digital footprint
- Next actions for IO
- Applicable IT Act 2000 / IPC sections"""
            return self._ask(p)
        except Exception as e:
            self.last_error = str(e)
            return self._offline_summary(case)

    # ── Offline fallbacks ─────────────────────────────────────────────────────
    def _offline_evidence(self, data):
        items = data.get("items", [])
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        rows = "\n".join(
            f"- [{i.get('evidence_id','N/A')}] {i.get('filename','?')} | {i.get('sha256','?')[:16]}..."
            for i in items[:20])
        return (f"# 🔍 CyberDrishti Evidence Analysis\n**Generated:** {ts} | **Mode:** Offline\n\n"
                f"## Evidence Items\n{rows}\n\n"
                f"⚠️ Configure Gemini API key in Settings for AI analysis.")

    def _offline_cdr(self, data):
        return (f"# 📞 CDR Analysis\n**Mode:** Offline\n\n"
                f"- Total CDR Events: {data.get('total_calls','N/A')}\n"
                f"- Unique Numbers: {data.get('unique_numbers','N/A')}\n\n"
                f"⚠️ Configure Gemini API key for AI pattern analysis.")

    def _offline_apk(self, data):
        risk = data.get("risk_score", 0)
        lvl = "CRITICAL" if risk>80 else "HIGH" if risk>60 else "MEDIUM" if risk>40 else "LOW"
        perms = "\n".join(f"- ⚠️ {p}" for p in data.get("dangerous_permissions",[])[:15])
        return (f"# 📱 APK Analysis\n**Mode:** Offline\n\n"
                f"**Risk:** {risk}/100 → **{lvl}**\n\n"
                f"## Dangerous Permissions\n{perms}\n\n"
                f"⚠️ Configure Gemini API key for AI threat analysis.")

    def _offline_anomaly(self, items):
        return (f"# 🔎 Anomaly Detection\n**Mode:** Offline\nItems: {len(items)}\n\n"
                f"⚠️ Configure Gemini API key for AI anomaly detection.")

    def _offline_summary(self, case):
        return (f"# Bihar Police Case Summary\nCase: {case.get('case_number','N/A')}\n"
                f"⚠️ Configure Gemini API key for AI summary.")


# Singleton
_AI = CyberDrishtiAI()

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
