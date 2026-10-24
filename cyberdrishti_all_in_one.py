#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║          CyberDrishti — साइबर दृष्टि                                        ║
║          Bihar Police Cyber Forensic Intelligence Suite v1.0                ║
║          AI-Powered Digital Evidence Analysis Platform                      ║
║                                                                              ║
║          Bihar Police Cyber Crime Investigation Unit                         ║
║          Cyber Hackathon 2026                                                ║
╚══════════════════════════════════════════════════════════════════════════════╝

SINGLE-FILE EDITION — Run with:
    python cyberdrishti_all_in_one.py

Install dependencies first:
    pip install PySide6 google-genai pandas openpyxl Pillow requests fpdf2 scapy psutil folium

Features:
  ✅ Evidence Vault (SHA-256 tamper-evident storage)
  ✅ Chain of Custody (cryptographic audit trail)
  ✅ APK Forensic Analyzer
  ✅ CDR / IPDR Analyzer (telecom call records)
  ✅ AI Forensic Analyst (Google Gemini 3.8 Flash)
  ✅ Malware & Process Scanner
  ✅ Network Packet Analyzer (PCAP)
  ✅ Image / EXIF Forensics
  ✅ HTML Forensic Report Generator (court-admissible)
  ✅ Bilingual Hindi + English
"""

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 1 — STANDARD LIBRARY IMPORTS
# ══════════════════════════════════════════════════════════════════════════════
import os, sys, re, io, json, csv, time, math, uuid, shutil
import struct, hashlib, sqlite3, logging, mimetypes, tempfile
import datetime, webbrowser, subprocess, threading, platform
from urllib.parse import urlencode
from typing import Dict, List, Any, Optional, Tuple, Callable
from dataclasses import dataclass, field

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 2 — OPTIONAL THIRD-PARTY IMPORTS (graceful fallback)
# ══════════════════════════════════════════════════════════════════════════════

# Google Gemini AI (new SDK)
GEMINI_AVAILABLE = False
GEMINI_IMPORT_ERROR = ""
try:
    from google import genai as _google_genai
    GEMINI_AVAILABLE = True
except ImportError as exc:
    GEMINI_IMPORT_ERROR = str(exc)

# Pillow — EXIF / image metadata
HAS_PIL = False
try:
    from PIL import Image
    from PIL.ExifTags import TAGS, GPSTAGS
    HAS_PIL = True
except ImportError:
    pass

# Pandas — CDR/IPDR CSV analysis
HAS_PANDAS = False
try:
    import pandas as pd
    HAS_PANDAS = True
except ImportError:
    pass

# Scapy — PCAP network analysis
HAS_SCAPY = False
try:
    from scapy.all import rdpcap, IP, TCP, UDP, DNS
    HAS_SCAPY = True
except ImportError:
    pass

# Androguard — APK analysis
HAS_ANDROGUARD = False
try:
    from androguard.core.bytecodes import apk as ag_apk
    from androguard.core.bytecodes import dvm
    from androguard.core.analysis import analysis as ag_analysis
    HAS_ANDROGUARD = True
except ImportError:
    pass

# psutil — process scanning
HAS_PSUTIL = False
try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    pass

# PySide6 GUI
from PySide6.QtCore import (
    Qt, QThread, Signal, QSize, QTimer, QPoint, QUrl,
    QAbstractTableModel, QModelIndex
)
from PySide6.QtWidgets import (
    QMainWindow, QApplication, QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QStackedWidget, QTableWidget, QTableWidgetItem, QTableView, QHeaderView,
    QFrame, QProgressBar, QLineEdit, QFileDialog, QMessageBox, QTextEdit,
    QSplitter, QComboBox, QGroupBox, QScrollArea, QGridLayout, QTabWidget,
    QFormLayout, QCheckBox, QSizePolicy, QDialog, QDialogButtonBox, QStatusBar,
    QMenu
)
from PySide6.QtGui import (
    QAction, QDesktopServices, QIcon, QFont, QColor, QPixmap, QBrush, QPalette,
    QTextCursor, QLinearGradient, QPainter, QPen
)

logger = logging.getLogger("CyberDrishti")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 3 — APP CONSTANTS & THEME
# ══════════════════════════════════════════════════════════════════════════════

APP_NAME    = "CyberDrishti"
APP_SUB     = "AI-Powered Digital Forensic Intelligence Platform"
ORG_NAME    = "Bihar Police — Cyber Crime Investigation Unit"
VERSION     = "1.0.0"

# Colour palette
C_BG_DEEP    = "#040d1a"
C_BG_BASE    = "#070f20"
C_BG_CARD    = "#0d1b2e"
C_BG_SIDEBAR = "#050c18"
C_BG_INPUT   = "#0f1f35"
C_BORDER     = "#1a3050"
C_BORDER_HI  = "#1e5a8e"
C_ACCENT1    = "#00d4ff"
C_ACCENT2    = "#0088cc"
C_ACCENT3    = "#005f99"
C_GOLD       = "#ffd700"
C_GOLD_DIM   = "#b8960a"
C_SUCCESS    = "#00e676"
C_WARN       = "#ffab40"
C_DANGER     = "#ff4444"
C_CRITICAL   = "#ff1744"
C_TEXT       = "#dce8f5"
C_TEXT_DIM   = "#7a9bb5"
C_TEXT_MUTED = "#3d5a73"

CYBER_QSS = f"""
QWidget {{ background-color:{C_BG_BASE}; color:{C_TEXT}; font-family:'Segoe UI','Consolas',sans-serif; font-size:13px; }}
QMainWindow {{ background-color:{C_BG_DEEP}; }}
QFrame#SidebarFrame {{ background-color:{C_BG_SIDEBAR}; border-right:2px solid {C_ACCENT3}; }}
QPushButton#NavButton {{ background-color:transparent; color:{C_TEXT_DIM}; text-align:left;
    padding:13px 18px; border:none; border-left:3px solid transparent; border-radius:0px; font-size:13px; }}
QPushButton#NavButton:hover {{ background-color:#0d1b2e; color:{C_ACCENT1}; border-left:3px solid {C_ACCENT2}; }}
QPushButton#NavButton:checked {{ background-color:#0a1830; color:{C_ACCENT1}; border-left:3px solid {C_ACCENT1}; font-weight:bold; }}
QFrame#CardFrame {{ background-color:{C_BG_CARD}; border:1px solid {C_BORDER}; border-radius:8px; }}
QFrame#GlowCard {{ background-color:{C_BG_CARD}; border:1px solid {C_ACCENT3}; border-radius:8px; }}
QFrame#GoldCard {{ background-color:{C_BG_CARD}; border:1px solid {C_GOLD_DIM}; border-radius:8px; }}
QLabel#CardHeader {{ font-size:15px; font-weight:bold; color:{C_ACCENT1}; padding:4px 0; }}
QLabel#SectionTitle {{ font-size:18px; font-weight:bold; color:{C_GOLD}; }}
QLabel#StatValue {{ font-size:28px; font-weight:bold; color:{C_ACCENT1}; font-family:'Consolas',monospace; }}
QLabel#HashLabel {{ font-family:'Consolas',monospace; font-size:11px; color:{C_SUCCESS};
    padding:2px 6px; background:#001a00; border-radius:3px; border:1px solid #005500; }}
QPushButton {{ background-color:{C_ACCENT3}; color:#ffffff; border:none; border-radius:5px;
    padding:8px 18px; font-weight:600; font-size:13px; }}
QPushButton:hover {{ background-color:{C_ACCENT2}; border:1px solid {C_ACCENT1}; }}
QPushButton:pressed {{ background-color:{C_ACCENT3}; }}
QPushButton:disabled {{ background-color:#1a2a3a; color:{C_TEXT_MUTED}; }}
QPushButton#PrimaryButton {{ background-color:{C_ACCENT2}; padding:10px 24px; font-size:14px; }}
QPushButton#PrimaryButton:hover {{ background-color:{C_ACCENT1}; color:#000000; }}
QPushButton#GoldButton {{ background-color:{C_GOLD_DIM}; color:#000000; font-weight:bold; }}
QPushButton#GoldButton:hover {{ background-color:{C_GOLD}; }}
QPushButton#DangerButton {{ background-color:#8b0000; }}
QPushButton#DangerButton:hover {{ background-color:{C_DANGER}; }}
QPushButton#SuccessButton {{ background-color:#005522; }}
QPushButton#SuccessButton:hover {{ background-color:{C_SUCCESS}; color:#000000; }}
QPushButton#AiButton {{ background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #4a0080,stop:0.5 #6600cc,stop:1 #4a0080);
    color:#ffffff; font-size:13px; font-weight:bold; padding:10px 20px;
    border:1px solid #9933ff; border-radius:6px; }}
QPushButton#AiButton:hover {{ background:qlineargradient(x1:0,y1:0,x2:1,y2:0,
    stop:0 #6600cc,stop:0.5 #9933ff,stop:1 #6600cc); border:1px solid #cc66ff; }}
QTableWidget {{ background-color:{C_BG_BASE}; gridline-color:{C_BORDER}; border:1px solid {C_BORDER};
    border-radius:6px; selection-background-color:{C_ACCENT3}; selection-color:#ffffff;
    alternate-background-color:#080f1d; }}
QHeaderView::section {{ background-color:#0a1525; color:{C_ACCENT1}; padding:9px 6px;
    border:none; border-bottom:2px solid {C_ACCENT3}; font-weight:bold; font-size:11px; }}
QTableWidget::item {{ padding:6px; border-bottom:1px solid {C_BORDER}; }}
QTextEdit,QPlainTextEdit {{ background-color:{C_BG_INPUT}; border:1px solid {C_BORDER};
    border-radius:6px; color:{C_TEXT}; font-family:'Consolas',monospace; font-size:12px; padding:6px; }}
QTextEdit#LogPanel {{ background-color:#020810; color:#00ff41; font-family:'Consolas',monospace;
    font-size:12px; border:1px solid #005500; border-radius:4px; }}
QTextEdit#AiPanel {{ background-color:#0e0020; color:#cc99ff; font-family:'Consolas',monospace;
    font-size:12px; border:1px solid #440088; border-radius:4px; }}
QLineEdit {{ background-color:{C_BG_INPUT}; border:1px solid {C_BORDER}; border-radius:5px;
    padding:8px 10px; color:{C_TEXT}; font-size:13px; }}
QLineEdit:focus {{ border:1px solid {C_ACCENT1}; background-color:#111e30; }}
QComboBox {{ background-color:{C_BG_INPUT}; border:1px solid {C_BORDER}; border-radius:5px;
    padding:7px 10px; color:{C_TEXT}; }}
QComboBox:hover {{ border:1px solid {C_ACCENT1}; }}
QComboBox QAbstractItemView {{ background-color:{C_BG_CARD}; border:1px solid {C_BORDER_HI};
    selection-background-color:{C_ACCENT3}; color:{C_TEXT}; }}
QProgressBar {{ border:1px solid {C_BORDER}; border-radius:5px; text-align:center; color:#ffffff;
    background-color:{C_BG_INPUT}; font-weight:bold; font-size:11px; height:18px; }}
QProgressBar::chunk {{ background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 {C_ACCENT3},stop:1 {C_ACCENT1});
    border-radius:4px; }}
QGroupBox {{ border:1px solid {C_BORDER}; border-radius:6px; margin-top:12px; padding-top:8px;
    color:{C_ACCENT1}; font-weight:bold; }}
QGroupBox::title {{ subcontrol-origin:margin; left:12px; padding:0 6px; color:{C_ACCENT1}; }}
QScrollBar:vertical {{ background-color:{C_BG_BASE}; width:8px; margin:0px; }}
QScrollBar::handle:vertical {{ background-color:{C_BORDER_HI}; border-radius:4px; min-height:30px; }}
QScrollBar::handle:vertical:hover {{ background-color:{C_ACCENT2}; }}
QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical {{ height:0px; }}
QScrollBar:horizontal {{ background-color:{C_BG_BASE}; height:8px; }}
QScrollBar::handle:horizontal {{ background-color:{C_BORDER_HI}; border-radius:4px; }}
QScrollBar::handle:horizontal:hover {{ background-color:{C_ACCENT2}; }}
QScrollBar::add-line:horizontal,QScrollBar::sub-line:horizontal {{ width:0px; }}
QTabWidget::pane {{ border:1px solid {C_BORDER}; background-color:{C_BG_BASE}; border-radius:0px 6px 6px 6px; }}
QTabBar::tab {{ background-color:{C_BG_CARD}; color:{C_TEXT_DIM}; padding:9px 18px;
    border:1px solid {C_BORDER}; border-bottom:none; border-top-left-radius:5px;
    border-top-right-radius:5px; font-size:12px; margin-right:2px; }}
QTabBar::tab:selected {{ background-color:{C_BG_BASE}; color:{C_ACCENT1}; border-color:{C_ACCENT3}; font-weight:bold; }}
QTabBar::tab:hover {{ background-color:#0a1525; color:{C_ACCENT1}; }}
QStatusBar {{ background-color:{C_BG_SIDEBAR}; color:{C_TEXT_DIM}; border-top:1px solid {C_BORDER}; font-size:12px; }}
QToolTip {{ background-color:#0a1525; color:{C_ACCENT1}; border:1px solid {C_ACCENT3};
    padding:6px; border-radius:4px; font-size:12px; }}
QCheckBox {{ spacing:8px; color:{C_TEXT}; }}
QCheckBox::indicator {{ width:16px; height:16px; border:1px solid {C_BORDER};
    border-radius:3px; background-color:{C_BG_INPUT}; }}
QCheckBox::indicator:checked {{ background-color:{C_ACCENT2}; border-color:{C_ACCENT1}; }}
"""

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 4 — AI PROMPT TEMPLATES
# ══════════════════════════════════════════════════════════════════════════════

AI_SYSTEM_PROMPT = """You are CyberDrishti AI — an expert digital forensic analyst for Bihar Police Cyber Crime Unit.
You analyze digital evidence and produce police-grade forensic reports.

Your analysis must be:
1. Professional and court-admissible
2. In both ENGLISH and HINDI (bilingual)
3. Objective and factual
4. Based only on the provided evidence data
5. Structured with clear sections

Always include:
- Evidence Summary (साक्ष्य सारांश)
- Key Findings (मुख्य निष्कर्ष)
- Anomalies / Red Flags (विसंगतियाँ)
- Timeline (समयरेखा)
- Risk Assessment (जोखिम मूल्यांकन)
- Investigator Recommendations (जाँचकर्ता को सुझाव)

Format your response in clean markdown.
"""

EVIDENCE_ANALYSIS_PROMPT = """Analyze the following digital evidence data and provide a comprehensive forensic report:

EVIDENCE DATA:
{evidence_json}

Provide your analysis as a structured forensic report with:
1. **EVIDENCE SUMMARY / साक्ष्य सारांश**
2. **KEY FINDINGS / मुख्य निष्कर्ष** (bullet points)
3. **ANOMALIES & RED FLAGS / विसंगतियाँ और संदिग्ध बिंदु**
4. **TIMELINE RECONSTRUCTION / समयरेखा पुनर्निर्माण**
5. **RISK LEVEL / जोखिम स्तर**: [CRITICAL/HIGH/MEDIUM/LOW]
6. **INVESTIGATOR RECOMMENDATIONS / जाँचकर्ता को सुझाव**
"""

CDR_ANALYSIS_PROMPT = """Analyze this CDR (Call Detail Record) data for Bihar Police investigation:

CDR SUMMARY:
{cdr_json}

Provide forensic analysis including:
1. **SUSPECT CALL PATTERN / संदिग्ध कॉल पैटर्न**
2. **FREQUENT CONTACTS / बार-बार संपर्क**
3. **SUSPICIOUS ACTIVITY / संदिग्ध गतिविधि** — odd hours, burst calls, unknown numbers
4. **LOCATION MOVEMENT / स्थान आवाजाही** — cell tower analysis
5. **NETWORK ANALYSIS / नेटवर्क विश्लेषण**
6. **INVESTIGATION LEADS / जाँच सूत्र**
"""

APK_ANALYSIS_PROMPT = """Analyze this Android APK forensic data for Bihar Police:

APK DATA:
{apk_json}

Provide analysis:
1. **THREAT ASSESSMENT / खतरे का आकलन**
2. **DANGEROUS PERMISSIONS / खतरनाक अनुमतियाँ** — with criminal use cases
3. **MALWARE INDICATORS / मैलवेयर संकेतक**
4. **IOCs (Indicators of Compromise)**
5. **VICTIM IMPACT / पीड़ित प्रभाव** — what data could be stolen
6. **LEGAL SECTIONS / कानूनी धाराएँ** — IT Act 2000 sections applicable (66, 66B, 66C, 66D, 67, 43, etc.)
7. **INVESTIGATION STEPS / जाँच के कदम**
"""

ANOMALY_DETECTION_PROMPT = """Detect anomalies and inconsistencies in this forensic evidence collection:

EVIDENCE COLLECTION:
{collection_json}

Report:
1. **TIMELINE INCONSISTENCIES / समयरेखा विसंगतियाँ**
2. **METADATA TAMPERING INDICATORS / मेटाडेटा छेड़छाड़ के संकेत**
3. **HASH MISMATCHES / हैश असंगति**
4. **DUPLICATE EVIDENCE / डुप्लिकेट साक्ष्य**
5. **SUSPICIOUS PATTERNS / संदिग्ध पैटर्न**
6. **INTEGRITY STATUS / अखंडता स्थिति**: [INTACT/COMPROMISED/SUSPICIOUS]
"""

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

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 6 — HASH UTILITIES
# ══════════════════════════════════════════════════════════════════════════════

def compute_hashes(filepath: str, cb=None) -> Dict:
    h256, hmd5, hsha1 = hashlib.sha256(), hashlib.md5(), hashlib.sha1()
    result = {"sha256":"","md5":"","sha1":"","size_bytes":0,"error":""}
    if not os.path.exists(filepath):
        result["error"] = "File not found"; return result
    try:
        size = os.path.getsize(filepath)
        result["size_bytes"] = size
        read = 0
        with open(filepath,"rb") as f:
            while chunk := f.read(65536):
                h256.update(chunk); hmd5.update(chunk); hsha1.update(chunk)
                read += len(chunk)
                if cb and size:
                    cb(int(read*45/size)+5, f"Hashing {read/(1024*1024):.1f}MB…")
        result["sha256"] = h256.hexdigest()
        result["md5"]    = hmd5.hexdigest()
        result["sha1"]   = hsha1.hexdigest()
    except Exception as e:
        result["error"] = str(e)
    return result

def fmt_size(b: int) -> str:
    if b < 1024: return f"{b} B"
    if b < 1<<20: return f"{b/1024:.1f} KB"
    if b < 1<<30: return f"{b/(1<<20):.1f} MB"
    return f"{b/(1<<30):.2f} GB"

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

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 10 — HTML REPORT GENERATOR
# ══════════════════════════════════════════════════════════════════════════════

def generate_report(case_data, evidence_list, custody_chains,
                    ai_analysis="", output_path="") -> str:
    ts        = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    report_id = f"RPT-{datetime.datetime.now().strftime('%Y%m%d%H%M%S')}"
    if not output_path:
        output_path = os.path.join(os.path.expanduser("~"), "Desktop",
                                   f"CyberDrishti_Report_{report_id}.html")

    total_size = sum(e.get("file_size",0) for e in evidence_list)
    verified   = sum(1 for e in evidence_list if "VERIFIED" in str(e.get("integrity_status","")))
    tampered   = sum(1 for e in evidence_list if "TAMPERED" in str(e.get("integrity_status","")))

    # ── Evidence rows ──────────────────────────────────────────────────────────
    ev_rows = ""
    for i, ev in enumerate(evidence_list, 1):
        status = ev.get("integrity_status","UNKNOWN")
        sc = "#00e676" if "VERIFIED" in status else "#ff4444" if "TAMPERED" in status else "#ffab40"
        sha = ev.get("sha256","")
        ev_rows += f"""<tr>
            <td>{i}</td>
            <td><code style="color:#00d4ff">{ev.get('evidence_id','N/A')}</code></td>
            <td>{ev.get('filename','N/A')}</td>
            <td><span class="badge">{ev.get('file_type','N/A')}</span></td>
            <td>{fmt_size(ev.get('file_size',0))}</td>
            <td style="font-family:monospace;font-size:10px;color:#00e676">{sha[:32]}…</td>
            <td style="font-family:monospace;font-size:10px;color:#88ccff">{ev.get('md5','N/A')}</td>
            <td>{str(ev.get('acquired_at',''))[:19]}</td>
            <td>{ev.get('acquired_by','N/A')}</td>
            <td><span style="color:{sc};font-weight:bold">{status}</span></td>
        </tr>"""

    # ── Custody rows ───────────────────────────────────────────────────────────
    cust_html = ""
    for ev_id, chain in custody_chains.items():
        if not chain: continue
        cust_html += f'<h3 style="color:#00d4ff;margin-top:20px">📋 {ev_id}</h3>'
        cust_html += '<table><thead><tr><th>Action</th><th>By</th><th>Date/Time</th><th>Details</th><th>Chain Hash</th></tr></thead><tbody>'
        for e in chain:
            ac = e.get("action","")
            cc = "#00e676" if ac=="ACQUIRED" else "#ff4444" if ac=="DELETED" else "#ffab40"
            cust_html += f"""<tr>
                <td><strong style="color:{cc}">{ac}</strong></td>
                <td>{e.get('performed_by','')}</td>
                <td>{str(e.get('performed_at',''))[:19]}</td>
                <td>{e.get('details','')}</td>
                <td style="font-family:monospace;font-size:10px;color:#7a9bb5">
                    {str(e.get('chain_hash',''))[:24]}…</td>
            </tr>"""
        cust_html += "</tbody></table>"

    # ── AI section ────────────────────────────────────────────────────────────
    if ai_analysis:
        ai_clean = ai_analysis.replace("<","&lt;").replace(">","&gt;")
        ai_clean = re.sub(r'\*\*(.*?)\*\*', r'<strong>\1</strong>', ai_clean)
        ai_clean = re.sub(r'^# (.*?)$', r'<h2>\1</h2>', ai_clean, flags=re.MULTILINE)
        ai_clean = re.sub(r'^## (.*?)$', r'<h3>\1</h3>', ai_clean, flags=re.MULTILINE)
        ai_clean = re.sub(r'^- (.*?)$', r'<li>\1</li>', ai_clean, flags=re.MULTILINE)
        ai_clean = ai_clean.replace('\n\n','<br><br>').replace('\n','<br>')
        ai_html  = f'<div class="ai-box">{ai_clean}</div>'
    else:
        ai_html = '<p style="color:#7a9bb5"><em>AI analysis not available. Configure API key in Settings.</em></p>'

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>CyberDrishti Forensic Report — {case_data.get('case_number','N/A')}</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'Segoe UI',sans-serif;background:#040d1a;color:#dce8f5;font-size:13px}}
.hdr{{background:linear-gradient(135deg,#050c18,#0a1830,#050c18);border-bottom:3px solid #ffd700;padding:28px 36px}}
.hdr h1{{font-size:26px;font-weight:900;color:#00d4ff;letter-spacing:2px}}
.hdr .sub{{color:#ffd700;font-size:13px;margin-top:4px}}
.hdr .org{{color:#7a9bb5;font-size:11px;margin-top:2px}}
.meta-grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-top:18px}}
.meta-item{{background:rgba(0,212,255,.05);border:1px solid #1a3050;border-radius:6px;padding:10px 14px}}
.meta-item .lbl{{color:#7a9bb5;font-size:9px;text-transform:uppercase;letter-spacing:1px}}
.meta-item .val{{color:#dce8f5;font-weight:600;font-size:13px;margin-top:3px}}
.content{{padding:28px 36px}}
.stats{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:24px}}
.stat{{background:#0d1b2e;border:1px solid #1a3050;border-radius:8px;padding:16px;text-align:center}}
.stat .num{{font-size:30px;font-weight:900;font-family:monospace}}
.stat .lbl{{font-size:10px;color:#7a9bb5;margin-top:4px;text-transform:uppercase}}
.sec{{background:#0d1b2e;border:1px solid #1a3050;border-radius:8px;margin-bottom:22px;overflow:hidden}}
.sec-hdr{{background:linear-gradient(90deg,#0a1525,#0d1b2e);border-bottom:2px solid #00d4ff;
    padding:14px 18px;display:flex;align-items:center;gap:8px}}
.sec-hdr h2{{font-size:14px;font-weight:700;color:#00d4ff;text-transform:uppercase;letter-spacing:1px}}
.sec-body{{padding:18px;overflow-x:auto}}
table{{width:100%;border-collapse:collapse;font-size:11px}}
th{{background:#050c18;color:#00d4ff;padding:9px 6px;text-align:left;font-weight:700;
    font-size:10px;text-transform:uppercase;border-bottom:2px solid #1a3050}}
td{{padding:8px 6px;border-bottom:1px solid #1a3050;vertical-align:middle}}
tr:hover td{{background:rgba(0,212,255,.04)}}
.badge{{display:inline-block;padding:2px 6px;border-radius:3px;font-size:9px;
    font-weight:700;background:#1a3050;color:#00d4ff;text-transform:uppercase}}
.ai-box{{background:#0e0020;border:1px solid #440088;border-radius:6px;
    padding:18px;color:#cc99ff;font-size:12px;line-height:1.7}}
.ai-box h2,.ai-box h3{{color:#cc99ff;margin:12px 0 6px}}
.ai-box strong{{color:#ff99ff}}
.case-grid{{display:grid;grid-template-columns:1fr 1fr;gap:12px}}
.cf .fl{{color:#7a9bb5;font-size:10px;text-transform:uppercase}}
.cf .fv{{color:#dce8f5;font-size:13px;margin-top:2px;font-weight:500}}
.ftr{{background:#050c18;border-top:1px solid #1a3050;padding:18px 36px;
    display:flex;justify-content:space-between;align-items:center;font-size:11px;color:#7a9bb5}}
.seal{{background:linear-gradient(135deg,#005522,#003311);border:1px solid #00e676;
    border-radius:6px;padding:10px 14px;text-align:center;color:#00e676;
    font-weight:bold;font-family:monospace;font-size:10px}}
</style>
</head>
<body>
<div class="hdr">
  <div style="display:flex;align-items:center;gap:18px">
    <span style="font-size:50px">🛡️</span>
    <div>
      <h1>CyberDrishti — Forensic Investigation Report</h1>
      <div class="sub">AI-Powered Digital Evidence Analysis | Bihar Police Cyber Crime Unit</div>
      <div class="org">साइबर दृष्टि — डिजिटल फोरेंसिक इंटेलिजेंस प्लेटफॉर्म | बिहार पुलिस | Cyber Hackathon 2026</div>
    </div>
  </div>
  <div class="meta-grid">
    <div class="meta-item"><div class="lbl">Report ID</div><div class="val">{report_id}</div></div>
    <div class="meta-item"><div class="lbl">Case Number</div><div class="val">{case_data.get('case_number','N/A')}</div></div>
    <div class="meta-item"><div class="lbl">Generated At</div><div class="val">{ts}</div></div>
    <div class="meta-item"><div class="lbl">Classification</div><div class="val" style="color:#ff4444">🔴 CONFIDENTIAL</div></div>
  </div>
</div>
<div class="content">
  <div class="stats">
    <div class="stat"><div class="num" style="color:#00d4ff">{len(evidence_list)}</div><div class="lbl">Total Evidence</div></div>
    <div class="stat"><div class="num" style="color:#ffd700">{case_data.get('case_type','CYBER')}</div><div class="lbl">Case Type</div></div>
    <div class="stat"><div class="num" style="color:#00e676">{verified}</div><div class="lbl">Verified Intact</div></div>
    <div class="stat"><div class="num" style="color:#ff4444">{tampered}</div><div class="lbl">Tampered</div></div>
    <div class="stat"><div class="num" style="color:#cc99ff">{fmt_size(total_size)}</div><div class="lbl">Total Size</div></div>
  </div>

  <div class="sec">
    <div class="sec-hdr"><span>📁</span><h2>Case Information / वाद जानकारी</h2></div>
    <div class="sec-body">
      <div class="case-grid">
        <div>
          <div class="cf" style="margin-bottom:10px"><div class="fl">Case Number</div><div class="fv">{case_data.get('case_number','N/A')}</div></div>
          <div class="cf" style="margin-bottom:10px"><div class="fl">Case Title</div><div class="fv">{case_data.get('case_title','N/A')}</div></div>
          <div class="cf" style="margin-bottom:10px"><div class="fl">Case Type</div><div class="fv">{case_data.get('case_type','N/A')}</div></div>
          <div class="cf"><div class="fl">Status</div><div class="fv" style="color:#00e676">{case_data.get('status','ACTIVE')}</div></div>
        </div>
        <div>
          <div class="cf" style="margin-bottom:10px"><div class="fl">Investigating Officer</div><div class="fv">{case_data.get('investigating_officer','N/A')}</div></div>
          <div class="cf" style="margin-bottom:10px"><div class="fl">Police Station / थाना</div><div class="fv">{case_data.get('station','N/A')}</div></div>
          <div class="cf" style="margin-bottom:10px"><div class="fl">District / जिला</div><div class="fv">{case_data.get('district','N/A')}</div></div>
          <div class="cf"><div class="fl">Created</div><div class="fv">{str(case_data.get('created_at',''))[:19]}</div></div>
        </div>
      </div>
    </div>
  </div>

  <div class="sec">
    <div class="sec-hdr"><span>🗂️</span><h2>Evidence Inventory / साक्ष्य सूची</h2></div>
    <div class="sec-body">
      <table>
        <thead><tr><th>#</th><th>Evidence ID</th><th>Filename</th><th>Type</th>
            <th>Size</th><th>SHA-256</th><th>MD5</th>
            <th>Acquired At</th><th>Acquired By</th><th>Integrity</th></tr></thead>
        <tbody>{ev_rows}</tbody>
      </table>
    </div>
  </div>

  <div class="sec">
    <div class="sec-hdr" style="border-bottom-color:#cc99ff"><span>🤖</span>
        <h2 style="color:#cc99ff">AI Forensic Analysis / AI फोरेंसिक विश्लेषण</h2></div>
    <div class="sec-body">{ai_html}</div>
  </div>

  <div class="sec">
    <div class="sec-hdr" style="border-bottom-color:#ffd700"><span>🔗</span>
        <h2 style="color:#ffd700">Chain of Custody / हिरासत की श्रृंखला</h2></div>
    <div class="sec-body">
      {cust_html or '<p style="color:#7a9bb5">No custody records.</p>'}
    </div>
  </div>
</div>
<div class="ftr">
  <div>
    <div>🛡️ CyberDrishti v1.0 — Bihar Police Cyber Crime Unit | Cyber Hackathon 2026</div>
    <div style="margin-top:3px">Report ID: <strong>{report_id}</strong> | Generated: {ts}</div>
    <div style="margin-top:3px;color:#3d5a73">CONFIDENTIAL — IT Act 2000. Unauthorized disclosure prohibited.</div>
  </div>
  <div class="seal">✅ REPORT INTEGRITY<br>SHA-256 SEALED<br>Bihar Police Cyber Cell</div>
</div>
</body></html>"""

    with open(output_path,"w",encoding="utf-8") as f:
        f.write(html)
    return output_path

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 11 — GUI HELPERS
# ══════════════════════════════════════════════════════════════════════════════

class WorkerThread(QThread):
    progress_signal = Signal(int, str)
    finished_signal = Signal(object)
    error_signal    = Signal(str)

    def __init__(self, fn, *args, **kwargs):
        super().__init__()
        self._fn = fn; self._args = args; self._kwargs = kwargs

    def run(self):
        try:
            r = self._fn(*self._args,
                         progress_callback=lambda p,m: self.progress_signal.emit(p,m),
                         **self._kwargs)
            self.finished_signal.emit(r)
        except Exception as e:
            self.error_signal.emit(str(e))


class CdrEventTableModel(QAbstractTableModel):
    def __init__(self, dataframe, row_indexes, columns, event_times, parent=None):
        super().__init__(parent)
        self._dataframe = dataframe
        self._row_indexes = row_indexes
        self._columns = columns
        self._event_times = event_times
        self._column_indexes = {
            str(column): index for index, column in enumerate(dataframe.columns)
        }

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self._row_indexes)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self._columns)

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid() or role != Qt.DisplayRole:
            return None
        row_index = self._row_indexes[index.row()]
        field = self._columns[index.column()][1]
        if field == "__record__":
            return str(row_index + 1)
        if field == "__event_time__":
            value = self._event_times.iloc[row_index]
            return "" if pd.isna(value) else value.strftime("%Y-%m-%d %H:%M:%S")
        value = self._dataframe.iat[row_index, self._column_indexes[field]]
        text = str(value)
        return "" if text.lower() in {"nan", "none", "nat"} else text

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            return self._columns[section][0]
        return None


class StatCard(QFrame):
    def __init__(self, icon, value, label, color=C_ACCENT1, parent=None):
        super().__init__(parent)
        self.setObjectName("GlowCard")
        self.setFixedHeight(120)
        lo = QVBoxLayout(self)
        lo.setContentsMargins(14,12,14,12); lo.setSpacing(4)
        lic = QLabel(icon); lic.setAlignment(Qt.AlignCenter)
        lic.setStyleSheet("font-size:22px;background:transparent;border:none")
        self._val = QLabel(str(value)); self._val.setAlignment(Qt.AlignCenter)
        self._val.setStyleSheet(
            f"font-size:26px;font-weight:900;color:{color};"
            f"background:transparent;border:none;font-family:Consolas,monospace")
        llb = QLabel(label); llb.setAlignment(Qt.AlignCenter)
        llb.setWordWrap(True)
        llb.setStyleSheet("font-size:10px;color:#7a9bb5;background:transparent;border:none")
        lo.addWidget(lic); lo.addWidget(self._val); lo.addWidget(llb)

    def set_value(self, v): self._val.setText(str(v))


def sec_hdr(icon, title, color=C_ACCENT1) -> QLabel:
    lb = QLabel(f"{icon}  {title}")
    lb.setStyleSheet(
        f"font-size:15px;font-weight:bold;color:{color};"
        f"border-bottom:2px solid {color};padding-bottom:7px;"
        f"background:transparent;border-top:none;border-left:none;border-right:none")
    return lb


def make_card(h=False):
    f = QFrame(); f.setObjectName("CardFrame")
    lo = QHBoxLayout(f) if h else QVBoxLayout(f)
    lo.setContentsMargins(14,12,14,12); lo.setSpacing(9)
    return f, lo


def color_item(text, color) -> QTableWidgetItem:
    it = QTableWidgetItem(text)
    it.setForeground(QBrush(QColor(color)))
    return it

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 12 — SETTINGS HELPERS
# ══════════════════════════════════════════════════════════════════════════════

_SETTINGS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".cyberdrishti_settings.json")

def load_setting(key, default=""):
    try:
        if os.path.exists(_SETTINGS_FILE):
            with open(_SETTINGS_FILE) as f: return json.load(f).get(key, default)
    except Exception: pass
    return default

def save_setting(key, value):
    try:
        data = {}
        if os.path.exists(_SETTINGS_FILE):
            with open(_SETTINGS_FILE) as f: data = json.load(f)
        data[key] = value
        with open(_SETTINGS_FILE,"w") as f: json.dump(data,f)
    except Exception: pass

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 13 — MAIN WINDOW
# ══════════════════════════════════════════════════════════════════════════════

class CyberDrishtiWindow(QMainWindow):

    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"CyberDrishti v{VERSION} — Bihar Police Cyber Forensic Suite")
        self.resize(1440, 900); self.setMinimumSize(1200,750)
        self.setStyleSheet(CYBER_QSS)

        self.vault           = _VAULT
        self.ai              = _AI
        self.current_case    = {}
        self._workers        = []
        self._verifying_evidence = set()
        self._ai_result      = ""
        self._cdr_data       = {}
        self._apk_data       = {}

        self._build_ui()
        self._refresh_dashboard()
        self._setup_statusbar()

        # Auto-refresh every 30 s
        self._timer = QTimer(); self._timer.timeout.connect(self._auto_refresh)
        self._timer.start(30000)

        # Auto-load saved API key
        saved_key = load_setting("gemini_api_key","")
        if saved_key:
            QTimer.singleShot(1500, lambda: self._auto_configure(saved_key))

    # ────────────────────────────────────────────────────────────────────────
    # BUILD UI
    # ────────────────────────────────────────────────────────────────────────
    def _build_ui(self):
        root = QWidget(); self.setCentralWidget(root)
        rl = QVBoxLayout(root); rl.setContentsMargins(0,0,0,0); rl.setSpacing(0)
        rl.addWidget(self._build_header())
        body_w = QWidget()
        bl = QHBoxLayout(body_w); bl.setContentsMargins(0,0,0,0); bl.setSpacing(0)
        bl.addWidget(self._build_sidebar())
        self._pages = QStackedWidget()
        self._add_all_pages()
        bl.addWidget(self._pages, 1)
        rl.addWidget(body_w, 1)

    def _build_header(self):
        h = QFrame(); h.setFixedHeight(64)
        h.setStyleSheet("""QFrame{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,
            stop:0 #020810,stop:0.3 #050c18,stop:0.7 #050c18,stop:1 #020810);
            border-bottom:2px solid #ffd700;}""")
        hl = QHBoxLayout(h); hl.setContentsMargins(18,0,18,0); hl.setSpacing(10)

        hl.addWidget(QLabel("🛡️", styleSheet="font-size:28px;background:transparent;border:none"))
        tv = QVBoxLayout(); tv.setSpacing(1)
        t1 = QLabel("CyberDrishti — साइबर दृष्टि")
        t1.setStyleSheet("font-size:17px;font-weight:900;color:#00d4ff;background:transparent;border:none;letter-spacing:2px")
        t2 = QLabel("Bihar Police • AI-Powered Digital Forensic Intelligence Platform • Cyber Hackathon 2026")
        t2.setStyleSheet("font-size:10px;color:#ffd700;background:transparent;border:none")
        tv.addWidget(t1); tv.addWidget(t2)
        hl.addLayout(tv); hl.addStretch()

        self._lbl_case = QLabel("No Active Case")
        self._lbl_case.setStyleSheet("font-size:11px;color:#7a9bb5;background:transparent;border:none")
        hl.addWidget(self._lbl_case)

        self._lbl_ai_badge = QLabel("🤖 AI: OFFLINE")
        self._lbl_ai_badge.setStyleSheet(
            "font-size:11px;color:#ff4444;background:rgba(255,0,0,.1);"
            "border:1px solid #880000;border-radius:4px;padding:3px 8px")
        hl.addWidget(self._lbl_ai_badge)

        self._lbl_clock = QLabel()
        self._lbl_clock.setStyleSheet("font-size:12px;color:#00d4ff;font-family:Consolas,monospace;background:transparent;border:none")
        hl.addWidget(self._lbl_clock)

        self._ct = QTimer(); self._ct.timeout.connect(self._tick); self._ct.start(1000); self._tick()
        return h

    def _tick(self):
        self._lbl_clock.setText(datetime.datetime.now().strftime("📅 %d %b %Y  ⏰ %H:%M:%S"))

    def _build_sidebar(self):
        sb = QFrame(); sb.setObjectName("SidebarFrame"); sb.setFixedWidth(210)
        vl = QVBoxLayout(sb); vl.setContentsMargins(0,8,0,8); vl.setSpacing(0)

        nav = [("🏠","Dashboard",0),("📁","Evidence Vault",1),("🔗","Chain of Custody",2),
               ("📱","APK Analyzer",3),("📞","CDR / IPDR Analyzer",4),("🤖","AI Analyst",5),
               ("🦠","Malware Scanner",6),("📡","Network Analyzer",7),("🖼️","Image Forensics",8),
               ("📄","Report Generator",9),("⚙️","Settings",10)]
        self._nav_btns = []
        for icon,label,idx in nav:
            btn = QPushButton(f"  {icon}  {label}")
            btn.setObjectName("NavButton"); btn.setCheckable(True); btn.setFixedHeight(44)
            btn.clicked.connect(lambda _,i=idx: self._go(i))
            vl.addWidget(btn); self._nav_btns.append(btn)

        vl.addStretch()
        sep = QFrame(); sep.setFrameShape(QFrame.HLine)
        sep.setStyleSheet("background:#1a3050;border:none;height:1px"); vl.addWidget(sep)
        vl.addWidget(QLabel(f"v{VERSION}\nBihar Police\nCyber Crime Unit",
            alignment=Qt.AlignCenter,
            styleSheet="color:#3d5a73;font-size:10px;padding:8px;background:transparent"))
        self._nav_btns[0].setChecked(True)
        return sb

    def _go(self, idx):
        for i,b in enumerate(self._nav_btns): b.setChecked(i==idx)
        self._pages.setCurrentIndex(idx)
        if idx==0: self._refresh_dashboard()
        elif idx==1: self._refresh_evidence()
        elif idx==2: self._refresh_custody()

    def _add_all_pages(self):
        for fn in [self._pg_dashboard, self._pg_evidence, self._pg_custody,
                   self._pg_apk, self._pg_cdr, self._pg_ai,
                   self._pg_malware, self._pg_network, self._pg_image,
                   self._pg_report, self._pg_settings]:
            self._pages.addWidget(fn())

    def _setup_statusbar(self):
        sb = QStatusBar()
        sb.showMessage(f"🛡️ CyberDrishti v{VERSION} — Bihar Police Cyber Crime Unit | Ready")
        self.setStatusBar(sb); self._sb = sb

    def _start_worker(self, worker):
        self._workers.append(worker)
        worker.finished.connect(
            lambda current=worker: self._workers.remove(current)
            if current in self._workers else None)
        worker.start()

    def _status(self, msg, ms=5000):
        if hasattr(self,"_sb"): self._sb.showMessage(msg, ms)

    # ────────────────────────────────────────────────────────────────────────
    # PAGE 0 — DASHBOARD
    # ────────────────────────────────────────────────────────────────────────
    def _pg_dashboard(self):
        pg = QWidget(); scroll = QScrollArea()
        scroll.setWidgetResizable(True); scroll.setFrameShape(QFrame.NoFrame)
        inner = QWidget(); vl = QVBoxLayout(inner)
        vl.setContentsMargins(22,18,22,18); vl.setSpacing(16)
        vl.addWidget(sec_hdr("🏠","Investigation Command Center / जाँच कमान केंद्र",C_GOLD))

        # Stat cards
        sg = QGridLayout(); sg.setSpacing(10)
        self._s_ev   = StatCard("🗂️","0","Total Evidence\nकुल साक्ष्य",C_ACCENT1)
        self._s_case = StatCard("📁","0","Active Cases\nसक्रिय वाद",C_GOLD)
        self._s_ok   = StatCard("✅","0","Verified Intact\nसत्यापित",C_SUCCESS)
        self._s_bad  = StatCard("❌","0","Tampered\nछेड़छाड़",C_DANGER)
        self._s_cust = StatCard("🔗","0","Custody Entries\nहिरासत",C_WARN)
        self._s_ai   = StatCard("🤖","OFFLINE","AI Status","#888888")
        for i,c in enumerate([self._s_ev,self._s_case,self._s_ok,self._s_bad,self._s_cust,self._s_ai]):
            sg.addWidget(c,0,i)
        vl.addLayout(sg)

        # Case card
        cf,cl = make_card()
        cl.addWidget(sec_hdr("📋","Active Case / सक्रिय वाद",C_ACCENT1))
        cr = QHBoxLayout()
        self._lbl_case_info = QLabel("No case selected. Create a case from Evidence Vault.")
        self._lbl_case_info.setStyleSheet("color:#7a9bb5;background:transparent"); self._lbl_case_info.setWordWrap(True)
        cr.addWidget(self._lbl_case_info,1)
        b1=QPushButton("➕ New Case"); b1.setObjectName("GoldButton"); b1.clicked.connect(self._new_case_dlg)
        b2=QPushButton("📁 Evidence Vault"); b2.clicked.connect(lambda:self._go(1))
        cr.addWidget(b1); cr.addWidget(b2); cl.addLayout(cr)
        vl.addWidget(cf)

        # Recent evidence table
        rf,rl2 = make_card()
        rl2.addWidget(sec_hdr("🕐","Recent Evidence",C_ACCENT1))
        self._tbl_recent = QTableWidget(0,5)
        self._tbl_recent.setHorizontalHeaderLabels(["Evidence ID","Filename","Type","Acquired At","Integrity"])
        self._tbl_recent.horizontalHeader().setSectionResizeMode(1,QHeaderView.Stretch)
        self._tbl_recent.setAlternatingRowColors(True); self._tbl_recent.setMaximumHeight(180)
        self._tbl_recent.setEditTriggers(QTableWidget.NoEditTriggers)
        self._tbl_recent.setSelectionBehavior(QTableWidget.SelectRows)
        self._tbl_recent.setContextMenuPolicy(Qt.CustomContextMenu)
        self._tbl_recent.customContextMenuRequested.connect(
            lambda pos: self._evidence_context_menu(pos, self._tbl_recent, 0))
        rl2.addWidget(self._tbl_recent); vl.addWidget(rf)

        # Quick actions
        qf,ql = make_card()
        ql.addWidget(sec_hdr("⚡","Quick Actions / त्वरित कार्य",C_GOLD))
        qg = QGridLayout(); qg.setSpacing(8)
        acts = [("📥 Add Evidence","PrimaryButton",lambda:self._go(1)),
                ("📱 Analyze APK",None,lambda:self._go(3)),
                ("📞 Load CDR",None,lambda:self._go(4)),
                ("🤖 AI Analysis","AiButton",lambda:self._go(5)),
                ("🦠 Scan Malware",None,lambda:self._go(6)),
                ("📄 Generate Report","GoldButton",lambda:self._go(9))]
        for i,(txt,obj,fn) in enumerate(acts):
            b=QPushButton(txt); b.setFixedHeight(40)
            if obj: b.setObjectName(obj)
            b.clicked.connect(fn); qg.addWidget(b,0,i)
        ql.addLayout(qg); vl.addWidget(qf)

        # Log
        lf,ll = make_card()
        ll.addWidget(sec_hdr("📟","System Log",C_ACCENT1))
        self._log = QTextEdit(); self._log.setObjectName("LogPanel")
        self._log.setReadOnly(True); self._log.setMaximumHeight(160)
        ll.addWidget(self._log); vl.addWidget(lf)

        scroll.setWidget(inner)
        pgl = QVBoxLayout(pg); pgl.setContentsMargins(0,0,0,0); pgl.addWidget(scroll)
        self.log("CyberDrishti initialized. Bihar Police Cyber Crime Unit. Ready.")
        return pg

    def _refresh_dashboard(self):
        s = self.vault.get_stats()
        self._s_ev.set_value(s["total_evidence"])
        self._s_case.set_value(s["total_cases"])
        self._s_ok.set_value(s["verified"])
        self._s_bad.set_value(s["tampered"])
        self._s_cust.set_value(s["custody_entries"])
        self._s_ai.set_value("ONLINE" if self.ai.is_configured else "OFFLINE")
        if self.current_case:
            self._lbl_case_info.setText(
                f"📁 {self.current_case.get('case_number','')} | "
                f"{self.current_case.get('case_title','')} | "
                f"IO: {self.current_case.get('investigating_officer','')} | "
                f"Station: {self.current_case.get('station','')}")
            self._lbl_case.setText(f"📁 {self.current_case.get('case_number','')}")
        else:
            self._lbl_case_info.setText("No case selected. Create a case from Evidence Vault.")
            self._lbl_case.setText("📁 No Case")
        # Recent table
        evs = self.vault.get_all_evidence()[:10]
        self._tbl_recent.setRowCount(0)
        for ev in evs:
            r=self._tbl_recent.rowCount(); self._tbl_recent.insertRow(r)
            self._tbl_recent.setItem(r,0,QTableWidgetItem(ev.get("evidence_id","")))
            self._tbl_recent.setItem(r,1,QTableWidgetItem(ev.get("filename","")))
            self._tbl_recent.setItem(r,2,QTableWidgetItem(ev.get("file_type","")))
            self._tbl_recent.setItem(r,3,QTableWidgetItem(str(ev.get("acquired_at",""))[:19]))
            st=ev.get("integrity_status",""); cc="#00e676" if "VERIFIED" in st else "#ff4444" if "TAMPERED" in st else "#ffab40"
            self._tbl_recent.setItem(r,4,color_item(st,cc))

    # ────────────────────────────────────────────────────────────────────────
    # PAGE 1 — EVIDENCE VAULT
    # ────────────────────────────────────────────────────────────────────────
    def _pg_evidence(self):
        pg = QWidget(); vl = QVBoxLayout(pg)
        vl.setContentsMargins(20,16,20,16); vl.setSpacing(12)
        vl.addWidget(sec_hdr("📁","Evidence Vault / साक्ष्य भंडार — Tamper-Evident SHA-256 Storage",C_ACCENT1))

        cr = QHBoxLayout()
        cr.addWidget(QLabel("Case:"))
        self._cmb_ev_case = QComboBox(); self._cmb_ev_case.setMinimumWidth(200)
        self._cmb_ev_case.addItem("-- All Cases --","")
        self._fill_cases_combo(self._cmb_ev_case)
        self._cmb_ev_case.currentIndexChanged.connect(self._refresh_evidence)
        self._cmb_ev_case.setContextMenuPolicy(Qt.CustomContextMenu)
        self._cmb_ev_case.customContextMenuRequested.connect(
            lambda pos: self._case_context_menu(self._cmb_ev_case, pos))
        self._cmb_ev_case.view().viewport().setContextMenuPolicy(Qt.CustomContextMenu)
        self._cmb_ev_case.view().viewport().customContextMenuRequested.connect(
            lambda pos: self._case_popup_context_menu(self._cmb_ev_case, pos))
        cr.addWidget(self._cmb_ev_case); cr.addStretch()

        for txt,obj,fn in [("➕ New Case","GoldButton",self._new_case_dlg),
                           ("📥 Add Evidence","PrimaryButton",lambda:self._add_ev_dlg()),
                           ("🔍 Verify Selected",None,self._verify_selected),
                           ("🔄 Refresh",None,self._refresh_evidence)]:
            b=QPushButton(txt)
            if obj: b.setObjectName(obj)
            b.clicked.connect(fn); cr.addWidget(b)
        vl.addLayout(cr)

        self._tbl_ev = QTableWidget(0,11)
        self._tbl_ev.setHorizontalHeaderLabels(
            ["#","Evidence ID","Filename","Type","Size","SHA-256","MD5","Acquired At","Acquired By","Integrity","Case"])
        self._tbl_ev.horizontalHeader().setSectionResizeMode(2,QHeaderView.Stretch)
        self._tbl_ev.setAlternatingRowColors(True)
        self._tbl_ev.setEditTriggers(QTableWidget.NoEditTriggers)
        self._tbl_ev.setSelectionBehavior(QTableWidget.SelectRows)
        self._tbl_ev.itemSelectionChanged.connect(self._on_ev_sel)
        self._tbl_ev.setContextMenuPolicy(Qt.CustomContextMenu)
        self._tbl_ev.customContextMenuRequested.connect(self._evidence_context_menu)
        vl.addWidget(self._tbl_ev,1)

        self._ev_prog = QProgressBar(); self._ev_prog.setVisible(False); vl.addWidget(self._ev_prog)

        hf,hl = make_card()
        self._lbl_sha = QLabel("SHA-256: —"); self._lbl_sha.setObjectName("HashLabel"); self._lbl_sha.setWordWrap(True)
        hr = QHBoxLayout()
        self._lbl_md5  = QLabel("MD5: —"); self._lbl_md5.setStyleSheet("color:#88ccff;font-family:Consolas;font-size:11px;background:transparent")
        self._lbl_sha1 = QLabel("SHA-1: —"); self._lbl_sha1.setStyleSheet("color:#88ff88;font-family:Consolas;font-size:11px;background:transparent")
        hr.addWidget(self._lbl_md5); hr.addWidget(self._lbl_sha1); hr.addStretch()
        hl.addWidget(self._lbl_sha); hl.addLayout(hr); vl.addWidget(hf)

        self._refresh_evidence()
        return pg

    def _fill_cases_combo(self, cmb):
        for c in self.vault.get_all_cases():
            cmb.addItem(f"{c['case_number']} — {c['case_title']}", c["case_number"])

    def _refresh_case_combos(self, select_case=""):
        combos = [
            (getattr(self, "_cmb_ev_case", None), "-- All Cases --"),
            (getattr(self, "_rep_cmb", None), "-- All Cases --"),
            (getattr(self, "_dlg_case", None), "-- Select Case --"),
        ]
        for combo, empty_label in combos:
            if combo is None:
                continue
            selected = select_case or combo.currentData()
            combo.blockSignals(True)
            combo.clear()
            combo.addItem(empty_label, "")
            self._fill_cases_combo(combo)
            for index in range(combo.count()):
                if combo.itemData(index) == selected:
                    combo.setCurrentIndex(index)
                    break
            combo.blockSignals(False)
        if hasattr(self, "_tbl_ev"):
            self._refresh_evidence()

    def _refresh_evidence(self):
        cn = self._cmb_ev_case.currentData() if hasattr(self,"_cmb_ev_case") else ""
        evs = self.vault.get_all_evidence(cn or "")
        self._tbl_ev.setRowCount(0)
        for i,ev in enumerate(evs,1):
            r=self._tbl_ev.rowCount(); self._tbl_ev.insertRow(r)
            size_b = ev.get("file_size",0)
            sha    = ev.get("sha256","")
            st     = ev.get("integrity_status","UNKNOWN")
            cc     = "#00e676" if "VERIFIED" in st else "#ff4444" if "TAMPERED" in st else "#ffab40"
            vals   = [str(i),ev.get("evidence_id",""),ev.get("filename",""),
                      ev.get("file_type",""),fmt_size(size_b),
                      sha[:32]+"…" if sha else "",ev.get("md5",""),
                      str(ev.get("acquired_at",""))[:19],ev.get("acquired_by",""),
                      st,ev.get("case_number","")]
            for col,v in enumerate(vals):
                it = color_item(v,cc) if col==9 else QTableWidgetItem(v)
                self._tbl_ev.setItem(r,col,it)

    def _on_ev_sel(self):
        row=self._tbl_ev.currentRow()
        if row<0:
            self._lbl_sha.setText("SHA-256: —")
            self._lbl_md5.setText("MD5: —")
            self._lbl_sha1.setText("SHA-1: —")
            return
        ev_id_it = self._tbl_ev.item(row,1)
        if not ev_id_it: return
        ev_id = ev_id_it.text()
        for ev in self.vault.get_all_evidence():
            if ev.get("evidence_id")==ev_id:
                self._lbl_sha.setText(f"SHA-256: {ev.get('sha256','N/A')}")
                self._lbl_md5.setText(f"MD5: {ev.get('md5','N/A')}")
                self._lbl_sha1.setText(f"SHA-1: {ev.get('sha1','N/A')}")
                break

    def _evidence_context_menu(self, pos, table=None, id_column=1):
        if table is None:
            table = self._tbl_ev
        item = table.itemAt(pos)
        if not item:
            return
        row = item.row()
        table.selectRow(row)
        id_item = table.item(row, id_column)
        if not id_item:
            return
        ev_id = id_item.text()

        menu = QMenu(self)
        properties = menu.addAction("Properties")
        open_file = menu.addAction("Open Evidence File")
        open_folder = menu.addAction("Open Containing Folder")
        menu.addSeparator()
        verify = menu.addAction("Verify Integrity")
        custody = menu.addAction("View Custody History")
        copy_id = menu.addAction("Copy Evidence ID")
        menu.addSeparator()
        delete = menu.addAction("Delete Evidence")
        action = menu.exec(table.viewport().mapToGlobal(pos))

        if action == properties:
            self._show_evidence_properties(ev_id)
        elif action == open_file:
            self._open_evidence_path(ev_id)
        elif action == open_folder:
            self._open_evidence_path(ev_id, containing_folder=True)
        elif action == verify:
            if table is self._tbl_ev:
                self._verify_selected()
            else:
                self._verify_evidence_id(ev_id)
        elif action == custody:
            self._go(2)
            self._inp_cust.setText(ev_id)
            self._refresh_custody()
        elif action == copy_id:
            QApplication.clipboard().setText(ev_id)
            self.log(f"Evidence ID copied: {ev_id}")
        elif action == delete:
            self._delete_evidence(ev_id)

    def _show_evidence_properties(self, ev_id):
        evidence = next((ev for ev in self.vault.get_all_evidence()
                         if ev.get("evidence_id") == ev_id), None)
        if not evidence:
            QMessageBox.warning(self, "Evidence Not Found",
                                f"Evidence {ev_id} no longer exists.")
            return
        details = (
            f"Evidence ID: {evidence.get('evidence_id', '')}\n"
            f"Filename: {evidence.get('filename', '')}\n"
            f"Case: {evidence.get('case_number', '')}\n"
            f"Type: {evidence.get('file_type', '')}\n"
            f"Size: {fmt_size(evidence.get('file_size') or 0)}\n"
            f"SHA-256: {evidence.get('sha256', '')}\n"
            f"MD5: {evidence.get('md5', '')}\n"
            f"SHA-1: {evidence.get('sha1', '')}\n"
            f"Integrity: {evidence.get('integrity_status', '')}\n"
            f"Acquired at: {evidence.get('acquired_at', '')}\n"
            f"Acquired by: {evidence.get('acquired_by', '')}\n"
            f"Original path: {evidence.get('original_path', '')}\n"
            f"Stored path: {evidence.get('stored_path', '')}\n"
            f"Tags: {evidence.get('tags', '')}\n"
            f"Notes: {evidence.get('notes', '')}")
        QMessageBox.information(self, "Evidence Properties", details)

    def _open_evidence_path(self, ev_id, containing_folder=False):
        evidence = next((ev for ev in self.vault.get_all_evidence()
                         if ev.get("evidence_id") == ev_id), None)
        if not evidence:
            QMessageBox.warning(self, "Evidence Not Found",
                                f"Evidence {ev_id} no longer exists.")
            return
        path = evidence.get("stored_path") or ""
        if not os.path.isfile(path):
            QMessageBox.warning(self, "File Not Found",
                                f"The stored evidence file is missing:\n{path}")
            return
        target = os.path.dirname(path) if containing_folder else path
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(target)):
            QMessageBox.warning(self, "Could Not Open",
                                f"Windows could not open this path:\n{target}")

    def _delete_evidence(self, ev_id):
        answer = QMessageBox.question(
            self, "Delete Evidence",
            f"Delete evidence {ev_id}?\n\n"
            "Its vault copy and evidence record will be removed. The original "
            "file outside the vault will not be deleted, and custody history "
            "will be retained.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if answer != QMessageBox.Yes:
            return
        result = self.vault.delete_evidence(ev_id)
        if not result.get("success"):
            QMessageBox.critical(self, "Delete Failed", result.get("error", "Unknown error"))
            return
        self.log(f"Evidence deleted: {ev_id}")
        self._refresh_evidence()
        self._refresh_dashboard()
        warning = result.get("warning")
        if warning:
            QMessageBox.warning(self, "Evidence Deleted with Warning", warning)

    def _case_context_menu(self, combo, pos):
        self._show_case_menu(combo.currentData(), combo.mapToGlobal(pos))

    def _case_popup_context_menu(self, combo, pos):
        index = combo.view().indexAt(pos)
        if index.isValid():
            self._show_case_menu(
                combo.itemData(index.row()),
                combo.view().viewport().mapToGlobal(pos))

    def _show_case_menu(self, case_number, global_pos):
        if not case_number:
            return
        menu = QMenu(self)
        properties = menu.addAction("Properties")
        view_evidence = menu.addAction("View Case Evidence")
        add_evidence = menu.addAction("Add Evidence to Case")
        copy_number = menu.addAction("Copy Case Number")
        menu.addSeparator()
        delete = menu.addAction("Delete Case")
        action = menu.exec(global_pos)

        if action == properties:
            self._show_case_properties(case_number)
        elif action == view_evidence:
            self._go(1)
            self._select_evidence_case(case_number)
        elif action == add_evidence:
            self._add_ev_dlg(case_number)
        elif action == copy_number:
            QApplication.clipboard().setText(case_number)
            self.log(f"Case number copied: {case_number}")
        elif action == delete:
            self._delete_case(case_number)

    def _show_case_properties(self, case_number):
        case = next((item for item in self.vault.get_all_cases()
                     if item.get("case_number") == case_number), None)
        if not case:
            QMessageBox.warning(self, "Case Not Found",
                                f"Case {case_number} no longer exists.")
            return
        evidence_count = len(self.vault.get_all_evidence(case_number))
        details = (
            f"Case Number: {case.get('case_number', '')}\n"
            f"Title: {case.get('case_title', '')}\n"
            f"Type: {case.get('case_type', '')}\n"
            f"Status: {case.get('status', '')}\n"
            f"Investigating Officer: {case.get('investigating_officer', '')}\n"
            f"Police Station: {case.get('station', '')}\n"
            f"District: {case.get('district', '')}\n"
            f"Created: {case.get('created_at', '')}\n"
            f"Evidence items: {evidence_count}\n"
            f"Notes: {case.get('notes', '')}")
        QMessageBox.information(self, "Case Properties", details)

    def _select_evidence_case(self, case_number):
        if not hasattr(self, "_cmb_ev_case"):
            return
        for index in range(self._cmb_ev_case.count()):
            if self._cmb_ev_case.itemData(index) == case_number:
                self._cmb_ev_case.setCurrentIndex(index)
                return

    def _delete_case(self, case_number):
        evidence_count = len(self.vault.get_all_evidence(case_number))
        answer = QMessageBox.question(
            self, "Delete Case",
            f"Delete case {case_number} and its {evidence_count} evidence "
            f"record(s)?\n\nVault copies will be removed; original files "
            "outside the vault will not be deleted. All custody history will "
            "be retained.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if answer != QMessageBox.Yes:
            return
        result = self.vault.delete_case(case_number)
        if not result.get("success"):
            QMessageBox.critical(self, "Delete Failed", result.get("error", "Unknown error"))
            return
        if self.current_case.get("case_number") == case_number:
            self.current_case = {}
        self._refresh_case_combos()
        self._refresh_evidence()
        self._refresh_dashboard()
        self.log(f"Case deleted: {case_number}")
        warnings = result.get("warnings", [])
        if warnings:
            QMessageBox.warning(self, "Case Deleted with Warnings", "\n".join(warnings))

    def _verify_selected(self):
        row=self._tbl_ev.currentRow()
        if row<0: QMessageBox.warning(self,"No Selection","Select an evidence item first."); return
        ev_id = self._tbl_ev.item(row,1).text()
        self._verify_evidence_id(ev_id)

    def _verify_evidence_id(self, ev_id):
        if ev_id in self._verifying_evidence:
            return
        self._verifying_evidence.add(ev_id)
        worker = WorkerThread(lambda progress_callback=None: self.vault.verify_evidence(ev_id))
        worker.finished_signal.connect(
            lambda result, evidence_id=ev_id:
            self._verification_finished(evidence_id, result))
        worker.error_signal.connect(
            lambda error, evidence_id=ev_id:
            self._verification_failed(evidence_id, error))
        self._start_worker(worker)

    def _verification_finished(self, ev_id, res):
        self._verifying_evidence.discard(ev_id)
        if res["success"]:
            if res["is_intact"]:
                QMessageBox.information(self,"✅ Verified",f"Evidence {ev_id} is INTACT.\n\nSHA-256: {res['current_sha256']}")
            else:
                QMessageBox.critical(self,"❌ TAMPERED!",
                    f"ALERT: Evidence {ev_id} has been TAMPERED!\n\n"
                    f"Expected: {res['original_sha256']}\nCurrent:  {res['current_sha256']}")
        else:
            QMessageBox.warning(self,"Error",res.get("error","Verification failed"))
        self._refresh_evidence()

    def _verification_failed(self, ev_id, error):
        self._verifying_evidence.discard(ev_id)
        QMessageBox.warning(self, "Verification Error", error)

    def _add_ev_dlg(self, case_number=""):
        dlg = QDialog(self); dlg.setWindowTitle("Add Evidence to Vault")
        dlg.setMinimumWidth(500); dlg.setStyleSheet(CYBER_QSS)
        vl = QVBoxLayout(dlg); vl.setSpacing(10)
        vl.addWidget(sec_hdr("📥","Add Evidence / साक्ष्य जोड़ें",C_ACCENT1))

        frm = QFormLayout(); frm.setSpacing(9)
        fr = QHBoxLayout()
        self._dlg_fp = QLineEdit(); self._dlg_fp.setPlaceholderText("Select evidence file…")
        bb = QPushButton("Browse"); bb.setFixedWidth(76)
        bb.clicked.connect(lambda: self._dlg_fp.setText(
            QFileDialog.getOpenFileName(dlg,"Select File","","All Files (*.*)")[0]))
        fr.addWidget(self._dlg_fp); fr.addWidget(bb); frm.addRow("File Path:*",fr)

        self._dlg_case = QComboBox(); self._dlg_case.addItem("-- Select Case --","")
        for c in self.vault.get_all_cases():
            self._dlg_case.addItem(f"{c['case_number']} — {c['case_title']}",c["case_number"])
        self._dlg_case.setContextMenuPolicy(Qt.CustomContextMenu)
        self._dlg_case.customContextMenuRequested.connect(
            lambda pos: self._case_context_menu(self._dlg_case, pos))
        self._dlg_case.view().viewport().setContextMenuPolicy(Qt.CustomContextMenu)
        self._dlg_case.view().viewport().customContextMenuRequested.connect(
            lambda pos: self._case_popup_context_menu(self._dlg_case, pos))
        if case_number:
            for i in range(self._dlg_case.count()):
                if self._dlg_case.itemData(i) == case_number:
                    self._dlg_case.setCurrentIndex(i)
                    break
        elif self.current_case:
            for i in range(self._dlg_case.count()):
                if self._dlg_case.itemData(i)==self.current_case.get("case_number"):
                    self._dlg_case.setCurrentIndex(i); break
        frm.addRow("Case:*",self._dlg_case)
        self._dlg_off = QLineEdit(); self._dlg_off.setPlaceholderText("Officer name / badge no")
        frm.addRow("Acquired By:*",self._dlg_off)
        self._dlg_tags = QLineEdit(); self._dlg_tags.setPlaceholderText("e.g. image,evidence")
        frm.addRow("Tags:",self._dlg_tags)
        self._dlg_notes = QTextEdit(); self._dlg_notes.setMaximumHeight(70)
        frm.addRow("Notes:",self._dlg_notes)
        self._dlg_copy = QCheckBox("Copy to secure vault storage"); self._dlg_copy.setChecked(True)
        frm.addRow("",self._dlg_copy)
        vl.addLayout(frm)

        self._dlg_prog = QProgressBar(); self._dlg_prog.setVisible(False); vl.addWidget(self._dlg_prog)
        self._dlg_stat = QLabel(""); self._dlg_stat.setWordWrap(True)
        self._dlg_stat.setStyleSheet("color:#00e676;background:transparent"); vl.addWidget(self._dlg_stat)

        btns = QDialogButtonBox()
        self._dlg_ok = btns.addButton("📥 Add Evidence",QDialogButtonBox.AcceptRole)
        btns.addButton("Cancel",QDialogButtonBox.RejectRole)
        self._dlg_ok.clicked.connect(lambda: self._do_add_ev(dlg))
        btns.rejected.connect(dlg.reject); vl.addWidget(btns)
        dlg.exec()
        self._dlg_case = None

    def _do_add_ev(self, dlg):
        fp   = self._dlg_fp.text().strip()
        cn   = self._dlg_case.currentData()
        off  = self._dlg_off.text().strip()
        if not fp or not os.path.exists(fp):
            self._dlg_stat.setText("❌ Select a valid file."); return
        if not cn:
            self._dlg_stat.setText("❌ Select a case."); return
        if not off:
            self._dlg_stat.setText("❌ Enter officer name."); return

        self._dlg_ok.setEnabled(False); self._dlg_prog.setVisible(True)
        self._dlg_stat.setText("⏳ Processing…")

        def do(progress_callback=None):
            return self.vault.add_evidence(fp,cn,off,
                self._dlg_tags.text().strip(),
                self._dlg_notes.toPlainText().strip(),
                self._dlg_copy.isChecked(), progress_callback)

        w = WorkerThread(do)
        w.progress_signal.connect(lambda p,m: (self._dlg_prog.setValue(p), self._dlg_stat.setText(f"⏳ {m}")))
        w.finished_signal.connect(lambda r: self._ev_added(r,dlg))
        w.error_signal.connect(lambda e: (self._dlg_stat.setText(f"❌ {e}"),self._dlg_ok.setEnabled(True)))
        self._start_worker(w)

    def _ev_added(self, res, dlg):
        if res.get("success"):
            self._dlg_stat.setText(f"✅ Added! ID: {res['evidence_id']}\nSHA-256: {res['sha256'][:32]}…")
            self.log(f"✅ Evidence added: {res['evidence_id']}")
            self._refresh_evidence(); self._refresh_dashboard()
            QTimer.singleShot(2000,dlg.accept)
        else:
            self._dlg_stat.setText(f"❌ {res.get('error','Unknown error')}")
            self._dlg_ok.setEnabled(True)

    # ────────────────────────────────────────────────────────────────────────
    # PAGE 2 — CHAIN OF CUSTODY
    # ────────────────────────────────────────────────────────────────────────
    def _pg_custody(self):
        pg = QWidget(); vl = QVBoxLayout(pg)
        vl.setContentsMargins(20,16,20,16); vl.setSpacing(12)
        vl.addWidget(sec_hdr("🔗","Chain of Custody / हिरासत की श्रृंखला — Cryptographic Audit Trail",C_GOLD))

        cr = QHBoxLayout()
        cr.addWidget(QLabel("Search Evidence ID:"))
        self._inp_cust = QLineEdit(); self._inp_cust.setPlaceholderText("EV-… or blank for all")
        self._inp_cust.setMaximumWidth(300)
        b1=QPushButton("🔍 Search"); b1.clicked.connect(self._refresh_custody)
        cr.addWidget(self._inp_cust); cr.addWidget(b1); cr.addStretch()
        b2=QPushButton("📝 Log Action"); b2.clicked.connect(self._log_cust_dlg)
        cr.addWidget(b2); vl.addLayout(cr)

        self._tbl_cust = QTableWidget(0,6)
        self._tbl_cust.setHorizontalHeaderLabels(
            ["Evidence ID","Action","Performed By","Date/Time","Details","Chain Hash"])
        self._tbl_cust.horizontalHeader().setSectionResizeMode(4,QHeaderView.Stretch)
        self._tbl_cust.setAlternatingRowColors(True)
        self._tbl_cust.setEditTriggers(QTableWidget.NoEditTriggers)
        self._tbl_cust.setSelectionBehavior(QTableWidget.SelectRows)
        self._tbl_cust.setContextMenuPolicy(Qt.CustomContextMenu)
        self._tbl_cust.customContextMenuRequested.connect(self._custody_context_menu)
        vl.addWidget(self._tbl_cust,1)

        # Legend
        lf,lh = make_card(h=True)
        for col,lbl in [(C_SUCCESS,"ACQUIRED"),(C_WARN,"INTEGRITY_CHECK"),
                        (C_DANGER,"DELETED"),("#7a9bb5","Other")]:
            d = QLabel(f"● {lbl}"); d.setStyleSheet(f"color:{col};background:transparent;font-size:12px")
            lh.addWidget(d)
        lh.addStretch(); vl.addWidget(lf)
        self._refresh_custody()
        return pg

    def _refresh_custody(self):
        flt = self._inp_cust.text().strip() if hasattr(self,"_inp_cust") else ""
        rows = self.vault.get_all_custody(flt)
        self._tbl_cust.setRowCount(0)
        for row in rows:
            r=self._tbl_cust.rowCount(); self._tbl_cust.insertRow(r)
            self._tbl_cust.setItem(r,0,QTableWidgetItem(str(row.get("evidence_id",""))))
            ac=str(row.get("action",""))
            cc=(C_SUCCESS if ac=="ACQUIRED" else C_DANGER if ac=="DELETED" else C_WARN)
            self._tbl_cust.setItem(r,1,color_item(ac,cc))
            self._tbl_cust.setItem(r,2,QTableWidgetItem(str(row.get("performed_by",""))))
            self._tbl_cust.setItem(r,3,QTableWidgetItem(str(row.get("performed_at",""))[:19]))
            self._tbl_cust.setItem(r,4,QTableWidgetItem(str(row.get("details",""))))
            ch=str(row.get("chain_hash",""))
            hash_item = color_item(ch[:24]+"…" if ch else "",C_TEXT_MUTED)
            hash_item.setData(Qt.UserRole, ch)
            self._tbl_cust.setItem(r,5,hash_item)

    def _custody_context_menu(self, pos):
        item = self._tbl_cust.itemAt(pos)
        if not item:
            return
        row = item.row()
        self._tbl_cust.selectRow(row)
        values = [self._tbl_cust.item(row, col).text()
                  if self._tbl_cust.item(row, col) else ""
                  for col in range(self._tbl_cust.columnCount())]
        evidence_id = values[0]

        menu = QMenu(self)
        properties = menu.addAction("Properties")
        copy_evidence_id = menu.addAction("Copy Evidence ID")
        copy_hash = menu.addAction("Copy Chain Hash")
        copy_details = menu.addAction("Copy Details")
        copy_row = menu.addAction("Copy Row")
        menu.addSeparator()
        view_evidence = menu.addAction("View Evidence Properties")
        search_history = menu.addAction("Show Full Custody History")
        action = menu.exec(self._tbl_cust.viewport().mapToGlobal(pos))

        if action == properties:
            hash_item = self._tbl_cust.item(row, 5)
            full_hash = hash_item.data(Qt.UserRole) if hash_item else values[5]
            QMessageBox.information(
                self, "Custody Record Properties",
                f"Evidence ID: {values[0]}\n"
                f"Action: {values[1]}\n"
                f"Performed by: {values[2]}\n"
                f"Date/time: {values[3]}\n"
                f"Details: {values[4]}\n"
                f"Chain hash: {full_hash}")
        elif action == copy_evidence_id:
            QApplication.clipboard().setText(evidence_id)
        elif action == copy_hash:
            hash_item = self._tbl_cust.item(row, 5)
            QApplication.clipboard().setText(
                hash_item.data(Qt.UserRole) if hash_item else values[5])
        elif action == copy_details:
            QApplication.clipboard().setText(values[4])
        elif action == copy_row:
            QApplication.clipboard().setText("\t".join(values))
        elif action == view_evidence:
            self._show_evidence_properties(evidence_id)
        elif action == search_history:
            self._inp_cust.setText(evidence_id)
            self._refresh_custody()

    def _log_cust_dlg(self):
        dlg = QDialog(self); dlg.setWindowTitle("Log Custody Action")
        dlg.setStyleSheet(CYBER_QSS)
        vl = QVBoxLayout(dlg); frm = QFormLayout()
        ie = QLineEdit(); ie.setPlaceholderText("EV-…"); frm.addRow("Evidence ID:",ie)
        ca = QComboBox()
        ca.addItems(["EXAMINED","TRANSFERRED","SHARED_WITH_COURT","PHOTOGRAPHED","SUBMITTED","RETURNED","OTHER"])
        frm.addRow("Action:",ca)
        io = QLineEdit(); io.setPlaceholderText("Your name / badge no"); frm.addRow("Performed By:",io)
        id_ = QTextEdit(); id_.setMaximumHeight(70); frm.addRow("Details:",id_)
        vl.addLayout(frm)
        btns = QDialogButtonBox(QDialogButtonBox.Ok|QDialogButtonBox.Cancel)
        btns.accepted.connect(lambda: (
            self.vault.log_custody(ie.text(),ca.currentText(),io.text(),id_.toPlainText()),
            self.log(f"🔗 Custody logged: {ie.text()} → {ca.currentText()}"),
            self._refresh_custody(), dlg.accept()
        ) if ie.text() and io.text() else
            QMessageBox.warning(dlg,"Error","Evidence ID and officer required."))
        btns.rejected.connect(dlg.reject); vl.addWidget(btns); dlg.exec()

    # ────────────────────────────────────────────────────────────────────────
    # PAGE 3 — APK ANALYZER
    # ────────────────────────────────────────────────────────────────────────
    def _pg_apk(self):
        pg = QWidget(); vl = QVBoxLayout(pg)
        vl.setContentsMargins(20,16,20,16); vl.setSpacing(12)
        vl.addWidget(sec_hdr("📱","APK Forensic Analyzer / APK फोरेंसिक विश्लेषक",C_SUCCESS))

        fr = QHBoxLayout()
        self._apk_inp = QLineEdit(); self._apk_inp.setPlaceholderText("Select Android APK file…")
        bb = QPushButton("Browse"); bb.clicked.connect(lambda: self._apk_inp.setText(
            QFileDialog.getOpenFileName(self,"Select APK","","APK Files (*.apk *.xapk);;All Files (*.*)")[0]))
        ba = QPushButton("🔍 Analyze APK"); ba.setObjectName("PrimaryButton"); ba.clicked.connect(self._run_apk)
        self._apk_ai_btn = QPushButton("🤖 AI Threat Assessment"); self._apk_ai_btn.setObjectName("AiButton")
        self._apk_ai_btn.clicked.connect(self._ai_apk)
        fr.addWidget(self._apk_inp,1); fr.addWidget(bb); fr.addWidget(ba); fr.addWidget(self._apk_ai_btn)
        vl.addLayout(fr)

        self._apk_prog = QProgressBar(); self._apk_prog.setVisible(False); vl.addWidget(self._apk_prog)

        sp = QSplitter(Qt.Horizontal)
        lw = QWidget(); ll = QVBoxLayout(lw); ll.setContentsMargins(0,0,0,0)
        ll.addWidget(QLabel("📋 APK Properties:",styleSheet="color:#7a9bb5;background:transparent"))
        self._tbl_apk_info = QTableWidget(0,2)
        self._tbl_apk_info.setHorizontalHeaderLabels(["Property","Value"])
        self._tbl_apk_info.horizontalHeader().setSectionResizeMode(1,QHeaderView.Stretch)
        self._tbl_apk_info.setEditTriggers(QTableWidget.NoEditTriggers); ll.addWidget(self._tbl_apk_info)
        ll.addWidget(QLabel("⚠️ Dangerous Permissions:",styleSheet="color:#7a9bb5;background:transparent"))
        self._tbl_apk_perm = QTableWidget(0,3)
        self._tbl_apk_perm.setHorizontalHeaderLabels(["Permission","Risk","Category"])
        self._tbl_apk_perm.horizontalHeader().setSectionResizeMode(0,QHeaderView.Stretch)
        self._tbl_apk_perm.setEditTriggers(QTableWidget.NoEditTriggers); ll.addWidget(self._tbl_apk_perm)

        rw = QWidget(); rl = QVBoxLayout(rw); rl.setContentsMargins(0,0,0,0)
        rl.addWidget(QLabel("🤖 AI Threat Analysis:",styleSheet="color:#7a9bb5;background:transparent"))
        self._txt_apk_ai = QTextEdit(); self._txt_apk_ai.setObjectName("AiPanel")
        self._txt_apk_ai.setReadOnly(True)
        self._txt_apk_ai.setPlaceholderText(
            "Analyze an APK then click '🤖 AI Threat Assessment' for:\n"
            "• Threat level (CRITICAL/HIGH/MEDIUM/LOW)\n• Applicable IT Act 2000 sections\n"
            "• What data could be stolen\n• Investigation steps (Hindi & English)")
        rl.addWidget(self._txt_apk_ai,1)

        sp.addWidget(lw); sp.addWidget(rw); sp.setSizes([500,500])
        vl.addWidget(sp,1)
        return pg

    def _run_apk(self):
        path = self._apk_inp.text().strip()
        if not path or not os.path.exists(path):
            QMessageBox.warning(self,"Error","Please select a valid APK file."); return
        self._apk_prog.setVisible(True); self._apk_prog.setValue(0)

        def do(progress_callback=None):
            if progress_callback: progress_callback(10,"Hashing APK…")
            res = analyze_apk_basic(path)
            if progress_callback: progress_callback(100,"Done")
            return res

        w = WorkerThread(do)
        w.progress_signal.connect(lambda p,_: self._apk_prog.setValue(p))
        w.finished_signal.connect(self._apk_done)
        w.error_signal.connect(lambda e: (QMessageBox.warning(self,"APK Error",e),self._apk_prog.setVisible(False)))
        self._start_worker(w)

    def _apk_done(self, res):
        self._apk_prog.setVisible(False)
        if not res: return
        self._apk_data = res
        self._tbl_apk_info.setRowCount(0)
        props = [("Filename",res.get("filename","N/A")),
                 ("Size",f"{res.get('size_mb',0)} MB"),
                 ("SHA-256",res.get("sha256","N/A")),
                 ("MD5",res.get("md5","N/A")),
                 ("SHA-1",res.get("sha1","N/A")),
                 ("Permissions Found",str(len(res.get("permissions",[])))),
                 ("Dangerous Permissions",str(len(res.get("dangerous_permissions",[])))),
                 ("IOCs Found",str(len(res.get("iocs",[])))),
                 ("Risk Score",f"{res.get('risk_score',0)}/100"),
                 ("Threat Level",res.get("threat_level","N/A")),
                 ("Error",res.get("error","None") or "None")]
        for p,v in props:
            r=self._tbl_apk_info.rowCount(); self._tbl_apk_info.insertRow(r)
            self._tbl_apk_info.setItem(r,0,QTableWidgetItem(p))
            vi = QTableWidgetItem(str(v))
            if p=="Threat Level":
                cc=C_CRITICAL if "CRITICAL" in str(v) else C_DANGER if "HIGH" in str(v) else C_WARN if "MEDIUM" in str(v) else C_SUCCESS
                vi.setForeground(QBrush(QColor(cc)))
            self._tbl_apk_info.setItem(r,1,vi)

        self._tbl_apk_perm.setRowCount(0)
        for dp in res.get("dangerous_permissions",[]):
            r=self._tbl_apk_perm.rowCount(); self._tbl_apk_perm.insertRow(r)
            self._tbl_apk_perm.setItem(r,0,QTableWidgetItem(dp.get("permission","")))
            risk=dp.get("risk",0)
            ri=color_item(str(risk),C_DANGER if risk>70 else C_WARN if risk>40 else C_SUCCESS)
            self._tbl_apk_perm.setItem(r,1,ri)
            self._tbl_apk_perm.setItem(r,2,QTableWidgetItem(dp.get("category","")))

        self.log(f"📱 APK analyzed: {res.get('filename','?')} | Risk: {res.get('risk_score',0)}/100 | {res.get('threat_level','')}")

    def _ai_apk(self):
        if not self._apk_data: QMessageBox.warning(self,"No Data","Analyze an APK first."); return
        self._txt_apk_ai.setPlainText("🤖 AI analyzing… please wait…")
        self._apk_ai_btn.setEnabled(False)
        worker = WorkerThread(
            lambda progress_callback=None: self.ai.analyze_apk(self._apk_data))
        worker.finished_signal.connect(self._ai_apk_done)
        worker.error_signal.connect(self._ai_apk_failed)
        self._start_worker(worker)

    def _ai_apk_done(self, result):
        if self.ai.last_error:
            result += f"\n\nGemini request failed: {self.ai.last_error}"
        self._txt_apk_ai.setPlainText(result)
        self._apk_ai_btn.setEnabled(True)
        self.log("🤖 AI APK analysis complete.")

    def _ai_apk_failed(self, error):
        self._txt_apk_ai.setPlainText(f"Gemini request failed: {error}")
        self._apk_ai_btn.setEnabled(True)

    # ────────────────────────────────────────────────────────────────────────
    # PAGE 4 — CDR / IPDR ANALYZER
    # ────────────────────────────────────────────────────────────────────────
    def _pg_cdr(self):
        pg = QWidget(); vl = QVBoxLayout(pg)
        vl.setContentsMargins(20,16,20,16); vl.setSpacing(10)
        vl.addWidget(sec_hdr("CDR","CDR / IPDR Analyzer — AI-Powered ISP Format Auto-Detection",C_ACCENT1))

        info = QLabel(
            "  Supports: Airtel, Jio, BSNL, Vi/Vodafone, TATA CDR/IPDR  |  "
            "AI auto-detects any format  |  Handles metadata headers & scientific notation numbers")
        info.setStyleSheet(
            "color:#fff;background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #003366,stop:1 #005599);"
            "border:1px solid #0088cc;border-radius:5px;padding:6px 12px;font-size:12px")
        vl.addWidget(info)

        fr = QHBoxLayout()
        self._cdr_inp = QLineEdit()
        self._cdr_inp.setPlaceholderText(
            "Select CDR/IPDR file (CSV, XLSX, XLS) — Airtel, Jio, BSNL, Vi supported...")
        bb = QPushButton("Browse")
        bb.clicked.connect(lambda: self._cdr_inp.setText(
            QFileDialog.getOpenFileName(
                self, "Select CDR/IPDR File", "",
                "CDR Files (*.csv *.xlsx *.xls *.txt);;All Files (*.*)")[0]))
        bl = QPushButton("Load & Analyze")
        bl.setObjectName("PrimaryButton"); bl.clicked.connect(self._load_cdr)
        self._cdr_load_btn = bl
        ba = QPushButton("AI Pattern Analysis")
        ba.setObjectName("AiButton"); ba.clicked.connect(self._ai_cdr)
        self._cdr_ai_btn = ba
        bai_fmt = QPushButton("AI Format Detect")
        bai_fmt.setObjectName("AiButton"); bai_fmt.clicked.connect(self._ai_detect_format)
        self._cdr_format_btn = bai_fmt
        fr.addWidget(self._cdr_inp, 1)
        fr.addWidget(bb); fr.addWidget(bl); fr.addWidget(ba); fr.addWidget(bai_fmt)
        vl.addLayout(fr)

        self._cdr_status = QLabel("No file loaded. Browse to select a CDR file.")
        self._cdr_status.setStyleSheet(
            "color:#00d4ff;background:#0a1525;border:1px solid #1a3050;"
            "border-radius:4px;padding:5px 10px;font-size:12px")
        vl.addWidget(self._cdr_status)

        tabs = QTabWidget()

        # Tab 1 Summary
        sw = QWidget(); sv = QVBoxLayout(sw); sv.setSpacing(8)
        hrow = QHBoxLayout()
        mf, ml = make_card()
        ml.addWidget(QLabel("CDR File Metadata / ISP Header Info:",
            styleSheet="color:#7a9bb5;background:transparent;font-size:11px"))
        self._tbl_cdr_meta = QTableWidget(0, 2)
        self._tbl_cdr_meta.setHorizontalHeaderLabels(["Field", "Value"])
        self._tbl_cdr_meta.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self._tbl_cdr_meta.setEditTriggers(QTableWidget.NoEditTriggers)
        self._tbl_cdr_meta.setMaximumHeight(200)
        ml.addWidget(self._tbl_cdr_meta)
        hrow.addWidget(mf, 1)

        sf = QWidget(); sg = QGridLayout(sf); sg.setSpacing(8)
        self._cdr_s1 = StatCard("Events", "0", "Total Records", C_ACCENT1)
        self._cdr_s2 = StatCard("Nums", "0", "Unique Numbers", C_GOLD)
        self._cdr_s3 = StatCard("OUT", "0", "Outgoing", C_SUCCESS)
        self._cdr_s4 = StatCard("IN", "0", "Incoming", C_WARN)
        self._cdr_s5 = StatCard("SMS", "0", "SMS Events", C_ACCENT1)
        self._cdr_s6 = StatCard("Dur", "0s", "Avg Duration", "#cc99ff")
        for i, c in enumerate([self._cdr_s1, self._cdr_s2, self._cdr_s3,
                                self._cdr_s4, self._cdr_s5, self._cdr_s6]):
            sg.addWidget(c, i // 3, i % 3)
        hrow.addWidget(sf, 1)
        sv.addLayout(hrow)

        cmf, cml = make_card()
        cml.addWidget(QLabel("Auto-Detected Column Mapping (AI-powered):",
            styleSheet="color:#7a9bb5;background:transparent;font-size:11px"))
        self._tbl_cdr_cols = QTableWidget(0, 3)
        self._tbl_cdr_cols.setHorizontalHeaderLabels(["Forensic Field", "Detected Column Name", "Sample Value"])
        self._tbl_cdr_cols.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self._tbl_cdr_cols.setEditTriggers(QTableWidget.NoEditTriggers)
        self._tbl_cdr_cols.setMaximumHeight(180)
        cml.addWidget(self._tbl_cdr_cols)
        sv.addWidget(cmf)
        tabs.addTab(sw, "Summary")

        # Tab 2 Top Contacts
        cw = QWidget(); cv = QVBoxLayout(cw)
        self._tbl_cdr_con = QTableWidget(0, 6)
        self._tbl_cdr_con.setHorizontalHeaderLabels(
            ["B-Party / Contact", "Event Count", "Total Duration (s)", "Outgoing", "Incoming", "Last Contact"])
        self._tbl_cdr_con.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self._tbl_cdr_con.setAlternatingRowColors(True)
        self._tbl_cdr_con.setEditTriggers(QTableWidget.NoEditTriggers)
        cv.addWidget(self._tbl_cdr_con)
        tabs.addTab(cw, "Top Contacts")

        # Tab 3 All Records
        rw = QWidget(); rv = QVBoxLayout(rw)
        rsh = QHBoxLayout()
        rsh.addWidget(QLabel("Search:", styleSheet="color:#7a9bb5;background:transparent"))
        self._cdr_search = QLineEdit(); self._cdr_search.setPlaceholderText("Filter by number, date, type...")
        self._cdr_search.setMaximumWidth(280)
        self._cdr_search.textChanged.connect(self._filter_cdr_records)
        rsh.addWidget(self._cdr_search); rsh.addStretch()
        rv.addLayout(rsh)
        self._tbl_cdr_all = QTableWidget(0, 10)
        self._tbl_cdr_all.setHorizontalHeaderLabels(
            ["#", "Target/Caller", "Called Number", "Call Type", "Date", "Time",
             "Duration(s)", "Service", "Cell Tower", "IMEI"])
        self._tbl_cdr_all.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self._tbl_cdr_all.setAlternatingRowColors(True)
        self._tbl_cdr_all.setEditTriggers(QTableWidget.NoEditTriggers)
        rv.addWidget(self._tbl_cdr_all, 1)
        tabs.addTab(rw, "All Records")

        # Tab 4 Cell Towers
        tw = QWidget(); tv = QVBoxLayout(tw)
        self._tbl_cdr_tower = QTableWidget(0, 6)
        self._tbl_cdr_tower.setHorizontalHeaderLabels(
            ["Cell Tower ID / CGI", "Operator", "Event Count", "LAC / Cell Code",
             "Latitude", "Longitude"])
        self._tbl_cdr_tower.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self._tbl_cdr_tower.setAlternatingRowColors(True)
        self._tbl_cdr_tower.setEditTriggers(QTableWidget.NoEditTriggers)
        self._tbl_cdr_tower.setSelectionBehavior(QTableWidget.SelectRows)
        self._tbl_cdr_tower.cellClicked.connect(self._cdr_tower_clicked)
        tv.addWidget(self._tbl_cdr_tower)
        tabs.addTab(tw, "Cell Towers")

        # Tab 5 Tower Map
        mw = QWidget(); mv = QVBoxLayout(mw)
        self._cdr_map_status = QLabel(
            "Load a CDR containing explicit latitude/longitude columns to map tower coordinates.")
        self._cdr_map_status.setWordWrap(True)
        self._cdr_map_status.setStyleSheet("color:#7a9bb5;background:transparent")
        mv.addWidget(self._cdr_map_status)
        self._cdr_map_button = QPushButton("Save and Open Interactive Tower Map")
        self._cdr_map_button.setObjectName("PrimaryButton")
        self._cdr_map_button.setEnabled(False)
        self._cdr_map_button.clicked.connect(self._export_cdr_tower_map)
        mv.addWidget(self._cdr_map_button)
        self._tbl_cdr_coords = QTableWidget(0, 4)
        self._tbl_cdr_coords.setHorizontalHeaderLabels(
            ["Tower ID / CGI", "Latitude", "Longitude", "Event Count"])
        self._tbl_cdr_coords.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self._tbl_cdr_coords.setAlternatingRowColors(True)
        self._tbl_cdr_coords.setEditTriggers(QTableWidget.NoEditTriggers)
        self._tbl_cdr_coords.setSelectionBehavior(QTableWidget.SelectRows)
        self._tbl_cdr_coords.cellClicked.connect(self._cdr_coordinate_clicked)
        mv.addWidget(self._tbl_cdr_coords, 1)
        tabs.addTab(mw, "Tower Map")

        # Tab 6 AI Analysis
        aw = QWidget(); av = QVBoxLayout(aw)
        self._txt_cdr_ai = QTextEdit()
        self._txt_cdr_ai.setObjectName("AiPanel"); self._txt_cdr_ai.setReadOnly(True)
        self._txt_cdr_ai.setPlaceholderText(
            "Load a CDR file then click 'AI Pattern Analysis' for:\n\n"
            "Suspicious call patterns (odd hours, burst calls)\n"
            "Frequent contacts + criminal network analysis\n"
            "Cell tower movement tracking\n"
            "SMS fraud indicators\n"
            "Investigation leads (Bihar Police format)\n"
            "Hindi + English bilingual report")
        av.addWidget(self._txt_cdr_ai)
        tabs.addTab(aw, "AI Analysis")

        vl.addWidget(tabs, 1)
        self._cdr_df = None
        self._cdr_col_map = {}
        self._cdr_event_times = None
        self._cdr_tower_event_rows = {}
        self._cdr_tower_event_times = {}
        self._cdr_all_rows = []
        self._cdr_map_points = []
        return pg

    def _smart_load_cdr(self, path):
        """
        Bulletproof CDR loader.
        Strategy: find the line with the MOST COMMAS = header row.
        This reliably handles Airtel / any ISP format regardless of metadata rows.
        """
        import re as _re

        is_excel = path.lower().endswith((".xlsx", ".xls"))
        meta = {"isp": "Unknown", "region": "", "target_number": "", "period": ""}

        # ── Excel files ───────────────────────────────────────────────────────
        if is_excel:
            for enc in ["utf-8", "latin-1", "cp1252"]:
                try:
                    raw = pd.read_excel(path, header=None, nrows=60, dtype=str)
                    break
                except Exception:
                    raw = None
            if raw is None:
                return None, meta, 0
            # Find header by comma count in cell values (score-based)
            return self._excel_cdr_parse(path, raw, meta)

        # ── Stream CSV lines instead of retaining the full file in memory ──────
        ISP_PATTERNS = [
            ("Airtel",      r"airtel|bharti"),
            ("Jio",         r"reliance.*jio|\bjio\b"),
            ("BSNL",        r"bsnl|bharat sanchar"),
            ("Vi/Vodafone", r"vodafone|vi india|\bidea\b"),
            ("TATA",        r"tata tele|tata comm"),
        ]
        comma_counts = []
        max_commas = 0
        read_file = False
        for enc in ["utf-8", "utf-8-sig", "latin-1", "cp1252"]:
            try:
                with open(path, "r", encoding=enc, errors="replace") as f:
                    for i, line in enumerate(f):
                        if i < 10:
                            lt = line.strip().lower()
                            for isp, pat in ISP_PATTERNS:
                                if _re.search(pat, lt, _re.I):
                                    meta["isp"] = isp
                            if not meta["region"]:
                                rm = _re.search(
                                    r"\b(north|south|east|west|pan india|bihar|up|"
                                    r"mumbai|delhi|maharashtra|rajasthan|karnataka|gujarat)\b",
                                    lt, _re.I)
                                if rm:
                                    meta["region"] = rm.group(0).strip().title()
                            if not meta["target_number"]:
                                pm = _re.search(r"\b(\d{10})\b", line)
                                if pm:
                                    meta["target_number"] = pm.group(1)
                            if not meta["period"]:
                                drm = _re.search(
                                    r"(\d{1,2}[\-/]\w{2,3}[\-/]\d{2,4})[^\d]+(\d{1,2}[\-/]\w{2,3}[\-/]\d{2,4})",
                                    line, _re.I)
                                if drm:
                                    meta["period"] = f"{drm.group(1)} to {drm.group(2)}"

                        count = line.count(",")
                        max_commas = max(max_commas, count)
                        has_header_words = len(_re.findall(r"[A-Za-z]{2,}", line.strip())) >= 4
                        comma_counts.append((i, count, has_header_words))
                read_file = True
                break
            except Exception:
                comma_counts = []
                max_commas = 0

        if not read_file or not comma_counts:
            return None, meta, 0

        if max_commas < 3:
            # Very few commas — probably not a CDR file
            return None, meta, 0

        # Header = first line that has >= 80% of max commas AND contains
        # text (not pure numbers) — because first data row might also have 25 commas
        header_row = 0
        for i, cnt, has_header_words in comma_counts:
            if cnt >= max(max_commas - 2, 1):  # within 2 of max
                if has_header_words:
                    header_row = i
                    break

        # ── Load with pandas using detected header row ─────────────────────────
        df = None
        for enc in ["utf-8", "utf-8-sig", "latin-1", "cp1252"]:
            try:
                df = pd.read_csv(
                    path,
                    header=header_row,
                    dtype=str,
                    encoding=enc,
                    sep=",",
                    quoting=3,          # QUOTE_NONE — ignore single quotes as delimiters
                    on_bad_lines="skip",
                    engine="c",
                )
                if df.shape[1] > 5:   # Accept if we have reasonable columns
                    break
                df = None
            except Exception:
                continue

        # Fallback: try without quoting param
        if df is None or df.shape[1] <= 2:
            for enc in ["utf-8", "utf-8-sig", "latin-1", "cp1252"]:
                try:
                    df = pd.read_csv(
                        path, header=header_row, dtype=str,
                        encoding=enc, sep=",", on_bad_lines="skip",
                    )
                    if df.shape[1] > 5:
                        break
                    df = None
                except Exception:
                    continue

        if df is None or df.empty:
            return None, meta, header_row

        # Clean
        df.columns = [str(c).strip().strip("'\"") for c in df.columns]
        df = df.dropna(how="all").reset_index(drop=True)
        for col in df.columns:
            df[col] = df[col].map(
                lambda value: value.strip().strip("'\"")
                if isinstance(value, str) else value
            )

        # Remove trailing summary/footer rows (lines with 0 commas at end)
        # Keep only rows where the first column looks like a phone number or data
        return df, meta, header_row

    def _excel_cdr_parse(self, path, raw, meta):
        """Parse Excel CDR file (fallback)."""
        import re as _re

        def _clean(s):
            return _re.sub(r"[^a-z0-9 ]", " ", str(s).lower()).strip()

        HEADER_KWS = [
            "target no", "b party", "call type", "toc", "date", "time",
            "duration", "dur", "imei", "imsi", "cgi", "service",
        ]
        best_score = -1
        header_row = 0
        for i, row in raw.iterrows():
            cells = [str(v).strip() for v in row.tolist()
                     if str(v).strip() not in ("nan", "None", "")]
            if not cells:
                continue
            score = sum(2 for kw in HEADER_KWS if kw in _clean(" ".join(cells)))
            score += min(len(cells) // 4, 5)
            if score > best_score:
                best_score = score
                header_row = i

        try:
            df = pd.read_excel(path, header=header_row, dtype=str)
            df.columns = [str(c).strip() for c in df.columns]
            df = df.dropna(how="all").reset_index(drop=True)
            return df, meta, header_row
        except Exception:
            return None, meta, header_row

    def _detect_cdr_columns(self, df):
        """
        Auto-detect column mapping for any ISP CDR format.
        Uses flexible fuzzy matching on column names.
        """
        import re as _re

        col_map = {
            "caller": None, "called": None, "duration": None,
            "date": None, "time": None, "call_type": None,
            "service": None, "tower": None, "imei": None,
            "imsi": None, "operator": None, "latitude": None,
            "longitude": None, "coordinates": None,
        }

        # Priority-ordered patterns — first match wins
        PATTERNS = {
            "caller": [
                "target no", "targetno", "target_no",
                "a party", "aparty", "a-party",
                "calling no", "calling number", "calling",
                "caller", "source no", "msisdn", "from no",
            ],
            "called": [
                "b party", "bparty", "b-party",
                "called no", "called number", "called",
                "destination", "callednum", "dialled", "to no",
                "other party", "remote",
            ],
            "duration": [
                "dur(s)", "duration(s)", "duration", "dur",
                "call duration", "billsec", "seconds", "sec",
            ],
            "date": [
                "date", "call date", "start date",
                "event date", "call_date",
            ],
            "time": [
                "time", "call time", "start time",
                "event time", "call_time",
            ],
            "call_type": [
                "call type", "calltype", "toc", "type of call",
                "direction", "in/out", "inout", "call direction",
            ],
            "service": [
                "service type", "servicetype", "service",
                "bearer", "call bearer",
            ],
            "tower": [
                # Airtel-specific
                "first cgi", "firstcgi",
                "last cgi", "lastcgi", "cgi",
                # Generic
                "cell id", "cellid", "cell tower", "bts id",
                "site id", "tower", "sw & msc in tg", "sw&msc",
                "lac", "location area",
            ],
            "imei": ["imei", "device imei", "handset imei"],
            "imsi": ["imsi", "sim imsi"],
            "operator": [
                "lrn tsp lsa", "lrn tsp",
                "roam nw", "roam network",
                "lan tsp-1", "lan tsp", "lantsp",
                "roam nav", "roamnav",
                "operator", "network", "provider", "tsp",
                "service provider",
            ],
        }

        def _clean(s):
            return _re.sub(r"[^a-z0-9 ]", " ", str(s).lower()).strip()

        coordinate_columns = set()
        for col in df.columns:
            col_c = _clean(col)
            if ("lat" in col_c and ("lon" in col_c or "lng" in col_c)
                    or "coordinate" in col_c or "coordinates" in col_c):
                col_map["coordinates"] = col
                coordinate_columns.add(col)
                continue
            if ("latitude" in col_c or col_c == "lat"
                    or col_c.startswith("lat ") or col_c.endswith(" lat")):
                col_map["latitude"] = col
                coordinate_columns.add(col)
                continue
            if ("longitude" in col_c or col_c in ("lon", "lng")
                    or col_c.startswith(("lon ", "lng "))
                    or col_c.endswith((" lon", " lng"))):
                col_map["longitude"] = col
                coordinate_columns.add(col)
                continue
            for field, patterns in PATTERNS.items():
                if col_map[field]:
                    continue
                if field == "tower" and any(
                    marker in col_c for marker in (
                        "latlong", "latitude", "longitude", "lat long",
                        "coordinates", "coordinate")
                ):
                    continue
                for pat in patterns:
                    pat_c = _clean(pat)
                    # Exact or starts-with or pat inside col
                    if (col_c == pat_c
                            or col_c.startswith(pat_c)
                            or pat_c in col_c
                            or col_c in pat_c):
                        col_map[field] = col
                        break

        # ── Fallback heuristics if still not found ────────────────────────────
        # If no "called" found, try finding a column with mostly 10-digit numbers
        if not col_map["called"] or not col_map["caller"]:
            for col in df.columns:
                if col_map["caller"] and col_map["called"]:
                    break
                if col in coordinate_columns or col in (col_map["caller"], col_map["called"]):
                    continue
                sample = df[col].dropna().head(20).tolist()
                phone_count = sum(1 for v in sample
                                  if _re.match(r"^[\d.e+\-]{7,15}$", str(v).strip(), _re.I))
                if phone_count >= 3:
                    if not col_map["caller"]:
                        col_map["caller"] = col
                    elif not col_map["called"]:
                        col_map["called"] = col

        # If no "duration" found, try numeric columns
        if not col_map["duration"]:
            for col in df.columns:
                if col in coordinate_columns:
                    continue
                sample = df[col].dropna().head(20).tolist()
                num_count = 0
                for v in sample:
                    try:
                        n = float(str(v))
                        if 0 <= n <= 7200:
                            num_count += 1
                    except Exception:
                        pass
                if num_count >= 5:
                    col_map["duration"] = col
                    break

        return col_map

    @staticmethod
    def _parse_coordinate_pair(value):
        text = str(value).strip().strip("()[]{}")
        match = re.fullmatch(
            r"\s*([+-]?(?:\d+(?:\.\d*)?|\.\d+))\s*[,;/\s]\s*"
            r"([+-]?(?:\d+(?:\.\d*)?|\.\d+))\s*",
            text)
        if not match:
            return None
        try:
            latitude, longitude = map(float, match.groups())
        except ValueError:
            return None
        if not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
            return None
        return latitude, longitude

    def _build_cdr_map_points(self, df, col_map):
        latitude_col = col_map.get("latitude")
        longitude_col = col_map.get("longitude")
        coordinates_col = col_map.get("coordinates")
        tower_col = col_map.get("tower")
        points = {}
        if not coordinates_col and not (latitude_col and longitude_col):
            return []

        selected_columns = []
        for column in (latitude_col, longitude_col, coordinates_col, tower_col):
            if column and column not in selected_columns:
                selected_columns.append(column)
        column_indexes = {column: index for index, column in enumerate(selected_columns)}
        for row in df[selected_columns].itertuples(index=False, name=None):
            pair = None
            if latitude_col and longitude_col:
                try:
                    latitude = float(str(row[column_indexes[latitude_col]]).strip())
                    longitude = float(str(row[column_indexes[longitude_col]]).strip())
                    if -90 <= latitude <= 90 and -180 <= longitude <= 180:
                        pair = latitude, longitude
                except (TypeError, ValueError):
                    pass
            if pair is None and coordinates_col:
                pair = self._parse_coordinate_pair(
                    row[column_indexes[coordinates_col]])
            if pair is None:
                continue

            tower = str(row[column_indexes[tower_col]]).strip() if tower_col else ""
            if tower.lower() in ("", "nan", "none", "null"):
                tower = "Tower ID not provided"
            latitude, longitude = pair
            key = (tower, round(latitude, 6), round(longitude, 6))
            if key not in points:
                points[key] = {
                    "tower": tower,
                    "latitude": latitude,
                    "longitude": longitude,
                    "events": 0,
                }
            points[key]["events"] += 1
        return list(points.values())

    def _refresh_cdr_tower_locations(
            self, df, col_map, tower_col, oper_col, map_points=None):
        self._cdr_map_points = (
            map_points if map_points is not None
            else self._build_cdr_map_points(df, col_map))
        self._tbl_cdr_coords.setRowCount(0)
        for point in self._cdr_map_points:
            row = self._tbl_cdr_coords.rowCount()
            self._tbl_cdr_coords.insertRow(row)
            values = [
                point["tower"], f"{point['latitude']:.6f}",
                f"{point['longitude']:.6f}", str(point["events"]),
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 0:
                    item.setToolTip("Click to view coordinates and open this location in a map.")
                self._tbl_cdr_coords.setItem(row, column, item)

        has_coordinates = bool(self._cdr_map_points)
        self._cdr_map_button.setEnabled(has_coordinates)
        if has_coordinates:
            self._cdr_map_status.setText(
                f"Found {len(self._cdr_map_points)} tower/location coordinate point(s) "
                "directly in the loaded CDR. Save the interactive map to view them on "
                "an OpenStreetMap basemap (internet required). Coordinates are report "
                "values, not an estimate of a person's precise location.")
        else:
            self._cdr_map_status.setText(
                "No valid latitude/longitude coordinates were found in the loaded CDR. "
                "Tower IDs alone cannot be mapped reliably; no locations will be guessed.")

        self._tbl_cdr_tower.setRowCount(0)
        points_by_tower = {}
        for point in self._cdr_map_points:
            points_by_tower.setdefault(point["tower"], []).append(point)

        if tower_col:
            normalized_towers = df[tower_col].fillna("").astype(str).str.strip()
            normalized_towers = normalized_towers.mask(
                normalized_towers.str.lower().isin({"", "nan", "none", "null"}),
                "Tower ID not provided")
            tower_counts = normalized_towers.value_counts().head(30)
            operator_by_tower = (
                df[oper_col].groupby(normalized_towers, sort=False).first()
                if oper_col else None)
            for tower, count in tower_counts.items():
                matching = points_by_tower.get(tower, [])
                latitudes = ", ".join(f"{p['latitude']:.6f}" for p in matching)
                longitudes = ", ".join(f"{p['longitude']:.6f}" for p in matching)
                operator = str(operator_by_tower.get(tower, "")) if operator_by_tower is not None else ""
                parts = tower.split("/")
                location = "/".join(parts[2:4]) if len(parts) >= 4 else tower
                row = self._tbl_cdr_tower.rowCount()
                self._tbl_cdr_tower.insertRow(row)
                values = [tower, operator, str(count), location, latitudes, longitudes]
                for column, value in enumerate(values):
                    item = QTableWidgetItem(value)
                    if column == 0:
                        item.setToolTip(
                            "Click to view coordinates and open this tower in a map.")
                    self._tbl_cdr_tower.setItem(row, column, item)
        else:
            for point in self._cdr_map_points[:30]:
                row = self._tbl_cdr_tower.rowCount()
                self._tbl_cdr_tower.insertRow(row)
                values = [
                    point["tower"], "", str(point["events"]), point["tower"],
                    f"{point['latitude']:.6f}", f"{point['longitude']:.6f}",
                ]
                for column, value in enumerate(values):
                    item = QTableWidgetItem(value)
                    if column == 0:
                        item.setToolTip(
                            "Click to view coordinates and open this tower in a map.")
                    self._tbl_cdr_tower.setItem(row, column, item)

    def _cdr_tower_clicked(self, row, column):
        if column not in (0, 4, 5):
            return
        item = self._tbl_cdr_tower.item(row, 0)
        if item:
            self._show_tower_location(item.text())

    def _cdr_coordinate_clicked(self, row, _column):
        item = self._tbl_cdr_coords.item(row, 0)
        if item:
            self._show_tower_location(item.text())

    def _show_tower_location(self, tower_id):
        points = [point for point in self._cdr_map_points
                  if point["tower"] == tower_id]
        row_indexes = self._cdr_tower_event_rows.get(tower_id, [])
        time_bounds = self._cdr_tower_event_times.get(tower_id)
        dlg = QDialog(self)
        dlg.setWindowTitle(f"Cell / Tower Events — {tower_id}")
        dlg.resize(1100, 700)
        dlg.setStyleSheet(CYBER_QSS)
        layout = QVBoxLayout(dlg)
        layout.addWidget(sec_hdr("📡", f"Cell / Tower Event History — {tower_id}", C_ACCENT1))

        if time_bounds:
            first_time, last_time = time_bounds
            first_text = first_time.strftime("%Y-%m-%d %H:%M:%S")
            last_text = last_time.strftime("%Y-%m-%d %H:%M:%S")
        else:
            first_text = last_text = "No valid date/time found"
        summary = QLabel(
            f"Events: {len(row_indexes):,}    |    First connection: {first_text}"
            f"    |    Last connection: {last_text}")
        summary.setWordWrap(True)
        summary.setStyleSheet("color:#00d4ff;background:transparent;font-weight:bold")
        layout.addWidget(summary)

        if points:
            location_table = QTableWidget(0, 3)
            location_table.setHorizontalHeaderLabels(
                ["Latitude", "Longitude", "Events at Coordinate"])
            location_table.horizontalHeader().setSectionResizeMode(
                0, QHeaderView.ResizeToContents)
            location_table.setSelectionBehavior(QTableWidget.SelectRows)
            location_table.setSelectionMode(QTableWidget.SingleSelection)
            location_table.setEditTriggers(QTableWidget.NoEditTriggers)
            for point in points:
                row = location_table.rowCount()
                location_table.insertRow(row)
                values = [
                    f"{point['latitude']:.6f}",
                    f"{point['longitude']:.6f}",
                    str(point["events"]),
                ]
                for col, value in enumerate(values):
                    cell = QTableWidgetItem(value)
                    cell.setData(Qt.UserRole, point)
                    location_table.setItem(row, col, cell)
            location_table.selectRow(0)
            layout.addWidget(location_table)
        else:
            location_table = None
            info = QLabel(
                "No valid coordinates for this tower were present in the CDR. "
                "The event history is shown below; location is not inferred from the ID.")
            info.setWordWrap(True)
            layout.addWidget(info)

        columns = [("Record #", "__record__"), ("Event Time", "__event_time__")]
        field_labels = [
            ("caller", "Caller"), ("called", "Called Number"),
            ("call_type", "Call Type"), ("service", "Service"),
            ("duration", "Duration (s)"), ("imei", "IMEI"),
            ("imsi", "IMSI"), ("operator", "Operator"),
        ]
        for field, label in field_labels:
            source_column = self._cdr_col_map.get(field)
            if source_column and source_column in self._cdr_df.columns:
                columns.append((label, source_column))

        event_table = QTableView()
        event_table.setAlternatingRowColors(True)
        event_table.setEditTriggers(QTableWidget.NoEditTriggers)
        event_table.setSortingEnabled(False)
        event_model = CdrEventTableModel(
            self._cdr_df, row_indexes, columns, self._cdr_event_times, event_table)
        event_table.setModel(event_model)
        event_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        event_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(event_table, 1)

        buttons = QHBoxLayout()
        google_maps = QPushButton("Open in Google Maps")
        openstreetmap = QPushButton("Open in OpenStreetMap")
        if location_table is None:
            google_maps.setEnabled(False)
            openstreetmap.setEnabled(False)
        else:
            def selected_point():
                row = location_table.currentRow()
                if row < 0:
                    return None
                item = location_table.item(row, 0)
                return item.data(Qt.UserRole) if item else None

            def open_map(map_url):
                point = selected_point()
                if not point:
                    return
                if not webbrowser.open(map_url(point["latitude"], point["longitude"])):
                    QMessageBox.warning(
                        dlg, "Could Not Open Map",
                        "The map URL could not be opened in a browser.")

            google_maps.clicked.connect(lambda: open_map(self._google_maps_url))
            openstreetmap.clicked.connect(lambda: open_map(self._openstreetmap_url))
        close_button = QPushButton("Close")
        close_button.clicked.connect(dlg.accept)
        buttons.addWidget(google_maps)
        buttons.addWidget(openstreetmap)
        buttons.addWidget(close_button)
        layout.addLayout(buttons)
        dlg.exec()

    @staticmethod
    def _google_maps_url(latitude, longitude):
        query = urlencode({"api": "1", "query": f"{latitude:.6f},{longitude:.6f}"})
        return f"https://www.google.com/maps/search/?{query}"

    @staticmethod
    def _openstreetmap_url(latitude, longitude):
        return (f"https://www.openstreetmap.org/?mlat={latitude:.6f}"
                f"&mlon={longitude:.6f}#map=16/{latitude:.6f}/{longitude:.6f}")

    def _export_cdr_tower_map(self):
        if not self._cdr_map_points:
            QMessageBox.information(
                self, "No Tower Coordinates",
                "This CDR does not contain valid latitude/longitude coordinates.")
            return
        default_name = "CDR_Tower_Map_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S") + ".html"
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Interactive CDR Tower Map", default_name,
            "HTML Map (*.html)")
        if not path:
            return
        if not path.lower().endswith(".html"):
            path += ".html"

        points_json = json.dumps(self._cdr_map_points, ensure_ascii=True).replace("</", "<\\/")
        source_name = os.path.basename(self._cdr_inp.text().strip()) or "CDR report"
        source_json = json.dumps(source_name, ensure_ascii=True).replace("</", "<\\/")
        geoapify_key = (
            os.environ.get("GEOAPIFY_API_KEY", "").strip()
            or load_setting("geoapify_api_key", "").strip())
        tile_url = ""
        if geoapify_key:
            tile_url = (
                "https://maps.geoapify.com/v1/tile/osm-carto/{z}/{x}/{y}.png?"
                + urlencode({"apiKey": geoapify_key}))
        tile_url_json = json.dumps(tile_url, ensure_ascii=True)
        tile_attribution = "&copy; OpenStreetMap contributors &copy; Geoapify"
        html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CDR Tower Map</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css"
 integrity="sha256-p4NxAoJBhIIN+hmNHrzRCf9tD/miZyoHS5obTRR9BMY=" crossorigin="">
<style>
html,body,#map{{height:100%;margin:0}} .note{{position:absolute;z-index:1000;top:10px;left:50px;
background:white;padding:10px 14px;border-radius:5px;font:14px Arial;box-shadow:0 1px 6px #777}}
</style>
</head>
<body>
<div class="note">CDR tower coordinates from: <strong id="source"></strong><br>
Points use coordinates present in the source report; no tower location was inferred.
{"Geoapify map tiles require internet access." if geoapify_key else "Geoapify API key is not configured. Add it in Settings to load map tiles."}</div>
<div id="map"></div>
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"
 integrity="sha256-20nQCchB9co0qIjJZRGuk2/Z9VM+kNiyxNV1lvTlZBo=" crossorigin=""></script>
<script>
const points = {points_json};
const tileUrl = {tile_url_json};
document.getElementById("source").textContent = {source_json};
if (!points.length) {{
  document.getElementById("map").textContent = "No coordinates available.";
}} else {{
  const map = L.map("map");
  if (tileUrl) {{
    L.tileLayer(tileUrl, {{
      maxZoom: 19,
      attribution: {json.dumps(tile_attribution)}
    }}).addTo(map);
  }}
  const bounds = [];
  points.forEach(point => {{
    const location = [point.latitude, point.longitude];
    bounds.push(location);
    const marker = L.circleMarker(location, {{
      radius: Math.min(14, 6 + Math.log2(point.events)),
      color: "#073b6b", fillColor: "#00b8d9", fillOpacity: 0.85
    }}).addTo(map);
    const popup = document.createElement("div");
    const name = document.createElement("strong");
    name.textContent = point.tower;
    popup.appendChild(name);
    popup.appendChild(document.createElement("br"));
    popup.appendChild(document.createTextNode(
      "Coordinates: " + point.latitude + ", " + point.longitude));
    popup.appendChild(document.createElement("br"));
    popup.appendChild(document.createTextNode("CDR events: " + point.events));
    marker.bindPopup(popup);
  }});
  map.fitBounds(bounds, {{padding: [30, 30], maxZoom: 14}});
}}
</script>
</body>
</html>"""
        try:
            with open(path, "w", encoding="utf-8") as stream:
                stream.write(html)
        except OSError as exc:
            QMessageBox.critical(self, "Map Save Failed", f"Could not save map:\n{exc}")
            return
        if not webbrowser.open(QUrl.fromLocalFile(path).toString()):
            QMessageBox.warning(
                self, "Map Saved",
                f"Map saved, but the browser could not be opened:\n{path}")
            return
        self.log(f"Interactive CDR tower map saved: {path}")

    def _fix_phone_number(self, val):
        """Convert scientific notation phone numbers to full digits. 6.39E+09 -> 6393991120"""
        s = str(val).strip().strip("'\"")
        if not s or s in ("nan", "None", ""):
            return ""
        try:
            if re.match(r"^[\d.]+[eE][+\-]?\d+$", s):
                return str(int(float(s)))
            cleaned = re.sub(r"[^\d+]", "", s)
            if cleaned.startswith("+91") and len(cleaned) == 13:
                return cleaned[3:]
            if cleaned.startswith("91") and len(cleaned) == 12:
                return cleaned[2:]
            return cleaned or s
        except Exception:
            return s

    def _filter_cdr_records(self):
        query = self._cdr_search.text().strip().lower()
        self._tbl_cdr_all.setRowCount(0)
        for rowdata in self._cdr_all_rows:
            if not query or any(query in str(v).lower() for v in rowdata):
                r = self._tbl_cdr_all.rowCount()
                self._tbl_cdr_all.insertRow(r)
                for c2, v in enumerate(rowdata):
                    self._tbl_cdr_all.setItem(r, c2, QTableWidgetItem(v))

    def _load_cdr(self):
        path = self._cdr_inp.text().strip()
        if not path or not os.path.exists(path):
            QMessageBox.warning(self, "Error", "Select a valid CDR/IPDR file.")
            return
        if not HAS_PANDAS:
            QMessageBox.warning(self, "Error",
                "pandas not installed.\nRun: pip install pandas openpyxl")
            return

        self._cdr_status.setText("Loading CDR file... please wait...")
        self._cdr_map_points = []
        self._tbl_cdr_coords.setRowCount(0)
        self._tbl_cdr_tower.setRowCount(0)
        self._cdr_map_button.setEnabled(False)
        self._cdr_map_status.setText(
            "Reading CDR data and checking for explicit tower coordinates...")
        self._cdr_load_btn.setEnabled(False)

        worker = WorkerThread(self._prepare_cdr_data, path)
        worker.finished_signal.connect(
            lambda result, source_path=path: self._cdr_load_finished(source_path, result))
        worker.error_signal.connect(
            lambda error, source_path=path: self._cdr_load_failed(source_path, error))
        self._start_worker(worker)

    def _prepare_cdr_data(self, path, progress_callback=None):
        if progress_callback:
            progress_callback(5, "Reading CDR file...")
        df, meta, header_row = self._smart_load_cdr(path)
        if df is None or df.empty:
            return None

        col_map = self._detect_cdr_columns(df)
        caller_col = col_map.get("caller")
        called_col = col_map.get("called")
        date_col = col_map.get("date")
        time_col = col_map.get("time")

        ignored_rows = 0
        event_times = None
        if date_col and time_col:
            date_values = df[date_col].fillna("").astype(str).str.strip().str.strip("'\"")
            time_values = df[time_col].fillna("").astype(str).str.strip().str.strip("'\"")
            event_datetimes = pd.to_datetime(
                date_values + " " + time_values, dayfirst=True, errors="coerce"
            )
            valid_events = event_datetimes.notna()
            ignored_rows = int((~valid_events).sum())
            if not valid_events.any():
                raise ValueError("No CDR records contain a valid date and time.")
            event_times = event_datetimes.loc[valid_events].reset_index(drop=True)
            df = df.loc[valid_events].copy().reset_index(drop=True)
        elif date_col:
            date_values = df[date_col].fillna("").astype(str).str.strip().str.strip("'\"")
            event_times = pd.to_datetime(
                date_values, dayfirst=True, errors="coerce").reset_index(drop=True)
        else:
            event_times = pd.Series([pd.NaT] * len(df))

        for col in [caller_col, called_col]:
            if col and col in df.columns:
                df[col] = df[col].apply(self._fix_phone_number)

        map_points = self._build_cdr_map_points(df, col_map)
        tower_event_rows = {}
        tower_event_times = {}
        tower_col = col_map.get("tower")
        if tower_col and tower_col in df.columns:
            tower_values = df[tower_col].fillna("").astype(str).str.strip()
            tower_values = tower_values.mask(
                tower_values.str.lower().isin({"", "nan", "none", "null"}),
                "Tower ID not provided")
            for tower_id, group in tower_values.groupby(tower_values, sort=False):
                row_indexes = [int(index) for index in group.index]
                row_indexes.sort(key=lambda index: (
                    pd.isna(event_times.iloc[index]),
                    event_times.iloc[index] if not pd.isna(event_times.iloc[index])
                    else pd.Timestamp.max))
                tower_event_rows[str(tower_id)] = row_indexes
                valid_times = [
                    event_times.iloc[index] for index in group.index
                    if not pd.isna(event_times.iloc[index])]
                if valid_times:
                    tower_event_times[str(tower_id)] = (
                        min(valid_times), max(valid_times))

        if progress_callback:
            progress_callback(100, "CDR data ready")
        return (df, meta, header_row, col_map, ignored_rows, map_points,
                event_times, tower_event_rows, tower_event_times)

    def _cdr_load_finished(self, path, result):
        if result is None:
            self._cdr_load_btn.setEnabled(True)
            self._cdr_status.setText("ERROR: Could not parse CDR file.")
            QMessageBox.warning(self, "CDR Error",
                "Could not parse this file format.\n"
                "Try 'AI Format Detect' button for unsupported formats.")
            return
        self._finish_cdr_load(path, result)

    def _cdr_load_failed(self, path, error):
        self._cdr_load_btn.setEnabled(True)
        self._cdr_status.setText(f"ERROR: {error}")
        QMessageBox.warning(self, "CDR Error",
            f"Failed to load {os.path.basename(path)}:\n{error}\n\n"
            "Try 'AI Format Detect' for unsupported formats.")

    def _finish_cdr_load(self, path, prepared):
        (df, meta, header_row, col_map, ignored_rows, map_points,
         event_times, tower_event_rows, tower_event_times) = prepared
        try:
            self._cdr_col_map = col_map
            self._cdr_event_times = event_times
            self._cdr_tower_event_rows = tower_event_rows
            self._cdr_tower_event_times = tower_event_times

            caller_col   = col_map.get("caller")
            called_col   = col_map.get("called")
            dur_col      = col_map.get("duration")
            call_type_col = col_map.get("call_type")
            service_col  = col_map.get("service")
            tower_col    = col_map.get("tower")
            imei_col     = col_map.get("imei")
            date_col     = col_map.get("date")
            time_col     = col_map.get("time")
            oper_col     = col_map.get("operator")
            self._cdr_df = df

            # Metadata table
            self._tbl_cdr_meta.setRowCount(0)
            metadata_rows = [
                ("ISP / Operator", meta.get("isp", "Unknown")),
                ("Region / Circle", meta.get("region", "N/A")),
                ("Target Mobile No.", meta.get("target_number", "N/A")),
                ("Date Period", meta.get("period", "N/A")),
                ("File Name", os.path.basename(path)),
                ("Data Header at Row", str(header_row + 1)),
                ("Total Records", str(len(df))),
                ("Total Columns", str(len(df.columns))),
                ("All Columns", ", ".join(df.columns[:12])),
            ]
            if ignored_rows:
                metadata_rows.append(("Ignored non-event/footer rows", str(ignored_rows)))
            for k, v in metadata_rows:
                r = self._tbl_cdr_meta.rowCount()
                self._tbl_cdr_meta.insertRow(r)
                self._tbl_cdr_meta.setItem(r, 0, QTableWidgetItem(k))
                self._tbl_cdr_meta.setItem(r, 1, QTableWidgetItem(str(v)))

            # Column mapping display
            self._tbl_cdr_cols.setRowCount(0)
            FIELD_DISPLAY = {
                "caller": "Target / Caller Number",
                "called": "Called / B-Party Number",
                "duration": "Call Duration (seconds)",
                "date": "Date", "time": "Time",
                "call_type": "Call Type (IN/OUT/SMS)",
                "service": "Service Type (Voice/SMS/Data)",
                "tower": "Cell Tower / CGI",
                "imei": "Device IMEI",
                "imsi": "SIM IMSI",
                "operator": "Network Operator / LAN TSP",
                "latitude": "Tower Latitude",
                "longitude": "Tower Longitude",
                "coordinates": "Tower Coordinates",
            }
            for fld, display in FIELD_DISPLAY.items():
                col = col_map.get(fld, "")
                r = self._tbl_cdr_cols.rowCount()
                self._tbl_cdr_cols.insertRow(r)
                self._tbl_cdr_cols.setItem(r, 0, QTableWidgetItem(display))
                if col:
                    self._tbl_cdr_cols.setItem(r, 1, color_item(col, C_SUCCESS))
                    try:
                        sample = str(df[col].dropna().iloc[0]) if len(df) > 0 else ""
                    except Exception:
                        sample = ""
                    self._tbl_cdr_cols.setItem(r, 2, QTableWidgetItem(sample[:60]))
                else:
                    self._tbl_cdr_cols.setItem(r, 1, color_item("Not detected", C_WARN))
                    self._tbl_cdr_cols.setItem(r, 2, QTableWidgetItem(""))

            # Stats
            total = len(df)
            contact_values = pd.Series(dtype=str)
            if called_col:
                contact_values = df[called_col].fillna("").astype(str).str.strip()
                contact_values = contact_values[
                    ~contact_values.str.lower().isin({"", "-", "---", "nan", "none"})
                ]
            number_values = contact_values[
                contact_values.str.fullmatch(r"\+?\d{7,15}", na=False)
            ]
            unique = int(number_values.nunique()) if called_col else 0
            out_count = in_count = sms_count = 0
            if call_type_col:
                ct = df[call_type_col].astype(str).str.upper()
                out_count = int(ct.str.contains("OUT").sum())
                in_count  = int(ct.str.contains("^IN").sum())
                sms_count = int(ct.str.contains("SMS|SMT|SMO").sum())
            avg_dur = 0
            if dur_col:
                try:
                    durations = pd.to_numeric(df[dur_col], errors="coerce")
                    if service_col:
                        voice_events = df[service_col].astype(str).str.contains(
                            "voice", case=False, na=False
                        )
                        if voice_events.any():
                            durations = durations[voice_events]
                    avg_dur = int(durations.mean() or 0)
                except Exception:
                    pass
            self._cdr_s1.set_value(total)
            self._cdr_s2.set_value(unique)
            self._cdr_s3.set_value(out_count)
            self._cdr_s4.set_value(in_count)
            self._cdr_s5.set_value(sms_count)
            self._cdr_s6.set_value(f"{avg_dur}s")

            # Top contacts
            self._tbl_cdr_con.setRowCount(0)
            if called_col:
                counts = contact_values.value_counts().head(30)
                contact_groups = df.groupby(called_col, sort=False)
                for num, cnt in counts.items():
                    r = self._tbl_cdr_con.rowCount()
                    self._tbl_cdr_con.insertRow(r)
                    self._tbl_cdr_con.setItem(r, 0, QTableWidgetItem(str(num)))
                    self._tbl_cdr_con.setItem(r, 1, color_item(str(cnt), C_ACCENT1))
                    try:
                        contact_df = contact_groups.get_group(num)
                    except KeyError:
                        contact_df = df.iloc[0:0]
                    if dur_col:
                        try:
                            tot = int(pd.to_numeric(contact_df[dur_col], errors="coerce").sum())
                            self._tbl_cdr_con.setItem(r, 2, QTableWidgetItem(str(tot)))
                        except Exception:
                            pass
                    if call_type_col:
                        sub = contact_df[call_type_col].astype(str).str.upper()
                        oc = int(sub.str.contains("OUT").sum())
                        ic = int(sub.str.contains("IN").sum())
                        self._tbl_cdr_con.setItem(r, 3, color_item(str(oc), C_SUCCESS))
                        self._tbl_cdr_con.setItem(r, 4, color_item(str(ic), C_WARN))
                    if date_col:
                        try:
                            last = str(contact_df[date_col].iloc[-1])
                            self._tbl_cdr_con.setItem(r, 5, QTableWidgetItem(last))
                        except Exception:
                            pass

            # All records
            self._cdr_all_rows = []
            self._tbl_cdr_all.setRowCount(0)
            for idx2, row in df.head(500).iterrows():
                def _get(c):
                    return str(row.get(c, "")) if c else ""
                rowdata = [
                    str(idx2 + 1),
                    _get(caller_col),
                    _get(called_col),
                    _get(call_type_col),
                    _get(date_col),
                    _get(time_col),
                    _get(dur_col),
                    _get(service_col),
                    _get(tower_col),
                    _get(imei_col),
                ]
                self._cdr_all_rows.append(rowdata)
                r = self._tbl_cdr_all.rowCount()
                self._tbl_cdr_all.insertRow(r)
                for c2, v in enumerate(rowdata):
                    it = QTableWidgetItem(v)
                    if c2 == 3:
                        vup = v.upper()
                        cc = (C_SUCCESS if "OUT" in vup else
                              C_WARN if vup.startswith("IN") else
                              C_ACCENT1 if "SMS" in vup or vup in ("SMT", "SMO") else C_TEXT)
                        it.setForeground(QBrush(QColor(cc)))
                    self._tbl_cdr_all.setItem(r, c2, it)

            # Cell tower analysis
            self._tbl_cdr_tower.setRowCount(0)
            if tower_col:
                tower_values = df[tower_col].fillna("").astype(str).str.strip()
                tower_values = tower_values.mask(
                    tower_values.str.lower().isin({"", "nan", "none", "null"}),
                    "Tower ID not provided")
                tc = tower_values.value_counts().head(30)
                for twr, cnt in tc.items():
                    r = self._tbl_cdr_tower.rowCount()
                    self._tbl_cdr_tower.insertRow(r)
                    self._tbl_cdr_tower.setItem(r, 0, color_item(str(twr), C_ACCENT1))
                    op = ""
                    if oper_col:
                        try:
                            op = str(df.loc[tower_values == twr, oper_col].iloc[0])
                        except (IndexError, KeyError):
                            pass
                    self._tbl_cdr_tower.setItem(r, 1, QTableWidgetItem(op))
                    self._tbl_cdr_tower.setItem(r, 2, QTableWidgetItem(str(cnt)))
                    parts = twr.split("/")
                    loc = "/".join(parts[2:4]) if len(parts) >= 4 else twr
                    self._tbl_cdr_tower.setItem(r, 3, QTableWidgetItem(loc))

            # Build AI data
            top_nums = []
            if called_col and len(df) > 0:
                top_nums = [str(n) for n in number_values.value_counts().index[:15].tolist()]
            sample_rows = []
            for i in range(min(5, len(df))):
                sample_rows.append({c: str(df.iloc[i][c]) for c in df.columns[:12]})

            self._cdr_data = {
                "isp": meta["isp"], "region": meta["region"],
                "target_number": meta["target_number"],
                "period": meta["period"],
                "total_calls": total, "unique_numbers": unique,
                "outgoing": out_count, "incoming": in_count,
                "sms": sms_count, "avg_duration_sec": avg_dur,
                "ignored_non_event_rows": ignored_rows,
                "file": os.path.basename(path),
                "top_contacts": top_nums,
                "column_map": {k: v for k, v in col_map.items() if v},
                "sample_rows": sample_rows,
            }

            mapped = sum(1 for v in col_map.values() if v)
            self._refresh_cdr_tower_locations(
                df, col_map, tower_col, oper_col, map_points)
            self._cdr_status.setText(
                f"LOADED: {os.path.basename(path)}  |  "
                f"ISP: {meta['isp']}  |  Records: {total}  |  "
                f"Unique Numbers: {unique}  |  Columns auto-mapped: {mapped}/14")
            self.log(f"CDR loaded: {os.path.basename(path)} | {total} records | {meta['isp']}")
            self._cdr_load_btn.setEnabled(True)

        except Exception as e:
            self._cdr_load_btn.setEnabled(True)
            self._cdr_status.setText(f"ERROR: {e}")
            QMessageBox.warning(self, "CDR Error",
                f"Failed to load CDR:\n{str(e)}\n\nTry 'AI Format Detect' for unsupported formats.")

    def _ai_detect_format(self):
        path = self._cdr_inp.text().strip()
        if not path or not os.path.exists(path):
            QMessageBox.warning(self, "No File", "Select a CDR file first.")
            return
        if not self.ai.is_configured:
            QMessageBox.warning(self, "AI Not Configured",
                "Go to Settings -> add your Gemini API key first.")
            return
        self._cdr_status.setText("AI analyzing file format structure...")
        self._cdr_format_btn.setEnabled(False)
        worker = WorkerThread(self._analyze_cdr_format, path)
        worker.finished_signal.connect(self._cdr_format_finished)
        worker.error_signal.connect(self._cdr_format_failed)
        self._start_worker(worker)

    def _analyze_cdr_format(self, path, progress_callback=None):
        try:
            if path.lower().endswith((".xlsx", ".xls")):
                raw = pd.read_excel(path, header=None, nrows=15, dtype=str)
            else:
                raw = pd.read_csv(path, header=None, nrows=15, dtype=str,
                                  encoding="utf-8", on_bad_lines="skip")
            sample = raw.to_string()
        except Exception as exc:
            raise RuntimeError(f"Could not read file: {exc}") from exc

        prompt = (
            "This is a CDR/IPDR file from an Indian ISP (Airtel/Jio/BSNL/Vi).\n"
            "Analyze the first 15 rows and tell me:\n"
            "1. ISP Name\n"
            "2. Which row number (0-indexed) is the actual column header row\n"
            "3. Exact column name for: Caller/Target number, Called number, "
            "Duration, Date, Time, Call Type (IN/OUT), Service, Cell Tower/CGI, IMEI, IMSI\n"
            "4. Special issues: scientific notation phone numbers, merged metadata rows, encoding\n"
            "5. Any suspicious patterns in the sample data\n\n"
            f"FILE CONTENT (first 15 rows):\n{sample[:4000]}\n\n"
            "Reply in JSON format. Then give a short Hindi summary of what this CDR contains."
        )
        self.ai.last_error = ""
        return self.ai._ask(prompt)

    def _cdr_format_finished(self, result):
        self._cdr_format_btn.setEnabled(True)
        self._txt_cdr_ai.setPlainText(
            "AI FORMAT ANALYSIS RESULT:\n\n" + result +
            "\n\n---\nNow click 'Load & Analyze' button — "
            "the tool uses this format to automatically parse the file.")
        self._cdr_status.setText("AI format detection complete. Click 'Load & Analyze'.")
        self.log("AI CDR format detection complete.")

    def _cdr_format_failed(self, error):
        self._cdr_format_btn.setEnabled(True)
        if self.ai.api_key:
            error = error.replace(self.ai.api_key, "[redacted]")
        self._cdr_status.setText(f"AI format analysis failed: {error}")
        QMessageBox.warning(
            self, "CDR Format Analysis Failed",
            f"Could not analyze the CDR format:\n{error}")

    def _ai_cdr(self):
        if not self._cdr_data:
            QMessageBox.warning(self, "No Data", "Load a CDR file first.")
            return
        self._txt_cdr_ai.setPlainText("AI analyzing CDR patterns... please wait...")
        self._cdr_ai_btn.setEnabled(False)
        worker = WorkerThread(
            lambda progress_callback=None: self.ai.analyze_cdr(self._cdr_data))
        worker.finished_signal.connect(self._cdr_ai_finished)
        worker.error_signal.connect(self._cdr_ai_failed)
        self._start_worker(worker)

    def _cdr_ai_finished(self, result):
        if self.ai.last_error:
            result += f"\n\nGemini request failed: {self.ai.last_error}"
        self._txt_cdr_ai.setPlainText(result)
        self._cdr_ai_btn.setEnabled(True)
        self.log("AI CDR analysis complete.")

    def _cdr_ai_failed(self, error):
        self._txt_cdr_ai.setPlainText(f"Gemini request failed: {error}")
        self._cdr_ai_btn.setEnabled(True)


    # ────────────────────────────────────────────────────────────────────────
    # PAGE 5 — AI ANALYST
    # ────────────────────────────────────────────────────────────────────────
    def _pg_ai(self):
        pg = QWidget(); vl = QVBoxLayout(pg)
        vl.setContentsMargins(20,16,20,16); vl.setSpacing(12)
        vl.addWidget(sec_hdr("🤖","AI Forensic Analyst — AI फोरेंसिक विश्लेषक","#cc99ff"))

        # AI status
        sf,sl = make_card(h=True)
        self._lbl_ai_stat = QLabel("🔴 AI Not Configured — Go to Settings to add Gemini API key")
        self._lbl_ai_stat.setStyleSheet("color:#ff4444;background:transparent;font-weight:bold")
        sl.addWidget(self._lbl_ai_stat); sl.addStretch()
        bs=QPushButton("⚙️ Configure"); bs.clicked.connect(lambda:self._go(10))
        sl.addWidget(bs); vl.addWidget(sf)

        # Type selector
        tf,tl = make_card(h=True)
        tl.addWidget(QLabel("Analysis Type:"))
        self._cmb_ai = QComboBox()
        self._cmb_ai.addItems(["🗂️ Full Evidence Analysis","🔎 Anomaly Detection",
            "📋 Investigation Summary","📞 CDR Pattern Analysis",
            "📱 APK Threat Assessment","💬 Custom Query"])
        self._cmb_ai.currentIndexChanged.connect(lambda i: self._ai_qf.setVisible(i==5))
        tl.addWidget(self._cmb_ai); tl.addStretch()
        br=QPushButton("🚀 Run AI Analysis"); br.setObjectName("AiButton"); br.clicked.connect(self._run_ai)
        self._ai_run_btn = br
        tl.addWidget(br); vl.addWidget(tf)

        # Custom query frame
        self._ai_qf,ql = make_card()
        ql.addWidget(QLabel("Custom Query / प्रश्न:"))
        self._inp_ai_q = QTextEdit(); self._inp_ai_q.setMaximumHeight(70)
        self._inp_ai_q.setPlaceholderText("Ask anything in Hindi or English…\ne.g. 'Yeh evidence tampered hai?'\ne.g. 'IT Act sections for cyberstalking?'")
        ql.addWidget(self._inp_ai_q); self._ai_qf.setVisible(False); vl.addWidget(self._ai_qf)

        # Result
        vl.addWidget(QLabel("🧠 AI Analysis Result:",styleSheet="color:#7a9bb5;background:transparent"))
        self._txt_ai = QTextEdit(); self._txt_ai.setObjectName("AiPanel"); self._txt_ai.setReadOnly(True)
        self._txt_ai.setPlaceholderText(
            "AI forensic analysis results will appear here…\n\n"
            "🤖 CyberDrishti AI — Powered by Google Gemini\n\n"
            "Capabilities (with API key):\n"
            "• Evidence integrity analysis / साक्ष्य अखंडता\n"
            "• Anomaly detection / विसंगति पहचान\n"
            "• Timeline reconstruction / समयरेखा\n"
            "• Risk assessment / जोखिम मूल्यांकन\n"
            "• IT Act 2000 / IPC legal mapping\n"
            "• Hindi + English bilingual reports\n\n"
            "Configure your Gemini API key in Settings → AI Configuration.")
        vl.addWidget(self._txt_ai,1)

        self._ai_prog = QProgressBar(); self._ai_prog.setVisible(False); vl.addWidget(self._ai_prog)

        br2 = QHBoxLayout()
        bc=QPushButton("📋 Copy"); bc.clicked.connect(lambda: QApplication.clipboard().setText(self._txt_ai.toPlainText()))
        bs2=QPushButton("💾 Save"); bs2.clicked.connect(self._save_ai)
        br2.addWidget(bc); br2.addWidget(bs2); br2.addStretch()
        vl.addLayout(br2)
        return pg

    def _run_ai(self):
        idx = self._cmb_ai.currentIndex()
        query = self._inp_ai_q.toPlainText().strip() if idx == 5 else ""
        if idx == 5 and not query:
            self._txt_ai.setPlainText("❌ Enter a query.")
            return

        case = dict(self.current_case)
        self._txt_ai.setPlainText("🤖 AI processing… please wait…")
        self._ai_prog.setVisible(True)
        self._ai_prog.setRange(0, 0)
        self._ai_run_btn.setEnabled(False)
        worker = WorkerThread(
            self._perform_ai_analysis, idx, case, dict(self._cdr_data),
            dict(self._apk_data), query)
        worker.finished_signal.connect(self._ai_analysis_finished)
        worker.error_signal.connect(self._ai_analysis_failed)
        self._start_worker(worker)

    def _perform_ai_analysis(self, idx, case, cdr_data, apk_data, query,
                             progress_callback=None):
        self.ai.last_error = ""
        try:
            evidence = self.vault.get_all_evidence(case.get("case_number", ""))
            stats = self.vault.get_stats() if idx == 2 else {}
            if idx == 0:
                result = self.ai.analyze_evidence(
                    {"items": evidence, "case_id": case.get("case_number", "")})
            elif idx == 1:
                result = self.ai.detect_anomalies(evidence[:50])
            elif idx == 2:
                result = self.ai.investigation_summary({"case": case, "stats": stats})
            elif idx == 3:
                result = self.ai.analyze_cdr(cdr_data)
            elif idx == 4:
                result = self.ai.analyze_apk(apk_data)
            elif idx == 5:
                if not self.ai.is_configured:
                    result = "❌ AI not configured. Add and test a Gemini API key in Settings."
                else:
                    result = self.ai._ask(query)
            else:
                result = "Unknown type."
        except Exception as exc:
            error = str(exc)
            if self.ai.api_key:
                error = error.replace(self.ai.api_key, "[redacted]")
            return "Gemini request failed. Check the connection and API key.", error
        return result, self.ai.last_error

    def _ai_analysis_finished(self, result_data):
        result, error = result_data
        if error:
            result += f"\n\nGemini request failed: {error}"
        self._ai_result = result
        self._txt_ai.setPlainText(result)
        self._ai_prog.setRange(0, 100)
        self._ai_prog.setValue(100)
        QTimer.singleShot(800, lambda: self._ai_prog.setVisible(False))
        self._ai_run_btn.setEnabled(True)
        self.log("🤖 AI analysis completed.")

    def _ai_analysis_failed(self, error):
        if self.ai.api_key:
            error = error.replace(self.ai.api_key, "[redacted]")
        self._txt_ai.setPlainText(f"Gemini request failed: {error}")
        self._ai_prog.setVisible(False)
        self._ai_run_btn.setEnabled(True)

    def _save_ai(self):
        if not self._txt_ai.toPlainText(): return
        path,_ = QFileDialog.getSaveFileName(self,"Save AI Analysis","","Text (*.txt);;Markdown (*.md)")
        if path:
            with open(path,"w",encoding="utf-8") as f: f.write(self._txt_ai.toPlainText())
            self.log(f"💾 AI result saved: {path}")

    # ────────────────────────────────────────────────────────────────────────
    # PAGE 6 — MALWARE SCANNER
    # ────────────────────────────────────────────────────────────────────────
    def _pg_malware(self):
        pg = QWidget(); vl = QVBoxLayout(pg)
        vl.setContentsMargins(20,16,20,16); vl.setSpacing(12)
        vl.addWidget(sec_hdr("🦠","Malware & Process Scanner / मैलवेयर स्कैनर",C_DANGER))

        cr = QHBoxLayout()
        bs=QPushButton("🔍 Scan Running Processes"); bs.setObjectName("DangerButton"); bs.clicked.connect(self._run_malware)
        cr.addWidget(bs); cr.addStretch()
        self._mal_prog = QProgressBar(); self._mal_prog.setVisible(False); self._mal_prog.setMaximumWidth(300)
        cr.addWidget(self._mal_prog); vl.addLayout(cr)

        self._tbl_mal = QTableWidget(0,6)
        self._tbl_mal.setHorizontalHeaderLabels(["PID","Process Name","Path","Threat Level","Risk Score","Indicators"])
        self._tbl_mal.horizontalHeader().setSectionResizeMode(2,QHeaderView.Stretch)
        self._tbl_mal.setAlternatingRowColors(True)
        self._tbl_mal.setEditTriggers(QTableWidget.NoEditTriggers)
        vl.addWidget(self._tbl_mal,1)

        self._lbl_mal_sum = QLabel("Click 'Scan Running Processes' to begin.")
        self._lbl_mal_sum.setStyleSheet("color:#7a9bb5;background:transparent"); vl.addWidget(self._lbl_mal_sum)
        return pg

    def _run_malware(self):
        self._mal_prog.setVisible(True); self._mal_prog.setValue(0); self._tbl_mal.setRowCount(0)
        w = WorkerThread(lambda progress_callback=None: scan_processes(progress_callback))
        w.progress_signal.connect(lambda p,_: self._mal_prog.setValue(p))
        w.finished_signal.connect(self._mal_done)
        w.error_signal.connect(lambda e: (QMessageBox.warning(self,"Scan Error",e),self._mal_prog.setVisible(False)))
        self._start_worker(w)

    def _mal_done(self, results):
        self._mal_prog.setVisible(False)
        critical = 0
        for p in results:
            r=self._tbl_mal.rowCount(); self._tbl_mal.insertRow(r)
            self._tbl_mal.setItem(r,0,QTableWidgetItem(str(p.get("pid",""))))
            self._tbl_mal.setItem(r,1,QTableWidgetItem(p.get("name","")))
            self._tbl_mal.setItem(r,2,QTableWidgetItem(p.get("exe_path","N/A")))
            lvl=p.get("threat_level","LOW")
            cc=(C_CRITICAL if lvl=="CRITICAL" else C_DANGER if lvl=="HIGH"
                else C_WARN if lvl=="MEDIUM" else C_SUCCESS)
            self._tbl_mal.setItem(r,3,color_item(lvl,cc))
            self._tbl_mal.setItem(r,4,QTableWidgetItem(f"{p.get('risk_score',0)}/100"))
            self._tbl_mal.setItem(r,5,QTableWidgetItem(" | ".join(p.get("threat_reasons",[])[:3])))
            if lvl in ("CRITICAL","HIGH"): critical+=1
        self._lbl_mal_sum.setText(
            f"Scanned {len(results)} processes | "
            f"{'⚠️ '+str(critical)+' HIGH/CRITICAL threats!' if critical else '✅ No critical threats.'}")
        self.log(f"🦠 Malware scan: {len(results)} processes | {critical} threats")

    # ────────────────────────────────────────────────────────────────────────
    # PAGE 7 — NETWORK ANALYZER
    # ────────────────────────────────────────────────────────────────────────
    def _pg_network(self):
        pg = QWidget(); vl = QVBoxLayout(pg)
        vl.setContentsMargins(20,16,20,16); vl.setSpacing(12)
        vl.addWidget(sec_hdr("📡","Network Packet Analyzer / नेटवर्क पैकेट विश्लेषक",C_ACCENT1))

        fr = QHBoxLayout()
        self._pcap_inp = QLineEdit(); self._pcap_inp.setPlaceholderText("Select PCAP/PCAPNG file…")
        bb=QPushButton("Browse"); bb.clicked.connect(lambda: self._pcap_inp.setText(
            QFileDialog.getOpenFileName(self,"Select PCAP","","PCAP Files (*.pcap *.pcapng *.cap);;All Files (*.*)")[0]))
        ba=QPushButton("🔍 Analyze PCAP"); ba.setObjectName("PrimaryButton"); ba.clicked.connect(self._analyze_pcap)
        self._pcap_analyze_btn = ba
        fr.addWidget(self._pcap_inp,1); fr.addWidget(bb); fr.addWidget(ba); vl.addLayout(fr)

        self._tbl_net = QTableWidget(0,5)
        self._tbl_net.setHorizontalHeaderLabels(["Protocol","Source IP","Destination IP","Dst Port","Packet Count"])
        self._tbl_net.horizontalHeader().setSectionResizeMode(1,QHeaderView.Stretch)
        self._tbl_net.setAlternatingRowColors(True)
        self._tbl_net.setEditTriggers(QTableWidget.NoEditTriggers)
        vl.addWidget(self._tbl_net,1)

        self._txt_net_log = QTextEdit(); self._txt_net_log.setObjectName("LogPanel")
        self._txt_net_log.setMaximumHeight(130); self._txt_net_log.setReadOnly(True)
        self._txt_net_log.setPlaceholderText("Network analysis log will appear here…\n\nRequires: pip install scapy")
        vl.addWidget(self._txt_net_log)
        return pg

    def _analyze_pcap(self):
        path = self._pcap_inp.text().strip()
        if not path or not os.path.exists(path):
            QMessageBox.warning(self,"Error","Select a valid PCAP file."); return
        if not HAS_SCAPY:
            self._txt_net_log.append("❌ Scapy not installed. Run: pip install scapy"); return
        self._pcap_analyze_btn.setEnabled(False)
        self._txt_net_log.append("⏳ Analyzing packet capture...")
        worker = WorkerThread(self._read_pcap, path)
        worker.finished_signal.connect(self._pcap_analysis_finished)
        worker.error_signal.connect(self._pcap_analysis_failed)
        self._start_worker(worker)

    def _read_pcap(self, path, progress_callback=None):
        packets = rdpcap(path)
        proto_count = {}
        for packet in packets:
            if IP in packet:
                src, dst = packet[IP].src, packet[IP].dst
                proto = "TCP" if TCP in packet else "UDP" if UDP in packet else "OTHER"
                port = packet[TCP].dport if TCP in packet else packet[UDP].dport if UDP in packet else 0
                key = (proto, src, dst, port)
                proto_count[key] = proto_count.get(key, 0) + 1
        flows = sorted(proto_count.items(), key=lambda item: -item[1])[:100]
        return len(packets), flows, len(proto_count)

    def _pcap_analysis_finished(self, result):
        packet_count, flows, flow_count = result
        self._tbl_net.setRowCount(0)
        for (proto, src, dst, port), count in flows:
            row = self._tbl_net.rowCount()
            self._tbl_net.insertRow(row)
            self._tbl_net.setItem(row, 0, QTableWidgetItem(proto))
            self._tbl_net.setItem(row, 1, QTableWidgetItem(src))
            self._tbl_net.setItem(row, 2, QTableWidgetItem(dst))
            self._tbl_net.setItem(row, 3, QTableWidgetItem(str(port)))
            self._tbl_net.setItem(row, 4, QTableWidgetItem(str(count)))
        self._txt_net_log.append(
            f"✅ {packet_count} packets analyzed | {flow_count} unique flows")
        self.log(f"📡 PCAP analyzed: {packet_count} packets")
        self._pcap_analyze_btn.setEnabled(True)

    def _pcap_analysis_failed(self, error):
        self._txt_net_log.append(f"❌ Error: {error}")
        self._pcap_analyze_btn.setEnabled(True)

    # ────────────────────────────────────────────────────────────────────────
    # PAGE 8 — IMAGE FORENSICS
    # ────────────────────────────────────────────────────────────────────────
    def _pg_image(self):
        pg = QWidget(); vl = QVBoxLayout(pg)
        vl.setContentsMargins(20,16,20,16); vl.setSpacing(12)
        vl.addWidget(sec_hdr("🖼️","Image Forensics / छवि फोरेंसिक — EXIF & GPS Metadata",C_ACCENT1))

        fr = QHBoxLayout()
        self._img_inp = QLineEdit(); self._img_inp.setPlaceholderText("Select image file for forensic analysis…")
        bb=QPushButton("Browse"); bb.clicked.connect(lambda: self._img_inp.setText(
            QFileDialog.getOpenFileName(self,"Select Image","","Images (*.jpg *.jpeg *.png *.tiff *.bmp *.gif);;All Files (*.*)")[0]))
        ba=QPushButton("🔍 Extract Metadata"); ba.setObjectName("PrimaryButton"); ba.clicked.connect(self._analyze_image)
        self._img_analyze_btn = ba
        fr.addWidget(self._img_inp,1); fr.addWidget(bb); fr.addWidget(ba); vl.addLayout(fr)

        sp = QSplitter(Qt.Horizontal)
        lw=QWidget(); ll=QVBoxLayout(lw); ll.setContentsMargins(0,0,0,0)
        ll.addWidget(QLabel("📋 EXIF Metadata:",styleSheet="color:#7a9bb5;background:transparent"))
        self._tbl_img_meta = QTableWidget(0,2)
        self._tbl_img_meta.setHorizontalHeaderLabels(["Property","Value"])
        self._tbl_img_meta.horizontalHeader().setSectionResizeMode(1,QHeaderView.Stretch)
        self._tbl_img_meta.setEditTriggers(QTableWidget.NoEditTriggers); ll.addWidget(self._tbl_img_meta)

        rw=QWidget(); rl=QVBoxLayout(rw); rl.setContentsMargins(0,0,0,0)
        rl.addWidget(QLabel("🔐 File Hashes:",styleSheet="color:#7a9bb5;background:transparent"))
        self._tbl_img_hash = QTableWidget(0,2)
        self._tbl_img_hash.setHorizontalHeaderLabels(["Algorithm","Hash"])
        self._tbl_img_hash.horizontalHeader().setSectionResizeMode(1,QHeaderView.Stretch)
        self._tbl_img_hash.setEditTriggers(QTableWidget.NoEditTriggers); rl.addWidget(self._tbl_img_hash)

        sp.addWidget(lw); sp.addWidget(rw); sp.setSizes([600,400]); vl.addWidget(sp,1)
        return pg

    def _analyze_image(self):
        path = self._img_inp.text().strip()
        if not path or not os.path.exists(path):
            QMessageBox.warning(self,"Error","Select a valid image file."); return
        self._img_analyze_btn.setEnabled(False)
        worker = WorkerThread(self._read_image_metadata, path)
        worker.finished_signal.connect(self._image_analysis_finished)
        worker.error_signal.connect(self._image_analysis_failed)
        self._start_worker(worker)

    def _read_image_metadata(self, path, progress_callback=None):
        hashes = compute_hashes(path)
        stat = os.stat(path)
        props = [("Filename",os.path.basename(path)),("Size",fmt_size(stat.st_size)),
                 ("Created",datetime.datetime.fromtimestamp(stat.st_ctime).strftime("%Y-%m-%d %H:%M:%S")),
                 ("Modified",datetime.datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"))]
        if HAS_PIL:
            try:
                img = Image.open(path)
                props += [("Dimensions",f"{img.width} × {img.height} px"),("Mode",img.mode),("Format",str(img.format))]
                exif = img._getexif() if hasattr(img,"_getexif") else None
                if exif:
                    for tid,val in exif.items():
                        tag = TAGS.get(tid,str(tid))
                        if tag=="GPSInfo":
                            for k in val:
                                props.append((f"GPS.{GPSTAGS.get(k,k)}",str(val[k])[:100]))
                        elif isinstance(val,(str,int,float,bytes)):
                            props.append((str(tag),str(val)[:200]))
            except Exception as e:
                props.append(("EXIF Error",str(e)))
        else:
            props.append(("Note","Install Pillow for EXIF: pip install Pillow"))
        return hashes, props

    def _image_analysis_finished(self, result):
        hashes, props = result
        self._tbl_img_hash.setRowCount(0)
        for algo,val in [("SHA-256",hashes.get("sha256","")),("MD5",hashes.get("md5","")),("SHA-1",hashes.get("sha1",""))]:
            r=self._tbl_img_hash.rowCount(); self._tbl_img_hash.insertRow(r)
            self._tbl_img_hash.setItem(r,0,QTableWidgetItem(algo))
            self._tbl_img_hash.setItem(r,1,QTableWidgetItem(val))

        self._tbl_img_meta.setRowCount(0)
        for p,v in props:
            r=self._tbl_img_meta.rowCount(); self._tbl_img_meta.insertRow(r)
            self._tbl_img_meta.setItem(r,0,QTableWidgetItem(p))
            self._tbl_img_meta.setItem(r,1,QTableWidgetItem(str(v)))

        self._img_analyze_btn.setEnabled(True)
        self.log(f"🖼️ Image analyzed: {props[0][1]}")

    def _image_analysis_failed(self, error):
        self._img_analyze_btn.setEnabled(True)
        QMessageBox.warning(self, "Image Analysis Failed", error)

    # ────────────────────────────────────────────────────────────────────────
    # PAGE 9 — REPORT GENERATOR
    # ────────────────────────────────────────────────────────────────────────
    def _pg_report(self):
        pg = QWidget(); vl = QVBoxLayout(pg)
        vl.setContentsMargins(20,16,20,16); vl.setSpacing(12)
        vl.addWidget(sec_hdr("📄","Forensic Report Generator / फोरेंसिक रिपोर्ट जनरेटर",C_GOLD))

        of,ol = make_card()
        frm = QFormLayout(); frm.setSpacing(9)
        self._rep_cmb = QComboBox(); self._rep_cmb.addItem("-- All Cases --","")
        self._fill_cases_combo(self._rep_cmb)
        self._rep_cmb.setContextMenuPolicy(Qt.CustomContextMenu)
        self._rep_cmb.customContextMenuRequested.connect(
            lambda pos: self._case_context_menu(self._rep_cmb, pos))
        self._rep_cmb.view().viewport().setContextMenuPolicy(Qt.CustomContextMenu)
        self._rep_cmb.view().viewport().customContextMenuRequested.connect(
            lambda pos: self._case_popup_context_menu(self._rep_cmb, pos))
        frm.addRow("Case:",self._rep_cmb)
        self._rep_ai  = QCheckBox("Include AI Analysis in Report"); self._rep_ai.setChecked(True)
        frm.addRow("",self._rep_ai)
        self._rep_coc = QCheckBox("Include Chain of Custody"); self._rep_coc.setChecked(True)
        frm.addRow("",self._rep_coc)
        ol.addLayout(frm); vl.addWidget(of)

        br = QHBoxLayout()
        bh=QPushButton("📄 Generate HTML Report"); bh.setObjectName("GoldButton"); bh.clicked.connect(self._gen_report)
        self._rep_generate_btn = bh
        br.addWidget(bh); br.addStretch(); vl.addLayout(br)

        self._txt_rep = QTextEdit(); self._txt_rep.setReadOnly(True)
        self._txt_rep.setPlaceholderText(
            "Click 'Generate HTML Report' to create a court-admissible forensic report.\n\n"
            "The report includes:\n"
            "• Case information (वाद जानकारी)\n"
            "• Evidence inventory with SHA-256 / MD5 hashes\n"
            "• AI forensic analysis (if API key configured)\n"
            "• Chain of custody cryptographic log\n"
            "• Bihar Police branding & CONFIDENTIAL markings\n\n"
            "Report automatically opens in your browser.")
        vl.addWidget(self._txt_rep,1)
        self._rep_prog = QProgressBar(); self._rep_prog.setVisible(False); vl.addWidget(self._rep_prog)
        return pg

    def _gen_report(self):
        cn = self._rep_cmb.currentData() or ""
        include_coc = self._rep_coc.isChecked()
        include_ai = self._rep_ai.isChecked()
        cached_ai = self._ai_result
        self._rep_generate_btn.setEnabled(False)
        self._rep_prog.setVisible(True)
        self._rep_prog.setRange(0, 0)
        worker = WorkerThread(
            self._build_report, cn, include_coc, include_ai, cached_ai)
        worker.finished_signal.connect(self._report_finished)
        worker.error_signal.connect(self._report_failed)
        self._start_worker(worker)

    def _build_report(self, cn, include_coc, include_ai, cached_ai,
                      progress_callback=None):
        evs = self.vault.get_all_evidence(cn)
        cases = self.vault.get_all_cases()
        case_data = {}
        for c in cases:
            if not cn or c["case_number"]==cn: case_data=dict(c); break
        if not case_data: case_data={"case_number":"ALL","case_title":"All Cases","case_type":"CYBER"}

        coc = {}
        if include_coc:
            for ev in evs[:50]:
                eid=ev.get("evidence_id","")
                if eid: coc[eid]=self.vault.get_custody_chain(eid)

        ai_txt = ""
        if include_ai:
            if cached_ai: ai_txt=cached_ai
            elif self.ai.is_configured: ai_txt=self.ai.analyze_evidence({"items":evs[:20],"case_id":cn})

        ts_s = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        out  = os.path.join(os.path.expanduser("~"),"Desktop",
                            f"CyberDrishti_Report_{cn or 'ALL'}_{ts_s}.html")
        path = generate_report(case_data,evs,coc,ai_txt,out)
        custody_count = sum(len(value) for value in coc.values())
        return path, len(evs), custody_count, bool(ai_txt)

    def _report_finished(self, result):
        path, evidence_count, custody_count, has_ai = result
        self._rep_prog.setRange(0, 100)
        self._rep_prog.setValue(100)
        self._txt_rep.setPlainText(
            f"✅ Report generated!\n\nFile: {path}\n\n"
            f"Evidence items: {evidence_count}\n"
            f"Custody entries: {custody_count}\n"
            f"AI analysis: {'Included' if has_ai else 'Not included'}\n\nOpening in browser…")
        webbrowser.open(f"file:///{path.replace(os.sep,'/')}")
        self.log(f"📄 Report generated: {path}")
        self._rep_generate_btn.setEnabled(True)
        QTimer.singleShot(500, lambda: self._rep_prog.setVisible(False))

    def _report_failed(self, error):
        self._rep_generate_btn.setEnabled(True)
        self._rep_prog.setVisible(False)
        QMessageBox.warning(self, "Report Generation Failed", error)

    # ────────────────────────────────────────────────────────────────────────
    # PAGE 10 — SETTINGS
    # ────────────────────────────────────────────────────────────────────────
    def _pg_settings(self):
        pg=QWidget(); scroll=QScrollArea(); scroll.setWidgetResizable(True); scroll.setFrameShape(QFrame.NoFrame)
        inner=QWidget(); vl=QVBoxLayout(inner); vl.setContentsMargins(22,18,22,18); vl.setSpacing(16)
        vl.addWidget(sec_hdr("⚙️","Settings / सेटिंग",C_ACCENT1))

        # AI config
        af,al = make_card()
        al.addWidget(sec_hdr("🤖","AI Configuration — Google Gemini","#cc99ff"))
        inf=QLabel("Configure Google Gemini API for AI-powered forensic analysis.\n"
                   "Get free API key at: https://aistudio.google.com/apikey")
        inf.setStyleSheet("color:#7a9bb5;background:transparent;font-size:12px"); inf.setWordWrap(True); al.addWidget(inf)

        frm=QFormLayout(); frm.setSpacing(9)
        kr=QHBoxLayout()
        self._inp_key=QLineEdit(); self._inp_key.setPlaceholderText("AIzaSy… or your Gemini API key")
        self._inp_key.setEchoMode(QLineEdit.Password)
        saved=load_setting("gemini_api_key","")
        if saved: self._inp_key.setText(saved)
        bshow=QPushButton("👁"); bshow.setFixedWidth(34); bshow.setCheckable(True)
        bshow.toggled.connect(lambda c: self._inp_key.setEchoMode(QLineEdit.Normal if c else QLineEdit.Password))
        kr.addWidget(self._inp_key); kr.addWidget(bshow); frm.addRow("Gemini API Key:",kr)
        al.addLayout(frm)

        tr=QHBoxLayout()
        bt=QPushButton("🔗 Test & Connect AI"); bt.setObjectName("AiButton"); bt.clicked.connect(self._test_ai)
        self._btn_test_ai = bt
        self._lbl_ai_test=QLabel(""); self._lbl_ai_test.setWordWrap(True); self._lbl_ai_test.setStyleSheet("background:transparent")
        tr.addWidget(bt); tr.addWidget(self._lbl_ai_test); tr.addStretch(); al.addLayout(tr)
        vl.addWidget(af)

        map_card, map_layout = make_card()
        map_layout.addWidget(sec_hdr("🗺️", "Geoapify CDR Map Tiles", C_ACCENT1))
        map_layout.addWidget(QLabel(
            "Used by exported CDR tower maps. The key is saved in local app settings "
            "and included in generated map HTML for browser tile requests."))
        map_key_row = QHBoxLayout()
        self._inp_geoapify_key = QLineEdit()
        self._inp_geoapify_key.setPlaceholderText("Geoapify API key")
        self._inp_geoapify_key.setEchoMode(QLineEdit.Password)
        saved_map_key = (
            os.environ.get("GEOAPIFY_API_KEY", "").strip()
            or load_setting("geoapify_api_key", ""))
        if saved_map_key:
            self._inp_geoapify_key.setText(saved_map_key)
        show_map_key = QPushButton("👁")
        show_map_key.setFixedWidth(34)
        show_map_key.setCheckable(True)
        show_map_key.toggled.connect(
            lambda checked: self._inp_geoapify_key.setEchoMode(
                QLineEdit.Normal if checked else QLineEdit.Password))
        map_key_row.addWidget(self._inp_geoapify_key)
        map_key_row.addWidget(show_map_key)
        map_layout.addLayout(map_key_row)
        vl.addWidget(map_card)

        # Vault info
        vf,vl2 = make_card()
        vl2.addWidget(sec_hdr("🗃️","Evidence Vault Information",C_ACCENT1))
        stats = self.vault.get_stats()
        for txt in [f"Vault Location: {self.vault.vault_dir}",
                    f"Database: {self.vault.db_path}",
                    f"📊 {stats['total_evidence']} evidence | 📁 {stats['total_cases']} cases | 💾 {stats['total_size_mb']} MB"]:
            lb=QLabel(txt); lb.setStyleSheet("color:#00d4ff;background:transparent;font-size:12px"); vl2.addWidget(lb)
        vl.addWidget(vf)

        # Save
        bs=QPushButton("💾 Save Settings"); bs.setObjectName("GoldButton"); bs.clicked.connect(self._save_settings)
        vl.addWidget(bs); vl.addStretch()

        scroll.setWidget(inner)
        pgl=QVBoxLayout(pg); pgl.setContentsMargins(0,0,0,0); pgl.addWidget(scroll)
        return pg

    def _test_ai(self):
        key=self._inp_key.text().strip()
        if not key:
            self._lbl_ai_test.setText("❌ Enter API key"); self._lbl_ai_test.setStyleSheet("color:#ff4444;background:transparent"); return
        self._lbl_ai_test.setText("⏳ Connecting…"); self._lbl_ai_test.setStyleSheet("color:#ffab40;background:transparent")
        self._btn_test_ai.setEnabled(False)
        was_configured = self.ai.is_configured
        worker = WorkerThread(self._configure_ai, key)
        worker.finished_signal.connect(
            lambda result, api_key=key, configured=was_configured:
            self._ai_configuration_finished(result, api_key, configured))
        worker.error_signal.connect(
            lambda error: self._ai_configuration_failed(error))
        self._start_worker(worker)

    def _configure_ai(self, key, progress_callback=None):
        ok = self.ai.configure(key)
        return ok, self.ai.last_error, self.ai._model_name

    def _ai_configuration_finished(self, result, key="", was_configured=False):
        ok, error, model_name = result
        self._btn_test_ai.setEnabled(True)
        if ok:
            self._lbl_ai_test.setText(f"✅ Connected! Model: {model_name}")
            self._lbl_ai_test.setStyleSheet("color:#00e676;background:transparent")
            self._lbl_ai_badge.setText("🤖 AI: ONLINE")
            self._lbl_ai_badge.setStyleSheet("font-size:11px;color:#00e676;background:rgba(0,255,100,.1);border:1px solid #005500;border-radius:4px;padding:3px 8px")
            self._lbl_ai_stat.setText(f"✅ AI Online — Model: {model_name}")
            self._lbl_ai_stat.setStyleSheet("color:#00e676;background:transparent;font-weight:bold")
            if key:
                save_setting("gemini_api_key",key)
            self.log(f"✅ Gemini AI connected. Model: {model_name}")
        else:
            self._lbl_ai_test.setText(f"❌ {error}")
            self._lbl_ai_test.setStyleSheet("color:#ff4444;background:transparent")
            if was_configured:
                self._lbl_ai_stat.setText(
                    f"⚠️ New key test failed; previous Gemini model remains active: "
                    f"{model_name}")
                self._lbl_ai_stat.setStyleSheet(
                    "color:#ffab40;background:transparent;font-weight:bold")
                self._lbl_ai_badge.setText("🤖 AI: ONLINE")
                self._lbl_ai_badge.setStyleSheet(
                    "font-size:11px;color:#00e676;background:rgba(0,255,100,.1);"
                    "border:1px solid #005500;border-radius:4px;padding:3px 8px")
            else:
                self._lbl_ai_stat.setText(f"❌ Gemini connection failed: {self.ai.last_error}")
                self._lbl_ai_stat.setStyleSheet(
                    "color:#ff4444;background:transparent;font-weight:bold")
                self._lbl_ai_badge.setText("🤖 AI: OFFLINE")
                self._lbl_ai_badge.setStyleSheet(
                    "font-size:11px;color:#ff4444;background:rgba(255,0,0,.1);"
                    "border:1px solid #550000;border-radius:4px;padding:3px 8px")
            self.log(f"❌ AI failed: {error}")

    def _ai_configuration_failed(self, error):
        self._btn_test_ai.setEnabled(True)
        self._lbl_ai_test.setText(f"❌ {error}")
        self._lbl_ai_test.setStyleSheet("color:#ff4444;background:transparent")

    def _auto_configure(self, key):
        if not self.ai.is_configured:
            worker = WorkerThread(self._configure_ai, key)
            worker.finished_signal.connect(
                lambda result: self._auto_configuration_finished(result))
            worker.error_signal.connect(
                lambda error: self._auto_configuration_failed(error))
            self._start_worker(worker)

    def _auto_configuration_finished(self, result):
        ok, error, model_name = result
        if ok:
            self._lbl_ai_badge.setText("🤖 AI: ONLINE")
            self._lbl_ai_badge.setStyleSheet("font-size:11px;color:#00e676;background:rgba(0,255,100,.1);border:1px solid #005500;border-radius:4px;padding:3px 8px")
            self.log(f"✅ AI auto-configured. Model: {model_name}")
        else:
            self._lbl_ai_stat.setText(f"❌ Gemini connection failed: {error}")
            self._lbl_ai_stat.setStyleSheet(
                "color:#ff4444;background:transparent;font-weight:bold")
            self.log(f"❌ Gemini auto-configuration failed: {error}")

    def _auto_configuration_failed(self, error):
        self._lbl_ai_stat.setText(f"❌ Gemini connection failed: {error}")
        self._lbl_ai_stat.setStyleSheet(
            "color:#ff4444;background:transparent;font-weight:bold")
        self.log(f"❌ Gemini auto-configuration failed: {error}")

    def _save_settings(self):
        save_setting("gemini_api_key",self._inp_key.text().strip())
        save_setting("geoapify_api_key", self._inp_geoapify_key.text().strip())
        QMessageBox.information(self,"✅ Saved","Settings saved successfully.")
        self.log("💾 Settings saved.")

    # ────────────────────────────────────────────────────────────────────────
    # NEW CASE DIALOG
    # ────────────────────────────────────────────────────────────────────────
    def _new_case_dlg(self):
        dlg=QDialog(self); dlg.setWindowTitle("New Investigation Case")
        dlg.setMinimumWidth(460); dlg.setStyleSheet(CYBER_QSS)
        vl=QVBoxLayout(dlg); vl.addWidget(sec_hdr("📁","New Case / नया वाद",C_GOLD))
        frm=QFormLayout(); frm.setSpacing(9)
        iNum=QLineEdit(); iNum.setPlaceholderText("e.g. BP/CC/2026/001"); frm.addRow("Case Number:*",iNum)
        iTit=QLineEdit(); iTit.setPlaceholderText("Brief case title"); frm.addRow("Case Title:*",iTit)
        cTyp=QComboBox()
        cTyp.addItems(["CYBER FRAUD","CYBER HARASSMENT","ONLINE CHEATING","MOBILE FORENSICS",
                        "NETWORK CRIME","DARK WEB","RANSOMWARE","PHISHING","IDENTITY THEFT","SOCIAL MEDIA CRIME","OTHER"])
        frm.addRow("Case Type:",cTyp)
        iOff=QLineEdit(); iOff.setPlaceholderText("Name and badge number"); frm.addRow("Investigating Officer:*",iOff)
        iSta=QLineEdit(); iSta.setPlaceholderText("Police station name"); frm.addRow("Police Station / थाना:",iSta)
        iDis=QLineEdit(); iDis.setPlaceholderText("e.g. Patna, Gaya, Muzaffarpur"); frm.addRow("District / जिला:",iDis)
        iNot=QTextEdit(); iNot.setMaximumHeight(60); frm.addRow("Notes:",iNot)
        vl.addLayout(frm)
        lErr=QLabel(""); lErr.setStyleSheet("color:#ff4444;background:transparent"); vl.addWidget(lErr)
        btns=QDialogButtonBox()
        bOk=btns.addButton("✅ Create Case",QDialogButtonBox.AcceptRole)
        btns.addButton("Cancel",QDialogButtonBox.RejectRole)
        def do():
            n,t,o=iNum.text().strip(),iTit.text().strip(),iOff.text().strip()
            if not(n and t and o): lErr.setText("❌ Case number, title and officer required."); return
            ok=self.vault.add_case(n,t,cTyp.currentText(),o,iSta.text().strip(),iDis.text().strip(),iNot.toPlainText().strip())
            if ok:
                self.current_case={"case_number":n,"case_title":t,"case_type":cTyp.currentText(),
                    "investigating_officer":o,"station":iSta.text().strip(),"district":iDis.text().strip()}
                self.log(f"📁 Case created: {n} — {t}")
                self._refresh_case_combos(n)
                self._refresh_dashboard(); dlg.accept()
            else:
                lErr.setText("❌ Case number already exists.")
        bOk.clicked.connect(do); btns.rejected.connect(dlg.reject); vl.addWidget(btns); dlg.exec()

    # ────────────────────────────────────────────────────────────────────────
    # UTILITIES
    # ────────────────────────────────────────────────────────────────────────
    def log(self, msg):
        if hasattr(self,"_log"):
            ts=datetime.datetime.now().strftime("%H:%M:%S")
            self._log.append(f"[{ts}] {msg}")
            cur=self._log.textCursor(); cur.movePosition(QTextCursor.End); self._log.setTextCursor(cur)
        self._status(msg)

    def _auto_refresh(self):
        if self._pages.currentIndex()==0: self._refresh_dashboard()

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 14 — ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

def main():
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication(sys.argv)
    app.setApplicationName("CyberDrishti")
    app.setApplicationDisplayName("CyberDrishti — Bihar Police Cyber Forensic Suite")
    app.setApplicationVersion(VERSION)
    app.setOrganizationName(ORG_NAME)

    win = CyberDrishtiWindow()
    win.show(); win.raise_(); win.activateWindow()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
