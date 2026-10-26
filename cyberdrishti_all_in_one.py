#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║          CyberDrishti — साइबर दृष्टि                                        ║
║          Bihar Police Cyber Forensic Intelligence Suite v1.2                ║
║          AI-Powered Digital Evidence Analysis Platform                      ║
║                                                                              ║
║          Bihar Police Cyber Crime Investigation Unit                         ║
║          Cyber Hackathon 2026                                                ║
╚══════════════════════════════════════════════════════════════════════════════╝

SINGLE-FILE EDITION — Run with:
    python cyberdrishti_all_in_one.py

Install dependencies first:
    pip install PySide6 google-genai pandas openpyxl Pillow requests fpdf2 scapy psutil folium numpy
Video frame analysis:
    pip install opencv-python-headless
Recommended (works with no external programs):
    pip install imageio-ffmpeg miniaudio rapidocr-onnxruntime pypdf olefile scipy
    (imageio-ffmpeg bundles ffmpeg; rapidocr reads the burned-in CCTV clock; miniaudio decodes MP3/FLAC/OGG without ffmpeg)
    Optional system tools: ffmpeg/ffprobe on PATH, Tesseract (+pytesseract)

Media-forensics notes:
  Image ELA and audio/video sequence checks are triage indicators, not proof of
  manipulation. Audio analysis accepts WAV/MP3/FLAC/OGG/M4A (decoded via ffmpeg or miniaudio).
  Reliable AI-generated voice attribution requires a validated specialist model.

Features:
  ✅ Evidence Vault (SHA-256 tamper-evident storage)
  ✅ Chain of Custody (cryptographic audit trail)
  ✅ APK Forensic Analyzer
  ✅ CDR / IPDR Analyzer (telecom call records)
  ✅ AI Forensic Analyst (Google Gemini 3.8 Flash)
  ✅ Malware & Process Scanner
  ✅ Network Packet Analyzer (PCAP)
  ✅ Image / EXIF Forensics
  ✅ Media Forensics Lab (NEW):
       • Image splicing / copy-move / noise-inconsistency detection
       • EXIF, device, GPS & timestamp consistency checks
       • JPEG double-compression, quantisation & block-grid analysis
       • Error Level Analysis with heat-map
       • CCTV frame integrity: missing / duplicated / inserted / reordered frames
       • Timestamp anomalies: container vs burned-in overlay vs frame timeline
       • Audio & voice tampering: cuts, ENF hum, room-tone, copy-paste, AI-voice cues
       • Forensic dashboard, confidence-rated findings, HTML/JSON reports
  ✅ v1.2 upgrades:
       • Mismatch detection engine: extension vs real content, format family, double-extension /
         RTL-override names, hidden payloads, codec vs extension, declared vs actual duration/fps
       • Document forensics (.docx/.xlsx metadata, dates, macros, hidden sheets, anachronistic dates)
       • Voice analyser v2: per-window provenance, mixed real+AI detection, speaker/voice-change detection
       • Video analyser v2: compression-history segments, audio-track corroboration, event timeline
       • Command-line mode:  python cyberdrishti_all_in_one.py --cli FILES... --html r.html
                             python cyberdrishti_all_in_one.py --mismatch FILES...
  ✅ HTML Forensic Report Generator (court-admissible)
  ✅ Bilingual Hindi + English
"""

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 1 — STANDARD LIBRARY IMPORTS
# ══════════════════════════════════════════════════════════════════════════════
import os, sys, re, io, json, csv, time, math, uuid, shutil
import struct, hashlib, sqlite3, logging, mimetypes, tempfile
import datetime, webbrowser, subprocess, threading, platform
import wave, statistics, html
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
    from PIL import Image, ImageChops, ImageStat, ImageDraw
    from PIL.ExifTags import TAGS, GPSTAGS
    HAS_PIL = True
except ImportError:
    pass

# NumPy — pixel / signal-level forensics (ELA heat-map, splicing, audio DSP, frame analysis)
HAS_NUMPY = False
try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    pass

# OpenCV — optional video frame sequence analysis
HAS_CV2 = False
try:
    import cv2
    HAS_CV2 = True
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
VERSION     = "1.2.0"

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


def _media_finding(category, severity, confidence, title, evidence):
    return {
        "category": category, "severity": severity, "confidence": confidence,
        "finding": title, "evidence": evidence,
    }


def analyze_image_forensics(path: str) -> Dict:
    if not HAS_PIL:
        raise RuntimeError("Pillow is required for image analysis. Install it with: pip install Pillow")
    hashes = compute_hashes(path)
    if hashes.get("error"):
        raise RuntimeError(hashes["error"])
    findings = []
    metadata = {}
    stat = os.stat(path)
    metadata["File name"] = os.path.basename(path)
    metadata["File size"] = fmt_size(stat.st_size)
    metadata["Modified (filesystem)"] = datetime.datetime.fromtimestamp(
        stat.st_mtime).isoformat(sep=" ", timespec="seconds")

    with Image.open(path) as source:
        metadata["Format"] = str(source.format or "Unknown")
        metadata["Dimensions"] = f"{source.width} x {source.height} px"
        metadata["Color mode"] = source.mode
        exif = source.getexif()
        exif_dates = []
        for tag_id, value in exif.items():
            tag = TAGS.get(tag_id, str(tag_id))
            if tag == "GPSInfo":
                try:
                    gps = exif.get_ifd(tag_id)
                except (AttributeError, KeyError, TypeError):
                    gps = value
                for gps_id, gps_value in gps.items():
                    gps_name = GPSTAGS.get(gps_id, str(gps_id))
                    metadata[f"GPS {gps_name}"] = str(gps_value)
                continue
            if isinstance(value, bytes):
                value = value.decode("utf-8", errors="replace").strip("\x00")
            if isinstance(value, (str, int, float)):
                metadata[tag] = str(value)[:300]
                if tag in ("DateTimeOriginal", "DateTimeDigitized", "DateTime"):
                    try:
                        exif_dates.append(datetime.datetime.strptime(
                            str(value), "%Y:%m:%d %H:%M:%S"))
                    except ValueError:
                        findings.append(_media_finding(
                            "Timestamp", "Review", "Low", "Unparseable EXIF timestamp",
                            f"{tag} contains {value!r}."))

        if exif_dates:
            distinct_dates = sorted(set(exif_dates))
            if len(distinct_dates) > 1 and (
                    distinct_dates[-1] - distinct_dates[0]).total_seconds() > 300:
                findings.append(_media_finding(
                    "Timestamp", "Review", "Low", "EXIF timestamps disagree",
                    "DateTime, DateTimeOriginal, and/or DateTimeDigitized differ by "
                    f"{(distinct_dates[-1] - distinct_dates[0]).total_seconds():.0f} seconds."))
            if min(abs((date - datetime.datetime.fromtimestamp(stat.st_mtime)).total_seconds())
                   for date in exif_dates) > 86400:
                findings.append(_media_finding(
                    "Timestamp", "Review", "Low", "EXIF and filesystem timestamps differ",
                    "Embedded capture time differs from the filesystem modification time by "
                    "more than 24 hours; copying, clock drift, or editing can also explain this."))

        if not exif:
            findings.append(_media_finding(
                "Metadata", "Informational", "High", "No EXIF metadata present",
                "The image contains no readable EXIF block. Metadata may have been stripped "
                "normally or during editing; this alone does not establish manipulation."))

        ela_summary = "Not applicable (ELA is only available for JPEG images)."
        hotspots = []
        if str(source.format).upper() in ("JPEG", "JPG"):
            ela_source = source.convert("RGB")
            ela_source.thumbnail((1024, 1024))
            encoded = io.BytesIO()
            ela_source.save(encoded, format="JPEG", quality=90)
            encoded.seek(0)
            with Image.open(encoded) as recompressed:
                diff = ImageChops.difference(ela_source, recompressed.convert("RGB"))
                mean_error = sum(ImageStat.Stat(diff).mean) / 3.0
                tile_scores = []
                tile_size = 32
                for top in range(0, diff.height, tile_size):
                    for left in range(0, diff.width, tile_size):
                        box = (left, top, min(left + tile_size, diff.width),
                               min(top + tile_size, diff.height))
                        score = sum(ImageStat.Stat(diff.crop(box)).mean) / 3.0
                        tile_scores.append((score, box))
            scores = [score for score, _ in tile_scores]
            median = statistics.median(scores) if scores else 0.0
            mad = statistics.median(abs(score - median) for score in scores) if scores else 0.0
            threshold = median + max(3.0 * mad, 4.0)
            hotspots = [
                {"x": box[0], "y": box[1], "width": box[2] - box[0],
                 "height": box[3] - box[1], "mean_error": round(score, 2)}
                for score, box in sorted(tile_scores, reverse=True)
                if score > threshold
            ][:10]
            ela_summary = (f"Mean pixel difference after JPEG quality-90 recompression: "
                           f"{mean_error:.2f}/255; {len(hotspots)} highest-contrast tiles listed.")
            if hotspots:
                findings.append(_media_finding(
                    "Compression / ELA", "Review", "Low", "Localized ELA variation",
                    ela_summary + " Coordinates use the analysis image (resized to at most "
                    "1024 px); varied texture, prior compression, and image content can produce "
                    "the same pattern."))
            else:
                findings.append(_media_finding(
                    "Compression / ELA", "Informational", "Low", "No standout ELA tiles",
                    ela_summary + " This does not rule out editing."))
        else:
            findings.append(_media_finding(
                "Compression / ELA", "Informational", "High", "JPEG ELA not run",
                ela_summary))

    if not findings:
        findings.append(_media_finding(
            "Integrity", "Informational", "Low", "No automated anomaly flagged",
            "Automated checks did not identify a specific anomaly; manual examination remains necessary."))
    return {
        "media_type": "image", "path": os.path.abspath(path), "sha256": hashes["sha256"],
        "metadata": metadata, "findings": findings, "ela_hotspots": hotspots,
        "ela_summary": ela_summary,
    }


def analyze_video_forensics(path: str) -> Dict:
    if not HAS_CV2:
        raise RuntimeError(
            "OpenCV is required for video frame analysis. Install it with: "
            "pip install opencv-python-headless")
    capture = cv2.VideoCapture(path)
    if not capture.isOpened():
        capture.release()
        raise RuntimeError("OpenCV could not open this video file.")
    reported_count = int(capture.get(cv2.CAP_PROP_FRAME_COUNT))
    fps = float(capture.get(cv2.CAP_PROP_FPS))
    width = int(capture.get(cv2.CAP_PROP_FRAME_WIDTH))
    height = int(capture.get(cv2.CAP_PROP_FRAME_HEIGHT))
    frames_read = 0
    previous_time = None
    previous_fingerprint = None
    fingerprints = {}
    timestamp_gaps = []
    nonmonotonic = []
    duplicate_frames = []
    large_transitions = []
    transition_scores = []
    frame_period_ms = 1000.0 / fps if fps > 0 else 0.0
    try:
        while True:
            ok, frame = capture.read()
            if not ok:
                break
            frames_read += 1
            timestamp_ms = float(capture.get(cv2.CAP_PROP_POS_MSEC))
            if not math.isfinite(timestamp_ms) or timestamp_ms < 0:
                timestamp_ms = (frames_read - 1) * frame_period_ms
            if previous_time is not None and frame_period_ms > 0:
                delta = timestamp_ms - previous_time
                if delta <= 0:
                    nonmonotonic.append(frames_read)
                elif delta > frame_period_ms * 1.5:
                    timestamp_gaps.append({
                        "before_frame": frames_read,
                        "gap_ms": round(delta, 2),
                        "expected_ms": round(frame_period_ms, 2),
                    })
            gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
            small = cv2.resize(gray, (16, 16), interpolation=cv2.INTER_AREA)
            fingerprint = small.tobytes()
            if fingerprint in fingerprints and len(duplicate_frames) < 100:
                duplicate_frames.append({
                    "frame": frames_read, "matches_frame": fingerprints[fingerprint],
                    "timestamp_ms": round(timestamp_ms, 2),
                })
            else:
                fingerprints[fingerprint] = frames_read
            if previous_fingerprint is not None:
                changed = sum(abs(a - b) for a, b in zip(fingerprint, previous_fingerprint)) / 256.0
                transition_scores.append((changed, frames_read))
            previous_fingerprint = fingerprint
            previous_time = timestamp_ms
    finally:
        capture.release()

    if len(transition_scores) >= 5:
        values = [score for score, _ in transition_scores]
        median = statistics.median(values)
        mad = statistics.median(abs(value - median) for value in values)
        cutoff = median + max(6.0 * mad, 18.0)
        large_transitions = [
            {"frame": frame, "change_score": round(score, 2)}
            for score, frame in transition_scores if score > cutoff
        ][:100]
    findings = []
    if reported_count > 0 and reported_count != frames_read:
        findings.append(_media_finding(
            "Frame sequence", "Review", "Moderate", "Declared and decoded frame counts differ",
            f"Container reports {reported_count} frames; decoder returned {frames_read}. "
            "Truncation, codec behavior, or a malformed index may also explain the mismatch."))
    if timestamp_gaps:
        findings.append(_media_finding(
            "Frame sequence", "Review", "Moderate", "Frame timestamp gaps detected",
            f"{len(timestamp_gaps)} gaps exceed 1.5 times the nominal frame interval; "
            f"examples: {timestamp_gaps[:5]}."))
    if nonmonotonic:
        findings.append(_media_finding(
            "Frame sequence", "Review", "Moderate", "Non-increasing frame timestamps",
            f"{len(nonmonotonic)} frames have timestamps that do not increase; "
            f"first frame numbers: {nonmonotonic[:10]}."))
    if duplicate_frames:
        findings.append(_media_finding(
            "Frame sequence", "Review", "Low", "Repeated low-resolution frame fingerprints",
            f"{len(duplicate_frames)} frames match a prior 16x16 grayscale fingerprint; "
            f"examples: {duplicate_frames[:10]}. Static scenes and normal encoding can "
            "produce duplicate frames."))
    if large_transitions:
        findings.append(_media_finding(
            "Frame sequence", "Review", "Low", "Unusually large adjacent-frame changes",
            f"{len(large_transitions)} frame transitions exceed a robust median/MAD threshold; "
            f"examples: {large_transitions[:10]}. Scene cuts and camera motion are common causes."))
    if not findings:
        findings.append(_media_finding(
            "Frame sequence", "Informational", "Low", "No sequence anomaly flagged",
            "No timestamp gaps, count mismatch, or repeated fingerprints were found by these checks."))
    return {
        "media_type": "video", "path": os.path.abspath(path),
        "metadata": {
            "Width": width, "Height": height, "Reported frames": reported_count,
            "Decoded frames": frames_read, "Frame rate (reported)": fps,
            "Duration (reported seconds)": (
                round(reported_count / fps, 3) if fps > 0 and reported_count > 0 else "Unknown"),
        },
        "findings": findings, "timestamp_gaps": timestamp_gaps,
        "nonmonotonic_frames": nonmonotonic, "duplicate_frames": duplicate_frames,
        "large_transitions": large_transitions,
        "limitations": [
            "Frame ordering and missing-frame conclusions are heuristic; no original trusted "
            "recording manifest or camera signature is available.",
            "Large visual transitions may be ordinary scene cuts or camera motion.",
        ],
    }


def analyze_audio_forensics(path: str) -> Dict:
    findings = []
    segment_seconds = 1
    rms_values = []
    silent_segments = []
    repeated_segments = []
    repeated_hashes = {}
    spikes = []
    total_frames = 0
    with wave.open(path, "rb") as audio:
        channels = audio.getnchannels()
        sample_width = audio.getsampwidth()
        sample_rate = audio.getframerate()
        compression = audio.getcomptype()
        if compression != "NONE" or sample_width not in (1, 2, 3, 4):
            raise RuntimeError("Only uncompressed 8/16/24/32-bit PCM WAV audio is supported.")
        if channels < 1 or sample_rate <= 0:
            raise RuntimeError("WAV channel count or sample rate is invalid.")
        frames_per_segment = max(sample_rate * segment_seconds, 1)
        previous_sample = None
        segment_number = 0
        while True:
            raw = audio.readframes(frames_per_segment)
            if not raw:
                break
            frames = len(raw) // (sample_width * channels)
            total_frames += frames
            scale = float(1 << (sample_width * 8 - 1))
            squared_sum = 0.0
            sample_count = 0
            max_jump = 0.0
            step = sample_width
            for offset in range(0, frames * channels * sample_width, step):
                sample_bytes = raw[offset:offset + sample_width]
                if sample_width == 1:
                    sample = sample_bytes[0] - 128
                else:
                    sample = int.from_bytes(sample_bytes, "little", signed=True)
                normalized = sample / scale
                squared_sum += normalized * normalized
                sample_count += 1
                if previous_sample is not None:
                    max_jump = max(max_jump, abs(normalized - previous_sample))
                previous_sample = normalized
            rms = math.sqrt(squared_sum / sample_count) if sample_count else 0.0
            rms_values.append(rms)
            if rms < 0.001:
                silent_segments.append(segment_number)
            if max_jump > 0.95:
                spikes.append({"segment": segment_number, "max_sample_jump": round(max_jump, 4)})
            digest = hashlib.sha256(raw).hexdigest()
            if digest in repeated_hashes and len(repeated_segments) < 100:
                repeated_segments.append({
                    "segment": segment_number, "matches_segment": repeated_hashes[digest],
                })
            else:
                repeated_hashes[digest] = segment_number
            segment_number += 1

    duration = total_frames / sample_rate
    if not total_frames:
        raise RuntimeError("The WAV file contains no audio frames.")
    if silent_segments:
        findings.append(_media_finding(
            "Audio integrity", "Review", "Low", "Near-silent audio segments",
            f"{len(silent_segments)} one-second segments have RMS below -60 dBFS; "
            f"segment indexes: {silent_segments[:20]}. Silence may be expected."))
    if spikes:
        findings.append(_media_finding(
            "Audio integrity", "Review", "Low", "Abrupt sample discontinuities",
            f"{len(spikes)} segments contain a normalized adjacent-sample jump above 0.95; "
            f"examples: {spikes[:10]}. Transients and clipping can produce similar signals."))
    if repeated_segments:
        findings.append(_media_finding(
            "Audio integrity", "Review", "Low", "Repeated one-second audio segments",
            f"{len(repeated_segments)} segments are byte-identical to earlier segments; "
            f"examples: {repeated_segments[:10]}. Repeated speech, room tone, or silence may "
            "be natural."))
    if len(rms_values) >= 4:
        center = statistics.median(rms_values)
        spread = statistics.median(abs(value - center) for value in rms_values)
        flat_segments = [
            index for index, value in enumerate(rms_values)
            if abs(value - center) <= max(spread * 0.05, 0.00001)
        ]
        if len(flat_segments) / len(rms_values) > 0.8:
            findings.append(_media_finding(
                "Audio characteristics", "Review", "Low", "Unusually uniform segment loudness",
                f"{len(flat_segments)} of {len(rms_values)} one-second segments have near-identical "
                "RMS levels. Compression, steady background audio, and recording setup can "
                "produce this pattern."))
    if not findings:
        findings.append(_media_finding(
            "Audio integrity", "Informational", "Low", "No signal anomaly flagged",
            "The tested PCM signal checks did not flag a segment; this does not prove authenticity."))
    findings.append(_media_finding(
        "Voice authenticity", "Not determined", "None",
        "AI-generated voice attribution is not available",
        "Local signal heuristics cannot reliably determine whether a voice is synthetic or cloned. "
        "Use a validated, independently evaluated voice-forensics system and human review."))
    return {
        "media_type": "audio", "path": os.path.abspath(path),
        "metadata": {
            "Encoding": "Uncompressed PCM WAV", "Channels": channels,
            "Sample rate (Hz)": sample_rate, "Sample width (bits)": sample_width * 8,
            "Frames": total_frames, "Duration (seconds)": round(duration, 3),
            "Analysis window (seconds)": segment_seconds,
        },
        "findings": findings, "silent_segments": silent_segments,
        "repeated_segments": repeated_segments, "sample_discontinuities": spikes,
        "segment_rms": [round(value, 6) for value in rms_values],
        "limitations": [
            "Only uncompressed PCM WAV is supported; compressed formats must be converted "
            "with a documented, evidence-preserving workflow before analysis.",
            "Signal anomalies are triage indicators, not proof of editing or synthetic speech.",
            "AI-generated or cloned voice attribution is not performed by this analyzer.",
        ],
    }

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 6B — ADVANCED MEDIA FORENSIC ENGINES
#   Image splicing • Metadata • JPEG recompression • ELA • CCTV frame integrity
#   Timestamp anomalies • Audio / voice tampering • Confidence scoring
# ══════════════════════════════════════════════════════════════════════════════
# All results are TRIAGE INDICATORS with confidence levels — not proof of
# manipulation. Findings must be corroborated by a qualified examiner.

SEV_ORDER = {"Critical": 4, "High": 3, "Review": 2, "Informational": 1, "Not determined": 0}
CONF_SCORE = {"High": 0.85, "Moderate": 0.6, "Low": 0.3, "None": 0.0}


def _mf(category, severity, confidence, title, evidence, region=None, time_range=None):
    """Extended finding record (superset of _media_finding)."""
    f = _media_finding(category, severity, confidence, title, evidence)
    if region: f["region"] = region
    if time_range: f["time_range"] = time_range
    return f


def forensic_risk_score(findings: List[Dict]) -> Dict:
    """Combine findings into an overall suspicion score (0-100) with a label.
    Heuristic aggregation: weighted by severity x confidence, saturating."""
    w = {"Critical": 40, "High": 22, "Review": 9, "Informational": 0, "Not determined": 0}
    total = sum(w.get(f["severity"], 0) * CONF_SCORE.get(f["confidence"], 0.3) for f in findings)
    score = int(round(100 * (1 - math.exp(-total / 45.0))))
    label = ("HIGH SUSPICION" if score >= 60 else "MODERATE SUSPICION" if score >= 30
             else "LOW SUSPICION" if score >= 10 else "NO AUTOMATED INDICATORS")
    return {"score": score, "label": label}


def _parse_exif_dt(s):
    for fmt in ("%Y:%m:%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try: return datetime.datetime.strptime(str(s).strip()[:19], fmt)
        except ValueError: continue
    return None


def _gps_to_decimal(gps: Dict):
    try:
        def conv(v):
            d, m, s = [float(x) for x in v]
            return d + m / 60.0 + s / 3600.0
        lat = conv(gps["GPSLatitude"]); lon = conv(gps["GPSLongitude"])
        if str(gps.get("GPSLatitudeRef", "N")).upper().startswith("S"): lat = -lat
        if str(gps.get("GPSLongitudeRef", "E")).upper().startswith("W"): lon = -lon
        return lat, lon
    except Exception:
        return None


# ── Image: metadata ───────────────────────────────────────────────────────────
EDITING_SOFTWARE = ("photoshop", "gimp", "lightroom", "paint.net", "pixlr", "snapseed",
                    "canva", "affinity", "corel", "picsart", "facetune", "stable diffusion",
                    "midjourney", "dall-e", "firefly", "adobe", "photoscape")

def image_metadata_forensics(path: str) -> Tuple[Dict, List[Dict]]:
    meta, findings = {}, []
    stat = os.stat(path)
    with Image.open(path) as im:
        meta.update({"Format": str(im.format), "Dimensions": f"{im.width} x {im.height}",
                     "Mode": im.mode})
        exif = im.getexif()
        info = dict(im.info or {})
        raw = {}
        gps = {}
        for tid, val in exif.items():
            name = TAGS.get(tid, str(tid))
            if name == "GPSInfo":
                try: gd = exif.get_ifd(tid)
                except Exception: gd = {}
                for gid, gv in gd.items(): gps[GPSTAGS.get(gid, str(gid))] = gv
                continue
            if isinstance(val, bytes): val = val.decode("utf-8", "replace").strip("\x00")
            if isinstance(val, (str, int, float)): raw[name] = str(val)[:300]
        try:  # Exif sub-IFD (DateTimeOriginal etc. live here)
            for tid, val in exif.get_ifd(0x8769).items():
                name = TAGS.get(tid, str(tid))
                if isinstance(val, bytes): val = val.decode("utf-8", "replace").strip("\x00")
                if isinstance(val, (str, int, float)): raw.setdefault(name, str(val)[:300])
        except Exception: pass
        # PNG tEXt/iTXt chunks and XMP carry metadata for non-EXIF files (many evidence-export tools write these)
        text_meta = {}
        try:
            for k, v in (getattr(im, "text", None) or {}).items():
                if isinstance(v, (str, int, float)): text_meta[str(k)] = str(v)[:300]
        except Exception: pass
        try:
            xmp = im.getxmp() if hasattr(im, "getxmp") else {}
            if xmp:
                meta["XMP present"] = "yes"
        except Exception: pass
        ALIAS = {"CreateDate": "DateTimeDigitized", "ModifyDate": "DateTime", "Description": "ImageDescription"}
        for k, v in text_meta.items():
            raw.setdefault(k, v)                       # keep original key (e.g. CreateDate)
            if k in ALIAS: raw.setdefault(ALIAS[k], v) # and the EXIF-style alias used by the checks below
        text_gps_ll = None
        if text_meta.get("GPSLatitude") and text_meta.get("GPSLongitude"):
            def _dec(sv):
                m = re.match(r"\s*(-?\d+(?:\.\d+)?)\s*°?\s*([NSEWnsew])?", str(sv))
                if not m: return None
                x = float(m.group(1)); ref = (m.group(2) or "").upper()
                return -x if ref in ("S", "W") else x
            la, lo = _dec(text_meta["GPSLatitude"]), _dec(text_meta["GPSLongitude"])
            if la is not None and lo is not None: text_gps_ll = (la, lo)
        meta["Metadata source"] = ("EXIF" if (exif and len(exif)) else "") + \
            (" + " if (exif and len(exif) and text_meta) else "") + ("PNG text chunks" if text_meta else "")
        if not meta["Metadata source"]: meta["Metadata source"] = "none"
        if text_meta and not (exif and len(exif)):
            findings.append(_mf("Metadata", "Informational", "High", "Metadata stored as PNG text chunks (not EXIF)",
                "Fields such as capture time, GPS, make and software are plain-text PNG chunks. Unlike camera EXIF "
                "they are not written by a capture device, can be edited with any tool, and carry no integrity protection — "
                "treat them as claims to be corroborated, not as device-recorded facts."))
        meta.update(raw)
        for k, v in gps.items(): meta[f"GPS {k}"] = str(v)

        make, model, soft = raw.get("Make", ""), raw.get("Model", ""), raw.get("Software", "")
        if make or model: meta["Device"] = f"{make} {model}".strip()

        # No EXIF
        if not raw and not gps:
            findings.append(_mf("Metadata", "Informational", "High", "No EXIF metadata present",
                "No readable EXIF. Stripped by messaging apps/social media is common; "
                "also consistent with screenshots, renders, or deliberate scrubbing."))
        # Editing software
        if soft and any(t in soft.lower() for t in EDITING_SOFTWARE):
            findings.append(_mf("Metadata", "High", "Moderate", "Editing software recorded in metadata",
                f"Software tag = {soft!r}. The file was saved/processed by image-editing software."))
        # AI-generator markers in info chunks (PNG text etc.)
        blob = " ".join(f"{k}={str(v)[:400]}" for k, v in info.items() if isinstance(v, (str, bytes))).lower()
        for tag in ("stable diffusion", "midjourney", "dall-e", "comfyui", "automatic1111",
                    "novelai", "firefly", "c2pa", "jumbf", "parameters"):
            if tag in blob:
                findings.append(_mf("AI-generated", "High", "Moderate",
                    "Generator / provenance marker in file metadata",
                    f"Marker '{tag}' found in image text/info chunks."))
                break
        # Device consistency: model string should belong to the stated manufacturer
        if make and model:
            fam = {"iphone": "apple", "ipad": "apple", "galaxy": "samsung", "sm-": "samsung", "pixel": "google",
                   "redmi": "xiaomi", "mi ": "xiaomi", "oneplus": "oneplus", "eos": "canon", "powershot": "canon",
                   "nikon": "nikon", "dsc-": "sony", "ilce": "sony", "xperia": "sony", "hero": "gopro"}
            ml, kl = model.lower(), make.lower()
            for key, brand in fam.items():
                if key in ml and brand not in kl:
                    findings.append(_mf("Device", "High", "Moderate", "Camera make and model are inconsistent",
                        f"Make={make!r} but Model={model!r} belongs to {brand.title()} — typical of hand-edited EXIF."))
                    break
        # Thumbnail vs main image mismatch is a classic edit indicator
        try:
            data = open(path, "rb").read()
            if data[:2] == b"\xff\xd8":
                n_soi = data.count(b"\xff\xd8\xff")
                if n_soi > 1:
                    # embedded thumbnail → compare aspect ratio
                    s = data.find(b"\xff\xd8\xff", 3)
                    try:
                        with Image.open(io.BytesIO(data[s:])) as th:
                            if th.height and im.height:
                                ar_t, ar_m = th.width / th.height, im.width / im.height
                                if abs(ar_t - ar_m) / ar_m > 0.04 and th.width < im.width:
                                    findings.append(_mf("Metadata", "High", "Moderate",
                                        "Embedded EXIF thumbnail does not match main image",
                                        f"Thumbnail aspect {ar_t:.3f} vs image {ar_m:.3f}. "
                                        "Crops/edits that did not regenerate the thumbnail show this."))
                    except Exception: pass
                # trailing data after EOI
                eoi = data.rfind(b"\xff\xd9")
                if eoi != -1 and len(data) - (eoi + 2) > 16 and n_soi <= 2:
                    findings.append(_mf("Metadata", "Review", "Low", "Data appended after JPEG end marker",
                        f"{len(data) - eoi - 2} trailing bytes — may be hidden payload or editor residue."))
        except Exception: pass

        # Dimension vs EXIF pixel dimensions
        try:
            ew, eh = int(raw.get("ExifImageWidth", 0)), int(raw.get("ExifImageHeight", 0))
            if ew and eh and (ew, eh) != (im.width, im.height) and (eh, ew) != (im.width, im.height):
                findings.append(_mf("Metadata", "High", "Moderate", "Pixel dimensions differ from EXIF record",
                    f"EXIF says {ew}x{eh}; actual image is {im.width}x{im.height} — resized or cropped after capture."))
        except Exception: pass

    # Timestamps
    stamps = {}
    for k in ("DateTimeOriginal", "DateTimeDigitized", "DateTime"):
        if k in raw:
            d = _parse_exif_dt(raw[k])
            if d is None:
                findings.append(_mf("Timestamp", "Review", "Low", f"Unparseable {k}", f"Value {raw[k]!r}."))
            else: stamps[k] = d
    fs_m = datetime.datetime.fromtimestamp(stat.st_mtime)
    meta["Filesystem modified"] = fs_m.isoformat(sep=" ", timespec="seconds")
    now = datetime.datetime.now()
    for k, d in stamps.items():
        if d > now + datetime.timedelta(minutes=5):
            findings.append(_mf("Timestamp", "High", "High", f"{k} is in the future",
                f"{d} is later than the current system time."))
        if d.year < 1999:
            findings.append(_mf("Timestamp", "Review", "Moderate", f"{k} implausibly old", f"{d}"))
    if "DateTimeOriginal" in stamps and "DateTime" in stamps:
        dt = (stamps["DateTime"] - stamps["DateTimeOriginal"]).total_seconds()
        if dt > 60:
            findings.append(_mf("Timestamp", "High", "Moderate",
                "File modified long after original capture (EXIF)",
                f"ModifyDate is {dt/3600:.1f} h after DateTimeOriginal — consistent with later saving, export or editing. "
                "Check the Software field and the chain of custody for an authorised export step."))
        elif dt < -60:
            findings.append(_mf("Timestamp", "High", "Moderate", "Modification time precedes capture time",
                f"DateTime is {abs(dt):.0f}s BEFORE DateTimeOriginal — logically impossible without tampering or clock error."))
    if "DateTimeOriginal" in stamps and "DateTimeDigitized" in stamps:
        dd = (stamps["DateTimeDigitized"] - stamps["DateTimeOriginal"]).total_seconds()
        if dd < -60:
            findings.append(_mf("Timestamp", "Review", "Moderate", "CreateDate precedes DateTimeOriginal",
                f"CreateDate is {abs(dd):.0f}s before DateTimeOriginal; digitisation normally occurs at or after capture."))
        elif dd > 6 * 3600:
            findings.append(_mf("Timestamp", "Review", "Low", "CreateDate long after DateTimeOriginal",
                f"CreateDate is {dd/3600:.1f} h after DateTimeOriginal."))
    if "DateTimeOriginal" in stamps:
        diff = (fs_m - stamps["DateTimeOriginal"]).total_seconds()
        if diff < -86400:
            findings.append(_mf("Timestamp", "Review", "Low", "Filesystem time precedes capture time",
                "File's modification time is earlier than the embedded capture time (clock error or copied timestamps)."))
    # Sub-second / offset consistency
    off = raw.get("OffsetTimeOriginal") or raw.get("OffsetTime")
    if off: meta["Timezone offset"] = off
    # GPS
    if gps or text_gps_ll:
        ll = _gps_to_decimal(gps) if gps else text_gps_ll
        if ll:
            lat, lon = ll
            meta["GPS decimal"] = f"{lat:.6f}, {lon:.6f}"
            meta["GPS map"] = f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}"
            if not (-90 <= lat <= 90 and -180 <= lon <= 180) or (abs(lat) < 1e-6 and abs(lon) < 1e-6):
                findings.append(_mf("GPS", "High", "Moderate", "Invalid / null-island GPS coordinates",
                    f"{lat}, {lon}"))
        if gps and "GPSDateStamp" in gps and "GPSTimeStamp" in gps and stamps.get("DateTimeOriginal"):
            try:
                h, m, s = [float(x) for x in gps["GPSTimeStamp"]]
                gd = datetime.datetime.strptime(str(gps["GPSDateStamp"]), "%Y:%m:%d") + \
                     datetime.timedelta(hours=h, minutes=m, seconds=s)
                delta = abs((gd - stamps["DateTimeOriginal"]).total_seconds())
                # allow up to ±14h timezone offset
                if delta > 14 * 3600 + 300:
                    findings.append(_mf("GPS", "High", "Moderate", "GPS time inconsistent with capture time",
                        f"GPS UTC {gd} vs DateTimeOriginal {stamps['DateTimeOriginal']} differ by {delta/3600:.1f} h "
                        "(more than any timezone offset)."))
            except Exception: pass
    return meta, findings, stamps, raw, (gps if gps else None), text_gps_ll


# ── Image: JPEG compression structure ────────────────────────────────────────
def jpeg_compression_forensics(path: str) -> Tuple[Dict, List[Dict]]:
    """Quantisation table analysis, double-JPEG detection (DCT histogram periodicity),
    and 8x8 blocking-grid misalignment mapping."""
    findings, info = [], {}
    with Image.open(path) as im:
        if str(im.format).upper() != "JPEG":
            return {"JPEG": "not a JPEG"}, [_mf("Compression", "Informational", "High",
                "JPEG recompression analysis not applicable", f"File format is {im.format}.")]
        q = getattr(im, "quantization", None) or {}
        if q:
            tbl = list(q.get(0, []))
            if tbl:
                avg = sum(tbl) / len(tbl)
                # estimate quality (libjpeg luminance scaling)
                base = [16,11,10,16,24,40,51,61,12,12,14,19,26,58,60,55,14,13,16,24,40,57,69,56,
                        14,17,22,29,51,87,80,62,18,22,37,56,68,109,103,77,24,35,55,64,81,104,113,92,
                        49,64,78,87,103,121,120,101,72,92,95,98,112,100,103,99]
                if len(tbl) == 64:
                    # PIL returns zigzag order tables; compare scale on mean
                    scale = avg / (sum(base) / 64.0)
                    est_q = int(round(100 - scale * 50)) if scale <= 1 else int(round(5000 / (scale * 100)))
                    est_q = max(1, min(100, est_q))
                    info["Estimated JPEG quality"] = est_q
                info["Quantization tables"] = len(q)
                info["Luma table mean"] = round(avg, 2)
        info["Progressive"] = bool(im.info.get("progressive") or im.info.get("progression"))
        sub = None
        try:
            from PIL import JpegImagePlugin
            sub = JpegImagePlugin.get_sampling(im)
            info["Chroma subsampling"] = {0:"4:4:4",1:"4:2:2",2:"4:2:0"}.get(sub, str(sub))
        except Exception: pass
        soft = (im.getexif().get(305) or "")
        if q and len(q) >= 1 and not soft:
            # Photoshop-style tables often have unusual libjpeg-nonstandard values
            tbl = list(q.get(0, []))
            if tbl and min(tbl) == 1 and max(tbl) <= 12 and len(tbl) == 64:
                findings.append(_mf("Compression", "Informational", "Low",
                    "Very high-quality quantization table",
                    "Near-lossless table (quality ≥ ~95) — typical of editors' 'maximum' export or "
                    "re-save of an already decoded image."))
        gray = np.asarray(im.convert("L"), dtype=np.float32) if HAS_NUMPY else None

    if not HAS_NUMPY or gray is None:
        findings.append(_mf("Compression", "Informational", "High", "Double-JPEG analysis skipped",
            "NumPy is required. Install: pip install numpy"))
        return info, findings

    h, w = gray.shape
    if h < 64 or w < 64:
        return info, findings

    # (1) Double-quantisation: periodic gaps in DCT coefficient histogram
    H8, W8 = (h // 8) * 8, (w // 8) * 8
    blocks = gray[:H8, :W8].reshape(H8 // 8, 8, W8 // 8, 8).transpose(0, 2, 1, 3).reshape(-1, 8, 8) - 128.0
    # DCT-II via matrix
    n = np.arange(8)
    Cm = np.cos((2 * n[None, :] + 1) * n[:, None] * np.pi / 16.0) * np.sqrt(2 / 8.0)
    Cm[0, :] = np.sqrt(1 / 8.0)
    dct = np.einsum("ij,bjk,lk->bil", Cm, blocks, Cm)
    periodic_hits, tested = 0, 0
    for (u, v) in [(0,1),(1,0),(1,1),(0,2),(2,0),(2,1),(1,2)]:
        coeffs = np.round(dct[:, u, v]).astype(int)
        coeffs = coeffs[(coeffs > -60) & (coeffs < 60)]
        if len(coeffs) < 500: continue
        hist = np.bincount(coeffs + 60, minlength=121).astype(float)
        hist[60] = 0  # ignore DC-ish peak
        spec = np.abs(np.fft.rfft(hist - hist.mean()))
        if len(spec) > 6:
            peak = spec[2:].max(); mean = spec[2:].mean() + 1e-9
            tested += 1
            if peak / mean > 7.0: periodic_hits += 1
    info["DCT histogram periodicity"] = f"{periodic_hits}/{tested} coefficients"
    if tested >= 3 and periodic_hits >= max(3, tested // 2):
        findings.append(_mf("Compression", "High", "Moderate", "Double JPEG compression detected",
            f"{periodic_hits} of {tested} low-frequency DCT histograms show periodic peaks characteristic "
            "of two successive quantisations — the image was decoded and re-saved at least once "
            "(editing, resaving, or social-media recompression)."))

    # (2) Blocking artefact grid: find regions whose 8x8 grid is shifted vs the dominant grid
    dx = np.abs(np.diff(gray, axis=1)); dy = np.abs(np.diff(gray, axis=0))
    col_energy = np.array([dx[:, i::8].mean() for i in range(8)])
    row_energy = np.array([dy[i::8, :].mean() for i in range(8)])
    gx, gy = int(col_energy.argmax()), int(row_energy.argmax())
    info["Dominant block grid offset"] = f"x={ (gx+1)%8 }, y={ (gy+1)%8 }"
    bs = 64
    mism = []
    for top in range(0, h - bs, bs):
        for left in range(0, w - bs, bs):
            sx = dx[top:top+bs, left:left+bs-1]; sy = dy[top:top+bs-1, left:left+bs]
            ce = np.array([sx[:, i::8].mean() for i in range(8)])
            re_ = np.array([sy[i::8, :].mean() for i in range(8)])
            lx, ly = int((ce.argmax() - (left % 8)) % 8), int((re_.argmax() - (top % 8)) % 8)
            strength = (ce.max() - ce.mean()) / (ce.mean() + 1e-6)
            if strength > 0.12 and (lx != gx % 8 or ly != gy % 8):
                mism.append({"x": left, "y": top, "width": bs, "height": bs})
    total_tiles = max(1, (h // bs) * (w // bs))
    info["Grid-misaligned tiles"] = f"{len(mism)}/{total_tiles}"
    if 0 < len(mism) <= total_tiles * 0.45 and len(mism) >= 2:
        findings.append(_mf("Splicing", "High", "Low",
            "Local JPEG block-grid misalignment",
            f"{len(mism)} of {total_tiles} 64-px tiles have an 8x8 compression grid that does not align with the "
            "dominant grid — a pasted/resized/shifted region would show this.",
            region=mism[:20]))
    return info, findings


# ── Image: ELA + noise / copy-move splicing detection ───────────────────────
def _tile_mad_outliers(scores, k=3.5, floor=0.0):
    vals = np.array([s for s, _ in scores]); med = np.median(vals)
    mad = np.median(np.abs(vals - med)) + 1e-9
    cut = med + max(k * 1.4826 * mad, floor)
    return [(s, b) for s, b in scores if s > cut], med, cut


def ela_analysis(path: str, quality=90, scale=None, heatmap_path: str = ""):
    """Full ELA with tile statistics and optional heat-map output."""
    with Image.open(path) as im:
        rgb = im.convert("RGB")
    w0, h0 = rgb.size
    rgb.thumbnail((1600, 1600))
    buf = io.BytesIO(); rgb.save(buf, "JPEG", quality=quality); buf.seek(0)
    rec = Image.open(buf).convert("RGB")
    diff = ImageChops.difference(rgb, rec)
    arr = np.asarray(diff, dtype=np.float32).mean(axis=2)
    mean_err = float(arr.mean())
    ts = 24
    rows_n, cols_n = arr.shape[0] // ts, arr.shape[1] // ts
    grid = np.zeros((rows_n, cols_n), dtype=np.float32)
    for r_ in range(rows_n):
        for c_ in range(cols_n):
            grid[r_, c_] = arr[r_*ts:(r_+1)*ts, c_*ts:(c_+1)*ts].mean()
    tiles = [(float(grid[r_, c_]), (c_*ts, r_*ts, (c_+1)*ts, (r_+1)*ts))
             for r_ in range(rows_n) for c_ in range(cols_n)]
    out, med, cut = [], 0.0, 0.0
    if tiles:
        med = float(np.median(grid)); sig = float(np.median(np.abs(grid - med))) * 1.4826 + 1e-6
        cut = med + max(1.5 * sig, 0.2 * med, 0.1)
        hot = grid > cut
        # keep only spatially coherent clusters (>=5 connected tiles): edited regions are contiguous,
        # isolated high-texture tiles are not
        seen = np.zeros_like(hot)
        for r0 in range(rows_n):
            for c0 in range(cols_n):
                if not hot[r0, c0] or seen[r0, c0]: continue
                stack, comp = [(r0, c0)], []
                seen[r0, c0] = True
                while stack:
                    r_, c_ = stack.pop(); comp.append((r_, c_))
                    for dr, dc in ((1,0),(-1,0),(0,1),(0,-1),(1,1),(-1,-1),(1,-1),(-1,1)):
                        rr, cc = r_+dr, c_+dc
                        if 0 <= rr < rows_n and 0 <= cc < cols_n and hot[rr, cc] and not seen[rr, cc]:
                            seen[rr, cc] = True; stack.append((rr, cc))
                if len(comp) >= 5:
                    out += [(float(grid[r_, c_]), (c_*ts, r_*ts, (c_+1)*ts, (r_+1)*ts)) for r_, c_ in comp]
    sx = w0 / rgb.width; sy = h0 / rgb.height
    hotspots = [{"x": int(b[0]*sx), "y": int(b[1]*sy), "width": int((b[2]-b[0])*sx),
                 "height": int((b[3]-b[1])*sy), "mean_error": round(s, 2)}
                for s, b in sorted(out, reverse=True)[:40]]
    if heatmap_path:
        mx = max(float(arr.max()), 1.0)
        norm = np.clip(arr / (np.percentile(arr, 99.5) + 1e-6), 0, 1)
        r = (255 * np.clip(norm * 2, 0, 1)).astype(np.uint8)
        g = (255 * np.clip(norm * 2 - 0.5, 0, 1) * (1 - np.clip(norm*2-1.2,0,1))).astype(np.uint8)
        b = (255 * (1 - norm)).astype(np.uint8) // 2
        hm = Image.fromarray(np.dstack([r, g, b]), "RGB")
        blended = Image.blend(rgb, hm, 0.55)
        for s, bx in out[:15]:
            from PIL import ImageDraw
            ImageDraw.Draw(blended).rectangle(bx, outline=(255, 255, 255), width=2)
        blended.save(heatmap_path)
        hm.save(heatmap_path.replace(".png", "_raw.png"))
    return {"mean_error": mean_err, "median_tile": med, "cutoff": cut,
            "hotspots": hotspots, "tiles": len(tiles),
            "outlier_fraction": len(out) / max(1, len(tiles))}


def noise_inconsistency(path: str):
    """Compare high-frequency noise residual across blocks; spliced content from another
    camera/source usually has different noise statistics."""
    with Image.open(path) as im:
        g = np.asarray(im.convert("L"), dtype=np.float32)
    if g.shape[0] < 96 or g.shape[1] < 96: return [], 0.0
    # Laplacian-like residual
    res = (g[1:-1,1:-1]*4 - g[:-2,1:-1] - g[2:,1:-1] - g[1:-1,:-2] - g[1:-1,2:])
    bs = 48; tiles = []
    for t in range(0, res.shape[0]-bs, bs):
        for l in range(0, res.shape[1]-bs, bs):
            blk = res[t:t+bs, l:l+bs]
            smooth = g[t+1:t+1+bs, l+1:l+1+bs]
            if smooth.std() < 3:      # skip flat/saturated areas
                continue
            sigma = np.median(np.abs(blk - np.median(blk))) / 0.6745   # robust noise σ
            tiles.append((float(sigma), (l, t, l+bs, t+bs)))
    if len(tiles) < 12: return [], 0.0
    vals = np.array([s for s,_ in tiles]); med = np.median(vals)
    mad = np.median(np.abs(vals-med)) + 1e-6
    out = [{"x": b[0], "y": b[1], "width": bs, "height": bs, "noise_sigma": round(s,2)}
           for s,b in tiles if abs(s-med) > 4.0*1.4826*mad and abs(s-med) > 0.35*med]
    return out, len(out)/len(tiles)


def copy_move_detection(path: str):
    """Block-matching copy-move (clone) detection: coarse block features, random-projection
    sorting to find near neighbours, then shift-vector voting (a real clone yields many
    block pairs sharing one displacement)."""
    with Image.open(path) as im:
        im = im.convert("L"); scale = 1.0
        if max(im.size) > 800:
            scale = 800.0 / max(im.size); im = im.resize((int(im.width*scale), int(im.height*scale)))
        g = np.asarray(im, dtype=np.float32)
    h, w = g.shape
    if h < 64 or w < 64: return []
    B, step = 16, 4
    feats, pos = [], []
    for t in range(0, h - B, step):
        for l in range(0, w - B, step):
            blk = g[t:t+B, l:l+B]
            if blk.std() < 3.5: continue                     # flat areas match trivially
            f = blk.reshape(8, 2, 8, 2).mean(axis=(1, 3)).flatten()
            f = f - f.mean(); nrm = np.linalg.norm(f)
            if nrm < 3.0: continue
            feats.append(f / nrm); pos.append((l, t))
    if len(feats) < 50: return []
    feats = np.array(feats, dtype=np.float32); pos = np.array(pos)
    votes = {}

    def _add(a, b):
        dx, dy = pos[b] - pos[a]
        if abs(dx) + abs(dy) < 40: return
        if dx < 0 or (dx == 0 and dy < 0): dx, dy, a, b = -dx, -dy, b, a
        votes.setdefault((int(dx) // 3, int(dy) // 3), set()).add((tuple(pos[a]), tuple(pos[b])))

    pairs_idx = None
    try:                                                   # fast exact path when SciPy is present
        from scipy.spatial import cKDTree
        u, sv, vt = np.linalg.svd(feats - feats.mean(axis=0), full_matrices=False)
        low = (feats - feats.mean(axis=0)) @ vt[:10].T     # 10-D PCA keeps most variance
        tree = cKDTree(low)
        pairs_idx = tree.query_pairs(r=0.14, output_type="ndarray")
        if len(pairs_idx) > 400000: pairs_idx = pairs_idx[:400000]
        if len(pairs_idx):
            d = np.linalg.norm(feats[pairs_idx[:, 0]] - feats[pairs_idx[:, 1]], axis=1)
            pairs_idx = pairs_idx[d < 0.22]
        for a_, b_ in pairs_idx: _add(int(a_), int(b_))
    except ImportError:
        rng = np.random.default_rng(7)
        K = 60
        for _ in range(8):                                # many projections + wide window
            proj = feats @ rng.normal(size=feats.shape[1]).astype(np.float32)
            order = np.argsort(proj)
            for off in range(1, K + 1):
                a_idx, b_idx = order[:-off], order[off:]
                dist = np.linalg.norm(feats[a_idx] - feats[b_idx], axis=1)
                for k in np.where(dist < 0.22)[0]: _add(int(a_idx[k]), int(b_idx[k]))
    out = []
    img_area = float(h * w)
    for (dx, dy), pairs in sorted(votes.items(), key=lambda kv: -len(kv[1])):
        if len(pairs) < 20: break
        P = list(pairs)
        xs = [p[0][0] for p in P]; ys = [p[0][1] for p in P]
        xs2 = [p[1][0] for p in P]; ys2 = [p[1][1] for p in P]
        bw, bh = max(xs) - min(xs) + B, max(ys) - min(ys) + B
        fill = len(P) * step * step / float(bw * bh)
        # A real clone is a compact, densely matched patch. Matches scattered across the whole frame
        # (repeating edges, textures) are rejected.
        if bw * bh > 0.30 * img_area or fill < 0.25: continue
        if min(bw, bh) < 40: continue                      # thin strips = flat edges, not a clone
        if math.hypot(dx * 3, dy * 3) < 0.8 * max(bw, bh): continue   # overlap => periodic texture, not a copy
        inv = 1.0 / scale
        box = lambda x0, y0, x1, y1: [int(x0*inv), int(y0*inv), int((x1+B)*inv), int((y1+B)*inv)]
        out.append({"matches": len(P), "shift_px": (int(dx*3*inv), int(dy*3*inv)),
                    "source": box(min(xs), min(ys), max(xs), max(ys)),
                    "copy": box(min(xs2), min(ys2), max(xs2), max(ys2))})
        if len(out) >= 3: break
    return out


STD_META_FIELDS = ["File Name", "File Type", "Image Width", "Image Height", "Date Time Original", "CreateDate",
                   "ModifyDate", "GPSLatitude", "GPSLongitude", "Make", "Model", "Software", "Description",
                   "Artist", "Copyright"]


def standard_metadata_record(path, meta, raw, exif_gps=None, text_gps=None) -> Dict:
    """Normalised 15-field evidence metadata record (File Name … Copyright) used for tabular output."""
    def fmt_ll(v, pos, neg):
        return f"{abs(v):.4f} {pos if v >= 0 else neg}"
    lat = lon = ""
    ll = _gps_to_decimal(exif_gps) if exif_gps else text_gps
    if ll: lat, lon = fmt_ll(ll[0], "N", "S"), fmt_ll(ll[1], "E", "W")
    w, h = (str(meta.get("Dimensions", "")).replace(" ", "").split("x") + ["", ""])[:2]
    g = lambda *keys: next((raw[k] for k in keys if raw.get(k)), "")
    return {"File Name": os.path.basename(path), "File Type": str(meta.get("Format", "")),
            "Image Width": w, "Image Height": h,
            "Date Time Original": g("DateTimeOriginal"), "CreateDate": g("CreateDate", "DateTimeDigitized"),
            "ModifyDate": g("ModifyDate", "DateTime"), "GPSLatitude": lat, "GPSLongitude": lon,
            "Make": g("Make"), "Model": g("Model"), "Software": g("Software"),
            "Description": g("Description", "ImageDescription"), "Artist": g("Artist"), "Copyright": g("Copyright")}


def standard_metadata_csv(results: List[Dict], path: str):
    import csv
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        wr = csv.DictWriter(f, fieldnames=STD_META_FIELDS); wr.writeheader()
        for r in results:
            if r.get("standard_metadata"): wr.writerow(r["standard_metadata"])


def analyze_image_advanced(path: str, out_dir: str = "") -> Dict:
    """Complete image analysis: metadata, device, GPS, timestamps, JPEG structure,
    double compression, ELA heat-map, noise inconsistency, copy-move / splicing."""
    if not HAS_PIL: raise RuntimeError("Pillow required: pip install Pillow")
    hashes = compute_hashes(path)
    if hashes.get("error"): raise RuntimeError(hashes["error"])
    out_dir = out_dir or os.path.join(os.path.expanduser("~"), "CyberDrishti_Output")
    os.makedirs(out_dir, exist_ok=True)
    base = os.path.splitext(os.path.basename(path))[0]
    stamp = datetime.datetime.now().strftime("%H%M%S")

    meta, findings, stamps, raw_meta, exif_gps, text_gps = image_metadata_forensics(path)
    meta["File name"] = os.path.basename(path); meta["File size"] = fmt_size(os.path.getsize(path))
    jinfo, jf = jpeg_compression_forensics(path)
    findings += jf
    res = {"media_type": "image", "path": os.path.abspath(path), "sha256": hashes["sha256"],
           "md5": hashes["md5"], "sha1": hashes["sha1"], "metadata": meta,
           "compression": jinfo, "timestamps": {k: str(v) for k, v in stamps.items()},
           "ela": {}, "heatmap": "", "copy_move": [], "noise_regions": []}

    if HAS_NUMPY:
        try:
            if str(meta.get("Format")).upper() in ("JPEG", "JPG", "PNG", "WEBP", "BMP", "TIFF"):
                hp = os.path.join(out_dir, f"ELA_{base}_{stamp}.png")
                ela = ela_analysis(path, 90, heatmap_path=hp)
                res["ela"] = ela; res["heatmap"] = hp
                if str(meta.get("Format")).upper() != "JPEG" and ela["hotspots"]:
                    findings.append(_mf("Error Level Analysis", "Informational", "Low",
                        "ELA shown for reference only (lossless file)",
                        f"{len(ela['hotspots'])} high-error tiles, but ELA relies on JPEG compression history; in a PNG it "
                        "mainly reflects texture and edges. Not used as evidence of editing."))
                elif ela["hotspots"] and 0 < ela["outlier_fraction"] < 0.35:
                    sev = "Review"
                    findings.append(_mf("Error Level Analysis", sev, "Low",
                        "Localised ELA anomaly (possible edited region)",
                        f"Mean error {ela['mean_error']:.2f}; {len(ela['hotspots'])} tiles exceed robust threshold "
                        f"({ela['outlier_fraction']*100:.1f}% of image). Regions saved at a different quality than "
                        "the rest re-compress differently. Textured edges can cause similar results.",
                        region=ela["hotspots"][:10]))
                else:
                    findings.append(_mf("Error Level Analysis", "Informational", "Low",
                        "No localised ELA anomaly",
                        f"Mean error {ela['mean_error']:.2f}. Does not rule out editing (e.g. whole-image resave)."))
        except Exception as e:
            findings.append(_mf("Error Level Analysis", "Informational", "High", "ELA failed", str(e)))
        try:
            noise, frac = noise_inconsistency(path); res["noise_regions"] = noise
            if noise and frac < 0.3:
                findings.append(_mf("Splicing", "Review", "Low", "Noise-level inconsistency between regions",
                    f"{len(noise)} blocks ({frac*100:.1f}%) have noise statistics far from the image median — "
                    "content from a different source/camera commonly differs in noise.", region=noise[:10]))
        except Exception as e: logger.debug("noise: %s", e)
        try:
            cm = copy_move_detection(path); res["copy_move"] = cm
            if cm:
                top = cm[0]
                single = len(cm) == 1 and top["matches"] >= 100     # one consistent shift = clone-like
                findings.append(_mf("Splicing", "High" if single else "Review", "Moderate" if single else "Low",
                    "Copy-move (cloned region) pattern detected" if single else
                    "Repeated image content (possible clone or repetitive texture)",
                    f"{top['matches']} matching 16x16 blocks share a constant offset {top['shift_px']} px, "
                    "indicating a region duplicated inside the same image. "
                    + ("" if single else f"{len(cm)} different offsets were found, which is more typical of repeating "
                       "natural/man-made texture than a single clone. ") +
                    "Repetitive textures (grass, bricks, fences) can false-positive.",
                    region=cm))
        except Exception as e: logger.debug("copy-move: %s", e)
    else:
        findings.append(_mf("Error Level Analysis", "Informational", "High", "Advanced pixel analysis unavailable",
            "Install NumPy: pip install numpy"))

    if not findings:
        findings.append(_mf("Integrity", "Informational", "Low", "No automated anomaly flagged",
            "Manual examination remains necessary."))
    res["standard_metadata"] = standard_metadata_record(path, meta, raw_meta, exif_gps, text_gps)
    res["findings"] = findings
    res["risk"] = forensic_risk_score(findings)
    res["limitations"] = [
        "ELA, double-JPEG and noise checks are heuristics; recompression by messengers / social media "
        "produces many of the same signals.",
        "A clean result does not prove authenticity; a flagged result does not prove manipulation.",
        "Conclusions require corroboration by a qualified forensic examiner."]
    return res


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


# ── Video analyser v2: compression history, audio-track corroboration, unified event timeline ──
def _blockiness(g):
    """Ratio of luminance steps across 8-px column boundaries to steps elsewhere (>1 = visible block grid)."""
    d = np.abs(np.diff(g.astype(np.float32), axis=1)); idx = np.arange(d.shape[1])
    return float(d[:, idx % 8 == 7].mean() / (d[:, idx % 8 != 7].mean() + 1e-6))


def compression_history_segments(series):
    """series: [(t_s, blockiness, laplacian_variance)]. Finds contiguous stretches that are blockier AND softer than
    the rest with abrupt entry/exit — the signature of footage that went through heavier compression before the
    final export (spliced-in material). Conservative: needs both cues and >= 3 samples."""
    if len(series) < 12: return []
    t = np.array([s[0] for s in series]); b = np.array([s[1] for s in series]); ll = np.log(np.array([s[2] for s in series]) + 1.0)
    bm, lm = float(np.median(b)), float(np.median(ll))
    flag = (b > bm + 0.07) & (ll < lm - 0.35)
    segs, i = [], 0
    while i < len(flag):
        if flag[i]:
            j = i
            while j + 1 < len(flag) and flag[j + 1]: j += 1
            n = j - i + 1
            if 3 <= n <= 0.6 * len(flag):
                # abrupt edges: neighbouring samples must be clearly different from the stretch
                ok_in = i == 0 or abs(ll[i] - ll[i - 1]) > 0.25
                ok_out = j == len(flag) - 1 or abs(ll[j] - ll[j + 1]) > 0.25
                if ok_in and ok_out:
                    segs.append({"start": round(float(t[i]), 1), "end": round(float(t[j]), 1),
                                 "blockiness": round(float(b[i:j+1].mean()), 3), "baseline_blockiness": round(bm, 3),
                                 "sharpness_ratio": round(float(np.exp(ll[i:j+1].mean() - lm)), 2)})
            i = j + 1
        else: i += 1
    return segs


def video_audio_track(path: str, probe: Dict = None):
    """Decode the soundtrack and report: present?, silent?, and abrupt breaks (times) for A/V corroboration."""
    probe = probe if probe is not None else _ffprobe(path)
    streams = [s for s in (probe.get("streams", []) if probe else []) if s.get("codec_type") == "audio"]
    ff = find_ffmpeg()
    if not probe or ff is None:
        _skip("Soundtrack check (silent / cut points / A-V corroboration): ffmpeg not found — run `pip install imageio-ffmpeg`")
        return {"has_audio": None, "decoded": False}
    if not streams: return {"has_audio": False}
    tmp = os.path.join(tempfile.gettempdir(), f"cd_vaud_{uuid.uuid4().hex}.wav")
    try:
        r = subprocess.run([ff, "-y", "-v", "error", "-i", path, "-vn", "-ac", "1", "-ar", "16000", "-c:a", "pcm_s16le", tmp],
                           capture_output=True, timeout=300)
        if r.returncode != 0 or not os.path.exists(tmp): return {"has_audio": True, "decoded": False}
        with wave.open(tmp, "rb") as wf:
            sr = wf.getframerate(); raw = wf.readframes(wf.getnframes())
    except Exception: return {"has_audio": True, "decoded": False}
    finally:
        try: os.remove(tmp)
        except OSError: pass
    x = np.frombuffer(raw, np.int16).astype(np.float32) / 32768.0
    if len(x) < sr: return {"has_audio": True, "decoded": True, "duration": len(x) / sr, "silent": True, "breaks": []}
    rms = float(np.sqrt((x ** 2).mean()))
    out = {"has_audio": True, "decoded": True, "duration": round(len(x) / sr, 2), "rms": rms, "silent": rms < 1e-4, "breaks": []}
    if out["silent"]: return out
    fl = int(sr * 0.05); nfr = len(x) // fl
    db = 20 * np.log10(np.sqrt((x[:nfr * fl].reshape(nfr, fl) ** 2).mean(axis=1)) + 1e-7)
    for i in range(2, nfr - 2):
        if abs(db[i] - db[i - 1]) > 30 and abs(db[i + 1] - db[i]) < 15 and max(db[i], db[i - 1]) > -50:   # step, not a spike
            out["breaks"].append(round(i * 0.05, 2))
    z = np.abs(x) < 1.5e-4; zc = np.diff(np.concatenate([[0], z.astype(np.int8), [0]]))
    for s_, e_ in zip(np.where(zc == 1)[0], np.where(zc == -1)[0]):
        if 0.04 <= (e_ - s_) / sr < 3.0 and s_ > sr and e_ < len(x) - sr: out["breaks"].append(round(s_ / sr, 2))
    # spectral stationarity breaks: the sound's character changes abruptly (different source / room / tone)
    try:
        w = int(sr * 0.25); step = int(sr * 0.05)
        def lspec(seg):
            m = np.abs(np.fft.rfft(seg * np.hanning(len(seg)), 1024))[:512]
            return np.log(np.array([b.mean() for b in np.array_split(m, 48)]) + 1e-5)
        pos = list(range(w, len(x) - w, step)); dist = []
        for p in pos: dist.append(float(np.sqrt(((lspec(x[p - w:p]) - lspec(x[p:p + w])) ** 2).mean())))
        dist = np.array(dist)
        if len(dist) > 20:
            med = float(np.median(dist)); mad = float(np.median(np.abs(dist - med))) * 1.4826 + 1e-6
            for i in range(1, len(dist) - 1):
                if dist[i] > med + 10 * mad and dist[i] > 0.5 and dist[i] >= dist[i - 1] and dist[i] >= dist[i + 1]:
                    out["breaks"].append(round(pos[i] / sr, 2))
    except Exception as e: logger.debug("spectral breaks: %s", e)
    out["breaks"] = sorted(set(out["breaks"]))
    return out


def corroborate_video_events(events, aud):
    """Compare video-side events with audio breaks (±0.6 s). Returns findings."""
    out = []
    if not aud or not aud.get("has_audio"): return out
    if not aud.get("decoded", True): return out
    if aud.get("silent"):
        out.append(_mf("Audio track", "Review", "Moderate", "Audio track is present but completely silent",
            "The soundtrack decodes to digital silence for the whole clip (no microphone noise at all). Audio was muted, "
            "blanked or stripped before export; it also means audio cannot be used to corroborate any video edit."))
        return out
    br = aud.get("breaks", [])
    for ev in events:
        near = [b for b in br if abs(b - ev["t"]) <= 0.6]
        if near and ev["severity"] != "Informational":
            dense = len(br) > 6          # speech/music produce many spectral changes → weaker coincidence
            out.append(_mf("Corroboration", "High" if not dense else "Review", "High" if not dense else "Low",
                f"Audio and video break together at {ev['t']:.1f}s",
                f"Video event '{ev['type']}' at {ev['t']:.1f}s coincides with an abrupt audio discontinuity at {near[0]:.2f}s. "
                "Independent evidence streams agreeing on the same instant strongly supports a cut or splice there.",
                time_range=[(round(ev["t"] - 0.3, 2), round(ev["t"] + 0.3, 2))]))
        elif ev["type"] == "burned-in clock jump" and not near:
            out.append(_mf("Corroboration", "Review", "Low", f"Clock jumps at {ev['t']:.1f}s but the audio is continuous there",
                "No audio discontinuity at the clock jump: either the soundtrack was edited seamlessly, the jump is a DVR "
                "clock/recording artefact, or video-only footage was removed."))
    return out


def analyze_video_advanced(path: str, progress=None, max_frames: int = 60000, ocr_timestamps: bool = True) -> Dict:
    """CCTV integrity: missing / duplicated / inserted / reordered frames, PTS anomalies,
    scene-cut statistics, re-encoding signals and burned-in timestamp continuity."""
    if not HAS_CV2: raise RuntimeError("OpenCV required: pip install opencv-python-headless")
    if not HAS_NUMPY: raise RuntimeError("NumPy required: pip install numpy")
    hashes = compute_hashes(path)
    cap = cv2.VideoCapture(path)
    if not cap.isOpened(): raise RuntimeError("OpenCV could not open this video.")
    declared = int(cap.get(cv2.CAP_PROP_FRAME_COUNT)); fps = float(cap.get(cv2.CAP_PROP_FPS) or 0)
    W = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH)); H = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
    period = 1000.0 / fps if fps > 0 else 0.0

    pts, small_frames, ids = [], [], []
    hist_prev = None; hist_dist = []; frame_diff = []
    prev_small = None; ocr_samples = []
    samp_every = max(1, int(round(fps))) if fps else 25
    ocr_every = max(samp_every, int(declared // 150)) if declared > 0 else samp_every
    overlay = _OverlayReader() if ocr_timestamps else None
    if overlay is not None and not overlay.ok:
        _skip("Burned-in CCTV clock check: no OCR engine — run `pip install rapidocr-onnxruntime` (or install Tesseract + pytesseract)")
    elif overlay is not None and overlay.backend == "RapidOCR" and declared > 0:
        ocr_every = max(ocr_every, int(declared // 45))        # RapidOCR is slower per read: sample ~45 times
    app_frames, fp_t, fp_v, comp_hist = [], [], [], []
    n = 0
    try:
        while n < max_frames:
            ok, fr = cap.read()
            if not ok: break
            n += 1
            t = float(cap.get(cv2.CAP_PROP_POS_MSEC))
            if not math.isfinite(t) or t < 0 or (n > 1 and t == 0): t = (n - 1) * period
            pts.append(t)
            g = cv2.cvtColor(fr, cv2.COLOR_BGR2GRAY)
            sm = cv2.resize(g, (32, 32), interpolation=cv2.INTER_AREA).astype(np.float32)
            small_frames.append(sm)
            if prev_small is not None:
                frame_diff.append(float(np.abs(sm - prev_small).mean()))
            prev_small = sm
            hs = cv2.calcHist([g], [0], None, [32], [0, 256]).flatten(); hs /= (hs.sum() + 1e-9)
            if hist_prev is not None: hist_dist.append(float(0.5 * np.abs(hs - hist_prev).sum()))
            hist_prev = hs
            if overlay is not None and overlay.ok and n % ocr_every == 1:
                ts_ = overlay.read(fr)
                if ts_: ocr_samples.append((n, pts[-1], ts_))
            if n % samp_every == 1:
                app_frames.append(cv2.resize(fr, (160, 90), interpolation=cv2.INTER_AREA))
                fp_t.append(pts[-1] / 1000.0)
                fp_v.append(cv2.resize(g, (24, 24), interpolation=cv2.INTER_AREA).astype(np.float32).flatten())
                comp_hist.append((pts[-1] / 1000.0, _blockiness(g), float(cv2.Laplacian(g, cv2.CV_32F).var())))
            if progress and declared and n % 200 == 0:
                progress(int(n * 90 / max(declared, 1)), f"Frame {n}/{declared}")
    finally:
        cap.release()
    if n < 3: raise RuntimeError("Too few frames decoded for analysis.")
    ocr_samples = _repair_overlay_dates(ocr_samples)

    findings = []
    # 1) count mismatch
    if declared > 0 and abs(declared - n) > max(2, 0.002 * declared):
        findings.append(_mf("Frame integrity", "High" if abs(declared-n) > 0.02*declared else "Review",
            "Moderate", "Declared frame count ≠ decoded frames",
            f"Container header declares {declared}; {n} decoded ({declared-n:+d}). Truncation or removed/"
            "inserted frames can leave this mismatch; damaged indexes can too."))

    # 2) PTS analysis: gaps (missing frames), non-monotonic (reordering), jitter
    gaps, nonmono = [], []
    if period > 0:
        for i in range(1, n):
            d = pts[i] - pts[i-1]
            if d <= 0: nonmono.append(i + 1)
            elif d > period * 1.6:
                gaps.append({"before_frame": i + 1, "gap_ms": round(d, 1),
                             "estimated_missing_frames": max(1, int(round(d / period)) - 1),
                             "at_time_s": round(pts[i] / 1000.0, 2)})
    vfr = len(gaps) > max(10, 0.08 * n)
    if gaps and vfr:
        findings.append(_mf("Frame integrity", "Informational", "High",
            "Irregular frame timing (variable frame rate)",
            f"{len(gaps)} of {n} frame intervals are longer than the nominal {fps:.1f} fps period, in a regular pattern. "
            "This is how phones, screen recorders and messaging apps store variable-frame-rate video; it is not "
            "evidence of removed frames. Individual gaps were therefore not counted as missing footage."))
        gaps = []
    if gaps:
        miss = sum(g["estimated_missing_frames"] for g in gaps)
        findings.append(_mf("Frame integrity", "High", "High" if len(gaps) < 50 else "Moderate",
            "Missing frames / time gaps in timeline",
            f"{len(gaps)} timestamp gaps → ≈{miss} missing frames. First: "
            f"{gaps[:3]}. Variable-frame-rate cameras and dropped network packets also cause gaps.",
            time_range=[(g['at_time_s'], g['at_time_s']) for g in gaps[:30]]))
    if nonmono:
        findings.append(_mf("Frame integrity", "High", "Moderate", "Reordered / non-increasing timestamps",
            f"{len(nonmono)} frames have timestamps that do not increase (first at frames {nonmono[:10]}). "
            "Frame reordering or splicing of segments from other recordings."))

    # 3) Duplicate frames (exact / near-exact): consecutive freeze vs. replay of earlier frame
    arr = np.stack(small_frames)                         # (n,32,32)
    flat = arr.reshape(n, -1)
    fd = np.array(frame_diff) if frame_diff else np.zeros(1)
    consecutive_dups = [i + 2 for i, v in enumerate(frame_diff) if v < 0.02]
    # Static camera scenes can legitimately have tiny diffs → only flag when diff is exactly ~0
    # while surrounding frames show noise (sensor noise makes real consecutive frames differ)
    noise_floor = float(np.median(fd))
    dup_runs = []
    regular_cadence = False
    if len(consecutive_dups) >= max(8, 0.05 * n):
        sp = np.diff(consecutive_dups)
        if len(sp) > 4:
            mode_sp = int(np.bincount(np.clip(sp, 0, 40)).argmax())
            if mode_sp >= 2 and float(np.mean(np.abs(sp - mode_sp) <= 1)) >= 0.7:
                regular_cadence = True
                frac = len(consecutive_dups) / float(n)
                findings.append(_mf("Frame integrity", "Informational", "High",
                    "Regular repeated-frame cadence (frame-rate conversion)",
                    f"{len(consecutive_dups)} frames ({frac*100:.0f}%) repeat their predecessor about every {mode_sp} frames. "
                    f"This regular pattern means a ≈{fps*(1-frac):.0f} fps source was up-converted to {fps:.0f} fps — a "
                    "re-encoding trace, not hidden or removed footage."))
    if (not regular_cadence) and noise_floor > 0.15 and consecutive_dups:
        run = [consecutive_dups[0]]
        for f in consecutive_dups[1:]:
            if f == run[-1] + 1: run.append(f)
            else:
                dup_runs.append(run); run = [f]
        dup_runs.append(run)
        total = len(consecutive_dups)
        findings.append(_mf("Frame integrity", "High" if total > 3 else "Review", "Moderate",
            "Duplicated (frozen / repeated) frames",
            f"{total} frames are pixel-identical to their predecessor while typical inter-frame noise is "
            f"{noise_floor:.2f}. Longest run {max(len(r) for r in dup_runs)} frames. Frame duplication is used to "
            "hide removed content or loop footage.",
            time_range=[(round(pts[r[0]-1]/1000,2), round(pts[r[-1]-1]/1000,2)) for r in dup_runs[:30]]))
    # Non-adjacent duplicates (looped / copy-pasted segments)
    quantA = np.round(flat / 6.0).astype(np.int16)
    quantB = np.round((flat + 3.0) / 6.0).astype(np.int16)      # shifted grid → tolerant to rounding edges
    seen = {}; replays = []
    for i in range(n):
        if flat[i].std() < 2.0: continue                         # skip black / blank frames
        kA = hashlib.md5(quantA[i].tobytes()).digest(); kB = b"B" + hashlib.md5(quantB[i].tobytes()).digest()
        hit = seen.get(kA) if seen.get(kA) is not None else seen.get(kB)
        if hit is not None and i - hit > 3:
            replays.append({"frame": i + 1, "matches_frame": hit + 1})
        else:
            seen[kA] = i; seen[kB] = i
    if len(replays) >= 3:
        # check whether they come in contiguous blocks (a replayed segment)
        runs = 0
        for a, b in zip(replays, replays[1:]):
            if b["frame"] - a["frame"] == 1 and b["matches_frame"] - a["matches_frame"] == 1: runs += 1
        findings.append(_mf("Frame integrity", "High" if runs >= 3 else "Review", "Moderate" if runs >= 3 else "Low",
            "Repeated non-adjacent frames (possible looped / replayed footage)",
            f"{len(replays)} frames match earlier non-adjacent frames; {runs} sequential matching pairs. "
            f"First: {replays[:5]}. Static scenes can match without tampering.",
            time_range=[(round(pts[r['frame']-1]/1000,2),)*2 for r in replays[:20]]))

    # 4) Inserted frames / splices / removed footage
    inserted, cut_list, jump_list = [], [], []
    inserted_pairs = []
    if len(frame_diff) >= 20:
        nd = fd > 0.05                                  # ignore repeated frames when learning "normal" motion
        fd_ref = fd[nd] if nd.sum() >= 20 else fd
        med = float(np.median(fd_ref)); mad = float(np.median(np.abs(fd_ref - med))) * 1.4826 + 1e-6
        hd = np.array(hist_dist) if hist_dist else np.zeros_like(fd)
        hd_ref = hd[nd[:len(hd)]] if (len(hd) == len(nd) and nd.sum() >= 20) else hd
        hmed = float(np.median(hd_ref)); hmad = float(np.median(np.abs(hd_ref - hmed))) * 1.4826 + 1e-6
        for i in range(len(fd)):
            fno = i + 2                                   # frame number whose predecessor differs
            z = (fd[i] - med) / mad
            if fd[i] > max(8.0, 6 * med) and z > 10 and hd[min(i, len(hd)-1)] > hmed + 8 * hmad:
                cut_list.append(fno)                      # hard content change (scene-cut-like)
            elif z > 12 and fd[i] > 2.5 * med and fd[i] > 0.9:
                jump_list.append(fno)                     # softer abrupt jump (motion discontinuity)
        # (a) inserted segment: a hard cut IN followed shortly by a cut OUT that returns to the earlier scene
        used = set()
        for ai, a_ in enumerate(cut_list):
            for b_ in cut_list[ai + 1:]:
                if b_ - a_ > 120: break
                before = small_frames[a_ - 2]; after = small_frames[b_ - 1]
                d_ret = float(np.abs(before - after).mean())
                if d_ret < 0.4 * fd[a_ - 2]:
                    inserted.append((a_, b_ - 1)); used.update((a_, b_)); break
        for (a_, b_) in inserted[:20]:
            findings.append(_mf("Frame integrity", "High", "Moderate", "Inserted / foreign segment suspected",
                f"Frames {a_}–{b_} ({b_ - a_ + 1} frame(s), t={pts[a_-1]/1000:.2f}–{pts[b_-1]/1000:.2f}s) differ sharply from "
                f"surrounding footage, and the scene returns to its prior state after frame {b_}. Typical of a spliced-in clip.",
                time_range=[(round(pts[a_-1]/1000, 2), round(pts[b_-1]/1000, 2))]))
        cuts = [f for f in cut_list if f not in used]
        if cuts:
            findings.append(_mf("Frame integrity", "Review", "Low",
                "Abrupt scene discontinuities (possible splice points)",
                f"{len(cuts)} hard transitions at frames {cuts[:15]}. Continuous CCTV rarely has hard cuts; "
                "lighting flicker, PTZ moves and camera switching can also cause them.",
                time_range=[(round(pts[f-1]/1000, 2),)*2 for f in cuts[:20]]))
        jumps = [f for f in jump_list if f not in used]
        if jumps:
            findings.append(_mf("Frame integrity", "Review", "Low" if len(jumps) > 3 else "Moderate",
                "Abrupt motion / content jumps (possible removed or reordered footage)",
                f"{len(jumps)} transitions at frames {jumps[:15]} change far more than the normal frame-to-frame "
                f"variation (typical {med:.2f}). Footage removed or re-ordered at these points produces such jumps; "
                "so do fast-moving objects, lights switching, or auto-exposure changes.",
                time_range=[(round(pts[f-1]/1000, 2),)*2 for f in jumps[:20]]))
        inserted_pairs = list(inserted)
        inserted = [f for ab in inserted for f in range(ab[0], ab[1] + 1)] + jumps
    # 5) Periodic GOP/encoding irregularity — recompression signal
    gop_period = None
    if len(frame_diff) >= 60:
        d = fd - fd.mean()
        spec = np.abs(np.fft.rfft(d))
        if len(spec) > 4:
            k = int(spec[2:].argmax()) + 2
            if spec[k] > 6 * (spec[2:].mean() + 1e-9):
                gop_period = round(len(d) / k, 1)
    # Check whether GOP periodicity is broken midway (spliced re-encode)
    gop_break = None
    if gop_period and gop_period > 3 and len(fd) > 4 * gop_period:
        half = len(fd) // 2
        def dom(x):
            xx = x - x.mean(); s = np.abs(np.fft.rfft(xx)); kk = int(s[2:].argmax()) + 2
            return len(xx) / kk
        p1, p2 = dom(fd[:half]), dom(fd[half:])
        if abs(p1 - p2) / max(p1, p2) > 0.25:
            gop_break = (round(p1, 1), round(p2, 1))
            findings.append(_mf("Frame integrity", "Review", "Low", "Encoding (GOP) cadence changes mid-video",
                f"Dominant keyframe cadence is ~{p1:.1f} frames in the first half and ~{p2:.1f} in the second — "
                "segments from different encoders are sometimes joined this way."))

    # 6) Timestamp: container vs OCR burned-in overlay, drift
    probe = _ffprobe(path)
    container_ct = None; encoder = ""
    if probe:
        tags = (probe.get("format") or {}).get("tags") or {}
        container_ct = tags.get("creation_time"); encoder = tags.get("encoder", "") or tags.get("handler_name", "")
        for s in probe.get("streams", []):
            encoder = encoder or (s.get("tags") or {}).get("encoder", "")
    st = os.stat(path)
    ts_info = timestamp_anomaly_video(pts, fps, container_ct, ocr_samples, st, n, hashes)
    findings += ts_info["findings"]
    findings += _appearance_findings(_video_appearance(app_frames, W, H))
    vmeta = {}
    try:
        vs = [x for x in probe.get("streams", []) if x.get("codec_type") == "video"]
        au = [x for x in probe.get("streams", []) if x.get("codec_type") == "audio"]
        if vs: vmeta["Video codec"] = f"{vs[0].get('codec_name')} {vs[0].get('profile', '')}".strip()
        if au: vmeta["Audio codec"] = au[0].get("codec_name", "")
        else: vmeta["Audio codec"] = "none"
        ftags = (probe.get("format") or {}).get("tags") or {}
        vmeta["Container brand"] = ftags.get("major_brand", "n/a")
        if vs and au:
            vd = float(vs[0].get("duration") or 0); ad = float(au[0].get("duration") or 0)
            if vd and ad:
                vmeta["Video / audio track length (s)"] = f"{vd:.2f} / {ad:.2f}"
                if abs(vd - ad) > 0.5:
                    findings.append(_mf("Metadata", "Review", "Low", "Audio and video track lengths differ",
                        f"Video track {vd:.2f}s vs audio track {ad:.2f}s — typical of trimmed or re-timed exports."))
        if "iTunMOVI" in ftags:
            vmeta["Export signature"] = "iTunMOVI placeholder tags"
            findings.append(_mf("Metadata", "Review", "Moderate", "Container carries an editor/export-tool signature",
                "Generic 'iTunMOVI' placeholder metadata (studio / codirector) plus a bare 'h264' encoder tag are written by "
                "desktop/online video exporters, not by DVRs or cameras. The file was re-exported after capture."))
    except Exception as e: logger.debug("video container meta: %s", e)

    if encoder and any(t in encoder.lower() for t in ("ffmpeg", "lavf", "handbrake", "premiere", "final cut",
                                                      "davinci", "capcut", "kdenlive", "vegas")):
        findings.append(_mf("Metadata", "Review", "Moderate", "Video re-encoded by editing/transcoding software",
            f"Encoder tag = {encoder!r}. CCTV originals normally carry the DVR/camera vendor's muxer, not a "
            "general-purpose editor/transcoder."))
    # ---- Video v2: compression history, event timeline, audio corroboration
    events = []
    try:
        for j in ts_info.get("jumps", []):
            events.append({"t": float(j["video_t_after"]), "type": "burned-in clock jump", "severity": "High"})
        for f_ in cut_list: events.append({"t": pts[f_ - 1] / 1000.0, "type": "hard cut", "severity": "Review"})
        for f_ in jump_list: events.append({"t": pts[f_ - 1] / 1000.0, "type": "motion/content jump", "severity": "Review"})
        for g_ in gaps: events.append({"t": float(g_["at_time_s"]), "type": "timeline gap", "severity": "High"})
        for ab in inserted_pairs:
            events.append({"t": pts[ab[0] - 1] / 1000.0, "type": "inserted segment", "severity": "High"})
        csegs = compression_history_segments(comp_hist)
        for cs in csegs:
            events.append({"t": cs["start"], "type": "compression-history change", "severity": "Review"})
            findings.append(_mf("Compression history", "Review", "Low", "Segment with a different compression history",
                f"Between {cs['start']}s and {cs['end']}s the picture is blockier (grid ratio {cs['blockiness']} vs {cs['baseline_blockiness']}) "
                f"and softer ({cs['sharpness_ratio']}× the sharpness) than the rest, with abrupt entry and exit. Footage compressed "
                "harder before the final export — e.g. spliced-in material — behaves this way; so can a sudden bitrate starvation.",
                time_range=[(cs["start"], cs["end"])]))
        aud = video_audio_track(path, probe)
        for b_ in (aud.get("breaks") or [])[:50]: events.append({"t": float(b_), "type": "audio break", "severity": "Informational"})
        findings += corroborate_video_events([e for e in events if e["type"] != "audio break"], aud)
        if aud.get("has_audio") is False:
            vmeta["Audio track"] = "none"
        elif aud.get("silent"): vmeta["Audio track"] = "present, digitally silent"
        elif aud.get("has_audio"): vmeta["Audio track"] = f"present, {len(aud.get('breaks', []))} abrupt break(s)"
    except Exception as e: logger.debug("video v2: %s", e)
    events.sort(key=lambda e: e["t"])

    if not findings:
        findings.append(_mf("Frame integrity", "Informational", "Low", "No sequence anomaly flagged",
            "No gaps, duplicates, reordering, insertions or timeline inconsistencies were detected."))

    meta = {"Resolution": f"{W}x{H}", "Frame rate": round(fps, 3), "Declared frames": declared,
            "Decoded frames": n, "Duration (s)": round(pts[-1] / 1000, 2),
            "SHA-256": hashes.get("sha256", ""), "Container creation_time": container_ct or "n/a",
            "Encoder": encoder or "n/a", "Estimated GOP cadence": gop_period or "n/a"}
    meta.update(vmeta)
    if ocr_samples:
        meta["Burned-in timestamps read"] = len(ocr_samples)
        meta["Overlay position"] = overlay.name if overlay is not None else ""
    # Per-frame series for dashboard timeline
    series = {"frame_diff": [round(x, 3) for x in frame_diff[:20000]],
              "pts_ms": [round(x, 1) for x in pts[:20000]]}
    return {"media_type": "video", "path": os.path.abspath(path), "sha256": hashes.get("sha256", ""),
            "metadata": meta, "findings": findings, "risk": forensic_risk_score(findings),
            "gaps": gaps, "nonmonotonic": nonmono, "duplicate_runs": [(r[0], r[-1]) for r in dup_runs[:50]],
            "replayed_frames": replays[:100], "inserted_frames": sorted(set(inserted))[:100],
            "timestamps": ts_info["summary"], "series": series, "clock_jumps": ts_info.get("jumps", []), "timeline_events": events,
            "_fp": {"kind": "video", "t": fp_t, "v": np.array(fp_v, dtype=np.float32) if fp_v else np.zeros((0, 576), np.float32)},
            "limitations": ["Heuristic frame analysis, not a substitute for DVR-side logs or hash manifests.",
                            "Burned-in timestamp OCR requires pytesseract + Tesseract installed.",
                            "Lossy re-encoding by a DVR export can also change the frame timeline."]}


def timestamp_anomaly_video(pts, fps, container_ct, ocr_samples, stat, n, hashes):
    """Cross-check container metadata, burned-in overlay, filesystem time and decoded timeline."""
    findings, summary = [], {}
    dur_s = (pts[-1] - pts[0]) / 1000.0 if pts else 0
    ct = _parse_exif_dt((container_ct or "").replace("T", " ").replace("Z", "")[:19]) if container_ct else None
    fs_m = datetime.datetime.fromtimestamp(stat.st_mtime)
    summary["Container creation"] = str(ct) if ct else "n/a"
    summary["Filesystem modified"] = str(fs_m)
    if ct:
        if ct > datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(minutes=10):
            findings.append(_mf("Timestamp", "High", "High", "Container creation time is in the future", str(ct)))
        if (fs_m - ct).total_seconds() < -3600 * 26:
            findings.append(_mf("Timestamp", "Review", "Low", "Filesystem time precedes container creation time",
                f"File modified {fs_m} but recording claims {ct}."))
    jumps = []
    if len(ocr_samples) >= 5:
        oc = analyze_overlay_clock(ocr_samples); jumps = oc["jumps"]
        summary["Overlay clock start"] = _fmt_clock(oc["start"]); summary["Overlay clock end"] = _fmt_clock(oc["end"])
        summary["Overlay readings used"] = oc["used"]
        for j in jumps:
            d = j["delta_s"]
            if d > 0:
                findings.append(_mf("Timestamp", "High", "Moderate" if oc["used"] >= 8 else "Low",
                    "Burned-in clock jumps forward (footage possibly missing)",
                    f"Between video time {j['video_t_before']}s and {j['video_t_after']}s the on-screen clock moves from "
                    f"{j['clock_before']} to {j['clock_after']} — {d:.0f} s more than the video advanced. Consistent with "
                    "removed footage or a DVR clock/recording gap at that point.",
                    time_range=[(j["video_t_before"], j["video_t_after"])]))
            else:
                findings.append(_mf("Timestamp", "High", "Moderate",
                    "Burned-in clock jumps backwards / repeats",
                    f"At video time {j['video_t_after']}s the on-screen clock goes from {j['clock_before']} back to "
                    f"{j['clock_after']} ({abs(d):.0f} s) — out-of-order or spliced footage.",
                    time_range=[(j["video_t_before"], j["video_t_after"])]))
        if not jumps:
            summary["Overlay continuity"] = "continuous (advances 1 s per second of video)"
            findings.append(_mf("Timestamp", "Informational", "Moderate", "Burned-in clock is continuous",
                f"{oc['used']} clock readings from {_fmt_clock(oc['start'])} to {_fmt_clock(oc['end'])} advance in step with the video timeline."))
        if ct and oc["start"] and oc["start"].year != _PLACEHOLDER_YEAR and oc["start"] > ct + datetime.timedelta(days=1):
            findings.append(_mf("Timestamp", "High", "Moderate", "Overlay time is later than the file's creation time",
                f"Overlay starts at {oc['start']} but container metadata says the file was created {ct}: a recording cannot "
                "show a time after the file that holds it was made."))
    elif len(ocr_samples) == 0:
        summary["Overlay"] = "No burned-in clock read (none present, or Tesseract/pytesseract not installed)"
    # Duration vs frame count/fps self-consistency
    if fps and n:
        exp = n / fps
        if abs(exp - dur_s) > max(1.0, 0.03 * exp):
            findings.append(_mf("Timestamp", "Review", "Moderate", "Duration disagrees with frame count / FPS",
                f"{n} frames @ {fps:.2f} fps = {exp:.1f}s but timeline spans {dur_s:.1f}s."))
    return {"findings": findings, "summary": summary, "jumps": jumps}


def correlate_timestamps(results: List[Dict]) -> List[Dict]:
    """Cross-artifact timestamp correlation: images/video/audio submitted together for one case."""
    items = []
    for r in results:
        t = None
        ts = r.get("timestamps") or {}
        for key in ("DateTimeOriginal", "Container creation", "Document created", "DateTime"):
            if ts.get(key) and ts[key] != "n/a":
                t = _parse_exif_dt(ts[key]); 
                if t: break
        if t: items.append((os.path.basename(r["path"]), r["media_type"], t))
    out = []
    items.sort(key=lambda x: x[2])
    for a, b in zip(items, items[1:]):
        gap = (b[2] - a[2]).total_seconds()
        out.append({"from": a[0], "to": b[0], "gap_s": gap})
    return out


# ── Audio / voice tampering ──────────────────────────────────────────────────
def _read_audio_any(path: str):
    """Return (mono float32 ndarray, sr, meta). WAV natively; other formats via ffmpeg if present."""
    ext = os.path.splitext(path)[1].lower()
    meta = {}
    if ext in (".wav", ".wave"):
        try:
            with wave.open(path, "rb") as wf:
                ch, sw, sr, nf = wf.getnchannels(), wf.getsampwidth(), wf.getframerate(), wf.getnframes()
                if wf.getcomptype() != "NONE": raise wave.Error("compressed")
                raw = wf.readframes(nf)
            dt = {1: np.uint8, 2: np.int16, 4: np.int32}.get(sw)
            if sw == 3:
                a = np.frombuffer(raw, np.uint8).reshape(-1, 3)
                x = (a[:, 0].astype(np.int32) | (a[:, 1].astype(np.int32) << 8) | (a[:, 2].astype(np.int32) << 16))
                x = np.where(x & 0x800000, x - 0x1000000, x).astype(np.float32) / 8388608.0
            elif sw == 1: x = (np.frombuffer(raw, np.uint8).astype(np.float32) - 128) / 128.0
            else: x = np.frombuffer(raw, dt).astype(np.float32) / float(1 << (8 * sw - 1))
            x = x.reshape(-1, ch)
            meta = {"Encoding": "PCM WAV", "Channels": ch, "Bit depth": sw * 8}
            return x.mean(axis=1), sr, meta, x
        except wave.Error:
            pass
    # Non-WAV (or compressed WAV): ffmpeg → miniaudio → soundfile, always at the native sample rate
    x, sr, dec = decode_audio_native(path)
    meta = {"Encoding": f"{ext[1:].upper() or 'audio'} (decoded via {dec}, native sample rate, mixed to mono)"}
    return x, sr, meta, x[:, None]


def _stft_mag(x, n_fft=1024, hop=256):
    win = np.hanning(n_fft).astype(np.float32)
    if len(x) < n_fft: x = np.pad(x, (0, n_fft - len(x)))
    nfr = 1 + (len(x) - n_fft) // hop
    idx = np.arange(n_fft)[None, :] + hop * np.arange(nfr)[:, None]
    return np.abs(np.fft.rfft(x[idx] * win, axis=1)).astype(np.float32)


def _ai_voice_indicators(x, sr):
    """Spectral/temporal statistics that differ between neural vocoder output and natural recordings.
    Returns a list of (name, value, flagged, explanation). These are WEAK indicators — presented as such."""
    ind = []
    mag = _stft_mag(x)
    if mag.shape[0] < 20: return ind
    freqs = np.fft.rfftfreq(1024, 1.0 / sr)
    log = np.log(mag + 1e-8)
    # 1) High-frequency cutoff (band-limited TTS: sharp roll-off at 8k/11k/16k)
    avg = mag.mean(axis=0) + 1e-9
    db = 20 * np.log10(avg / avg.max())
    nyq = sr / 2
    cutoff = None
    for fc in (4000, 5500, 7000, 8000, 11025, 16000, 20000):
        if fc >= nyq * 0.98: continue
        lo = db[(freqs > fc * 0.85) & (freqs < fc * 0.97)].mean() if np.any((freqs > fc*0.85)&(freqs < fc*0.97)) else None
        hi = db[(freqs > fc * 1.03) & (freqs < min(fc * 1.2, nyq))].mean() if np.any((freqs > fc*1.03)&(freqs < min(fc*1.2, nyq))) else None
        if lo is not None and hi is not None and lo - hi > 25:
            cutoff = fc; break
    ind.append(("Hard spectral cutoff", f"{cutoff} Hz" if cutoff else "none", bool(cutoff and cutoff <= 11025),
                "Many TTS/vocoders emit band-limited audio; a brick-wall cut inside the nominal bandwidth is a weak AI/transcode marker."))
    # 2) Spectral flux regularity (over-smooth temporal dynamics)
    flux = np.sqrt((np.diff(mag, axis=0) ** 2).sum(axis=1))
    cv = float(flux.std() / (flux.mean() + 1e-9))
    ind.append(("Spectral-flux variation (CV)", round(cv, 3), cv < 0.35,
                "Natural speech has bursty spectral change; unusually uniform flux can indicate synthesis."))
    # 3) Noise floor in pauses — synthetic voices often have digital silence / unnaturally clean floor
    frame_e = (mag ** 2).mean(axis=1); thr = np.percentile(frame_e, 15)
    quiet = frame_e <= thr
    floor_db = 10 * np.log10(np.percentile(frame_e[quiet], 50) + 1e-12) if quiet.any() else -120
    digital_silence = float(np.mean(np.abs(x) < 1e-5))
    ind.append(("Noise floor in pauses", f"{floor_db:.0f} dB", digital_silence > 0.05 or floor_db < -95,
                f"Digital-silence fraction {digital_silence*100:.1f}%. Zero-noise gaps are rare in genuine microphone recordings."))
    # 4) Phase / harmonic regularity — pitch jitter (cycle-to-cycle F0 variation) too low
    try:
        seg = x[: sr * 30]; hop = int(sr * 0.01); win = int(sr * 0.04)
        f0s = []
        for s in range(0, len(seg) - win, hop):
            fr = seg[s:s+win] - seg[s:s+win].mean()
            if np.sqrt((fr**2).mean()) < 0.01: continue
            ac = np.correlate(fr, fr, "full")[win-1:]
            lo, hi = int(sr/400), int(sr/70)
            if hi >= len(ac): continue
            k = lo + int(ac[lo:hi].argmax())
            if ac[k] / (ac[0] + 1e-9) > 0.45: f0s.append(sr / k)
        if len(f0s) > 40:
            f0 = np.array(f0s); d = np.abs(np.diff(f0)) / f0[:-1]
            jitter = float(np.median(d))
            ind.append(("Pitch micro-variation (median Δf0)", f"{jitter*100:.2f}%", jitter < 0.003,
                "Real voices show natural micro-variation; ultra-stable pitch is a weak synthesis marker."))
    except Exception: pass
    return ind


def voice_authenticity_assessment(x, sr, meta=None):
    """Heuristic synthetic-vs-natural recording assessment from production-chain traces:
    digitally silent pauses, speech-to-pause contrast, absent room tone, export profile.
    Returns None if the clip is too short. NOT a speaker-level deepfake classifier."""
    n_fft, hop = 2048, 512
    if len(x) < n_fft * 8: return None
    nfr = 1 + (len(x) - n_fft) // hop
    idx = np.arange(n_fft)[None, :] + hop * np.arange(nfr)[:, None]
    rms = np.sqrt((x[idx] ** 2).mean(axis=1)); db = 20 * np.log10(rms + 1e-9)
    speech = db > (db.max() - 30)
    sp_med = float(np.median(db[speech])) if speech.any() else float(db.max())
    q = db <= np.percentile(db, 10)
    floor_db = float(np.median(db[q]))
    gap = sp_med - floor_db
    pause_frac = float((db < sp_med - 35).mean())
    # near-digital-silence runs (>= 80 ms with |x| below ~5 LSB)
    z = np.abs(x) < 1.5e-4
    zc = np.diff(np.concatenate([[0], z.astype(np.int8), [0]]))
    st, en = np.where(zc == 1)[0], np.where(zc == -1)[0]
    ds = sum(int(e - s_) for s_, e in zip(st, en) if (e - s_) / sr >= 0.08) / float(len(x))
    cues = []
    def cue(name, val, pts, direction, note): cues.append({"cue": name, "value": val, "points": pts, "direction": direction, "note": note})
    # synthetic-direction cues
    cue("Digitally silent pauses", f"{ds*100:.1f}% of samples", 0.35 if ds >= 0.02 else (0.15 if ds >= 0.01 else 0.0),
        "synthetic" if ds >= 0.01 else "neutral",
        "TTS engines and noise gates output exact-zero pauses; microphones always capture some room noise.")
    cue("Speech-to-pause contrast", f"{gap:.0f} dB", 0.30 if gap >= 30 else 0.0, "synthetic" if gap >= 30 else "neutral",
        "Real rooms keep pauses within ~10-25 dB of speech level; >30 dB means the background was removed or never existed.")
    cue("Pause noise floor", f"{floor_db:.0f} dBFS", 0.25 if floor_db <= -60 else 0.0, "synthetic" if floor_db <= -60 else "neutral",
        "Quieter than the ambient noise of virtually any real room (typically -50 to -35 dBFS): the background was removed or never existed.")
    # natural-direction cue
    natural = gap < 20 and ds < 0.005
    cue("Continuous ambient noise", f"pause fraction {pause_frac*100:.1f}%", -0.40 if natural else 0.0,
        "natural" if natural else "neutral",
        "Speech sits on an uninterrupted background — typical of a live microphone recording.")
    # export-profile cue (weak)
    m = meta or {}
    prof = (str(m.get("Codec", "")) == "mp3" and str(m.get("Channels (source)", "")) == "1" and
            str(m.get("Encoder tag", "")).lower().startswith("lavf") and 120 <= float(m.get("Bit rate (kb/s)", 0) or 0) <= 136)
    cue("Export profile", "mono MP3, ~128 kb/s, FFmpeg encoder" if prof else "no distinctive profile", 0.05 if prof else 0.0,
        "synthetic" if prof else "neutral",
        "Mono 128 kb/s libmp3lame exports are the typical output of online TTS / batch voice generators (weak, metadata only).")
    score = max(0.0, min(1.0, sum(c["points"] for c in cues)))
    verdict = ("LIKELY AI-GENERATED / SYNTHETIC" if score >= 0.55 else
               "LIKELY NATURAL RECORDING" if score <= 0.2 else "INCONCLUSIVE")
    return {"verdict": verdict, "likelihood": round(score, 2), "cues": cues,
            "gated": bool(ds >= 0.01 or gap >= 30),
            "metrics": {"speech_pause_gap_db": round(gap, 1), "digital_silence_pct": round(ds * 100, 2),
                        "floor_dbfs": round(floor_db, 1), "pause_fraction_pct": round(pause_frac * 100, 1)}}


# ── Voice analyser v2: per-window provenance, mixed-provenance and speaker-change detection ──
def _frame_db(x, sr, frame_s=0.032, hop_s=0.016):
    n = int(sr * frame_s); hop = int(sr * hop_s)
    if len(x) < n * 4: return np.array([]), hop
    nfr = 1 + (len(x) - n) // hop
    idx = np.arange(n)[None, :] + hop * np.arange(nfr)[:, None]
    return 20 * np.log10(np.sqrt((x[idx] ** 2).mean(axis=1)) + 1e-9), hop


def voice_provenance_windows(x, sr, win_s=4.0, hop_s=2.0):
    """Label each window 'synthetic-like' / 'natural-like' / 'uncertain' from production traces
    (digitally silent or extremely clean pauses vs continuous ambient noise)."""
    db, hop = _frame_db(x, sr)
    if len(db) == 0: return []
    fps = sr / hop; wf = int(win_s * fps); sf = int(hop_s * fps)
    z = np.abs(x) < 1.5e-4
    wins = []
    for s in range(0, max(1, len(db) - wf + 1), sf):
        seg = db[s:s + wf]
        if len(seg) < wf * 0.8: break
        floor = float(np.percentile(seg, 10)); peak = float(np.percentile(seg, 90)); contrast = peak - floor
        a, b = int(s * hop), int((s + wf) * hop)
        dsr = float(z[a:b].mean())
        if (floor <= -62 or dsr >= 0.01) and contrast >= 25: lab = "synthetic-like"
        elif floor >= -45 and contrast < 18: lab = "natural-like"      # speech sits on continuous background
        else: lab = "uncertain"
        wins.append({"start": round(s / fps, 2), "end": round((s + wf) / fps, 2), "label": lab,
                     "floor_db": round(floor, 1), "contrast_db": round(contrast, 1), "digital_silence_pct": round(dsr * 100, 1)})
    return wins


def _f0_envelope_track(x, sr, max_s=60):
    """Per-frame f0 (FFT autocorrelation) and 24-band log spectral envelope for voiced frames."""
    n = int(sr * 0.04); hop = int(sr * 0.02)
    x = x[: int(sr * max_s)]
    if len(x) < n * 10: return np.array([]), np.array([]), np.zeros((0, 24))
    lo, hi = int(sr / 400), int(sr / 70)
    t, f0, env = [], [], []
    win = np.hanning(n)
    for s in range(0, len(x) - n, hop):
        fr = x[s:s + n]
        if np.sqrt((fr ** 2).mean()) < 0.01: continue
        f = (fr - fr.mean()) * win
        spec = np.fft.rfft(f, 2 * n); ac = np.fft.irfft(spec * np.conj(spec))[:n]
        if hi >= len(ac) or ac[0] <= 0: continue
        k = lo + int(ac[lo:hi].argmax())
        if ac[k] / ac[0] > 0.5:
            mag = np.abs(np.fft.rfft(f, 1024))[:512]
            env.append(np.log(mag.reshape(24, -1)[:, :21].mean(axis=1) + 1e-6) if 512 % 24 == 0 else np.log(np.array([m.mean() for m in np.array_split(mag, 24)]) + 1e-6))
            t.append(s / sr); f0.append(sr / k)
    return np.array(t), np.array(f0), np.array(env) if env else np.zeros((0, 24))


def voice_change_detection(x, sr, win_s=4.0):
    """Detects a sustained change of pitch register + spectral envelope: different speaker or voice conversion."""
    t, f0, env = _f0_envelope_track(x, sr)
    if len(t) < 120: return None
    edges = np.arange(0, t.max() + win_s, win_s)
    feats = []
    for a, b in zip(edges[:-1], edges[1:]):
        m = (t >= a) & (t < b)
        if m.sum() >= 25:
            e = env[m].mean(axis=0); e = e - e.mean()
            feats.append((a, b, float(np.median(f0[m])), e))
    if len(feats) < 4: return None
    lf = np.array([np.log2(f[2]) for f in feats])
    order = np.argsort(lf); srt = lf[order]
    gaps = np.diff(srt); gi = int(gaps.argmax())
    out = {"windows": len(feats), "f0_median_hz": round(float(2 ** np.median(lf)), 1), "changed": [],
           "f0_by_window": [round(float(2 ** v), 1) for v in lf], "largest_pitch_gap_octaves": round(float(gaps[gi]), 2)}
    lo_idx, hi_idx = list(order[:gi + 1]), list(order[gi + 1:])
    # two coherent registers: each >= 2 windows, separated by > 0.45 octave (natural intonation stays well below this)
    if gaps[gi] > 0.45 and len(lo_idx) >= 2 and len(hi_idx) >= 2:
        e1 = np.mean([feats[i][3] for i in lo_idx], axis=0); e2 = np.mean([feats[i][3] for i in hi_idx], axis=0)
        dist = float(np.sqrt(((e1 - e2) ** 2).mean()))
        if dist > 0.15:
            minor = lo_idx if len(lo_idx) < len(hi_idx) else hi_idx if len(hi_idx) < len(lo_idx) else \
                    (lo_idx if feats[lo_idx[0]][0] > feats[hi_idx[0]][0] else hi_idx)     # tie → the later group
            out["changed"] = [{"start": round(feats[i][0], 2), "end": round(feats[i][1], 2), "f0_hz": round(feats[i][2], 1)} for i in sorted(minor)]
            out["envelope_distance"] = round(dist, 2)
            out["groups"] = {"low_register": len(lo_idx), "high_register": len(hi_idx)}
    return out


def effective_bandwidth(x, sr):
    n = 2048; hop = 1024
    if len(x) < n * 4: return None
    nfr = 1 + (len(x) - n) // hop; idx = np.arange(n)[None, :] + hop * np.arange(nfr)[:, None]
    S = np.abs(np.fft.rfft(x[idx] * np.hanning(n), axis=1)); le = np.log(S.sum(1) + 1e-9)
    act = le > np.percentile(le, 60)
    m = (S[act] ** 2).mean(axis=0); f = np.fft.rfftfreq(n, 1 / sr)
    c = np.cumsum(m) / m.sum()
    return float(f[min(len(f) - 1, np.searchsorted(c, 0.999))])


def _audio_risk(res: Dict) -> Dict:
    """Overall risk for audio: aggregated findings, overridden by the voice-authenticity verdict."""
    va = res.get("voice_assessment"); risk = forensic_risk_score(res["findings"])
    if va and va.get("mixed"):
        return {"score": max(risk["score"], 75), "label": "MIXED NATURAL + SYNTHETIC SPEECH"}
    if va and va["likelihood"] >= 0.55:         # a recording that is probably synthetic fails "genuine speech" outright
        return {"score": max(risk["score"], int(round(55 + 40 * (va["likelihood"] - 0.55) / 0.45))),
                "label": "LIKELY SYNTHETIC VOICE"}
    if va and va["verdict"].startswith("LIKELY NATURAL") and risk["score"] < 30:
        return {"score": risk["score"], "label": "NO STRONG INDICATORS (natural-recording cues)"}
    return risk


def analyze_audio_advanced(path: str, progress=None) -> Dict:
    """Detect edits, splices, re-recording, and indicators of synthetic voice.
    Highlights suspicious time segments."""
    if not HAS_NUMPY: raise RuntimeError("NumPy required: pip install numpy")
    hashes = compute_hashes(path)
    x, sr, meta, x_multi = _read_audio_any(path)
    if len(x) < sr: raise RuntimeError("Audio shorter than one second.")
    dur = len(x) / sr
    meta.update({"Sample rate (Hz)": sr, "Duration (s)": round(dur, 2), "SHA-256": hashes.get("sha256", ""),
                 "File size": fmt_size(os.path.getsize(path))})
    findings, segments = [], []        # segments: {start,end,reason,score}

    # ---- container / codec metadata and timestamps
    probe = _ffprobe(path)
    ts_info = {}
    try:
        st0 = next((st for st in probe.get("streams", []) if st.get("codec_type") == "audio"), {})
        fmt = probe.get("format", {}) or {}; tags = fmt.get("tags") or {}
        if st0.get("codec_name"): meta["Codec"] = st0["codec_name"]
        if st0.get("channels"): meta["Channels (source)"] = st0["channels"]
        br = st0.get("bit_rate") or fmt.get("bit_rate")
        if br: meta["Bit rate (kb/s)"] = round(int(br) / 1000)
        enc = tags.get("encoder") or tags.get("ENCODER") or ""
        if enc: meta["Encoder tag"] = enc
        for k in ("title", "artist", "album", "comment", "date", "creation_time", "software"):
            if tags.get(k): meta[f"Tag: {k}"] = str(tags[k])[:120]
        ct = tags.get("creation_time")
        if ct:
            ts_info["Container creation"] = str(ct)
            cdt = _parse_exif_dt(str(ct).replace("T", " ").replace("Z", "")[:19])
            if cdt and cdt > datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(minutes=10):
                findings.append(_mf("Timestamp", "High", "High", "Audio creation time is in the future", str(ct)))
    except Exception as e: logger.debug("audio meta: %s", e)
    ts_info["Filesystem modified"] = str(datetime.datetime.fromtimestamp(os.stat(path).st_mtime))
    va = voice_authenticity_assessment(x, sr, meta)
    gated = bool(va and va["gated"])

    # ---- framewise features
    n_fft, hop = 1024, 256
    mag = _stft_mag(x, n_fft, hop); t_axis = (np.arange(mag.shape[0]) * hop + n_fft / 2) / sr
    frame_rms = np.sqrt((mag ** 2).mean(axis=1) / n_fft)
    log_rms = 20 * np.log10(frame_rms + 1e-9)

    # (1) Digital silence / hard muting (edited gaps)
    z = np.abs(x) < 1e-5
    runs = []; i = 0
    zc = np.diff(np.concatenate([[0], z.astype(np.int8), [0]]))
    starts = np.where(zc == 1)[0]; ends = np.where(zc == -1)[0]
    for s, e in zip(starts, ends):
        if (e - s) / sr >= 0.05: runs.append((float(s / sr), float(e / sr)))
    if runs and gated:
        findings.append(_mf("Audio integrity", "Informational", "High", "Pauses are digitally silent (gated audio)",
            f"{len(runs)} pauses consist of exact/near-zero samples with no room tone. This is characteristic of "
            "synthetic speech or heavy noise-gating; it is treated as a voice-authenticity cue below, and "
            "cut-point / room-tone tests are not meaningful on such audio so they were skipped."))
    elif runs:
        for s, e in runs[:40]: segments.append({"start": float(s), "end": float(e), "reason": "Digital silence (exact zeros)", "score": 0.6})
        findings.append(_mf("Audio edit", "Review" if len(runs) < 4 else "High", "Moderate",
            "Digital silence / muted gaps",
            f"{len(runs)} stretch(es) of exactly-zero samples (≥50 ms), e.g. "
            f"{[(round(a,2), round(b,2)) for a,b in runs[:5]]}. Real microphones record room noise; exact zeros indicate cut or muted audio.",
            time_range=[(round(a,2), round(b,2)) for a, b in runs[:30]]))

    if not gated:
        # (2) Abrupt discontinuities (cut points): sample jump + sudden background change
        d = np.abs(np.diff(x)); thr = max(0.25, float(np.percentile(d, 99.99)) * 0.6)
        jump_idx = np.where(d > thr)[0]
        # cluster
        cuts = []
        for j in jump_idx:
            if not cuts or j - cuts[-1] > sr * 0.05: cuts.append(int(j))
        # Keep only jumps not inside loud/clipped speech: compare local RMS before vs after
        real_cuts = []
        for j in cuts:
            a = x[max(0, j - 800): j]; b = x[j + 1: j + 801]
            if len(a) < 200 or len(b) < 200: continue
            ra, rb = np.sqrt((a ** 2).mean()) + 1e-9, np.sqrt((b ** 2).mean()) + 1e-9
            if abs(20 * np.log10(ra / rb)) > 6 or d[j] > 0.6: real_cuts.append(j)
        if real_cuts:
            for j in real_cuts[:40]: segments.append({"start": j/sr - .05, "end": j/sr + .05, "reason": "Waveform discontinuity", "score": 0.6})
            findings.append(_mf("Audio edit", "Review", "Low", "Abrupt waveform discontinuities (possible cut points)",
                f"{len(real_cuts)} discontinuities at ~{[round(j/sr,2) for j in real_cuts[:8]]} s. Clipping or plosives mimic this.",
                time_range=[(round(j/sr-.05,2), round(j/sr+.05,2)) for j in real_cuts[:30]]))

        # (3) Background-noise (room tone) discontinuity across the file: noise-floor change points
        win = int(0.5 * sr / hop)       # 0.5 s windows of frames
        nf_t, nf_v = [], []
        for s in range(0, len(frame_rms) - win, max(1, win // 2)):
            w_ = log_rms[s:s+win]
            nf_v.append(float(np.percentile(w_, 10))); nf_t.append(float(t_axis[s]))
        if len(nf_v) >= 8:
            nf = np.array(nf_v); dn = np.abs(np.diff(nf))
            med = np.median(dn); mad = np.median(np.abs(dn - med)) + 1e-6
            pts = np.where((dn > med + 6 * 1.4826 * mad) & (dn > 6.0))[0]
            pts = np.array([p for p in pts if 1.0 < nf_t[p] < dur - 1.5], dtype=int)      # ignore start/end edge effects
            if len(pts):
                for p in pts[:30]: segments.append({"start": nf_t[p], "end": nf_t[p+1], "reason": "Background-noise level jump", "score": 0.55})
                findings.append(_mf("Audio edit", "Review", "Moderate" if len(pts) <= 6 else "Low",
                    "Background noise (room tone) changes abruptly",
                    f"{len(pts)} step changes in the noise floor at ≈{[round(nf_t[p],1) for p in pts[:8]]} s. "
                    "Splicing recordings from different places/times shows this; so does AGC / noise gating.",
                    time_range=[(round(nf_t[p],2), round(nf_t[p+1],2)) for p in pts[:30]]))

        # (4) Spectral-profile discontinuity (different mic/channel/codec across the clip)
        seg_len = int(1.0 * sr / hop)
        if mag.shape[0] > seg_len * 4:
            prof = []; times = []
            for s in range(0, mag.shape[0] - seg_len, seg_len):
                pm = np.log(mag[s:s+seg_len].mean(axis=0) + 1e-8)
                # coarse 32-band
                prof.append(pm[:512].reshape(32, 16).mean(axis=1)); times.append(float(t_axis[s]))
            prof = np.array(prof)
            dist = np.sqrt(((prof[1:] - prof[:-1]) ** 2).mean(axis=1))
            med = np.median(dist); mad = np.median(np.abs(dist - med)) + 1e-6
            pts = np.where((dist > med + 6 * 1.4826 * mad) & (dist > 1.2))[0]
            if len(pts):
                for p in pts[:20]: segments.append({"start": times[p], "end": times[p+1] + 1.0, "reason": "Spectral profile change", "score": 0.5})
                findings.append(_mf("Audio edit", "Review", "Low", "Spectral signature changes between segments",
                    f"Spectral envelope shifts at ≈{[round(times[p+1],1) for p in pts[:8]]} s — different microphone, "
                    "channel, codec chain or inserted segment. Speaker changes also alter spectra.",
                    time_range=[(round(times[p+1], 2), round(times[p+1]+1.0, 2)) for p in pts[:20]]))

    # (5) Electric-network-frequency (ENF) continuity (50/60 Hz hum phase/frequency) — a classic edit test
    try:
        enf_report = _enf_continuity(x, sr)
        if enf_report:
            meta["ENF (mains hum) base"] = f"{enf_report['base']} Hz"
            if enf_report["breaks"]:
                for b in enf_report["breaks"][:15]:
                    segments.append({"start": b - 0.5, "end": b + 0.5, "reason": "Mains-hum (ENF) discontinuity", "score": 0.75})
                findings.append(_mf("Audio edit", "High", "Moderate", "Mains-hum (ENF) frequency discontinuity",
                    f"The {enf_report['base']} Hz hum trace jumps at ≈{[round(b,1) for b in enf_report['breaks'][:6]]} s. "
                    "ENF should drift smoothly; sudden jumps indicate deleted/inserted audio.",
                    time_range=[(round(b-.5,2), round(b+.5,2)) for b in enf_report['breaks'][:15]]))
            else:
                meta["ENF continuity"] = "continuous"
    except Exception as e: logger.debug("ENF: %s", e)

    # (6) Re-encoding / bandwidth footprint
    mean_spec = mag.mean(axis=0); freqs = np.fft.rfftfreq(n_fft, 1.0 / sr)
    db = 20 * np.log10(mean_spec / (mean_spec.max() + 1e-9) + 1e-9)
    above = freqs > 15000
    if sr >= 44100 and above.any() and db[above].mean() < -75:
        findings.append(_mf("Audio edit", "Informational", "Moderate", "Spectrum cut at ~16 kHz (lossy-codec footprint)",
            "No energy above ~16 kHz in a 44.1/48 kHz file: typical of MP3/AAC transcoded to WAV, i.e. file "
            "has been re-encoded at least once after original capture."))

    # (7) Clipping / dynamic range
    clip = float(np.mean(np.abs(x) > 0.999))
    if clip > 0.005:
        findings.append(_mf("Audio quality", "Informational", "High", "Clipping present",
            f"{clip*100:.2f}% of samples at full scale — can produce false discontinuity alerts."))

    # (8) Repeated segments (copy-paste of audio): normalised cross-correlation on envelope + hash
    try:
        rep = _audio_repeats(x, sr)
        if rep:
            for a, b in rep[:10]:
                segments.append({"start": b, "end": b + 1.0, "reason": f"Identical to audio at {a:.2f}s", "score": 0.8})
            findings.append(_mf("Audio edit", "High", "Moderate", "Duplicated (copy-pasted) audio segments",
                f"{len(rep)} one-second blocks are near-identical to earlier blocks (e.g. {[(round(a,1), round(b,1)) for a,b in rep[:4]]}). "
                "Real ambient/speech audio never repeats sample-for-sample.",
                time_range=[(round(b,2), round(b+1.0,2)) for a, b in rep[:20]]))
    except Exception as e: logger.debug("repeat: %s", e)

    # (9) Synthetic-voice assessment (heuristic, explicitly labelled)
    ai_ind = [(n, v, bool(f_), e) for n, v, f_, e in _ai_voice_indicators(x, sr)]
    ai_score = 0.0
    if va:
        for c in va["cues"]:
            ai_ind.append((c["cue"], c["value"], c["direction"] == "synthetic", c["note"]))
        ai_score = va["likelihood"]
        sev, conf = (("High", "Moderate") if ai_score >= 0.7 else ("Review", "Moderate") if ai_score >= 0.55 else ("Review", "Low") if ai_score >= 0.4 else
                     ("Informational", "Low"))
        findings.append(_mf("Voice authenticity", sev, conf,
            f"Voice assessment: {va['verdict']} (synthetic likelihood {ai_score:.2f})",
            "; ".join(c["cue"] + " = " + str(c["value"]) for c in va["cues"] if c["direction"] == "synthetic") or
            "No synthetic-production cues; continuous natural background present.",
        ))
    findings.append(_mf("Voice authenticity", "Not determined", "None",
        "Heuristic only — not a validated deepfake classifier",
        "The assessment reads production-chain traces (silence gating, noise floor, export profile), not the speaker's "
        "voice. Clean studio recordings with a noise gate can look synthetic, and synthetic audio mixed with noise can "
        "look natural. For court use obtain an independently validated voice-forensics system and a human examiner."))

    # (9b) Voice v2: per-window provenance, mixed-provenance, speaker change, bandwidth
    voice_windows, voice_change = [], None
    try:
        bwh = effective_bandwidth(x, sr)
        if bwh: meta["Effective bandwidth (Hz)"] = int(bwh)
        voice_windows = voice_provenance_windows(x, sr)
        labelled = [w for w in voice_windows if w["label"] != "uncertain"]
        syn = [w for w in labelled if w["label"] == "synthetic-like"]; nat = [w for w in labelled if w["label"] == "natural-like"]
        if len(syn) >= 2 and len(nat) >= 2 and min(len(syn), len(nat)) >= 0.15 * len(labelled):
            minority, mname = (syn, "synthetic-like") if len(syn) < len(nat) else (nat, "natural-like")
            switches = [round(b["start"], 1) for a, b in zip(labelled, labelled[1:]) if a["label"] != b["label"]]
            for w in minority: segments.append({"start": w["start"], "end": w["end"], "score": 0.7,
                                                "reason": f"Minority provenance: {mname} window (floor {w['floor_db']} dB)"})
            findings.append(_mf("Voice authenticity", "High", "Moderate",
                "Mixed provenance: natural-recording and synthetic-speech sections in one file",
                f"{len(nat)} windows carry continuous ambient noise (natural-like) while {len(syn)} windows have silent, "
                f"noise-free pauses (synthetic-like); the character switches at ≈{switches[:6]} s. A genuine continuous "
                "recording keeps one noise character — consistent with spliced or partly AI-generated speech.",
                time_range=[(w["start"], w["end"]) for w in minority[:20]]))
            if va: va["mixed"] = True; va["verdict"] = "MIXED PROVENANCE (natural + synthetic sections)"
        voice_change = voice_change_detection(x, sr)
        if voice_change and voice_change["changed"]:
            ch = voice_change["changed"]
            for w in ch: segments.append({"start": w["start"], "end": w["end"], "score": 0.55,
                                          "reason": f"Different voice register (f0 {w['f0_hz']} Hz vs file median {voice_change['f0_median_hz']} Hz)"})
            findings.append(_mf("Voice authenticity", "Review", "Low", "Speaker / voice change within the recording",
                f"{len(ch)} windows sit in a different pitch register (≈{[w['f0_hz'] for w in ch][:4]} Hz vs file median "
                f"{voice_change['f0_median_hz']} Hz) with a distinct spectral envelope (distance {voice_change['envelope_distance']}). "
                "Indicates a second speaker, a pitch-shifted/voice-converted passage, or inserted audio. Dialogue also produces this.",
                time_range=[(w["start"], w["end"]) for w in ch[:20]]))
    except Exception as e: logger.debug("voice v2: %s", e)

    if not [f for f in findings if f["severity"] in ("Review", "High", "Critical")]:
        findings.insert(0, _mf("Audio integrity", "Informational", "Low", "No signal anomaly flagged",
            "No edit signatures found. Does not prove authenticity."))

    # ---- merge/sort suspicious segments
    segments.sort(key=lambda s: s["start"])
    merged = []
    for s in segments:
        s["start"] = max(0.0, s["start"]); s["end"] = min(dur, s["end"])
        if merged and s["start"] <= merged[-1]["end"] + 0.25:
            m = merged[-1]; m["end"] = max(m["end"], s["end"])
            if s["reason"] not in m["reason"]: m["reason"] += " + " + s["reason"]
            m["score"] = min(1.0, max(m["score"], s["score"]) + 0.1)
        else: merged.append(dict(s))
    for m in merged:
        m["start"] = round(m["start"], 2); m["end"] = round(m["end"], 2); m["score"] = round(m["score"], 2)

    # timeline series for dashboard waveform
    nbins = min(1200, len(x) // 100 or 1)
    chunk = len(x) // nbins
    envelope = [float(np.abs(x[i*chunk:(i+1)*chunk]).max()) for i in range(nbins)]
    risk = _audio_risk({"findings": findings, "voice_assessment": va})
    try:
        fh = max(1, int(0.1 * sr / hop)); nb = mag.shape[0] // fh
        fpv = np.log(mag[:nb * fh, :504].reshape(nb, fh, 24, 21).mean(axis=(1, 3)) + 1e-6).astype(np.float32)
    except Exception: fpv = np.zeros((0, 24), np.float32)
    return {"media_type": "audio", "path": os.path.abspath(path), "sha256": hashes.get("sha256", ""),
            "_fp": {"kind": "audio", "v": fpv},
            "metadata": meta, "findings": findings, "risk": risk,
            "suspicious_segments": merged, "voice_assessment": va, "timestamps": ts_info,
            "voice_windows": voice_windows, "voice_change": voice_change,
            "ai_voice_indicators": [
                {"indicator": n, "value": str(v), "flagged": bool(f_), "note": e} for n, v, f_, e in ai_ind],
            "ai_voice_indicator_score": round(ai_score, 2), "envelope": envelope, "duration": dur,
            "limitations": ["Segment highlights are triage pointers, not proof of editing.",
                            "AI-voice indicators are weak statistical cues; no validated deepfake classifier is bundled.",
                            "Non-WAV inputs are decoded through ffmpeg; the original file is never modified."]}


def _enf_continuity(x, sr):
    """Track ~50/60 Hz mains-hum frequency over time via STFT; detect sudden jumps."""
    if sr < 400: return None
    # decimate to 1 kHz for speed
    q = max(1, sr // 1000)
    y = x[: len(x) // q * q].reshape(-1, q).mean(axis=1); fs = sr / q
    if len(y) < fs * 8: return None
    n_fft = int(fs * 4); hop = int(fs * 0.5)
    win = np.hanning(n_fft)
    best = None
    for base in (50.0, 60.0):
        band = (base - 1.0, base + 1.0)
        freqs = np.fft.rfftfreq(n_fft * 8, 1 / fs)
        sel = (freqs >= band[0]) & (freqs <= band[1])
        track, energy = [], []
        for s in range(0, len(y) - n_fft, hop):
            sp = np.abs(np.fft.rfft(y[s:s+n_fft] * win, n=n_fft * 8))
            seg = sp[sel]
            if seg.size == 0: continue
            k = int(seg.argmax()); track.append(freqs[sel][k]); energy.append(seg[k] / (sp.mean() + 1e-12))
        if track:
            e = float(np.median(energy))
            if best is None or e > best[0]: best = (e, base, np.array(track))
    if best is None or best[0] < 6.0: return None     # no clear hum
    _, base, track = best
    dt = np.abs(np.diff(track))
    thr = max(0.08, np.median(dt) + 8 * 1.4826 * (np.median(np.abs(dt - np.median(dt))) + 1e-4))
    breaks = [(i + 1) * hop / fs + n_fft / fs / 2 for i in np.where(dt > thr)[0]]
    return {"base": base, "breaks": breaks}


def _audio_repeats(x, sr):
    """Find near-identical 1-second blocks (copy-paste) using hashed coarse waveform + correlation check."""
    L = sr; step = sr // 2
    sigs = []
    for s in range(0, len(x) - L, step):
        blk = x[s:s+L]
        if np.sqrt((blk ** 2).mean()) < 0.003: sigs.append(None); continue
        sigs.append(blk)
    out = []
    # bucket by coarse energy signature to avoid O(n^2) on long files
    buckets = {}
    for i, blk in enumerate(sigs):
        if blk is None: continue
        sub = blk[: L // 64 * 64].reshape(64, -1)
        key = tuple((np.sqrt((sub ** 2).mean(axis=1))[::8] * 40).astype(int))
        buckets.setdefault(key, []).append(i)
    for key, idxs in buckets.items():
        for a_i in range(len(idxs)):
            for b_i in range(a_i + 1, len(idxs)):
                a, b = idxs[a_i], idxs[b_i]
                if (b - a) * step < L * 1.5: continue
                A, B = sigs[a], sigs[b]
                c = float(np.dot(A, B) / (np.linalg.norm(A) * np.linalg.norm(B) + 1e-12))
                if c > 0.9995: out.append((a * step / sr, b * step / sr))
    return out


# ── Evidence integrity (file-level) ─────────────────────────────────────────
MEDIA_EXT = {"image": (".jpg", ".jpeg", ".png", ".tif", ".tiff", ".bmp", ".webp", ".gif"),
             "audio": (".wav", ".wave", ".mp3", ".m4a", ".aac", ".flac", ".ogg", ".opus", ".amr"),
             "video": (".mp4", ".avi", ".mov", ".mkv", ".webm", ".dav", ".asf", ".wmv", ".3gp", ".mpg", ".mpeg")}
DOC_EXT = (".xls", ".xlsx", ".doc", ".docx", ".ppt", ".pptx", ".pdf", ".rtf", ".odt", ".ods", ".odp")
TEXT_EXT = (".txt", ".csv", ".tsv", ".json", ".xml", ".html", ".htm", ".log", ".md", ".ini", ".cfg", ".yaml", ".yml", ".eml")
ARCHIVE_EXT = (".zip", ".rar", ".7z", ".gz", ".bz2", ".tar", ".apk", ".jar")
EXECUTABLE_EXT = (".exe", ".dll", ".msi", ".scr", ".sys", ".elf")
DATABASE_EXT = (".db", ".sqlite", ".sqlite3")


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


def _text_encoding(raw: bytes):
    if raw[:3] == b"\xef\xbb\xbf": return "utf-8-sig", "UTF-8 with BOM"
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"): return "utf-16", "UTF-16"
    try: raw.decode("utf-8"); return "utf-8", "UTF-8"
    except UnicodeDecodeError: pass
    return "latin-1", "single-byte (Latin-1 / Windows-1252)"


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


def analyze_media(path: str, progress=None, out_dir: str = "") -> Dict:
    """Analyse any evidence file by its REAL content type. Never silently returns a 'clean' result when a check
    could not run: skipped checks are listed in the findings and flagged in the risk label."""
    _SKIPPED.clear()
    kind = detect_media_type(path)
    if kind in NON_MEDIA_KINDS:
        res = _non_media_result(path, kind)
    else:
        if kind == "image": res = analyze_image_advanced(path, out_dir)
        elif kind == "video": res = analyze_video_advanced(path, progress)
        elif kind == "audio":
            try: res = analyze_audio_advanced(path, progress)
            except RuntimeError as e:
                if "decode" not in str(e).lower(): raise
                _skip("Audio analysis (voice authenticity, edits, spectrum): " + str(e))
                h = compute_hashes(path)
                res = {"media_type": "audio", "path": os.path.abspath(path), "sha256": h.get("sha256", ""),
                       "metadata": {"File name": os.path.basename(path), "File size": fmt_size(os.path.getsize(path)), "SHA-256": h.get("sha256", "")},
                       "findings": [_mf("Integrity", "Review", "High", "Audio could not be decoded on this machine", str(e))],
                       "timestamps": {}, "limitations": ["No audio decoder available — only file-level checks ran."]}
                res["risk"] = forensic_risk_score(res["findings"])
        else: raise RuntimeError(f"Unsupported file type: {os.path.splitext(path)[1]}")
        mm = detect_mismatches(path)
        if mm:
            res["findings"] = mm + res["findings"]
            res["risk"] = _audio_risk(res) if res.get("media_type") == "audio" and res.get("voice_assessment") else forensic_risk_score(res["findings"])
    if _SKIPPED:
        res["skipped_checks"] = list(_SKIPPED)
        res["findings"].append(_mf("Environment", "Informational", "High",
            f"⚠ Incomplete analysis — {len(_SKIPPED)} check(s) could not run on this machine",
            " • ".join(_SKIPPED) + ". Results below are valid for the checks that ran, but absence of a finding does NOT mean the file is clean."))
        res["risk"] = dict(res["risk"]); res["risk"]["label"] = res["risk"]["label"] + " (INCOMPLETE ANALYSIS)"
    res["analyzed_at"] = datetime.datetime.now().isoformat(sep=" ", timespec="seconds")
    res["tool"] = f"{APP_NAME} v{VERSION}"
    return res


def _norm_rows(v):
    v = v - v.mean(axis=1, keepdims=True)
    return v / (np.linalg.norm(v, axis=1, keepdims=True) + 1e-9)


def cross_file_analysis(results: List[Dict]) -> List[Dict]:
    """Relationships BETWEEN evidence files: exact duplicates, shared footage (clips / filtered copies),
    shared audio passages, common export pipeline, creation-time sequence."""
    out = []
    names = {id(r): os.path.basename(r["path"]) for r in results}
    # 1. exact duplicates
    by_hash = {}
    for r in results:
        if r.get("sha256") and r["media_type"] in ("image", "audio", "video", "document"): by_hash.setdefault(r["sha256"], []).append(names[id(r)])
    for h, fl in by_hash.items():
        if len(fl) > 1:
            out.append(_mf("Cross-file", "High", "High", "Exact duplicate files",
                           f"{', '.join(fl)} are byte-for-byte identical (SHA-256 {h[:16]}…)."))
    # 2. shared footage between videos (survives clipping, colour/brightness grading)
    vids = [r for r in results if r.get("media_type") == "video" and r.get("_fp") and len(r["_fp"]["v"])]
    shared_any = False
    for i in range(len(vids)):
        for j in range(i + 1, len(vids)):
            A, B = vids[i], vids[j]
            if len(A["_fp"]["v"]) > len(B["_fp"]["v"]): A, B = B, A          # A = shorter
            a = _norm_rows(A["_fp"]["v"]); b = _norm_rows(B["_fp"]["v"])
            if len(a) < 3: continue
            C = a @ b.T
            best = C.argmax(axis=1); bc = C.max(axis=1)
            ok = bc >= 0.93
            if ok.sum() >= max(3, 0.3 * len(a)):
                offs = np.array([B["_fp"]["t"][best[k]] - A["_fp"]["t"][k] for k in range(len(a)) if ok[k]])
                if np.std(offs) < 2.0:
                    shared_any = True
                    ta = [A["_fp"]["t"][k] for k in range(len(a)) if ok[k]]; tb = [B["_fp"]["t"][best[k]] for k in range(len(a)) if ok[k]]
                    out.append(_mf("Cross-file", "High", "Moderate", "Shared footage between two videos",
                        f"{names[id(A)]} (t={min(ta):.1f}–{max(ta):.1f}s) matches {names[id(B)]} (t={min(tb):.1f}–{max(tb):.1f}s): "
                        f"{int(ok.sum())} of {len(a)} sampled frames agree (≥0.93 correlation). One file is a clip of, or was "
                        "derived from, the same recording as the other."))
    if len(vids) > 1 and not shared_any:
        out.append(_mf("Cross-file", "Informational", "Moderate", "No shared footage between the videos",
            f"None of the {len(vids)} videos contains frames matching another (sampled at 1 frame/s; colour/brightness-"
            "invariant comparison). They appear to come from different recordings."))
    # 3. shared audio passages
    auds = [r for r in results if r.get("media_type") == "audio" and r.get("_fp") and len(r["_fp"]["v"]) >= 40]
    shared_a = False
    W = 30
    for i in range(len(auds)):
        for j in range(i + 1, len(auds)):
            A, B = auds[i]["_fp"]["v"], auds[j]["_fp"]["v"]
            wa = np.stack([A[k:k+W].flatten() for k in range(0, len(A) - W, 3)]); wb = np.stack([B[k:k+W].flatten() for k in range(0, len(B) - W, 3)])
            va_ = wa.std(axis=1) > 0.4; vb_ = wb.std(axis=1) > 0.4
            if not va_.any() or not vb_.any(): continue
            C = _norm_rows(wa[va_]) @ _norm_rows(wb[vb_]).T
            if C.max() >= 0.985:
                shared_a = True
                ia, ib = np.unravel_index(C.argmax(), C.shape)
                ta = np.where(va_)[0][ia] * 3 * 0.1; tb = np.where(vb_)[0][ib] * 3 * 0.1
                out.append(_mf("Cross-file", "High", "Moderate", "Shared audio passage between two recordings",
                    f"{names[id(auds[i])]} @≈{ta:.1f}s and {names[id(auds[j])]} @≈{tb:.1f}s contain a near-identical 3-second "
                    f"spectrogram pattern (correlation {C.max():.3f}). Natural speech never repeats itself that closely."))
    if len(auds) > 1 and not shared_a:
        out.append(_mf("Cross-file", "Informational", "Moderate", "No shared audio passages between recordings",
            f"No 3-second passage of any of the {len(auds)} audio files matches another file."))
    # 4. common export pipeline / provenance groups
    def group(kind, keyfn, label):
        g = {}
        for r in results:
            if r.get("media_type") == kind:
                g.setdefault(keyfn(r["metadata"]), []).append(r)
        for k, rs in g.items():
            if len(rs) >= 2 and k is not None:
                out.append(_mf("Cross-file", "Informational", "Moderate", f"{len(rs)} {label} share one encoding pipeline",
                    f"{', '.join(names[id(r)] for r in rs)} have identical technical fingerprints ({k}). Files produced by "
                    "the same tool/service batch look alike" + ("; none is a native DVR/camera export." if kind == "video" else
                    " (for voice clips: typical of one TTS service / batch job).")))
    group("video", lambda m: (f"{m.get('Video codec')}, {m.get('Resolution')}, {m.get('Frame rate')} fps, encoder {m.get('Encoder')}, "
                              f"{m.get('Export signature', 'no export signature')}") if m.get("Export signature") else None, "videos")
    group("audio", lambda m: f"{m.get('Codec')}, {m.get('Channels (source)')} ch, {m.get('Bit rate (kb/s)')} kb/s, "
                             f"{m.get('Sample rate (Hz)')} Hz, encoder {m.get('Encoder tag', 'n/a')}", "audio files")
    # 5. creation-time sequence
    seq = []
    for r in results:
        ts = r.get("timestamps") or {}
        for key in ("Container creation", "DateTimeOriginal", "Document created"):
            v = ts.get(key)
            if v and v != "n/a":
                d = _parse_exif_dt(str(v).replace("T", " ").replace("Z", "")[:19])
                if d: seq.append((d, names[id(r)], key)); break
    if len(seq) >= 2:
        seq.sort()
        out.append(_mf("Cross-file", "Informational", "High", "Creation-time sequence (all evidence types)",
            " → ".join(f"{n} ({d:%Y-%m-%d %H:%M})" for d, n, _ in seq) +
            ". Compare with the claimed order of events: a file described as the original should not have been created "
            "after copies derived from it."))
    return out


def media_report_html(results: List[Dict], case_label: str = "", examiner: str = "", cross=None) -> str:
    """Self-contained forensic findings report (HTML) with scores, evidence and limitations."""
    esc = html.escape
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sev_col = {"Critical": "#ff1744", "High": "#ff5252", "Review": "#ffab40",
               "Informational": "#4fc3f7", "Not determined": "#9e9e9e"}
    parts = [f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>CyberDrishti Media Forensic Report</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;background:#f4f6fa;color:#1c2733;margin:0}}
.wrap{{max-width:1100px;margin:auto;padding:24px}}h1{{margin:0;color:#0b3d6e}}h2{{color:#0b3d6e;border-bottom:2px solid #0b3d6e;padding-bottom:4px}}
.card{{background:#fff;border:1px solid #d0d7e2;border-radius:8px;padding:16px;margin:16px 0;box-shadow:0 1px 3px rgba(0,0,0,.06)}}
table{{border-collapse:collapse;width:100%;font-size:13px}}td,th{{border:1px solid #dde3ec;padding:6px 8px;text-align:left;vertical-align:top}}th{{background:#eaf0f8}}
.badge{{display:inline-block;padding:2px 8px;border-radius:10px;color:#fff;font-size:12px;font-weight:600}}
.score{{font-size:36px;font-weight:800}}.bar{{background:#e3e9f1;border-radius:6px;height:12px;overflow:hidden}}.bar>div{{height:100%}}
code{{background:#eef2f7;padding:1px 4px;border-radius:3px;font-size:12px;word-break:break-all}}
.warn{{background:#fff8e1;border-left:4px solid #ffab40;padding:10px;font-size:13px}}img{{max-width:100%;border:1px solid #ccd}}
</style></head><body><div class="wrap">
<h1>🛡️ CyberDrishti — Digital Media Forensic Report</h1>
<div>{esc(ORG_NAME)} • Generated {now}{(' • Case: ' + esc(case_label)) if case_label else ''}{(' • Examiner: ' + esc(examiner)) if examiner else ''}</div>
<div class="card" style="font-size:12px"><b>Analysis engines:</b> {esc(environment_summary())}</div>
<div class="warn card"><b>Important:</b> automated findings are <i>indicators</i> with stated confidence levels, not
proof of manipulation or of authenticity. They must be reviewed and corroborated by a qualified forensic examiner
before use in judicial proceedings.</div>"""]
    # summary
    parts.append("<h2>Summary</h2><div class='card'><table><tr><th>File</th><th>Type</th><th>SHA-256</th><th>Risk score</th><th>Assessment</th><th>Findings ≥ Review</th></tr>")
    for r in results:
        k = r["risk"]; col = "#d32f2f" if k["score"] >= 60 else "#f57c00" if k["score"] >= 30 else "#388e3c"
        n_f = sum(1 for f in r["findings"] if SEV_ORDER.get(f["severity"], 0) >= 2)
        parts.append(f"<tr><td>{esc(os.path.basename(r['path']))}</td><td>{r['media_type']}</td>"
                     f"<td><code>{esc(r.get('sha256',''))}</code></td><td><b style='color:{col}'>{k['score']}/100</b></td>"
                     f"<td>{k['label']}</td><td>{n_f}</td></tr>")
    parts.append("</table></div>")
    if cross is None: cross = cross_file_analysis(results) if len(results) > 1 else []
    if cross:
        parts.append("<h2>Cross-file analysis</h2><div class='card'><table><tr><th>Severity</th><th>Confidence</th><th>Finding</th><th>Evidence</th></tr>")
        for f in cross:
            c = sev_col.get(f["severity"], "#777")
            parts.append(f"<tr><td><span class='badge' style='background:{c}'>{esc(f['severity'])}</span></td><td>{esc(f['confidence'])}</td>"
                         f"<td><b>{esc(f['finding'])}</b></td><td>{esc(f['evidence'])}</td></tr>")
        parts.append("</table></div>")
    corr = correlate_timestamps(results)
    if corr and len(results) > 1:
        parts.append("<h2>Cross-artifact timeline</h2><div class='card'><table><tr><th>From</th><th>To</th><th>Gap</th></tr>")
        for c in corr: parts.append(f"<tr><td>{esc(c['from'])}</td><td>{esc(c['to'])}</td><td>{c['gap_s']/60:.1f} min</td></tr>")
        parts.append("</table></div>")
    for r in results:
        k = r["risk"]; col = "#d32f2f" if k["score"] >= 60 else "#f57c00" if k["score"] >= 30 else "#388e3c"
        parts.append(f"<h2>{esc(os.path.basename(r['path']))} <small>({r['media_type']})</small></h2><div class='card'>")
        parts.append(f"<div class='score' style='color:{col}'>{k['score']}/100 <small style='font-size:16px'>{k['label']}</small></div>"
                     f"<div class='bar'><div style='width:{k['score']}%;background:{col}'></div></div>")
        parts.append(f"<p>SHA-256: <code>{esc(r.get('sha256',''))}</code> • analysed {esc(r.get('analyzed_at',''))}</p>")
        parts.append("<h3>Findings</h3><table><tr><th>Severity</th><th>Confidence</th><th>Category</th><th>Finding</th><th>Supporting evidence</th></tr>")
        for f in sorted(r["findings"], key=lambda f: -SEV_ORDER.get(f["severity"], 0)):
            c = sev_col.get(f["severity"], "#777")
            parts.append(f"<tr><td><span class='badge' style='background:{c}'>{esc(f['severity'])}</span></td><td>{esc(f['confidence'])}</td>"
                         f"<td>{esc(f['category'])}</td><td><b>{esc(f['finding'])}</b></td><td>{esc(f['evidence'])}</td></tr>")
        parts.append("</table>")
        if r.get("suspicious_segments"):
            parts.append("<h3>Suspicious audio segments</h3><table><tr><th>Start (s)</th><th>End (s)</th><th>Score</th><th>Reason</th></tr>")
            for s in r["suspicious_segments"]: parts.append(f"<tr><td>{s['start']}</td><td>{s['end']}</td><td>{s['score']}</td><td>{esc(s['reason'])}</td></tr>")
            parts.append("</table>")
        if r.get("voice_assessment"):
            va_ = r["voice_assessment"]
            parts.append(f"<h3>Voice assessment (heuristic): <b>{esc(va_['verdict'])}</b> — synthetic likelihood {va_['likelihood']:.2f}</h3>")
        if r.get("clock_jumps"):
            parts.append("<h3>Burned-in clock jumps</h3><table><tr><th>Video time</th><th>Clock before</th><th>Clock after</th><th>Jump</th></tr>")
            for j in r["clock_jumps"]:
                parts.append(f"<tr><td>{j['video_t_before']}–{j['video_t_after']} s</td><td>{esc(j['clock_before'])}</td><td>{esc(j['clock_after'])}</td><td>{j['delta_s']:+.0f} s</td></tr>")
            parts.append("</table>")
        if r.get("ai_voice_indicators"):
            parts.append("<h3>Synthetic-voice indicators (weak)</h3><table><tr><th>Indicator</th><th>Value</th><th>Flagged</th><th>Note</th></tr>")
            for i in r["ai_voice_indicators"]:
                parts.append(f"<tr><td>{esc(i['indicator'])}</td><td>{esc(i['value'])}</td><td>{'⚠️' if i['flagged'] else '—'}</td><td>{esc(i['note'])}</td></tr>")
            parts.append("</table>")
        if r.get("timeline_events"):
            parts.append("<h3>Event timeline</h3><table><tr><th>Time (s)</th><th>Event</th><th>Severity</th></tr>")
            for e in r["timeline_events"][:80]: parts.append(f"<tr><td>{e['t']:.1f}</td><td>{esc(e['type'])}</td><td>{esc(e['severity'])}</td></tr>")
            parts.append("</table>")
        if r.get("voice_windows"):
            parts.append("<h3>Voice provenance by window</h3><table><tr><th>Start</th><th>End</th><th>Label</th><th>Pause floor (dB)</th><th>Contrast (dB)</th></tr>")
            for w_ in r["voice_windows"]: parts.append(f"<tr><td>{w_['start']}</td><td>{w_['end']}</td><td>{esc(w_['label'])}</td><td>{w_['floor_db']}</td><td>{w_['contrast_db']}</td></tr>")
            parts.append("</table>")
        if r.get("gaps"):
            parts.append("<h3>Timeline gaps (missing frames)</h3><table><tr><th>Before frame</th><th>At (s)</th><th>Gap ms</th><th>≈ missing frames</th></tr>")
            for g in r["gaps"][:60]: parts.append(f"<tr><td>{g['before_frame']}</td><td>{g['at_time_s']}</td><td>{g['gap_ms']}</td><td>{g['estimated_missing_frames']}</td></tr>")
            parts.append("</table>")
        if r.get("heatmap") and os.path.exists(r["heatmap"]):
            import base64
            with open(r["heatmap"], "rb") as fh: b64 = base64.b64encode(fh.read()).decode()
            parts.append(f"<h3>ELA heat-map (white boxes = outlier tiles)</h3><img src='data:image/png;base64,{b64}'>")
        if r.get("standard_metadata"):
            parts.append("<h3>Standard metadata record</h3><table>")
            for kx, vx in r["standard_metadata"].items():
                parts.append(f"<tr><th style='width:240px'>{esc(kx)}</th><td>{esc(str(vx)) or '—'}</td></tr>")
            parts.append("</table>")
        parts.append("<h3>Metadata</h3><table>")
        for kx, vx in r["metadata"].items(): parts.append(f"<tr><th style='width:240px'>{esc(str(kx))}</th><td>{esc(str(vx))}</td></tr>")
        parts.append("</table>")
        if r.get("compression"):
            parts.append("<h3>JPEG compression analysis</h3><table>")
            for kx, vx in r["compression"].items(): parts.append(f"<tr><th style='width:240px'>{esc(str(kx))}</th><td>{esc(str(vx))}</td></tr>")
            parts.append("</table>")
        parts.append("<h3>Limitations</h3><ul>" + "".join(f"<li>{esc(l)}</li>" for l in r.get("limitations", [])) + "</ul></div>")
    parts.append("<p style='color:#667;font-size:12px'>Generated by CyberDrishti. All hashes computed with SHA-256 at analysis time.</p></div></body></html>")
    return "".join(parts)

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


class MediaTimelineWidget(QWidget):
    """Paints an audio waveform / video frame-difference trace with suspicious ranges highlighted."""
    def __init__(self, parent=None):
        super().__init__(parent); self._r = None
        self.setStyleSheet("background:#020810;")

    def set_result(self, r): self._r = r; self.update()

    def paintEvent(self, ev):
        p = QPainter(self); p.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), self.height()
        p.fillRect(0, 0, w, h, QColor("#020810"))
        r = self._r
        if not r or r.get("media_type") not in ("audio", "video"):
            p.setPen(QColor("#7a9bb5")); p.drawText(self.rect(), Qt.AlignCenter,
                "Waveform / frame timeline appears here for audio and video evidence"); return
        mid = h // 2; margin = 6
        if r["media_type"] == "audio":
            env = r.get("envelope") or []; dur = max(r.get("duration", 1), 0.001)
            for s in r.get("suspicious_segments", []):
                x0 = int(s["start"] / dur * w); x1 = max(x0 + 3, int(s["end"] / dur * w))
                c = QColor(255, 68, 68, 90 if s["score"] >= 0.7 else 60); p.fillRect(x0, 0, x1 - x0, h, c)
            p.setPen(QPen(QColor("#00d4ff"), 1))
            for i, a in enumerate(env):
                x = int(i / max(1, len(env)) * w); amp = int(a * (mid - margin)); p.drawLine(x, mid - amp, x, mid + amp)
            p.setPen(QColor("#ffd700")); p.drawText(8, 14, f"Audio waveform — red bands = suspicious segments ({len(r.get('suspicious_segments', []))})")
            p.setPen(QColor("#7a9bb5")); p.drawText(w - 90, h - 6, f"{dur:.1f} s")
        else:
            fd = r.get("series", {}).get("frame_diff") or []
            if not fd: return
            n = len(fd); mx = max(max(fd), 1e-6)
            pts_ms = r.get("series", {}).get("pts_ms") or []
            def X(i): return int(i / max(1, n) * w)
            for g in r.get("gaps", []):
                x = X(g["before_frame"] - 1); p.fillRect(x - 1, 0, 3, h, QColor(255, 171, 64, 170))
            for a, b in r.get("duplicate_runs", []):
                p.fillRect(X(a - 1), 0, max(3, X(b) - X(a - 1)), h, QColor(180, 80, 255, 90))
            for f_ in r.get("inserted_frames", []):
                p.fillRect(X(f_ - 1) - 1, 0, 3, h, QColor(255, 68, 68, 180))
            p.setPen(QPen(QColor("#00e676"), 1)); prev = None
            step = max(1, n // (w * 2))
            for i in range(0, n, step):
                y = h - margin - int(fd[i] / mx * (h - 2 * margin)); pt = (X(i), y)
                if prev: p.drawLine(prev[0], prev[1], pt[0], pt[1])
                prev = pt
            p.setPen(QColor("#ffd700"))
            p.drawText(8, 14, "Inter-frame change — orange = time gaps, purple = duplicated, red = inserted")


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
               ("🔬","Media Forensics Lab",11),("📄","Report Generator",9),("⚙️","Settings",10)]
        self._nav_btns = []
        for icon,label,idx in nav:
            btn = QPushButton(f"  {icon}  {label}")
            btn.setObjectName("NavButton"); btn.setCheckable(True); btn.setFixedHeight(44)
            btn.setProperty("page", idx)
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
        for b in self._nav_btns: b.setChecked(b.property("page")==idx)
        self._pages.setCurrentIndex(idx)
        if idx==0: self._refresh_dashboard()
        elif idx==1: self._refresh_evidence()
        elif idx==2: self._refresh_custody()

    def _add_all_pages(self):
        for fn in [self._pg_dashboard, self._pg_evidence, self._pg_custody,
                   self._pg_apk, self._pg_cdr, self._pg_ai,
                   self._pg_malware, self._pg_network, self._pg_image,
                   self._pg_report, self._pg_settings, self._pg_media_lab]:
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
                ("🔬 Media Forensics",None,lambda:self._go(11)),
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
    # PAGE 11 — MEDIA FORENSICS LAB (image • video/CCTV • audio • timestamps)
    # ────────────────────────────────────────────────────────────────────────
    def _pg_media_lab(self):
        self._media_results = []          # list of result dicts
        pg = QWidget(); vl = QVBoxLayout(pg)
        vl.setContentsMargins(20, 16, 20, 16); vl.setSpacing(10)
        vl.addWidget(sec_hdr("🔬", "Media Forensics Lab / मीडिया फोरेंसिक — Image • CCTV Video • Audio • Timestamps", C_ACCENT1))

        # Engine status strip (so a missing tool is visible instead of silently changing the results)
        env = environment_report(); bad = [k for k, v in env.items() if not v["ok"]]
        self._ml_env = QLabel(("✅ All analysis engines available" if not bad else
                               "⚠️ Limited mode — missing: " + ", ".join(bad) + "  (click 🧰 Engines for the fix)"))
        self._ml_env.setStyleSheet(f"color:{'#00e676' if not bad else '#ffab40'};font-size:11px;background:transparent")
        self._ml_env.setWordWrap(True); vl.addWidget(self._ml_env)

        # Input row
        fr = QHBoxLayout()
        self._ml_inp = QLineEdit()
        self._ml_inp.setPlaceholderText("Select image / video / audio evidence (multiple files allowed)…")
        bb = QPushButton("Browse…"); bb.clicked.connect(self._ml_browse)
        bf = QPushButton("📂 Folder"); bf.clicked.connect(self._ml_browse_folder)
        self._ml_btn = QPushButton("🔬 Analyze"); self._ml_btn.setObjectName("PrimaryButton")
        self._ml_btn.clicked.connect(self._ml_run)
        be = QPushButton("🧰 Engines"); be.clicked.connect(self._ml_show_env)
        fr.addWidget(self._ml_inp, 1); fr.addWidget(bb); fr.addWidget(bf); fr.addWidget(be); fr.addWidget(self._ml_btn)
        vl.addLayout(fr)
        self._ml_prog = QProgressBar(); self._ml_prog.setVisible(False); vl.addWidget(self._ml_prog)

        # Dashboard stat cards
        cr = QHBoxLayout(); cr.setSpacing(10)
        self._ml_c_files = StatCard("📁", 0, "Files Analysed", C_ACCENT1)
        self._ml_c_high  = StatCard("🚨", 0, "High-Suspicion", C_DANGER)
        self._ml_c_mod   = StatCard("⚠️", 0, "Moderate", C_WARN)
        self._ml_c_find  = StatCard("🔎", 0, "Findings (Review+)", C_GOLD)
        self._ml_c_avg   = StatCard("📊", "—", "Mean Risk Score", C_SUCCESS)
        self._ml_c_mm    = StatCard("🔀", 0, "Mismatches", C_WARN)
        for c in (self._ml_c_files, self._ml_c_high, self._ml_c_mod, self._ml_c_find, self._ml_c_mm, self._ml_c_avg):
            c.setFixedHeight(96); cr.addWidget(c)
        vl.addLayout(cr)

        sp = QSplitter(Qt.Horizontal)
        # Queue table
        lw = QWidget(); ll = QVBoxLayout(lw); ll.setContentsMargins(0, 0, 0, 0)
        ll.addWidget(QLabel("📋 Evidence queue (click a row):", styleSheet="color:#7a9bb5;background:transparent"))
        self._ml_tbl = QTableWidget(0, 4)
        self._ml_tbl.setHorizontalHeaderLabels(["File", "Type", "Risk", "Assessment / verdict"])
        self._ml_tbl.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        for _c in (1, 2, 3): self._ml_tbl.horizontalHeader().setSectionResizeMode(_c, QHeaderView.ResizeToContents)
        self._ml_tbl.setEditTriggers(QTableWidget.NoEditTriggers)
        self._ml_tbl.setSelectionBehavior(QTableWidget.SelectRows)
        self._ml_tbl.itemSelectionChanged.connect(self._ml_show_selected)
        ll.addWidget(self._ml_tbl, 1)
        self._ml_log = QTextEdit(); self._ml_log.setObjectName("LogPanel"); self._ml_log.setReadOnly(True)
        self._ml_log.setMaximumHeight(120); ll.addWidget(self._ml_log)

        # Detail tabs
        tabs = QTabWidget(); self._ml_tabs = tabs
        # Findings
        self._ml_tbl_find = QTableWidget(0, 5)
        self._ml_tbl_find.setHorizontalHeaderLabels(["Severity", "Confidence", "Category", "Finding", "Supporting evidence"])
        self._ml_tbl_find.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        for _c in (0, 1, 2): self._ml_tbl_find.horizontalHeader().setSectionResizeMode(_c, QHeaderView.ResizeToContents)
        self._ml_tbl_find.setColumnWidth(3, 230)
        self._ml_tbl_find.setEditTriggers(QTableWidget.NoEditTriggers); self._ml_tbl_find.setWordWrap(True)
        tabs.addTab(self._ml_tbl_find, "🔎 Findings")
        # Visual
        vw = QWidget(); vv = QVBoxLayout(vw); vv.setContentsMargins(4, 4, 4, 4)
        self._ml_plot = MediaTimelineWidget(); self._ml_plot.setMinimumHeight(170); vv.addWidget(self._ml_plot)
        self._ml_img = QLabel("Select a result to view ELA heat-map"); self._ml_img.setAlignment(Qt.AlignCenter)
        self._ml_img.setStyleSheet("background:#020810;border:1px solid #1a3050;color:#7a9bb5")
        sa = QScrollArea(); sa.setWidgetResizable(True); sa.setWidget(self._ml_img); vv.addWidget(sa, 1)
        tabs.addTab(vw, "📈 Visual / Timeline")
        # Segments & frames
        self._ml_tbl_seg = QTableWidget(0, 4)
        self._ml_tbl_seg.setHorizontalHeaderLabels(["Start / Frame", "End / Time", "Score / Gap", "Reason / Detail"])
        self._ml_tbl_seg.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self._ml_tbl_seg.setEditTriggers(QTableWidget.NoEditTriggers)
        tabs.addTab(self._ml_tbl_seg, "🎯 Suspicious Segments")
        # Metadata
        self._ml_tbl_meta = QTableWidget(0, 2)
        self._ml_tbl_meta.setHorizontalHeaderLabels(["Property", "Value"])
        self._ml_tbl_meta.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self._ml_tbl_meta.setEditTriggers(QTableWidget.NoEditTriggers)
        tabs.addTab(self._ml_tbl_meta, "🧾 Metadata / EXIF / GPS")
        # Standard metadata record (15 evidence fields)
        self._ml_tbl_std = QTableWidget(0, 2)
        self._ml_tbl_std.setHorizontalHeaderLabels(["Field", "Value"])
        self._ml_tbl_std.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self._ml_tbl_std.setEditTriggers(QTableWidget.NoEditTriggers)
        tabs.addTab(self._ml_tbl_std, "📋 Standard Metadata")
        # Cross-file
        self._ml_tbl_x = QTableWidget(0, 4)
        self._ml_tbl_x.setHorizontalHeaderLabels(["Severity", "Confidence", "Finding", "Evidence"])
        self._ml_tbl_x.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self._ml_tbl_x.setColumnWidth(2, 240); self._ml_tbl_x.setWordWrap(True)
        self._ml_tbl_x.setEditTriggers(QTableWidget.NoEditTriggers)
        tabs.addTab(self._ml_tbl_x, "🔗 Cross-File")
        # Timestamps
        self._ml_tbl_ts = QTableWidget(0, 2)
        self._ml_tbl_ts.setHorizontalHeaderLabels(["Source", "Value / Gap"])
        self._ml_tbl_ts.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self._ml_tbl_ts.setEditTriggers(QTableWidget.NoEditTriggers)
        tabs.addTab(self._ml_tbl_ts, "🕒 Timestamps")
        # AI voice indicators
        self._ml_tbl_ai = QTableWidget(0, 4)
        self._ml_tbl_ai.setHorizontalHeaderLabels(["Indicator", "Value", "Flag", "Interpretation"])
        self._ml_tbl_ai.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self._ml_tbl_ai.setEditTriggers(QTableWidget.NoEditTriggers)
        tabs.addTab(self._ml_tbl_ai, "🎙️ Voice Indicators")
        # AI summary
        self._ml_txt_ai = QTextEdit(); self._ml_txt_ai.setObjectName("AiPanel"); self._ml_txt_ai.setReadOnly(True)
        self._ml_txt_ai.setPlaceholderText("Click 'AI Summary' to have Gemini explain the findings in plain language…")
        tabs.addTab(self._ml_txt_ai, "🤖 AI Interpretation")

        sp.addWidget(lw); sp.addWidget(tabs); sp.setSizes([470, 800]); vl.addWidget(sp, 1)

        # Action row
        br = QHBoxLayout()
        b1 = QPushButton("📄 Export HTML Report"); b1.setObjectName("GoldButton"); b1.clicked.connect(self._ml_export_html)
        b2 = QPushButton("🧾 Export JSON"); b2.clicked.connect(self._ml_export_json)
        b2b = QPushButton("📊 Export Metadata CSV"); b2b.clicked.connect(self._ml_export_csv)
        b3 = QPushButton("🤖 AI Summary"); b3.setObjectName("AiButton"); b3.clicked.connect(self._ml_ai_summary)
        b4 = QPushButton("🧹 Clear"); b4.clicked.connect(self._ml_clear)
        for b in (b1, b2, b2b, b3): br.addWidget(b)
        br.addStretch(); br.addWidget(b4); vl.addLayout(br)

        cap = QLabel("⚖️ Findings are triage indicators with confidence levels — not proof of manipulation. "
                     "Corroborate with a qualified forensic examiner.")
        cap.setStyleSheet("color:#ffab40;font-size:11px;background:transparent"); cap.setWordWrap(True)
        vl.addWidget(cap)
        return pg

    # -- input helpers
    def _ml_show_env(self):
        env = environment_report()
        lines = [f"{'✅' if v['ok'] else '❌'}  {k}: {v['detail']}" for k, v in env.items()]
        fixes = sorted({v["fix"] for v in env.values() if not v["ok"] and v["fix"]})
        pkgs = " ".join(sorted({p for f in fixes for p in f.replace("pip install", "").split()}))
        msg = "\n".join(lines)
        if fixes: msg += "\n\nTo enable everything, run in a terminal:\n    pip install " + pkgs
        QMessageBox.information(self, "Analysis engines", msg)

    def _ml_browse(self):
        files, _ = QFileDialog.getOpenFileNames(
            self, "Select evidence files", "",
            "All evidence (*);;Images (*.jpg *.jpeg *.png *.tif *.tiff *.bmp *.webp *.gif *.heic);;"
            "Video (*.mp4 *.avi *.mov *.mkv *.webm *.dav *.wmv *.3gp *.mpg *.mpeg);;"
            "Audio (*.wav *.mp3 *.m4a *.aac *.flac *.ogg *.opus *.amr);;"
            "Documents (*.pdf *.doc *.docx *.xls *.xlsx *.ppt *.pptx *.rtf *.odt *.ods *.csv *.txt *.json *.xml *.html);;"
            "Archives / other (*.zip *.rar *.7z *.apk *.jar *.exe *.dll *.db *.sqlite)")
        if files: self._ml_inp.setText(";".join(files))

    def _ml_browse_folder(self):
        d = QFileDialog.getExistingDirectory(self, "Select evidence folder")
        if not d: return
        files = [os.path.join(d, f) for f in sorted(os.listdir(d))
                 if os.path.isfile(os.path.join(d, f)) and not f.startswith(("~$", ".")) and not f.lower().endswith((".tmp", ".part"))]
        self._ml_inp.setText(";".join(files))

    def _ml_logmsg(self, m):
        self._ml_log.append(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {m}")

    def _ml_run(self):
        paths = [p.strip() for p in self._ml_inp.text().split(";") if p.strip()]
        paths = [p for p in paths if os.path.isfile(p)]
        if not paths:
            QMessageBox.warning(self, "Media Lab", "Select one or more valid evidence files."); return
        self._ml_btn.setEnabled(False); self._ml_prog.setVisible(True); self._ml_prog.setRange(0, 100)
        self._ml_prog.setValue(0)
        w = WorkerThread(self._ml_worker, paths)
        w.progress_signal.connect(lambda p, m: (self._ml_prog.setValue(max(0, min(100, p))), self._ml_logmsg(m)))
        w.finished_signal.connect(self._ml_done); w.error_signal.connect(self._ml_failed)
        self._start_worker(w)

    def _ml_worker(self, paths, progress_callback=None):
        out = []
        for i, p in enumerate(paths):
            base = int(i * 100 / len(paths)); span = 100 / len(paths)
            cb = (lambda pct, msg, b=base, s=span, nm=os.path.basename(p):
                  progress_callback(int(b + pct * s / 100), f"{nm}: {msg}")) if progress_callback else None
            if progress_callback: progress_callback(base, f"Analysing {os.path.basename(p)}…")
            try:
                out.append(analyze_media(p, progress=cb))
            except Exception as e:
                out.append({"media_type": detect_media_type(p), "path": os.path.abspath(p), "sha256": "",
                            "metadata": {}, "findings": [_mf("Error", "Not determined", "None", "Analysis failed", str(e))],
                            "risk": {"score": 0, "label": "ERROR"}, "limitations": []})
        return out

    def _ml_failed(self, err):
        self._ml_btn.setEnabled(True); self._ml_prog.setVisible(False)
        QMessageBox.warning(self, "Media analysis failed", err)

    def _ml_done(self, results):
        self._ml_btn.setEnabled(True); self._ml_prog.setValue(100)
        QTimer.singleShot(600, lambda: self._ml_prog.setVisible(False))
        self._media_results.extend(results)
        self._ml_refresh()
        for r in results: self.log(f"🔬 Media analysed: {os.path.basename(r['path'])} → risk {r['risk']['score']}")
        # custody trail: if file hash matches a vault item, log the examination
        try:
            for r in results:
                for ev in self.vault.get_all_evidence():
                    if r.get("sha256") and ev.get("sha256") == r["sha256"]:
                        self.vault.log_custody(ev["evidence_id"], "MEDIA FORENSIC ANALYSIS", "CyberDrishti",
                            f"Risk {r['risk']['score']}/100 ({r['risk']['label']}); "
                            f"{sum(1 for f in r['findings'] if SEV_ORDER.get(f['severity'],0) >= 2)} indicators")
        except Exception as e: logger.debug("custody log: %s", e)

    def _ml_refresh(self):
        R = self._media_results
        self._ml_tbl.setRowCount(0)
        for r in R:
            row = self._ml_tbl.rowCount(); self._ml_tbl.insertRow(row)
            sc = r["risk"]["score"]; col = C_DANGER if sc >= 60 else C_WARN if sc >= 30 else C_SUCCESS
            self._ml_tbl.setItem(row, 0, QTableWidgetItem(os.path.basename(r["path"])))
            self._ml_tbl.setItem(row, 1, QTableWidgetItem({"image": "🖼️ Image", "video": "🎥 Video", "audio": "🎙️ Audio", "document": "📄 Document", "text": "📝 Text/Data", "archive": "🗜️ Archive", "executable": "⚙️ Executable", "database": "🗄️ Database", "empty": "⚪ Empty"}.get(r["media_type"], r["media_type"])))
            self._ml_tbl.setItem(row, 2, color_item(f"{sc}/100", col))
            self._ml_tbl.setItem(row, 3, color_item((r.get("voice_assessment") or {}).get("verdict", r["risk"]["label"]) if r["media_type"] == "audio" else r["risk"]["label"], col))
        self._ml_cross = cross_file_analysis(R) if len(R) > 1 else []
        sev_col = {"Critical": C_CRITICAL, "High": C_DANGER, "Review": C_WARN, "Informational": C_ACCENT1, "Not determined": C_TEXT_DIM}
        tx = self._ml_tbl_x; tx.setRowCount(0)
        for f in self._ml_cross:
            i = tx.rowCount(); tx.insertRow(i)
            tx.setItem(i, 0, color_item(f["severity"], sev_col.get(f["severity"], C_TEXT))); tx.setItem(i, 1, QTableWidgetItem(f["confidence"]))
            tx.setItem(i, 2, QTableWidgetItem(f["finding"])); tx.setItem(i, 3, QTableWidgetItem(f["evidence"]))
        tx.resizeRowsToContents()
        self._ml_c_files.set_value(len(R))
        self._ml_c_high.set_value(sum(1 for r in R if r["risk"]["score"] >= 60))
        self._ml_c_mod.set_value(sum(1 for r in R if 30 <= r["risk"]["score"] < 60))
        self._ml_c_find.set_value(sum(1 for r in R for f in r["findings"] if SEV_ORDER.get(f["severity"], 0) >= 2))
        self._ml_c_avg.set_value(f"{sum(r['risk']['score'] for r in R)/len(R):.0f}" if R else "—")
        self._ml_c_mm.set_value(sum(1 for r in R for f in r["findings"] if f["category"] == "Mismatch" and SEV_ORDER.get(f["severity"], 0) >= 2))
        if R and not self._ml_tbl.selectedItems(): self._ml_tbl.selectRow(len(R) - 1)

    def _ml_current(self):
        rows = self._ml_tbl.selectionModel().selectedRows() if self._ml_tbl.selectionModel() else []
        if not rows or rows[0].row() >= len(self._media_results): return None
        return self._media_results[rows[0].row()]

    def _ml_show_selected(self):
        r = self._ml_current()
        if not r: return
        sev_col = {"Critical": C_CRITICAL, "High": C_DANGER, "Review": C_WARN, "Informational": C_ACCENT1, "Not determined": C_TEXT_DIM}
        t = self._ml_tbl_find; t.setRowCount(0)
        for f in sorted(r["findings"], key=lambda f: -SEV_ORDER.get(f["severity"], 0)):
            i = t.rowCount(); t.insertRow(i)
            t.setItem(i, 0, color_item(f["severity"], sev_col.get(f["severity"], C_TEXT)))
            t.setItem(i, 1, QTableWidgetItem(f["confidence"])); t.setItem(i, 2, QTableWidgetItem(f["category"]))
            t.setItem(i, 3, QTableWidgetItem(f["finding"])); t.setItem(i, 4, QTableWidgetItem(f["evidence"]))
        t.resizeRowsToContents()
        # metadata
        t = self._ml_tbl_meta; t.setRowCount(0)
        for k, v in list(r["metadata"].items()) + [(f"[JPEG] {k}", v) for k, v in (r.get("compression") or {}).items()]:
            i = t.rowCount(); t.insertRow(i); t.setItem(i, 0, QTableWidgetItem(str(k))); t.setItem(i, 1, QTableWidgetItem(str(v)))
        # standard record
        t = self._ml_tbl_std; t.setRowCount(0)
        for k, v in (r.get("standard_metadata") or {}).items():
            i = t.rowCount(); t.insertRow(i)
            t.setItem(i, 0, QTableWidgetItem(k)); t.setItem(i, 1, QTableWidgetItem(str(v) if v != "" else "—"))
        # timestamps
        t = self._ml_tbl_ts; t.setRowCount(0)
        for k, v in (r.get("timestamps") or {}).items():
            i = t.rowCount(); t.insertRow(i); t.setItem(i, 0, QTableWidgetItem(str(k))); t.setItem(i, 1, QTableWidgetItem(str(v)))
        if len(self._media_results) > 1:
            for c in correlate_timestamps(self._media_results):
                i = t.rowCount(); t.insertRow(i)
                t.setItem(i, 0, QTableWidgetItem(f"{c['from']} → {c['to']}"))
                t.setItem(i, 1, QTableWidgetItem(f"{c['gap_s']/60:.1f} min between embedded capture times"))
        # segments / frames
        t = self._ml_tbl_seg; t.setRowCount(0)
        def addrow(a, b, c, d):
            i = t.rowCount(); t.insertRow(i)
            for j, v in enumerate((a, b, c, d)): t.setItem(i, j, QTableWidgetItem(str(v)))
        for e in r.get("timeline_events", []):
            if e["type"] != "audio break": addrow(f"{e['t']:.1f} s", "—", e["severity"], f"Video event: {e['type']}")
        for w_ in r.get("voice_windows", []):
            if w_["label"] != "uncertain": addrow(f"{w_['start']} s", f"{w_['end']} s", w_["label"], f"Voice window (floor {w_['floor_db']} dB, contrast {w_['contrast_db']} dB)")
        for s in r.get("suspicious_segments", []): addrow(f"{s['start']} s", f"{s['end']} s", s["score"], s["reason"])
        for j in r.get("clock_jumps", []): addrow(f"{j['video_t_before']} s", f"{j['video_t_after']} s", f"{j['delta_s']:+.0f} s", f"On-screen clock {j['clock_before']} → {j['clock_after']}")
        for g in r.get("gaps", [])[:300]: addrow(f"frame {g['before_frame']}", f"{g['at_time_s']} s", f"{g['gap_ms']} ms", f"≈{g['estimated_missing_frames']} missing frame(s)")
        for a, b in r.get("duplicate_runs", [])[:300]: addrow(f"frame {a}", f"frame {b}", "—", "Duplicated / frozen frames")
        for rp in r.get("replayed_frames", [])[:200]: addrow(f"frame {rp['frame']}", "—", "—", f"Matches earlier frame {rp['matches_frame']}")
        for f_ in r.get("inserted_frames", [])[:200]: addrow(f"frame {f_}", "—", "—", "Possible inserted / foreign frame")
        for n_ in r.get("nonmonotonic", [])[:200]: addrow(f"frame {n_}", "—", "—", "Non-increasing timestamp (reordering)")
        for h in (r.get("ela") or {}).get("hotspots", [])[:100]: addrow(f"x={h['x']}, y={h['y']}", f"{h['width']}×{h['height']} px", h["mean_error"], "ELA outlier tile")
        for c in r.get("copy_move", []): addrow(f"src {c['source']}", f"copy {c['copy']}", c["matches"], f"Copy-move, shift {c['shift_px']}")
        # voice indicators
        t = self._ml_tbl_ai; t.setRowCount(0)
        for ind in r.get("ai_voice_indicators", []):
            i = t.rowCount(); t.insertRow(i)
            t.setItem(i, 0, QTableWidgetItem(ind["indicator"])); t.setItem(i, 1, QTableWidgetItem(ind["value"]))
            t.setItem(i, 2, color_item("⚠ flagged" if ind["flagged"] else "normal", C_WARN if ind["flagged"] else C_SUCCESS))
            t.setItem(i, 3, QTableWidgetItem(ind["note"]))
        # visuals
        self._ml_plot.set_result(r)
        hp = r.get("heatmap")
        if hp and os.path.exists(hp):
            pm = QPixmap(hp)
            self._ml_img.setPixmap(pm.scaledToWidth(min(900, pm.width()), Qt.SmoothTransformation))
        else:
            self._ml_img.setPixmap(QPixmap()); self._ml_img.setText(
                "ELA heat-map is available for images." if r["media_type"] != "image" else "No heat-map generated.")

    # -- exports
    def _ml_export_html(self):
        if not self._media_results: QMessageBox.information(self, "Media Lab", "Analyse something first."); return
        path, _ = QFileDialog.getSaveFileName(self, "Save forensic report",
            os.path.join(os.path.expanduser("~"), f"CyberDrishti_Media_Report_{datetime.datetime.now():%Y%m%d_%H%M%S}.html"),
            "HTML (*.html)")
        if not path: return
        case = self.current_case.get("case_number", "") if isinstance(self.current_case, dict) else ""
        with open(path, "w", encoding="utf-8") as f: f.write(media_report_html(self._media_results, case, cross=getattr(self, "_ml_cross", None)))
        self.log(f"📄 Media forensic report saved: {path}")
        webbrowser.open(f"file:///{path.replace(os.sep, '/')}")

    def _ml_export_csv(self):
        imgs = [r for r in self._media_results if r.get("standard_metadata")]
        if not imgs: QMessageBox.information(self, "Media Lab", "No image metadata to export."); return
        path, _ = QFileDialog.getSaveFileName(self, "Save metadata table",
            os.path.join(os.path.expanduser("~"), f"CyberDrishti_Metadata_{datetime.datetime.now():%Y%m%d_%H%M%S}.csv"),
            "CSV (*.csv)")
        if not path: return
        standard_metadata_csv(imgs, path); self.log(f"📊 Metadata table saved: {path}")

    def _ml_export_json(self):
        if not self._media_results: return
        path, _ = QFileDialog.getSaveFileName(self, "Save findings JSON",
            os.path.join(os.path.expanduser("~"), f"CyberDrishti_Media_Findings_{datetime.datetime.now():%Y%m%d_%H%M%S}.json"),
            "JSON (*.json)")
        if not path: return
        slim = [{k: v for k, v in r.items() if k not in ("envelope", "series", "_fp")} for r in self._media_results]
        slim.append({"cross_file_analysis": getattr(self, "_ml_cross", [])})
        with open(path, "w", encoding="utf-8") as f: json.dump(slim, f, indent=2, default=str, ensure_ascii=False)
        self.log(f"🧾 Findings JSON saved: {path}")

    def _ml_ai_summary(self):
        r = self._ml_current()
        if not r: QMessageBox.information(self, "Media Lab", "Select a result first."); return
        if not self.ai.is_configured:
            self._ml_txt_ai.setPlainText("AI is offline. Configure the Gemini API key in Settings.\n\n" +
                "\n".join(f"[{f['severity']}/{f['confidence']}] {f['finding']}: {f['evidence']}" for f in r["findings"]))
            self._ml_tabs.setCurrentWidget(self._ml_txt_ai); return
        prompt = ("You are a digital-forensics examiner's assistant. Explain these automated media-forensics findings "
                  "in plain, cautious language for an investigator. Distinguish strong vs weak indicators, list benign "
                  "explanations, and recommend follow-up examinations. Never state that the media is definitely fake or "
                  "authentic.\n\n" + json.dumps({"file": os.path.basename(r["path"]), "type": r["media_type"],
                  "risk": r["risk"], "findings": r["findings"], "metadata": r["metadata"]}, default=str)[:12000])
        self._ml_txt_ai.setPlainText("⏳ Generating…"); self._ml_tabs.setCurrentWidget(self._ml_txt_ai)
        w = WorkerThread(lambda progress_callback=None: self.ai._ask(prompt))
        w.finished_signal.connect(lambda t: self._ml_txt_ai.setPlainText(str(t)))
        w.error_signal.connect(lambda e: self._ml_txt_ai.setPlainText(f"AI error: {e}"))
        self._start_worker(w)

    def _ml_clear(self):
        self._media_results = []; self._ml_refresh(); self._ml_tbl_find.setRowCount(0)
        for t in (self._ml_tbl_meta, self._ml_tbl_ts, self._ml_tbl_seg, self._ml_tbl_ai, self._ml_tbl_std, self._ml_tbl_x): t.setRowCount(0)
        self._ml_plot.set_result(None)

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
# SECTION 13B — COMMAND-LINE MODE (batch analysis without the GUI)
#   python cyberdrishti_all_in_one.py --cli  FILE [FILE ...] [--html R.html] [--json R.json] [--csv M.csv]
#   python cyberdrishti_all_in_one.py --mismatch FILE [FILE ...]
# ══════════════════════════════════════════════════════════════════════════════
def cli_main(argv: List[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="cyberdrishti", description=f"{APP_NAME} v{VERSION} — batch media forensics")
    ap.add_argument("files", nargs="+", help="evidence files or folders")
    ap.add_argument("--cli", action="store_true", help="run full analysis (image/audio/video/document)")
    ap.add_argument("--mismatch", action="store_true", help="only run mismatch detection (extension/content/codec/payload)")
    ap.add_argument("--html", help="write HTML report"); ap.add_argument("--json", help="write JSON findings")
    ap.add_argument("--csv", help="write standard image-metadata CSV"); ap.add_argument("--out-dir", default="", help="folder for heat-maps")
    a = ap.parse_args(argv)
    paths = []
    for p in a.files:
        if os.path.isdir(p): paths += [os.path.join(p, f) for f in sorted(os.listdir(p)) if os.path.isfile(os.path.join(p, f))]
        elif os.path.isfile(p): paths.append(p)
        else: print(f"[skip] not found: {p}")
    if a.mismatch:
        n = 0
        for p in paths:
            kind, label = sniff_file_type(p)
            mm = detect_mismatches(p)
            print(f"\n{os.path.basename(p)}  ->  actual: {label}")
            if not mm: print("   no mismatch detected")
            for f in mm: print(f"   [{f['severity']}/{f['confidence']}] {f['finding']} — {f['evidence']}")
            n += len(mm)
        print(f"\n{len(paths)} file(s) checked, {n} mismatch finding(s).")
        return 0
    results = []
    for p in paths:
        try:
            r = analyze_media(p, out_dir=a.out_dir)
        except Exception as e:
            print(f"[error] {os.path.basename(p)}: {e}"); continue
        results.append(r)
        extra = ""
        if r.get("voice_assessment"): extra = f" | voice: {r['voice_assessment']['verdict']} ({r['voice_assessment']['likelihood']})"
        print(f"{os.path.basename(p):<34} {r['media_type']:<9} risk {r['risk']['score']:>3}/100  {r['risk']['label']}{extra}")
        for f in sorted(r["findings"], key=lambda f: -SEV_ORDER.get(f["severity"], 0)):
            if SEV_ORDER.get(f["severity"], 0) >= 2: print(f"      [{f['severity']}/{f['confidence']}] {f['finding']}")
    cross = cross_file_analysis(results) if len(results) > 1 else []
    for c in cross: print(f"  [cross-file {c['severity']}] {c['finding']}: {c['evidence'][:160]}")
    if a.html:
        with open(a.html, "w", encoding="utf-8") as f: f.write(media_report_html(results, "", cross=cross))
        print("HTML report:", a.html)
    if a.json:
        slim = [{k: v for k, v in r.items() if k not in ("envelope", "series", "_fp")} for r in results]
        slim.append({"cross_file_analysis": cross})
        with open(a.json, "w", encoding="utf-8") as f: json.dump(slim, f, indent=2, default=str, ensure_ascii=False)
        print("JSON findings:", a.json)
    if a.csv:
        standard_metadata_csv([r for r in results if r.get("standard_metadata")], a.csv); print("Metadata CSV:", a.csv)
    return 0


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
    if any(a in ("--cli", "--mismatch") for a in sys.argv[1:]):
        sys.exit(cli_main(sys.argv[1:]))
    main()
