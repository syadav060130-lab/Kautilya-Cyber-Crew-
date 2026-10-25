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
    pip install PySide6 google-genai pandas openpyxl Pillow requests fpdf2 scapy psutil folium numpy
Video frame analysis:
    pip install opencv-python-headless
Optional: ffmpeg/ffprobe on PATH (MP3/AAC/video metadata), pytesseract + Tesseract (burned-in CCTV clock OCR)

Media-forensics notes:
  Image ELA and audio/video sequence checks are triage indicators, not proof of
  manipulation. Audio analysis currently accepts uncompressed PCM WAV only.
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
  ✅ HTML Forensic Report Generator (court-admissible)
  ✅ Bilingual Hindi + English
"""

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 1 — STANDARD LIBRARY IMPORTS
# ══════════════════════════════════════════════════════════════════════════════
import os, sys, re, io, json, csv, time, math, uuid, shutil
import struct, hashlib, sqlite3, logging, mimetypes, tempfile, zipfile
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

MEDIA_FORENSICS_PROMPT = """You are an expert digital-media forensic analyst for law enforcement. Analyze the following automated forensics findings and provide a detailed investigator report:

MEDIA FORENSICS DATA:
{media_json}

Provide your report in both ENGLISH and HINDI covering:
1. **MEDIA TYPE & INTEGRITY OVERVIEW / मीडिया प्रकार और अखंडता**
   - File type, hashes, and basic integrity status
2. **MANIPULATION FINDINGS / हेरफेर के निष्कर्ष** (for each finding: severity, what it means, likelihood of tampering)
3. **AUDIO/VIDEO TAMPERING ANALYSIS / ऑडियो/वीडियो छेड़छाड़**
   - Duplicated/missing/reordered frames or audio segments
   - Cut points, splices, copy-paste audio
   - ENF continuity, room-tone changes
4. **AI/SYNTHETIC MEDIA INDICATORS / AI/सिंथेटिक मीडिया संकेत**
   - Voice synthesis indicators
   - Deepfake video signals
   - Image AI-generation markers
5. **METADATA & TIMESTAMP ANALYSIS / मेटाडेटा और समय-स्टांप**
   - EXIF/container timestamp consistency
   - GPS coordinates validity
   - Device make/model consistency
6. **SUSPICION SCORE INTERPRETATION / संदेह स्कोर व्याख्या**: {risk_score}/100 — {risk_label}
   - What this score means for the investigation
   - Benign explanations that could produce the same signals
7. **RECOMMENDED FOLLOW-UP ACTIONS / अनुशंसित अनुवर्ती कार्रवाई**
   - Specific technical tests to confirm or rule out manipulation
   - Expert consultation recommendations
   - Legal considerations under IT Act 2000

IMPORTANT: Be factual and cautious. State confidence levels. Never conclude media is 'definitely fake' or 'definitely authentic' from automated signals alone.
"""

DEEPFAKE_PROMPT = """Analyze these digital media forensics indicators for potential deepfake / AI-generated content:

EVIDENCE:
{evidence_json}

Provide structured analysis:
1. **DEEPFAKE LIKELIHOOD / डीपफेक संभावना**: LOW / MODERATE / HIGH / INCONCLUSIVE
2. **KEY INDICATORS / मुख्य संकेत** — which signals are present and their weight
3. **TECHNICAL EXPLANATION / तकनीकी व्याख्या** — how these signals relate to AI generation
4. **ALTERNATIVE EXPLANATIONS / वैकल्पिक स्पष्टीकरण** — legitimate causes for same signals
5. **RECOMMENDED SPECIALIZED TESTS / विशेष परीक्षण** — what forensic tools/experts needed
6. **LEGAL ADMISSIBILITY NOTE / कानूनी साक्ष्य नोट** — what expert certification is needed for court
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
def _ffprobe(path):
    """Container metadata via ffprobe if available (creation_time, encoder, streams)."""
    try:
        r = subprocess.run(["ffprobe", "-v", "quiet", "-print_format", "json", "-show_format",
                            "-show_streams", path], capture_output=True, text=True, timeout=30)
        if r.returncode == 0: return json.loads(r.stdout)
    except Exception: pass
    return {}


def _find_ocr_timestamp_region(frame):
    """Return the (y0,y1,x0,x1) of a probable burned-in timestamp overlay (top/bottom strip).
    OCR is optional; if pytesseract is absent we only report presence/placement."""
    return None


def _try_ocr_timestamp(gray_crop):
    try:
        import pytesseract
        txt = pytesseract.image_to_string(gray_crop, config="--psm 7 -c tessedit_char_whitelist=0123456789:/-. ")
        return txt.strip()
    except Exception:
        return ""

_TS_PATTERNS = [
    (re.compile(r"(\d{4})[-/.](\d{2})[-/.](\d{2})\D{1,3}(\d{2}):(\d{2}):(\d{2})"), "%Y %m %d %H %M %S", (0,1,2,3,4,5)),
    (re.compile(r"(\d{2})[-/.](\d{2})[-/.](\d{4})\D{1,3}(\d{2}):(\d{2}):(\d{2})"), "dmy", (2,1,0,3,4,5)),
]
def _parse_overlay_ts(text):
    for rx, _fmt, order in _TS_PATTERNS:
        m = rx.search(text)
        if m:
            try:
                g = [int(x) for x in m.groups()]
                return datetime.datetime(g[order[0]], g[order[1]], g[order[2]], g[order[3]], g[order[4]], g[order[5]])
            except ValueError: continue
    return None


def analyze_video_advanced(path: str, progress=None, max_frames: int = 60000, ocr_timestamps: bool = True) -> Dict:
    """CCTV integrity: missing / duplicated / inserted / reordered frames, PTS anomalies,
    scene-cut statistics, re-encoding signals, deepfake indicators and burned-in timestamp continuity."""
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
    ocr_every = max(1, int(fps * 5)) if fps else 150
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
            if ocr_timestamps and n % ocr_every == 1:
                strip = g[: max(24, H // 10), :] ; strip2 = g[-max(24, H // 10):, :]
                for s in (strip, strip2):
                    txt = _try_ocr_timestamp(cv2.resize(s, None, fx=2, fy=2))
                    ts_ = _parse_overlay_ts(txt) if txt else None
                    if ts_: ocr_samples.append((n, pts[-1], ts_)); break
            if progress and declared and n % 200 == 0:
                progress(int(n * 90 / max(declared, 1)), f"Frame {n}/{declared}")
    finally:
        cap.release()
    if n < 3: raise RuntimeError("Too few frames decoded for analysis.")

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
    if noise_floor > 0.15 and consecutive_dups:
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
    if len(frame_diff) >= 20:
        med = float(np.median(fd)); mad = float(np.median(np.abs(fd - med))) * 1.4826 + 1e-6
        hd = np.array(hist_dist) if hist_dist else np.zeros_like(fd)
        hmed = float(np.median(hd)); hmad = float(np.median(np.abs(hd - hmed))) * 1.4826 + 1e-6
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

    if encoder and any(t in encoder.lower() for t in ("ffmpeg", "lavf", "handbrake", "premiere", "final cut",
                                                      "davinci", "capcut", "kdenlive", "vegas")):
        findings.append(_mf("Metadata", "Review", "Moderate", "Video re-encoded by editing/transcoding software",
            f"Encoder tag = {encoder!r}. CCTV originals normally carry the DVR/camera vendor's muxer, not a "
            "general-purpose editor/transcoder."))
    if not findings:
        findings.append(_mf("Frame integrity", "Informational", "Low", "No sequence anomaly flagged",
            "No gaps, duplicates, reordering, insertions or timeline inconsistencies were detected."))

    # ── Deepfake / AI-generated video indicators ─────────────────────────────
    deepfake_indicators = []
    try:
        cap2 = cv2.VideoCapture(path)
        deepfake_indicators = _deepfake_video_indicators(path, cap2, fps, small_frames[::max(1, len(small_frames)//60)])
        cap2.release()
        flagged_dfi = [i for i in deepfake_indicators if i[2]]
        if len(flagged_dfi) >= 2:
            findings.append(_mf("Deepfake / AI video", "Review", "Low",
                "Multiple synthetic-video heuristic indicators",
                "; ".join(f"{i[0]}={i[1]}" for i in flagged_dfi) +
                ". These are WEAK statistical signals that correlate with AI-generated video; "
                "legitimate processing (re-encoding, transcoding) produces identical results. "
                "Use a validated deepfake-detection model for definitive assessment."))
        elif flagged_dfi:
            findings.append(_mf("Deepfake / AI video", "Informational", "Low",
                "Isolated synthetic-video indicator",
                "; ".join(f"{i[0]}={i[1]}" for i in flagged_dfi)))
    except Exception as e:
        logger.debug("deepfake video indicators: %s", e)

    meta = {"Resolution": f"{W}x{H}", "Frame rate": round(fps, 3), "Declared frames": declared,
            "Decoded frames": n, "Duration (s)": round(pts[-1] / 1000, 2),
            "SHA-256": hashes.get("sha256", ""), "Container creation_time": container_ct or "n/a",
            "Encoder": encoder or "n/a", "Estimated GOP cadence": gop_period or "n/a"}
    if ocr_samples:
        meta["Burned-in timestamps read"] = len(ocr_samples)
    # Per-frame series for dashboard timeline
    series = {"frame_diff": [round(x, 3) for x in frame_diff[:20000]],
              "pts_ms": [round(x, 1) for x in pts[:20000]]}
    return {"media_type": "video", "path": os.path.abspath(path), "sha256": hashes.get("sha256", ""),
            "metadata": meta, "findings": findings, "risk": forensic_risk_score(findings),
            "gaps": gaps, "nonmonotonic": nonmono, "duplicate_runs": [(r[0], r[-1]) for r in dup_runs[:50]],
            "replayed_frames": replays[:100], "inserted_frames": sorted(set(inserted))[:100],
            "timestamps": ts_info["summary"], "series": series,
            "deepfake_indicators": [{"indicator": i[0], "value": str(i[1]),
                                      "flagged": bool(i[2]), "note": i[3]} for i in deepfake_indicators],
            "limitations": ["Heuristic frame analysis, not a substitute for DVR-side logs or hash manifests.",
                            "Burned-in timestamp OCR requires pytesseract + Tesseract installed.",
                            "Lossy re-encoding by a DVR export can also change the frame timeline.",
                            "Deepfake indicators are weak heuristics; use validated ML models for definitive assessment."]}


def timestamp_anomaly_video(pts, fps, container_ct, ocr_samples, stat, n, hashes):
    """Cross-check container metadata, burned-in overlay, filesystem time and decoded timeline."""
    findings, summary = [], {}
    dur_s = (pts[-1] - pts[0]) / 1000.0 if pts else 0
    ct = _parse_exif_dt((container_ct or "").replace("T", " ").replace("Z", "")[:19]) if container_ct else None
    fs_m = datetime.datetime.fromtimestamp(stat.st_mtime)
    summary["Container creation"] = str(ct) if ct else "n/a"
    summary["Filesystem modified"] = str(fs_m)
    if ct:
        if ct > datetime.datetime.utcnow() + datetime.timedelta(minutes=10):
            findings.append(_mf("Timestamp", "High", "High", "Container creation time is in the future", str(ct)))
        if (fs_m - ct).total_seconds() < -3600 * 26:
            findings.append(_mf("Timestamp", "Review", "Low", "Filesystem time precedes container creation time",
                f"File modified {fs_m} but recording claims {ct}."))
    if len(ocr_samples) >= 3:
        # Compare overlay clock progression with the video timeline
        o0 = ocr_samples[0]; ratios = []; offsets = []
        for (fn, t_ms, ots) in ocr_samples[1:]:
            real = (ots - o0[2]).total_seconds(); vid = (t_ms - o0[1]) / 1000.0
            if vid > 0: ratios.append((fn, real, vid))
        summary["Overlay samples"] = len(ocr_samples)
        bad = []
        for fn, real, vid in ratios:
            if abs(real - vid) > max(2.0, 0.03 * vid):
                bad.append({"frame": fn, "overlay_elapsed_s": round(real, 1), "video_elapsed_s": round(vid, 1)})
        backwards = [fn for fn, real, vid in ratios if real < 0]
        if backwards:
            findings.append(_mf("Timestamp", "High", "High", "Burned-in clock moves backwards",
                f"Overlay clock runs backwards at frames {backwards[:5]} — out-of-order or spliced footage."))
        if bad:
            jumpy = len(bad) / max(1, len(ratios))
            findings.append(_mf("Timestamp", "High" if jumpy > 0.2 else "Review", "Moderate",
                "Burned-in clock disagrees with the video timeline",
                f"{len(bad)} of {len(ratios)} OCR samples: overlay elapsed time ≠ video elapsed time "
                f"(examples {bad[:3]}). Indicates cut/skip, DVR clock jumps or retiming."))
        if ct:
            # Overlay absolute time vs container creation time
            deltas = [abs((o[2] - ct).total_seconds()) for o in ocr_samples[:3]]
            if min(deltas) > 6 * 3600 + 60 and min(deltas) < 24 * 3600 * 365:
                findings.append(_mf("Timestamp", "Review", "Low", "Overlay date/time differs from container metadata",
                    f"Overlay shows {ocr_samples[0][2]}, container says {ct} (Δ={min(deltas)/3600:.1f} h). "
                    "DVR clock may be mis-set — verify against DVR settings."))
    elif ocr_samples == [] :
        summary["Overlay"] = "No timestamp OCR (pytesseract/Tesseract missing or no overlay found)"
    # Duration vs frame count/fps self-consistency
    if fps and n:
        exp = n / fps
        if abs(exp - dur_s) > max(1.0, 0.03 * exp):
            findings.append(_mf("Timestamp", "Review", "Moderate", "Duration disagrees with frame count / FPS",
                f"{n} frames @ {fps:.2f} fps = {exp:.1f}s but timeline spans {dur_s:.1f}s."))
    return {"findings": findings, "summary": summary}


def correlate_timestamps(results: List[Dict]) -> List[Dict]:
    """Cross-artifact timestamp correlation: images/video/audio submitted together for one case."""
    items = []
    for r in results:
        t = None
        ts = r.get("timestamps") or {}
        for key in ("DateTimeOriginal", "Container creation", "DateTime"):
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
    # Fallback: ffmpeg → temp WAV (documented workflow; original untouched)
    tmp = os.path.join(tempfile.gettempdir(), f"cd_audio_{uuid.uuid4().hex}.wav")
    try:
        r = subprocess.run(["ffmpeg", "-y", "-v", "error", "-i", path, "-ac", "1", "-ar", "16000",
                            "-c:a", "pcm_s16le", tmp], capture_output=True, timeout=300)
        if r.returncode != 0 or not os.path.exists(tmp):
            raise RuntimeError("Unsupported audio format; install ffmpeg or supply a PCM WAV.")
        with wave.open(tmp, "rb") as wf:
            sr = wf.getframerate(); raw = wf.readframes(wf.getnframes())
        x = np.frombuffer(raw, np.int16).astype(np.float32) / 32768.0
        meta = {"Encoding": f"{ext[1:].upper()} (decoded via ffmpeg → 16 kHz mono)", "Channels": "mixed to mono"}
        return x, sr, meta, x[:, None]
    finally:
        try: os.remove(tmp)
        except OSError: pass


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
    if runs:
        for s, e in runs[:40]: segments.append({"start": float(s), "end": float(e), "reason": "Digital silence (exact zeros)", "score": 0.6})
        findings.append(_mf("Audio edit", "Review" if len(runs) < 4 else "High", "Moderate",
            "Digital silence / muted gaps",
            f"{len(runs)} stretch(es) of exactly-zero samples (≥50 ms), e.g. "
            f"{[(round(a,2), round(b,2)) for a,b in runs[:5]]}. Real microphones record room noise; exact zeros indicate cut or muted audio.",
            time_range=[(round(a,2), round(b,2)) for a, b in runs[:30]]))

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

    # (9) AI / synthetic voice indicators (weak, explicitly labelled)
    ai_ind = _ai_voice_indicators(x, sr)
    flagged = [i for i in ai_ind if i[2]]
    ai_score = len(flagged) / max(1, len(ai_ind))
    if len(flagged) >= 3:
        findings.append(_mf("Voice authenticity", "Review", "Low", "Multiple synthetic-speech indicators present",
            "; ".join(f"{n}={v}" for n, v, f_, _ in flagged) + ". These statistics correlate with neural TTS/voice-"
            "conversion output but also with heavy noise-suppression / telephony processing. Not conclusive."))
    elif flagged:
        findings.append(_mf("Voice authenticity", "Informational", "Low", "Isolated synthetic-voice indicator",
            "; ".join(f"{n}={v}" for n, v, f_, _ in flagged)))
    findings.append(_mf("Voice authenticity", "Not determined", "None",
        "Definitive AI-voice attribution requires a validated model",
        "Signal-processing indicators above are weak evidence. For court use obtain an independently validated "
        "voice-forensics system and a human examiner."))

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
    return {"media_type": "audio", "path": os.path.abspath(path), "sha256": hashes.get("sha256", ""),
            "metadata": meta, "findings": findings, "risk": forensic_risk_score(findings),
            "suspicious_segments": merged, "ai_voice_indicators": [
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
def _content_signature(path: str) -> Dict[str, Any]:
    """Identify the container from bytes, including renamed OOXML and ISO-BMFF files."""
    try:
        with open(path, "rb") as f:
            head = f.read(8192)
    except OSError as exc:
        return {"kind": "unreadable", "label": "unreadable", "extensions": (), "error": str(exc)}
    if not head:
        return {"kind": "empty", "label": "empty file", "extensions": ()}
    # ── Images ────────────────────────────────────────────────────────────────
    if head.startswith(b"\xff\xd8\xff"):
        return {"kind": "image", "label": "JPEG image", "extensions": (".jpg", ".jpeg", ".jfif")}
    if head.startswith(b"\x89PNG"):
        return {"kind": "image", "label": "PNG image", "extensions": (".png",)}
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return {"kind": "image", "label": "GIF image", "extensions": (".gif",)}
    if head.startswith(b"BM"):
        return {"kind": "image", "label": "BMP image", "extensions": (".bmp",)}
    if head.startswith(b"II\x2a\x00") or head.startswith(b"MM\x00\x2a"):
        return {"kind": "image", "label": "TIFF image", "extensions": (".tif", ".tiff")}
    if head.startswith(b"8BPS"):
        return {"kind": "image", "label": "Photoshop PSD", "extensions": (".psd",)}
    if head.startswith(b"\x00\x00\x00\x0c\x6a\x50\x20\x20"):
        return {"kind": "image", "label": "JPEG 2000", "extensions": (".jp2", ".j2k")}
    # ── Audio ─────────────────────────────────────────────────────────────────
    if head.startswith(b"RIFF") and len(head) >= 12:
        fourcc = head[8:12]
        if fourcc == b"WAVE": return {"kind": "audio", "label": "WAV audio", "extensions": (".wav", ".wave")}
        if fourcc == b"AVI ": return {"kind": "video", "label": "AVI video", "extensions": (".avi",)}
        if fourcc == b"WEBP": return {"kind": "image", "label": "WebP image", "extensions": (".webp",)}
    if head.startswith((b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2")):
        return {"kind": "audio", "label": "MP3 audio", "extensions": (".mp3",)}
    if head.startswith(b"fLaC"): return {"kind": "audio", "label": "FLAC audio", "extensions": (".flac",)}
    if head.startswith(b"OggS"): return {"kind": "audio", "label": "Ogg audio", "extensions": (".ogg", ".opus", ".oga")}
    if head.startswith(b"MAC ") or head.startswith(b"MPEG"):
        return {"kind": "audio", "label": "APE/MPEG audio", "extensions": (".ape", ".mp2")}
    if head.startswith(b"\x30\x26\xb2\x75"):  # ASF/WMA/WMV
        ext = os.path.splitext(path)[1].lower()
        kind = "video" if ext in (".wmv", ".asf") else "audio"
        return {"kind": kind, "label": "ASF/WMA/WMV", "extensions": (".wma", ".wmv", ".asf")}
    # ── Video ─────────────────────────────────────────────────────────────────
    if head.startswith(b"\x1a\x45\xdf\xa3"): return {"kind": "video", "label": "Matroska/WebM", "extensions": (".mkv", ".webm", ".mka")}
    if head.startswith(b"\x00\x00\x01\xba") or head.startswith(b"\x00\x00\x01\xb3"):
        return {"kind": "video", "label": "MPEG video", "extensions": (".mpg", ".mpeg", ".vob")}
    if head.startswith(b"FLV"):
        return {"kind": "video", "label": "Flash Video", "extensions": (".flv",)}
    # ── Documents ─────────────────────────────────────────────────────────────
    if head.startswith(b"%PDF"):
        return {"kind": "document", "label": "PDF document", "extensions": (".pdf",)}
    if head.startswith(b"\xd0\xcf\x11\xe0"): return {"kind": "document", "label": "OLE2 compound document", "extensions": (".doc", ".xls", ".ppt", ".msg")}
    if head.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(path) as z:
                names = set(z.namelist())
            if any(n.startswith("word/") for n in names):
                return {"kind": "document", "label": "OOXML Word package", "extensions": (".docx", ".docm")}
            if any(n.startswith("xl/") for n in names):
                return {"kind": "document", "label": "OOXML Excel package", "extensions": (".xlsx", ".xlsm")}
            if any(n.startswith("ppt/") for n in names):
                return {"kind": "document", "label": "OOXML PowerPoint package", "extensions": (".pptx", ".pptm")}
            if any(n.startswith("META-INF/") for n in names):
                return {"kind": "document", "label": "OpenDocument (ODF)", "extensions": (".odt", ".ods", ".odp")}
        except (OSError, zipfile.BadZipFile):
            pass
        return {"kind": "document", "label": "ZIP archive", "extensions": (".zip",)}
    if len(head) >= 12 and head[4:8] == b"ftyp":
        brand = head[8:12].decode("latin1", errors="replace")
        if brand in ("M4A ", "M4B "): return {"kind": "audio", "label": f"ISO-BMFF audio ({brand})", "extensions": (".m4a", ".m4b")}
        return {"kind": "video", "label": f"ISO-BMFF video/container ({brand})", "extensions": (".mp4", ".mov", ".m4v", ".3gp", ".f4v")}
    # RAW camera formats (check by extension since bytes vary by manufacturer)
    ext_l = os.path.splitext(path)[1].lower()
    if ext_l in (".cr2", ".cr3", ".nef", ".arw", ".raf", ".orf", ".rw2", ".dng", ".raw", ".pef", ".srw"):
        return {"kind": "image", "label": f"RAW camera image ({ext_l})", "extensions": (ext_l,)}
    if ext_l in (".heic", ".heif", ".avif"):
        return {"kind": "image", "label": f"HEIF/AVIF image ({ext_l})", "extensions": (ext_l,)}
    if ext_l in (".aac",):
        return {"kind": "audio", "label": "AAC audio", "extensions": (".aac",)}
    if ext_l in (".amr", ".3ga"):
        return {"kind": "audio", "label": "AMR audio", "extensions": (".amr", ".3ga")}
    if ext_l in (".aiff", ".aif"):
        return {"kind": "audio", "label": "AIFF audio", "extensions": (".aiff", ".aif")}
    if ext_l in (".ts", ".mts", ".m2ts"):
        return {"kind": "video", "label": "MPEG transport stream", "extensions": (".ts", ".mts", ".m2ts")}
    if ext_l in (".dav",):
        return {"kind": "video", "label": "Dahua DVR video", "extensions": (".dav",)}
    if ext_l in (".rm", ".rmvb"):
        return {"kind": "video", "label": "RealMedia video", "extensions": (".rm", ".rmvb")}
    if ext_l in (".divx", ".xvid"):
        return {"kind": "video", "label": "DivX/Xvid video", "extensions": (".divx",)}
    # Plain text / RTF
    if ext_l in (".txt", ".csv", ".rtf", ".md", ".log"):
        return {"kind": "document", "label": f"Text document ({ext_l})", "extensions": (ext_l,)}
    return {"kind": "unknown", "label": "unknown binary", "extensions": ()}


def file_signature_check(path: str) -> List[Dict]:
    """Verify claimed extension against the actual byte-level container."""
    ext = os.path.splitext(path)[1].lower()
    sig = _content_signature(path)
    if sig["kind"] == "empty":
        return [_mf("Integrity", "High", "High", "File is empty", "The file contains zero bytes; no media or document structure can be validated.")]
    if sig["kind"] in ("unreadable", "unknown") or ext in ("", ".bin"):
        return []
    if ext not in sig["extensions"]:
        return [_mf("Integrity", "High", "High", "File extension does not match content signature",
            f"Extension {ext!r}; byte-level content is {sig['label']} and normally uses {sig['extensions']}. "
            "The file may have been renamed, mislabeled, or disguised.")]
    return []


# ── Combined analysis dispatcher & case-wide dashboard model ────────────────
MEDIA_EXT = {
    "image": (".jpg", ".jpeg", ".png", ".tif", ".tiff", ".bmp", ".webp", ".gif",
              ".heic", ".heif", ".avif", ".jfif", ".psd", ".raw", ".cr2", ".nef",
              ".arw", ".raf", ".orf", ".rw2", ".dng", ".cr3", ".pef", ".srw",
              ".jp2", ".j2k", ".ico", ".svg"),
    "audio": (".wav", ".wave", ".mp3", ".m4a", ".aac", ".flac", ".ogg", ".opus", ".amr",
              ".wma", ".aiff", ".aif", ".ape", ".mka", ".m4b", ".3ga", ".spx", ".ra",
              ".caf", ".au", ".snd", ".vox", ".gsm", ".tta"),
    "video": (".mp4", ".avi", ".mov", ".mkv", ".webm", ".dav", ".asf", ".wmv", ".3gp",
              ".mpg", ".mpeg", ".m4v", ".ts", ".mts", ".m2ts", ".flv", ".f4v", ".rm",
              ".rmvb", ".vob", ".ogv", ".divx", ".h264", ".hevc", ".264", ".3g2",
              ".mxf", ".roq", ".nsv", ".yuv"),
    "document": (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
                 ".txt", ".rtf", ".odt", ".ods", ".odp", ".csv", ".md",
                 ".docm", ".xlsm", ".pptm", ".msg", ".eml"),
}

def detect_media_type(path: str) -> str:
    detected = _content_signature(path).get("kind")
    if detected in ("image", "audio", "video", "document"):
        return detected
    ext = os.path.splitext(path)[1].lower()
    for k, v in MEDIA_EXT.items():
        if ext in v: return k
    return "unknown"


# ── Document / office forensics ───────────────────────────────────────────────
def analyze_document_forensics(path: str) -> Dict:
    """Extract metadata and integrity indicators from PDF/DOCX/office files."""
    findings, metadata = [], {}
    hashes = compute_hashes(path)
    if hashes.get("error"):
        raise RuntimeError(hashes["error"])
    ext = os.path.splitext(path)[1].lower()
    stat = os.stat(path)
    metadata["File name"] = os.path.basename(path)
    metadata["File size"] = fmt_size(stat.st_size)
    metadata["Extension"] = ext
    metadata["Filesystem modified"] = datetime.datetime.fromtimestamp(stat.st_mtime).isoformat(sep=" ", timespec="seconds")

    # --- PDF analysis
    if ext == ".pdf":
        try:
            with open(path, "rb") as f:
                raw = f.read()
            # Header version
            hdr = raw[:12].decode("latin-1", errors="replace")
            if hdr.startswith("%PDF-"):
                metadata["PDF version"] = hdr.split()[0]
            # Count objects and streams
            metadata["Object count"] = raw.count(b" obj")
            metadata["Stream count"] = raw.count(b"stream")
            # Check for JavaScript (malicious)
            if b"/JavaScript" in raw or b"/JS " in raw:
                findings.append(_mf("Document", "High", "Moderate", "JavaScript embedded in PDF",
                    "PDF contains JavaScript which can execute code on open — common in malicious PDFs."))
            # Check for auto-action triggers
            if b"/OpenAction" in raw or b"/AA " in raw:
                findings.append(_mf("Document", "Review", "Moderate", "Auto-action trigger in PDF",
                    "PDF contains OpenAction or Additional Action triggers."))
            # Check for encryption
            if b"/Encrypt" in raw:
                metadata["Encrypted"] = "Yes"
                findings.append(_mf("Document", "Informational", "High", "PDF is encrypted",
                    "Content cannot be directly inspected without password."))
            # Extract metadata from info dict (simple regex)
            for key in ("Title", "Author", "Creator", "Producer", "CreationDate", "ModDate"):
                m = re.search(rf"/{key}\s*\(([^){{}}]{{0,200}})\)", raw.decode("latin-1", errors="replace"))
                if m:
                    val = m.group(1).strip().replace("\r"," ").replace("\n"," ")
                    metadata[key] = val
            # Check creation vs modification date
            def _parse_pdf_date(s):
                s = re.sub(r'[^0-9]', '', s[:14]) if s else ''
                if len(s) >= 14:
                    try:
                        return datetime.datetime(int(s[0:4]), int(s[4:6]), int(s[6:8]),
                                                  int(s[8:10]), int(s[10:12]), int(s[12:14]))
                    except Exception: pass
                return None
            cdt = _parse_pdf_date(metadata.get("CreationDate", ""))
            mdt = _parse_pdf_date(metadata.get("ModDate", ""))
            now = datetime.datetime.now()
            if cdt and cdt > now + datetime.timedelta(minutes=5):
                findings.append(_mf("Timestamp", "High", "High", "PDF creation date is in the future", str(cdt)))
            if cdt and mdt and mdt < cdt - datetime.timedelta(seconds=5):
                findings.append(_mf("Timestamp", "High", "Moderate", "PDF modified before it was created",
                    f"ModDate {mdt} precedes CreationDate {cdt} — inconsistent timestamps."))
            if cdt and mdt and (mdt - cdt).total_seconds() > 3600:
                findings.append(_mf("Document", "Review", "Low", "PDF modified significantly after creation",
                    f"Document modified {(mdt-cdt).total_seconds()/3600:.1f} hours after creation — may indicate editing."))
            # Software inconsistency
            creator = metadata.get("Creator", ""); producer = metadata.get("Producer", "")
            if creator and producer:
                edit_sw = ("adobe acrobat", "ghostscript", "pdfcreator", "libreoffice",
                           "openoffice", "cutepdf", "nitro", "foxit", "smallpdf", "ilovepdf")
                if any(sw in producer.lower() for sw in edit_sw) and creator.lower() not in producer.lower():
                    findings.append(_mf("Document", "Review", "Low", "PDF created by one tool, modified by another",
                        f"Creator: {creator!r}, Producer: {producer!r} — document may have been re-processed."))
        except Exception as e:
            findings.append(_mf("Document", "Informational", "High", "PDF parsing error", str(e)))

    # --- DOCX/XLSX/PPTX (ZIP-based Office Open XML)
    elif ext in (".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp") or _content_signature(path).get("label", "").startswith("OOXML"):
        try:
            import zipfile
            if zipfile.is_zipfile(path):
                with zipfile.ZipFile(path, "r") as z:
                    names = z.namelist()
                    metadata["Internal files"] = len(names)
                    # Core properties
                    if "docProps/core.xml" in names:
                        core_xml = z.read("docProps/core.xml").decode("utf-8", errors="replace")
                        for tag in ("creator", "lastModifiedBy", "revision", "created", "modified", "description"):
                            m = re.search(rf"<[^>]*:{tag}>([^<]{{0,300}})</", core_xml)
                            if m: metadata[tag.title()] = m.group(1).strip()
                    # App properties
                    if "docProps/app.xml" in names:
                        app_xml = z.read("docProps/app.xml").decode("utf-8", errors="replace")
                        for tag in ("Application", "AppVersion", "Company", "Manager"):
                            m = re.search(rf"<{tag}>([^<]{{0,200}})</{tag}>", app_xml)
                            if m: metadata[tag] = m.group(1).strip()
                    # Check for macros (DOCM, XLSM etc.)
                    has_macros = any(n.endswith(".bin") and "vba" in n.lower() for n in names)
                    if has_macros:
                        findings.append(_mf("Document", "High", "High", "VBA macros detected",
                            "Document contains VBA macros (vbaProject.bin) — potential malware vector."))
                    # Timestamp consistency
                    created_str = metadata.get("Created", "")
                    modified_str = metadata.get("Modified", "")
                    if created_str and modified_str:
                        try:
                            c_dt = datetime.datetime.fromisoformat(created_str.replace("Z", "+00:00").replace("+00:00", ""))
                            m_dt = datetime.datetime.fromisoformat(modified_str.replace("Z", "+00:00").replace("+00:00", ""))
                            if m_dt < c_dt - datetime.timedelta(seconds=5):
                                findings.append(_mf("Timestamp", "High", "Moderate",
                                    "Document modified before created (impossible timeline)",
                                    f"Modified: {m_dt}, Created: {c_dt}"))
                        except Exception: pass
                    # Revision check
                    rev = metadata.get("Revision", "1")
                    try:
                        if int(rev) > 50:
                            findings.append(_mf("Document", "Informational", "Low",
                                f"High revision count ({rev})",
                                "Document has been saved many times — may indicate extensive editing."))
                    except Exception: pass
        except Exception as e:
            findings.append(_mf("Document", "Informational", "High", "Office file parsing error", str(e)))

    # --- Plain text
    elif ext in (".txt", ".rtf"):
        try:
            with open(path, "rb") as f:
                raw = f.read(min(65536, stat.st_size))
            # Detect encoding
            if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
                metadata["Encoding"] = "UTF-16"
            elif raw.startswith(b"\xef\xbb\xbf"):
                metadata["Encoding"] = "UTF-8 BOM"
            else:
                metadata["Encoding"] = "UTF-8 / ASCII"
            metadata["Byte count (preview)"] = len(raw)
            # RTF check
            if ext == ".rtf" and not raw.startswith(b"{\\rtf"):
                findings.append(_mf("Document", "High", "Moderate",
                    "File extension .rtf but does not have RTF header",
                    "File may be mislabeled or corrupted."))
        except Exception as e:
            findings.append(_mf("Document", "Informational", "High", "Text file error", str(e)))

    # File signature mismatch
    sig_findings = file_signature_check(path)
    findings = sig_findings + findings

    if not findings:
        findings.append(_mf("Document", "Informational", "Low", "No automated anomaly detected",
            "Basic document forensics did not flag a specific issue."))

    return {
        "media_type": "document", "path": os.path.abspath(path),
        "sha256": hashes["sha256"], "md5": hashes["md5"], "sha1": hashes["sha1"],
        "metadata": metadata, "findings": findings,
        "risk": forensic_risk_score(findings),
        "analyzed_at": datetime.datetime.now().isoformat(sep=" ", timespec="seconds"),
        "tool": f"{APP_NAME} v{VERSION}",
        "limitations": [
            "Document forensics extracts metadata only; content authenticity analysis requires specialized tools.",
            "PDF JavaScript and macro detection is heuristic, not a full sandbox execution.",
        ]
    }


# ── Deepfake / AI-generated video heuristics ─────────────────────────────────
def _deepfake_video_indicators(path: str, cap, fps: float, frames_sample: list) -> List[Dict]:
    """Heuristic indicators that may suggest AI-generated or deepfake video.
    Returns list of (name, value, flagged, explanation) tuples."""
    ind = []
    if not HAS_NUMPY or not HAS_CV2 or not frames_sample:
        return ind

    arr = np.stack(frames_sample)  # (N, 32, 32) float32
    n = len(arr)

    # 1) Temporal consistency — deepfake models often produce unnaturally smooth inter-frame motion
    diffs = np.mean(np.abs(np.diff(arr, axis=0)), axis=(1, 2))
    if len(diffs) >= 10:
        cv = float(diffs.std() / (diffs.mean() + 1e-9))
        flagged = cv < 0.25 and diffs.mean() > 0.5
        ind.append(("Temporal motion smoothness (CV)", f"{cv:.3f}", flagged,
            "Unusually uniform inter-frame motion can indicate neural video synthesis; natural footage has bursty variation."))

    # 2) Brightness/color drift — AI-generated faces often have slight color inconsistency with background
    if n >= 20:
        means = arr.mean(axis=(1, 2))
        drift = float(np.std(np.diff(means)))
        flagged_drift = drift < 0.03
        ind.append(("Brightness drift stability", f"{drift:.4f}", flagged_drift,
            "Very stable brightness across frames may indicate composite/synthetic video with uniform lighting."))

    # 3) Blocking artefact periodicity — re-encoding typical of deepfake pipeline
    if HAS_NUMPY and frames_sample:
        try:
            sample_full = frames_sample[min(5, n-1)]  # 32x32 thumbnail
            # High-frequency energy ratio
            fft = np.fft.fft2(sample_full)
            mag = np.abs(np.fft.fftshift(fft))
            center = mag.shape[0] // 2
            hf = mag[center-4:center+4, center-4:center+4].mean()
            lf = mag.mean()
            hf_ratio = float(hf / (lf + 1e-9))
            flagged_hf = hf_ratio > 3.5
            ind.append(("High-frequency energy ratio", f"{hf_ratio:.2f}", flagged_hf,
                "Excessive high-frequency energy in video frames can indicate re-encoding or synthetic sharpening."))
        except Exception:
            pass

    # 4) Resolution consistency check (metadata vs actual frame)
    declared_w = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
    declared_h = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
    ind.append(("Declared resolution", f"{declared_w}x{declared_h}",
        declared_w in (512, 1024, 256, 384) and declared_h in (512, 1024, 256, 384),
        "Common deepfake generation resolutions (256/512/1024) may indicate synthetic origin."))

    return ind


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 6C — AI GENERATION PERCENTAGE SCORING
#   Computes likelihood (0-100%) that media is AI-generated with region markers
# ══════════════════════════════════════════════════════════════════════════════

def compute_ai_generation_score(result: Dict) -> Dict:
    """Aggregate heuristic indicators into an AI-generation likelihood percentage
    (0-100%) with confidence label and region/time markers for images/audio/video.
    Returns: {percent, label, confidence, indicators, regions, time_markers}"""
    media_type = result.get("media_type", "unknown")
    findings = result.get("findings", [])
    ai_voice_inds = result.get("ai_voice_indicators", [])
    deepfake_inds = result.get("deepfake_indicators", [])
    metadata = result.get("metadata", {})
    compression = result.get("compression", {})

    # --- Weighted evidence accumulator ---
    score_accum = 0.0
    max_score = 100.0
    indicators = []  # (name, evidence, weight, flagged)
    regions = []     # for images: [{x, y, w, h, label, confidence}]
    time_markers = []  # for audio/video: [{start, end, reason, confidence}]

    # ── IMAGE AI indicators ────────────────────────────────────────────────────
    if media_type == "image":
        # 1) AI-generator metadata tag (C2PA, StableDiffusion, Midjourney, etc.)
        for f in findings:
            if f.get("category") == "AI-generated":
                score_accum += 40
                indicators.append(("AI generator metadata found", f["evidence"], 40, True))
        # 2) No EXIF at all (generated images lack camera metadata)
        has_exif = any(f.get("finding","").startswith("No EXIF") for f in findings)
        if has_exif:
            score_accum += 15
            indicators.append(("No camera EXIF metadata", "Synthetic images typically have no EXIF", 15, True))
        # 3) Editing software recorded
        for f in findings:
            if "editing software" in f.get("finding","").lower() or "generator" in f.get("finding","").lower():
                score_accum += 10
                indicators.append(("Editing/generation software", f["evidence"][:100], 10, True))
                break
        # 4) ELA: Uniform (no real-world noise variance across tiles → synthetic)
        ela = result.get("ela", {})
        outlier_frac = ela.get("outlier_fraction", None)
        if outlier_frac is not None:
            if outlier_frac < 0.01:
                score_accum += 12
                indicators.append(("Near-uniform ELA (no compression history)", f"Outlier fraction={outlier_frac:.3f} — consistent with synthesized content", 12, True))
                # Mark the whole image as suspicious
                regions.append({"x": 0, "y": 0, "w": -1, "h": -1, "label": "Uniform ELA — possible AI synthesis", "confidence": 45})
            for hs in ela.get("hotspots", [])[:5]:
                regions.append({"x": hs.get("x",0), "y": hs.get("y",0),
                                 "w": hs.get("width",0), "h": hs.get("height",0),
                                 "label": f"ELA outlier tile (err={hs.get('mean_error',0):.1f})",
                                 "confidence": 35})
        # 5) Copy-move detected (inpainting/splice)
        for cm in result.get("copy_move", []):
            score_accum += 8
            src = cm.get("source", [0,0,0,0])
            cpy = cm.get("copy", [0,0,0,0])
            regions.append({"x": src[0], "y": src[1], "w": src[2]-src[0], "h": src[3]-src[1],
                             "label": "Clone source (copy-move)", "confidence": 50})
            regions.append({"x": cpy[0], "y": cpy[1], "w": cpy[2]-cpy[0], "h": cpy[3]-cpy[1],
                             "label": "Clone destination (copy-move)", "confidence": 50})
            indicators.append(("Copy-move cloning detected", f"Shift {cm.get('shift_px')} px, {cm.get('matches',0)} block matches", 8, True))
        # 6) Noise inconsistency (AI compositing)
        noise_r = result.get("noise_regions", [])
        if noise_r:
            score_accum += min(15, len(noise_r) * 3)
            for nr in noise_r[:5]:
                regions.append({"x": nr.get("x",0), "y": nr.get("y",0),
                                 "w": nr.get("width",0), "h": nr.get("height",0),
                                 "label": f"Noise anomaly (sigma={nr.get('noise_sigma',0):.1f})", "confidence": 40})
            indicators.append(("Noise inconsistency across regions",
                f"{len(noise_r)} blocks with abnormal noise pattern", min(15, len(noise_r)*3), True))
        # 7) Double-JPEG compression (often sign of re-saving generated image)
        dct = compression.get("DCT histogram periodicity", "")
        if dct and "/" in dct:
            hits, tested = dct.split("/")[0], dct.split("/")[1].split()[0]
            try:
                ratio = int(hits) / max(1, int(tested))
                if ratio >= 0.5:
                    score_accum += 8
                    indicators.append(("Double JPEG compression", f"Periodicity {dct}", 8, True))
            except Exception: pass
        # 8) Suspiciously round/power-of-2 dimensions (common in AI generated images)
        dims = metadata.get("Dimensions", "")
        try:
            w_str, h_str = dims.split("x")
            w, h = int(w_str.strip()), int(h_str.strip().split()[0])
            if w in (512, 768, 1024, 1536, 2048) and h in (512, 768, 1024, 1536, 2048):
                score_accum += 8
                indicators.append(("Standard AI generation resolution",
                    f"{w}x{h} is a common synthetic generation size (512, 768, 1024, etc.)", 8, True))
        except Exception: pass

    # ── AUDIO AI indicators ────────────────────────────────────────────────────
    elif media_type == "audio":
        flagged_voice = [i for i in ai_voice_inds if i.get("flagged")]
        score_accum += min(60, len(flagged_voice) * 16)
        for ind in flagged_voice:
            indicators.append((ind["indicator"], ind.get("value",""), 16, True))
        # Add time markers from suspicious segments
        for seg in result.get("suspicious_segments", [])[:20]:
            reason_lower = seg.get("reason","").lower()
            if any(t in reason_lower for t in ("digital silence", "discontinuity", "noise", "spectral")):
                conf = int(min(85, seg.get("score", 0.5) * 100))
                time_markers.append({"start": seg.get("start",0), "end": seg.get("end",0),
                                      "reason": seg.get("reason",""), "confidence": conf})
        # ENF breaks → high AI suspicion
        for f in findings:
            if "enf" in f.get("finding","").lower():
                score_accum += 20
                indicators.append(("ENF mains-hum discontinuity", f["evidence"][:100], 20, True))
        # Copy-paste audio
        for f in findings:
            if "duplicated" in f.get("finding","").lower() and "audio" in f.get("category","").lower():
                score_accum += 18
                indicators.append(("Copy-pasted audio segments", f["evidence"][:100], 18, True))
        # Voice synthesis indicator score from existing field
        existing_score = result.get("ai_voice_indicator_score", 0.0)
        extra = int(existing_score * 40)
        if extra > 0 and not flagged_voice:
            score_accum += extra
            indicators.append(("Voice synthesis heuristics", f"Composite indicator score {existing_score:.2f}", extra, existing_score > 0.4))

    # ── VIDEO AI / DEEPFAKE indicators ─────────────────────────────────────────
    elif media_type == "video":
        flagged_df = [i for i in deepfake_inds if i.get("flagged")]
        score_accum += min(50, len(flagged_df) * 15)
        for ind in flagged_df:
            indicators.append((ind.get("indicator",""), ind.get("value",""), 15, True))
        # Encoding by editing software
        for f in findings:
            if "re-encoded" in f.get("finding","").lower() or "editing" in f.get("finding","").lower():
                score_accum += 12
                indicators.append(("Video re-encoded by editing software", f["evidence"][:100], 12, True))
        # Frame integrity issues
        gaps = result.get("gaps", [])
        if gaps:
            score_accum += min(20, len(gaps) * 4)
            for g in gaps[:10]:
                time_markers.append({"start": g.get("at_time_s",0), "end": g.get("at_time_s",0)+0.1,
                                      "reason": f"Frame gap (≈{g.get('estimated_missing_frames',0)} missing frames)",
                                      "confidence": 55})
            indicators.append(("Missing frame gaps", f"{len(gaps)} timestamp gaps detected", min(20, len(gaps)*4), True))
        for ab in result.get("duplicate_runs", [])[:5]:
            time_markers.append({"start": ab[0]/1000 if ab[0] > 1000 else ab[0],
                                   "end": ab[1]/1000 if ab[1] > 1000 else ab[1],
                                   "reason": "Duplicated/frozen frames", "confidence": 60})
        for ins in result.get("inserted_frames", [])[:5]:
            time_markers.append({"start": ins, "end": ins+1, "reason": "Inserted/foreign frame", "confidence": 65})
        # Resolution matches common deepfake sizes
        meta_w = metadata.get("Resolution", "0x0")
        try:
            ww = int(meta_w.split("x")[0])
            if ww in (256, 512, 1024):
                score_accum += 10
                indicators.append(("Deepfake-common resolution", meta_w, 10, True))
        except Exception: pass

    # ── Document AI indicators ─────────────────────────────────────────────────
    elif media_type == "document":
        for f in findings:
            if "ai" in f.get("category","").lower() or "ai-generated" in f.get("finding","").lower():
                score_accum += 25
                indicators.append(("AI-generated text indicators", f["evidence"][:100], 25, True))
            if "mismatch" in f.get("finding","").lower():
                score_accum += 12
                indicators.append(("Document mismatch found", f["finding"], 12, True))

    # ── Final score computation ────────────────────────────────────────────────
    # Cap at 100, apply saturation curve
    raw_pct = min(100.0, score_accum)
    # Saturation: above 80 raw→ clamp at 95 (never claim 100% certainty)
    if raw_pct > 80:
        final_pct = 80 + (raw_pct - 80) * 0.75
    else:
        final_pct = raw_pct
    final_pct = min(95, round(final_pct))

    if final_pct >= 70:
        label = "HIGH LIKELIHOOD — AI/SYNTHETIC"
        confidence = "Moderate"
    elif final_pct >= 40:
        label = "POSSIBLE AI/SYNTHETIC"
        confidence = "Low"
    elif final_pct >= 15:
        label = "WEAK INDICATORS"
        confidence = "Low"
    else:
        label = "NO AI INDICATORS DETECTED"
        confidence = "Low"

    return {
        "percent": final_pct,
        "label": label,
        "confidence": confidence,
        "indicators": indicators,
        "regions": regions,
        "time_markers": time_markers,
        "note": ("AI generation percentage is a heuristic triage indicator. "
                 "Values above 70% warrant specialist review; no threshold is proof. "
                 "Legitimate processing (re-encoding, editing, compression) can raise the score.")
    }


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 6D — COMPREHENSIVE DOCUMENT MISMATCH DETECTION
# ══════════════════════════════════════════════════════════════════════════════

AI_TEXT_MARKERS = [
    "as an ai language model", "as an ai", "i am unable to provide", "i'm unable to",
    "i cannot provide", "as a large language model", "certainly!", "of course!",
    "it is important to note", "it's worth noting", "in conclusion", "in summary",
    "as requested", "please note that", "i hope this helps",
    "let me know if you need", "feel free to ask", "happy to help",
    "chatgpt", "openai", "gpt-4", "gpt-3", "dall-e", "claude", "gemini",
    "generated by ai", "ai-generated", "created with ai",
]

def analyze_document_forensics_extended(path: str, base_result: Dict) -> Dict:
    """Extend document forensics with comprehensive mismatch detection:
    - Extension vs actual content type mismatch
    - Author / editor identity mismatch
    - Timestamp logical impossibilities (more checks)
    - AI-generated text markers
    - Font/encoding inconsistency (basic heuristic)
    - Metadata language vs content language mismatch
    - Unusual revision history patterns
    Returns the extended result dict (in-place update of base_result)."""
    findings = base_result.get("findings", [])
    metadata = base_result.get("metadata", {})
    ext = os.path.splitext(path)[1].lower()

    # ── 1. Extension / Content mismatch (already in file_signature_check but richer here) ──
    sig = _content_signature(path)
    if sig.get("kind") not in ("unreadable", "empty", "unknown"):
        ext_matches = sig.get("extensions", ())
        if ext and ext not in ext_matches:
            findings.insert(0, _mf("Mismatch", "High", "High",
                "Extension–content mismatch (file may be disguised)",
                f"File extension is '{ext}' but byte-level signature identifies it as "
                f"'{sig['label']}' (expected extensions: {ext_matches}). "
                "Renaming a file to hide its true nature is a common evidence-tampering technique."))

    # ── 2. PDF-specific extended checks ────────────────────────────────────────
    if ext == ".pdf" or sig.get("label","").startswith("PDF"):
        try:
            with open(path, "rb") as f:
                raw = f.read()
            raw_text = raw.decode("latin-1", errors="replace")
            # Check for multiple conflicting version headers (sign of PDF patching/transplanting)
            version_markers = re.findall(r"%PDF-(\d+\.\d+)", raw_text[:2000])
            if len(set(version_markers)) > 1:
                findings.append(_mf("Mismatch", "High", "Moderate",
                    "Multiple conflicting PDF version headers",
                    f"Found PDF version markers: {set(version_markers)}. "
                    "PDF patching/transplanting can produce this inconsistency."))
            # XRef stream vs cross-reference table mismatch
            has_xref_stream = b"/XRef" in raw[: min(len(raw), 2048 * 10)]
            has_xref_table = b"\nxref\n" in raw or b"\r\nxref\r\n" in raw
            if has_xref_stream and has_xref_table:
                findings.append(_mf("Mismatch", "Review", "Low",
                    "Hybrid PDF xref (stream + table) — possible incremental update/tampering",
                    "Both a classic xref table and an xref stream found. This occurs with incremental "
                    "updates (annotations, e-signatures) and sometimes with edited PDFs."))
            # Producer tool vs Creator mismatch
            creator = metadata.get("Creator", "")
            producer = metadata.get("Producer", "")
            if creator and producer and creator.lower() != producer.lower():
                # Check for obvious impossibilities
                web_apps = {"word", "writer", "libreoffice", "wps", "google docs", "pages"}
                print_drivers = {"ghostscript", "cutepdf", "dopdf", "pdfcreator", "bullzip", "foxit", "nitro"}
                if any(w in creator.lower() for w in web_apps) and any(p in producer.lower() for p in print_drivers):
                    pass  # This is normal (Word → PDFCreator)
                elif any(p in producer.lower() for p in {"adobe acrobat", "acrobat distiller"}) and \
                     creator and "adobe" not in creator.lower():
                    findings.append(_mf("Mismatch", "Review", "Low",
                        "Creator tool inconsistent with Adobe Acrobat producer",
                        f"Creator='{creator}' but Producer='{producer}' — document may have had its "
                        "metadata edited, or was assembled from different-origin components."))
            # AI text markers in readable PDF text
            text_sample = raw_text[: min(len(raw_text), 50000)]
            found_ai_markers = [m for m in AI_TEXT_MARKERS if m in text_sample.lower()]
            if len(found_ai_markers) >= 2:
                findings.append(_mf("AI-Generated", "Review", "Moderate",
                    "AI-generated text markers detected in document",
                    f"Phrases associated with AI language models found: {found_ai_markers[:5]}. "
                    "This suggests document content may have been generated or heavily edited with AI tools."))
            # Unusual object count (very sparse PDF may indicate minimal wrapper around injected content)
            obj_count = metadata.get("Object count", 0)
            if isinstance(obj_count, int) and obj_count < 5 and os.path.getsize(path) > 50000:
                findings.append(_mf("Mismatch", "Review", "Low",
                    "Unusually low PDF object count for file size",
                    f"Only {obj_count} objects in a {os.path.getsize(path)//1024} KB file — "
                    "could indicate stream-level embedding or obfuscation."))
        except Exception as e:
            logger.debug("PDF extended: %s", e)

    # ── 3. DOCX/XLSX/PPTX extended mismatch checks ─────────────────────────────
    if ext in (".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".odt", ".ods", ".odp"):
        try:
            import zipfile
            if zipfile.is_zipfile(path):
                with zipfile.ZipFile(path, "r") as z:
                    names = z.namelist()
                    # Check for embedded files in unexpected locations
                    embedded_media = [n for n in names if any(
                        n.lower().endswith(e) for e in (".exe", ".dll", ".ps1", ".vbs", ".bat", ".com"))]
                    if embedded_media:
                        findings.append(_mf("Mismatch", "Critical", "High",
                            "Executable files embedded in Office document",
                            f"Potentially malicious embedded files found: {embedded_media[:5]}"))
                    # Author vs last-modified-by mismatch
                    creator = metadata.get("Creator", "")
                    last_mod = metadata.get("Lastmodifiedby", "")
                    if creator and last_mod and creator.lower() != last_mod.lower():
                        findings.append(_mf("Mismatch", "Review", "Moderate",
                            "Document author and last editor are different persons",
                            f"Original author: '{creator}', Last modified by: '{last_mod}'. "
                            "May indicate the document was edited by someone other than the claimed author."))
                    # Application vs expected format mismatch
                    app = metadata.get("Application", "")
                    if app:
                        if ext in (".docx",".docm") and app and "word" not in app.lower() and "writer" not in app.lower():
                            findings.append(_mf("Mismatch", "Review", "Moderate",
                                "Application tag inconsistent with DOCX format",
                                f"Application='{app}' saved a .docx file. May indicate format conversion or metadata spoofing."))
                        elif ext in (".xlsx",".xlsm") and app and "excel" not in app.lower() and "calc" not in app.lower():
                            findings.append(_mf("Mismatch", "Review", "Moderate",
                                "Application tag inconsistent with XLSX format",
                                f"Application='{app}' saved a .xlsx file."))
                    # Check document.xml for AI text markers
                    doc_xml_names = [n for n in names if n.endswith("word/document.xml") or
                                     n.endswith("xl/sharedStrings.xml")]
                    for xn in doc_xml_names[:2]:
                        try:
                            xml_text = z.read(xn).decode("utf-8", "ignore").lower()
                            # Strip XML tags for cleaner text search
                            clean_text = re.sub(r"<[^>]+>", " ", xml_text)
                            found_ai = [m for m in AI_TEXT_MARKERS if m in clean_text]
                            if len(found_ai) >= 2:
                                findings.append(_mf("AI-Generated", "Review", "Moderate",
                                    "AI-generated text markers in document content",
                                    f"AI language model phrases found: {found_ai[:5]}"))
                                break
                        except Exception: pass
                    # Revision count sanity check (near-zero revisions on large complex docs)
                    rev = metadata.get("Revision", "")
                    try:
                        rev_n = int(rev)
                        size_kb = os.path.getsize(path) / 1024
                        if rev_n <= 1 and size_kb > 200:
                            findings.append(_mf("Mismatch", "Review", "Low",
                                "Complex document with only 1 revision — may be newly generated or revision-reset",
                                f"Revision count {rev_n} for a {size_kb:.0f} KB document is unusual for organically authored content."))
                    except Exception: pass
        except Exception as e:
            logger.debug("DOCX extended: %s", e)

    # ── 4. Plain text AI marker check ─────────────────────────────────────────
    if ext in (".txt", ".md", ".csv", ".rtf"):
        try:
            with open(path, "rb") as f:
                sample = f.read(min(65536, os.path.getsize(path))).decode("utf-8", "ignore").lower()
            found_ai = [m for m in AI_TEXT_MARKERS if m in sample]
            if len(found_ai) >= 2:
                findings.append(_mf("AI-Generated", "Review", "Moderate",
                    "AI-generated text language markers in plain text file",
                    f"Phrases strongly associated with AI generation: {found_ai[:5]}"))
        except Exception: pass

    # ── 5. Filename vs content language mismatch (heuristic) ─────────────────
    fname = os.path.basename(path).lower()
    # If filename suggests image but content is doc etc.
    img_kw = ("photo", "image", "picture", "scan", "screenshot", "img_", "pic_", "dsc_")
    doc_kw = ("report", "letter", "invoice", "contract", "agreement", "statement")
    if any(k in fname for k in img_kw) and sig.get("kind") == "document":
        findings.append(_mf("Mismatch", "Review", "Low",
            "Filename suggests image but content is a document",
            f"Filename '{os.path.basename(path)}' has image-suggesting keywords but the file is a {sig.get('label','document')}."))
    elif any(k in fname for k in doc_kw) and sig.get("kind") == "image":
        findings.append(_mf("Mismatch", "Review", "Low",
            "Filename suggests document but content is an image",
            f"Filename '{os.path.basename(path)}' has document keywords but the file is a {sig.get('label','image')}."))

    base_result["findings"] = findings
    return base_result


def analyze_media(path: str, progress=None, out_dir: str = "") -> Dict:
    kind = detect_media_type(path)
    sig = file_signature_check(path)
    try:
        if kind == "image":
            res = analyze_image_advanced(path, out_dir)
        elif kind == "video":
            res = analyze_video_advanced(path, progress)
        elif kind == "audio":
            res = analyze_audio_advanced(path, progress)
        elif kind == "document":
            res = analyze_document_forensics(path)
        else:
            hashes = compute_hashes(path)
            res = {"media_type": "unknown", "path": os.path.abspath(path),
                   "sha256": hashes.get("sha256", ""), "md5": hashes.get("md5", ""),
                   "sha1": hashes.get("sha1", ""), "metadata": {}, "findings": [],
                   "limitations": []}
            if _content_signature(path).get("kind") == "empty":
                res["findings"].append(_mf("Integrity", "High", "High", "No content to analyze", "The file is zero bytes."))
            else:
                res["findings"].append(_mf("Analysis", "Review", "High", "Unsupported or unknown file format",
                    "No safe parser was selected from the extension or byte signature."))
    except Exception as exc:
        # A missing decoder (commonly ffmpeg for MP3/AAC) must become a reportable result,
        # not an uncaught GUI exception that drops the evidence from the case report.
        hashes = compute_hashes(path)
        res = {"media_type": kind or "unknown", "path": os.path.abspath(path),
               "sha256": hashes.get("sha256", ""), "md5": hashes.get("md5", ""),
               "sha1": hashes.get("sha1", ""), "metadata": {}, "findings": [],
               "limitations": ["Signal-level analysis was not completed."]}
        res["findings"].append(_mf("Analysis", "Review", "High", "Analysis could not be completed",
            f"{type(exc).__name__}: {exc}. Preserve the original and install the required decoder/parser before re-analysis."))
    # ── Apply extended document mismatch detection for all types ──────────────
    try:
        res = analyze_document_forensics_extended(path, res)
    except Exception as e:
        logger.debug("extended doc forensics: %s", e)
    # ── Compute AI generation percentage ──────────────────────────────────────
    try:
        res["ai_generation"] = compute_ai_generation_score(res)
    except Exception as e:
        logger.debug("ai_generation_score: %s", e)
        res["ai_generation"] = {"percent": 0, "label": "Error computing score",
                                 "confidence": "None", "indicators": [], "regions": [],
                                 "time_markers": [], "note": str(e)}
    # Make geolocation status explicit. Absence of GPS is a metadata result, not proof
    # that the recording was not made at a location.
    meta = res.setdefault("metadata", {})
    geo_keys = [str(k).lower() for k in meta]
    has_geo = any("gps" in k or "latitude" in k or "longitude" in k for k in geo_keys)
    meta.setdefault("Geolocation", "Embedded GPS metadata present" if has_geo else
                    "Not present in readable embedded metadata")
    meta.setdefault("Geolocation source", "EXIF/container metadata only; filesystem/cloud/account location was not available")
    combined = sig + res.get("findings", [])
    seen = set(); unique = []
    for finding in combined:
        key = (finding.get("category"), finding.get("severity"), finding.get("finding"), finding.get("evidence"))
        if key not in seen:
            seen.add(key); unique.append(finding)
    res["findings"] = unique
    res["risk"] = forensic_risk_score(res["findings"])
    res["analyzed_at"] = datetime.datetime.now().isoformat(sep=" ", timespec="seconds")
    res["tool"] = f"{APP_NAME} v{VERSION}"
    return res


def media_report_html(results: List[Dict], case_label: str = "", examiner: str = "") -> str:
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
        if r.get("ai_voice_indicators"):
            parts.append("<h3>Synthetic-voice indicators (weak)</h3><table><tr><th>Indicator</th><th>Value</th><th>Flagged</th><th>Note</th></tr>")
            for i in r["ai_voice_indicators"]:
                parts.append(f"<tr><td>{esc(i['indicator'])}</td><td>{esc(i['value'])}</td><td>{'⚠️' if i['flagged'] else '—'}</td><td>{esc(i['note'])}</td></tr>")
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
            QFileDialog.getOpenFileName(self,"Select Image","",
            "Images (*.jpg *.jpeg *.png *.tiff *.tif *.bmp *.gif *.webp *.heic *.heif *.avif *.jfif);;All Files (*.*)")[0]))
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
        """Robust EXIF / metadata extractor for Page 8 Image Forensics tab.
        Uses modern Pillow getexif() + get_ifd() to capture sub-IFD tags
        (DateTimeOriginal, GPS, SubSecTime, etc.) that _getexif() may miss.
        """
        hashes = compute_hashes(path)
        stat = os.stat(path)

        # ─ Always-present filesystem fields ─
        props = [
            ("Filename",    os.path.basename(path)),
            ("Full Path",   os.path.abspath(path)),
            ("File Size",   fmt_size(stat.st_size)),
            ("FS Created",  datetime.datetime.fromtimestamp(stat.st_ctime).strftime("%Y-%m-%d %H:%M:%S")),
            ("FS Modified", datetime.datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S")),
        ]

        if not HAS_PIL:
            props.append(("Note", "Install Pillow for EXIF: pip install Pillow"))
            return hashes, props

        try:
            with Image.open(path) as img:
                props += [
                    ("Dimensions", f"{img.width} × {img.height} px"),
                    ("Color Mode", img.mode),
                    ("Format",     str(img.format or os.path.splitext(path)[1].upper())),
                ]

                # ─ Primary EXIF IFD ─
                exif = img.getexif()        # modern Pillow ≥5.3
                raw_exif = {}
                gps_raw  = {}

                for tid, val in exif.items():
                    tag_name = TAGS.get(tid, f"Tag_{tid}")
                    if tag_name == "GPSInfo":
                        try:
                            gps_raw = dict(exif.get_ifd(tid))   # GPS sub-IFD
                        except Exception:
                            if isinstance(val, dict):
                                gps_raw = val
                        continue
                    if isinstance(val, bytes):
                        val = val.decode("utf-8", "replace").strip("\x00")
                    if isinstance(val, (str, int, float)):
                        raw_exif[tag_name] = str(val)[:400]

                # ─ Exif sub-IFD (0x8769) ─ DateTimeOriginal, SubSecTime, LensModel …
                try:
                    for tid, val in exif.get_ifd(0x8769).items():
                        tag_name = TAGS.get(tid, f"ExifTag_{tid}")
                        if isinstance(val, bytes):
                            val = val.decode("utf-8", "replace").strip("\x00")
                        if isinstance(val, (str, int, float)):
                            raw_exif.setdefault(tag_name, str(val)[:400])
                except Exception:
                    pass

                # ─ Maker-note / interop IFDs (best-effort) ─
                for ifd_id in (0xa005,):   # Interoperability IFD
                    try:
                        for tid, val in exif.get_ifd(ifd_id).items():
                            tag_name = TAGS.get(tid, f"IFD_{ifd_id}_{tid}")
                            if isinstance(val, (str, int, float)):
                                raw_exif.setdefault(tag_name, str(val)[:300])
                    except Exception:
                        pass

                # ─ Prioritised fields at the top of the display ─
                PRIORITY_KEYS = [
                    # EXIF capture dates
                    "DateTimeOriginal", "DateTimeDigitized", "DateTime",
                    "SubSecTimeOriginal", "OffsetTimeOriginal", "OffsetTime",
                    # Device
                    "Make", "Model", "LensMake", "LensModel", "Software",
                    # Shooting params
                    "ExposureTime", "FNumber", "ISOSpeedRatings", "FocalLength",
                    "Flash", "WhiteBalance", "ExposureBiasValue", "MeteringMode",
                    # Dimensions
                    "ExifImageWidth", "ExifImageHeight", "PixelXDimension", "PixelYDimension",
                    # Misc
                    "ImageDescription", "Artist", "Copyright",
                    "Orientation", "XResolution", "YResolution", "ResolutionUnit",
                    "ColorSpace", "SceneCaptureType",
                ]

                # Add prioritised EXIF first
                shown = set()
                for k in PRIORITY_KEYS:
                    if k in raw_exif:
                        props.append((k, raw_exif[k]))
                        shown.add(k)

                # ─ GPS ─
                if gps_raw:
                    ll = _gps_to_decimal(gps_raw)
                    if ll:
                        lat, lon = ll
                        props.append(("GPS Decimal", f"{lat:.6f}, {lon:.6f}"))
                        props.append(("GPS Map Link", f"https://maps.google.com/?q={lat},{lon}"))
                        props.append(("GPS OpenStreetMap", f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}"))
                    for gid, gv in gps_raw.items():
                        gname = GPSTAGS.get(gid, f"GPS_{gid}")
                        props.append((f"GPS {gname}", str(gv)[:150]))
                else:
                    props.append(("GPS", "Not found in EXIF"))

                # ─ All remaining EXIF fields ─
                for k, v in raw_exif.items():
                    if k not in shown:
                        props.append((k, v))

                # ─ PNG text / XMP chunks ─
                try:
                    text_chunks = getattr(img, "text", None) or {}
                    if text_chunks:
                        props.append(("--- PNG Text Chunks ---", ""))
                        for k, v in text_chunks.items():
                            if isinstance(v, (str, int, float)):
                                props.append((f"PNG:{k}", str(v)[:300]))
                except Exception:
                    pass

        except Exception as e:
            props.append(("EXIF Error", str(e)))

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

        # Input row
        fr = QHBoxLayout()
        self._ml_inp = QLineEdit()
        self._ml_inp.setPlaceholderText("Select image / video / audio evidence (multiple files allowed)…")
        bb = QPushButton("Browse…"); bb.clicked.connect(self._ml_browse)
        bf = QPushButton("📂 Folder"); bf.clicked.connect(self._ml_browse_folder)
        self._ml_btn = QPushButton("🔬 Analyze"); self._ml_btn.setObjectName("PrimaryButton")
        self._ml_btn.clicked.connect(self._ml_run)
        fr.addWidget(self._ml_inp, 1); fr.addWidget(bb); fr.addWidget(bf); fr.addWidget(self._ml_btn)
        vl.addLayout(fr)
        self._ml_prog = QProgressBar(); self._ml_prog.setVisible(False); vl.addWidget(self._ml_prog)

        # Dashboard stat cards
        cr = QHBoxLayout(); cr.setSpacing(10)
        self._ml_c_files = StatCard("📁", 0, "Files Analysed", C_ACCENT1)
        self._ml_c_high  = StatCard("🚨", 0, "High-Suspicion", C_DANGER)
        self._ml_c_mod   = StatCard("⚠️", 0, "Moderate", C_WARN)
        self._ml_c_find  = StatCard("🔎", 0, "Findings (Review+)", C_GOLD)
        self._ml_c_avg   = StatCard("📊", "—", "Mean Risk Score", C_SUCCESS)
        for c in (self._ml_c_files, self._ml_c_high, self._ml_c_mod, self._ml_c_find, self._ml_c_avg):
            c.setFixedHeight(96); cr.addWidget(c)
        vl.addLayout(cr)

        sp = QSplitter(Qt.Horizontal)
        # Queue table
        lw = QWidget(); ll = QVBoxLayout(lw); ll.setContentsMargins(0, 0, 0, 0)
        ll.addWidget(QLabel("📋 Evidence queue (click a row):", styleSheet="color:#7a9bb5;background:transparent"))
        self._ml_tbl = QTableWidget(0, 4)
        self._ml_tbl.setHorizontalHeaderLabels(["File", "Type", "Risk", "Assessment"])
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
    def _ml_browse(self):
        files, _ = QFileDialog.getOpenFileNames(
            self, "Select evidence files", "",
            "All Supported Evidence ("
            "*.jpg *.jpeg *.png *.tif *.tiff *.bmp *.webp *.gif *.heic *.heif *.avif *.jfif "
            "*.mp4 *.avi *.mov *.mkv *.webm *.dav *.wmv *.3gp *.mpg *.mpeg *.m4v *.ts *.flv *.rmvb "
            "*.wav *.mp3 *.m4a *.aac *.flac *.ogg *.opus *.amr *.wma *.aiff "
            "*.pdf *.docx *.xlsx *.pptx *.doc *.xls *.ppt *.txt *.rtf *.odt "
            ");;"
            "Images (*.jpg *.jpeg *.png *.tif *.tiff *.bmp *.webp *.gif *.heic *.heif *.avif *.jfif);;"
            "Video (*.mp4 *.avi *.mov *.mkv *.webm *.dav *.wmv *.3gp *.mpg *.mpeg *.m4v *.ts *.flv);;"
            "Audio (*.wav *.mp3 *.m4a *.aac *.flac *.ogg *.opus *.amr *.wma *.aiff);;"
            "Documents (*.pdf *.docx *.xlsx *.pptx *.doc *.xls *.ppt *.txt *.rtf *.odt);;"
            "All Files (*.*)")
        if files: self._ml_inp.setText(";".join(files))

    def _ml_browse_folder(self):
        d = QFileDialog.getExistingDirectory(self, "Select evidence folder")
        if not d: return
        exts = tuple(e for v in MEDIA_EXT.values() for e in v)
        files = [os.path.join(d, f) for f in sorted(os.listdir(d)) if f.lower().endswith(exts)]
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
        TYPE_ICONS = {
            "image": "🖼️ Image", "video": "🎥 Video",
            "audio": "🎙️ Audio", "document": "📄 Document"
        }
        for r in R:
            row = self._ml_tbl.rowCount(); self._ml_tbl.insertRow(row)
            sc = r["risk"]["score"]; col = C_DANGER if sc >= 60 else C_WARN if sc >= 30 else C_SUCCESS
            self._ml_tbl.setItem(row, 0, QTableWidgetItem(os.path.basename(r["path"])))
            self._ml_tbl.setItem(row, 1, QTableWidgetItem(TYPE_ICONS.get(r["media_type"], r["media_type"])))
            self._ml_tbl.setItem(row, 2, color_item(f"{sc}/100", col))
            self._ml_tbl.setItem(row, 3, color_item(r["risk"]["label"], col))
        self._ml_c_files.set_value(len(R))
        self._ml_c_high.set_value(sum(1 for r in R if r["risk"]["score"] >= 60))
        self._ml_c_mod.set_value(sum(1 for r in R if 30 <= r["risk"]["score"] < 60))
        self._ml_c_find.set_value(sum(1 for r in R for f in r["findings"] if SEV_ORDER.get(f["severity"], 0) >= 2))
        self._ml_c_avg.set_value(f"{sum(r['risk']['score'] for r in R)/len(R):.0f}" if R else "—")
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
        # metadata ─ displayed in priority order: dates, GPS, device, then rest
        t = self._ml_tbl_meta; t.setRowCount(0)
        PRIORITY_META_KEYS = [
            # Filesystem
            "Filesystem modified", "File size", "File name",
            # EXIF capture dates (most forensically important)
            "DateTimeOriginal", "DateTimeDigitized", "DateTime",
            "SubSecTimeOriginal", "OffsetTimeOriginal", "Timezone offset",
            # GPS
            "GPS decimal", "GPS map", "GPS GPSLatitude", "GPS GPSLongitude",
            "GPS GPSLatitudeRef", "GPS GPSLongitudeRef", "GPS GPSAltitude",
            "GPS GPSDateStamp", "GPS GPSTimeStamp",
            # Device
            "Device", "Make", "Model", "Software", "LensModel",
            # Image properties
            "Format", "Dimensions", "Mode", "Metadata source",
        ]
        shown_meta_keys = set()
        meta_dict = dict(r["metadata"])
        comp_dict = {f"[JPEG] {k}": v for k, v in (r.get("compression") or {}).items()}
        all_meta = {**meta_dict, **comp_dict}
        # 1) Priority fields first
        for pk in PRIORITY_META_KEYS:
            if pk in all_meta:
                i = t.rowCount(); t.insertRow(i)
                t.setItem(i, 0, QTableWidgetItem(pk))
                t.setItem(i, 1, QTableWidgetItem(str(all_meta[pk])))
                shown_meta_keys.add(pk)
        # 2) All GPS prefixed keys not already shown
        for k, v in all_meta.items():
            if k.startswith("GPS ") and k not in shown_meta_keys:
                i = t.rowCount(); t.insertRow(i)
                t.setItem(i, 0, QTableWidgetItem(k))
                t.setItem(i, 1, QTableWidgetItem(str(v)))
                shown_meta_keys.add(k)
        # 3) Remaining fields
        for k, v in all_meta.items():
            if k not in shown_meta_keys:
                i = t.rowCount(); t.insertRow(i)
                t.setItem(i, 0, QTableWidgetItem(str(k)))
                t.setItem(i, 1, QTableWidgetItem(str(v)))
        t.resizeRowsToContents()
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
        for s in r.get("suspicious_segments", []): addrow(f"{s['start']} s", f"{s['end']} s", s["score"], s["reason"])
        for g in r.get("gaps", [])[:300]: addrow(f"frame {g['before_frame']}", f"{g['at_time_s']} s", f"{g['gap_ms']} ms", f"≈{g['estimated_missing_frames']} missing frame(s) — MISSING FRAMES")
        for a, b in r.get("duplicate_runs", [])[:300]: addrow(f"frame {a}", f"frame {b}", "—", "Duplicated / frozen frames — DUPLICATE DETECTED")
        for rp in r.get("replayed_frames", [])[:200]: addrow(f"frame {rp['frame']}", "—", "—", f"Matches earlier frame {rp['matches_frame']} — REPLAY/LOOP DETECTED")
        for f_ in r.get("inserted_frames", [])[:200]: addrow(f"frame {f_}", "—", "—", "Possible inserted / foreign frame — INSERTION SUSPECTED")
        for n_ in r.get("nonmonotonic", [])[:200]: addrow(f"frame {n_}", "—", "—", "Non-increasing timestamp — REORDERING DETECTED")
        for h in (r.get("ela") or {}).get("hotspots", [])[:100]: addrow(f"x={h['x']}, y={h['y']}", f"{h['width']}×{h['height']} px", h["mean_error"], "ELA outlier tile — POSSIBLE EDITED REGION")
        for c in r.get("copy_move", []): addrow(f"src {c['source']}", f"copy {c['copy']}", c["matches"], f"Copy-move shift {c['shift_px']} — CLONE/SPLICE DETECTED")
        # voice indicators (audio + deepfake video)
        t = self._ml_tbl_ai; t.setRowCount(0)
        all_indicators = list(r.get("ai_voice_indicators", [])) + [
            {"indicator": i["indicator"], "value": i["value"], "flagged": i["flagged"], "note": i["note"]}
            for i in r.get("deepfake_indicators", [])
        ]
        for ind in all_indicators:
            i = t.rowCount(); t.insertRow(i)
            t.setItem(i, 0, QTableWidgetItem(ind["indicator"])); t.setItem(i, 1, QTableWidgetItem(ind["value"]))
            t.setItem(i, 2, color_item("⚠ FLAGGED" if ind["flagged"] else "✓ normal", C_WARN if ind["flagged"] else C_SUCCESS))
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
        with open(path, "w", encoding="utf-8") as f: f.write(media_report_html(self._media_results, case))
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
        slim = [{k: v for k, v in r.items() if k not in ("envelope", "series")} for r in self._media_results]
        with open(path, "w", encoding="utf-8") as f: json.dump(slim, f, indent=2, default=str, ensure_ascii=False)
        self.log(f"🧾 Findings JSON saved: {path}")

    def _ml_ai_summary(self):
        r = self._ml_current()
        if not r: QMessageBox.information(self, "Media Lab", "Select a result first."); return
        if not self.ai.is_configured:
            # Offline mode: show formatted findings summary
            lines = [f"🔬 Media Forensics Summary — OFFLINE MODE",
                     f"File: {os.path.basename(r['path'])} | Type: {r.get('media_type','?').upper()}",
                     f"Risk Score: {r['risk']['score']}/100 — {r['risk']['label']}",
                     "", "=" * 60, "FINDINGS:", ""]
            for f in sorted(r["findings"], key=lambda f: -SEV_ORDER.get(f["severity"], 0)):
                lines.append(f"[{f['severity']}/{f['confidence']}] {f['category']}: {f['finding']}")
                lines.append(f"  → {f['evidence'][:200]}")
                lines.append("")
            if r.get("ai_voice_indicators") or r.get("deepfake_indicators"):
                lines += ["", "=" * 60, "AI/SYNTHETIC MEDIA INDICATORS:", ""]
                for ind in list(r.get("ai_voice_indicators", [])) + list(r.get("deepfake_indicators", [])):
                    flag = "⚠ FLAGGED" if ind.get("flagged") else "✓ normal"
                    lines.append(f"{flag} | {ind['indicator']}: {ind['value']}")
            lines += ["", "=" * 60,
                      "Configure Gemini API key in Settings for AI-powered interpretation."]
            self._ml_txt_ai.setPlainText("\n".join(lines))
            self._ml_tabs.setCurrentWidget(self._ml_txt_ai); return
        # Online mode: use enhanced media forensics prompt
        evidence_data = {
            "file": os.path.basename(r["path"]),
            "type": r["media_type"],
            "risk": r["risk"],
            "findings": r["findings"],
            "metadata": r["metadata"],
            "ai_voice_indicators": r.get("ai_voice_indicators", []),
            "deepfake_indicators": r.get("deepfake_indicators", []),
            "suspicious_segments": r.get("suspicious_segments", [])[:20],
            "gaps": r.get("gaps", [])[:10],
            "timestamps": r.get("timestamps", {}),
        }
        prompt = MEDIA_FORENSICS_PROMPT.format(
            media_json=json.dumps(evidence_data, default=str)[:12000],
            risk_score=r["risk"]["score"],
            risk_label=r["risk"]["label"]
        )
        self._ml_txt_ai.setPlainText("⏳ Generating forensic interpretation (bilingual Hindi/English)…")
        self._ml_tabs.setCurrentWidget(self._ml_txt_ai)
        w = WorkerThread(lambda progress_callback=None: self.ai._ask(prompt))
        w.finished_signal.connect(lambda t: self._ml_txt_ai.setPlainText(str(t)))
        w.error_signal.connect(lambda e: self._ml_txt_ai.setPlainText(f"AI error: {e}"))
        self._start_worker(w)

    def _ml_clear(self):
        self._media_results = []; self._ml_refresh(); self._ml_tbl_find.setRowCount(0)
        for t in (self._ml_tbl_meta, self._ml_tbl_ts, self._ml_tbl_seg, self._ml_tbl_ai, self._ml_tbl_std): t.setRowCount(0)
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
