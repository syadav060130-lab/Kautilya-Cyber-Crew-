# -*- coding: utf-8 -*-
"""CyberDrishti - Standard-library imports, optional third-party imports (graceful fallback), PySide6 imports, logger."""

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

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
