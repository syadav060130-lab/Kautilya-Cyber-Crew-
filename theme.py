# -*- coding: utf-8 -*-
"""CyberDrishti - App constants, colour palette and Qt style sheet."""
from .common import *  # noqa: F401,F403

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

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
