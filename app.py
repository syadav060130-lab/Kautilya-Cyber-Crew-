# -*- coding: utf-8 -*-
"""CyberDrishti - application entry point (GUI launcher)."""
from .cli import *  # noqa: F401,F403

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


