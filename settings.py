# -*- coding: utf-8 -*-
"""CyberDrishti - Settings load/save helpers."""
from .gui_helpers import *  # noqa: F401,F403

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 12 — SETTINGS HELPERS
# ══════════════════════════════════════════════════════════════════════════════

_SETTINGS_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".cyberdrishti_settings.json")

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

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
