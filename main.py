#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CyberDrishti - Bihar Police Cyber Forensic Intelligence Suite
Launcher.

    python main.py                                   # start the GUI
    python main.py --cli FILES... --html report.html # batch media forensics
    python main.py --mismatch FILES...               # extension/content mismatch check
"""
import sys

if __name__ == "__main__":
    if any(a in ("--cli", "--mismatch") for a in sys.argv[1:]):
        from cyberdrishti.cli import cli_main
        sys.exit(cli_main(sys.argv[1:]))
    from cyberdrishti.app import main
    main()
