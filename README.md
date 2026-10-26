# CyberDrishti — साइबर दृष्टि
**AI-Powered Digital Forensic Intelligence Platform** · Bihar Police Cyber Crime Investigation Unit · Cyber Hackathon 2026

CyberDrishti is a desktop forensic suite that helps investigators check whether digital evidence is authentic, preserve it with a tamper-evident chain of custody, and generate court-style reports in English and Hindi.

> Image ELA and audio/video sequence checks are **triage indicators, not proof** of manipulation. Reliable AI-voice attribution needs a validated specialist model.

## Features
- **Evidence Vault** – SHA-256 tamper-evident storage (SQLite) with a cryptographic chain of custody
- **Media Forensics Lab**
  - Images: EXIF/device/GPS/timestamp consistency, JPEG double-compression, Error Level Analysis heat-map, noise inconsistency, copy-move / splicing detection
  - Video / CCTV: missing, duplicated, inserted or reordered frames; container vs burned-in clock (OCR) vs frame timeline; compression-history segments
  - Audio / voice: cuts, ENF hum continuity, room-tone, copy-paste, AI-voice cues, per-window provenance, speaker-change detection
- **Mismatch detection** – extension vs real content, double extensions / RTL-override names, hidden appended payloads, codec/duration/fps mismatches
- **Document forensics** – DOCX/XLSX, PDF, legacy Office (OLE), RTF, text/CSV/JSON/HTML, archives, executables, SQLite
- **APK analyzer**, **process/malware scanner**, **PCAP network analyzer**, **CDR/IPDR analyzer**
- **AI Forensic Analyst** powered by Google Gemini (bilingual Hindi + English reports)
- **HTML / JSON / CSV report export**, plus a command-line mode

## Project structure
```
CyberDrishti/
├── main.py                       # launcher (GUI, or CLI when --cli / --mismatch is passed)
├── requirements.txt
├── README.md
├── .cyberdrishti_settings.example.json   # copy to .cyberdrishti_settings.json and add your key
└── cyberdrishti/
    ├── __init__.py
    ├── common.py            # imports + optional dependencies with graceful fallback
    ├── theme.py             # constants, colour palette, Qt stylesheet
    ├── prompts.py           # Gemini prompt templates
    ├── ai_engine.py         # CyberDrishtiAI (Gemini analyst)
    ├── basic_media.py       # hashing, basic image/video/audio checks, risk score
    ├── image_forensics.py   # EXIF, JPEG structure, ELA, noise, copy-move
    ├── toolchain.py         # ffmpeg / ffprobe / OCR / audio decoders with fallbacks
    ├── video_forensics.py   # CCTV frame integrity, overlay clock, compression history
    ├── audio_forensics.py   # tampering, ENF, AI-voice indicators, speaker change
    ├── file_integrity.py    # file-type sniffing, signature checks
    ├── mismatch.py          # mismatch detection engine
    ├── documents.py         # Office document forensics
    ├── multiformat.py       # PDF, OLE, RTF, text, archive, EXE, SQLite
    ├── media_pipeline.py    # analyze_media dispatcher, cross-file analysis, media report
    ├── vault.py             # Evidence Vault + chain of custody
    ├── apk_analyzer.py      # APK analysis
    ├── process_scanner.py   # process scanner
    ├── report.py            # court-style HTML report generator
    ├── gui_helpers.py       # worker thread, table model, widgets
    ├── settings.py          # load/save settings
    ├── main_window.py       # main window (all GUI pages)
    ├── cli.py               # command-line batch mode
    └── app.py               # GUI entry point
```
Modules form a simple dependency chain (each imports the one before it), listed above in that order.

## Installation
Python 3.10+ is recommended.
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate      Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```
ffmpeg and OCR are bundled via `imageio-ffmpeg`, `miniaudio` and `rapidocr-onnxruntime`, so no separate installs are needed.

## Gemini API key (for the AI analyst)
Get a key from Google AI Studio, then either enter it in the app's settings screen, or copy `.cyberdrishti_settings.example.json` to `.cyberdrishti_settings.json` and paste the key. **Never commit this file** (it is in `.gitignore`).

## Usage
```bash
python main.py                                          # launch the GUI
python main.py --cli evidence_folder/ --html report.html --json findings.json --csv metadata.csv
python main.py --mismatch suspicious.jpg other.pdf      # quick extension/content mismatch check
```

## Tech stack
Python · PySide6 (Qt) · NumPy / SciPy / OpenCV / Pillow · pandas · Scapy · SQLite · Google Gemini (`google-genai`) · fpdf2 / folium

## License / disclaimer
Built for the Cyber Hackathon 2026. Outputs are investigative aids and must be validated by a qualified examiner before use as evidence.
