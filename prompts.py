# -*- coding: utf-8 -*-
"""CyberDrishti - Gemini AI prompt templates."""
from .theme import *  # noqa: F401,F403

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

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
