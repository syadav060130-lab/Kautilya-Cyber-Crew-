# -*- coding: utf-8 -*-
"""CyberDrishti - Main application window (all GUI pages)."""
from .settings import *  # noqa: F401,F403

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

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
