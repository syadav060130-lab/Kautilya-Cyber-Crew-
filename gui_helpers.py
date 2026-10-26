# -*- coding: utf-8 -*-
"""CyberDrishti - GUI helper widgets (worker thread, table models, stat cards, timeline)."""
from .report import *  # noqa: F401,F403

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

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
