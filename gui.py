"""
gui.py — графический интерфейс SecureBackup на PySide6 (Qt), светлая тема.
Запуск:  python gui.py
Интерфейс полностью описан в коде, Qt Designer не нужен.
"""

import sys
from pathlib import Path

from PySide6.QtCore import QSettings, Qt, QThread, Signal, QObject
from PySide6.QtGui import QColor, QFont, QPalette
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QButtonGroup, QCheckBox, QComboBox,
    QDialog, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QHeaderView,
    QLabel, QLineEdit, QMainWindow, QMessageBox, QProgressBar, QPushButton,
    QSplitter, QStackedWidget, QTableWidget, QTableWidgetItem, QVBoxLayout,
    QWidget)

from backup_core import BackupError, BackupManager
from crypto_utils import DecryptionError, password_strength_issues

# ---------------------------------------------------------------- оформление
COLORS = {
    "OK":    ("#15803d", "#dcfce7"),   # текст, фон
    "WARN":  ("#a16207", "#fef9c3"),
    "ERROR": ("#b91c1c", "#fee2e2"),
    "INFO":  ("#1d4ed8", "#dbeafe"),
    "IDLE":  ("#4b5563", "#f3f4f6"),
}
LEVEL_NAMES = {"OK": "Успех", "WARN": "Предупреждение", "ERROR": "Ошибка", "INFO": "Событие"}
TYPE_NAMES = {"full": "Полная", "incremental": "Инкрементная"}
STATUS_NAMES = {"ok": ("В порядке", "OK"), "changed": ("Изменён", "ERROR"),
                "missing": ("Отсутствует", "ERROR"), "archive_error": ("Архив повреждён", "ERROR")}

STYLE = """
QWidget { font-family: "Segoe UI", "Open Sans", sans-serif; font-size: 10pt; color: #1f2937; }
QMainWindow, QDialog, #content { background: #f4f6fb; }
#sidebar { background: #ffffff; border-right: 1px solid #e5e7eb; }
#appTitle { font-size: 16pt; font-weight: 700; color: #1e3a8a; }
#appSubtitle { color: #6b7280; font-size: 9pt; }
#navButton { text-align: left; padding: 10px 14px; border: none; border-radius: 8px;
             background: transparent; color: #374151; font-size: 10.5pt; }
#navButton:hover { background: #eef2ff; }
#navButton:checked { background: #2563eb; color: white; font-weight: 600; }
#pageTitle { font-size: 15pt; font-weight: 700; color: #111827; }
#hint { color: #6b7280; }
#card { background: white; border: 1px solid #e5e7eb; border-radius: 12px; }
#cardTitle { color: #6b7280; font-size: 9pt; }
#cardValue { font-size: 18pt; font-weight: 700; color: #111827; }
#sectionTitle { font-weight: 600; font-size: 11pt; }
QPushButton { background: white; border: 1px solid #d1d5db; border-radius: 8px; padding: 7px 14px; }
QPushButton:hover { background: #f3f4f6; }
QPushButton:disabled { color: #9ca3af; background: #f9fafb; }
QPushButton#primary { background: #2563eb; color: white; border: none; font-weight: 600; }
QPushButton#primary:hover { background: #1d4ed8; }
QPushButton#primary:disabled { background: #93c5fd; }
QPushButton#danger { color: #b91c1c; border-color: #fca5a5; }
QLineEdit, QComboBox { background: white; border: 1px solid #d1d5db; border-radius: 8px; padding: 6px 8px; }
QLineEdit:focus { border-color: #2563eb; }
QTableWidget { background: white; border: 1px solid #e5e7eb; border-radius: 8px;
               gridline-color: #f1f5f9; selection-background-color: #dbeafe; selection-color: #111827; }
QHeaderView::section { background: #f9fafb; border: none; border-bottom: 1px solid #e5e7eb;
                       padding: 6px; font-weight: 600; color: #374151; }
QProgressBar { border: none; background: #e5e7eb; border-radius: 4px; height: 8px; }
QProgressBar::chunk { background: #2563eb; border-radius: 4px; }
#banner { border-radius: 8px; padding: 9px 12px; font-weight: 600; }
"""


def human_size(n: int) -> str:
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024 or unit == "ГБ":
            return f"{n:.0f} {unit}" if unit == "Б" else f"{n:.1f} {unit}"
        n /= 1024


def paint(widget, level):
    """Окрашивает виджет (баннер, бейдж) в цвет уровня."""
    fg, bg = COLORS[level]
    widget.setStyleSheet(f"color: {fg}; background: {bg};")


def colored_item(text, level):
    item = QTableWidgetItem(text)
    fg, bg = COLORS[level]
    item.setForeground(QColor(fg))
    item.setBackground(QColor(bg))
    f = item.font(); f.setBold(True); item.setFont(f)
    return item


def make_table(headers, stretch_col=0):
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().setVisible(False)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectRows)
    t.setShowGrid(False)
    t.setAlternatingRowColors(False)
    h = t.horizontalHeader()
    for i in range(len(headers)):
        h.setSectionResizeMode(i, QHeaderView.Stretch if i == stretch_col
                               else QHeaderView.ResizeToContents)
    return t


def card(layout_cls=QVBoxLayout):
    frame = QFrame(); frame.setObjectName("card")
    lay = layout_cls(frame); lay.setContentsMargins(16, 14, 16, 14)
    return frame, lay


# ---------------------------------------------------------------- фоновые задачи
class Task(QThread):
    """Выполняет долгую операцию в отдельном потоке, чтобы окно не зависало."""
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, fn):
        super().__init__()
        self.fn = fn

    def run(self):
        try:
            self.succeeded.emit(self.fn())
        except (BackupError, DecryptionError, OSError) as e:
            self.failed.emit(str(e))


class LogBridge(QObject):
    """Передаёт записи журнала из рабочего потока в окно."""
    entry = Signal(str, str, str)


# ---------------------------------------------------------------- окно отчёта
class IntegrityReportDialog(QDialog):
    def __init__(self, report, parent=None):
        super().__init__(parent)
        self.report = report
        self.setWindowTitle("Отчёт о проверке целостности")
        self.resize(820, 560)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 18, 18, 18)
        lay.setSpacing(12)

        ok = not report["errors"]
        bad = len(report["details"]) - report["checked"]
        header = QLabel(
            ("✔  Целостность подтверждена" if ok else "✖  Обнаружены нарушения целостности") +
            f"\n{'Все файлы совпадают с эталонными хэшами SHA-256.' if ok else f'Повреждено или изменено файлов: {bad}. Копию нельзя считать надёжной.'}")
        header.setObjectName("banner")
        header.setFont(QFont(header.font().family(), 12))
        paint(header, "OK" if ok else "ERROR")
        lay.addWidget(header)

        info_frame, info = card(QGridLayout)
        rows = [("Резервная копия", f"{report['backup_created']} ({TYPE_NAMES[report['backup_type']]})"),
                ("Дата проверки", report["checked_at"]),
                ("Проверено файлов", str(len(report["details"]))),
                ("Успешно", str(report["checked"])),
                ("Нарушений", str(bad)),
                ("Методы", "AES-256-GCM (тег аутентификации) + SHA-256")]
        for i, (k, v) in enumerate(rows):
            kl = QLabel(k); kl.setObjectName("cardTitle")
            info.addWidget(kl, i // 2, (i % 2) * 2)
            info.addWidget(QLabel(f"<b>{v}</b>"), i // 2, (i % 2) * 2 + 1)
        lay.addWidget(info_frame)

        table = make_table(["Файл", "Размер", "SHA-256", "Статус"])
        for d in report["details"]:
            r = table.rowCount(); table.insertRow(r)
            table.setItem(r, 0, QTableWidgetItem(d["path"]))
            table.setItem(r, 1, QTableWidgetItem(human_size(d["size"])))
            table.setItem(r, 2, QTableWidgetItem(d["sha256"][:16] + "…"))
            name, level = STATUS_NAMES[d["status"]]
            table.setItem(r, 3, colored_item(name, level))
        lay.addWidget(table, 1)

        buttons = QHBoxLayout(); buttons.addStretch()
        save = QPushButton("Сохранить отчёт…"); save.clicked.connect(self.save)
        close = QPushButton("Закрыть"); close.setObjectName("primary"); close.clicked.connect(self.accept)
        buttons.addWidget(save); buttons.addWidget(close)
        lay.addLayout(buttons)

    def save(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Сохранить отчёт", f"integrity_report_{self.report['backup_id']}.txt",
            "Текстовый файл (*.txt)")
        if not path:
            return
        r = self.report
        lines = ["ОТЧЁТ О ПРОВЕРКЕ ЦЕЛОСТНОСТИ РЕЗЕРВНОЙ КОПИИ", "=" * 60,
                 f"Копия:          {r['backup_id']} ({TYPE_NAMES[r['backup_type']]})",
                 f"Создана:        {r['backup_created']}",
                 f"Дата проверки:  {r['checked_at']}",
                 f"Файлов:         {len(r['details'])}, успешно: {r['checked']}, "
                 f"нарушений: {len(r['details']) - r['checked']}",
                 f"Итог:           {'ЦЕЛОСТНОСТЬ ПОДТВЕРЖДЕНА' if not r['errors'] else 'ОБНАРУЖЕНЫ НАРУШЕНИЯ'}",
                 "", "Файл | Размер | SHA-256 | Статус", "-" * 60]
        for d in r["details"]:
            lines.append(f"{d['path']} | {d['size']} Б | {d['sha256']} | {STATUS_NAMES[d['status']][0]}")
        if r["errors"]:
            lines += ["", "Ошибки:"] + [f"  - {e}" for e in r["errors"]]
        Path(path).write_text("\n".join(lines), encoding="utf-8")
        QMessageBox.information(self, "Сохранено", f"Отчёт сохранён:\n{path}")


# ---------------------------------------------------------------- главное окно
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("SecureBackup — защищённое резервное копирование")
        self.resize(1120, 720)
        self.setMinimumSize(960, 620)

        self.settings = QSettings("SecureBackup", "SecureBackup")
        self.metas = []
        self.tasks = []                    # ссылки на потоки, чтобы их не удалил сборщик мусора
        self.last_check = None             # результат последней проверки в этом сеансе
        self.bridge = LogBridge()
        self.bridge.entry.connect(self.add_log_row)

        root = QWidget(); self.setCentralWidget(root)
        h = QHBoxLayout(root); h.setContentsMargins(0, 0, 0, 0); h.setSpacing(0)
        h.addWidget(self._build_sidebar())

        content = QWidget(); content.setObjectName("content")
        v = QVBoxLayout(content); v.setContentsMargins(24, 20, 24, 20); v.setSpacing(14)
        v.addWidget(self._build_storage_bar())

        self.banner = QLabel(); self.banner.setObjectName("banner"); self.banner.setWordWrap(True)
        self.progress = QProgressBar(); self.progress.setRange(0, 0)
        self.progress.setTextVisible(False); self.progress.setFixedHeight(6); self.progress.hide()
        v.addWidget(self.banner); v.addWidget(self.progress)

        self.pages = QStackedWidget()
        self.pages.addWidget(self._build_dashboard())
        self.pages.addWidget(self._build_backup_page())
        self.pages.addWidget(self._build_restore_page())
        self.pages.addWidget(self._build_log_page())
        v.addWidget(self.pages, 1)
        h.addWidget(content, 1)

        self.set_banner("Укажите папку с копиями и пароль, затем нажмите «Открыть хранилище».", "IDLE")
        self.update_dashboard()
        if self.backup_edit.text():
            self.load_log_file()

    # ============================================================ построение интерфейса
    def _build_sidebar(self):
        side = QFrame(); side.setObjectName("sidebar"); side.setFixedWidth(230)
        v = QVBoxLayout(side); v.setContentsMargins(16, 22, 16, 18); v.setSpacing(6)
        title = QLabel("🛡 SecureBackup"); title.setObjectName("appTitle")
        sub = QLabel("Защищённое резервное\nкопирование данных"); sub.setObjectName("appSubtitle")
        v.addWidget(title); v.addWidget(sub); v.addSpacing(22)

        self.nav = QButtonGroup(self); self.nav.setExclusive(True)
        for i, text in enumerate(["📊  Главная", "💾  Создание копии",
                                  "♻  Восстановление", "📜  Журнал событий"]):
            b = QPushButton(text); b.setObjectName("navButton"); b.setCheckable(True)
            b.setCursor(Qt.PointingHandCursor)
            self.nav.addButton(b, i); v.addWidget(b)
        self.nav.button(0).setChecked(True)
        self.nav.idClicked.connect(lambda i: self.pages.setCurrentIndex(i))

        v.addStretch()
        foot = QLabel("AES-256-GCM · PBKDF2 · SHA-256"); foot.setObjectName("appSubtitle")
        v.addWidget(foot)
        return side

    def _build_storage_bar(self):
        frame, lay = card(QGridLayout)
        lay.setHorizontalSpacing(10)
        lay.addWidget(QLabel("Папка с копиями:"), 0, 0)
        self.backup_edit = QLineEdit(self.settings.value("backup_dir", ""))
        self.backup_edit.setPlaceholderText("Куда сохранять зашифрованные копии (например, флешка)")
        lay.addWidget(self.backup_edit, 0, 1)
        browse = QPushButton("Обзор…"); browse.clicked.connect(lambda: self.choose_dir(self.backup_edit))
        lay.addWidget(browse, 0, 2)

        lay.addWidget(QLabel("Пароль:"), 1, 0)
        self.password_edit = QLineEdit(); self.password_edit.setEchoMode(QLineEdit.Password)
        self.password_edit.setPlaceholderText("Ключ шифрования (нигде не сохраняется)")
        self.password_edit.returnPressed.connect(self.refresh)
        lay.addWidget(self.password_edit, 1, 1)
        show = QCheckBox("Показать")
        show.toggled.connect(lambda on: self.password_edit.setEchoMode(
            QLineEdit.Normal if on else QLineEdit.Password))
        lay.addWidget(show, 1, 2)

        self.open_btn = QPushButton("Открыть хранилище"); self.open_btn.setObjectName("primary")
        self.open_btn.clicked.connect(self.refresh)
        lay.addWidget(self.open_btn, 0, 3, 2, 1)
        lay.setColumnStretch(1, 1)
        return frame

    def _page(self, title, hint):
        page = QWidget(); v = QVBoxLayout(page); v.setContentsMargins(0, 0, 0, 0); v.setSpacing(12)
        t = QLabel(title); t.setObjectName("pageTitle")
        h = QLabel(hint); h.setObjectName("hint"); h.setWordWrap(True)
        v.addWidget(t); v.addWidget(h)
        return page, v

    def _build_dashboard(self):
        page, v = self._page("Главная", "Общее состояние хранилища резервных копий.")
        grid = QGridLayout(); grid.setSpacing(12)
        self.stat_labels = {}
        stats = [("total", "Всего копий"), ("kinds", "Полных / инкрементных"),
                 ("last_created", "Последняя копия"), ("last_files", "Файлов в последней копии"),
                 ("disk", "Объём копий на диске"), ("saved", "Сэкономлено инкрементным копированием")]
        for i, (key, title) in enumerate(stats):
            frame, lay = card()
            t = QLabel(title); t.setObjectName("cardTitle")
            val = QLabel("—"); val.setObjectName("cardValue")
            lay.addWidget(t); lay.addWidget(val)
            self.stat_labels[key] = val
            grid.addWidget(frame, i // 3, i % 3)
        v.addLayout(grid)

        frame, lay = card()
        t = QLabel("Статус защиты"); t.setObjectName("sectionTitle")
        lay.addWidget(t)
        self.protection = {}
        for key, title in (("encryption", "Шифрование копий"), ("access", "Доступ к хранилищу"),
                           ("integrity", "Последняя проверка целостности")):
            row = QHBoxLayout()
            row.addWidget(QLabel(title)); row.addStretch()
            badge = QLabel(); badge.setObjectName("banner"); badge.setFixedWidth(330)
            badge.setAlignment(Qt.AlignCenter)
            row.addWidget(badge); lay.addLayout(row)
            self.protection[key] = badge
        v.addWidget(frame)
        v.addStretch()
        return page

    def _build_backup_page(self):
        page, v = self._page("Резервное копирование",
                             "Полная копия сохраняет все файлы. Инкрементная — только новые и "
                             "изменённые с момента последней копии (быстрее и занимает меньше места).")
        frame, lay = card(QGridLayout)
        lay.addWidget(QLabel("Исходная папка:"), 0, 0)
        self.source_edit = QLineEdit(self.settings.value("source_dir", ""))
        self.source_edit.setPlaceholderText("Папка с данными, которые нужно защитить")
        lay.addWidget(self.source_edit, 0, 1)
        b = QPushButton("Обзор…"); b.clicked.connect(lambda: self.choose_dir(self.source_edit))
        lay.addWidget(b, 0, 2)

        lay.addWidget(QLabel("Надёжность пароля:"), 1, 0)
        self.strength_bar = QProgressBar(); self.strength_bar.setRange(0, 4)
        self.strength_bar.setTextVisible(False); self.strength_bar.setFixedHeight(10)
        lay.addWidget(self.strength_bar, 1, 1)
        self.strength_label = QLabel(); lay.addWidget(self.strength_label, 1, 2)
        self.strength_tips = QLabel(); self.strength_tips.setObjectName("hint")
        lay.addWidget(self.strength_tips, 2, 1, 1, 2)
        lay.setColumnStretch(1, 1)
        v.addWidget(frame)
        self.password_edit.textChanged.connect(self.update_strength)
        self.update_strength("")

        row = QHBoxLayout()
        self.full_btn = QPushButton("💾  Создать полную копию"); self.full_btn.setObjectName("primary")
        self.full_btn.clicked.connect(lambda: self.backup(False))
        self.incr_btn = QPushButton("➕  Создать инкрементную копию")
        self.incr_btn.clicked.connect(lambda: self.backup(True))
        for btn in (self.full_btn, self.incr_btn):
            btn.setMinimumHeight(44); row.addWidget(btn)
        v.addLayout(row)
        v.addStretch()
        return page

    def _build_restore_page(self):
        page, v = self._page("Восстановление и проверка",
                             "Выберите копию слева. Справа — файлы в ней; для выборочного "
                             "восстановления выделите нужные (Ctrl / Shift).")
        split = QSplitter(Qt.Horizontal)
        self.backups_table = make_table(["Дата", "Тип", "Файлов", "Сохранено", "Объём"])
        self.backups_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.backups_table.itemSelectionChanged.connect(self.show_files)
        self.files_table = make_table(["Файл", "Размер"])
        self.files_table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        split.addWidget(self.backups_table); split.addWidget(self.files_table)
        split.setSizes([520, 420])
        v.addWidget(split, 1)

        row = QHBoxLayout()
        self.verify_btn = QPushButton("🔍  Проверить целостность"); self.verify_btn.setObjectName("primary")
        self.verify_btn.clicked.connect(self.verify)
        self.restore_all_btn = QPushButton("Восстановить всё")
        self.restore_all_btn.clicked.connect(lambda: self.restore(False))
        self.restore_sel_btn = QPushButton("Восстановить выбранные")
        self.restore_sel_btn.clicked.connect(lambda: self.restore(True))
        self.cleanup_btn = QPushButton("Удалить старые копии"); self.cleanup_btn.setObjectName("danger")
        self.cleanup_btn.clicked.connect(self.cleanup)
        for b in (self.verify_btn, self.restore_all_btn, self.restore_sel_btn):
            row.addWidget(b)
        row.addStretch(); row.addWidget(self.cleanup_btn)
        v.addLayout(row)
        return page

    def _build_log_page(self):
        page, v = self._page("Журнал событий",
                             "Все операции и события безопасности (включая неудачные попытки "
                             "ввода пароля). Журнал хранится в файле backup.log в папке с копиями.")
        row = QHBoxLayout()
        row.addWidget(QLabel("Показать:"))
        self.log_filter = QComboBox()
        self.log_filter.addItems(["Все события", "Успех", "Предупреждения", "Ошибки", "События"])
        self.log_filter.currentIndexChanged.connect(self.apply_log_filter)
        row.addWidget(self.log_filter)
        self.log_counts = QLabel(); self.log_counts.setObjectName("hint")
        row.addWidget(self.log_counts); row.addStretch()
        reload_btn = QPushButton("Обновить из файла"); reload_btn.clicked.connect(self.load_log_file)
        row.addWidget(reload_btn)
        v.addLayout(row)
        self.log_table = make_table(["Время", "Уровень", "Сообщение"], stretch_col=2)
        v.addWidget(self.log_table, 1)
        return page

    # ============================================================ помощники
    def choose_dir(self, edit):
        path = QFileDialog.getExistingDirectory(self, "Выберите папку", edit.text())
        if path:
            edit.setText(path)

    def set_banner(self, text, level="INFO"):
        icons = {"OK": "✔ ", "ERROR": "✖ ", "WARN": "⚠ ", "INFO": "ℹ ", "IDLE": ""}
        self.banner.setText(icons[level] + text)
        paint(self.banner, level)

    def manager(self):
        folder = self.backup_edit.text().strip()
        if not folder:
            raise BackupError("Укажите папку с копиями")
        self.settings.setValue("backup_dir", folder)
        return BackupManager(folder, log_callback=self.bridge.entry.emit)

    def password(self):
        pw = self.password_edit.text()
        if not pw:
            raise BackupError("Введите пароль")
        return pw

    def source_dir(self):
        source = self.source_edit.text().strip()
        if not source:
            raise BackupError("Укажите исходную папку")
        return source

    def selected_meta(self):
        rows = self.backups_table.selectionModel().selectedRows()
        if not rows:
            raise BackupError("Выберите копию в списке (сначала нажмите «Открыть хранилище»)")
        return self.metas[rows[0].row()]

    def set_busy(self, busy):
        for b in (self.open_btn, self.full_btn, self.incr_btn, self.verify_btn,
                  self.restore_all_btn, self.restore_sel_btn, self.cleanup_btn):
            b.setEnabled(not busy)
        self.progress.setVisible(busy)

    def run(self, title, fn, on_done):
        """Запускает операцию в фоне; ошибки показываются красным баннером."""
        self.set_busy(True)
        self.set_banner(title + "…", "INFO")
        task = Task(fn)

        def done(result):
            self.set_busy(False)
            on_done(result)

        def failed(msg):
            self.set_busy(False)
            self.set_banner(msg, "ERROR")

        task.succeeded.connect(done)
        task.failed.connect(failed)
        task.finished.connect(lambda: self.tasks.remove(task))
        self.tasks.append(task)
        task.start()

    def guard(self, fn):
        """Выполняет проверку ввода; при ошибке показывает её в баннере."""
        try:
            return fn()
        except BackupError as e:
            self.set_banner(str(e), "WARN")
            return None

    # ============================================================ пароль
    def update_strength(self, pw):
        issues = password_strength_issues(pw) if pw else ["пароль не введён"]
        score = 0 if not pw else 4 - min(len(issues), 4)
        if score == 0 and pw:
            score = 1
        name, color = [("—", "#9ca3af"), ("Слабый", "#dc2626"), ("Слабый", "#dc2626"),
                       ("Средний", "#d97706"), ("Надёжный", "#16a34a")][score]
        self.strength_bar.setValue(score)
        self.strength_bar.setStyleSheet(f"QProgressBar::chunk {{ background: {color}; border-radius: 4px; }}")
        self.strength_label.setText(f"<b style='color:{color}'>{name}</b>")
        self.strength_tips.setText("Рекомендации: " + ", ".join(issues) if pw and issues else
                                   ("Пароль соответствует рекомендациям" if pw else ""))

    # ============================================================ действия
    def refresh(self):
        args = self.guard(lambda: (self.manager(), self.password()))
        if not args:
            return
        mgr, pw = args

        def work():
            metas = [mgr.load_meta(i, pw) for i in mgr.list_backups()]
            return metas, mgr.disk_usage()

        def done(result):
            self.metas, disk = result
            self.fill_backups()
            self.update_dashboard(disk)
            self.load_log_file()
            self.set_banner(f"Хранилище открыто. Найдено копий: {len(self.metas)}", "OK")

        self.run("Открытие хранилища", work, done)

    def fill_backups(self):
        t = self.backups_table
        t.setRowCount(0); self.files_table.setRowCount(0)
        for m in reversed(self.metas):        # новые сверху
            r = t.rowCount(); t.insertRow(r)
            t.setItem(r, 0, QTableWidgetItem(m["created"].replace("T", " ")))
            t.setItem(r, 1, colored_item(TYPE_NAMES[m["type"]],
                                         "INFO" if m["type"] == "full" else "IDLE"))
            t.setItem(r, 2, QTableWidgetItem(str(len(m["files"]))))
            t.setItem(r, 3, QTableWidgetItem(str(m["stored_count"])))
            t.setItem(r, 4, QTableWidgetItem(human_size(sum(f["size"] for f in m["files"].values()))))
        self.metas = list(reversed(self.metas))   # порядок как в таблице

    def show_files(self):
        self.files_table.setRowCount(0)
        try:
            meta = self.selected_meta()
        except BackupError:
            return
        for path in sorted(meta["files"]):
            r = self.files_table.rowCount(); self.files_table.insertRow(r)
            self.files_table.setItem(r, 0, QTableWidgetItem(path))
            self.files_table.setItem(r, 1, QTableWidgetItem(human_size(meta["files"][path]["size"])))

    def update_dashboard(self, disk=None):
        metas = sorted(self.metas, key=lambda m: m["id"])
        s = BackupManager.compute_stats(metas)
        opened = bool(metas) or disk is not None
        self.stat_labels["total"].setText(str(s["total"]) if opened else "—")
        self.stat_labels["kinds"].setText(f"{s['full']} / {s['incremental']}" if opened else "—")
        self.stat_labels["last_created"].setText(s["last_created"])
        self.stat_labels["last_files"].setText(str(s["last_files"]) if metas else "—")
        self.stat_labels["disk"].setText(human_size(disk) if disk is not None else "—")
        self.stat_labels["saved"].setText(human_size(s["saved_bytes"]) if metas else "—")

        if metas:
            self.protection["encryption"].setText("AES-256-GCM включено"); paint(self.protection["encryption"], "OK")
            self.protection["access"].setText("Пароль подтверждён"); paint(self.protection["access"], "OK")
        else:
            self.protection["encryption"].setText("Нет копий" if opened else "Хранилище не открыто")
            paint(self.protection["encryption"], "IDLE")
            self.protection["access"].setText("Не выполнен вход"); paint(self.protection["access"], "IDLE")
        if self.last_check is None:
            self.protection["integrity"].setText("Не проверялась в этом сеансе")
            paint(self.protection["integrity"], "WARN" if metas else "IDLE")
        elif self.last_check["errors"]:
            self.protection["integrity"].setText(f"Нарушения! ({self.last_check['checked_at']})")
            paint(self.protection["integrity"], "ERROR")
        else:
            self.protection["integrity"].setText(f"Пройдена ({self.last_check['checked_at']})")
            paint(self.protection["integrity"], "OK")

    def backup(self, incremental):
        args = self.guard(lambda: (self.manager(), self.password(), self.source_dir()))
        if not args:
            return
        mgr, pw, source = args
        self.settings.setValue("source_dir", source)
        if not incremental:
            issues = password_strength_issues(pw)
            if issues and QMessageBox.question(
                    self, "Слабый пароль",
                    "Пароль ненадёжный: " + ", ".join(issues) + ".\nВсё равно продолжить?"
            ) != QMessageBox.Yes:
                return

        def done(meta):
            self.set_banner(f"Копия создана: файлов в папке {len(meta['files'])}, "
                            f"сохранено новых/изменённых {meta['stored_count']}", "OK")
            self.refresh_silent(mgr, pw)

        self.run("Создание " + ("инкрементной" if incremental else "полной") + " копии",
                 lambda: mgr.create_backup(source, pw, incremental), done)

    def refresh_silent(self, mgr, pw):
        """Обновляет списки после операции, не меняя баннер."""
        banner_text, banner_style = self.banner.text(), self.banner.styleSheet()

        def done(result):
            self.metas, disk = result
            self.fill_backups(); self.update_dashboard(disk)
            self.banner.setText(banner_text); self.banner.setStyleSheet(banner_style)

        self.run("Обновление списка",
                 lambda: ([mgr.load_meta(i, pw) for i in mgr.list_backups()], mgr.disk_usage()), done)

    def verify(self):
        args = self.guard(lambda: (self.manager(), self.password(), self.selected_meta()))
        if not args:
            return
        mgr, pw, meta = args

        def done(report):
            self.last_check = report
            self.update_dashboard(mgr.disk_usage())
            if report["errors"]:
                self.set_banner(f"Обнаружены нарушения целостности: {len(report['errors'])}", "ERROR")
            else:
                self.set_banner(f"Целостность подтверждена: {report['checked']} файлов", "OK")
            IntegrityReportDialog(report, self).exec()

        self.run("Проверка целостности", lambda: mgr.verify(meta["id"], pw), done)

    def restore(self, only_selected):
        args = self.guard(lambda: (self.manager(), self.password(), self.selected_meta()))
        if not args:
            return
        mgr, pw, meta = args
        selected = None
        if only_selected:
            rows = self.files_table.selectionModel().selectedRows()
            selected = [self.files_table.item(r.row(), 0).text() for r in rows]
            if not selected:
                self.set_banner("Выделите файлы в правом списке", "WARN")
                return
        target = QFileDialog.getExistingDirectory(self, "Куда восстановить файлы?")
        if not target:
            return
        if any(Path(target).iterdir()) and QMessageBox.question(
                self, "Папка не пуста",
                "В выбранной папке уже есть файлы. Файлы с теми же именами будут "
                "перезаписаны. Продолжить?") != QMessageBox.Yes:
            return

        def done(report):
            if report["errors"]:
                self.set_banner(f"Восстановлено {report['restored']}, ошибок {len(report['errors'])}: "
                                + "; ".join(report["errors"][:3]), "ERROR")
            else:
                self.set_banner(f"Восстановлено файлов: {report['restored']} → {target}", "OK")

        self.run("Восстановление", lambda: mgr.restore(meta["id"], pw, target, selected), done)

    def cleanup(self):
        args = self.guard(lambda: (self.manager(), self.password()))
        if not args:
            return
        mgr, pw = args
        if QMessageBox.question(self, "Удаление старых копий",
                                "Оставить 3 последние полные копии (с их инкрементными), "
                                "а более старые удалить?") != QMessageBox.Yes:
            return

        def done(deleted):
            self.set_banner(f"Удалено старых копий: {len(deleted)}", "OK")
            self.refresh_silent(mgr, pw)

        self.run("Удаление старых копий", lambda: mgr.cleanup(pw, 3), done)

    # ============================================================ журнал
    def load_log_file(self):
        folder = self.backup_edit.text().strip()
        if not folder or not Path(folder).is_dir():
            return
        self.log_table.setRowCount(0)
        for ts, level, msg in BackupManager(folder).read_log():
            self.add_log_row(ts, level, msg, scroll=False)
        self.apply_log_filter()

    def add_log_row(self, ts, level, msg, scroll=True):
        t = self.log_table
        t.insertRow(0)                          # новые события сверху
        t.setItem(0, 0, QTableWidgetItem(ts))
        t.setItem(0, 1, colored_item(LEVEL_NAMES.get(level, level), level))
        t.item(0, 1).setData(Qt.UserRole, level)
        item = QTableWidgetItem(msg); item.setToolTip(msg)
        t.setItem(0, 2, item)
        if scroll:
            self.apply_log_filter()

    def apply_log_filter(self):
        wanted = [None, "OK", "WARN", "ERROR", "INFO"][self.log_filter.currentIndex()]
        counts = {"OK": 0, "WARN": 0, "ERROR": 0, "INFO": 0}
        t = self.log_table
        for r in range(t.rowCount()):
            level = t.item(r, 1).data(Qt.UserRole)
            counts[level] = counts.get(level, 0) + 1
            t.setRowHidden(r, wanted is not None and level != wanted)
        self.log_counts.setText(f"успех: {counts['OK']} · предупреждений: {counts['WARN']} · "
                                f"ошибок: {counts['ERROR']}")

    def closeEvent(self, event):
        for task in list(self.tasks):
            task.wait()
        super().closeEvent(event)


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    # всегда светлая тема, даже если в Windows включена тёмная
    try:
        app.styleHints().setColorScheme(Qt.ColorScheme.Light)
    except AttributeError:
        pass                                 # старые версии Qt
    palette = QPalette()
    for role, color in ((QPalette.Window, "#f4f6fb"), (QPalette.Base, "#ffffff"),
                        (QPalette.AlternateBase, "#f9fafb"), (QPalette.Text, "#1f2937"),
                        (QPalette.WindowText, "#1f2937"), (QPalette.Button, "#ffffff"),
                        (QPalette.ButtonText, "#1f2937"), (QPalette.Highlight, "#dbeafe"),
                        (QPalette.HighlightedText, "#111827")):
        palette.setColor(role, QColor(color))
    app.setPalette(palette)
    app.setStyleSheet(STYLE)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
