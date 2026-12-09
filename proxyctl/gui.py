"""Qt window for the domain list, upstream DNS, redsocks, checks, and discovery."""

from __future__ import annotations

import sys

from PyQt6.QtCore import QEvent, QStringListModel, QThread, Qt, pyqtSignal
from PyQt6.QtGui import QBrush, QColor, QKeySequence, QPalette
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QCompleter,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QStatusBar,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from proxyctl.cgroup import running_comms
from proxyctl.apply import ApplyError, build, diff_text, elevate_commit, plan
from proxyctl.checks import doctor, run_test, sample_domains
from proxyctl.discover import DiscoverResult, discover
from proxyctl.model import (
    DNS_PRESETS,
    Config,
    group_order,
    load,
    merge_configs,
    new_rule,
    read_bundle,
    save,
    write_bundle,
)
from proxyctl.validate import normalize_ip, normalize_prefix, normalize_process_name, parent_covering, upstream_problem

_ROW_COLOR = {
    "OK": QColor("#1b7f3a"),
    "WARN": QColor("#b86e00"),
    "FAIL": QColor("#b42318"),
    "INFO": QColor("#1d4e89"),
}


class _CheckWorker(QThread):
    progress = pyqtSignal(str)
    finished_rows = pyqtSignal(int, list)

    def __init__(self, func) -> None:
        super().__init__()
        self.func = func

    def run(self) -> None:
        rows: list[tuple[str, str, str]] = []

        def out(line: str) -> None:
            if line.startswith("finished ") or line.startswith("Checking "):
                self.progress.emit(line)

        def record(finding) -> None:
            rows.append((finding.level, finding.scope or "Setup", finding.message))

        try:
            code = self.func(out, record)
        except Exception as exc:
            rows.append(("FAIL", "Setup", str(exc)))
            code = 1
        self.finished_rows.emit(code, rows)


class _DiscoverWorker(QThread):
    finished_result = pyqtSignal(object)

    def __init__(self, query: str, transparency: bool) -> None:
        super().__init__()
        self.query = query
        self.transparency = transparency

    def run(self) -> None:
        try:
            result = discover(self.query, transparency=self.transparency)
        except Exception as exc:
            result = DiscoverResult([str(exc)], [])
        self.finished_result.emit(result)


class _ApplyWorker(QThread):
    finished_apply = pyqtSignal(int, str)

    def run(self) -> None:
        code, output = elevate_commit()
        self.finished_apply.emit(code, output)


class MainWindow(QMainWindow):
    def __init__(self, config: Config) -> None:
        super().__init__()
        self.config = config
        self.dirty = False
        self.worker: QThread | None = None
        self.setWindowTitle("Proxplit")
        self.resize(980, 680)
        self.tabs = QTabWidget()
        self.setCentralWidget(self.tabs)
        self.setStatusBar(QStatusBar())
        self._build_domains()
        self._build_rules()
        self._build_addresses()
        self._build_processes()
        self._build_dns()
        self._build_redsocks()
        self._build_checks()
        self._build_discover()
        self._build_actions()
        self.refill_domains()
        self.refill_rules()
        self.refill_groups()
        self.refill_addresses()
        self.refill_processes()
        self.refill_dns()
        self.push_redsocks()
        self.dirty = False
        self.refresh_status()
        self._solid_menu_bar()

    def _solid_menu_bar(self) -> None:
        bar = self.menuBar()
        bar.setNativeMenuBar(False)
        window = self.palette().color(QPalette.ColorRole.Window)
        text = self.palette().color(QPalette.ColorRole.WindowText)
        highlight = self.palette().color(QPalette.ColorRole.Highlight)
        highlighted = self.palette().color(QPalette.ColorRole.HighlightedText)
        window.setAlpha(255)
        text.setAlpha(255)
        highlight.setAlpha(255)
        highlighted.setAlpha(255)
        if window.lightness() < 16:
            window = QColor("#2b3138")
            text = QColor("#f4f4f4")
        palette = bar.palette()
        palette.setColor(QPalette.ColorRole.Window, window)
        palette.setColor(QPalette.ColorRole.Button, window)
        palette.setColor(QPalette.ColorRole.Base, window)
        palette.setColor(QPalette.ColorRole.WindowText, text)
        palette.setColor(QPalette.ColorRole.ButtonText, text)
        bar.setPalette(palette)
        bar.setAutoFillBackground(True)
        bar.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        bar.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, False)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, False)
        background = window.name()
        foreground = text.name()
        accent = highlight.name()
        accent_text = highlighted.name()
        bar.setStyleSheet(
            "QMenuBar {"
            f"background-color: {background};"
            f"color: {foreground};"
            "border: 0;"
            f"border-bottom: 1px solid {foreground};"
            "padding: 2px;"
            "}"
            "QMenuBar::item {"
            f"background-color: {background};"
            f"color: {foreground};"
            "padding: 5px 12px;"
            "margin: 0;"
            "}"
            "QMenuBar::item:selected {"
            f"background-color: {accent};"
            f"color: {accent_text};"
            "}"
            "QMenu {"
            f"background-color: {background};"
            f"color: {foreground};"
            f"border: 1px solid {foreground};"
            "}"
            "QMenu::item {"
            f"background-color: {background};"
            f"color: {foreground};"
            "padding: 5px 22px;"
            "}"
            "QMenu::item:selected {"
            f"background-color: {accent};"
            f"color: {accent_text};"
            "}"
        )

    def showEvent(self, event) -> None:
        self._solid_menu_bar()
        super().showEvent(event)

    def changeEvent(self, event) -> None:
        if event.type() == QEvent.Type.PaletteChange:
            self._solid_menu_bar()
        super().changeEvent(event)

    def _build_actions(self) -> None:
        file_menu = self.menuBar().addMenu("File")
        save_action = file_menu.addAction("Save")
        save_action.setShortcut(QKeySequence.StandardKey.Save)
        save_action.setStatusTip("Save the files and install them. This asks for administrator rights.")
        save_action.triggered.connect(self.save_config)
        export_action = file_menu.addAction("Export…")
        export_action.triggered.connect(self.export_bundle)
        import_action = file_menu.addAction("Import…")
        import_action.triggered.connect(self.import_bundle)
        apply_action = self.menuBar().addAction("Apply")
        apply_action.setShortcut(QKeySequence("Ctrl+Return"))
        apply_action.triggered.connect(self.apply_config)
        self.menuBar().addAction("Reload").triggered.connect(self.reload_from_disk)

    def _build_domains(self) -> None:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(
            QLabel("Each name uses one proxy rule. The rule chooses the nft sets and the upstream proxy.")
        )
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filter")
        self.filter.textChanged.connect(self.refill_domains)
        layout.addWidget(self.filter)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Domain", "Rule", "Note"])
        self.tree.setColumnWidth(0, 360)
        self.tree.setColumnWidth(1, 140)
        self.tree.setSelectionMode(QTreeWidget.SelectionMode.ExtendedSelection)
        layout.addWidget(self.tree)
        row = QHBoxLayout()
        for label, slot in (
            ("Add", self.add_domain),
            ("Remove", self.remove_domains),
            ("Move to group", self.move_group),
            ("Prune covered names", self.prune_domains),
        ):
            button = QPushButton(label)
            button.clicked.connect(slot)
            row.addWidget(button)
        self.domain_rule = QComboBox()
        row.addWidget(self.domain_rule)
        set_rule = QPushButton("Set rule")
        set_rule.clicked.connect(self.assign_rule)
        row.addWidget(set_rule)
        row.addStretch(1)
        layout.addLayout(row)
        self.tabs.addTab(page, "Domains")

    def _build_rules(self) -> None:
        page = QWidget()
        layout = QVBoxLayout(page)
        note = QLabel(
            "A rule is one redsocks listener and one upstream proxy. "
            "throne is the current sing-box SOCKS port. "
            "Add another rule for a second local or remote proxy, then assign domains to it. "
            "Static prefixes stay on the throne sets."
        )
        note.setWordWrap(True)
        layout.addWidget(note)
        body = QHBoxLayout()
        self.rule_list = QListWidget()
        self.rule_list.currentRowChanged.connect(self._show_rule)
        body.addWidget(self.rule_list, 1)
        form_host = QWidget()
        form = QFormLayout(form_host)
        self.rule_name = QLineEdit()
        self.rule_listen = self._port_box()
        self.rule_listen6 = self._port_box()
        self.rule_proxy_ip = QLineEdit()
        self.rule_proxy_port = self._port_box()
        self.rule_type = QComboBox()
        self.rule_type.addItems(["socks5", "socks4", "http-connect", "http-relay"])
        self.rule_login = QLineEdit()
        self.rule_password = QLineEdit()
        self.rule_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.rule_password.setToolTip(
            "Sent to this rule's upstream. SOCKS5 and HTTP CONNECT use it. SOCKS4 ignores it."
        )
        self.rule_login.setPlaceholderText("optional")
        self.rule_password.setPlaceholderText("optional")
        self.rule_sets = QLabel("")
        for label, widget in (
            ("Name", self.rule_name),
            ("Listen port", self.rule_listen),
            ("IPv6 listen port", self.rule_listen6),
            ("Upstream address", self.rule_proxy_ip),
            ("Upstream port", self.rule_proxy_port),
            ("Upstream type", self.rule_type),
            ("Username", self.rule_login),
            ("Password", self.rule_password),
            ("nft sets", self.rule_sets),
        ):
            form.addRow(label, widget)
            if widget is not self.rule_sets:
                self._watch(widget)
        self.rule_name.editingFinished.connect(self._store_rule)
        self.rule_listen.valueChanged.connect(self._store_rule)
        self.rule_listen6.valueChanged.connect(self._store_rule)
        self.rule_proxy_ip.editingFinished.connect(self._store_rule)
        self.rule_proxy_port.valueChanged.connect(self._store_rule)
        self.rule_type.currentTextChanged.connect(self._store_rule)
        self.rule_login.editingFinished.connect(self._store_rule)
        self.rule_password.editingFinished.connect(self._store_rule)
        body.addWidget(form_host, 2)
        layout.addLayout(body)
        buttons = QHBoxLayout()
        add = QPushButton("Add")
        add.clicked.connect(self.add_rule)
        remove = QPushButton("Remove")
        remove.clicked.connect(self.remove_rule)
        buttons.addWidget(add)
        buttons.addWidget(remove)
        buttons.addStretch(1)
        layout.addLayout(buttons)
        self.tabs.addTab(page, "Rules")

    def _build_addresses(self) -> None:
        page = QWidget()
        layout = QVBoxLayout(page)
        note = QLabel(
            "These addresses and prefixes go straight into the nftables sets. "
            "Apply inserts them without restarting nftables, so addresses learned from DNS stay put. "
            "Published EC2 and Cloudflare prefixes in config/prefixes go into the separate set cloud_v4."
        )
        note.setWordWrap(True)
        layout.addWidget(note)
        self.address_list = QListWidget()
        layout.addWidget(self.address_list)
        row = QHBoxLayout()
        self.address_input = QLineEdit()
        self.address_input.setPlaceholderText("1.2.3.4 or 160.79.104.0/21")
        self.address_input.returnPressed.connect(self.add_address)
        row.addWidget(self.address_input)
        add = QPushButton("Add")
        add.clicked.connect(self.add_address)
        row.addWidget(add)
        remove = QPushButton("Remove")
        remove.clicked.connect(self.remove_address)
        row.addWidget(remove)
        layout.addLayout(row)
        self.tabs.addTab(page, "Addresses")

    def _build_processes(self) -> None:
        page = QWidget()
        layout = QVBoxLayout(page)
        note = QLabel(
            "A saved name redirects every IPv4 TCP connection from that process and its children. "
            "The program is not modified. Suggestions are the names running now. "
            "Apply starts the watcher. Loopback stays direct, and IPv6 is unchanged."
        )
        note.setWordWrap(True)
        layout.addWidget(note)
        self.process_list = QListWidget()
        layout.addWidget(self.process_list)
        row = QHBoxLayout()
        self.process_input = QLineEdit()
        self.process_input.setPlaceholderText("process name")
        self.process_suggestions = QStringListModel(running_comms(), self)
        completer = QCompleter(self.process_suggestions, self)
        completer.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        completer.setFilterMode(Qt.MatchFlag.MatchContains)
        self.process_input.setCompleter(completer)
        self.process_input.installEventFilter(self)
        self.process_input.returnPressed.connect(self.add_process)
        row.addWidget(self.process_input)
        add = QPushButton("Add")
        add.clicked.connect(self.add_process)
        row.addWidget(add)
        remove = QPushButton("Remove")
        remove.clicked.connect(self.remove_process)
        row.addWidget(remove)
        layout.addLayout(row)
        self.tabs.addTab(page, "Processes")

    def _build_dns(self) -> None:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(
            QLabel(
                "These are the resolvers dnsmasq asks. They must not be 127.0.0.1. "
                "Programs on this machine keep using 127.0.0.1, which is dnsmasq. "
                "Throne's own Direct DNS is separate and should stay 9.9.9.9."
            )
        )
        self.dns_list = QListWidget()
        layout.addWidget(self.dns_list)
        add_row = QHBoxLayout()
        self.dns_input = QLineEdit()
        self.dns_input.setPlaceholderText("9.9.9.9")
        add_row.addWidget(self.dns_input)
        add_button = QPushButton("Add")
        add_button.clicked.connect(self.add_dns)
        add_row.addWidget(add_button)
        layout.addLayout(add_row)
        buttons = QHBoxLayout()
        for label, slot in (
            ("Remove", self.remove_dns),
            ("Up", lambda: self.move_dns(-1)),
            ("Down", lambda: self.move_dns(1)),
        ):
            button = QPushButton(label)
            button.clicked.connect(slot)
            buttons.addWidget(button)
        self.preset = QComboBox()
        self.preset.addItems(list(DNS_PRESETS))
        buttons.addWidget(self.preset)
        use_preset = QPushButton("Replace with preset")
        use_preset.clicked.connect(self.replace_preset)
        buttons.addWidget(use_preset)
        buttons.addStretch(1)
        layout.addLayout(buttons)
        self.tabs.addTab(page, "DNS")

    def _build_redsocks(self) -> None:
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.addWidget(
            QLabel(
                "redsocks 0.5 is IPv4-only, so Apply refuses an IPv6 listen address. "
                "The upstream on this page is the throne rule. Extra proxies live on the Rules tab. "
                "nftables is not reloaded."
            )
        )
        form_host = QWidget()
        form = QFormLayout(form_host)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.red_ipv4 = QLineEdit()
        self.red_port = self._port_box()
        self.red_ipv6_on = QCheckBox("IPv6 listener (rejected by redsocks 0.5)")
        self.red_ipv6 = QLineEdit()
        self.red_port6 = self._port_box()
        self.red_proxy_ip = QLineEdit()
        self.red_proxy_port = self._port_box()
        self.red_type = QComboBox()
        self.red_type.addItems(["socks5", "socks4", "http-connect", "http-relay"])
        self.red_login = QLineEdit()
        self.red_password = QLineEdit()
        self.red_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.red_password.setToolTip(
            "Username and password for the throne upstream. Other rules are set on the Rules tab."
        )
        self.red_login.setPlaceholderText("optional")
        self.red_password.setPlaceholderText("optional")
        self.red_nofile = QSpinBox()
        self.red_nofile.setRange(1024, 1048576)
        self.red_log_info = QCheckBox("Log each session")
        self.red_log_debug = QCheckBox("Debug log")
        self.red_log = QLineEdit()
        self.red_user = QLineEdit()
        self.red_group = QLineEdit()
        self.red_redirector = QComboBox()
        self.red_redirector.addItems(["iptables", "generic"])
        self.red_udp = QCheckBox("redudp")
        self.red_udp_port = self._port_box()
        self.red_udp_dest = QLineEdit()
        self.red_udp_dest_port = self._port_box()
        self.red_dnstc = QCheckBox()
        self.red_dnstc.setToolTip("redsocks dnstc block. It answers truncated DNS replies.")
        self.red_dnstc_port = self._port_box()
        rows = (
            ("IPv4 address", self.red_ipv4),
            ("IPv4 port", self.red_port),
            ("IPv6", self.red_ipv6_on),
            ("IPv6 address", self.red_ipv6),
            ("IPv6 port", self.red_port6),
            ("Upstream address", self.red_proxy_ip),
            ("Upstream port", self.red_proxy_port),
            ("Upstream type", self.red_type),
            ("Username", self.red_login),
            ("Password", self.red_password),
            ("LimitNOFILE", self.red_nofile),
            ("Sessions", self.red_log_info),
            ("Debug", self.red_log_debug),
            ("Log destination", self.red_log),
            ("User", self.red_user),
            ("Group", self.red_group),
            ("Redirector", self.red_redirector),
            ("UDP relay", self.red_udp),
            ("redudp port", self.red_udp_port),
            ("redudp destination", self.red_udp_dest),
            ("redudp dest port", self.red_udp_dest_port),
            ("dnstc", self.red_dnstc),
            ("dnstc port", self.red_dnstc_port),
        )
        for label, widget in rows:
            caption = QLabel(label)
            caption.setMinimumWidth(caption.fontMetrics().horizontalAdvance("redudp destination") + 24)
            form.addRow(caption, widget)
            self._watch(widget)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(form_host)
        outer.addWidget(scroll)
        self.tabs.addTab(page, "Redsocks")

    def _build_checks(self) -> None:
        page = QWidget()
        layout = QVBoxLayout(page)
        buttons = QHBoxLayout()
        for label, kind in (
            ("Doctor", "doctor"),
            ("Test one per group", "sample"),
            ("Test all", "all"),
            ("Test selected", "selected"),
        ):
            button = QPushButton(label)
            button.clicked.connect(lambda _checked=False, kind=kind: self.start_check(kind))
            buttons.addWidget(button)
        buttons.addStretch(1)
        layout.addLayout(buttons)
        self.check_table = QTableWidget(0, 3)
        self.check_table.setHorizontalHeaderLabels(["Status", "Where", "Detail"])
        self.check_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.check_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.check_table.setWordWrap(True)
        self.check_table.verticalHeader().setVisible(False)
        header = self.check_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setStretchLastSection(True)
        layout.addWidget(self.check_table)
        self.checks_page = page
        self.tabs.addTab(page, "Checks")

    def _build_discover(self) -> None:
        page = QWidget()
        layout = QVBoxLayout(page)
        self.discover_notes = QLabel(
            "Suggestions are incomplete. A parent name already covers its subdomains. "
            "Nothing is added until you accept it."
        )
        self.discover_notes.setWordWrap(True)
        layout.addWidget(self.discover_notes)
        row = QHBoxLayout()
        self.discover_query = QLineEdit()
        self.discover_query.setPlaceholderText("cursor, claude.ai, telegram")
        self.discover_query.returnPressed.connect(self.search_discover)
        row.addWidget(self.discover_query)
        self.discover_ct = QCheckBox("Certificate Transparency")
        row.addWidget(self.discover_ct)
        search = QPushButton("Search")
        search.clicked.connect(self.search_discover)
        row.addWidget(search)
        layout.addLayout(row)
        self.discover_tree = QTreeWidget()
        self.discover_tree.setHeaderLabels(["Domain", "Source", "Why it showed up"])
        self.discover_tree.setColumnWidth(0, 280)
        self.discover_tree.setColumnWidth(1, 120)
        layout.addWidget(self.discover_tree)
        add_row = QHBoxLayout()
        add_row.addWidget(QLabel("Group"))
        self.discover_group = QComboBox()
        self.discover_group.setEditable(True)
        add_row.addWidget(self.discover_group)
        add = QPushButton("Add checked")
        add.clicked.connect(self.add_discovered)
        add_row.addWidget(add)
        add_row.addStretch(1)
        layout.addLayout(add_row)
        self.tabs.addTab(page, "Discover")

    def _port_box(self) -> QSpinBox:
        box = QSpinBox()
        box.setRange(1, 65535)
        return box

    def _watch(self, widget: QWidget) -> None:
        if isinstance(widget, QLineEdit):
            widget.textChanged.connect(self._mark)
        elif isinstance(widget, QSpinBox):
            widget.valueChanged.connect(self._mark)
        elif isinstance(widget, QCheckBox):
            widget.toggled.connect(self._mark)
        elif isinstance(widget, QComboBox):
            widget.currentTextChanged.connect(self._mark)

    def _mark(self, *_args) -> None:
        if getattr(self, "_loading", False):
            return
        self.dirty = True
        self.refresh_status()

    def refill_domains(self) -> None:
        needle = self.filter.text().strip().lower()
        names = self.config.names()
        self.tree.clear()
        for group, entries in group_order(self.config.domains):
            parent = QTreeWidgetItem([group or "Ungrouped", "", ""])
            parent.setFlags(parent.flags() & ~Qt.ItemFlag.ItemIsSelectable)
            matched = False
            default_rule = self.config.settings.rules[0].name if self.config.settings.rules else ""
            for entry in entries:
                rule_name = entry.rule or default_rule
                if (
                    needle
                    and needle not in entry.name
                    and needle not in (group or "").lower()
                    and needle not in rule_name.lower()
                ):
                    continue
                cover = parent_covering(entry.name, names)
                note = f"covered by {cover}" if cover else ""
                child = QTreeWidgetItem([entry.name, rule_name, note])
                child.setData(0, Qt.ItemDataRole.UserRole, entry.name)
                parent.addChild(child)
                matched = True
            if matched:
                self.tree.addTopLevelItem(parent)
                parent.setExpanded(True)

    def refill_rules(self) -> None:
        self._loading = True
        current = self.rule_list.currentItem().text() if self.rule_list.currentItem() else ""
        self.rule_list.clear()
        self.domain_rule.clear()
        for rule in self.config.settings.rules:
            self.rule_list.addItem(rule.name)
            self.domain_rule.addItem(rule.name)
        if self.rule_list.count():
            rows = [self.rule_list.item(index).text() for index in range(self.rule_list.count())]
            self.rule_list.setCurrentRow(rows.index(current) if current in rows else 0)
        self._loading = False

    def _show_rule(self, row: int) -> None:
        if row < 0 or row >= len(self.config.settings.rules):
            return
        rule = self.config.settings.rules[row]
        self._showing_rule = True
        self.rule_name.setText(rule.name)
        self.rule_listen.setValue(rule.local_port)
        self.rule_listen6.setValue(rule.local_port6)
        self.rule_proxy_ip.setText(rule.proxy_ip)
        self.rule_proxy_port.setValue(rule.proxy_port)
        self.rule_type.setCurrentText(rule.proxy_type)
        self.rule_login.setText(rule.login)
        self.rule_password.setText(rule.password)
        self.rule_sets.setText(f"{rule.set_v4}, {rule.set_v6}")
        self._showing_rule = False

    def _store_rule(self, *_args) -> None:
        if getattr(self, "_loading", False) or getattr(self, "_showing_rule", False):
            return
        row = self.rule_list.currentRow()
        if row < 0 or row >= len(self.config.settings.rules):
            return
        rule = self.config.settings.rules[row]
        name = self.rule_name.text().strip()
        if name and name != rule.name:
            taken = any(item.name == name for item in self.config.settings.rules if item is not rule)
            if taken:
                self.statusBar().showMessage(f"{name} already exists.")
            else:
                old = rule.name
                rule.name = name
                for entry in self.config.domains:
                    if entry.rule == old:
                        entry.rule = "" if row == 0 else name
                item = self.rule_list.item(row)
                if item is not None:
                    item.setText(name)
                self.domain_rule.setItemText(row, name)
        rule.local_port = self.rule_listen.value()
        rule.local_port6 = self.rule_listen6.value()
        rule.proxy_ip = self.rule_proxy_ip.text().strip()
        rule.proxy_port = self.rule_proxy_port.value()
        rule.proxy_type = self.rule_type.currentText()
        rule.login = self.rule_login.text()
        rule.password = self.rule_password.text()
        if row == 0:
            self.config.settings.mirror_default_rule()
            self.push_redsocks()
        self._mark()

    def add_rule(self) -> None:
        from PyQt6.QtWidgets import QInputDialog

        name, ok = QInputDialog.getText(self, "Add rule", "Name:")
        if not ok or not name.strip():
            return
        try:
            rule = new_rule(name, self.config.settings.rules)
        except ValueError as exc:
            QMessageBox.warning(self, "Add rule", str(exc))
            return
        self.config.settings.rules.append(rule)
        self.dirty = True
        self.refill_rules()
        self.rule_list.setCurrentRow(self.rule_list.count() - 1)
        self.refresh_status()

    def remove_rule(self) -> None:
        row = self.rule_list.currentRow()
        if row < 0 or row >= len(self.config.settings.rules):
            return
        rule = self.config.settings.rules[row]
        if rule.set_v4 == "proxied_v4":
            QMessageBox.information(self, "Remove rule", "The throne rule stays. It owns proxied_v4.")
            return
        used = [entry.name for entry in self.config.domains if entry.rule == rule.name]
        if used:
            QMessageBox.information(
                self,
                "Remove rule",
                "Move these names to another rule first:\n" + "\n".join(used[:12]),
            )
            return
        del self.config.settings.rules[row]
        self.dirty = True
        self.refill_rules()
        self.refresh_status()

    def _selected_names(self) -> list[str]:
        names = []
        for item in self.tree.selectedItems():
            stored = item.data(0, Qt.ItemDataRole.UserRole)
            if stored:
                names.append(stored)
        return names

    def assign_rule(self) -> None:
        names = self._selected_names()
        if not names:
            self.statusBar().showMessage("Select one or more domains first.")
            return
        chosen = self.domain_rule.currentText()
        for name in names:
            try:
                self.config.set_rule(name, chosen)
            except ValueError as exc:
                QMessageBox.warning(self, "Set rule", str(exc))
                return
        self.dirty = True
        self.refill_domains()
        self.refresh_status()

    def refill_groups(self) -> None:
        groups = []
        for group, _entries in group_order(self.config.domains):
            label = group or "Ungrouped"
            if label not in groups:
                groups.append(label)
        self.discover_group.blockSignals(True)
        current = self.discover_group.currentText()
        self.discover_group.clear()
        self.discover_group.addItems(groups)
        if current:
            self.discover_group.setCurrentText(current)
        self.discover_group.blockSignals(False)

    def refill_dns(self) -> None:
        self.dns_list.clear()
        self.dns_list.addItems(self.config.settings.dns_servers)

    def push_redsocks(self) -> None:
        redsocks = self.config.settings.redsocks
        self._loading = True
        self.red_ipv4.setText(redsocks.local_ip)
        self.red_port.setValue(redsocks.local_port)
        self.red_ipv6_on.setChecked(redsocks.ipv6_enabled)
        self.red_ipv6.setText(redsocks.local_ip6)
        self.red_port6.setValue(redsocks.local_port6)
        self.red_proxy_ip.setText(redsocks.proxy_ip)
        self.red_proxy_port.setValue(redsocks.proxy_port)
        self.red_type.setCurrentText(redsocks.proxy_type)
        self.red_login.setText(redsocks.login)
        self.red_password.setText(redsocks.password)
        self.red_nofile.setValue(redsocks.limit_nofile)
        self.red_log_info.setChecked(redsocks.log_info)
        self.red_log_debug.setChecked(redsocks.log_debug)
        self.red_log.setText(redsocks.log)
        self.red_user.setText(redsocks.user)
        self.red_group.setText(redsocks.group)
        self.red_redirector.setCurrentText(redsocks.redirector)
        self.red_udp.setChecked(redsocks.redudp_enabled)
        self.red_udp_port.setValue(redsocks.redudp_port)
        self.red_udp_dest.setText(redsocks.redudp_dest_ip)
        self.red_udp_dest_port.setValue(redsocks.redudp_dest_port)
        self.red_dnstc.setChecked(redsocks.dnstc_enabled)
        self.red_dnstc_port.setValue(redsocks.dnstc_port)
        self._loading = False

    def pull_redsocks(self) -> None:
        redsocks = self.config.settings.redsocks
        redsocks.local_ip = self.red_ipv4.text().strip()
        redsocks.local_port = self.red_port.value()
        redsocks.ipv6_enabled = self.red_ipv6_on.isChecked()
        redsocks.local_ip6 = self.red_ipv6.text().strip()
        redsocks.local_port6 = self.red_port6.value()
        redsocks.proxy_ip = self.red_proxy_ip.text().strip()
        redsocks.proxy_port = self.red_proxy_port.value()
        redsocks.proxy_type = self.red_type.currentText()
        redsocks.login = self.red_login.text()
        redsocks.password = self.red_password.text()
        if self.config.settings.rules:
            rule = self.config.settings.rules[0]
            rule.local_port = redsocks.local_port
            rule.local_port6 = redsocks.local_port6
            rule.proxy_ip = redsocks.proxy_ip
            rule.proxy_port = redsocks.proxy_port
            rule.proxy_type = redsocks.proxy_type
            rule.login = redsocks.login
            rule.password = redsocks.password
        redsocks.limit_nofile = self.red_nofile.value()
        redsocks.log_info = self.red_log_info.isChecked()
        redsocks.log_debug = self.red_log_debug.isChecked()
        redsocks.log = self.red_log.text().strip()
        redsocks.user = self.red_user.text().strip()
        redsocks.group = self.red_group.text().strip()
        redsocks.redirector = self.red_redirector.currentText()
        redsocks.redudp_enabled = self.red_udp.isChecked()
        redsocks.redudp_port = self.red_udp_port.value()
        redsocks.redudp_dest_ip = self.red_udp_dest.text().strip()
        redsocks.redudp_dest_port = self.red_udp_dest_port.value()
        redsocks.dnstc_enabled = self.red_dnstc.isChecked()
        redsocks.dnstc_port = self.red_dnstc_port.value()

    def refresh_status(self) -> None:
        state = "unsaved changes" if self.dirty else "saved"
        try:
            text = diff_text(build(self.config))
            installed = "matches what is installed" if not text.strip() else "differs from what is installed"
        except Exception:
            installed = "could not compare with /etc"
        self.statusBar().showMessage(f"{state}; {installed}. v4 and v6 use the same names.")

    def _write_local(self) -> bool:
        self.pull_redsocks()
        try:
            save(self.config)
        except ValueError as exc:
            QMessageBox.warning(self, "Cannot save", str(exc))
            return False
        self.dirty = False
        self.config = load()
        self.push_redsocks()
        self.refill_domains()
        self.refill_rules()
        self.refill_groups()
        self.refill_addresses()
        self.refill_processes()
        self.refill_dns()
        self.refresh_status()
        return True

    def save_config(self) -> bool:
        if self._busy():
            return False
        if not self._write_local():
            return False
        self._install(confirm=False)
        return True

    def _refill_all(self) -> None:
        self.push_redsocks()
        self.refill_domains()
        self.refill_rules()
        self.refill_groups()
        self.refill_addresses()
        self.refill_processes()
        self.refill_dns()
        self.refresh_status()

    def export_bundle(self) -> None:
        self.pull_redsocks()
        path, _selected = QFileDialog.getSaveFileName(
            self,
            "Export configuration",
            "proxplit-config.json",
            "JSON (*.json)",
        )
        if not path:
            return
        try:
            write_bundle(path, self.config)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Export", str(exc))
            return
        self.statusBar().showMessage(f"Exported {path}")

    def import_bundle(self) -> None:
        if self._busy():
            return
        path, _selected = QFileDialog.getOpenFileName(
            self,
            "Import configuration",
            "",
            "JSON (*.json)",
        )
        if not path:
            return
        try:
            incoming = read_bundle(path)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Import", str(exc))
            return
        box = QMessageBox(self)
        box.setWindowTitle("Import")
        box.setText(
            f"{len(incoming.domains)} domains, "
            f"{len(incoming.settings.dns_servers)} upstreams, "
            f"{len(incoming.settings.addresses)} static addresses."
        )
        box.setInformativeText(
            "Merge adds names, upstreams, and prefixes that this machine does not already have. "
            "Replace uses the file as the saved configuration. "
            "Replace and install also asks for administrator rights."
        )
        merge_button = box.addButton("Merge", QMessageBox.ButtonRole.AcceptRole)
        replace_button = box.addButton("Replace", QMessageBox.ButtonRole.AcceptRole)
        apply_button = box.addButton("Replace and install", QMessageBox.ButtonRole.AcceptRole)
        box.addButton(QMessageBox.StandardButton.Cancel)
        box.exec()
        chosen = box.clickedButton()
        if chosen is merge_button:
            self.pull_redsocks()
            self.config = merge_configs(self.config, incoming)
            mode = "merge"
        elif chosen is replace_button:
            self.config = incoming
            mode = "replace"
        elif chosen is apply_button:
            self.config = incoming
            mode = "apply"
        else:
            return
        self.dirty = True
        self._refill_all()
        if mode == "apply":
            self.save_config()
            return
        if self._write_local():
            verb = "Merged into" if mode == "merge" else "Replaced"
            self.statusBar().showMessage(f"{verb} the saved configuration.")

    def reload_from_disk(self) -> None:
        if self.dirty:
            answer = QMessageBox.question(
                self,
                "Reload",
                "Discard unsaved edits and reload the files?",
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        try:
            self.config = load()
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Reload", str(exc))
            return
        self.dirty = False
        self.push_redsocks()
        self.refill_domains()
        self.refill_rules()
        self.refill_groups()
        self.refill_addresses()
        self.refill_processes()
        self.refill_dns()
        self.refresh_status()

    def closeEvent(self, event) -> None:
        if self.worker is not None and self.worker.isRunning():
            self.statusBar().showMessage("Wait for the current job to finish.")
            event.ignore()
            return
        if not self.dirty:
            event.accept()
            return
        answer = QMessageBox.question(
            self,
            "Quit",
            "Save changes before closing?",
            QMessageBox.StandardButton.Save
            | QMessageBox.StandardButton.Discard
            | QMessageBox.StandardButton.Cancel,
        )
        if answer == QMessageBox.StandardButton.Cancel:
            event.ignore()
            return
        if answer == QMessageBox.StandardButton.Save:
            if not self._write_local() or not self._install_blocking():
                event.ignore()
                return
        event.accept()

    def add_domain(self) -> None:
        from PyQt6.QtWidgets import QInputDialog

        name, ok = QInputDialog.getText(self, "Add domain", "Hostname:")
        if not ok or not name.strip():
            return
        group, ok = QInputDialog.getText(self, "Add domain", "Group:", text=self._selected_group())
        if not ok:
            return
        try:
            self.config.add_domain(name, group, self.domain_rule.currentText())
        except ValueError as exc:
            QMessageBox.warning(self, "Add domain", str(exc))
            return
        self.dirty = True
        self.refill_domains()
        self.refill_groups()
        self.refresh_status()

    def _selected_group(self) -> str:
        items = self.tree.selectedItems()
        if not items:
            return ""
        item = items[0]
        if item.parent() is None:
            label = item.text(0)
            return "" if label == "Ungrouped" else label
        parent = item.parent()
        if parent is None:
            return ""
        label = parent.text(0)
        return "" if label == "Ungrouped" else label

    def remove_domains(self) -> None:
        names = []
        for item in self.tree.selectedItems():
            stored = item.data(0, Qt.ItemDataRole.UserRole)
            if stored:
                names.append(stored)
        if not names:
            return
        answer = QMessageBox.question(self, "Remove", "Remove " + ", ".join(names) + "?")
        if answer != QMessageBox.StandardButton.Yes:
            return
        for name in names:
            self.config.remove_domain(name)
        self.dirty = True
        self.refill_domains()
        self.refill_groups()
        self.refresh_status()

    def move_group(self) -> None:
        from PyQt6.QtWidgets import QInputDialog

        names = [
            item.data(0, Qt.ItemDataRole.UserRole)
            for item in self.tree.selectedItems()
            if item.data(0, Qt.ItemDataRole.UserRole)
        ]
        if not names:
            return
        group, ok = QInputDialog.getText(self, "Group", "Group:")
        if not ok:
            return
        for name in names:
            self.config.set_group(name, group)
        self.dirty = True
        self.refill_domains()
        self.refill_groups()
        self.refresh_status()

    def prune_domains(self) -> None:
        removed = self.config.prune()
        if not removed:
            self.statusBar().showMessage("Nothing redundant.")
            return
        self.dirty = True
        self.refill_domains()
        self.refill_groups()
        self.refresh_status()
        self.statusBar().showMessage(f"Removed {len(removed)} names that a parent already covers.")

    def add_dns(self) -> None:
        try:
            address = normalize_ip(self.dns_input.text())
        except ValueError as exc:
            QMessageBox.warning(self, "DNS", str(exc))
            return
        problem = upstream_problem(address, self.config.settings.dns_listen)
        if problem:
            QMessageBox.warning(self, "DNS", problem)
            return
        if address in self.config.settings.dns_servers:
            return
        self.config.settings.dns_servers.append(address)
        self.dns_input.clear()
        self.dirty = True
        self.refill_dns()
        self.refresh_status()

    def remove_dns(self) -> None:
        row = self.dns_list.currentRow()
        if row < 0:
            return
        del self.config.settings.dns_servers[row]
        self.dirty = True
        self.refill_dns()
        self.refresh_status()

    def move_dns(self, delta: int) -> None:
        row = self.dns_list.currentRow()
        servers = self.config.settings.dns_servers
        target = row + delta
        if row < 0 or target < 0 or target >= len(servers):
            return
        servers[row], servers[target] = servers[target], servers[row]
        self.dirty = True
        self.refill_dns()
        self.dns_list.setCurrentRow(target)
        self.refresh_status()

    def replace_preset(self) -> None:
        self.config.settings.dns_servers = list(DNS_PRESETS[self.preset.currentText()])
        self.dirty = True
        self.refill_dns()
        self.refresh_status()

    def apply_config(self) -> None:
        if self._busy():
            return
        if not self._write_local():
            return
        self._install(confirm=True)

    def _install(self, confirm: bool) -> None:
        if self._busy():
            return
        title = "Apply" if confirm else "Save"
        try:
            text, problems = plan(self.config)
        except (OSError, ApplyError) as exc:
            QMessageBox.warning(self, title, str(exc))
            return
        if problems:
            QMessageBox.warning(self, title, "\n".join(problems))
            return
        if not text.strip():
            self.statusBar().showMessage("Saved. Already installed.")
            if confirm:
                QMessageBox.information(self, title, "Already installed.")
            return
        if confirm:
            box = QMessageBox(self)
            box.setWindowTitle("Apply")
            box.setText(
                "Install the saved files. systemd reloads, then dnsmasq and redsocks restart. "
                "Static addresses are inserted into the live nft sets. nftables is not restarted."
            )
            box.setDetailedText(text)
            box.setStandardButtons(QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Cancel)
            if box.exec() != QMessageBox.StandardButton.Ok:
                return
        self._install_title = title
        self.worker = _ApplyWorker()
        self.worker.finished_apply.connect(self._apply_finished)
        self.worker.start()
        self.statusBar().showMessage("Waiting for authorization…")

    def _install_blocking(self) -> bool:
        try:
            text, problems = plan(self.config)
        except (OSError, ApplyError) as exc:
            QMessageBox.warning(self, "Save", str(exc))
            return False
        if problems:
            QMessageBox.warning(self, "Save", "\n".join(problems))
            return False
        if not text.strip():
            return True
        self.statusBar().showMessage("Waiting for authorization…")
        QApplication.processEvents()
        code, output = elevate_commit()
        self.refresh_status()
        if code != 0:
            QMessageBox.warning(self, "Save", output or f"Install failed ({code}).")
            return False
        return True

    def _apply_finished(self, code: int, output: str) -> None:
        self.refresh_status()
        title = getattr(self, "_install_title", "Apply")
        if code == 0:
            QMessageBox.information(self, title, output or "Applied.")
        else:
            QMessageBox.warning(self, title, output or f"Install failed ({code}).")

    def eventFilter(self, watched, event):
        if watched is getattr(self, "process_input", None) and event.type() == QEvent.Type.FocusIn:
            self.process_suggestions.setStringList(running_comms())
        return super().eventFilter(watched, event)

    def refill_processes(self) -> None:
        self.process_list.clear()
        self.process_list.addItems(self.config.settings.processes)

    def add_process(self) -> None:
        try:
            name = normalize_process_name(self.process_input.text())
        except ValueError as exc:
            self.statusBar().showMessage(str(exc))
            return
        if name in self.config.settings.processes:
            self.statusBar().showMessage(f"{name} is already listed.")
            return
        self.config.settings.processes.append(name)
        self.process_input.clear()
        self.refill_processes()
        self.dirty = True
        self.refresh_status()

    def remove_process(self) -> None:
        row = self.process_list.currentRow()
        if row < 0:
            return
        del self.config.settings.processes[row]
        self.refill_processes()
        self.dirty = True
        self.refresh_status()

    def refill_addresses(self) -> None:
        self.address_list.clear()
        self.address_list.addItems(self.config.settings.addresses)

    def add_address(self) -> None:
        try:
            prefix = normalize_prefix(self.address_input.text())
        except ValueError as exc:
            QMessageBox.warning(self, "Address", str(exc))
            return
        if prefix in self.config.settings.addresses:
            self.statusBar().showMessage(f"{prefix} is already listed.")
            return
        self.config.settings.addresses.append(prefix)
        self.address_input.clear()
        self.dirty = True
        self.refill_addresses()
        self.refresh_status()

    def remove_address(self) -> None:
        row = self.address_list.currentRow()
        if row < 0:
            return
        del self.config.settings.addresses[row]
        self.dirty = True
        self.refill_addresses()
        self.refresh_status()

    def _show_check_rows(self, code: int, rows: list) -> None:
        self.check_table.setRowCount(len(rows))
        base = self.palette().color(QPalette.ColorRole.Base)
        for index, row in enumerate(rows):
            level, scope, message = row
            accent = _ROW_COLOR.get(level, QColor("#555555"))
            status = QTableWidgetItem(level)
            status.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            status.setBackground(QBrush(accent))
            status.setForeground(QBrush(QColor("#ffffff")))
            tint = QColor(
                int(base.red() * 0.82 + accent.red() * 0.18),
                int(base.green() * 0.82 + accent.green() * 0.18),
                int(base.blue() * 0.82 + accent.blue() * 0.18),
            )
            where = QTableWidgetItem(scope)
            detail = QTableWidgetItem(message)
            where.setBackground(QBrush(tint))
            detail.setBackground(QBrush(tint))
            self.check_table.setItem(index, 0, status)
            self.check_table.setItem(index, 1, where)
            self.check_table.setItem(index, 2, detail)
        self.check_table.resizeRowsToContents()
        self.statusBar().showMessage(f"Check finished, status {code}. {len(rows)} rows.")

    def start_check(self, kind: str) -> None:
        if self._busy():
            return
        self.pull_redsocks()
        self.tabs.setCurrentWidget(self.checks_page)
        self.check_table.setRowCount(0)
        if kind == "doctor":
            func = lambda out, record: doctor(self.config, out, record)
        elif kind == "sample":
            names = sample_domains(self.config)
            func = lambda out, record: run_test(self.config, names, out, record=record)
        elif kind == "selected":
            names = [
                item.data(0, Qt.ItemDataRole.UserRole)
                for item in self.tree.selectedItems()
                if item.data(0, Qt.ItemDataRole.UserRole)
            ]
            if not names:
                self.statusBar().showMessage("Select domains on the Domains tab first.")
                return
            func = lambda out, record: run_test(self.config, names, out, record=record)
        else:
            names = [entry.name for entry in self.config.domains]
            func = lambda out, record: run_test(self.config, names, out, record=record)
        self.worker = _CheckWorker(func)
        self.worker.progress.connect(self.statusBar().showMessage)
        self.worker.finished_rows.connect(self._show_check_rows)
        self.worker.start()
        self.statusBar().showMessage("Running checks…")

    def search_discover(self) -> None:
        if self._busy():
            return
        query = self.discover_query.text().strip()
        if not query:
            return
        self.discover_notes.setText("Searching…")
        self.worker = _DiscoverWorker(query, self.discover_ct.isChecked())
        self.worker.finished_result.connect(self._show_discover)
        self.worker.start()

    def _show_discover(self, result: DiscoverResult) -> None:
        self.discover_notes.setText(" ".join(result.notes))
        self.discover_tree.clear()
        names = self.config.names()
        for item in result.suggestions:
            listed = item.domain in names or parent_covering(item.domain, names) is not None
            row = QTreeWidgetItem(
                [
                    item.domain,
                    item.source,
                    ("already covered. " if listed else "") + item.detail,
                ]
            )
            row.setFlags(row.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            row.setCheckState(0, Qt.CheckState.Unchecked)
            self.discover_tree.addTopLevelItem(row)
        self.statusBar().showMessage(f"{len(result.suggestions)} suggestions.")

    def add_discovered(self) -> None:
        group = self.discover_group.currentText().strip()
        added = []
        for index in range(self.discover_tree.topLevelItemCount()):
            item = self.discover_tree.topLevelItem(index)
            if item is None or item.checkState(0) != Qt.CheckState.Checked:
                continue
            try:
                self.config.add_domain(item.text(0), group)
            except ValueError:
                continue
            added.append(item.text(0))
        if not added:
            self.statusBar().showMessage("Nothing new was added.")
            return
        self.dirty = True
        self.refill_domains()
        self.refill_groups()
        self.refresh_status()
        self.statusBar().showMessage(
            f"Added {len(added)}. Save and apply when the list looks right."
        )

    def _busy(self) -> bool:
        if self.worker is not None and self.worker.isRunning():
            self.statusBar().showMessage("Wait for the current job to finish.")
            return True
        return False


def run() -> int:
    app = QApplication.instance() or QApplication(sys.argv)
    try:
        config = load()
    except (OSError, ValueError) as exc:
        QMessageBox.critical(None, "Proxyctl", str(exc))
        return 2
    window = MainWindow(config)
    window.show()
    return app.exec()
