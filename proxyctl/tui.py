"""Curses UI laid out like the Qt window."""

from __future__ import annotations

import curses
import locale
import os
import subprocess

from proxyctl.cgroup import running_comms
from proxyctl.apply import ApplyError, commit, plan
from proxyctl.checks import Finding, doctor, run_test, sample_domains, summarize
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
from proxyctl.paths import BIN
from proxyctl.validate import normalize_prefix, normalize_process_name, parent_covering

TABS = ("Domains", "Rules", "Addresses", "DNS", "Redsocks", "Checks", "Discover", "Processes")

# Same fields, in the same order, as the Qt redsocks form.
REDSOCKS_FIELDS = (
    ("text", "local_ip", "IPv4 address", None),
    ("int", "local_port", "IPv4 port", (1, 65535, 1)),
    ("check", "ipv6_enabled", "IPv6", "IPv6 listener (rejected by redsocks 0.5)"),
    ("text", "local_ip6", "IPv6 address", None),
    ("int", "local_port6", "IPv6 port", (1, 65535, 1)),
    ("text", "proxy_ip", "Upstream address", None),
    ("int", "proxy_port", "Upstream port", (1, 65535, 1)),
    ("combo", "proxy_type", "Upstream type", ("socks5", "socks4", "http-connect", "http-relay")),
    ("text", "login", "Username", None),
    ("secret", "password", "Password", None),
    ("int", "limit_nofile", "LimitNOFILE", (1024, 1048576, 1024)),
    ("check", "log_info", "Sessions", "Log each session"),
    ("check", "log_debug", "Debug", "Debug log"),
    ("text", "log", "Log destination", None),
    ("text", "user", "User", None),
    ("text", "group", "Group", None),
    ("combo", "redirector", "Redirector", ("iptables", "generic")),
    ("check", "redudp_enabled", "UDP relay", "redudp"),
    ("int", "redudp_port", "redudp port", (1, 65535, 1)),
    ("text", "redudp_dest_ip", "redudp destination", None),
    ("int", "redudp_dest_port", "redudp dest port", (1, 65535, 1)),
    ("check", "dnstc_enabled", "dnstc", ""),
    ("int", "dnstc_port", "dnstc port", (1, 65535, 1)),
)

_MARK = {"OK": "✔ OK", "WARN": "▲ WARN", "FAIL": "✖ FAIL", "INFO": "● INFO"}


class App:
    def __init__(self, stdscr: curses.window) -> None:
        self.stdscr = stdscr
        self.config = load()
        self.tab = 0
        self.message = "Edits stay in the repo until you apply."
        self.dirty = False
        self.filter = ""
        self.cursor = 0
        self.collapsed: set[str] = set()
        self.marked: set[str] = set()
        self.dns_preset = 0
        self.check_rows: list[tuple[str, str, str]] = []
        self.check_summary = ""
        self.check_scroll = 0
        self.discover_query = ""
        self.discover_ct = False
        self.discover_result = DiscoverResult([], [])
        self.discover_checked: set[str] = set()
        self.discover_group = 0
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        self.stdscr.keypad(True)
        if curses.has_colors():
            curses.start_color()
            try:
                curses.use_default_colors()
                default_bg = -1
            except curses.error:
                default_bg = curses.COLOR_BLACK
            curses.init_pair(1, curses.COLOR_BLACK, curses.COLOR_GREEN)
            curses.init_pair(2, curses.COLOR_BLACK, curses.COLOR_YELLOW)
            curses.init_pair(3, curses.COLOR_WHITE, curses.COLOR_RED)
            curses.init_pair(4, curses.COLOR_BLACK, curses.COLOR_CYAN)
            curses.init_pair(5, curses.COLOR_GREEN, default_bg)
            curses.init_pair(6, curses.COLOR_YELLOW, default_bg)
            curses.init_pair(7, curses.COLOR_RED, default_bg)
            curses.init_pair(8, curses.COLOR_CYAN, default_bg)

    def run(self) -> int:
        while True:
            self.draw()
            key = self.stdscr.get_wch()
            if key == "\t":
                self._switch_tab((self.tab + 1) % len(TABS))
            elif key == curses.KEY_BTAB:
                self._switch_tab((self.tab - 1) % len(TABS))
            elif isinstance(key, str) and key in "12345678":
                self._switch_tab(int(key) - 1)
            elif key in ("q", "Q"):
                if self.dirty:
                    answer = self.prompt("Save before quitting? [y/n] ")
                    if answer is None or answer.lower() not in {"y", "yes", "n", "no"}:
                        self.message = "Still here."
                        continue
                    if answer.lower() in {"y", "yes"}:
                        self.save_config()
                        if self.dirty:
                            continue
                return 0
            elif key in ("s", "S"):
                self.save_config()
            elif key == "A":
                self.apply_config()
            elif key == "X":
                self.export_bundle()
            elif key == "I":
                self.import_bundle()
            else:
                self.handle(key)

    def _switch_tab(self, index: int) -> None:
        self.tab = index
        self.cursor = 0

    def handle(self, key: object) -> None:
        if self.tab == 0:
            self.handle_domains(key)
        elif self.tab == 1:
            self.handle_rules(key)
        elif self.tab == 2:
            self.handle_addresses(key)
        elif self.tab == 3:
            self.handle_dns(key)
        elif self.tab == 4:
            self.handle_redsocks(key)
        elif self.tab == 5:
            self.handle_checks(key)
        elif self.tab == 6:
            self.handle_discover(key)
        else:
            self.handle_processes(key)

    def tree_rows(self) -> list[tuple]:
        rows = []
        needle = self.filter.lower()
        names = self.config.names()
        for group, entries in group_order(self.config.domains):
            children = []
            default_rule = self.config.settings.rules[0].name if self.config.settings.rules else ""
            for entry in entries:
                rule_name = entry.rule or default_rule
                if (
                    needle
                    and needle not in entry.name
                    and needle not in group.lower()
                    and needle not in rule_name.lower()
                ):
                    continue
                children.append((entry, rule_name))
            if not children:
                continue
            rows.append(("group", group, group or "Ungrouped", ""))
            if group in self.collapsed:
                continue
            for index, (entry, rule_name) in enumerate(children):
                cover = parent_covering(entry.name, names)
                note = f"covered by {cover}" if cover else ""
                rows.append(("domain", entry.name, group, note, index == len(children) - 1, rule_name))
        return rows

    def handle_domains(self, key: object) -> None:
        rows = self.tree_rows()
        if key in (curses.KEY_DOWN, "j") and rows:
            self.cursor = min(len(rows) - 1, self.cursor + 1)
        elif key in (curses.KEY_UP, "k") and rows:
            self.cursor = max(0, self.cursor - 1)
        elif key in (curses.KEY_LEFT, "h") and rows:
            self._fold(rows, fold=True)
        elif key in (curses.KEY_RIGHT, "l") and rows:
            self._fold(rows, fold=False)
        elif key in ("\n", "\r", curses.KEY_ENTER) and rows:
            self.cursor = min(self.cursor, len(rows) - 1)
            if rows[self.cursor][0] == "group":
                group = rows[self.cursor][1]
                if group in self.collapsed:
                    self.collapsed.discard(group)
                else:
                    self.collapsed.add(group)
        elif key == " " and rows:
            self.cursor = min(self.cursor, len(rows) - 1)
            row = rows[self.cursor]
            if row[0] == "domain":
                if row[1] in self.marked:
                    self.marked.discard(row[1])
                else:
                    self.marked.add(row[1])
        elif key == "a":
            name = self.prompt("Domain: ")
            if not name:
                return
            group = self.prompt("Group (empty allowed): ", self._current_group(rows))
            if group is None:
                return
            try:
                self.config.add_domain(name, group)
            except ValueError as exc:
                self.message = str(exc)
                return
            self.dirty = True
            self.message = f"Added {name}."
        elif key == "d" and rows:
            self.cursor = min(self.cursor, len(rows) - 1)
            row = rows[self.cursor]
            if row[0] != "domain":
                self.message = "Select a domain to remove."
                return
            if self.confirm(f"Remove {row[1]}? [y/N]"):
                self.config.remove_domain(row[1])
                self.marked.discard(row[1])
                self.dirty = True
                self.message = f"Removed {row[1]}. Old nft addresses linger until the table is rebuilt."
        elif key == "m" and rows:
            self.cursor = min(self.cursor, len(rows) - 1)
            row = rows[self.cursor]
            if row[0] != "domain":
                self.message = "Select a domain to move."
                return
            group = self.prompt("Group: ", row[2])
            if group is None:
                return
            try:
                self.config.set_group(row[1], group)
            except ValueError as exc:
                self.message = str(exc)
                return
            self.dirty = True
        elif key == "/":
            value = self.prompt("Filter: ", self.filter)
            if value is not None:
                self.filter = value
                self.cursor = 0
        elif key == "p":
            removed = self.config.prune()
            self.dirty = bool(removed)
            self.message = f"Pruned {len(removed)} covered names." if removed else "Nothing redundant."
        elif key == "r":
            self._assign_rule(rows)

    def _assign_rule(self, rows: list[tuple]) -> None:
        names = list(self.marked)
        if not names and rows:
            self.cursor = min(self.cursor, len(rows) - 1)
            row = rows[self.cursor]
            if row[0] == "domain":
                names = [row[1]]
        if not names:
            self.message = "Select a domain first."
            return
        options = ", ".join(rule.name for rule in self.config.settings.rules)
        chosen = self.prompt(f"Rule ({options}): ")
        if not chosen:
            return
        for name in names:
            try:
                self.config.set_rule(name, chosen)
            except ValueError as exc:
                self.message = str(exc)
                return
        self.dirty = True
        self.message = f"{len(names)} names use {chosen}."

    def handle_rules(self, key: object) -> None:
        rules = self.config.settings.rules
        if key in (curses.KEY_DOWN, "j") and rules:
            self.cursor = min(len(rules) - 1, self.cursor + 1)
        elif key in (curses.KEY_UP, "k") and rules:
            self.cursor = max(0, self.cursor - 1)
        elif key == "a":
            name = self.prompt("Rule name: ")
            if not name:
                return
            try:
                rules.append(new_rule(name, rules))
            except ValueError as exc:
                self.message = str(exc)
                return
            self.cursor = len(rules) - 1
            self.dirty = True
            self.message = f"Added {name}. Set its upstream with u."
        elif key == "d" and rules:
            self.cursor = min(self.cursor, len(rules) - 1)
            rule = rules[self.cursor]
            if rule.set_v4 == "proxied_v4":
                self.message = "The throne rule stays. It owns proxied_v4."
                return
            used = [entry.name for entry in self.config.domains if entry.rule == rule.name]
            if used:
                self.message = "Move its domains first: " + ", ".join(used[:6])
                return
            if self.confirm(f"Remove rule {rule.name}? [y/N]"):
                del rules[self.cursor]
                self.cursor = max(0, self.cursor - 1)
                self.dirty = True
        elif key == "u" and rules:
            self._edit_rule("proxy_ip", "Upstream address")
        elif key == "p" and rules:
            self._edit_rule("proxy_port", "Upstream port")
        elif key == "l" and rules:
            self._edit_rule("local_port", "Listen port")
        elif key == "n" and rules:
            self._edit_rule("login", "Username")
        elif key == "w" and rules:
            self._edit_rule("password", "Password")
        elif key == "t" and rules:
            self.cursor = min(self.cursor, len(rules) - 1)
            rule = rules[self.cursor]
            options = ("socks5", "socks4", "http-connect", "http-relay")
            index = options.index(rule.proxy_type) if rule.proxy_type in options else 0
            rule.proxy_type = options[(index + 1) % len(options)]
            self._mirror_if_default()
            self.dirty = True

    def _edit_rule(self, attr: str, label: str) -> None:
        rules = self.config.settings.rules
        self.cursor = min(self.cursor, len(rules) - 1)
        rule = rules[self.cursor]
        entered = self.prompt(f"{label}: ", str(getattr(rule, attr)))
        if entered is None or entered == "":
            return
        if attr.endswith("port"):
            try:
                value: object = int(entered)
            except ValueError:
                self.message = "Enter a number."
                return
        else:
            value = entered.strip()
        setattr(rule, attr, value)
        self._mirror_if_default()
        self.dirty = True

    def _mirror_if_default(self) -> None:
        if self.cursor == 0:
            self.config.settings.mirror_default_rule()

    def _fold(self, rows: list[tuple], fold: bool) -> None:
        self.cursor = min(self.cursor, len(rows) - 1)
        row = rows[self.cursor]
        group = row[2] if row[0] == "domain" else row[1]
        if fold:
            self.collapsed.add(group)
        else:
            self.collapsed.discard(group)

    def _current_group(self, rows: list[tuple]) -> str:
        if not rows:
            return ""
        self.cursor = min(self.cursor, len(rows) - 1)
        row = rows[self.cursor]
        return row[2] if row[0] == "domain" else row[1]

    def handle_addresses(self, key: object) -> None:
        addresses = self.config.settings.addresses
        if key in (curses.KEY_DOWN, "j") and addresses:
            self.cursor = min(len(addresses) - 1, self.cursor + 1)
        elif key in (curses.KEY_UP, "k") and addresses:
            self.cursor = max(0, self.cursor - 1)
        elif key == "a":
            value = self.prompt("IP or prefix: ")
            if not value:
                return
            try:
                prefix = normalize_prefix(value)
            except ValueError as exc:
                self.message = str(exc)
                return
            if prefix in addresses:
                self.message = f"{prefix} is already listed."
                return
            addresses.append(prefix)
            self.dirty = True
            self.cursor = len(addresses) - 1
            self.message = f"Added {prefix}."
        elif key == "d" and addresses:
            self.cursor = min(self.cursor, len(addresses) - 1)
            removed = addresses.pop(self.cursor)
            self.dirty = True
            self.message = f"Removed {removed}."

    def handle_processes(self, key: object) -> None:
        names = self.config.settings.processes
        if key in (curses.KEY_DOWN, "j") and names:
            self.cursor = min(len(names) - 1, self.cursor + 1)
        elif key in (curses.KEY_UP, "k") and names:
            self.cursor = max(0, self.cursor - 1)
        elif key == "a":
            shown = ", ".join(running_comms()[:8])
            value = self.prompt(f"Process name ({shown}): ")
            if not value:
                return
            try:
                name = normalize_process_name(value)
            except ValueError as exc:
                self.message = str(exc)
                return
            if name in names:
                self.message = f"{name} is already listed."
                return
            names.append(name)
            self.dirty = True
            self.cursor = len(names) - 1
            self.message = f"Added {name}. Apply to redirect it and its children."
        elif key == "d" and names:
            self.cursor = min(self.cursor, len(names) - 1)
            removed = names.pop(self.cursor)
            self.dirty = True
            self.message = f"Removed {removed}."

    def handle_dns(self, key: object) -> None:
        servers = self.config.settings.dns_servers
        presets = list(DNS_PRESETS)
        if key in (curses.KEY_DOWN, "j") and servers:
            self.cursor = min(len(servers) - 1, self.cursor + 1)
        elif key in (curses.KEY_UP, "k") and servers:
            self.cursor = max(0, self.cursor - 1)
        elif key in (curses.KEY_LEFT, "h"):
            self.dns_preset = (self.dns_preset - 1) % len(presets)
        elif key in (curses.KEY_RIGHT, "l"):
            self.dns_preset = (self.dns_preset + 1) % len(presets)
        elif key == "a":
            value = self.prompt("Upstream DNS address: ")
            if not value:
                return
            servers.append(value)
            self.dirty = True
            self.message = "Added. Save and apply to install it."
        elif key == "d" and servers:
            self.cursor = min(self.cursor, len(servers) - 1)
            removed = servers.pop(self.cursor)
            self.dirty = True
            self.message = f"Removed {removed}."
        elif key == "U":
            self._move_dns(-1)
        elif key == "D":
            self._move_dns(1)
        elif key == "p":
            preset = presets[self.dns_preset]
            self.config.settings.dns_servers = list(DNS_PRESETS[preset])
            self.dirty = True
            self.cursor = 0
            self.message = f"Replaced upstreams with {preset}."

    def _move_dns(self, delta: int) -> None:
        servers = self.config.settings.dns_servers
        if not servers:
            return
        index = min(self.cursor, len(servers) - 1)
        target = index + delta
        if target < 0 or target >= len(servers):
            return
        servers[index], servers[target] = servers[target], servers[index]
        self.cursor = target
        self.dirty = True

    def handle_redsocks(self, key: object) -> None:
        count = len(REDSOCKS_FIELDS)
        if key in (curses.KEY_DOWN, "j"):
            self.cursor = min(count - 1, self.cursor + 1)
        elif key in (curses.KEY_UP, "k"):
            self.cursor = max(0, self.cursor - 1)
        elif key in (curses.KEY_LEFT, "h", "-"):
            self._nudge_redsocks(-1)
        elif key in (curses.KEY_RIGHT, "l", "+"):
            self._nudge_redsocks(1)
        elif key in ("\n", "\r", curses.KEY_ENTER, " "):
            self._activate_redsocks()

    def _nudge_redsocks(self, direction: int) -> None:
        kind, attr, _label, extra = REDSOCKS_FIELDS[self.cursor]
        redsocks = self.config.settings.redsocks
        if kind == "int" and extra is not None:
            low, high, step = extra
            value = getattr(redsocks, attr) + direction * step
            setattr(redsocks, attr, min(high, max(low, value)))
            self._sync_default_from_redsocks(attr)
            self.dirty = True
        elif kind == "combo" and extra is not None:
            options = extra
            current = getattr(redsocks, attr)
            index = options.index(current) if current in options else 0
            setattr(redsocks, attr, options[(index + direction) % len(options)])
            self._sync_default_from_redsocks(attr)
            self.dirty = True

    def _activate_redsocks(self) -> None:
        kind, attr, label, _extra = REDSOCKS_FIELDS[self.cursor]
        redsocks = self.config.settings.redsocks
        current = getattr(redsocks, attr)
        if kind == "check":
            setattr(redsocks, attr, not current)
            self.dirty = True
            return
        if kind == "combo":
            self._nudge_redsocks(1)
            return
        entered = self.prompt(f"{label}: ", str(current))
        if entered is None:
            return
        try:
            value: object = int(entered) if kind == "int" else entered
        except ValueError:
            self.message = "Enter a number."
            return
        setattr(redsocks, attr, value)
        self._sync_default_from_redsocks(attr)
        self.dirty = True

    def _sync_default_from_redsocks(self, attr: str) -> None:
        if attr not in {"local_port", "local_port6", "proxy_ip", "proxy_port", "proxy_type", "login", "password"}:
            return
        if not self.config.settings.rules:
            return
        rule = self.config.settings.rules[0]
        setattr(rule, attr, getattr(self.config.settings.redsocks, attr))

    def handle_checks(self, key: object) -> None:
        height = self.stdscr.getmaxyx()[0]
        page = max(1, height - 8)
        if key in (curses.KEY_DOWN, "j"):
            self.check_scroll += 1
        elif key in (curses.KEY_UP, "k"):
            self.check_scroll = max(0, self.check_scroll - 1)
        elif key in (curses.KEY_NPAGE, " "):
            self.check_scroll += page
        elif key == curses.KEY_PPAGE:
            self.check_scroll = max(0, self.check_scroll - page)
        elif key == "d":
            self._run_report("Doctor", lambda out, record: doctor(self.config, out, record))
        elif key == "t":
            names = sample_domains(self.config)
            self._run_report("Sample", lambda out, record: run_test(self.config, names, out, record=record))
        elif key == "T":
            names = [entry.name for entry in self.config.domains]
            self._run_report("All domains", lambda out, record: run_test(self.config, names, out, record=record))
        elif key == "f":
            names = [name for name in self.config.names() if name in self.marked]
            if not names:
                self.message = "Mark domains with space on the Domains tab first."
                return
            self._run_report("Selected", lambda out, record: run_test(self.config, names, out, record=record))

    def _run_report(self, title: str, func) -> None:
        self.check_rows = []
        self.check_summary = ""
        self.check_scroll = 0
        self.message = f"Running {title.lower()}..."
        self.draw()

        def out(line: str) -> None:
            if line.startswith("finished ") or line.startswith("Checking "):
                self.message = line
                self.draw()

        def record(finding: Finding) -> None:
            self.check_rows.append((finding.level, finding.scope or "Setup", finding.message))
            self.check_scroll = max(0, len(self.check_rows) - (self.stdscr.getmaxyx()[0] - 8))
            self.draw()

        try:
            func(out, record)
        except Exception as exc:
            self.check_rows.append(("FAIL", "Setup", str(exc)))
        findings = [Finding(level, message, scope) for level, scope, message in self.check_rows]
        self.check_summary = summarize(findings)
        self.message = f"{title} finished. {self.check_summary}"

    def handle_discover(self, key: object) -> None:
        suggestions = self.discover_result.suggestions
        groups = self._group_names()
        if key in (curses.KEY_DOWN, "j") and suggestions:
            self.cursor = min(len(suggestions) - 1, self.cursor + 1)
        elif key in (curses.KEY_UP, "k") and suggestions:
            self.cursor = max(0, self.cursor - 1)
        elif key == " ":
            if not suggestions:
                return
            domain = suggestions[min(self.cursor, len(suggestions) - 1)].domain
            if domain in self.discover_checked:
                self.discover_checked.remove(domain)
            else:
                self.discover_checked.add(domain)
        elif key == "c":
            self.discover_ct = not self.discover_ct
            self.message = "Certificate Transparency " + ("on" if self.discover_ct else "off")
        elif key in (curses.KEY_LEFT, "h") and groups:
            self.discover_group = (self.discover_group - 1) % len(groups)
        elif key in (curses.KEY_RIGHT, "l") and groups:
            self.discover_group = (self.discover_group + 1) % len(groups)
        elif key == "/":
            query = self.prompt("Service or domain: ", self.discover_query)
            if not query:
                return
            self.discover_query = query
            self.message = "Searching..."
            self.draw()
            try:
                self.discover_result = discover(query, transparency=self.discover_ct)
            except Exception as exc:
                self.message = str(exc)
                return
            self.discover_checked.clear()
            self.cursor = 0
            self.message = f"{len(self.discover_result.suggestions)} suggestions. Review them before adding."
        elif key == "a":
            if not self.discover_checked:
                self.message = "Mark suggestions with space first."
                return
            groups = self._group_names()
            initial = groups[self.discover_group] if groups else ""
            group = self.prompt("Add to group: ", initial)
            if group is None:
                return
            added = 0
            for domain in sorted(self.discover_checked):
                try:
                    self.config.add_domain(domain, group)
                    added += 1
                except ValueError:
                    continue
            self.dirty = added > 0
            self.message = f"Added {added}. Save and apply when the list looks right."

    def _group_names(self) -> list[str]:
        names = []
        for group, _entries in group_order(self.config.domains):
            label = group or "Ungrouped"
            if label not in names:
                names.append(label)
        return names

    def save_config(self) -> None:
        try:
            save(self.config)
        except ValueError as exc:
            self.message = str(exc).splitlines()[0]
            return
        self.dirty = False
        self.config = load()
        self.message = "Saved. Apply to install it."

    def apply_config(self) -> None:
        self.save_config()
        if self.dirty:
            return
        try:
            text, problems = plan(self.config)
        except (OSError, ApplyError) as exc:
            self.message = str(exc)
            return
        if problems:
            self.message = problems[0]
            return
        if not text.strip():
            self.message = "Already installed."
            return
        if not self.confirm("Reload dnsmasq and restart redsocks? nftables stays up. [y/N]"):
            self.message = "Not applied."
            return
        curses.endwin()
        try:
            if os.geteuid() == 0:
                code = commit()
            else:
                code = subprocess.call(["sudo", str(BIN), "apply", "--commit"])
        finally:
            self.stdscr.clear()
            self.stdscr.refresh()
        self.message = "Applied." if code == 0 else f"Apply failed ({code})."

    def export_bundle(self) -> None:
        path = self.prompt("Export to: ", "proxplit-config.json")
        if not path:
            return
        try:
            write_bundle(path, self.config)
        except (OSError, ValueError) as exc:
            self.message = str(exc).splitlines()[0]
            return
        self.message = f"Exported {path}."

    def import_bundle(self) -> None:
        path = self.prompt("Import from: ")
        if not path:
            return
        try:
            incoming = read_bundle(path)
        except (OSError, ValueError) as exc:
            self.message = str(exc).splitlines()[0]
            return
        mode = self.prompt("merge, replace, or apply: ")
        if mode is None:
            return
        mode = mode.lower()
        if mode not in {"merge", "replace", "apply"}:
            self.message = "Choose merge, replace, or apply."
            return
        if mode == "merge":
            self.config = merge_configs(self.config, incoming)
        else:
            self.config = incoming
        self.dirty = True
        self.cursor = 0
        if mode == "apply":
            self.apply_config()
            return
        self.save_config()
        if not self.dirty:
            verb = "Merged" if mode == "merge" else "Replaced"
            self.message = f"{verb} the saved configuration."

    def prompt(self, label: str, initial: str = "") -> str | None:
        try:
            curses.curs_set(1)
        except curses.error:
            pass
        buffer = list(initial)
        try:
            while True:
                height, width = self.stdscr.getmaxyx()
                self._put(height - 1, 0, " " * (width - 1))
                shown = (label + "".join(buffer))[: width - 1]
                self._put(height - 1, 0, shown)
                self.stdscr.refresh()
                key = self.stdscr.get_wch()
                if key in ("\n", "\r", curses.KEY_ENTER):
                    return "".join(buffer).strip()
                if key == "\x1b":
                    return None
                if key in (curses.KEY_BACKSPACE, "\b", "\x7f"):
                    if buffer:
                        buffer.pop()
                elif isinstance(key, str) and key.isprintable():
                    buffer.append(key)
        finally:
            try:
                curses.curs_set(0)
            except curses.error:
                pass

    def confirm(self, question: str) -> bool:
        answer = self.prompt(question + " ")
        return bool(answer) and answer.lower() in {"y", "yes"}

    def draw(self) -> None:
        self.stdscr.erase()
        height, width = self.stdscr.getmaxyx()
        if height < 14 or width < 70:
            self._put(0, 0, "Resize the terminal.")
            self.stdscr.refresh()
            return
        self._draw_tabs(width)
        if self.tab == 0:
            self.draw_domains(height, width)
        elif self.tab == 1:
            self.draw_rules(height, width)
        elif self.tab == 2:
            self.draw_addresses(height, width)
        elif self.tab == 3:
            self.draw_dns(height, width)
        elif self.tab == 4:
            self.draw_redsocks(height, width)
        elif self.tab == 5:
            self.draw_checks(height, width)
        elif self.tab == 6:
            self.draw_discover(height, width)
        else:
            self.draw_processes(height, width)
        shared = "s save  A apply  X export  I import  q quit"
        message = ("unsaved  " if self.dirty else "") + self.message
        room = max(0, width - len(shared) - 2)
        self._put(height - 2, 0, message[:room], self._fg("INFO"))
        self._put(height - 2, max(0, width - len(shared) - 1), shared[: width - 1])
        footer = {
            0: "a add   d remove   m group   r rule   p prune   space mark   / filter   h/l fold",
            1: "a add   d remove   u upstream   p port   l listen   t type   n user   w password",
            2: "a add   d remove",
            3: "a add   d remove   U/D order   h/l preset   p replace",
            4: "enter edit   space toggle   h/l change   +/- ports",
            5: "d doctor   t sample   T all   f marked   j/k scroll",
            6: "/ search   space mark   a add   c transparency   h/l group",
            7: "a add   d remove",
        }[self.tab]
        self._put(height - 1, 0, footer[: width - 1], curses.A_REVERSE)
        self.stdscr.refresh()

    def _draw_tabs(self, width: int) -> None:
        column = 0
        for index, name in enumerate(TABS):
            label = f" {name} "
            attr = curses.A_REVERSE | curses.A_BOLD if index == self.tab else curses.A_BOLD
            self._put(0, column, label, attr)
            column += len(label)
            if column >= width - 1:
                break
        rule = "─" * (width - 1)
        self._put(1, 0, rule, self._fg("INFO"))

    def draw_domains(self, height: int, width: int) -> None:
        self._put(2, 0, "Each name uses one proxy rule. The rule chooses the nft sets and the upstream."[: width - 1])
        filt = f"Filter  [{self.filter or ' ' * 24}]"
        self._put(3, 0, filt[: width - 1])
        header = f"{'':<4}{'Domain':<36}{'Rule':<14}Note"
        self._put(4, 0, header[: width - 1], curses.A_BOLD)
        rows = self.tree_rows()
        if not rows:
            self._put(6, 2, "No domains.")
            return
        self.cursor = max(0, min(self.cursor, len(rows) - 1))
        top = 5
        visible = height - 8
        start = max(0, self.cursor - visible + 1)
        for offset, row in enumerate(rows[start : start + visible]):
            index = start + offset
            selected = curses.A_REVERSE if index == self.cursor else 0
            if row[0] == "group":
                arrow = "▶" if row[1] in self.collapsed else "▼"
                line = f" {arrow} {row[2]}"
                self._put(top + offset, 0, line[: width - 1], selected | curses.A_BOLD)
                continue
            branch = "└─" if row[4] else "├─"
            mark = "●" if row[1] in self.marked else " "
            name = f"{row[1]:<34}"
            rule_name = f"{row[5]:<14}"
            line = f" {mark} {branch} {name} {rule_name} {row[3]}"
            self._put(top + offset, 0, line[: width - 1], selected)

    def draw_rules(self, height: int, width: int) -> None:
        note = "One listener and one upstream per rule. Static prefixes stay on throne."
        self._put(2, 0, note[: width - 1])
        header = f"{'Name':<16}{'Listen':<8}{'Upstream':<28}{'Type':<14}Sets"
        self._put(3, 0, header[: width - 1], curses.A_BOLD)
        rules = self.config.settings.rules
        if not rules:
            self._put(5, 2, "No rules.")
            return
        self.cursor = max(0, min(self.cursor, len(rules) - 1))
        top = 4
        visible = max(1, height - 8)
        start = max(0, self.cursor - visible + 1)
        for offset, rule in enumerate(rules[start : start + visible]):
            index = start + offset
            selected = curses.A_REVERSE if index == self.cursor else 0
            upstream = f"{rule.proxy_ip}:{rule.proxy_port}"
            auth = " auth" if rule.login else ""
            line = f"{rule.name:<16}{rule.local_port:<8}{upstream:<28}{rule.proxy_type:<14}{rule.set_v4}{auth}"
            self._put(top + offset, 0, line[: width - 1], selected)

    def draw_addresses(self, height: int, width: int) -> None:
        note = "Hand prefixes go into the throne sets. config/prefixes feeds set cloud_v4."
        self._put(2, 0, note[: width - 1])
        self._put(3, 0, "Apply inserts them without restarting nftables."[: width - 1])
        addresses = self.config.settings.addresses
        top = 5
        visible = max(1, height - 9)
        if addresses:
            self.cursor = max(0, min(self.cursor, len(addresses) - 1))
            start = max(0, self.cursor - visible + 1)
        else:
            start = 0
        for offset, prefix in enumerate(addresses[start : start + visible]):
            index = start + offset
            attr = curses.A_REVERSE if index == self.cursor else 0
            self._put(top + offset, 2, prefix[: width - 3], attr)
        self._put(height - 4, 2, "[ IP or prefix              ]  [ Add ]  [ Remove ]"[: width - 3])

    def draw_processes(self, height: int, width: int) -> None:
        note = "Named processes and their children: every IPv4 TCP connection goes to redsocks."
        self._put(2, 0, note[: width - 1])
        suggestions = "Running: " + ", ".join(running_comms()[:12])
        self._put(3, 0, suggestions[: width - 1])
        names = self.config.settings.processes
        top = 5
        visible = max(1, height - 9)
        if names:
            self.cursor = max(0, min(self.cursor, len(names) - 1))
            start = max(0, self.cursor - visible + 1)
        else:
            start = 0
        for offset, name in enumerate(names[start : start + visible]):
            index = start + offset
            attr = curses.A_REVERSE if index == self.cursor else 0
            self._put(top + offset, 2, name[: width - 3], attr)

    def draw_dns(self, height: int, width: int) -> None:
        self._put(2, 0, "These are the resolvers dnsmasq asks. They must not be 127.0.0.1."[: width - 1])
        self._put(3, 0, "Throne's Direct DNS is separate and should stay 9.9.9.9."[: width - 1])
        servers = self.config.settings.dns_servers
        top = 5
        visible = max(1, height - 10)
        if servers:
            self.cursor = max(0, min(self.cursor, len(servers) - 1))
            start = max(0, self.cursor - visible + 1)
        else:
            start = 0
        for offset, server in enumerate(servers[start : start + visible]):
            index = start + offset
            attr = curses.A_REVERSE if index == self.cursor else 0
            self._put(top + offset, 2, server[: width - 3], attr)
        presets = list(DNS_PRESETS)
        preset = presets[self.dns_preset]
        self._put(height - 4, 2, f"[ {preset:<12}▾ ]  [ Replace with preset ]"[: width - 3])

    def draw_redsocks(self, height: int, width: int) -> None:
        note = "redsocks 0.5 is IPv4-only, so Apply refuses an IPv6 listen address."
        self._put(2, 0, note[: width - 1])
        redsocks = self.config.settings.redsocks
        top = 4
        visible = height - 7
        start = max(0, self.cursor - visible + 1)
        window = REDSOCKS_FIELDS[start : start + visible]
        for offset, (kind, attr, label, extra) in enumerate(window):
            index = start + offset
            selected = index == self.cursor
            value = getattr(redsocks, attr)
            widget = self._widget(kind, value, extra, selected)
            label_attr = curses.A_BOLD if selected else 0
            self._put(top + offset, 1, f"{label:<22}", label_attr)
            self._put(top + offset, 24, widget[: max(0, width - 25)], curses.A_REVERSE if selected else 0)

    def _widget(self, kind: str, value: object, extra: object, _selected: bool) -> str:
        if kind == "secret":
            hidden = "•" * min(len(str(value)), 28)
            return f"[{hidden.ljust(28)}]"
        if kind == "check":
            box = "[x]" if value else "[ ]"
            return f"{box} {extra}" if extra else box
        if kind == "int":
            return f"[-] {value} [+]"
        if kind == "combo":
            return f"[ {value} ▾]"
        text = str(value)
        pad = 28
        inner = text[:pad].ljust(pad)
        return f"[{inner}]"

    def draw_checks(self, height: int, width: int) -> None:
        buttons = "[ Doctor ]  [ Test one per group ]  [ Test all ]  [ Test selected ]"
        self._put(2, 0, buttons[: width - 1])
        if not self.check_rows and not self.check_summary:
            self._put(4, 0, "d runs doctor. t checks one name per group. T checks the whole list.")
            return
        header = f"{'Status':<10} {'Where':<18} Detail"
        self._put(3, 0, header[: width - 1], curses.A_BOLD)
        visible = height - 8
        start = min(self.check_scroll, max(0, len(self.check_rows) - visible))
        self.check_scroll = start
        for offset, (level, scope, message) in enumerate(self.check_rows[start : start + visible]):
            row = 4 + offset
            badge = f" {_MARK.get(level, level):<8}"
            self._put(row, 0, badge, self._bg(level) | curses.A_BOLD)
            self._put(row, 10, f" {scope:<17}"[:18], self._fg("INFO"))
            room = max(0, width - 29)
            self._put(row, 28, message[:room])
        if self.check_summary:
            self._put(height - 3, 0, self.check_summary[: width - 1], self._fg(self._summary_level()))

    def _summary_level(self) -> str:
        levels = [level for level, _scope, _message in self.check_rows]
        if "FAIL" in levels:
            return "FAIL"
        if "WARN" in levels:
            return "WARN"
        return "OK"

    def draw_discover(self, height: int, width: int) -> None:
        state = "[x]" if self.discover_ct else "[ ]"
        query = self.discover_query or "cursor, claude.ai, telegram"
        self._put(2, 0, "Suggestions are incomplete. Nothing is added until you accept it."[: width - 1])
        self._put(3, 0, f"[ {query:<28}]  {state} Certificate Transparency  [ Search ]"[: width - 1])
        groups = self._group_names()
        group = groups[self.discover_group] if groups else ""
        notes = " ".join(self.discover_result.notes[:1])
        self._put(4, 0, notes[: width - 1])
        suggestions = self.discover_result.suggestions
        top = 6
        visible = height - 10
        if suggestions:
            self.cursor = max(0, min(self.cursor, len(suggestions) - 1))
        start = max(0, self.cursor - max(visible, 1) + 1)
        names = self.config.names()
        header = f"{'':<4}{'Domain':<36}{'Source':<14}Why it showed up"
        self._put(5, 0, header[: width - 1], curses.A_BOLD)
        for offset, item in enumerate(suggestions[start : start + visible]):
            index = start + offset
            mark = "x" if item.domain in self.discover_checked else " "
            listed = "listed" if item.domain in names or parent_covering(item.domain, names) else "new"
            attr = curses.A_REVERSE if index == self.cursor else 0
            line = f"[{mark}] {listed:<7} {item.domain:<36} {item.source:<14} {item.detail}"
            self._put(top + offset, 0, line[: width - 1], attr)
        self._put(height - 4, 0, f"Group  [ {group or ' ':<16}▾ ]  [ Add checked ]"[: width - 1])

    def _bg(self, level: str) -> int:
        if not curses.has_colors():
            return 0
        return {
            "OK": curses.color_pair(1),
            "WARN": curses.color_pair(2),
            "FAIL": curses.color_pair(3),
            "INFO": curses.color_pair(4),
        }.get(level, 0)

    def _fg(self, level: str) -> int:
        if not curses.has_colors():
            return 0
        return {
            "OK": curses.color_pair(5),
            "WARN": curses.color_pair(6),
            "FAIL": curses.color_pair(7),
            "INFO": curses.color_pair(8),
        }.get(level, 0)

    def _put(self, row: int, col: int, text: str, attr: int = 0) -> None:
        height, width = self.stdscr.getmaxyx()
        if row < 0 or row >= height or col >= width:
            return
        clipped = text[: max(0, width - col - 1)]
        try:
            self.stdscr.addstr(row, col, clipped, attr)
        except curses.error:
            pass


def run() -> int:
    locale.setlocale(locale.LC_ALL, "")
    try:
        load()
    except (OSError, ValueError) as exc:
        print(exc)
        return 2

    def _main(stdscr: curses.window) -> int:
        return App(stdscr).run()

    return curses.wrapper(_main)
