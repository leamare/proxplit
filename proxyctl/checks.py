"""Read-only checks: DNS loops, set membership, and whether listed names use the proxy."""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
import time
from urllib.parse import quote
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from proxyctl.model import Config, group_order
from proxyctl.paths import (
    DNSMASQ_CONF,
    DNSMASQ_DIR,
    DOMAINS_CONF,
    NFTABLES_CONF,
    RESOLV_CONF,
    SET_V4,
    SET_V6,
)
from proxyctl.systemio import (
    active_servers,
    has_directive,
    listen_addresses,
    parse_nftset_file,
    parse_resolv_nameservers,
)
from proxyctl.util import missing_tools, proxy_free_env, run
from proxyctl.validate import bypass_reason, is_loopback_ip, parent_covering, parse_server_ip

Out = Callable[[str], None]


@dataclass
class Finding:
    level: str
    message: str
    scope: str = ""


_MARK = {"OK": "✔", "WARN": "▲", "FAIL": "✖", "INFO": "●"}
_COLOR = {"OK": "82", "WARN": "214", "FAIL": "196", "INFO": "81"}


def _color_enabled() -> bool:
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _paint(level: str, text: str) -> str:
    if not _color_enabled():
        return text
    return f"\033[1;38;5;{_COLOR.get(level, '255')}m{text}\033[0m"


def banner(title: str) -> str:
    label = f"  proxplit   {title}"
    rule = "━" * max(48, len(label) + 2)
    if not _color_enabled():
        return f"\n{rule}\n{label}\n{rule}"
    return (
        f"\n\033[1;38;5;141m{rule}\033[0m\n"
        f"\033[1;97m{label}\033[0m\n"
        f"\033[1;38;5;141m{rule}\033[0m"
    )


def format_finding(finding: Finding) -> str:
    mark = _MARK.get(finding.level, "·")
    badge = f"{mark} {finding.level:<4}"
    scope = f"{finding.scope:<12} " if finding.scope else ""
    if not _color_enabled():
        return f"{badge}  {scope}{finding.message}"
    dim = "\033[38;5;245m"
    return f"{_paint(finding.level, badge)}  {dim}{scope}\033[0m{finding.message}"


def summarize(findings: list[Finding]) -> str:
    fail = sum(item.level == "FAIL" for item in findings)
    warn = sum(item.level == "WARN" for item in findings)
    info = sum(item.level == "INFO" for item in findings)
    ok = sum(item.level == "OK" for item in findings)
    warning = "warning" if warn == 1 else "warnings"
    return f"{ok} ok, {info} info, {warn} {warning}, {fail} failed"


def summary_line(findings: list[Finding]) -> str:
    text = summarize(findings)
    if any(item.level == "FAIL" for item in findings):
        level = "FAIL"
    elif any(item.level == "WARN" for item in findings):
        level = "WARN"
    else:
        level = "OK"
    rule = "─" * max(28, len(text) + 2)
    return f"{_paint(level, rule)}\n{_paint(level, text)}"


def exit_code(findings: list[Finding]) -> int:
    return 1 if any(item.level == "FAIL" for item in findings) else 0


def _emit(out: Out, findings: list[Finding], title: str = "", record=None) -> int:
    if title:
        out(banner(title))
    for finding in findings:
        if not finding.scope:
            finding.scope = "Setup"
        if record is not None:
            record(finding)
        out(format_finding(finding))
    out(summary_line(findings))
    return exit_code(findings)


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _local_resolver(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).compressed in {"127.0.0.1", "::1"}
    except ValueError:
        return False


def audit_resolver(
    servers: list[str],
    listen: list[str],
    resolv_nameservers: list[str],
    no_resolv: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    if not resolv_nameservers:
        findings.append(Finding("WARN", "resolv.conf has no nameserver"))
    elif all(_local_resolver(item) for item in resolv_nameservers):
        findings.append(Finding("OK", "resolv.conf points only at 127.0.0.1 or ::1"))
    elif any(is_loopback_ip(item) for item in resolv_nameservers):
        findings.append(
            Finding(
                "WARN",
                "resolv.conf points at "
                + ", ".join(resolv_nameservers)
                + "; applications can skip dnsmasq",
            )
        )
    else:
        findings.append(
            Finding(
                "WARN",
                "resolv.conf does not use dnsmasq, so lookups will not fill the nft sets",
            )
        )

    resolv_loops = any(is_loopback_ip(item) for item in resolv_nameservers)
    if no_resolv:
        findings.append(
            Finding("OK", "dnsmasq has no-resolv, so it does not read resolv.conf")
        )
    elif resolv_loops:
        findings.append(
            Finding(
                "FAIL",
                "dnsmasq reads resolv.conf, and resolv.conf points back at dnsmasq",
            )
        )
    else:
        findings.append(Finding("WARN", "dnsmasq does not set no-resolv"))

    if not servers:
        findings.append(Finding("FAIL", "dnsmasq has no upstream server"))
        return findings

    good: list[str] = []
    for server in servers:
        parsed = parse_server_ip(server)
        if parsed is None:
            findings.append(Finding("FAIL", f"upstream {server} is not an IP address"))
            continue
        if parsed.is_loopback or parsed.is_unspecified or parsed.is_link_local or parsed.is_multicast:
            findings.append(Finding("FAIL", f"upstream {parsed} loops into dnsmasq or is not usable"))
            continue
        if any(_same_ip(parsed, item) for item in listen):
            findings.append(Finding("FAIL", f"upstream {parsed} is a dnsmasq listen address"))
            continue
        good.append(parsed.compressed)
    if good:
        findings.append(Finding("OK", "upstream DNS is " + ", ".join(good)))
    return findings


def _same_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, other: str) -> bool:
    try:
        return addr == ipaddress.ip_address(other)
    except ValueError:
        return False


@dataclass
class Query:
    ips: list[str]
    error: str | None
    seconds: float


def dig(server: str, name: str, rtype: str, timeout: int = 3) -> Query:
    started = time.monotonic()
    try:
        proc = run(
            ["dig", "+short", f"+time={timeout}", "+tries=1", name, rtype, f"@{server}"],
            timeout=timeout + 2,
        )
    except subprocess.TimeoutExpired:
        return Query([], "timed out", float(timeout))
    elapsed = time.monotonic() - started
    stderr = (proc.stderr or "").lower()
    if proc.returncode != 0 or "timed out" in stderr or "no servers could be reached" in stderr:
        detail = (proc.stderr or proc.stdout or "dig failed").strip().splitlines()
        return Query([], detail[-1] if detail else "dig failed", elapsed)
    ips = []
    for line in proc.stdout.splitlines():
        token = line.strip().rstrip(".")
        try:
            ips.append(ipaddress.ip_address(token).compressed)
        except ValueError:
            continue
    return Query(ips, None, elapsed)


def log_has_ip(log: str, ip: str) -> bool:
    try:
        target = ipaddress.ip_address(ip)
    except ValueError:
        return ip in log
    for token in re.findall(r"[0-9A-Fa-f:.]+", log):
        candidates = [token]
        if token.count(":") == 1 and token.count(".") == 3:
            candidates.append(token.rsplit(":", 1)[0])
        elif token.count(":") > 1:
            head, _, tail = token.rpartition(":")
            if tail.isdigit():
                candidates.append(head)
        for candidate in candidates:
            try:
                if ipaddress.ip_address(candidate) == target:
                    return True
            except ValueError:
                continue
    return False


def listening_ports(ss_text: str) -> set[int]:
    return {int(match) for match in re.findall(r":(\d+)(?=\s|$)", ss_text)}


def nft_redirect_ports(text: str) -> dict[str, int]:
    found = {}
    for match in re.finditer(r"ip6? daddr @(\S+) redirect to :(\d+)", text):
        found[match.group(1)] = int(match.group(2))
    return found


def _proxy_url(rule) -> str:
    host = f"[{rule.proxy_ip}]" if ":" in rule.proxy_ip else rule.proxy_ip
    if rule.proxy_type in {"http-connect", "http-relay"}:
        scheme = "http"
    elif rule.proxy_type == "socks4":
        scheme = "socks4"
    else:
        scheme = "socks5h"
    auth = ""
    if rule.login:
        auth = quote(rule.login, safe="")
        if rule.password:
            auth = f"{auth}:{quote(rule.password, safe='')}"
        auth += "@"
    return f"{scheme}://{auth}{host}:{rule.proxy_port}"


def sample_domains(config: Config) -> list[str]:
    names = config.names()
    picked: list[str] = []
    for _group, entries in group_order(config.domains):
        choice = next(
            (entry.name for entry in entries if parent_covering(entry.name, names) is None),
            entries[0].name,
        )
        picked.append(choice)
    if any(name == "cursor.sh" or name.endswith(".cursor.sh") for name in names):
        if "api2.cursor.sh" not in picked:
            picked.append("api2.cursor.sh")
    return picked


def names_for_test(config: Config, mode: str, extra: list[str] | None = None) -> list[str]:
    if extra:
        return extra
    if mode == "all":
        names = [entry.name for entry in config.domains]
        if "cursor.sh" in config.names() and "api2.cursor.sh" not in names:
            names.append("api2.cursor.sh")
        return names
    return sample_domains(config)


class NftProbe:
    def __init__(self) -> None:
        self.mode = ""

    def _argv(self, args: list[str]) -> list[str] | None:
        if not self.mode:
            direct = run(["nft", "list", "set", "inet", "proxy", SET_V4], timeout=5)
            if direct.returncode == 0:
                self.mode = "direct"
            else:
                sudo = run(["sudo", "-n", "nft", "list", "set", "inet", "proxy", SET_V4], timeout=5)
                self.mode = "sudo" if sudo.returncode == 0 else "unavailable"
        if self.mode == "unavailable":
            return None
        if self.mode == "sudo":
            return ["sudo", "-n", *args]
        return args

    def contains(self, set_name: str, ip: str) -> bool | None:
        argv = self._argv(["nft", "get", "element", "inet", "proxy", set_name, "{", ip, "}"])
        if argv is None:
            return None
        proc = run(argv, timeout=5)
        return proc.returncode == 0


def _service_findings() -> list[Finding]:
    findings = []
    for unit in ("dnsmasq", "redsocks"):
        proc = run(["systemctl", "is-active", unit], timeout=5)
        state = proc.stdout.strip() or "unknown"
        if state == "active":
            findings.append(Finding("OK", f"{unit} is active"))
        else:
            findings.append(Finding("FAIL", f"{unit} is {state}"))
    return findings


def _listener_findings(config: Config) -> list[Finding]:
    proc = run(["ss", "-ltnH"], timeout=5)
    if proc.returncode != 0:
        return [Finding("WARN", "ss could not list listeners")]
    ports = listening_ports(proc.stdout)
    findings = []
    for port, label in (
        (53, "dnsmasq"),
        (config.settings.rules[0].local_port, f"rule {config.settings.rules[0].name}"),
        (config.settings.rules[0].proxy_port, f"{config.settings.rules[0].name} upstream"),
    ):
        if port in ports:
            findings.append(Finding("OK", f"{label} listens on {port}"))
        else:
            findings.append(Finding("FAIL", f"{label} is not listening on {port}"))
    v6_port = config.settings.redsocks.local_port6
    if v6_port in ports:
        findings.append(Finding("OK", f"redsocks IPv6 listens on {v6_port}"))
    else:
        findings.append(
            Finding(
                "WARN",
                f"nothing listens on {v6_port}. redsocks 0.5 is IPv4-only, so it cannot accept proxied_v6. "
                "Listed names are still added to both sets. IPv6 to those names is redirected and fails; "
                "clients that fall back to IPv4 still work.",
            )
        )
    for rule in config.settings.rules[1:]:
        if rule.local_port in ports:
            findings.append(Finding("OK", f"rule {rule.name} listens on {rule.local_port}", "Rules"))
        else:
            findings.append(
                Finding("WARN", f"rule {rule.name} is not listening on {rule.local_port}", "Rules")
            )
    return findings


def _dropin_loops() -> list[Finding]:
    findings = []
    if not DNSMASQ_DIR.is_dir():
        return findings
    for path in sorted(DNSMASQ_DIR.glob("*.conf")):
        text = _read(path)
        if text is None:
            continue
        for server in active_servers(text):
            parsed = parse_server_ip(server)
            if parsed and (parsed.is_loopback or parsed.is_unspecified):
                findings.append(
                    Finding("FAIL", f"{path} forwards DNS to {server}, which loops")
                )
    return findings


def _dns_probe(servers: list[str]) -> list[Finding]:
    findings = []
    missing = missing_tools(["dig"])
    if missing:
        return [Finding("FAIL", "dig is not installed")]
    local = dig("127.0.0.1", "example.com", "A", timeout=2)
    if local.error or not local.ips:
        findings.append(
            Finding(
                "FAIL",
                "127.0.0.1 did not resolve example.com"
                + (f" ({local.error})" if local.error else ""),
            )
        )
    else:
        findings.append(
            Finding("OK", f"127.0.0.1 resolved example.com in {local.seconds:.2f}s")
        )
        for ip in local.ips:
            reason = bypass_reason(ip)
            if reason:
                findings.append(Finding("FAIL", f"local DNS returned an address the proxy table ignores: {reason}"))
            else:
                findings.append(Finding("OK", f"local answer {ip} is not a private or FakeIP address"))
    alive = 0
    ipv6 = has_global_ipv6()
    for server in servers:
        parsed = parse_server_ip(server)
        if parsed is None or parsed.is_loopback:
            continue
        if parsed.version == 6 and not ipv6:
            findings.append(Finding("INFO", f"skipped upstream {parsed.compressed}; this host has no global IPv6"))
            continue
        answer = dig(parsed.compressed, "example.com", "A", timeout=2)
        if answer.error or not answer.ips:
            findings.append(
                Finding("WARN", f"upstream {parsed.compressed} did not answer example.com")
            )
        else:
            alive += 1
            findings.append(Finding("OK", f"upstream {parsed.compressed} answered example.com"))
    if servers and alive == 0:
        findings.append(Finding("FAIL", "no upstream DNS server answered"))
    return findings


def _domain_file_findings(config: Config) -> list[Finding]:
    findings = []
    counts: dict[str, int] = {}
    default = config.settings.rules[0].name if config.settings.rules else "throne"
    for entry in config.domains:
        name = entry.rule or default
        counts[name] = counts.get(name, 0) + 1
    for rule in config.settings.rules:
        findings.append(
            Finding(
                "OK",
                f"rule {rule.name}: {counts.get(rule.name, 0)} names, "
                f"{rule.proxy_type} {rule.proxy_ip}:{rule.proxy_port}"
                f"{' as ' + rule.login if rule.login else ''}, listen :{rule.local_port}",
                "Rules",
            )
        )
    covered = config.covered()
    if covered:
        findings.append(
            Finding(
                "INFO",
                f"{len(covered)} names are already covered by a parent; `proxyctl domains prune` can drop them",
            )
        )
    text = _read(DOMAINS_CONF)
    if text is None:
        findings.append(Finding("FAIL", f"cannot read {DOMAINS_CONF}"))
        return findings
    deployed = parse_nftset_file(text)
    for problem in deployed.problems:
        findings.append(Finding("FAIL", problem))
    only_v4 = sorted(deployed.v4 - deployed.v6)
    only_v6 = sorted(deployed.v6 - deployed.v4)
    if only_v4 or only_v6:
        detail = []
        if only_v4:
            detail.append("only v4: " + ", ".join(only_v4))
        if only_v6:
            detail.append("only v6: " + ", ".join(only_v6))
        findings.append(
            Finding("FAIL", "deployed proxied_v4 and proxied_v6 do not list the same domains; " + "; ".join(detail))
        )
    else:
        findings.append(
            Finding("OK", f"deployed proxied_v4 and proxied_v6 list the same {len(deployed.v4)} domains")
        )
    saved = config.names()
    deployed_names = deployed.v4 | deployed.v6
    if saved != deployed_names:
        findings.append(
            Finding(
                "WARN",
                "the saved domain list does not match /etc; run proxyctl diff, then apply",
            )
        )
    else:
        findings.append(Finding("OK", "the saved names match the deployed names"))
    if not saved:
        findings.append(Finding("WARN", "the domain list is empty"))
    return findings


def _nft_findings(config: Config) -> list[Finding]:
    text = _read(NFTABLES_CONF)
    if text is None:
        return [Finding("WARN", f"cannot read {NFTABLES_CONF}")]
    findings = []
    if re.search(r"meta skuid (redsocks|942) return", text):
        findings.append(Finding("OK", "nftables returns redsocks traffic before the redirect"))
    else:
        findings.append(
            Finding("FAIL", "nftables does not exclude the redsocks user; redirects can loop")
        )
    if "198.18.0.0/15" in text:
        findings.append(Finding("OK", "nftables ignores the FakeIP range 198.18.0.0/15"))
    else:
        findings.append(Finding("WARN", "nftables does not ignore 198.18.0.0/15"))
    ports = nft_redirect_ports(text)
    for rule in config.settings.rules:
        for set_name, port, family in (
            (rule.set_v4, rule.local_port, "IPv4"),
            (rule.set_v6, rule.local_port6, "IPv6"),
        ):
            if ports.get(set_name) == port:
                findings.append(Finding("OK", f"{rule.name} {family} redirect port is {port}"))
            elif set_name in ports:
                findings.append(
                    Finding(
                        "FAIL",
                        f"nftables sends {set_name} to :{ports[set_name]}, rule {rule.name} listens on {port}",
                    )
                )
            else:
                level = "FAIL" if family == "IPv4" else "WARN"
                findings.append(Finding(level, f"nftables has no {family} redirect into {set_name}"))
    redsocks = config.settings.redsocks
    if redsocks.user != "redsocks":
        findings.append(
            Finding(
                "WARN",
                f"redsocks user is {redsocks.user}; the nftables exclusion is for redsocks",
            )
        )
    findings.append(
        Finding(
            "INFO",
            "Throne is not edited here. Keep its Direct DNS on 9.9.9.9 and do not force redsocks out with a direct process rule.",
        )
    )
    return findings


def _nftset_runtime_findings() -> list[Finding]:
    listed = run(["nft", "list", "set", "inet", "proxy", SET_V4], timeout=5)
    if listed.returncode != 0:
        listed = run(["sudo", "-n", "nft", "list", "set", "inet", "proxy", SET_V4], timeout=5)
    findings = []
    if listed.returncode == 0:
        prefixes = re.findall(r"\d+\.\d+\.\d+\.\d+/\d+", listed.stdout)
        if prefixes:
            findings.append(
                Finding(
                    "INFO",
                    "proxied_v4 already contains "
                    + ", ".join(prefixes)
                    + ". Addresses inside that prefix are redirected even when dnsmasq cannot insert them.",
                )
            )
    journal = run(["journalctl", "-u", "dnsmasq", "-n", "80", "-o", "cat", "--no-pager"], timeout=8)
    if journal.returncode == 0 and "interval overlaps" in journal.stdout:
        findings.append(
            Finding(
                "WARN",
                "dnsmasq is logging nftset overlap errors. A resolved address is already covered by a prefix in the set.",
            )
        )
    return findings


def _fd_findings(config: Config) -> list[Finding]:
    proc = run(["systemctl", "show", "-p", "MainPID", "--value", "redsocks"], timeout=5)
    pid = proc.stdout.strip()
    if not pid or pid == "0":
        return [Finding("WARN", "redsocks has no main pid")]
    findings = []
    limit_path = Path(f"/proc/{pid}/limits")
    try:
        text = limit_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    match = re.search(r"Max open files\s+(\d+)", text)
    if match:
        limit = int(match.group(1))
        wanted = config.settings.redsocks.limit_nofile
        if limit >= wanted:
            findings.append(Finding("OK", f"redsocks file limit is {limit}"))
        else:
            findings.append(
                Finding("WARN", f"redsocks file limit is {limit}; settings ask for {wanted}")
            )
    else:
        findings.append(Finding("INFO", "could not read the redsocks file limit"))
    try:
        open_fds = len(list(Path(f"/proc/{pid}/fd").iterdir()))
        findings.append(Finding("OK", f"redsocks has {open_fds} file descriptors open"))
    except OSError:
        findings.append(Finding("INFO", "could not count redsocks file descriptors"))
    return findings


def _backoff_findings() -> list[Finding]:
    proc = run(
        ["journalctl", "-u", "redsocks", "-n", "200", "-o", "cat", "--no-pager"],
        timeout=8,
    )
    if proc.returncode != 0:
        return [Finding("INFO", "could not read the redsocks journal")]
    if "backing off" in proc.stdout or "redsocks_conn_max" in proc.stdout:
        return [
            Finding(
                "WARN",
                "redsocks recently logged accept backoff or a connection-cap hit",
            )
        ]
    return [Finding("OK", "recent redsocks logs have no accept backoff")]


def doctor(config: Config, out: Out = print, record=None) -> int:
    findings: list[Finding] = []
    findings.extend(_service_findings())
    findings.extend(_listener_findings(config))
    dns_text = _read(DNSMASQ_CONF)
    resolv_text = _read(RESOLV_CONF)
    if dns_text is None:
        findings.append(Finding("FAIL", f"cannot read {DNSMASQ_CONF}"))
        servers: list[str] = []
    else:
        servers = active_servers(dns_text)
        listen = listen_addresses(dns_text)
        resolv = parse_resolv_nameservers(resolv_text or "")
        findings.extend(audit_resolver(servers, listen, resolv, has_directive(dns_text, "no-resolv")))
        if has_directive(dns_text, "bind-interfaces"):
            findings.append(Finding("OK", "dnsmasq sets bind-interfaces"))
        else:
            findings.append(Finding("INFO", "dnsmasq does not set bind-interfaces"))
    findings.extend(_dropin_loops())
    findings.extend(_dns_probe(servers))
    findings.extend(_domain_file_findings(config))
    findings.extend(_nft_findings(config))
    if config.settings.addresses:
        findings.append(
            Finding(
                "OK",
                "static ruleset addresses: " + ", ".join(config.settings.addresses),
                "Addresses",
            )
        )
    else:
        findings.append(Finding("INFO", "no static addresses are saved for the ruleset", "Addresses"))
    if config.settings.processes:
        findings.append(
            Finding(
                "OK",
                "process redirect: " + ", ".join(config.settings.processes),
                "Processes",
            )
        )
    else:
        findings.append(Finding("INFO", "no process names are saved for cgroup redirect", "Processes"))
    try:
        from proxyctl.prefixes import load_cloud_prefixes

        published = load_cloud_prefixes()
        findings.append(
            Finding(
                "OK" if published else "INFO",
                f"{len(published)} published IPv4 prefixes from config/prefixes go to set cloud_v4",
                "Addresses",
            )
        )
    except ValueError as exc:
        findings.append(Finding("FAIL", f"published prefixes: {exc}", "Addresses"))
    try:
        from proxyctl.apply import build, diff_text

        rendered = build(config)
        if diff_text(rendered).strip():
            findings.append(Finding("WARN", "saved settings differ from /etc; run proxyctl diff"))
        else:
            findings.append(Finding("OK", "saved DNS and redsocks settings match /etc"))
    except Exception as exc:
        findings.append(Finding("WARN", f"could not compare the saved config with /etc: {exc}"))
    findings.extend(_nftset_runtime_findings())
    findings.extend(_fd_findings(config))
    findings.extend(_backoff_findings())
    return _emit(out, findings, title="doctor", record=record)


@dataclass
class HttpProbe:
    ok: bool
    code: str
    detail: str
    seconds: float


def curl_https(domain: str, family: str, proxy: str | None, timeout: int) -> HttpProbe:
    command = [
        "curl",
        family,
        "-I",
        "-sS",
        "-o",
        "/dev/null",
        "--max-time",
        str(timeout),
        "--connect-timeout",
        str(min(5, timeout)),
        "-w",
        "%{http_code}",
    ]
    if proxy:
        command.extend(["--proxy", proxy])
    else:
        command.extend(["--noproxy", "*"])
    command.append(f"https://{domain}/")
    started = time.monotonic()
    try:
        proc = run(command, timeout=timeout + 2, env=proxy_free_env())
    except subprocess.TimeoutExpired:
        return HttpProbe(False, "000", "timed out", float(timeout))
    elapsed = time.monotonic() - started
    code = (proc.stdout or "").strip() or "000"
    detail = ""
    if proc.stderr:
        lines = [line.strip() for line in proc.stderr.splitlines() if line.strip()]
        detail = lines[-1] if lines else ""
    return HttpProbe(code.isdigit() and code != "000", code, detail, elapsed)


def has_global_ipv6() -> bool:
    proc = run(["ip", "-6", "-o", "addr", "show", "scope", "global"], timeout=3)
    return proc.returncode == 0 and bool(proc.stdout.strip())


def _journal_since(start: datetime) -> str:
    stamp = start.strftime("%Y-%m-%d %H:%M:%S")
    proc = run(
        [
            "journalctl",
            "-u",
            "redsocks",
            "--since",
            stamp,
            "-n",
            "2000",
            "-o",
            "cat",
            "--no-pager",
        ],
        timeout=10,
    )
    if proc.returncode != 0:
        return ""
    return proc.stdout


@dataclass
class Probe:
    domain: str
    findings: list[Finding] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)


def _probe_domain(
    domain: str,
    config: Config,
    nft: NftProbe,
    timeout: int,
    ipv6: bool,
) -> Probe:
    probe = Probe(domain)
    names = config.names()
    expects = domain in names or parent_covering(domain, names) is not None
    rule = config.rule_for_domain(domain) if expects else None
    if expects and rule is not None:
        probe.findings.append(
            Finding("INFO", f"this name uses rule {rule.name} ({rule.proxy_type} {rule.proxy_ip}:{rule.proxy_port})")
        )
    elif expects:
        probe.findings.append(Finding("INFO", "this name should be proxied"))
    else:
        probe.findings.append(Finding("INFO", "this name is not on the list"))

    v4 = dig("127.0.0.1", domain, "A", timeout=min(3, timeout))
    v6 = dig("127.0.0.1", domain, "AAAA", timeout=min(3, timeout))
    if v4.error:
        probe.findings.append(Finding("FAIL", f"A lookup failed: {v4.error}"))
    elif not v4.ips:
        probe.findings.append(Finding("WARN", "no A record from 127.0.0.1"))
    else:
        probe.findings.append(Finding("OK", "A " + ", ".join(v4.ips)))
    if v6.error:
        probe.findings.append(Finding("WARN", f"AAAA lookup failed: {v6.error}"))
    elif not v6.ips:
        probe.findings.append(Finding("INFO", "no AAAA record"))
    else:
        probe.findings.append(Finding("OK", "AAAA " + ", ".join(v6.ips)))

    if not v4.ips and not v6.ips and not v4.error and not v6.error:
        upstream = next(
            (
                parsed.compressed
                for server in config.settings.dns_servers
                if (parsed := parse_server_ip(server)) is not None and not parsed.is_loopback
            ),
            "",
        )
        if upstream:
            other = dig(upstream, domain, "A", timeout=min(3, timeout))
            if other.ips:
                level = "FAIL" if expects else "WARN"
                probe.findings.append(
                    Finding(level, f"{upstream} resolved it and local dnsmasq did not")
                )
    for ip in v4.ips + v6.ips:
        reason = bypass_reason(ip)
        if reason:
            probe.findings.append(Finding("FAIL", reason))
    probe.ips = v4.ips + v6.ips

    set_v4 = rule.set_v4 if rule is not None else SET_V4
    set_v6 = rule.set_v6 if rule is not None else SET_V6
    set_for = [(ip, set_v4 if ":" not in ip else set_v6) for ip in probe.ips]
    saw_unknown = False
    missing_from_set = []
    for ip, set_name in set_for:
        member = nft.contains(set_name, ip)
        if member is None:
            saw_unknown = True
        elif not member:
            time.sleep(0.2)
            member = nft.contains(set_name, ip)
            if member is False:
                missing_from_set.append(f"{ip} missing from {set_name}")
    if saw_unknown:
        probe.findings.append(
            Finding("INFO", "nft set membership was not checked; run with root or passwordless sudo for that")
        )
    elif missing_from_set and expects:
        v6_only = all(set_v6 in item for item in missing_from_set)
        if v6_only and not ipv6:
            probe.findings.append(
                Finding(
                    "WARN",
                    "; ".join(missing_from_set)
                    + ". This host has no global IPv6, and redsocks 0.5 cannot accept it.",
                )
            )
        else:
            probe.findings.append(Finding("FAIL", "; ".join(missing_from_set)))
    elif missing_from_set:
        probe.findings.append(Finding("INFO", "; ".join(missing_from_set)))
    elif probe.ips and not saw_unknown:
        probe.findings.append(Finding("OK", "resolved addresses are in the matching nft set"))

    proxy = _proxy_url(rule or config.settings.rules[0])
    transparent = curl_https(domain, "-4", None, timeout) if v4.ips else None
    socks = curl_https(domain, "-4", proxy, timeout) if v4.ips else None
    if transparent and socks:
        _compare_paths(probe, "IPv4", transparent, socks, expects)
    if v6.ips and not ipv6:
        probe.findings.append(Finding("INFO", "skipped IPv6 connect; this host has no global IPv6 address"))
    elif v6.ips:
        transparent6 = curl_https(domain, "-6", None, timeout)
        socks6 = curl_https(domain, "-6", proxy, timeout)
        _compare_paths(probe, "IPv6", transparent6, socks6, expects)
    return probe


def _compare_paths(probe: Probe, family: str, transparent: HttpProbe, socks: HttpProbe, expects: bool) -> None:
    if transparent.ok and socks.ok:
        probe.findings.append(
            Finding(
                "OK",
                f"{family} transparent HTTP {transparent.code} in {transparent.seconds:.1f}s; "
                f"SOCKS HTTP {socks.code} in {socks.seconds:.1f}s",
            )
        )
        return
    if socks.ok and not transparent.ok:
        extra = f" ({transparent.detail})" if transparent.detail else ""
        hint = ""
        if expects:
            hint = " Check redsocks, the nft redirect, and a Throne rule that sends redsocks directly."
        probe.findings.append(
            Finding(
                "FAIL" if expects else "INFO",
                f"{family} SOCKS works but transparent HTTPS failed{extra}.{hint}",
            )
        )
        return
    if transparent.ok and not socks.ok:
        extra = f" ({socks.detail})" if socks.detail else ""
        probe.findings.append(
            Finding("WARN", f"{family} transparent HTTPS works; SOCKS failed{extra}")
        )
        return
    extra = transparent.detail or socks.detail
    probe.findings.append(
        Finding(
            "FAIL" if expects else "WARN",
            f"{family} neither transparent HTTPS nor SOCKS connected"
            + (f" ({extra})" if extra else ""),
        )
    )


def _annotate_journal(probes: list[Probe], log: str, log_info: bool) -> None:
    if not log and any(probe.ips for probe in probes):
        for probe in probes:
            if probe.ips:
                probe.findings.append(Finding("INFO", "redsocks journal was not readable, so the proxy hop is unconfirmed"))
        return
    for probe in probes:
        seen = [ip for ip in probe.ips if log_has_ip(log, ip)]
        if seen:
            probe.findings.append(Finding("OK", "redsocks logged " + ", ".join(seen)))
        elif probe.ips:
            level = "WARN" if log_info else "INFO"
            probe.findings.append(
                Finding(level, "redsocks did not log these addresses, so the proxy hop is unconfirmed")
            )


def run_test(
    config: Config,
    domains: list[str],
    out: Out = print,
    timeout: int = 8,
    record=None,
) -> int:
    findings: list[Finding] = []
    if not domains:
        findings.append(Finding("WARN", "there are no domains to test"))
        return _emit(out, findings, title="test", record=record)
    missing = missing_tools(["dig", "curl"])
    if missing:
        findings.append(Finding("FAIL", "missing tools: " + ", ".join(missing)))
        return _emit(out, findings, title="test", record=record)
    out(banner("test"))
    out(f"Checking {len(domains)} names.")
    nft = NftProbe()
    nft.contains(SET_V4, "0.0.0.0")
    ipv6 = has_global_ipv6()
    started = datetime.now() - timedelta(seconds=1)
    probes: dict[str, Probe] = {}
    workers = min(6, len(domains))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(_probe_domain, domain, config, nft, timeout, ipv6): domain
            for domain in domains
        }
        finished = 0
        for future in as_completed(futures):
            finished += 1
            domain = futures[future]
            try:
                probes[domain] = future.result()
            except Exception as exc:
                failed = Probe(domain, [Finding("FAIL", str(exc))])
                probes[domain] = failed
            out(f"finished {domain} ({finished}/{len(domains)})")
    time.sleep(0.8)
    _annotate_journal(list(probes.values()), _journal_since(started), config.settings.redsocks.log_info)
    ordered = [probes[domain] for domain in domains if domain in probes]
    for probe in ordered:
        out("")
        out(_paint("INFO", f"  {probe.domain}"))
        for finding in probe.findings:
            finding.scope = probe.domain
            if record is not None:
                record(finding)
            out(format_finding(finding))
            findings.append(finding)
    out("")
    out(summary_line(findings))
    return exit_code(findings)


def run_check(config: Config, out: Out = print, timeout: int = 8) -> int:
    doctor_code = doctor(config, out)
    out("")
    test_code = run_test(config, sample_domains(config), out, timeout)
    return 1 if doctor_code or test_code else 0
