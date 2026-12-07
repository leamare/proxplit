"""Read the live dnsmasq and redsocks files. Apply does the writing."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from proxyctl.model import DomainEntry, RedsocksSettings, Settings, settings_from_dict
from proxyctl.paths import BEGIN_DNS, END_DNS, SET_V4, SET_V6
from proxyctl.validate import normalize_domain, normalize_ip

_SECTION = re.compile(r"(\w+)\s*\{([^}]*)\}", re.S)
_ASSIGN = re.compile(r'(\w+)\s*=\s*("(?:\\.|[^"\\])*"|[^;]+);')


@dataclass
class DeployedDomains:
    v4: set[str] = field(default_factory=set)
    v6: set[str] = field(default_factory=set)
    problems: list[str] = field(default_factory=list)


def parse_nftset_file(text: str) -> DeployedDomains:
    deployed = DeployedDomains()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith("nftset="):
            deployed.problems.append(f"unrecognized line: {line}")
            continue
        body = line[len("nftset=") :]
        marker = re.search(r"/([46])#", body)
        if marker is None:
            deployed.problems.append(f"nftset line has no address family: {line}")
            continue
        domains = [part for part in body[: marker.start()].split("/") if part]
        if not domains:
            deployed.problems.append(f"nftset line has no domain: {line}")
            continue
        for spec in body[marker.start() + 1 :].split(","):
            pieces = spec.split("#")
            if len(pieces) != 4:
                deployed.problems.append(f"nftset line is not family#table#set: {line}")
                continue
            family, table_family, table, set_name = pieces
            if (table_family, table) != ("inet", "proxy"):
                deployed.problems.append(f"nftset line is not inet/proxy: {line}")
                continue
            if family == "4" and set_name.endswith("v4"):
                target = deployed.v4
            elif family == "6" and set_name.endswith("v6"):
                target = deployed.v6
            else:
                deployed.problems.append(
                    f"family {family} does not match set {set_name} on {line}"
                )
                continue
            for domain in domains:
                try:
                    target.add(normalize_domain(domain))
                except ValueError as exc:
                    deployed.problems.append(str(exc))
    return deployed


def active_servers(text: str) -> list[str]:
    if BEGIN_DNS in text and END_DNS in text:
        block = text.split(BEGIN_DNS, 1)[1].split(END_DNS, 1)[0]
    else:
        block = text
    servers = []
    for line in block.splitlines():
        stripped = line.strip()
        if stripped.startswith("#") or not stripped.startswith("server="):
            continue
        value = stripped.split("=", 1)[1]
        if value.startswith("/"):
            continue
        servers.append(value)
    return servers


def _strip_comments(text: str) -> str:
    kept = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("#"):
            continue
        kept.append(line)
    return "\n".join(kept)


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) < 2 or value[0] != '"' or value[-1] != '"':
        return value
    inner = value[1:-1]
    out: list[str] = []
    index = 0
    while index < len(inner):
        if inner[index] == "\\" and index + 1 < len(inner):
            out.append(inner[index + 1])
            index += 2
        else:
            out.append(inner[index])
            index += 1
    return "".join(out)


def _assignments(body: str) -> dict[str, str]:
    found = {}
    for key, value in _ASSIGN.findall(body):
        found[key] = _unquote(value)
    return found


def _flag(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value == "on"


def parse_redsocks_conf(text: str, limit_nofile: int = 65536) -> RedsocksSettings:
    settings = RedsocksSettings(limit_nofile=limit_nofile)
    redsocks_blocks: list[dict[str, str]] = []
    for name, body in _SECTION.findall(_strip_comments(text)):
        values = _assignments(body)
        if name == "base":
            settings.log_debug = _flag(values.get("log_debug"), settings.log_debug)
            settings.log_info = _flag(values.get("log_info"), settings.log_info)
            if "log" in values:
                settings.log = values["log"]
            settings.user = values.get("user", settings.user)
            settings.group = values.get("group", settings.group)
            settings.redirector = values.get("redirector", settings.redirector)
        elif name == "redsocks":
            redsocks_blocks.append(values)
        elif name == "redudp":
            settings.redudp_enabled = True
            settings.redudp_local_ip = values.get("local_ip", settings.redudp_local_ip)
            if "local_port" in values:
                settings.redudp_port = int(values["local_port"])
            if "dest_ip" in values:
                settings.redudp_dest_ip = values["dest_ip"]
            if "dest_port" in values:
                settings.redudp_dest_port = int(values["dest_port"])
            if "udp_timeout" in values:
                settings.redudp_timeout = int(values["udp_timeout"])
            if "udp_timeout_stream" in values:
                settings.redudp_timeout_stream = int(values["udp_timeout_stream"])
        elif name == "dnstc":
            settings.dnstc_enabled = True
            settings.dnstc_local_ip = values.get("local_ip", settings.dnstc_local_ip)
            if "local_port" in values:
                settings.dnstc_port = int(values["local_port"])
    if "redudp {" not in _strip_comments(text):
        settings.redudp_enabled = False
    if "dnstc {" not in _strip_comments(text):
        settings.dnstc_enabled = False
    if not redsocks_blocks:
        return settings
    first = redsocks_blocks[0]
    settings.local_ip = first.get("local_ip", settings.local_ip)
    if "local_port" in first:
        settings.local_port = int(first["local_port"])
    settings.proxy_ip = first.get("ip", settings.proxy_ip)
    if "port" in first:
        settings.proxy_port = int(first["port"])
    settings.proxy_type = first.get("type", settings.proxy_type)
    settings.login = first.get("login", "")
    settings.password = first.get("password", "")
    if len(redsocks_blocks) > 1:
        second = redsocks_blocks[1]
        settings.ipv6_enabled = True
        settings.local_ip6 = second.get("local_ip", settings.local_ip6)
        if "local_port" in second:
            settings.local_port6 = int(second["local_port"])
    else:
        settings.ipv6_enabled = False
    for label in (
        "local_ip",
        "local_ip6",
        "proxy_ip",
        "redudp_local_ip",
        "redudp_dest_ip",
        "dnstc_local_ip",
    ):
        try:
            setattr(settings, label, normalize_ip(getattr(settings, label)))
        except ValueError:
            pass
    return settings


def parse_override(text: str) -> int | None:
    match = re.search(r"^LimitNOFILE=(\d+)\s*$", text, re.M)
    if not match:
        return None
    return int(match.group(1))


def parse_resolv_nameservers(text: str) -> list[str]:
    servers = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#") or not stripped.lower().startswith("nameserver"):
            continue
        parts = stripped.split()
        if len(parts) >= 2:
            servers.append(parts[1])
    return servers


def import_domains(text: str) -> list[DomainEntry]:
    """Best-effort groups from comment headers. v4 and v6 names are unioned."""
    group = ""
    seen: set[str] = set()
    pending: list[str] = []
    groups: dict[str, str] = {}

    def flush(header: str) -> None:
        nonlocal pending
        for name in pending:
            groups.setdefault(name, header)
        pending = []

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            body = line[1:].strip()
            if body.lower().startswith("nftset") or body.lower().startswith("generated"):
                continue
            if body.lower().startswith("group:"):
                flush(group)
                group = body.split(":", 1)[1].strip()
                continue
            if "/" not in body and len(body) <= 48:
                flush(group)
                group = body
            continue
        if not line.startswith("nftset="):
            continue
        pieces = line[len("nftset=") :].split("#", 1)[0]
        segments = [part for part in pieces.split("/") if part]
        if segments and segments[-1] in {"4", "6"}:
            segments = segments[:-1]
        for domain in segments:
            try:
                name = normalize_domain(domain)
            except ValueError:
                continue
            if name not in seen:
                seen.add(name)
                pending.append(name)
    flush(group)
    deployed = parse_nftset_file(text)
    names = deployed.v4 | deployed.v6
    entries = [
        DomainEntry(name, header)
        for name, header in groups.items()
        if name in names
    ]
    present = {entry.name for entry in entries}
    for name in sorted(names - present):
        entries.append(DomainEntry(name, ""))
    return entries


def listen_addresses(text: str) -> list[str]:
    if BEGIN_DNS in text and END_DNS in text:
        block = text.split(BEGIN_DNS, 1)[1].split(END_DNS, 1)[0]
    else:
        block = text
    found = []
    for line in block.splitlines():
        stripped = line.strip()
        if stripped.startswith("listen-address="):
            found.extend(part for part in stripped.split("=", 1)[1].split(",") if part)
    if found:
        return found
    return ["127.0.0.1", "::1"]


def has_directive(text: str, directive: str) -> bool:
    if BEGIN_DNS in text and END_DNS in text:
        block = text.split(BEGIN_DNS, 1)[1].split(END_DNS, 1)[0]
        source = block
    else:
        source = text
    for line in source.splitlines():
        if line.strip() == directive:
            return True
    return False


def settings_from_system(dnsmasq_text: str, redsocks_text: str, override_text: str) -> Settings:
    limit = parse_override(override_text) or 65536
    redsocks = parse_redsocks_conf(redsocks_text, limit)
    servers = []
    for value in active_servers(dnsmasq_text):
        try:
            servers.append(normalize_ip(parse_server_host(value)))
        except ValueError:
            servers.append(value)
    data = {
        "dns": {"listen": listen_addresses(dnsmasq_text), "servers": servers},
        "redsocks": {
            key: getattr(redsocks, key)
            for key in redsocks.__dataclass_fields__
        },
    }
    return settings_from_dict(data)


def parse_server_host(value: str) -> str:
    host = value.split("@", 1)[0]
    if host.startswith("["):
        return host[1:].split("]", 1)[0]
    if host.count(":") == 0 and "#" in host:
        return host.split("#", 1)[0]
    return host
