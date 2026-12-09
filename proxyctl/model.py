"""Domain list and settings stored in the repository."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field, replace

from proxyctl.paths import domains_file, settings_file
from proxyctl.validate import (
    LOG_DEST,
    PROXY_TYPES,
    RULE_NAME,
    USER_NAME,
    is_loopback_ip,
    normalize_domain,
    normalize_ip,
    normalize_prefix,
    normalize_process_name,
    parent_covering,
    upstream_problem,
    valid_domain,
)

DNS_PRESETS: dict[str, list[str]] = {
    "Quad9": ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"],
    "Cloudflare": ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"],
    "Google": ["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"],
}


@dataclass
class DomainEntry:
    name: str
    group: str = ""
    rule: str = ""


def _credential_errors(rule: ProxyRule) -> list[str]:
    errors = []
    for label, value in (("username", rule.login), ("password", rule.password)):
        if not isinstance(value, str):
            errors.append(f"{rule.name}: {label} must be text")
            continue
        if len(value) > 256:
            errors.append(f"{rule.name}: {label} is too long")
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            errors.append(f"{rule.name}: {label} cannot contain control characters")
    if rule.password and not rule.login:
        errors.append(f"{rule.name}: a password needs a username")
    return errors


def sets_for_rule(name: str) -> tuple[str, str]:
    """nft set names. The throne rule keeps the sets already installed on this machine."""
    if name == "throne":
        return "proxied_v4", "proxied_v6"
    slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:20] or "rule"
    return f"proxied_{slug}_v4", f"proxied_{slug}_v6"


@dataclass
class ProxyRule:
    name: str = "throne"
    local_port: int = 31338
    local_port6: int = 31339
    proxy_ip: str = "127.0.0.1"
    proxy_port: int = 1080
    proxy_type: str = "socks5"
    login: str = ""
    password: str = ""
    set_v4: str = "proxied_v4"
    set_v6: str = "proxied_v6"


def new_rule(name: str, existing: list[ProxyRule]) -> ProxyRule:
    if not RULE_NAME.fullmatch(name):
        raise ValueError(f"rule name is not usable: {name}")
    if any(rule.name == name for rule in existing):
        raise ValueError(f"rule {name} already exists")
    set_v4, set_v6 = sets_for_rule(name)
    taken = {item.set_v4 for item in existing} | {item.set_v6 for item in existing}
    if set_v4 in taken or set_v6 in taken:
        raise ValueError(f"{name} would reuse an nft set that another rule owns")
    used = {item.local_port for item in existing} | {item.local_port6 for item in existing}
    port = 31340
    while port in used or port + 1 in used:
        port += 2
        if port > 65000:
            raise ValueError("no free listen port for a new rule")
    return ProxyRule(
        name=name,
        local_port=port,
        local_port6=port + 1,
        set_v4=set_v4,
        set_v6=set_v6,
    )


@dataclass
class RedsocksSettings:
    log_debug: bool = False
    log_info: bool = True
    log: str = "syslog:daemon"
    user: str = "redsocks"
    group: str = "redsocks"
    redirector: str = "iptables"
    local_ip: str = "127.0.0.1"
    local_port: int = 31338
    ipv6_enabled: bool = False
    local_ip6: str = "::1"
    local_port6: int = 31339
    proxy_ip: str = "127.0.0.1"
    proxy_port: int = 1080
    proxy_type: str = "socks5"
    login: str = ""
    password: str = ""
    limit_nofile: int = 65536
    redudp_enabled: bool = True
    redudp_local_ip: str = "127.0.0.1"
    redudp_port: int = 10053
    redudp_dest_ip: str = "8.8.8.8"
    redudp_dest_port: int = 53
    redudp_timeout: int = 30
    redudp_timeout_stream: int = 180
    dnstc_enabled: bool = True
    dnstc_local_ip: str = "127.0.0.1"
    dnstc_port: int = 5300

    def validation_errors(self) -> list[str]:
        errors: list[str] = []
        if not LOG_DEST.fullmatch(self.log):
            errors.append(f"log destination is not supported: {self.log}")
        for label, value in (("user", self.user), ("group", self.group)):
            if not USER_NAME.fullmatch(value):
                errors.append(f"redsocks {label} is not a plain account name")
        if self.redirector not in {"iptables", "generic"}:
            errors.append("redirector must be iptables or generic")
        if self.proxy_type not in PROXY_TYPES:
            errors.append(f"proxy type must be one of {', '.join(sorted(PROXY_TYPES))}")
        for label, value in (
            ("local_ip", self.local_ip),
            ("local_ip6", self.local_ip6),
            ("proxy_ip", self.proxy_ip),
            ("redudp_local_ip", self.redudp_local_ip),
            ("redudp_dest_ip", self.redudp_dest_ip),
            ("dnstc_local_ip", self.dnstc_local_ip),
        ):
            try:
                normalize_ip(value)
            except ValueError:
                errors.append(f"{label} is not an IP address")
        ports = {
            "local_port": self.local_port,
            "local_port6": self.local_port6,
            "proxy_port": self.proxy_port,
            "redudp_port": self.redudp_port,
            "redudp_dest_port": self.redudp_dest_port,
            "dnstc_port": self.dnstc_port,
        }
        for label, port in ports.items():
            if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                errors.append(f"{label} must be a TCP port")
        if not isinstance(self.limit_nofile, int) or not 1024 <= self.limit_nofile <= 1048576:
            errors.append("LimitNOFILE must be between 1024 and 1048576")
        if self.local_port == self.proxy_port:
            errors.append("the redsocks listen port and the upstream proxy port are the same")
        used = [self.local_port, self.proxy_port]
        if self.ipv6_enabled:
            used.append(self.local_port6)
        if self.redudp_enabled:
            used.append(self.redudp_port)
        if self.dnstc_enabled:
            used.append(self.dnstc_port)
        if len(used) != len(set(used)):
            errors.append("redsocks ports must be distinct")
        if self.redudp_timeout < 1 or self.redudp_timeout_stream < 1:
            errors.append("redudp timeouts must be positive")
        return errors


@dataclass
class Settings:
    dns_listen: list[str] = field(default_factory=lambda: ["127.0.0.1", "::1"])
    dns_servers: list[str] = field(
        default_factory=lambda: [
            "9.9.9.9",
            "1.1.1.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ]
    )
    redsocks: RedsocksSettings = field(default_factory=RedsocksSettings)
    addresses: list[str] = field(default_factory=lambda: ["160.79.104.0/21"])
    processes: list[str] = field(default_factory=list)
    rules: list[ProxyRule] = field(default_factory=lambda: [ProxyRule()])

    def mirror_default_rule(self) -> None:
        if not self.rules:
            return
        rule = self.rules[0]
        self.redsocks.local_port = rule.local_port
        self.redsocks.local_port6 = rule.local_port6
        self.redsocks.proxy_ip = rule.proxy_ip
        self.redsocks.proxy_port = rule.proxy_port
        self.redsocks.proxy_type = rule.proxy_type
        self.redsocks.login = rule.login
        self.redsocks.password = rule.password

    def rule_named(self, name: str) -> ProxyRule | None:
        for rule in self.rules:
            if rule.name == name:
                return rule
        return None

    def validation_errors(self) -> list[str]:
        errors = []
        if not self.dns_listen:
            errors.append("dnsmasq needs a listen address")
        for item in self.dns_listen:
            if not is_loopback_ip(item):
                errors.append(f"listen address must stay on loopback: {item}")
        if not self.dns_servers:
            errors.append("add at least one upstream DNS server")
        seen: set[str] = set()
        for item in self.dns_servers:
            problem = upstream_problem(item, self.dns_listen)
            if problem:
                errors.append(problem)
            if item in seen:
                errors.append(f"upstream DNS server is listed twice: {item}")
            seen.add(item)
        seen_prefixes: set[str] = set()
        for item in self.addresses:
            try:
                prefix = normalize_prefix(item)
            except ValueError as exc:
                errors.append(str(exc))
                continue
            if prefix in seen_prefixes:
                errors.append(f"static address is listed twice: {prefix}")
            seen_prefixes.add(prefix)
        seen_processes: set[str] = set()
        for item in self.processes:
            try:
                name = normalize_process_name(item)
            except ValueError as exc:
                errors.append(str(exc))
                continue
            if name in seen_processes:
                errors.append(f"process name is listed twice: {name}")
            seen_processes.add(name)
        if not self.rules:
            errors.append("add at least one proxy rule")
        seen_names: set[str] = set()
        seen_sets: set[str] = set()
        listen_ports: list[int] = []
        for rule in self.rules:
            if not RULE_NAME.fullmatch(rule.name):
                errors.append(f"rule name is not usable: {rule.name}")
            if rule.name in seen_names:
                errors.append(f"rule name is listed twice: {rule.name}")
            seen_names.add(rule.name)
            if rule.proxy_type not in PROXY_TYPES:
                errors.append(f"{rule.name}: proxy type must be one of {', '.join(sorted(PROXY_TYPES))}")
            try:
                normalize_ip(rule.proxy_ip)
            except ValueError:
                errors.append(f"{rule.name}: upstream address is not an IP")
            for label, port in (
                ("listen port", rule.local_port),
                ("IPv6 listen port", rule.local_port6),
                ("upstream port", rule.proxy_port),
            ):
                if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                    errors.append(f"{rule.name}: {label} must be a TCP port")
            if rule.local_port == rule.proxy_port:
                errors.append(f"{rule.name}: the listen port and the upstream port are the same")
            errors.extend(_credential_errors(rule))
            for set_name in (rule.set_v4, rule.set_v6):
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,31}", set_name):
                    errors.append(f"{rule.name}: nft set name is not usable: {set_name}")
                if set_name in seen_sets:
                    errors.append(f"nft set is used by two rules: {set_name}")
                seen_sets.add(set_name)
            listen_ports.extend([rule.local_port, rule.local_port6])
        if self.redsocks.redudp_enabled:
            listen_ports.append(self.redsocks.redudp_port)
        if self.redsocks.dnstc_enabled:
            listen_ports.append(self.redsocks.dnstc_port)
        if len(listen_ports) != len(set(listen_ports)):
            errors.append("proxy listen ports must be distinct")
        errors.extend(self.redsocks.validation_errors())
        return errors


@dataclass
class Config:
    domains: list[DomainEntry] = field(default_factory=list)
    settings: Settings = field(default_factory=Settings)

    def validation_errors(self) -> list[str]:
        errors = []
        seen: set[str] = set()
        for entry in self.domains:
            if not valid_domain(entry.name):
                errors.append(f"not a hostname: {entry.name}")
            if entry.name in seen:
                errors.append(f"duplicate domain: {entry.name}")
            seen.add(entry.name)
            if "\n" in entry.group or "#" in entry.group or len(entry.group) > 48:
                errors.append(f"group name is not usable: {entry.group!r}")
            if entry.rule and self.settings.rule_named(entry.rule) is None:
                errors.append(f"{entry.name} uses an unknown rule: {entry.rule}")
        errors.extend(self.settings.validation_errors())
        return errors

    def rule_for(self, entry: DomainEntry) -> ProxyRule:
        name = entry.rule or (self.settings.rules[0].name if self.settings.rules else "throne")
        found = self.settings.rule_named(name)
        if found is not None:
            return found
        return self.settings.rules[0]

    def rule_for_domain(self, domain: str) -> ProxyRule | None:
        entry = next((item for item in self.domains if item.name == domain), None)
        if entry is None:
            parent = parent_covering(domain, self.names())
            if parent:
                entry = next((item for item in self.domains if item.name == parent), None)
        if entry is None or not self.settings.rules:
            return None
        return self.rule_for(entry)

    def names(self) -> set[str]:
        return {entry.name for entry in self.domains}

    def add_domain(self, name: str, group: str = "", rule: str = "") -> None:
        normalized = normalize_domain(name)
        if normalized in self.names():
            raise ValueError(f"{normalized} is already on the list")
        group = group.strip()
        rule = rule.strip()
        if "\n" in group or "#" in group or len(group) > 48:
            raise ValueError("group name is too long or contains a comment marker")
        if rule and self.settings.rules and rule == self.settings.rules[0].name:
            rule = ""
        if rule and self.settings.rule_named(rule) is None:
            raise ValueError(f"unknown rule: {rule}")
        entry = DomainEntry(normalized, group, rule)
        if not group:
            self.domains.append(entry)
            return
        last = None
        for index, existing in enumerate(self.domains):
            if existing.group == group:
                last = index
        if last is None:
            self.domains.append(entry)
        else:
            self.domains.insert(last + 1, entry)

    def remove_domain(self, name: str) -> None:
        normalized = normalize_domain(name)
        kept = [entry for entry in self.domains if entry.name != normalized]
        if len(kept) == len(self.domains):
            raise ValueError(f"{normalized} is not on the list")
        self.domains = kept

    def set_group(self, name: str, group: str) -> None:
        normalized = normalize_domain(name)
        group = group.strip()
        for entry in self.domains:
            if entry.name == normalized:
                entry.group = group
                return
        raise ValueError(f"{normalized} is not on the list")

    def set_rule(self, name: str, rule: str) -> None:
        normalized = normalize_domain(name)
        rule = rule.strip()
        if self.settings.rules and rule == self.settings.rules[0].name:
            rule = ""
        if rule and self.settings.rule_named(rule) is None:
            raise ValueError(f"unknown rule: {rule}")
        for entry in self.domains:
            if entry.name == normalized:
                entry.rule = rule
                return
        raise ValueError(f"{normalized} is not on the list")

    def prune(self) -> list[tuple[str, str]]:
        names = self.names()
        removed: list[tuple[str, str]] = []
        kept: list[DomainEntry] = []
        for entry in self.domains:
            parent = parent_covering(entry.name, names)
            if parent:
                removed.append((entry.name, parent))
            else:
                kept.append(entry)
        self.domains = kept
        return removed

    def covered(self) -> list[tuple[str, str]]:
        names = self.names()
        found = []
        for entry in self.domains:
            parent = parent_covering(entry.name, names)
            if parent:
                found.append((entry.name, parent))
        return found


def group_order(entries: list[DomainEntry]) -> list[tuple[str, list[DomainEntry]]]:
    order: list[tuple[str, list[DomainEntry]]] = []
    index: dict[str, int] = {}
    for entry in entries:
        if entry.group not in index:
            index[entry.group] = len(order)
            order.append((entry.group, []))
        order[index[entry.group]][1].append(entry)
    return order


def parse_domains(text: str) -> list[DomainEntry]:
    group = ""
    entries: list[DomainEntry] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            body = line[1:].strip()
            if body.lower().startswith("group:"):
                group = body.split(":", 1)[1].strip()
                if group.lower() == "ungrouped":
                    group = ""
            continue
        parts = line.split()
        if len(parts) > 2:
            raise ValueError(f"domain line has too many fields: {line}")
        name = normalize_domain(parts[0])
        rule = parts[1] if len(parts) > 1 else ""
        if rule and not RULE_NAME.fullmatch(rule):
            raise ValueError(f"rule name is not usable: {rule}")
        if name in seen:
            continue
        seen.add(name)
        entries.append(DomainEntry(name, group, rule))
    return entries


def render_domains_list(entries: list[DomainEntry]) -> str:
    lines = [
        "# proxyctl domain list",
        "# One hostname per line. A listed name also covers its subdomains.",
        "# Apply installs every name into the nft sets of its rule.",
        "# A second word selects a rule: example.com work",
        "# A bare name uses the first rule.",
        "",
    ]
    current = object()
    for entry in entries:
        if entry.group != current:
            if lines and lines[-1] != "":
                lines.append("")
            label = entry.group or "Ungrouped"
            lines.append(f"# group: {label}")
            current = entry.group
        lines.append(f"{entry.name} {entry.rule}" if entry.rule else entry.name)
    lines.append("")
    return "\n".join(lines)


def _expect(data: dict, key: str, kind: type):
    if key not in data:
        return None
    value = data[key]
    if kind is bool:
        if not isinstance(value, bool):
            raise ValueError(f"{key} must be true or false")
        return value
    if kind is int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{key} must be an integer")
        return value
    if kind is str and not isinstance(value, str):
        raise ValueError(f"{key} must be a string")
    if not isinstance(value, kind):
        raise ValueError(f"{key} has the wrong type")
    return value


def settings_from_dict(data: dict) -> Settings:
    settings = Settings()
    dns = data.get("dns", {})
    if not isinstance(dns, dict):
        raise ValueError("dns must be an object")
    if "listen" in dns:
        listen = dns["listen"]
        if not isinstance(listen, list) or not all(isinstance(item, str) for item in listen):
            raise ValueError("dns.listen must be a list of addresses")
        settings.dns_listen = [normalize_ip(item) for item in listen]
    if "servers" in dns:
        servers = dns["servers"]
        if not isinstance(servers, list) or not all(isinstance(item, str) for item in servers):
            raise ValueError("dns.servers must be a list of addresses")
        settings.dns_servers = [normalize_ip(item) for item in servers]
    if "addresses" in data:
        addresses = data["addresses"]
        if not isinstance(addresses, list) or not all(isinstance(item, str) for item in addresses):
            raise ValueError("addresses must be a list of IPs or prefixes")
        settings.addresses = [normalize_prefix(item) for item in addresses]
    if "processes" in data:
        processes = data["processes"]
        if not isinstance(processes, list) or not all(isinstance(item, str) for item in processes):
            raise ValueError("processes must be a list of process names")
        settings.processes = [normalize_process_name(item) for item in processes]
    red = data.get("redsocks", {})
    if not isinstance(red, dict):
        raise ValueError("redsocks must be an object")
    for key, value in red.items():
        if not hasattr(settings.redsocks, key):
            raise ValueError(f"unknown redsocks setting: {key}")
        current = getattr(settings.redsocks, key)
        parsed = _expect({key: value}, key, type(current))
        if isinstance(current, str) and key.endswith("_ip") or key in {
            "local_ip",
            "local_ip6",
            "proxy_ip",
            "redudp_local_ip",
            "redudp_dest_ip",
            "dnstc_local_ip",
        }:
            if isinstance(parsed, str):
                parsed = normalize_ip(parsed)
        setattr(settings.redsocks, key, parsed)
    if "rules" in data:
        raw_rules = data["rules"]
        if not isinstance(raw_rules, list) or not raw_rules:
            raise ValueError("rules must be a non-empty list")
        settings.rules = [_rule_from_dict(item) for item in raw_rules]
    else:
        redsocks = settings.redsocks
        settings.rules = [
            ProxyRule(
                name="throne",
                local_port=redsocks.local_port,
                local_port6=redsocks.local_port6,
                proxy_ip=redsocks.proxy_ip,
                proxy_port=redsocks.proxy_port,
                proxy_type=redsocks.proxy_type,
                login=redsocks.login,
                password=redsocks.password,
            )
        ]
    settings.mirror_default_rule()
    return settings


def _rule_from_dict(data: object) -> ProxyRule:
    if not isinstance(data, dict):
        raise ValueError("a rule must be an object")
    name = data.get("name", "throne")
    if not isinstance(name, str) or not RULE_NAME.fullmatch(name):
        raise ValueError(f"rule name is not usable: {name}")
    rule = ProxyRule(name=name)
    set_v4, set_v6 = sets_for_rule(name)
    rule.set_v4 = set_v4
    rule.set_v6 = set_v6
    for key in ("local_port", "local_port6", "proxy_port"):
        if key in data:
            setattr(rule, key, _expect(data, key, int))
    if "proxy_ip" in data:
        rule.proxy_ip = normalize_ip(_expect(data, "proxy_ip", str))
    if "proxy_type" in data:
        rule.proxy_type = _expect(data, "proxy_type", str)
    if "login" in data:
        rule.login = _expect(data, "login", str) or ""
    if "password" in data:
        rule.password = _expect(data, "password", str) or ""
    if isinstance(data.get("set_v4"), str):
        rule.set_v4 = data["set_v4"]
    if isinstance(data.get("set_v6"), str):
        rule.set_v6 = data["set_v6"]
    return rule


def settings_to_dict(settings: Settings) -> dict:
    settings.mirror_default_rule()
    return {
        "dns": {
            "listen": settings.dns_listen,
            "servers": settings.dns_servers,
        },
        "redsocks": asdict(settings.redsocks),
        "addresses": settings.addresses,
        "processes": settings.processes,
        "rules": [asdict(rule) for rule in settings.rules],
    }


def load() -> Config:
    domains_path = domains_file()
    settings_path = settings_file()
    domains = parse_domains(domains_path.read_text(encoding="utf-8")) if domains_path.exists() else []
    if settings_path.exists():
        settings = settings_from_dict(json.loads(settings_path.read_text(encoding="utf-8")))
    else:
        settings = Settings()
    return Config(domains, settings)


def save(config: Config) -> None:
    config.settings.mirror_default_rule()
    errors = config.validation_errors()
    if errors:
        raise ValueError("\n".join(errors))
    directory = domains_file().parent
    directory.mkdir(parents=True, exist_ok=True)
    domains_file().write_text(render_domains_list(config.domains), encoding="utf-8")
    payload = json.dumps(settings_to_dict(config.settings), indent=2) + "\n"
    settings_file().write_text(payload, encoding="utf-8")


BUNDLE_VERSION = 1


def config_to_bundle(config: Config) -> dict:
    return {
        "version": BUNDLE_VERSION,
        "domains": [
            {"name": entry.name, "group": entry.group, "rule": entry.rule}
            for entry in config.domains
        ],
        "settings": settings_to_dict(config.settings),
    }


def config_from_bundle(data: object) -> Config:
    if not isinstance(data, dict) or data.get("version") != BUNDLE_VERSION:
        raise ValueError("this file is not a proxplit configuration")
    raw_domains = data.get("domains")
    if not isinstance(raw_domains, list):
        raise ValueError("domains must be a list")
    domains: list[DomainEntry] = []
    seen: set[str] = set()
    for item in raw_domains:
        if isinstance(item, str):
            name, group, rule = item, "", ""
        elif isinstance(item, dict) and isinstance(item.get("name"), str):
            name = item["name"]
            group = item.get("group") or ""
            rule = item.get("rule") or ""
            if not isinstance(group, str):
                raise ValueError("a domain group must be a string")
            if not isinstance(rule, str):
                raise ValueError("a domain rule must be a string")
        else:
            raise ValueError("each domain must be a name or an object with a name")
        name = normalize_domain(name)
        group = group.strip()
        if "\n" in group or "#" in group or len(group) > 48:
            raise ValueError(f"group name for {name} is not usable")
        if name in seen:
            continue
        seen.add(name)
        domains.append(DomainEntry(name, group, rule))
    settings_data = data.get("settings", {})
    if not isinstance(settings_data, dict):
        raise ValueError("settings must be an object")
    config = Config(domains, settings_from_dict(settings_data))
    errors = config.validation_errors()
    if errors:
        raise ValueError("\n".join(errors))
    return config


def read_bundle(path) -> Config:
    from pathlib import Path

    text = Path(path).read_text(encoding="utf-8")
    return config_from_bundle(json.loads(text))


def write_bundle(path, config: Config) -> None:
    from pathlib import Path

    errors = config.validation_errors()
    if errors:
        raise ValueError("\n".join(errors))
    payload = json.dumps(config_to_bundle(config), indent=2) + "\n"
    Path(path).write_text(payload, encoding="utf-8")


def merge_configs(current: Config, incoming: Config) -> Config:
    """Add names, upstreams, and prefixes from incoming. Keep this machine's redsocks settings."""
    merged = Config(
        domains=list(current.domains),
        settings=Settings(
            dns_listen=list(current.settings.dns_listen),
            dns_servers=list(current.settings.dns_servers),
            redsocks=replace(current.settings.redsocks),
            addresses=list(current.settings.addresses),
            processes=list(current.settings.processes),
        ),
    )
    for entry in incoming.domains:
        if entry.name not in merged.names():
            if entry.rule and merged.settings.rule_named(entry.rule) is None:
                source = incoming.settings.rule_named(entry.rule)
                if source is not None:
                    merged.settings.rules.append(replace(source))
            merged.add_domain(entry.name, entry.group, entry.rule)
    for server in incoming.settings.dns_servers:
        if server not in merged.settings.dns_servers:
            merged.settings.dns_servers.append(server)
    for prefix in incoming.settings.addresses:
        if prefix not in merged.settings.addresses:
            merged.settings.addresses.append(prefix)
    for name in incoming.settings.processes:
        if name not in merged.settings.processes:
            merged.settings.processes.append(name)
    return merged
