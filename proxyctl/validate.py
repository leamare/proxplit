"""Hostname, address, and resolver checks that do not touch the system."""

from __future__ import annotations

import ipaddress
import re

LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
USER_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,31}$")
LOG_DEST = re.compile(r"^(stderr|syslog:(daemon|local[0-7])|file:/\S+)$")
PROXY_TYPES = {"socks4", "socks5", "http-connect", "http-relay"}
RULE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,24}$")

FAKEIP = ipaddress.ip_network("198.18.0.0/15")

BYPASS_V4 = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    FAKEIP,
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
]
BYPASS_V6 = [
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]


def normalize_domain(value: str) -> str:
    text = value.strip().lower().rstrip(".")
    if "://" in text:
        raise ValueError("drop the URL scheme and path; enter a hostname")
    if "/" in text or " " in text or "#" in text:
        raise ValueError("enter a hostname, not a URL or a path")
    if text.startswith("*."):
        parent = text[2:]
        raise ValueError(
            f"add {parent} instead; an nftset line already covers subdomains"
        )
    if "*" in text:
        raise ValueError("wildcards are not accepted")
    try:
        text = text.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"not a hostname: {value}") from exc
    if not valid_domain(text):
        raise ValueError(f"not a hostname: {value}")
    return text


def valid_domain(name: str) -> bool:
    if not name or len(name) > 253 or "." not in name:
        return False
    if name.startswith(".") or ".." in name:
        return False
    return all(LABEL.fullmatch(label) for label in name.split("."))


def normalize_ip(value: str) -> str:
    try:
        return ipaddress.ip_address(value.strip()).compressed
    except ValueError as exc:
        raise ValueError(f"not an IP address: {value}") from exc


def normalize_process_name(value: str) -> str:
    """A kernel comm: 1 to 15 characters, no slash or whitespace."""
    name = value.strip()
    if (
        not name
        or len(name) > 15
        or "/" in name
        or "\\" in name
        or any(character.isspace() or ord(character) < 32 for character in name)
    ):
        raise ValueError(f"not a process name: {value}")
    return name


def normalize_prefix(value: str) -> str:
    """Canonical CIDR. A bare address becomes a /32 or /128 host prefix."""
    text = value.strip()
    try:
        if "/" in text:
            network = ipaddress.ip_network(text, strict=False)
        else:
            address = ipaddress.ip_address(text)
            bits = 32 if address.version == 4 else 128
            network = ipaddress.ip_network(f"{address}/{bits}", strict=False)
    except ValueError as exc:
        raise ValueError(f"not an IP or prefix: {value}") from exc
    if network.prefixlen == 0:
        raise ValueError(f"{value} would match every address")
    if network.network_address.is_multicast or network.network_address.is_unspecified:
        raise ValueError(f"{value} is not a usable destination")
    return str(network)


def parse_server_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Return the address of a dnsmasq server= value, or None if it is a hostname."""
    host = value.strip()
    if not host or host.startswith("/"):
        return None
    host = host.split("@", 1)[0]
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    elif host.count(":") == 0 and "#" in host:
        host = host.split("#", 1)[0]
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def is_loopback_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def upstream_problem(value: str, listen: list[str]) -> str | None:
    """Reason this value must not be a dnsmasq upstream, or None if it is fine."""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return "upstream must be an IP address, not a hostname"
    if addr.is_loopback or addr.is_unspecified or addr.is_link_local or addr.is_multicast:
        return f"{value} would make dnsmasq query itself or a non-unicast address"
    if addr in FAKEIP or (addr.version == 4 and addr in FAKEIP):
        return f"{value} is in the FakeIP range 198.18.0.0/15"
    listen_ips = []
    for item in listen:
        try:
            listen_ips.append(ipaddress.ip_address(item))
        except ValueError:
            continue
    if addr in listen_ips:
        return f"{value} is one of dnsmasq's listen addresses"
    return None


def bypass_reason(value: str) -> str | None:
    """Why nftables would accept this destination without redirecting it."""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    nets = BYPASS_V4 if addr.version == 4 else BYPASS_V6
    for net in nets:
        if addr in net:
            if addr.version == 4 and addr in FAKEIP:
                return f"{addr} is in the FakeIP range 198.18.0.0/15, which the proxy table ignores"
            return f"{addr} is in {net}, which the proxy table does not redirect"
    return None


def parent_covering(domain: str, names: set[str]) -> str | None:
    labels = domain.split(".")
    for index in range(1, len(labels) - 1):
        parent = ".".join(labels[index:])
        if parent in names:
            return parent
    return None
