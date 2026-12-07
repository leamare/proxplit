"""Published cloud prefixes. They use their own nft set, not proxied_v4."""

from __future__ import annotations

import ipaddress
from pathlib import Path

from proxyctl.paths import config_dir
from proxyctl.validate import normalize_prefix

CLOUD_SET = "cloud_v4"
CLOUD_MARK = "# proxyctl cloud prefixes"


def prefix_dir() -> Path:
    return config_dir() / "prefixes"


def load_cloud_prefixes() -> list[str]:
    """IPv4 prefixes from config/prefixes, largest-first overlaps removed."""
    directory = prefix_dir()
    if not directory.is_dir():
        return []
    networks: list[ipaddress.IPv4Network] = []
    for path in sorted(directory.glob("*.txt")):
        for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                network = ipaddress.ip_network(normalize_prefix(line), strict=False)
            except ValueError as exc:
                raise ValueError(f"{path.name}:{lineno}: {exc}") from exc
            if network.version != 4:
                raise ValueError(f"{path.name}:{lineno}: IPv6 prefixes are not loaded ({network})")
            networks.append(network)
    return [str(item) for item in _collapse(networks)]


def element_groups(elements: list[str], size: int = 200) -> list[list[str]]:
    if size < 1:
        raise ValueError("element group size must be positive")
    return [elements[index : index + size] for index in range(0, len(elements), size)]


def _collapse(networks: list[ipaddress.IPv4Network]) -> list[ipaddress.IPv4Network]:
    ordered = sorted(set(networks), key=lambda item: (int(item.network_address), item.prefixlen))
    kept: list[ipaddress.IPv4Network] = []
    for network in ordered:
        if any(network.subnet_of(earlier) for earlier in kept):
            continue
        kept = [earlier for earlier in kept if not earlier.subnet_of(network)]
        kept.append(network)
    kept.sort(key=lambda item: (int(item.network_address), item.prefixlen))
    return kept
