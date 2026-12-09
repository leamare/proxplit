"""Repository and system paths."""

from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "bin" / "proxyctl"

BEGIN_DNS = "# BEGIN proxyctl dns"
END_DNS = "# END proxyctl dns"

NFT_FAMILY = "inet"
NFT_TABLE = "proxy"
SET_V4 = "proxied_v4"
SET_V6 = "proxied_v6"

DNSMASQ_CONF = Path("/etc/dnsmasq.conf")
DOMAINS_CONF = Path("/etc/dnsmasq.d/proxy-domains.conf")
DNSMASQ_DIR = Path("/etc/dnsmasq.d")
REDSOCKS_CONF = Path("/etc/redsocks.conf")
REDSOCKS_OVERRIDE = Path("/etc/systemd/system/redsocks.service.d/override.conf")
CGROUP_UNIT = Path("/etc/systemd/system/proxyctl-cgroup.service")
RESOLV_CONF = Path("/etc/resolv.conf")
NFTABLES_CONF = Path("/etc/nftables.conf")
BACKUP_DIR = Path("/var/backups/proxyctl")


def config_dir() -> Path:
    override = os.environ.get("PROXYCTL_CONFIG_DIR")
    if override:
        return Path(override)
    return ROOT / "config"


def domains_file() -> Path:
    return config_dir() / "domains.list"


def settings_file() -> Path:
    return config_dir() / "settings.json"
