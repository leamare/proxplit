"""Install the saved config. nftables is not restarted; only managed set elements change."""

from __future__ import annotations

import os
import re
import shutil
import tempfile
from datetime import datetime
from pathlib import Path

from proxyctl.cgroup import CGROUP_LEVEL, CGROUP_NAME, ensure_cgroup
from proxyctl.model import Config, load
from proxyctl.paths import (
    BACKUP_DIR,
    BIN,
    CGROUP_UNIT,
    DNSMASQ_CONF,
    DNSMASQ_DIR,
    DOMAINS_CONF,
    NFT_FAMILY,
    NFT_TABLE,
    NFTABLES_CONF,
    REDSOCKS_CONF,
    REDSOCKS_OVERRIDE,
    SET_V4,
    SET_V6,
)
from proxyctl.prefixes import CLOUD_SET, element_groups, load_cloud_prefixes
from proxyctl.render import (
    Rendered,
    elements_in_set,
    render,
    split_addresses,
    static_prefixes,
    unified_diff,
)
from proxyctl.util import run


class ApplyError(Exception):
    pass


def build(config: Config) -> Rendered:
    if not DNSMASQ_CONF.exists():
        raise ApplyError(f"missing {DNSMASQ_CONF}")
    if not NFTABLES_CONF.exists():
        raise ApplyError(f"missing {NFTABLES_CONF}")
    try:
        return render(
            config,
            DNSMASQ_CONF.read_text(encoding="utf-8", errors="replace"),
            NFTABLES_CONF.read_text(encoding="utf-8", errors="replace"),
        )
    except ValueError as exc:
        raise ApplyError(str(exc)) from exc


def _targets(rendered: Rendered) -> dict[Path, str]:
    return {
        DOMAINS_CONF: rendered.domains,
        DNSMASQ_CONF: rendered.dnsmasq,
        REDSOCKS_CONF: rendered.redsocks,
        REDSOCKS_OVERRIDE: rendered.override,
        NFTABLES_CONF: rendered.nftables,
        CGROUP_UNIT: rendered.cgroup_unit,
    }


def diff_text(rendered: Rendered) -> str:
    chunks = []
    for path, new in _targets(rendered).items():
        old = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
        chunk = unified_diff(old, new, str(path))
        if chunk:
            chunks.append(chunk)
    return "".join(chunks)


def preflight(rendered: Rendered) -> list[str]:
    errors = []
    with tempfile.TemporaryDirectory(prefix="proxyctl-") as tmp:
        root = Path(tmp)
        confdir = root / "dnsmasq.d"
        confdir.mkdir()
        if DNSMASQ_DIR.is_dir():
            for path in DNSMASQ_DIR.glob("*.conf"):
                if path.name == "proxy-domains.conf":
                    continue
                shutil.copy2(path, confdir / path.name)
        (confdir / "proxy-domains.conf").write_text(rendered.domains, encoding="utf-8")
        main = rendered.dnsmasq.replace("/etc/dnsmasq.d/", f"{confdir}/")
        main_path = root / "dnsmasq.conf"
        main_path.write_text(main, encoding="utf-8")
        redsocks_path = root / "redsocks.conf"
        redsocks_path.write_text(rendered.redsocks, encoding="utf-8")
        if "local_ip = \"" in rendered.redsocks and "::" in rendered.redsocks:
            errors.append(
                "redsocks 0.5 is IPv4-only and cannot listen on an IPv6 address. "
                "Leave the IPv6 listener off. Listed names are still added to proxied_v6; "
                "nftables redirects those connections to port 31339, where this redsocks cannot accept them."
            )
        dns = run(["dnsmasq", "--test", f"--conf-file={main_path}"], timeout=15)
        if dns.returncode != 0:
            detail = (dns.stderr or dns.stdout).strip()
            errors.append(f"dnsmasq --test failed: {detail}")
        red = run(["redsocks", "-t", "-c", str(redsocks_path)], timeout=15)
        if red.returncode != 0:
            detail = (red.stderr or red.stdout).strip()
            errors.append(f"redsocks -t failed: {detail}")
    return errors


def plan(config: Config) -> tuple[str, list[str]]:
    errors = config.validation_errors()
    if errors:
        return "", errors
    rendered = build(config)
    text = diff_text(rendered)
    if not text.strip():
        return "", []
    return text, preflight(rendered)


def _backup(paths: list[Path]) -> tuple[Path, dict[Path, bool]]:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    dest = BACKUP_DIR / stamp
    dest.mkdir(parents=True, exist_ok=False)
    existed = {}
    for path in paths:
        existed[path] = path.exists()
        if path.exists():
            shutil.copy2(path, dest / path.name)
    return dest, existed


def _restore(backup: Path, existed: dict[Path, bool]) -> None:
    for path, was_there in existed.items():
        saved = backup / path.name
        if was_there and saved.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(saved, path)
        elif not was_there and path.exists():
            path.unlink()


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".proxyctl-tmp")
    tmp.write_text(content, encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def _active(unit: str) -> bool:
    proc = run(["systemctl", "is-active", unit], timeout=10)
    return proc.stdout.strip() == "active"


def _wait_active(units: list[str]) -> list[str]:
    import time

    missing = units
    for _ in range(15):
        missing = [unit for unit in units if not _active(unit)]
        if not missing:
            return []
        time.sleep(0.3)
    return missing


def _nft_element(action: str, set_name: str, element: str):
    return run(
        ["nft", action, "element", NFT_FAMILY, NFT_TABLE, set_name, "{ " + element + " }"],
        timeout=8,
    )


def _nft_element_group(action: str, set_name: str, elements: list[str]):
    body = "{ " + ", ".join(elements) + " }"
    return run(
        ["nft", action, "element", NFT_FAMILY, NFT_TABLE, set_name, body],
        timeout=30,
    )


def _sync_addresses(previous_text: str, addresses: list[str], log) -> list[str]:
    """Insert the saved prefixes and delete only prefixes this file used to own."""
    old_v4, old_v6 = split_addresses(static_prefixes(previous_text))
    new_v4, new_v6 = split_addresses(addresses)
    errors = []
    for set_name, before, after in (
        (SET_V4, old_v4, new_v4),
        (SET_V6, old_v6, new_v6),
    ):
        for element in before:
            if element in after:
                continue
            proc = _nft_element("delete", set_name, element)
            detail = (proc.stderr or proc.stdout).strip()
            if proc.returncode != 0 and "no such" not in detail.lower():
                errors.append(f"nft delete element {set_name} {element}: {detail}")
            else:
                log(f"Removed {element} from {set_name}")
        for element in after:
            proc = _nft_element("add", set_name, element)
            detail = (proc.stderr or proc.stdout).strip()
            if proc.returncode == 0:
                log(f"Added {element} to {set_name}")
                continue
            if "exists" in detail.lower():
                continue
            errors.append(f"nft add element {set_name} {element}: {detail}")
    return errors


def _sync_cloud(prefixes: list[str], port: int, log) -> list[str]:
    """Keep cloud_v4 equal to the published files. This set is not filled by dnsmasq."""
    errors = []
    listed = run(["nft", "list", "set", NFT_FAMILY, NFT_TABLE, CLOUD_SET], timeout=15)
    detail = (listed.stderr or listed.stdout).strip()
    if listed.returncode != 0:
        missing = "no such" in detail.lower() or "does not exist" in detail.lower()
        if not missing and detail:
            errors.append(f"nft list set {CLOUD_SET}: {detail}")
        live: list[str] = []
        if prefixes:
            added = run(
                [
                    "nft",
                    "add",
                    "set",
                    NFT_FAMILY,
                    NFT_TABLE,
                    CLOUD_SET,
                    "{ type ipv4_addr; flags interval; }",
                ],
                timeout=15,
            )
            detail = (added.stderr or added.stdout).strip()
            if added.returncode != 0 and "exists" not in detail.lower():
                errors.append(f"nft add set {CLOUD_SET}: {detail}")
                return errors
            if added.returncode == 0:
                log(f"Added set {CLOUD_SET}")
    else:
        try:
            live = elements_in_set(listed.stdout, CLOUD_SET)
        except ValueError:
            live = []
    wanted = set(prefixes)
    errors.extend(_nft_element_groups("delete", CLOUD_SET, [item for item in live if item not in wanted], log))
    errors.extend(_nft_element_groups("add", CLOUD_SET, [item for item in prefixes if item not in set(live)], log))
    if not prefixes:
        errors.extend(_delete_live_redirect(CLOUD_SET, log))
        removed = run(["nft", "delete", "set", NFT_FAMILY, NFT_TABLE, CLOUD_SET], timeout=15)
        detail = (removed.stderr or removed.stdout).strip()
        if removed.returncode == 0:
            log(f"Removed set {CLOUD_SET}")
        elif "no such" not in detail.lower() and "does not exist" not in detail.lower() and detail:
            errors.append(f"nft delete set {CLOUD_SET}: {detail}")
        return errors
    chain = _chain_text()
    match = re.search(rf"@{re.escape(CLOUD_SET)} redirect to :(\d+)", chain)
    if match and int(match.group(1)) == port:
        return errors
    if match:
        errors.extend(_delete_live_redirect(CLOUD_SET, log))
    added = run(
        [
            "nft",
            "add",
            "rule",
            NFT_FAMILY,
            NFT_TABLE,
            "output",
            "tcp",
            "dport",
            "{ 80, 443 }",
            "ip",
            "daddr",
            f"@{CLOUD_SET}",
            "redirect",
            "to",
            f":{port}",
        ],
        timeout=15,
    )
    detail = (added.stderr or added.stdout).strip()
    if added.returncode != 0:
        errors.append(f"nft add rule {CLOUD_SET}: {detail}")
    else:
        log(f"Redirect @{CLOUD_SET} to :{port}")
    return errors


def _nft_element_groups(action: str, set_name: str, elements: list[str], log) -> list[str]:
    if not elements:
        return []
    errors = []
    done = 0
    for group in element_groups(elements):
        proc = _nft_element_group(action, set_name, group)
        if proc.returncode == 0:
            done += len(group)
            continue
        # A batch is all or nothing. Retry each prefix so one existing element
        # does not drop the rest of the group.
        for element in group:
            one = _nft_element(action, set_name, element)
            detail = (one.stderr or one.stdout).strip()
            if one.returncode == 0:
                done += 1
                continue
            lowered = detail.lower()
            if "exists" in lowered or "no such" in lowered:
                continue
            errors.append(f"nft {action} element {set_name} {element}: {detail}")
    if done:
        verb = "Added" if action == "add" else "Removed"
        log(f"{verb} {done} prefixes in {set_name}")
    return errors


def _chain_text() -> str:
    proc = run(["nft", "list", "chain", NFT_FAMILY, NFT_TABLE, "output"], timeout=8)
    return proc.stdout if proc.returncode == 0 else ""


def _sync_rules(rules, previous_text: str, log) -> list[str]:
    """Create listeners for new rules. Leave dnsmasq-filled addresses in place."""
    errors = []
    current = {rule.name for rule in rules}
    retired: set[str] = set()
    for name in re.findall(r"# proxyctl rule: (\S+)", previous_text):
        if name not in current:
            retired.add(name)
    chain = _chain_text()
    for name in sorted(retired):
        window = previous_text.split(f"# proxyctl rule: {name}", 1)[-1][:500]
        sets = re.findall(r"(?:set\s+|daddr @)(proxied_\w+)", window)
        for set_name in dict.fromkeys(sets):
            errors.extend(_delete_live_redirect(set_name, log))
            proc = run(["nft", "delete", "set", NFT_FAMILY, NFT_TABLE, set_name], timeout=8)
            detail = (proc.stderr or proc.stdout).strip()
            if proc.returncode == 0:
                log(f"Removed set {set_name}")
            elif "no such" not in detail.lower() and "does not exist" not in detail.lower():
                errors.append(f"nft delete set {set_name}: {detail}")
        chain = _chain_text()
    for rule in rules:
        for set_name, family, port, keyword in (
            (rule.set_v4, "ipv4_addr", rule.local_port, "ip"),
            (rule.set_v6, "ipv6_addr", rule.local_port6, "ip6"),
        ):
            listed = run(["nft", "list", "set", NFT_FAMILY, NFT_TABLE, set_name], timeout=8)
            if listed.returncode != 0:
                added = run(
                    [
                        "nft",
                        "add",
                        "set",
                        NFT_FAMILY,
                        NFT_TABLE,
                        set_name,
                        f"{{ type {family}; flags interval; }}",
                    ],
                    timeout=8,
                )
                detail = (added.stderr or added.stdout).strip()
                if added.returncode != 0:
                    errors.append(f"nft add set {set_name}: {detail}")
                    continue
                log(f"Added set {set_name}")
            match = re.search(rf"@{re.escape(set_name)} redirect to :(\d+)", chain)
            if match and int(match.group(1)) == port:
                continue
            if match:
                errors.extend(_delete_live_redirect(set_name, log))
            added = run(
                [
                    "nft",
                    "add",
                    "rule",
                    NFT_FAMILY,
                    NFT_TABLE,
                    "output",
                    "tcp",
                    "dport",
                    "{ 80, 443 }",
                    keyword,
                    "daddr",
                    f"@{set_name}",
                    "redirect",
                    "to",
                    f":{port}",
                ],
                timeout=8,
            )
            detail = (added.stderr or added.stdout).strip()
            if added.returncode != 0:
                errors.append(f"nft add rule {set_name}: {detail}")
            else:
                log(f"Redirect @{set_name} to :{port}")
                chain += f"\n@{set_name} redirect to :{port}"
    return errors


def _sync_processes(names: list[str], port: int, log) -> list[str]:
    """Install or remove the cgroup redirect, and start the watcher when names are saved."""
    if names:
        ensure_cgroup()
    errors = _sync_process_rule(bool(names), port, log)
    action = "enable" if names else "disable"
    proc = run(["systemctl", action, "--now", "proxyctl-cgroup.service"], timeout=30)
    detail = (proc.stderr or proc.stdout).strip()
    if proc.returncode != 0 and "does not exist" not in detail.lower():
        errors.append(f"systemctl {action} proxyctl-cgroup: {detail}")
    elif proc.returncode == 0:
        log("Process watcher is running." if names else "Process watcher is stopped.")
    return errors


def _sync_process_rule(enabled: bool, port: int, log) -> list[str]:
    chain = _chain_text()
    marker = f'socket cgroupv2 level {CGROUP_LEVEL} "{CGROUP_NAME}"'
    present = any(marker in line and f"redirect to :{port}" in line for line in chain.splitlines())
    if enabled and present:
        return []
    errors = _delete_cgroup_rule(log)
    if not enabled:
        return errors
    added = run(
        [
            "nft",
            "add",
            "rule",
            NFT_FAMILY,
            NFT_TABLE,
            "output",
            "meta",
            "nfproto",
            "ipv4",
            "meta",
            "l4proto",
            "tcp",
            "socket",
            "cgroupv2",
            "level",
            str(CGROUP_LEVEL),
            CGROUP_NAME,
            "redirect",
            "to",
            f":{port}",
        ],
        timeout=15,
    )
    detail = (added.stderr or added.stdout).strip()
    if added.returncode != 0:
        errors.append(f"nft add rule {CGROUP_NAME}: {detail}")
    else:
        log(f"Redirect cgroup {CGROUP_NAME} to :{port}")
    return errors


def _delete_cgroup_rule(log) -> list[str]:
    listed = run(["nft", "-a", "list", "chain", NFT_FAMILY, NFT_TABLE, "output"], timeout=8)
    if listed.returncode != 0:
        return []
    errors = []
    for line in listed.stdout.splitlines():
        if "cgroupv2" not in line or CGROUP_NAME not in line:
            continue
        handle = re.search(r"handle (\d+)", line)
        if not handle:
            continue
        proc = run(
            ["nft", "delete", "rule", NFT_FAMILY, NFT_TABLE, "output", "handle", handle.group(1)],
            timeout=8,
        )
        detail = (proc.stderr or proc.stdout).strip()
        if proc.returncode != 0:
            errors.append(f"nft delete rule {CGROUP_NAME}: {detail}")
        else:
            log(f"Removed redirect for cgroup {CGROUP_NAME}")
    return errors


def _delete_live_redirect(set_name: str, log) -> list[str]:
    listed = run(["nft", "-a", "list", "chain", NFT_FAMILY, NFT_TABLE, "output"], timeout=8)
    if listed.returncode != 0:
        return []
    errors = []
    for line in listed.stdout.splitlines():
        if f"@{set_name}" not in line:
            continue
        handle = re.search(r"handle (\d+)", line)
        if not handle:
            continue
        proc = run(
            ["nft", "delete", "rule", NFT_FAMILY, NFT_TABLE, "output", "handle", handle.group(1)],
            timeout=8,
        )
        detail = (proc.stderr or proc.stdout).strip()
        if proc.returncode != 0:
            errors.append(f"nft delete rule @{set_name}: {detail}")
        else:
            log(f"Removed redirect for @{set_name}")
    return errors


def _reload(changed: set[Path]) -> None:
    service_files = {DOMAINS_CONF, DNSMASQ_CONF, REDSOCKS_CONF, REDSOCKS_OVERRIDE}
    if not (changed & service_files) and CGROUP_UNIT not in changed:
        return
    proc = run(["systemctl", "daemon-reload"], timeout=30)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise ApplyError(f"systemd daemon-reload failed: {detail}")
    if not (changed & service_files):
        return
    for unit in ("dnsmasq", "redsocks"):
        proc = run(["systemctl", "restart", unit], timeout=30)
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise ApplyError(f"{unit} restart failed: {detail}")


def commit(log=print) -> int:
    if os.geteuid() != 0:
        log("FAIL  apply --commit must run as root")
        return 2
    try:
        config = load()
    except (OSError, ValueError) as exc:
        log(f"FAIL  {exc}")
        return 2
    errors = config.validation_errors()
    if errors:
        for error in errors:
            log(f"FAIL  {error}")
        return 2
    try:
        rendered = build(config)
    except (OSError, ApplyError) as exc:
        log(f"FAIL  {exc}")
        return 1
    problems = preflight(rendered)
    if problems:
        for problem in problems:
            log(f"FAIL  {problem}")
        return 1
    files = _targets(rendered)
    previous_nft = NFTABLES_CONF.read_text(encoding="utf-8", errors="replace")
    changed = set()
    for path, content in files.items():
        old = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
        if old != content:
            changed.add(path)
    if not changed:
        return _report_addresses(config.settings, previous_nft, log, wrote=False)
    backup, existed = _backup(list(files))
    log(f"Backup: {backup}")
    try:
        for path, content in files.items():
            _write(path, content)
            log(f"Wrote {path}")
        check = run(["dnsmasq", "--test"], timeout=15)
        if check.returncode != 0:
            detail = (check.stderr or check.stdout).strip()
            raise ApplyError(f"dnsmasq --test failed after install: {detail}")
        check = run(["redsocks", "-t", "-c", str(REDSOCKS_CONF)], timeout=15)
        if check.returncode != 0:
            detail = (check.stderr or check.stdout).strip()
            raise ApplyError(f"redsocks -t failed after install: {detail}")
        _reload(changed)
        down = _wait_active(["dnsmasq", "redsocks"])
        if down:
            raise ApplyError("not active after apply: " + ", ".join(down))
    except Exception as exc:
        log(f"FAIL  {exc}")
        log("Restoring the previous files.")
        try:
            _restore(backup, existed)
            _reload(changed)
        except Exception as restore_error:
            log(f"FAIL  restore failed: {restore_error}")
            log(f"Backup is still at {backup}")
            return 1
        return 1
    log("Applied.")
    if changed & {DOMAINS_CONF, DNSMASQ_CONF, REDSOCKS_CONF, REDSOCKS_OVERRIDE}:
        log("systemd was reloaded. dnsmasq and redsocks were restarted.")
    log("nftables was not restarted. Each rule keeps its own sets, and v4 and v6 stay paired inside a rule.")
    log("Lookup addresses enter the sets when dnsmasq answers. Removed names can leave old addresses until the table is rebuilt.")
    return _report_addresses(config.settings, previous_nft, log, wrote=True)


def _report_addresses(settings, previous_nft: str, log, wrote: bool) -> int:
    try:
        problems = _sync_addresses(previous_nft, settings.addresses, log)
        port = settings.rules[0].local_port if settings.rules else settings.redsocks.local_port
        problems.extend(_sync_cloud(load_cloud_prefixes(), port, log))
        problems.extend(_sync_processes(settings.processes, port, log))
        problems.extend(_sync_rules(settings.rules, previous_nft, log))
    except (OSError, ValueError) as exc:
        log(f"FAIL  {exc}")
        return 1
    if problems:
        for problem in problems:
            log(f"FAIL  {problem}")
        log("The saved files are in place. The live nft set update did not finish.")
        return 1
    if not wrote:
        log("No file changes. Static addresses are in the live sets.")
    else:
        log("Static addresses are in the live sets. Addresses learned from DNS were left in place.")
    return 0


def elevate_commit() -> tuple[int, str]:
    """Run the root install. Used by the Qt UI, which has no terminal for sudo."""
    if os.geteuid() == 0:
        from io import StringIO

        buffer = StringIO()
        code = commit(log=lambda message: print(message, file=buffer))
        return code, buffer.getvalue()
    if not BIN.exists():
        return 127, f"FAIL  missing {BIN}"
    proc = run(["pkexec", str(BIN), "apply", "--commit"], timeout=300)
    output = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode == 126:
        output += "\nThe authorization dialog was dismissed."
    elif proc.returncode == 127:
        output += f"\npkexec could not run the helper. From a terminal: sudo {BIN} apply --yes"
    return proc.returncode, output
