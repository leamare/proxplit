"""Move named processes into one cgroup. nftables redirects that cgroup."""

from __future__ import annotations

import time
from pathlib import Path

from proxyctl.model import load

CGROUP_NAME = "proxyctl"
CGROUP_DIR = Path("/sys/fs/cgroup") / CGROUP_NAME
CGROUP_LEVEL = 1
PROCESS_MARK = "# proxyctl processes"


def running_comms(proc: Path = Path("/proc")) -> list[str]:
    found: set[str] = set()
    if not proc.is_dir():
        return []
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        comm = _read_comm(entry)
        if comm:
            found.add(comm)
    return sorted(found, key=str.lower)


def matched_pids(names: set[str], proc: Path = Path("/proc")) -> list[int]:
    """Pids whose own comm, or an ancestor's comm, is one of names."""
    if not names:
        return []
    comms: dict[int, str] = {}
    parents: dict[int, int] = {}
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        comms[pid] = _read_comm(entry)
        parents[pid] = _read_ppid(entry)
    chosen: list[int] = []
    for pid in comms:
        seen: set[int] = set()
        current = pid
        while current > 1 and current not in seen:
            seen.add(current)
            if comms.get(current, "") in names:
                chosen.append(pid)
                break
            current = parents.get(current, 0)
    return chosen


def ensure_cgroup() -> None:
    CGROUP_DIR.mkdir(parents=True, exist_ok=True)


def place(pids: list[int]) -> tuple[int, list[str]]:
    """Move pids into the cgroup. A pid that cannot move is reported once by the caller."""
    ensure_cgroup()
    current = _members()
    moved = 0
    errors: list[str] = []
    handle = CGROUP_DIR / "cgroup.procs"
    for pid in pids:
        if pid in current:
            continue
        try:
            handle.write_text(f"{pid}\n", encoding="ascii")
        except OSError as exc:
            errors.append(f"{pid}: {exc.strerror or exc}")
            continue
        moved += 1
    return moved, errors


def serve(interval: float = 0.5) -> None:
    """Keep the saved names, and their children, in the cgroup until stopped."""
    ensure_cgroup()
    reported: set[int] = set()
    while True:
        names = set(load().settings.processes)
        wanted = matched_pids(names)
        _moved, errors = place(wanted)
        failed: set[int] = set()
        for item in errors:
            pid_text = item.split(":", 1)[0]
            if not pid_text.isdigit():
                print(item, flush=True)
                continue
            pid = int(pid_text)
            failed.add(pid)
            if pid not in reported:
                print(item, flush=True)
        reported = failed
        time.sleep(interval)


def _members() -> set[int]:
    text = (CGROUP_DIR / "cgroup.procs").read_text(encoding="ascii", errors="replace")
    return {int(line) for line in text.split() if line.isdigit()}


def _read_comm(entry: Path) -> str:
    try:
        return (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _read_ppid(entry: Path) -> int:
    try:
        for line in (entry / "status").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("PPid:"):
                return int(line.split()[1])
    except (OSError, IndexError, ValueError):
        return 0
    return 0
