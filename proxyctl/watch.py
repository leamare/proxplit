"""Attach to processes by name and list the TCP sockets they still hold."""

from __future__ import annotations

import os
import socket
import struct
import time
from dataclasses import dataclass
from pathlib import Path

_TCP_STATE = {
    "01": "ESTAB",
    "02": "SYN-SENT",
    "03": "SYN-RECV",
    "04": "FIN-WAIT1",
    "05": "FIN-WAIT2",
    "06": "TIME-WAIT",
    "07": "CLOSE",
    "08": "CLOSE-WAIT",
    "09": "LAST-ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}


@dataclass(frozen=True)
class Proc:
    pid: int
    comm: str


@dataclass(frozen=True)
class Flow:
    pid: int
    comm: str
    state: str
    local: str
    remote_ip: str
    remote_port: int

    @property
    def key(self) -> tuple:
        return (self.pid, self.remote_ip, self.remote_port, self.state)


def _matches(comm: str, argv: list[str], needle: str) -> bool:
    comm_name = comm.lower()
    if comm_name == needle or comm_name.startswith(needle + ".") or comm_name.startswith(needle + "-"):
        return True
    joined = " ".join(argv).lower()
    if ("proxyctl" in joined or "proxplit" in joined) and f"watch {needle}" in joined:
        return False
    for arg in argv:
        parts = [part.lower() for part in arg.split("/") if part]
        if needle in parts:
            return True
        base = parts[-1] if parts else ""
        if base == needle or base.startswith(needle + ".") or base.startswith(needle + "-"):
            return True
    return False


def matching_procs(name: str) -> list[Proc]:
    needle = name.strip().lower()
    if not needle:
        return []
    found: list[Proc] = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        pid = int(proc.name)
        if pid == os.getpid():
            continue
        try:
            comm = (proc / "comm").read_text(encoding="utf-8", errors="replace").strip()
            argv = [
                part.decode("utf-8", "replace")
                for part in (proc / "cmdline").read_bytes().split(b"\x00")
                if part
            ]
        except OSError:
            continue
        if _matches(comm, argv, needle):
            found.append(Proc(pid, comm or str(pid)))
    found.sort(key=lambda item: item.pid)
    return found


def _ipv4(hexip: str) -> str:
    return socket.inet_ntoa(struct.pack("<L", int(hexip, 16)))


def _ipv6(hexip: str) -> str:
    words = [int(hexip[index : index + 8], 16) for index in range(0, 32, 8)]
    raw = b"".join(struct.pack("<L", word) for word in words)
    return socket.inet_ntop(socket.AF_INET6, raw)


def _tcp_table(path: str, family: int) -> dict[str, tuple[str, str, str, int]]:
    table: dict[str, tuple[str, str, str, int]] = {}
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()[1:]
    except OSError:
        return table
    parse = _ipv4 if family == 4 else _ipv6
    for line in lines:
        parts = line.split()
        if len(parts) < 10:
            continue
        local_hex, remote_hex, state, inode = parts[1], parts[2], parts[3], parts[9]
        if state == "0A":
            continue
        try:
            local_ip, local_port = local_hex.split(":")
            remote_ip, remote_port = remote_hex.split(":")
            local = f"{parse(local_ip)}:{int(local_port, 16)}"
            remote = parse(remote_ip)
            port = int(remote_port, 16)
        except (ValueError, OSError):
            continue
        if port == 0 or remote in {"0.0.0.0", "::"}:
            continue
        table[inode] = (_TCP_STATE.get(state, state), local, remote, port)
    return table


def connections(procs: list[Proc]) -> list[Flow]:
    tcp = _tcp_table("/proc/net/tcp", 4)
    tcp.update(_tcp_table("/proc/net/tcp6", 6))
    flows: list[Flow] = []
    seen: set[tuple] = set()
    for proc in procs:
        fd_dir = Path(f"/proc/{proc.pid}/fd")
        try:
            links = list(fd_dir.iterdir())
        except OSError:
            continue
        for link in links:
            try:
                target = os.readlink(link)
            except OSError:
                continue
            if not target.startswith("socket:[") or not target.endswith("]"):
                continue
            inode = target[8:-1]
            row = tcp.get(inode)
            if row is None:
                continue
            state, local, remote, port = row
            flow = Flow(proc.pid, proc.comm, state, local, remote, port)
            if flow.key in seen:
                continue
            seen.add(flow.key)
            flows.append(flow)
    flows.sort(key=lambda item: (item.comm, item.pid, item.remote_ip, item.remote_port))
    return flows


def reverse_name(ip: str) -> str:
    try:
        socket.setdefaulttimeout(0.4)
        name, _aliases, _ips = socket.gethostbyaddr(ip)
    except OSError:
        return ""
    if name == ip:
        return ""
    return name


def format_flow(flow: Flow, name: str = "") -> str:
    peer = f"{flow.remote_ip}:{flow.remote_port}"
    looked = name or reverse_name(flow.remote_ip)
    if looked:
        peer = f"{peer} {looked}"
    return f"{flow.comm:<16} {flow.pid:<8} {flow.state:<10} {flow.local} -> {peer}"


def watch(name: str, out=print, interval: float = 1.0, once: bool = False) -> int:
    procs = matching_procs(name)
    if not procs:
        out(f"No process matches {name}.")
        return 1
    out(f"{name}: {len(procs)} processes. Closed connections are already gone.")
    current = connections(procs)
    if not current:
        out("No TCP sockets are attached.")
    for flow in current:
        out(format_flow(flow))
    if once:
        return 0
    seen = {flow.key for flow in current}
    out("Attached. Further lines are connections opened after this.")
    try:
        while True:
            time.sleep(interval)
            procs = matching_procs(name)
            for flow in connections(procs):
                if flow.key in seen:
                    continue
                seen.add(flow.key)
                out(format_flow(flow))
    except KeyboardInterrupt:
        return 0
