"""Small helpers shared by the CLI, TUI, and Qt UI."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Sequence

NO_PROXY_ENV_KEYS = (
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
)


def run(
    args: Sequence[str],
    timeout: float = 10,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(args),
        text=True,
        capture_output=True,
        timeout=timeout,
        env=env,
        check=False,
    )


def proxy_free_env() -> dict[str, str]:
    env = os.environ.copy()
    for key in NO_PROXY_ENV_KEYS:
        env.pop(key, None)
    return env


def missing_tools(names: Sequence[str]) -> list[str]:
    return [name for name in names if shutil.which(name) is None]
