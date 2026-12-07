"""Suggest domains for a service. Results are candidates, never an authoritative list."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import quote

from proxyctl.validate import normalize_domain, valid_domain

SOURCE_ORDER = {"catalog": 0, "certificate": 1, "transparency": 2}

CATALOG: dict[str, dict[str, object]] = {
    "cursor": {
        "note": "Names already used for Cursor. A listed parent covers its subdomains. This is not a full map of Cursor.",
        "domains": [
            "cursor.com",
            "cursor.sh",
            "cursorapi.com",
            "cursor-cdn.com",
            "download.todesktop.com",
            "cursor.blob.core.windows.net",
        ],
    },
    "claude": {
        "note": "Names already used for Claude and the desktop app's downloads. This is not a full map of Anthropic.",
        "domains": [
            "anthropic.com",
            "claude.ai",
            "claude.com",
            "claudeusercontent.com",
            "storage.googleapis.com",
            "raw.githubusercontent.com",
        ],
    },
    "telegram": {
        "note": "Only the Bot API host. Telegram clients use more names than this, and guessing them is unreliable.",
        "domains": ["api.telegram.org"],
    },
    "torrentio": {
        "note": "Torrentio and Stremio hosts from the current setup.",
        "domains": [
            "torrentio.st",
            "torrentio.strem.fun",
            "api.strem.io",
            "images.metahub.space",
        ],
    },
    "google": {
        "note": "Drive, Photos, and the API or content hosts already proxied. This does not try to cover all of Google.",
        "domains": [
            "drive.google.com",
            "photos.google.com",
            "googleusercontent.com",
            "googleapis.com",
        ],
    },
    "spectral": {
        "note": "The Spectral host in the current setup. There is no reliable public list of the rest.",
        "domains": ["mireska.node.spectral.gg"],
    },
}

ALIASES = {
    "anthropic": "claude",
    "stremio": "torrentio",
    "drive": "google",
    "photos": "google",
    "google drive": "google",
    "google photos": "google",
}


@dataclass(frozen=True)
class Suggestion:
    domain: str
    source: str
    detail: str


@dataclass
class DiscoverResult:
    notes: list[str]
    suggestions: list[Suggestion]


def apex_guess(domain: str) -> str:
    labels = domain.strip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    return ".".join(labels[-2:])


def _clean_name(value: str) -> str | None:
    text = value.strip().lower().rstrip(".")
    if text.startswith("*."):
        text = text[2:]
    if "*" in text or not text:
        return None
    try:
        text = normalize_domain(text)
    except ValueError:
        return None
    if not valid_domain(text):
        return None
    return text


def parse_certificate(text: str) -> list[str]:
    names: list[str] = []
    for match in re.findall(r"DNS:([^,\s]+)", text):
        cleaned = _clean_name(match)
        if cleaned:
            names.append(cleaned)
    for match in re.findall(r"\bCN\s*=\s*([^,\n/]+)", text):
        cleaned = _clean_name(match)
        if cleaned:
            names.append(cleaned)
    return _unique(names)


def parse_crtsh(raw: bytes, apex: str) -> list[str]:
    try:
        payload = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return []
    if not isinstance(payload, list):
        return []
    apex = apex.lower().rstrip(".")
    names: list[str] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        value = item.get("name_value", "")
        if not isinstance(value, str):
            continue
        for part in value.replace(",", "\n").split():
            cleaned = _clean_name(part)
            if cleaned is None:
                continue
            if cleaned != apex and not cleaned.endswith("." + apex):
                continue
            if cleaned.count(".") > 5 or len(cleaned) > 80:
                continue
            names.append(cleaned)
    unique = _unique(names)
    unique.sort(key=lambda name: (name.count("."), name))
    return unique[:80]


def _unique(names: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for name in names:
        if name not in seen:
            seen.add(name)
            ordered.append(name)
    return ordered


def _domain_query(query: str, domain: str) -> bool:
    if query == domain or query.endswith("." + domain) or domain.endswith("." + query):
        return True
    return len(query) >= 4 and query in domain.split(".")


def catalog_hits(query: str) -> list[Suggestion]:
    key = query.strip().lower().rstrip(".")
    key = ALIASES.get(key, key)
    suggestions: list[Suggestion] = []
    seen: set[str] = set()
    for name, entry in CATALOG.items():
        domains = entry["domains"]
        assert isinstance(domains, list)
        note = str(entry["note"])
        matched = name == key or (len(key) >= 4 and (key.startswith(name) or name.startswith(key)))
        if not matched:
            matched = any(_domain_query(key, domain) for domain in domains)
        if not matched:
            continue
        for domain in domains:
            if domain in seen:
                continue
            seen.add(domain)
            suggestions.append(Suggestion(domain, "catalog", note))
    return suggestions


def certificate_names(host: str, timeout: float) -> tuple[list[str], str | None]:
    if shutil.which("openssl") is None:
        return [], "openssl is not installed"
    try:
        client = subprocess.run(
            [
                "openssl",
                "s_client",
                "-connect",
                f"{host}:443",
                "-servername",
                host,
            ],
            input=b"",
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        cert = subprocess.run(
            ["openssl", "x509", "-noout", "-ext", "subjectAltName", "-subject"],
            input=client.stdout,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], str(exc)
    if cert.returncode != 0 and not cert.stdout:
        detail = (cert.stderr or client.stderr or b"").decode("utf-8", errors="replace").strip()
        return [], detail or "could not read the certificate"
    text = cert.stdout.decode("utf-8", errors="replace")
    return parse_certificate(text), None


def transparency_names(apex: str, timeout: float) -> tuple[list[str], str | None]:
    url = "https://crt.sh/?q=%25." + quote(apex) + "&output=json"
    request = urllib.request.Request(url, headers={"User-Agent": "proxyctl/0.1"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(2_000_000)
    except (OSError, urllib.error.URLError, TimeoutError) as exc:
        return [], str(exc)
    names = parse_crtsh(raw, apex)
    if not names:
        return [], "certificate transparency returned nothing usable"
    return names, None


def discover(
    query: str,
    *,
    certificate: bool = True,
    transparency: bool = False,
    timeout: float = 12,
) -> DiscoverResult:
    text = query.strip()
    notes = [
        "These are candidates. Nothing is added until you accept it.",
        "A parent name already covers its subdomains, so extra children are usually noise.",
        "Certificate names are only what that one host presented.",
        "Certificate Transparency includes old and unrelated names.",
    ]
    if not text:
        return DiscoverResult(["Enter a service name or a domain."], [])
    suggestions = catalog_hits(text)
    host = text.lower().rstrip(".")
    if "." in host and valid_domain(host) and certificate:
        names, error = certificate_names(host, timeout)
        if error:
            notes.append(f"Certificate lookup: {error}")
        for name in names:
            detail = f"name on the certificate presented by {host}"
            if name != host:
                detail += "; confirm it belongs to this service before adding it"
            suggestions.append(Suggestion(name, "certificate", detail))
    if "." in host and valid_domain(host) and transparency:
        apex = apex_guess(host)
        notes.append(f"Certificate Transparency query was %.{apex}.")
        names, error = transparency_names(apex, timeout)
        if error:
            notes.append(f"Certificate Transparency: {error}")
        for name in names:
            suggestions.append(
                Suggestion(
                    name,
                    "transparency",
                    f"seen under {apex} in Certificate Transparency; often stale",
                )
            )
    if not suggestions and "." not in host:
        notes.append("No local catalog entry. Pass a domain to read its certificate, or enable Certificate Transparency.")
    merged: dict[str, Suggestion] = {}
    for item in suggestions:
        current = merged.get(item.domain)
        if current is None or SOURCE_ORDER[item.source] < SOURCE_ORDER[current.source]:
            merged[item.domain] = item
    ordered = sorted(merged.values(), key=lambda item: (SOURCE_ORDER[item.source], item.domain.count("."), item.domain))
    return DiscoverResult(notes, ordered)
