"""Subdomain discovery (Phase 9c).

Produces *candidates* only. Nothing here widens scope: ScopeEngine is built from
the operator's config file, and a discovered name is not testable until the
operator adds it to `target.scope.allow` themselves (the CLI prints the snippet).

Sources, both optional:
  * passive — certificate-transparency names from crt.sh. Contacts crt.sh (a
    third party), never the target. It does disclose the domain you are
    researching to crt.sh, which is why the CLI announces it.
  * dns wordlist — a small built-in list of common labels resolved via the
    system resolver. Sends DNS queries about the target's names; sends no
    traffic to target web servers. Wildcard DNS is detected and the brute-force
    results discarded when every name resolves.

Both network touch points are injectable (`client`, `resolver`) so the whole
module is testable offline.
"""

from __future__ import annotations

import asyncio
import re
import secrets
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from urllib.parse import urlparse

import httpx

Resolver = Callable[[str], Awaitable[list[str]]]

MAX_PASSIVE_NAMES = 2000
CRTSH_URL = "https://crt.sh/"

COMMON_LABELS: tuple[str, ...] = (
    "www", "mail", "webmail", "smtp", "imap", "pop", "ftp", "sftp", "ns1", "ns2",
    "api", "app", "apps", "admin", "portal", "dashboard", "dev", "test", "staging",
    "stage", "qa", "uat", "beta", "demo", "old", "new", "intranet", "vpn", "remote",
    "cdn", "static", "assets", "media", "img", "blog", "shop", "store", "support",
    "help", "docs", "git", "gitlab", "jenkins", "ci", "grafana", "monitor", "status",
    "auth", "sso", "login", "accounts", "db", "backup", "files", "m", "mobile",
)

# Not a full public-suffix list — just enough to stop `--domain edu.np` style
# mistakes that would turn recon into a sweep of unrelated organisations.
_PUBLIC_SUFFIXES = frozenset(
    {
        "com", "org", "net", "edu", "gov", "io", "co", "np", "uk", "in", "us",
        "edu.np", "com.np", "org.np", "gov.np", "net.np", "co.uk", "org.uk",
        "ac.uk", "gov.uk", "com.au", "co.in", "co.jp", "com.br",
    }
)

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class SubdomainError(Exception):
    """Operator-facing problem (bad --domain, passive source failure)."""


@dataclass
class SubdomainResult:
    hostname: str
    sources: set[str] = field(default_factory=set)
    ips: list[str] = field(default_factory=list)


def _allow_hosts(allow_rules: list[str]) -> list[str]:
    hosts: list[str] = []
    for rule in allow_rules:
        if rule.startswith(("http://", "https://")):
            host = urlparse(rule).hostname or ""
        else:
            host = rule
        host = host.lower().removeprefix("*.").strip()
        if host and "*" not in host:
            hosts.append(host)
    return hosts


def derive_roots(allow_rules: list[str]) -> list[str]:
    """Default enumeration roots: exactly the hosts the operator put in scope."""
    seen: list[str] = []
    for host in _allow_hosts(allow_rules):
        if host not in seen and _is_domain_name(host):
            seen.append(host)
    return seen


def _is_domain_name(host: str) -> bool:
    labels = host.split(".")
    return len(labels) >= 2 and all(_LABEL.match(label) for label in labels) and not host[-1].isdigit()


def validate_domain(domain: str, allow_rules: list[str]) -> str:
    """Return the cleaned domain, or raise SubdomainError. A domain is acceptable
    only if it equals, is a parent of, or is a child of an in-scope host, and is
    not a bare public suffix."""
    cleaned = domain.strip().lower().removeprefix("*.").rstrip(".")
    if not _is_domain_name(cleaned):
        raise SubdomainError(f"{domain!r} is not a valid domain name.")
    if cleaned in _PUBLIC_SUFFIXES:
        raise SubdomainError(f"{cleaned!r} is a public suffix, not an organisation's domain.")
    for host in _allow_hosts(allow_rules):
        if cleaned == host or cleaned.endswith("." + host) or host.endswith("." + cleaned):
            return cleaned
    raise SubdomainError(
        f"{cleaned!r} is unrelated to every host in target.scope.allow; refusing to "
        "enumerate a domain you haven't put in scope."
    )


def clean_candidate(name: str, root: str) -> str | None:
    """Lowercase, strip wildcard prefix, validate, and require it to sit under root."""
    host = name.strip().lower().removeprefix("*.").rstrip(".")
    if not host or " " in host or not _is_domain_name(host):
        return None
    if host != root and not host.endswith("." + root):
        return None
    return host


async def default_resolver(hostname: str) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    return sorted({str(info[4][0]) for info in infos})


async def collect_crtsh(
    domain: str, client: httpx.AsyncClient, *, limit: int = MAX_PASSIVE_NAMES
) -> set[str]:
    try:
        response = await client.get(CRTSH_URL, params={"q": f"%.{domain}", "output": "json"})
        response.raise_for_status()
        rows = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise SubdomainError(f"crt.sh lookup failed: {exc}") from exc
    if not isinstance(rows, list):
        raise SubdomainError("crt.sh returned an unexpected response shape.")

    names: set[str] = set()
    for row in rows:
        value = row.get("name_value", "") if isinstance(row, dict) else ""
        for raw in str(value).splitlines():
            candidate = clean_candidate(raw, domain)
            if candidate:
                names.add(candidate)
            if len(names) >= limit:
                return names
    return names


async def _resolve_all(
    hosts: list[str], resolver: Resolver, concurrency: int
) -> dict[str, list[str]]:
    semaphore = asyncio.Semaphore(concurrency)

    async def one(host: str) -> tuple[str, list[str]]:
        async with semaphore:
            return host, await resolver(host)

    return dict(await asyncio.gather(*(one(h) for h in hosts)))


async def enumerate_subdomains(
    domain: str,
    *,
    passive: bool = True,
    brute: bool = False,
    client: httpx.AsyncClient | None = None,
    resolver: Resolver = default_resolver,
    concurrency: int = 10,
    notes: list[str] | None = None,
) -> list[SubdomainResult]:
    """Enumerate candidates under `domain`. `notes` collects human-readable caveats
    (wildcard DNS, passive failure) for the CLI to print."""
    notes = notes if notes is not None else []
    found: dict[str, SubdomainResult] = {}

    def add(host: str, source: str) -> None:
        found.setdefault(host, SubdomainResult(hostname=host)).sources.add(source)

    if passive:
        owns_client = client is None
        http = client or httpx.AsyncClient(timeout=30.0)
        try:
            for name in await collect_crtsh(domain, http):
                add(name, "crt.sh")
        except SubdomainError as exc:
            notes.append(str(exc))
        finally:
            if owns_client:
                await http.aclose()

    if brute:
        probe = f"sentinel-{secrets.token_hex(6)}.{domain}"
        wildcard = bool(await resolver(probe))
        if wildcard:
            notes.append(
                f"{domain} answers DNS for random names (wildcard DNS) — "
                "wordlist results discarded as meaningless."
            )
        else:
            guesses = [f"{label}.{domain}" for label in COMMON_LABELS]
            resolved = await _resolve_all(guesses, resolver, concurrency)
            for host, ips in resolved.items():
                if ips:
                    add(host, "dns_wordlist")

    # Resolve everything once so the operator can see which names are live.
    ips_by_host = await _resolve_all(sorted(found), resolver, concurrency)
    for host, result in found.items():
        result.ips = ips_by_host.get(host, [])
    return sorted(found.values(), key=lambda r: r.hostname)
