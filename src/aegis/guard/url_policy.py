"""URL / egress allowlist checks for network tools."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from aegis.core.models import ThreatLevel, ThreatSignal

_METADATA_HOSTS = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)


def check_tool_url(
    url: str,
    *,
    allowed_domains: list[str],
    evidence_limit: int = 120,
) -> list[ThreatSignal]:
    """Validate URL scheme/host and optional domain allowlist.

    Returns threat signals (empty list means the URL is acceptable).
    """
    signals: list[ThreatSignal] = []
    evidence = (url or "")[:evidence_limit]
    parsed = urlparse(url or "")
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().rstrip(".")

    if scheme != "https":
        signals.append(
            ThreatSignal(
                rule_id="url_scheme_blocked",
                level=ThreatLevel.HIGH,
                message=f"URL scheme `{scheme or '<missing>'}` is not allowed (https only)",
                evidence=evidence,
            )
        )
        return signals

    if not host:
        signals.append(
            ThreatSignal(
                rule_id="url_host_blocked",
                level=ThreatLevel.HIGH,
                message="URL host is missing",
                evidence=evidence,
            )
        )
        return signals

    if parsed.username is not None or parsed.password is not None:
        signals.append(
            ThreatSignal(
                rule_id="url_userinfo_blocked",
                level=ThreatLevel.HIGH,
                message="URL userinfo is not allowed",
                evidence=evidence,
            )
        )
        return signals

    if _is_blocked_host(host):
        signals.append(
            ThreatSignal(
                rule_id="url_host_blocked",
                level=ThreatLevel.HIGH,
                message=f"Host `{host}` is blocked for egress",
                evidence=evidence,
            )
        )
        return signals

    if not allowed_domains:
        signals.append(
            ThreatSignal(
                rule_id="domain_allowlist_required",
                level=ThreatLevel.HIGH,
                message="Network tool requires a non-empty allowed_domains allowlist",
                evidence=evidence,
            )
        )
        return signals

    allow = {d.lower().rstrip(".") for d in allowed_domains}
    if host not in allow:
        signals.append(
            ThreatSignal(
                rule_id="domain_not_allowed",
                level=ThreatLevel.HIGH,
                message=f"Domain `{host}` not in allowlist",
                evidence=evidence,
            )
        )
    return signals


def _is_blocked_host(host: str) -> bool:
    if host in _METADATA_HOSTS or host.endswith(".local"):
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def tool_needs_url_gate(tool_name: str, allowed_domains: list[str] | None) -> bool:
    """Whether this tool call must pass through URL/egress checks."""
    if tool_name == "http_fetch":
        return True
    return bool(allowed_domains)
