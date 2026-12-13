"""HMAC-SHA256 request verification and response signing for the HTTP sidecar."""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from collections.abc import Mapping
from dataclasses import dataclass


class AuthError(Exception):
    """Raised when HMAC authentication fails."""


@dataclass(frozen=True)
class HmacConfig:
    secret: str
    key_id: str
    replay_window_seconds: int = 300

    @property
    def enabled(self) -> bool:
        return bool(self.secret)

    @classmethod
    def from_env(cls, *, replay_window_seconds: int = 300) -> HmacConfig | None:
        secret = os.environ.get("ACS_HMAC_SECRET") or os.environ.get("AEGIS_HMAC_SECRET")
        if not secret:
            return None
        key_id = (
            os.environ.get("ACS_HMAC_KEY_ID")
            or os.environ.get("AEGIS_HMAC_KEY_ID")
            or "default"
        )
        return cls(secret=secret, key_id=key_id, replay_window_seconds=replay_window_seconds)


def canonical_payload(timestamp: str, method: str, path: str, body: bytes) -> bytes:
    return f"{timestamp}.{method.upper()}.{path}.".encode() + body


def sign_request(
    secret: str,
    *,
    timestamp: str,
    method: str,
    path: str,
    body: bytes,
) -> str:
    digest = hmac.new(
        secret.encode("utf-8"),
        canonical_payload(timestamp, method, path, body),
        hashlib.sha256,
    )
    return digest.hexdigest()


def _header(headers: Mapping[str, str], *names: str) -> str | None:
    lower = {k.lower(): v for k, v in headers.items()}
    for name in names:
        value = lower.get(name.lower())
        if value is not None and value != "":
            return value
    return None


def verify_request(
    config: HmacConfig,
    *,
    method: str,
    path: str,
    body: bytes,
    headers: Mapping[str, str],
    now: float | None = None,
) -> None:
    """Verify inbound HMAC headers (Aegis or ACS naming). Fail closed on mismatch."""
    key_id = _header(headers, "X-Aegis-Key-Id", "X-ACS-Key-Id")
    signature = _header(headers, "X-Aegis-Signature", "X-ACS-Signature")
    timestamp = _header(headers, "X-Aegis-Timestamp", "X-ACS-Timestamp")

    if not signature or not timestamp:
        raise AuthError("missing HMAC signature or timestamp headers")
    if key_id is not None and key_id != config.key_id:
        raise AuthError("HMAC key id mismatch")

    try:
        ts = int(timestamp)
    except ValueError as exc:
        raise AuthError("invalid HMAC timestamp") from exc

    current = time.time() if now is None else now
    if abs(current - ts) > config.replay_window_seconds:
        raise AuthError("HMAC timestamp outside replay window")

    expected = sign_request(
        config.secret,
        timestamp=timestamp,
        method=method,
        path=path,
        body=body,
    )
    if not hmac.compare_digest(expected, signature):
        raise AuthError("HMAC signature mismatch")


def signed_headers(
    config: HmacConfig,
    *,
    method: str,
    path: str,
    body: bytes,
    timestamp: str | None = None,
) -> dict[str, str]:
    ts = timestamp if timestamp is not None else str(int(time.time()))
    signature = sign_request(
        config.secret,
        timestamp=ts,
        method=method,
        path=path,
        body=body,
    )
    return {
        "X-Aegis-Key-Id": config.key_id,
        "X-ACS-Key-Id": config.key_id,
        "X-Aegis-Timestamp": ts,
        "X-ACS-Timestamp": ts,
        "X-Aegis-Signature": signature,
        "X-ACS-Signature": signature,
    }
