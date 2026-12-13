"""HTTP sidecar and OWASP ACS Guardian (optional ``server`` extra)."""

from __future__ import annotations

from typing import Any

__all__ = [
    "HmacConfig",
    "create_app",
    "require_server_deps",
    "run_server",
]


def require_server_deps() -> None:
    from aegis.server.app import require_server_deps as _require

    _require()


def create_app(*args: Any, **kwargs: Any) -> Any:
    require_server_deps()
    from aegis.server.app import create_app as _create_app

    return _create_app(*args, **kwargs)


def run_server(*args: Any, **kwargs: Any) -> None:
    require_server_deps()
    from aegis.server.app import run_server as _run_server

    _run_server(*args, **kwargs)


def __getattr__(name: str) -> Any:
    if name == "HmacConfig":
        from aegis.server.auth import HmacConfig

        return HmacConfig
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
