from __future__ import annotations

from dataclasses import replace
from importlib import import_module

import pytest

from vpnprobe.config import Settings


@pytest.fixture
def settings() -> Settings:
    return replace(
        Settings(),
        tunnel_settle_delay=0.001,
        connectivity_check_timeout=0.01,
        connectivity_retry_interval=0.001,
        key_check_timeout=1.0,
        process_stop_timeout=0.01,
        subscription_check_timeout=1.0,
    )


@pytest.fixture(autouse=True)
def _tools_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Let probe preconditions pass without xray-knife, hysteria, xray, or TDLib installed."""
    monkeypatch.setattr("vpnprobe.vpn_ping_cli.find_executable", lambda path: f"/usr/bin/{path}")
    monkeypatch.setattr(
        import_module("vpnprobe.ping"), "find_tdjson_library", lambda configured: "libtdjson.so"
    )

    async def upstream_ready(_via: str) -> None:
        return None

    for module in ("vpnprobe.ping", "vpnprobe.genconf"):
        monkeypatch.setattr(import_module(module), "require_upstream", upstream_ready)
