from __future__ import annotations

import asyncio
from importlib import import_module

import pytest
from mtproxy_bridge import CheckResult

from vpnprobe.errors import ConfigurationError
from vpnprobe.identity import is_telegram_proxy, is_telegram_web_proxy
from vpnprobe.ping import PingOptions, ping

WEB_PROXY = "tg://webproxy?server=relay.example&secret=dd00112233445566778899aabbccddeeff"
webproxy_module = import_module("vpnprobe.webproxy")
ping_module = import_module("vpnprobe.ping")


def _result(dc_id: int, *, ok: bool, rtt_ms: float | None = None) -> CheckResult:
    return CheckResult(
        ok=ok,
        mode="web",
        stage="ping" if ok else "session",
        error=None if ok else "web session: refused",
        mtproto_error=None,
        rtt_ms=rtt_ms,
        total_ms=900.0,
        dc_id=dc_id,
        transport="padded intermediate",
        stages=(),
    )


def test_web_proxy_shape() -> None:
    assert is_telegram_web_proxy(WEB_PROXY)
    assert is_telegram_web_proxy("https://t.me/webproxy?server=relay.example&secret=00")
    assert not is_telegram_web_proxy("tg://proxy?server=x&port=443&secret=00")
    assert not is_telegram_web_proxy("https://t.me/proxy?server=x&port=443&secret=00")
    assert not is_telegram_web_proxy("https://example.com/webproxy")
    assert not is_telegram_proxy(WEB_PROXY)


@pytest.mark.asyncio
async def test_web_proxy_partial_success(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    calls: list[tuple[str, float, int]] = []

    async def check(link: str, *, timeout: float, dc_id: int) -> CheckResult:  # noqa: ASYNC109
        calls.append((link, timeout, dc_id))
        return _result(dc_id, ok=dc_id != 3, rtt_ms=100.0 + dc_id)

    monkeypatch.setattr(webproxy_module, "check_link", check)
    assert await webproxy_module.run_web_proxy_ping(WEB_PROXY, 4.0, "ALL") == 0
    assert calls == [(WEB_PROXY, 4.0, dc_id) for dc_id in (1, 2, 3, 4, 5)]
    assert capsys.readouterr().out == "OK 101.0 ms dc_ok=1,2,4,5 dc_failed=3\n"


@pytest.mark.asyncio
async def test_web_proxy_failure(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    async def check(_link: str, *, timeout: float, dc_id: int) -> CheckResult:  # noqa: ASYNC109
        return _result(dc_id, ok=False)

    monkeypatch.setattr(webproxy_module, "check_link", check)
    assert await webproxy_module.run_web_proxy_ping(WEB_PROXY, 4.0, "2") == 1
    err = capsys.readouterr().err
    assert err.startswith("ERR ") and err.endswith(" ms web session: refused\n")


@pytest.mark.asyncio
async def test_web_proxy_hang(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    async def check(_link: str, *, timeout: float, dc_id: int) -> CheckResult:  # noqa: ASYNC109
        await asyncio.sleep(60)
        raise AssertionError("unreachable")

    monkeypatch.setattr(webproxy_module, "_CLEANUP_GRACE_SECONDS", 0.0)
    assert await webproxy_module.run_web_proxy_ping(WEB_PROXY, 0.05, "1") == 1
    assert "did not stop" in capsys.readouterr().err


@pytest.mark.asyncio
async def test_ping_dispatches_web_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, float, str]] = []

    async def web(url: str, timeout_seconds: float, dc: str) -> int:
        calls.append((url, timeout_seconds, dc))
        return 0

    monkeypatch.setattr(ping_module, "run_web_proxy_ping", web)
    assert await ping(WEB_PROXY, PingOptions(timeout=3, dc="4")) == 0
    assert await ping(WEB_PROXY) == 0
    assert calls == [(WEB_PROXY, 3, "4"), (WEB_PROXY, 15.0, "ALL")]


@pytest.mark.asyncio
async def test_web_proxy_invalid_link() -> None:
    with pytest.raises(ConfigurationError, match="secret is missing"):
        await webproxy_module.run_web_proxy_ping("tg://webproxy?server=relay.example", 1.0, "1")
