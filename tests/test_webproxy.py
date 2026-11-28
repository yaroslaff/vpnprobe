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


def test_web_proxy_canonical_identity() -> None:
    from vpnprobe.identity import identify, telegram_web_proxy

    first = identify("tg://webproxy?server=Relay.Example&secret=DD00112233445566778899AABBCCDDEEFF")
    second = identify(
        "https://t.me/webproxy?secret=dd00112233445566778899aabbccddeeff"
        "&server=relay.example&port=443"
    )
    assert (
        first.canonical
        == second.canonical
        == ("https://t.me/webproxy?server=relay.example&secret=dd00112233445566778899aabbccddeeff")
    )
    proxy = telegram_web_proxy(WEB_PROXY)
    assert proxy.server == "relay.example"
    assert proxy.secret == "dd00112233445566778899aabbccddeeff"


def test_web_proxy_canonical_identity_with_path() -> None:
    import base64

    from vpnprobe.identity import telegram_web_proxy

    secret = base64.urlsafe_b64encode(b"\x70" + bytes(range(16))).rstrip(b"=").decode()
    proxy = telegram_web_proxy(f"tg://webproxy?server=Relay.Example/Base/Path&secret={secret}")
    assert proxy.server == "relay.example/Base/Path"
    assert proxy.canonical_url == (
        f"https://t.me/webproxy?server=relay.example/Base/Path&secret={secret}"
    )


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("tg://proxy?server=x&port=443&secret=00", "WEB proxy link is required"),
        (WEB_PROXY + "&name=x", "unsupported parameters"),
        (WEB_PROXY + "&server=other.example", "server is repeated"),
        ("tg://webproxy?server=relay.example&secret=00", "Unrecognized WEB secret"),
        (WEB_PROXY + "&port=8443", "port 443"),
    ],
)
def test_web_proxy_invalid_identity(url: str, message: str) -> None:
    from vpnprobe.identity import telegram_web_proxy

    with pytest.raises(ConfigurationError, match=message):
        telegram_web_proxy(url)


@pytest.mark.asyncio
async def test_ping_telegram_web_proxy_result(monkeypatch: pytest.MonkeyPatch) -> None:
    async def check(_link: str, *, timeout: float, dc_id: int) -> CheckResult:  # noqa: ASYNC109
        return _result(dc_id, ok=dc_id == 2, rtt_ms=250.0)

    monkeypatch.setattr(webproxy_module, "check_link", check)
    result = await webproxy_module.ping_telegram_web_proxy(WEB_PROXY, 4.0, "ALL")
    assert result.successful_dc_ids == (2,)
    assert result.failed_dc_ids == (1, 3, 4, 5)
    assert result.fastest_seconds == 0.25
    assert result.tests[0].error == "web session: refused"


@pytest.mark.asyncio
async def test_ping_telegram_web_proxy_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    from vpnprobe.errors import ProxyCheckError

    async def check(_link: str, *, timeout: float, dc_id: int) -> CheckResult:  # noqa: ASYNC109
        return _result(dc_id, ok=False)

    monkeypatch.setattr(webproxy_module, "check_link", check)
    with pytest.raises(ProxyCheckError, match="web session: refused"):
        await webproxy_module.ping_telegram_web_proxy(WEB_PROXY, 4.0, "1")


@pytest.mark.asyncio
async def test_tdlib_dispatches_web_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    from vpnprobe.config import Settings
    from vpnprobe.models import Outcome, ProxyDcTest, ProxyTestResult

    tdlib_module = import_module("vpnprobe.tdlib")
    calls: list[tuple[str, float, str]] = []

    async def web(url: str, timeout_seconds: float, dc: str) -> ProxyTestResult:
        calls.append((url, timeout_seconds, dc))
        return ProxyTestResult((ProxyDcTest(2, 0.1), ProxyDcTest(4, None, "x")))

    events: list[tuple[str, str]] = []

    class Sink:
        def event(self, code: str, detail: str) -> None:
            events.append((code, detail))

    monkeypatch.setattr(tdlib_module, "ping_telegram_web_proxy", web)
    settings = Settings(telegram_proxy_check_timeout=7.0, telegram_proxy_dc="2")
    result = await tdlib_module.verify_telegram_proxy(WEB_PROXY, settings, Sink())
    assert result.outcome is Outcome.SUCCESS
    assert result.latency_ms == 100.0
    assert result.detail == "WEB proxy verification succeeded for DC 2"
    assert calls == [(WEB_PROXY, 7.0, "2")]
    assert events[0][1].endswith("type=webproxy")
    assert "dc_failed=4" in events[1][1]


@pytest.mark.asyncio
async def test_tdlib_web_proxy_verification_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    from vpnprobe.config import Settings
    from vpnprobe.errors import ProxyCheckError
    from vpnprobe.models import Outcome, ProxyTestResult

    tdlib_module = import_module("vpnprobe.tdlib")

    async def web(_url: str, _timeout: float, _dc: str) -> ProxyTestResult:
        raise ProxyCheckError("relay refused")

    class Sink:
        def event(self, code: str, detail: str) -> None:
            pass

    monkeypatch.setattr(tdlib_module, "ping_telegram_web_proxy", web)
    result = await tdlib_module.verify_telegram_proxy(WEB_PROXY, Settings(), Sink())
    assert result.outcome is Outcome.FAILED
    assert result.detail == "relay refused"


def test_proxy_result_without_success() -> None:
    from vpnprobe.errors import ProxyCheckError
    from vpnprobe.models import ProxyDcTest, ProxyTestResult

    with pytest.raises(ProxyCheckError, match="no successful DC"):
        _ = ProxyTestResult((ProxyDcTest(1, None, "x"),)).fastest_seconds
