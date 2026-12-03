from __future__ import annotations

import sys
from importlib import import_module

import pytest

from vpnprobe import __version__, cli
from vpnprobe.errors import ConfigurationError
from vpnprobe.ping import PingOptions, ping

PROXY = "tg://proxy?server=proxy.example&port=443&secret=00112233445566778899aabbccddeeff"
VLESS = "vless://id@example.com:443?security=reality"
ping_module = import_module("vpnprobe.ping")


@pytest.mark.asyncio
async def test_ping_dispatches_direct(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, float | None, bool]] = []

    async def direct(
        url: str,
        _settings: object,
        timeout_seconds: float | None,
        *,
        speedtest: bool,
        via: str | None,
    ) -> int:
        assert via is None
        calls.append((url, timeout_seconds, speedtest))
        return 7

    monkeypatch.setattr(ping_module, "run_vpn_ping", direct)
    assert await ping(VLESS, PingOptions(timeout=2.5, speedtest=True)) == 7
    assert calls == [(VLESS, 2.5, True)]
    with pytest.raises(ConfigurationError, match="--dc"):
        await ping(VLESS, PingOptions(dc="1"))


@pytest.mark.asyncio
async def test_ping_dispatches_mtproto(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, float, str]] = []

    async def proxy(url: str, _settings: object, timeout_seconds: float, dc: str) -> int:
        calls.append((url, timeout_seconds, dc))
        return 0

    monkeypatch.setattr(ping_module, "run_proxy_ping", proxy)
    assert await ping(PROXY, PingOptions(timeout=3, dc="2")) == 0
    assert calls == [(PROXY, 3, "2")]
    with pytest.raises(ConfigurationError, match="speedtest"):
        await ping(PROXY, PingOptions(speedtest=True))
    with pytest.raises(ConfigurationError, match="positive"):
        await ping(PROXY, PingOptions(timeout=0))


def test_cli_success(monkeypatch: pytest.MonkeyPatch) -> None:
    async def success(_url: str, _options: object) -> int:
        return 0

    monkeypatch.setattr(cli, "ping", success)
    monkeypatch.setattr(sys, "argv", ["vpnprobe", "ping", VLESS, "--timeout", "1"])
    with pytest.raises(SystemExit) as result:
        cli.main()
    assert result.value.code == 0


def test_cli_help_shows_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["-h"])
    assert f"vpnprobe {__version__}" in capsys.readouterr().out


def test_cli_concise_error(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    async def failure(_url: str, _options: object) -> int:
        raise ConfigurationError("bad input")

    monkeypatch.setattr(cli, "ping", failure)
    monkeypatch.setattr(sys, "argv", ["vpnprobe", "ping", VLESS])
    with pytest.raises(SystemExit) as result:
        cli.main()
    assert result.value.code == 2
    assert capsys.readouterr().err == "ERROR_COMMAND bad input\n"


def test_cli_dependency_check(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "check_dependencies", lambda **_options: ())
    monkeypatch.setattr(cli, "print_dependency_check", lambda _results: 7)
    monkeypatch.setattr(sys, "argv", ["vpnprobe", "check"])
    with pytest.raises(SystemExit) as result:
        cli.main()
    assert result.value.code == 7


@pytest.mark.parametrize("command", ("subscription", "sub"))
def test_cli_prints_subscription_entries(
    command: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    async def fetch(_url: str, _settings: object) -> list[str]:
        return [
            "vless://id@example.com:443",
            "ss://encoded@example.net:8443",
        ]

    monkeypatch.setattr(cli, "fetch_subscription", fetch)
    monkeypatch.setattr(sys, "argv", ["vpnprobe", command, "https://example.com/sub"])
    with pytest.raises(SystemExit) as result:
        cli.main()
    assert result.value.code == 0
    assert capsys.readouterr().out == (
        "vless://id@example.com:443\nss://encoded@example.net:8443\n"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("foo://x", "Unsupported URL scheme: foo"),
        ("example.com", "Unsupported URL scheme: <missing>"),
        ("vless://id@:443", "server host and port"),
        ("vless://id@[::1:443", "Invalid URL"),
        ("ss://not-base64!", "legacy SS"),
        ("hysteria2://example.com:443", "authentication password"),
        ("trojan://", "authority"),
        ("tg://proxy?server=x&port=443", "server, port, and secret"),
    ],
)
async def test_ping_rejects_bad_urls(
    monkeypatch: pytest.MonkeyPatch,
    url: str,
    message: str,
) -> None:
    async def unexpected(*_args: object, **_kwargs: object) -> int:
        raise AssertionError("probe must not start")

    monkeypatch.setattr(ping_module, "run_vpn_ping", unexpected)
    monkeypatch.setattr(ping_module, "run_proxy_ping", unexpected)
    with pytest.raises(ConfigurationError, match=message):
        await ping(url)


@pytest.mark.asyncio
async def test_ping_passes_xray_only_schemes(monkeypatch: pytest.MonkeyPatch) -> None:
    async def direct(
        _url: str,
        _settings: object,
        _timeout: float | None,
        *,
        speedtest: bool,
        via: str | None,
    ) -> int:
        return 0

    monkeypatch.setattr(ping_module, "run_vpn_ping", direct)
    assert await ping("vmess://eyJhZGQiOiJ4In0=") == 0
    assert await ping("trojan://pass@example.com:443") == 0
    assert await ping("hysteria2://pass@example.com:443") == 0


@pytest.mark.asyncio
async def test_ping_via(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[object] = []

    async def run(url: str, _settings: object, _timeout: object, **options: object) -> int:
        seen.append(options["via"])
        return 0

    monkeypatch.setattr(ping_module, "run_vpn_ping", run)
    assert await ping(VLESS, PingOptions(via="socks5://127.0.0.1:40000")) == 0
    assert seen == ["socks5://127.0.0.1:40000"]
    with pytest.raises(ConfigurationError, match="--via must be"):
        await ping(VLESS, PingOptions(via="http://127.0.0.1:8080"))
    with pytest.raises(ConfigurationError, match="only for direct VPN URLs"):
        await ping(PROXY, PingOptions(via="socks5://127.0.0.1:40000"))


@pytest.mark.asyncio
async def test_ping_missing_dependencies_are_local_problems(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("vpnprobe.vpn_ping_cli.find_executable", lambda _path: None)
    with pytest.raises(ConfigurationError, match="xray-knife executable not found"):
        await ping(VLESS)

    def no_tdlib(_configured: str) -> str:
        raise ConfigurationError("TDLib JSON library was not found")

    monkeypatch.setattr(ping_module, "find_tdjson_library", no_tdlib)
    with pytest.raises(ConfigurationError, match="TDLib"):
        await ping(PROXY)
