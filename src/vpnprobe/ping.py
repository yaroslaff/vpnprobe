"""Public quick-ping dispatcher shared by the CLI and Python callers."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from vpnprobe.config import Settings, parse_telegram_proxy_dc
from vpnprobe.errors import ConfigurationError
from vpnprobe.identity import (
    is_telegram_proxy,
    is_telegram_web_proxy,
    server_endpoint,
    telegram_proxy,
)
from vpnprobe.proxy_ping_cli import run_proxy_ping
from vpnprobe.vpn_ping_cli import run_vpn_ping
from vpnprobe.webproxy import run_web_proxy_ping
from vpnprobe.xray import validate_hysteria_url

# Schemes passed to xray-knife as is; their payloads are validated by xray-knife itself.
_XRAY_ONLY_SCHEMES = frozenset({"vmess", "trojan"})
_VPN_SCHEMES = frozenset({"ss", "vless", "hysteria2"}) | _XRAY_ONLY_SCHEMES


@dataclass(frozen=True, slots=True)
class PingOptions:
    timeout: float | None = None
    speedtest: bool = False
    dc: str | None = None
    xray_knife_path: str = "xray-knife"
    hysteria_path: str = "hysteria"
    tdjson_library: str = ""
    process_stop_timeout: float = 5.0


def _validate_vpn_url(url: str) -> None:
    """Raise ConfigurationError for a direct VPN URL that cannot even be probed."""
    try:
        parsed = urlsplit(url.strip())
        scheme = parsed.scheme.lower()
        if scheme not in _VPN_SCHEMES:
            raise ConfigurationError(f"Unsupported URL scheme: {parsed.scheme or '<missing>'}")
        if scheme in _XRAY_ONLY_SCHEMES:
            if not parsed.netloc:
                raise ConfigurationError("URL must include an authority")
            return
        server_endpoint(url)
    except ValueError as exc:
        raise ConfigurationError(f"Invalid URL: {exc}") from None
    if scheme == "hysteria2":
        validate_hysteria_url(url)


async def ping(url: str, options: PingOptions | None = None) -> int:
    """Quickly test one direct VPN, MTProto proxy, or Telegram WEB proxy URL."""
    options = options or PingOptions()
    if options.timeout is not None and options.timeout <= 0:
        raise ConfigurationError("timeout must be a positive number")
    settings = Settings(
        xray_knife_path=options.xray_knife_path,
        hysteria_path=options.hysteria_path,
        tdjson_library=options.tdjson_library,
        process_stop_timeout=options.process_stop_timeout,
    )
    web_proxy = is_telegram_web_proxy(url)
    if web_proxy or is_telegram_proxy(url):
        if options.speedtest:
            raise ConfigurationError("--speedtest is not supported for MTProto proxies")
        timeout = options.timeout or settings.telegram_proxy_check_timeout
        dc = parse_telegram_proxy_dc(options.dc or settings.telegram_proxy_dc)
        if web_proxy:
            return await run_web_proxy_ping(url, timeout, dc)
        telegram_proxy(url)
        return await run_proxy_ping(url, settings, timeout, dc)
    if options.dc is not None:
        raise ConfigurationError("--dc is supported only for MTProto proxies")
    _validate_vpn_url(url)
    return await run_vpn_ping(
        url,
        settings,
        options.timeout,
        speedtest=options.speedtest,
    )
