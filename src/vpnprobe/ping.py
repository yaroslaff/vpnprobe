"""Public quick-ping dispatcher shared by the CLI and Python callers."""

from __future__ import annotations

from dataclasses import dataclass

from vpnprobe.config import Settings, parse_telegram_proxy_dc
from vpnprobe.errors import ConfigurationError
from vpnprobe.identity import (
    is_telegram_proxy,
    is_telegram_web_proxy,
    telegram_proxy,
)
from vpnprobe.proxy_ping_cli import run_proxy_ping
from vpnprobe.tdlib import find_tdjson_library
from vpnprobe.vpn_ping_cli import require_probe_tools, require_upstream, run_vpn_ping
from vpnprobe.webproxy import run_web_proxy_ping
from vpnprobe.xray_config import parse_socks_upstream, validate_vpn_url


@dataclass(frozen=True, slots=True)
class PingOptions:
    timeout: float | None = None
    speedtest: bool = False
    dc: str | None = None
    xray_knife_path: str = "xray-knife"
    hysteria_path: str = "hysteria"
    tdjson_library: str = ""
    process_stop_timeout: float = 5.0
    # SOCKS5 proxy (socks5://host:port) that direct VPN probes reach the server through.
    via: str | None = None
    xray_path: str = "xray"


async def ping(url: str, options: PingOptions | None = None) -> int:
    """Quickly test one direct VPN, MTProto proxy, or Telegram WEB proxy URL."""
    options = options or PingOptions()
    if options.timeout is not None and options.timeout <= 0:
        raise ConfigurationError("timeout must be a positive number")
    settings = Settings(
        xray_knife_path=options.xray_knife_path,
        hysteria_path=options.hysteria_path,
        xray_path=options.xray_path,
        tdjson_library=options.tdjson_library,
        process_stop_timeout=options.process_stop_timeout,
    )
    web_proxy = is_telegram_web_proxy(url)
    if web_proxy or is_telegram_proxy(url):
        if options.speedtest:
            raise ConfigurationError("--speedtest is not supported for MTProto proxies")
        if options.via:
            raise ConfigurationError("--via is supported only for direct VPN URLs")
        timeout = options.timeout or settings.telegram_proxy_check_timeout
        dc = parse_telegram_proxy_dc(options.dc or settings.telegram_proxy_dc)
        if web_proxy:
            return await run_web_proxy_ping(url, timeout, dc)
        telegram_proxy(url)
        find_tdjson_library(settings.tdjson_library)
        return await run_proxy_ping(url, settings, timeout, dc)
    if options.dc is not None:
        raise ConfigurationError("--dc is supported only for MTProto proxies")
    validate_vpn_url(url)
    if options.via:
        parse_socks_upstream(options.via)
    require_probe_tools((url,), settings, options.via)
    if options.via:
        await require_upstream(options.via)
    return await run_vpn_ping(
        url,
        settings,
        options.timeout,
        speedtest=options.speedtest,
        via=options.via,
    )
