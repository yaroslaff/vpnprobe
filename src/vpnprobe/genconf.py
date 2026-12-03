"""Generate a standalone client configuration for one VPN node or a live subscription node."""

from __future__ import annotations

import asyncio
import random
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal
from urllib.parse import unquote, urlsplit

from vpnprobe.config import Settings
from vpnprobe.errors import ConfigurationError, NodeSelectionError
from vpnprobe.identity import is_telegram_proxy, is_telegram_web_proxy
from vpnprobe.subscription import fetch_subscription
from vpnprobe.vpn_ping_cli import check_vpn, require_probe_tools, require_upstream
from vpnprobe.xray import hysteria_client_config
from vpnprobe.xray_config import (
    DEFAULT_LISTEN,
    DEFAULT_SOCKS_PORT,
    generate_xray_config,
    parse_socks_upstream,
    validate_port,
    validate_vpn_url,
)

ConfigFormat = Literal["xray", "hysteria"]
FORMATS: tuple[ConfigFormat, ...] = ("xray", "hysteria")

# Nodes of one subscription probed at the same time.
PROBE_CONCURRENCY = 8


def _scheme(url: str) -> str:
    return urlsplit(url.strip()).scheme.lower()


def node_label(url: str) -> str:
    """Describe a node without its credentials: scheme, host, and name."""
    try:
        parsed = urlsplit(url.strip())
        host = parsed.hostname or "?"
    except ValueError:
        return f"{_scheme_prefix(url)} ?"
    label = f"{parsed.scheme.lower()} {host}"
    if name := unquote(parsed.fragment).strip():
        label += f" ({name})"
    return label


def _scheme_prefix(url: str) -> str:
    return url.strip().partition("://")[0].lower() or "?"


def generate_hysteria_config(
    url: str, *, port: int = DEFAULT_SOCKS_PORT, listen: str = DEFAULT_LISTEN
) -> dict[str, Any]:
    """Return a native Hysteria2 client configuration with a SOCKS5 listener."""
    validate_port(port)
    if _scheme(url) != "hysteria2":
        raise ConfigurationError("The hysteria format requires a Hysteria2 URL")
    validate_vpn_url(url)
    return hysteria_client_config(url, port, listen)


@dataclass(frozen=True, slots=True)
class GenconfOptions:
    format: ConfigFormat = "xray"
    port: int = DEFAULT_SOCKS_PORT
    listen: str = DEFAULT_LISTEN
    # Index among live subscription nodes; None picks one at random.
    index: int | None = None
    # Pick the live subscription node by the current local hour modulo their count.
    hour: bool = False
    timeout: float | None = None
    # SOCKS5 proxy (socks5://host:port) used to reach the node, for probes too.
    via: str | None = None
    xray_knife_path: str = "xray-knife"
    hysteria_path: str = "hysteria"
    xray_path: str = "xray"


def is_subscription_url(url: str) -> bool:
    return (
        _scheme(url) in {"http", "https"}
        and not is_telegram_proxy(url)
        and not is_telegram_web_proxy(url)
    )


def select_index(count: int, index: int | None, *, hour: bool, now: datetime | None = None) -> int:
    """Choose a position among ``count`` live nodes."""
    if hour:
        return (now or datetime.now()).hour % count
    if index is None:
        return random.SystemRandom().randrange(count)
    if index >= count:
        noun = "node" if count == 1 else "nodes"
        raise NodeSelectionError(f"Index {index} is out of range for {count} live {noun}")
    return index


async def live_nodes(
    url: str,
    options: GenconfOptions,
    report: Callable[[str], None] | None = None,
) -> list[str]:
    """Download a subscription and return its working nodes in subscription order."""
    settings = Settings(
        xray_knife_path=options.xray_knife_path,
        hysteria_path=options.hysteria_path,
        xray_path=options.xray_path,
    )
    nodes = await fetch_subscription(url, settings)
    if options.format == "hysteria":
        nodes = [node for node in nodes if _scheme(node) == "hysteria2"]
        if not nodes:
            raise NodeSelectionError("Subscription has no Hysteria2 node")
    require_probe_tools(nodes, settings, options.via)
    if options.via:
        await require_upstream(options.via)
    slots = asyncio.Semaphore(PROBE_CONCURRENCY)

    async def probe(node: str) -> str | None:
        async with slots:
            failure = await check_vpn(node, settings, options.timeout, via=options.via)
        if report is not None:
            label = node_label(node)
            report(f"OK {label}" if failure is None else f"ERR {label}: {failure}")
        return failure

    failures = await asyncio.gather(*(probe(node) for node in nodes))
    return [node for node, failure in zip(nodes, failures, strict=True) if failure is None]


async def genconf(
    url: str,
    options: GenconfOptions | None = None,
    report: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Return a client configuration for a node URL or for a live node of a subscription.

    ``report`` receives human-readable progress lines without secrets.
    """
    options = options or GenconfOptions()
    if options.format not in FORMATS:
        raise ConfigurationError(f"Unsupported format: {options.format}")
    if options.timeout is not None and options.timeout <= 0:
        raise ConfigurationError("timeout must be a positive number")
    if options.index is not None and options.index < 0:
        raise ConfigurationError("index must not be negative")
    if options.index is not None and options.hour:
        raise ConfigurationError("index and hour selection are mutually exclusive")
    validate_port(options.port)
    route = ""
    if options.via:
        if options.format == "hysteria":
            raise ConfigurationError("The native Hysteria client cannot connect through --via")
        upstream = parse_socks_upstream(options.via)
        route = f" via {upstream.host}:{upstream.port}"
    node = url
    if is_subscription_url(url):
        nodes = await live_nodes(url, options, report)
        if not nodes:
            raise NodeSelectionError("Subscription has no live node")
        position = select_index(len(nodes), options.index, hour=options.hour)
        node = nodes[position]
        if report is not None:
            report(f"Selected node {position} of {len(nodes)} live: {node_label(node)}")
    elif options.index is not None or options.hour:
        raise ConfigurationError("index and hour selection apply only to subscription URLs")
    if options.format == "hysteria":
        config = generate_hysteria_config(node, port=options.port, listen=options.listen)
    else:
        config = await generate_xray_config(
            node,
            port=options.port,
            listen=options.listen,
            xray_knife_path=options.xray_knife_path,
            via=options.via,
        )
    if report is not None:
        report(f"SOCKS5 {options.listen}:{options.port} -> {node_label(node)}{route}")
    return config
