"""Generate a standalone client configuration for one VPN node or a live subscription node."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import random
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal
from urllib.parse import unquote, urlsplit

from vpnprobe.config import Settings
from vpnprobe.errors import ConfigurationError, NodeSelectionError, ProbeError
from vpnprobe.identity import is_telegram_proxy, is_telegram_web_proxy
from vpnprobe.ping import validate_vpn_url
from vpnprobe.processes import stop_process_group
from vpnprobe.subscription import fetch_subscription
from vpnprobe.vpn_ping_cli import check_vpn
from vpnprobe.xray import (
    HysteriaLink,
    condense_output,
    hysteria_client_config,
    parse_hysteria_url,
)

ConfigFormat = Literal["xray", "hysteria"]
FORMATS: tuple[ConfigFormat, ...] = ("xray", "hysteria")

DEFAULT_SOCKS_PORT = 1080
DEFAULT_LISTEN = "127.0.0.1"
# Decoding one link needs no network, so a short bound is enough.
PARSE_TIMEOUT = 5.0
PROCESS_STOP_TIMEOUT = 5.0
# Nodes of one subscription probed at the same time.
PROBE_CONCURRENCY = 8
# Hysteria's default Gecko handshake fragment sizes (minPacketSize-maxPacketSize).
# Xray enables Gecko on a Salamander mask when packetSize is not empty.
GECKO_PACKET_SIZE = "512-1200"


def _validate_port(port: int) -> None:
    if not 1 <= port <= 65535:
        raise ConfigurationError("port must be between 1 and 65535")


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


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def hysteria_outbound(link: HysteriaLink) -> dict[str, Any]:
    """Translate a Hysteria2 link into an Xray ``hysteria`` outbound.

    xray-knife drops obfuscation, ``insecure``, and ``pinSHA256``, so this
    outbound is built here from the same parser the native client uses.
    """
    tls: dict[str, Any] = {}
    server_name = link.sni or ("" if _is_ip_address(link.host) else link.host)
    if server_name:
        tls["serverName"] = server_name
    if link.insecure:
        tls["allowInsecure"] = True
    if link.pin_sha256:
        tls["pinnedPeerCertSha256"] = link.pin_sha256
    stream: dict[str, Any] = {
        "network": "hysteria",
        "hysteriaSettings": {"version": 2, "auth": link.auth},
        "security": "tls",
        "tlsSettings": tls,
    }
    if link.obfs_type:
        mask: dict[str, Any] = {"password": link.obfs_password}
        if link.obfs_type == "gecko":
            mask["packetSize"] = GECKO_PACKET_SIZE
        stream["finalmask"] = {"udp": [{"type": "salamander", "settings": mask}]}
    return {
        "protocol": "hysteria",
        "tag": "proxy",
        "settings": {"version": 2, "address": link.host, "port": link.port},
        "streamSettings": stream,
    }


async def _xray_knife_outbounds(
    url: str, xray_knife_path: str, parse_timeout: float
) -> list[dict[str, Any]]:
    arguments = [xray_knife_path, "parse", "--json", "--config", url]
    try:
        async with asyncio.timeout(parse_timeout):
            process = await asyncio.create_subprocess_exec(
                *arguments,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=True,
            )
            try:
                stdout, stderr = await process.communicate()
            finally:
                await stop_process_group(process, PROCESS_STOP_TIMEOUT)
    except TimeoutError:
        raise ProbeError(f"xray-knife did not decode the URL within {parse_timeout:g}s") from None
    except OSError as exc:
        raise ProbeError(f"Cannot start xray-knife: {exc}") from None
    if process.returncode != 0:
        # The cause comes first; the usage block that follows it is noise.
        detail = stderr.decode(errors="replace").strip().partition("\n")[0]
        raise ConfigurationError(f"xray-knife rejected the URL: {condense_output(detail)}")
    try:
        payload: Any = json.loads(stdout)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ProbeError("xray-knife returned malformed JSON") from None
    outbounds = payload.get("outbounds") if isinstance(payload, dict) else None
    if not isinstance(outbounds, list) or not outbounds:
        raise ProbeError("xray-knife returned no outbound")
    return outbounds


async def generate_xray_config(
    url: str,
    *,
    port: int = DEFAULT_SOCKS_PORT,
    listen: str = DEFAULT_LISTEN,
    xray_knife_path: str = "xray-knife",
    parse_timeout: float = PARSE_TIMEOUT,
) -> dict[str, Any]:
    """Return an Xray configuration with a SOCKS5 inbound that forwards to the URL."""
    _validate_port(port)
    validate_vpn_url(url)
    if urlsplit(url.strip()).scheme.lower() == "hysteria2":
        outbounds = [hysteria_outbound(parse_hysteria_url(url))]
    else:
        outbounds = await _xray_knife_outbounds(url, xray_knife_path, parse_timeout)
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks",
                "listen": listen,
                "port": port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            }
        ],
        "outbounds": outbounds,
    }


def generate_hysteria_config(
    url: str, *, port: int = DEFAULT_SOCKS_PORT, listen: str = DEFAULT_LISTEN
) -> dict[str, Any]:
    """Return a native Hysteria2 client configuration with a SOCKS5 listener."""
    _validate_port(port)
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
    xray_knife_path: str = "xray-knife"
    hysteria_path: str = "hysteria"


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
    )
    nodes = await fetch_subscription(url, settings)
    if options.format == "hysteria":
        nodes = [node for node in nodes if _scheme(node) == "hysteria2"]
        if not nodes:
            raise NodeSelectionError("Subscription has no Hysteria2 node")
    slots = asyncio.Semaphore(PROBE_CONCURRENCY)

    async def probe(node: str) -> str | None:
        async with slots:
            failure = await check_vpn(node, settings, options.timeout)
        if report is not None:
            verdict = "OK" if failure is None else f"ERR {failure}"
            report(f"{verdict} {node_label(node)}")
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
    _validate_port(options.port)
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
        )
    if report is not None:
        report(f"SOCKS5 {options.listen}:{options.port} -> {node_label(node)}")
    return config
