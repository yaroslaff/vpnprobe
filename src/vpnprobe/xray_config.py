"""Xray client configurations: one outbound for a VPN URL behind a SOCKS5 inbound."""

from __future__ import annotations

import asyncio
import ipaddress
import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

from vpnprobe.errors import ConfigurationError, ProbeError
from vpnprobe.identity import server_endpoint
from vpnprobe.processes import stop_process_group
from vpnprobe.xray import HysteriaLink, condense_output, parse_hysteria_url, validate_hysteria_url

DEFAULT_SOCKS_PORT = 1080
DEFAULT_LISTEN = "127.0.0.1"
# Decoding one link needs no network, so a short bound is enough.
PARSE_TIMEOUT = 5.0
PROCESS_STOP_TIMEOUT = 5.0
# Hysteria's default Gecko handshake fragment sizes (minPacketSize-maxPacketSize).
# Xray enables Gecko on a Salamander mask when packetSize is not empty.
GECKO_PACKET_SIZE = "512-1200"
UPSTREAM_TAG = "upstream"

# Schemes passed to xray-knife as is; their payloads are validated by xray-knife itself.
_XRAY_ONLY_SCHEMES = frozenset({"vmess", "trojan"})
_VPN_SCHEMES = frozenset({"ss", "vless", "hysteria2"}) | _XRAY_ONLY_SCHEMES
_SOCKS_SCHEMES = frozenset({"socks", "socks5", "socks5h"})


def validate_vpn_url(url: str) -> None:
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


@dataclass(frozen=True, slots=True)
class SocksUpstream:
    """A SOCKS5 proxy that the VPN outbound dials its server through."""

    host: str
    port: int
    username: str = ""
    password: str = ""

    def outbound(self) -> dict[str, Any]:
        server: dict[str, Any] = {"address": self.host, "port": self.port}
        if self.username:
            server["users"] = [{"user": self.username, "pass": self.password}]
        return {"tag": UPSTREAM_TAG, "protocol": "socks", "settings": {"servers": [server]}}


def parse_socks_upstream(value: str) -> SocksUpstream:
    """Parse ``socks5://[user:password@]host:port``."""
    try:
        parsed = urlsplit(value.strip())
        port = parsed.port
    except ValueError:
        raise ConfigurationError("--via must be socks5://[user:password@]host:port") from None
    if (
        parsed.scheme.lower() not in _SOCKS_SCHEMES
        or parsed.hostname is None
        or port is None
        or parsed.path not in {"", "/"}
        or parsed.query
    ):
        raise ConfigurationError("--via must be socks5://[user:password@]host:port")
    username = unquote(parsed.username or "")
    password = unquote(parsed.password or "")
    if len(username.encode()) > 255 or len(password.encode()) > 255:
        raise ConfigurationError("--via user name and password must not exceed 255 bytes")
    return SocksUpstream(parsed.hostname, port, username, password)


def validate_port(port: int) -> None:
    if not 1 <= port <= 65535:
        raise ConfigurationError("port must be between 1 and 65535")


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
    via: str | None = None,
) -> dict[str, Any]:
    """Return an Xray configuration with a SOCKS5 inbound that forwards to the URL.

    With ``via`` the VPN outbound reaches its server through that SOCKS5 proxy.
    """
    validate_port(port)
    upstream = parse_socks_upstream(via) if via else None
    validate_vpn_url(url)
    if urlsplit(url.strip()).scheme.lower() == "hysteria2":
        outbounds = [hysteria_outbound(parse_hysteria_url(url))]
    else:
        outbounds = await _xray_knife_outbounds(url, xray_knife_path, parse_timeout)
    if upstream is not None:
        # The first outbound carries the traffic; the upstream only dials its server.
        stream = outbounds[0].setdefault("streamSettings", {})
        stream.setdefault("sockopt", {})["dialerProxy"] = UPSTREAM_TAG
        outbounds = [*outbounds, upstream.outbound()]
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
