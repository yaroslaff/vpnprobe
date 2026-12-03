"""Lifecycle management for one disposable direct-VPN SOCKS tunnel."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import random
import re
import socket
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote, urlsplit

import psutil

from vpnprobe.config import ProbeConfig
from vpnprobe.errors import ConfigurationError, ProbeError
from vpnprobe.identity import server_endpoint
from vpnprobe.processes import stop_process_group


class TunnelError(ProbeError):
    pass


def _random_free_port() -> int:
    generator = random.SystemRandom()
    for _attempt in range(20):
        port = generator.randint(20_000, 60_999)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as candidate:
            try:
                candidate.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
    raise TunnelError("Cannot find a free proxy port after 20 attempts")


ERROR_OUTPUT_CHARS = 1000


_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# Leading log timestamps: Hysteria writes 2026-12-03T19:39:27+07:00, Xray 2026/12/03 19:39:27.1.
_LOG_TIMESTAMP = re.compile(
    r"^\d{4}[-/]\d\d[-/]\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?\s*",
    re.MULTILINE,
)


def clean_output(text: str) -> str:
    """Turn tool log output into one readable line: no colors, timestamps, or tabs."""
    text = _LOG_TIMESTAMP.sub("", _ANSI_ESCAPE.sub("", text))
    return " ".join(text.split())


def condense_output(text: str, limit: int = ERROR_OUTPUT_CHARS) -> str:
    """Keep both ends of a long tool output.

    A CLI that rejects its arguments prints the cause first and then a long
    usage block, while a client that fails later prints its cause last. Keeping
    only one end hides the cause in one of the two cases.
    """
    if len(text) <= limit:
        return text
    marker = " [...] "
    head = (limit - len(marker)) * 3 // 5
    tail = limit - len(marker) - head
    return text[:head] + marker + text[-tail:]


@dataclass(slots=True)
class Tunnel:
    process: asyncio.subprocess.Process
    port: int
    stop_timeout: float
    username: str = ""
    password: str = ""
    config_path: Path | None = None
    # The tool writes its diagnostics to stdout, which also carries its stderr.
    merged_output: bool = False
    _stop_task: asyncio.Task[None] | None = field(default=None, init=False, repr=False)

    @property
    def proxy_url(self) -> str:
        if self.username:
            username = quote(self.username, safe="")
            password = quote(self.password, safe="")
            return f"socks5://{username}:{password}@127.0.0.1:{self.port}"
        return f"socks5://127.0.0.1:{self.port}"

    async def error_output(self) -> str:
        stream = self.process.stdout if self.merged_output else self.process.stderr
        if stream is None:
            return ""
        data = await stream.read()
        return condense_output(clean_output(data.decode(errors="replace")))

    async def entry_ip(self, config_url: str) -> str | None:
        """Observe the remote server IP used by the tunnel process tree."""
        hostname, server_port = server_endpoint(config_url)
        try:
            return str(ipaddress.ip_address(hostname))
        except ValueError:
            return await asyncio.to_thread(_process_tree_remote_ip, self.process.pid, server_port)

    async def stop(self) -> None:
        if self._stop_task is None:
            self._stop_task = asyncio.create_task(self._stop())
        cancellation: asyncio.CancelledError | None = None
        while not self._stop_task.done():
            try:
                await asyncio.shield(self._stop_task)
            except asyncio.CancelledError as exc:
                cancellation = exc
        self._stop_task.result()
        if cancellation is not None:
            raise cancellation

    async def _stop(self) -> None:
        try:
            await stop_process_group(self.process, self.stop_timeout)
        finally:
            if self.config_path is not None:
                with contextlib.suppress(OSError):
                    self.config_path.unlink()


def _process_tree_remote_ip(process_id: int, server_port: int) -> str | None:
    try:
        root = psutil.Process(process_id)
        processes = (root, *root.children(recursive=True))
    except (psutil.Error, OSError):
        return None
    addresses: set[str] = set()
    for process in processes:
        try:
            connections = process.net_connections(kind="inet")
        except (psutil.Error, OSError):
            continue
        for connection in connections:
            if not connection.raddr or connection.raddr.port != server_port:
                continue
            try:
                address = ipaddress.ip_address(connection.raddr.ip)
            except ValueError:
                continue
            if not address.is_loopback:
                addresses.add(str(address))
    if len(addresses) == 1:
        return addresses.pop()
    return None


def _single_query_values(query: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for name, value in parse_qsl(query, keep_blank_values=True):
        if name in values:
            raise TunnelError(f"Hysteria2 parameter {name} is repeated")
        values[name] = value
    return values


@dataclass(frozen=True, slots=True)
class HysteriaLink:
    """The fields of a Hysteria2 URL that a client configuration can express."""

    host: str
    port: int
    auth: str
    sni: str = ""
    insecure: bool = False
    pin_sha256: str = ""
    obfs_type: str = ""
    obfs_password: str = ""


def parse_hysteria_url(config_url: str) -> HysteriaLink:
    parsed = urlsplit(config_url.strip())
    if parsed.scheme.lower() != "hysteria2":
        raise TunnelError("A Hysteria2 URL is required")
    hostname = parsed.hostname
    try:
        server_port = parsed.port
    except ValueError as exc:
        raise TunnelError("Hysteria2 URL contains an invalid port") from exc
    if hostname is None or server_port is None:
        raise TunnelError("Hysteria2 URL must include a server host and port")
    authority = parsed.netloc.rsplit("@", 1)
    if len(authority) != 2 or not authority[0]:
        raise TunnelError("Hysteria2 URL must include an authentication password")
    values = _single_query_values(parsed.query)
    obfs_type = values.get("obfs", "")
    obfs_password = values.get("obfs-password", "")
    if obfs_password and not obfs_type:
        raise TunnelError("Hysteria2 obfs-password requires obfs=salamander or obfs=gecko")
    if obfs_type and obfs_type not in {"salamander", "gecko"}:
        raise TunnelError(f"Unsupported Hysteria2 obfuscation type: {obfs_type}")
    if obfs_type and not obfs_password:
        raise TunnelError(f"Hysteria2 obfs={obfs_type} requires obfs-password")
    return HysteriaLink(
        host=hostname,
        port=server_port,
        auth=unquote(authority[0]),
        sni=values.get("sni", ""),
        insecure=values.get("insecure", "0").lower() in {"1", "true"},
        pin_sha256=values.get("pinSHA256", ""),
        obfs_type=obfs_type,
        obfs_password=obfs_password,
    )


def hysteria_client_config(
    config_url: str, port: int, listen: str = "127.0.0.1"
) -> dict[str, object]:
    """Return a native Hysteria2 client configuration with a SOCKS5 listener."""
    link = parse_hysteria_url(config_url)
    host = f"[{link.host}]" if ":" in link.host else link.host
    tls: dict[str, object] = {}
    if link.sni:
        tls["sni"] = link.sni
    if link.insecure:
        tls["insecure"] = True
    if link.pin_sha256:
        tls["pinSHA256"] = link.pin_sha256
    config: dict[str, object] = {
        "server": f"{host}:{link.port}",
        "auth": link.auth,
        "socks5": {"listen": f"[{listen}]:{port}" if ":" in listen else f"{listen}:{port}"},
    }
    if tls:
        config["tls"] = tls
    if link.obfs_type:
        config["obfs"] = {
            "type": link.obfs_type,
            link.obfs_type: {"password": link.obfs_password},
        }
    return config


def validate_hysteria_url(config_url: str) -> None:
    """Reject a Hysteria2 URL that the native client configuration cannot express."""
    try:
        hysteria_client_config(config_url, 0)
    except TunnelError as exc:
        raise ConfigurationError(str(exc)) from None


def _write_config(config: dict[str, object], prefix: str) -> Path:
    """Write a client configuration to a private (mode 0600) temporary file."""
    descriptor, name = tempfile.mkstemp(prefix=prefix, suffix=".json")
    path = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(config, stream)
            stream.write("\n")
    except BaseException:
        with contextlib.suppress(OSError):
            path.unlink()
        raise
    return path


async def _wait_for_socks(tunnel: Tunnel, timeout_seconds: float, tool: str = "Hysteria") -> None:
    deadline = asyncio.get_running_loop().time() + timeout_seconds
    while True:
        if tunnel.process.returncode is not None:
            detail = await tunnel.error_output()
            raise TunnelError(f"{tool} exited before SOCKS was ready: {detail}")
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", tunnel.port)
        except OSError:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise TunnelError(
                    f"{tool} SOCKS was not ready after {timeout_seconds:g}s"
                ) from None
            await asyncio.sleep(min(0.05, remaining))
        else:
            writer.close()
            await writer.wait_closed()
            del reader
            return


async def _start_config_tunnel(
    arguments: list[str],
    config_path: Path,
    settings: ProbeConfig,
    port: int,
    tool: str,
    *,
    merge_output: bool = False,
) -> Tunnel:
    # Xray reports startup failures on stdout, so its streams are read as one.
    try:
        process = await asyncio.create_subprocess_exec(
            *arguments,
            stdout=asyncio.subprocess.PIPE if merge_output else asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.STDOUT if merge_output else asyncio.subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.unlink(config_path)
        raise TunnelError(f"Cannot start {tool}: {exc}") from exc
    tunnel = Tunnel(
        process,
        port,
        settings.process_stop_timeout,
        config_path=config_path,
        merged_output=merge_output,
    )
    try:
        await _wait_for_socks(tunnel, settings.connectivity_check_timeout, tool)
    except BaseException:
        await tunnel.stop()
        raise
    return tunnel


async def _start_hysteria_tunnel(config_url: str, settings: ProbeConfig, port: int) -> Tunnel:
    config_path = _write_config(hysteria_client_config(config_url, port), "vpnprobe-hysteria-")
    arguments = [
        settings.hysteria_path,
        "client",
        "--disable-update-check",
        "--log-level",
        "warn",
        "--config",
        str(config_path),
    ]
    return await _start_config_tunnel(arguments, config_path, settings, port, "Hysteria")


async def start_xray_tunnel(
    config: dict[str, object], xray_path: str, settings: ProbeConfig, port: int
) -> Tunnel:
    """Run Xray-core with a ready configuration whose SOCKS5 inbound listens on port."""
    config_path = _write_config(config, "vpnprobe-xray-")
    arguments = [xray_path, "run", "-c", str(config_path)]
    return await _start_config_tunnel(
        arguments, config_path, settings, port, "Xray", merge_output=True
    )


def free_port() -> int:
    return _random_free_port()


async def start_tunnel(config_url: str, settings: ProbeConfig) -> Tunnel:
    port = _random_free_port()
    if config_url.strip().lower().startswith("hysteria2://"):
        return await _start_hysteria_tunnel(config_url, settings, port)
    arguments = [
        settings.xray_knife_path,
        "proxy",
        "inbound",
        "--addr",
        "127.0.0.1",
        "--port",
        str(port),
        "--stdin",
    ]
    try:
        process = await asyncio.create_subprocess_exec(
            *arguments,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        raise TunnelError(f"Cannot start xray-knife: {exc}") from exc
    assert process.stdin is not None
    assert process.stdout is not None
    tunnel = Tunnel(process, port, settings.process_stop_timeout)
    try:
        process.stdin.write((config_url + "\n").encode())
        await process.stdin.drain()
        process.stdin.close()
        await process.stdin.wait_closed()
        username = ""
        password = ""
        async with asyncio.timeout(settings.connectivity_check_timeout):
            while not username or not password:
                line = await process.stdout.readline()
                if not line:
                    detail = await tunnel.error_output()
                    raise TunnelError(f"xray-knife exited before SOCKS credentials: {detail}")
                text = line.decode(errors="replace").strip()
                if text.startswith("Username:"):
                    username = text.partition(":")[2].strip()
                elif text.startswith("Password:"):
                    password = text.partition(":")[2].strip()
        tunnel.username = username
        tunnel.password = password
    except (BrokenPipeError, ConnectionResetError) as exc:
        await tunnel.stop()
        raise TunnelError("xray-knife closed stdin before reading the configuration") from exc
    except BaseException:
        await tunnel.stop()
        raise
    return tunnel
