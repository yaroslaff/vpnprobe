"""Direct VPN runner used by ``vpnprobe ping``."""

from __future__ import annotations

import asyncio
import contextlib
import sys
from collections.abc import AsyncIterator
from dataclasses import replace
from urllib.parse import urlsplit

import aiohttp
from aiohttp_socks import ProxyConnectionError, ProxyConnector, ProxyError, ProxyTimeoutError

from vpnprobe.config import Settings
from vpnprobe.processes import stop_process_group
from vpnprobe.xray import Tunnel, TunnelError, start_tunnel

# xray-knife and the Hysteria client report their own verdicts on stdout but always
# exit 0, so the probe result is decided by our own request through the tunnel.
PROBE_ERRORS = (
    TimeoutError,
    TunnelError,
    aiohttp.ClientError,
    ProxyConnectionError,
    ProxyError,
    ProxyTimeoutError,
    OSError,
)


# Decoding one link needs no network, so a short bound is enough.
DETAILS_TIMEOUT = 5.0


def _protocol_label(url: str) -> str:
    return urlsplit(url.strip()).scheme.lower() or "vpn"


async def print_details(url: str, settings: Settings) -> None:
    """Show the decoded configuration, as ``xray-knife http`` used to print it.

    The probe verdict never depends on these details, so an unusable or missing
    xray-knife stays silent here and is reported by the tunnel instead.
    """
    arguments = [settings.xray_knife_path, "parse", "--config", url]
    try:
        async with asyncio.timeout(DETAILS_TIMEOUT):
            process = await asyncio.create_subprocess_exec(
                *arguments,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                start_new_session=True,
            )
            try:
                stdout, _stderr = await process.communicate()
            finally:
                await stop_process_group(process, settings.process_stop_timeout)
    except (TimeoutError, OSError):
        return
    if process.returncode == 0 and (details := stdout.decode(errors="replace").strip()):
        # Flush so the details stay ahead of anything the probe writes to stderr.
        print(details)
        print(flush=True)


async def _wait_for_connectivity(
    session: aiohttp.ClientSession,
    settings: Settings,
    tunnel: Tunnel,
    deadline: float,
) -> int:
    """Request the connectivity endpoint until it answers 204 or the deadline passes."""
    loop = asyncio.get_running_loop()
    last_detail = "no response"
    while True:
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise TunnelError(f"Connectivity check failed: {last_detail}")
        if tunnel.process.returncode is not None:
            detail = await tunnel.error_output()
            raise TunnelError(f"Tunnel exited early: {detail or tunnel.process.returncode}")
        try:
            async with asyncio.timeout(remaining):
                async with session.get(settings.connectivity_check_url) as response:
                    if response.status == 204:
                        await response.read()
                        return response.status
                    last_detail = f"HTTP {response.status}, expected 204"
        except TimeoutError:
            last_detail = f"timed out after {settings.connectivity_check_timeout:g}s"
        except PROBE_ERRORS as exc:
            last_detail = str(exc).strip() or type(exc).__name__
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise TunnelError(f"Connectivity check failed: {last_detail}")
        await asyncio.sleep(min(settings.connectivity_retry_interval, remaining))


async def _measure_download(session: aiohttp.ClientSession, settings: Settings) -> float:
    loop = asyncio.get_running_loop()
    started = loop.time()
    byte_count = 0
    async with session.get(settings.speed_test_url) as response:
        if response.status < 200 or response.status >= 300:
            raise TunnelError(f"Speed endpoint returned HTTP {response.status}")
        async for chunk in response.content.iter_chunked(64 * 1024):
            byte_count += len(chunk)
    elapsed = loop.time() - started
    if not byte_count or elapsed <= 0:
        raise TunnelError("Speed endpoint returned an empty response")
    return byte_count * 8 / elapsed / 1_000_000


@contextlib.asynccontextmanager
async def _connected_session(
    url: str, settings: Settings, timeout_seconds: float
) -> AsyncIterator[tuple[aiohttp.ClientSession, Settings, int]]:
    """Open a tunnel and yield a session through it once connectivity is confirmed."""
    timeout = timeout_seconds
    effective = replace(
        settings,
        key_check_timeout=timeout,
        connectivity_check_timeout=timeout,
    )
    deadline = asyncio.get_running_loop().time() + timeout
    tunnel = None
    try:
        try:
            async with asyncio.timeout_at(deadline):
                tunnel = await start_tunnel(url, effective)
        except TimeoutError:
            raise TunnelError(f"Tunnel was not ready after {timeout:g}s") from None
        connector = ProxyConnector.from_url(tunnel.proxy_url, rdns=True, force_close=True)
        client_timeout = aiohttp.ClientTimeout(total=timeout)
        async with aiohttp.ClientSession(
            connector=connector,
            timeout=client_timeout,
            trust_env=False,
        ) as session:
            status = await _wait_for_connectivity(session, effective, tunnel, deadline)
            yield session, effective, status
    finally:
        if tunnel is not None:
            await tunnel.stop()


async def check_vpn(
    url: str, settings: Settings, timeout_seconds: float | None = None
) -> str | None:
    """Silently probe one direct VPN URL: None when traffic flows, otherwise the cause."""
    try:
        async with _connected_session(
            url, settings, timeout_seconds or settings.connectivity_check_timeout
        ):
            return None
    except PROBE_ERRORS as exc:
        return str(exc).strip() or type(exc).__name__


async def run_vpn_ping(
    url: str,
    settings: Settings,
    timeout_seconds: float | None,
    *,
    speedtest: bool,
) -> int:
    """Probe one direct VPN URL and return 0 only when traffic really flows."""
    label = _protocol_label(url)
    await print_details(url, settings)
    timeout = timeout_seconds or settings.connectivity_check_timeout
    try:
        async with _connected_session(url, settings, timeout) as (session, effective, status):
            print(f"OK {label} connectivity HTTP {status}", flush=True)
            if speedtest:
                async with asyncio.timeout(timeout):
                    print(f"Download: {await _measure_download(session, effective):.1f} Mbps")
        return 0
    except PROBE_ERRORS as exc:
        detail = str(exc).strip() or type(exc).__name__
        print(f"ERR {label} {detail}", file=sys.stderr)
        return 1
