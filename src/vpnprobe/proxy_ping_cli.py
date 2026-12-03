"""Isolated process runner for the short-lived MTProto ping command."""

from __future__ import annotations

import asyncio
import sys

from vpnprobe.config import ProbeConfig
from vpnprobe.processes import stop_process_group


async def run_proxy_ping(
    url: str,
    settings: ProbeConfig,
    timeout_seconds: float,
    dc: str,
) -> int:
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "vpnprobe.proxy_ping_worker",
        "--library",
        settings.tdjson_library,
        "--timeout",
        str(timeout_seconds),
        "--dc",
        dc,
        url,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    try:
        maximum_runtime = timeout_seconds * 2
        async with asyncio.timeout(maximum_runtime + settings.process_stop_timeout):
            stdout, stderr = await process.communicate()
    except TimeoutError:
        print("ERROR_COMMAND TDLib ping helper did not stop", file=sys.stderr)
        return 2
    finally:
        await stop_process_group(process, settings.process_stop_timeout)

    if stdout:
        print(stdout.decode(errors="replace").rstrip())
    if stderr:
        print(stderr.decode(errors="replace").rstrip(), file=sys.stderr)
    if process.returncode in {0, 1, 2}:
        return process.returncode

    # A crash of the helper (for example inside TDLib) is a local problem.
    print(
        f"ERROR_COMMAND TDLib ping helper exited with code {process.returncode}",
        file=sys.stderr,
    )
    return 2
