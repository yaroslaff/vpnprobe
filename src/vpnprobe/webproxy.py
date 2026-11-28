"""Quick checks for Telegram WEB proxy links (``tg://webproxy``).

A WEB proxy has no MTProto TCP port: traffic is multiplexed through an
HTTPS/WebSocket carrier session to a relay. TDLib needs the host application
to run that carrier, so these links are checked with ``mtproxy-bridge``, which
implements the carrier and sends a real ``req_pq_multi`` to a Telegram DC.
"""

from __future__ import annotations

import asyncio
import sys
import time

from mtproxy_bridge import CheckResult, check_link, parse_web_link

from vpnprobe.config import telegram_proxy_dc_ids
from vpnprobe.errors import ConfigurationError

# Extra time for check_link to finish its own cleanup after its budget expires.
_CLEANUP_GRACE_SECONDS = 5.0


async def run_web_proxy_ping(url: str, timeout_seconds: float, dc: str) -> int:
    """Check a WEB proxy against the selected DCs and print one verdict line."""
    try:
        parse_web_link(url)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from None
    started = time.perf_counter()
    dc_ids = telegram_proxy_dc_ids(dc)
    try:
        async with asyncio.timeout(timeout_seconds + _CLEANUP_GRACE_SECONDS):
            results: list[CheckResult] = await asyncio.gather(
                *(check_link(url, timeout=timeout_seconds, dc_id=dc_id) for dc_id in dc_ids)
            )
    except TimeoutError:
        elapsed_ms = (time.perf_counter() - started) * 1000
        print(f"ERR {elapsed_ms:.1f} ms WEB proxy check did not stop", file=sys.stderr)
        return 1

    successful = [result for result in results if result.ok]
    if not successful:
        elapsed_ms = (time.perf_counter() - started) * 1000
        detail = results[0].error or f"failed at stage {results[0].stage}"
        print(f"ERR {elapsed_ms:.1f} ms {detail}", file=sys.stderr)
        return 1
    fastest = min(result.rtt_ms or result.total_ms for result in successful)
    dc_ok = ",".join(str(result.dc_id) for result in successful)
    dc_failed = ",".join(str(result.dc_id) for result in results if not result.ok) or "-"
    print(f"OK {fastest:.1f} ms dc_ok={dc_ok} dc_failed={dc_failed}")
    return 0
