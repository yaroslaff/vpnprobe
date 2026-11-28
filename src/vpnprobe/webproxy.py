"""Checks for Telegram WEB proxy links (``tg://webproxy``).

A WEB proxy has no MTProto TCP port: traffic is multiplexed through an
HTTPS/WebSocket carrier session to a relay. TDLib needs the host application
to run that carrier, so these links are checked with ``mtproxy-bridge``, which
implements the carrier and sends a real ``req_pq_multi`` to a Telegram DC.
"""

from __future__ import annotations

import asyncio
import sys
import time

from mtproxy_bridge import CheckResult, check_link

from vpnprobe.config import telegram_proxy_dc_ids
from vpnprobe.errors import ProxyCheckError
from vpnprobe.identity import telegram_web_proxy
from vpnprobe.models import ProxyDcTest, ProxyTestResult

# Extra time for check_link to finish its own cleanup after its budget expires.
_CLEANUP_GRACE_SECONDS = 5.0


def _dc_test(result: CheckResult) -> ProxyDcTest:
    if result.ok:
        return ProxyDcTest(result.dc_id, (result.rtt_ms or result.total_ms) / 1000)
    return ProxyDcTest(result.dc_id, None, result.error or f"failed at stage {result.stage}")


async def ping_telegram_web_proxy(url: str, timeout_seconds: float, dc: str) -> ProxyTestResult:
    """Check a WEB proxy against the selected DCs.

    Raise ConfigurationError for an invalid link and ProxyCheckError when no
    selected DC answers.
    """
    telegram_web_proxy(url)
    dc_ids = telegram_proxy_dc_ids(dc)
    try:
        async with asyncio.timeout(timeout_seconds + _CLEANUP_GRACE_SECONDS):
            results: list[CheckResult] = await asyncio.gather(
                *(check_link(url, timeout=timeout_seconds, dc_id=dc_id) for dc_id in dc_ids)
            )
    except TimeoutError:
        raise ProxyCheckError("WEB proxy check did not stop") from None
    result = ProxyTestResult(tuple(_dc_test(item) for item in results))
    if not result.successful_dc_ids:
        raise ProxyCheckError(result.tests[0].error)
    return result


async def run_web_proxy_ping(url: str, timeout_seconds: float, dc: str) -> int:
    """Check a WEB proxy against the selected DCs and print one verdict line."""
    started = time.perf_counter()
    try:
        result = await ping_telegram_web_proxy(url, timeout_seconds, dc)
    except ProxyCheckError as exc:
        elapsed_ms = (time.perf_counter() - started) * 1000
        print(f"ERR {elapsed_ms:.1f} ms {exc}", file=sys.stderr)
        return 1
    dc_ok = ",".join(map(str, result.successful_dc_ids))
    dc_failed = ",".join(map(str, result.failed_dc_ids)) or "-"
    print(f"OK {result.fastest_seconds * 1000:.1f} ms dc_ok={dc_ok} dc_failed={dc_failed}")
    return 0
