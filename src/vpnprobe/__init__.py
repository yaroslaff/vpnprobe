"""Unprivileged VPN and MTProto probing library."""

from vpnprobe.config import ProbeConfig, Settings
from vpnprobe.genconf import GenconfOptions, genconf, generate_hysteria_config
from vpnprobe.identity import (
    Identity,
    TelegramProxy,
    TelegramWebProxy,
    identify,
    is_telegram_proxy,
    is_telegram_web_proxy,
    telegram_web_proxy,
)
from vpnprobe.models import Outcome, ProxyDcTest, ProxyTestResult
from vpnprobe.ping import PingOptions, ping
from vpnprobe.subscription import SubscriptionResult, fetch_subscription, verify_subscription
from vpnprobe.tdlib import ping_telegram_proxy, verify_telegram_proxy
from vpnprobe.verification import (
    GeoData,
    SpeedResult,
    VerificationResult,
    measure_speed,
    verify_key,
)
from vpnprobe.xray_config import generate_xray_config

__version__ = "0.8.0"

__all__ = [
    "GenconfOptions",
    "GeoData",
    "Identity",
    "Outcome",
    "PingOptions",
    "ProbeConfig",
    "ProxyDcTest",
    "ProxyTestResult",
    "Settings",
    "SpeedResult",
    "SubscriptionResult",
    "TelegramProxy",
    "TelegramWebProxy",
    "VerificationResult",
    "fetch_subscription",
    "genconf",
    "generate_hysteria_config",
    "generate_xray_config",
    "identify",
    "is_telegram_proxy",
    "is_telegram_web_proxy",
    "measure_speed",
    "ping",
    "ping_telegram_proxy",
    "telegram_web_proxy",
    "verify_key",
    "verify_subscription",
    "verify_telegram_proxy",
]
