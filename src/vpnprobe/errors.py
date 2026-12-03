"""Public vpnprobe exceptions."""


class ProbeError(Exception):
    """Base exception suitable for concise CLI diagnostics."""


class ConfigurationError(ProbeError):
    """A probe input or runtime option is invalid."""


class SubscriptionError(ProbeError):
    """A subscription cannot be downloaded or parsed safely."""


class SetupError(ProbeError):
    """An external runtime dependency cannot be installed."""


class ProxyCheckError(Exception):
    """A Telegram proxy check ran and no selected DC answered."""


class NodeSelectionError(ProbeError):
    """A subscription was checked and no live node matches the selection."""
