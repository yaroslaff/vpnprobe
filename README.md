# vpnprobe

Repository: [https://github.com/yaroslaff/vpnprobe](https://github.com/yaroslaff/vpnprobe)

`vpnprobe` is an unprivileged Python 3.13 library for checking direct SS,
VLESS, and Hysteria2 VPN URLs, MTProto proxy URLs, Telegram WEB proxy URLs,
and subscriptions. Its `vpnprobe ping` CLI performs quick direct-VPN, MTProto,
and WEB proxy checks.

It has no database integration and no SQLite, SQLAlchemy, Alembic, or Telegram
Bot API dependency. Library callers provide all settings explicitly.

## Installation

On Debian 13, as root:

```bash
apt install pipx git
pipx install --global git+https://github.com/yaroslaff/vpnprobe
vpnprobe setup
```

This installs the latest commit of `master`; vpnprobe is not published on PyPI.
Upgrade with `pipx reinstall --global vpnprobe`.

`vpnprobe setup` checks every external runtime dependency and offers to install
each missing one: the latest `xray-knife` and official `hysteria` releases,
verified against their published SHA-256 checksums, and the Debian TDLib
package. As root it installs the executables into `/usr/local/bin` and TDLib
with apt. As an ordinary user it installs the executables into `~/.local/bin`
and prints the `sudo apt install` command for TDLib instead.

- `--yes` answers every question automatically. Without a terminal, setup
  installs nothing unless `--yes` is given.
- `--pin` installs the tested versions (xray-knife 10.1.1, Hysteria 2.12.1)
  instead of the latest releases, and offers to replace an installed tool of a
  different version.

Setup ends with the `vpnprobe check` report and exits `0` only when every
dependency is available.

## Usage

```bash
vpnprobe ping 'vless://...'
vpnprobe ping 'tg://proxy?...' --dc ALL
vpnprobe ping 'tg://webproxy?server=...&secret=...'
vpnprobe subscription 'https://example.com/subscription'
# Short alias:
vpnprobe sub 'https://example.com/subscription'
```

`vpnprobe subscription` downloads a subscription, decodes whole-list Base64
when necessary, and prints one SS, VLESS, or Hysteria2 URL per line. Blank
lines, `#` comments, and entries it cannot use are skipped, including an entry
whose URL carries no server host and port; a nested `http://` or `https://`
entry is rejected, and so is a list with no usable entry. It does
not test the returned VPN URLs. The equivalent library function is the async
`fetch_subscription(url, settings)`, which returns the URLs without printing.

Telegram WEB proxies (`tg://webproxy` or `https://t.me/webproxy` links) have
no MTProto TCP port; traffic goes through an HTTPS/WebSocket carrier session to
a relay. TDLib cannot run that carrier itself, so `vpnprobe ping` checks these
links in-process with the
[mtproxy-bridge](https://github.com/UserN0tAdmin/mtproxy-bridge) library: for
each selected DC (`--dc`, default `ALL`) it opens a carrier session and requires
a `resPQ` answer to `req_pq_multi`. It needs neither TDLib nor any external
executable. Relays behind an anti-bot JavaScript challenge are not supported.

The library functions `ping_telegram_proxy(url, settings, timeout)` and
`verify_telegram_proxy(url, settings, logger)` accept both MTProto and WEB
proxy links and pick the check by link shape. `ping_telegram_proxy` returns a
`ProxyTestResult` and raises `ProxyCheckError` when no selected DC answers.
`identify()` canonicalizes both WEB link forms to
`https://t.me/webproxy?server=...&secret=...`, so they share one key ID.

`verify_key(url, settings, logger)` checks one direct VPN URL through a
disposable tunnel: connectivity, GeoIP, and latency. It does not measure speed.
`measure_speed(url, settings, logger)` is a separate, optional step that opens
its own tunnel and downloads `speed_test_url`; any failure yields an unknown
speed (`None`) instead of an exception. `verify_subscription(...,
speed_test=True)` measures every successfully verified entry and reports the
highest speed.

The process runs without root privileges. Runtime checks need outbound network
access and, depending on the protocol, the `xray-knife` executable, the
official `hysteria` client, and a loadable TDLib JSON library. Hysteria2 checks
use the native client with a disposable mode-0600 configuration and loopback
SOCKS5 listener. Temporary tunnel and TDLib state is removed after each check.

`vpnprobe check` checks all external runtime dependencies without contacting the
network. It reports the installed executable or library and its version when
available. For a missing dependency, it prints a short Debian 13 installation
instruction for the latest xray-knife, Hysteria, or packaged TDLib.

## Exit codes

`vpnprobe ping` first prints the decoded configuration, exactly as
`xray-knife parse` reports it, and then the probe verdict. Missing or
unusable `xray-knife` only removes those details; it never changes the
status.

`vpnprobe ping` returns `0` only when a request really succeeded through the
tunnel: the probe opens a disposable loopback SOCKS5 tunnel for the URL
(`xray-knife` for SS/VLESS/VMess/Trojan, the native client for Hysteria2) and
requires HTTP 204 from the connectivity endpoint. A check that ran and failed,
such as an unreachable server or a wrong key, returns `1`. A URL that cannot be
probed at all (unsupported scheme, missing host, port, or secret, malformed
syntax), an invalid option, or an unusable dependency returns `2` before any
probe starts. The exit codes of
`xray-knife` and `hysteria` are not trusted, because both exit `0` even when
their own checks fail.
