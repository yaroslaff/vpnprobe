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
each missing one: the latest `xray-knife`, official `hysteria`, and Xray-core
`xray` releases, verified against their published SHA-256 checksums, and the Debian TDLib
package. As root it installs the executables into `/usr/local/bin` and TDLib
with apt. As an ordinary user it installs the executables into `~/.local/bin`
and prints the `sudo apt install` command for TDLib instead.

- `--yes` answers every question automatically. Without a terminal, setup
  installs nothing unless `--yes` is given.
- `--pin` installs the pinned versions (xray-knife 10.1.1, Hysteria 2.12.1,
  Xray-core 26.11.9)
  instead of the latest releases, and offers to replace an installed tool of a
  different version.

Setup ends with the `vpnprobe check` report and exits `0` only when every
dependency is available.

## Usage

```bash
vpnprobe ping 'vless://...'
vpnprobe ping 'tg://proxy?...' --dc ALL
vpnprobe ping 'tg://webproxy?server=...&secret=...'
vpnprobe ping 'vless://...' --via socks5://127.0.0.1:40000
vpnprobe subscription 'https://example.com/subscription'
# Short alias:
vpnprobe sub 'https://example.com/subscription'
vpnprobe genconf 'hysteria2://...' -p 1081 > xray.json
vpnprobe genconf -f hysteria --hour 'https://example.com/subscription' > hysteria.yaml
```

`vpnprobe subscription` downloads a subscription, decodes whole-list Base64
when necessary, and prints one SS, VLESS, or Hysteria2 URL per line. Blank
lines, `#` comments, and entries it cannot use are skipped, including an entry
whose URL carries no server host and port; a nested `http://` or `https://`
entry is rejected, and so is a list with no usable entry. It does
not test the returned VPN URLs. The equivalent library function is the async
`fetch_subscription(url, settings)`, which returns the URLs without printing.

`vpnprobe genconf` prints a client configuration with a SOCKS5 inbound on
`127.0.0.1:1080` (`-p` sets the port, `-l` the address) that forwards
everything to one VPN node. stdout carries only the JSON, so it can be
redirected straight into a file; `-v` reports progress and the chosen node on
stderr, without credentials.

- `-f xray` (default) prints an Xray configuration for an SS, VLESS, VMess,
  Trojan, or Hysteria2 URL. Hysteria2 outbounds are built by vpnprobe itself,
  because `xray-knife parse --json` drops their obfuscation and TLS options:
  `obfs=salamander` becomes a Salamander `finalmask` UDP mask, `obfs=gecko` the
  same mask with `packetSize` `512-1200` (Hysteria's default Gecko fragment
  sizes), `insecure=1` becomes `allowInsecure`, and `pinSHA256` becomes
  `pinnedPeerCertSha256`. These need a recent Xray-core with Hysteria and
  FinalMask support. Other schemes are decoded by `xray-knife parse --json`.
- `-f hysteria` prints a native Hysteria client configuration for a Hysteria2
  URL. It is JSON, which is also valid YAML.

The argument may also be an `http://` or `https://` subscription URL. Then
genconf downloads it, probes every entry (only Hysteria2 entries with
`-f hysteria`) in parallel exactly as `vpnprobe ping` does, and builds the
configuration for one live node. Live nodes keep their subscription order and
are numbered from `0`: `-i N` picks node `N`, `--hour` picks the current local
hour modulo the number of live nodes (at 14:00 with 3 live nodes, node `2`),
and without either a random live node is chosen. `--timeout` bounds each
probe. Without `--via` the probe uses xray-knife or the native Hysteria client,
so a live node is not a guarantee that the generated Xray configuration works
with it.

`--via socks5://[user:password@]host:port` (for `ping` and `genconf`) reaches
the VPN server through an upstream SOCKS5 proxy, for example a Cloudflare WARP
listener of wireproxy-awg for nodes that are unreachable from this address.
The generated Xray configuration gets a `socks` outbound tagged `upstream`, and
the VPN outbound dials through it with `streamSettings.sockopt.dialerProxy`.
Probes with `--via` run Xray-core (`xray`) with that very configuration, so they
test exactly what genconf prints, Hysteria2 obfuscation included. Hysteria2 is
UDP, so the upstream proxy must support SOCKS5 UDP ASSOCIATE. `--via` is not
available with `-f hysteria`, because the native client cannot use an upstream
proxy, nor for MTProto and WEB proxies.

genconf exits `0` with the configuration, `1` when the subscription has no
matching live node or `-i` is beyond the live nodes, and `2` for a local
problem (see [Exit codes](#exit-codes)). The equivalent library function is the
async `genconf(url, GenconfOptions(...), report)`; `generate_xray_config` and
`generate_hysteria_config` convert a single node URL.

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
official `hysteria` client, a loadable TDLib JSON library, and for `--via`
Xray-core. Hysteria2 checks
use the native client with a disposable mode-0600 configuration and loopback
SOCKS5 listener. Temporary tunnel and TDLib state is removed after each check.

`vpnprobe check` checks all external runtime dependencies without contacting the
network. It reports the installed executable or library and its version when
available. For a missing dependency, it prints a short Debian 13 installation
instruction for the latest xray-knife, Hysteria, or packaged TDLib.

## Exit codes

`ping` and `genconf` use one convention:

| Code | Meaning |
|------|---------|
| `0` | Success: the probe passed traffic, or genconf printed the configuration. |
| `1` | Our side works, but the VPN node or proxy does not: unreachable server, wrong key, no answering DC, no live subscription node. |
| `2` | A problem on our side, reported before or instead of a verdict: an input that cannot be probed (unsupported scheme, missing host, port, or secret, malformed syntax), an invalid option, a subscription that cannot be downloaded or parsed, a missing or unusable dependency (xray-knife, hysteria, xray, TDLib), or a crashed or hung TDLib helper. |

Errors with code `2` are printed to stderr as `ERROR_COMMAND <detail>`; node
failures with code `1` as `ERR <detail>`. Required executables are checked
before any probe starts, so a missing tool never makes a working node look
dead.

`vpnprobe ping` first prints the decoded configuration, exactly as
`xray-knife parse` reports it, and then the probe verdict. Unusable
`xray-knife parse` output only removes those details; it never changes the
status.

`vpnprobe ping` returns `0` only when a request really succeeded through the
tunnel: the probe opens a disposable loopback SOCKS5 tunnel for the URL
(`xray-knife` for SS/VLESS/VMess/Trojan, the native client for Hysteria2, or
`xray` with `--via`) and requires HTTP 204 from the connectivity endpoint. The
exit codes of `xray-knife` and `hysteria` are not trusted, because both exit
`0` even when their own checks fail.

`vpnprobe check` and `vpnprobe setup` exit `0` only when every dependency is
available and `1` otherwise.
