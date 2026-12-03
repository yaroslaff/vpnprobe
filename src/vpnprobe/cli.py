"""vpnprobe command-line interface."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

from vpnprobe import __version__
from vpnprobe.config import Settings
from vpnprobe.diagnostics import check_dependencies, print_dependency_check
from vpnprobe.errors import NodeSelectionError, ProbeError
from vpnprobe.genconf import FORMATS, GenconfOptions, genconf
from vpnprobe.installer import run_setup
from vpnprobe.ping import PingOptions, ping
from vpnprobe.subscription import fetch_subscription
from vpnprobe.xray_config import DEFAULT_LISTEN, DEFAULT_SOCKS_PORT

VIA_HELP = "reach the VPN server through this SOCKS5 proxy (socks5://host:port); needs xray"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vpnprobe", description=f"vpnprobe {__version__}")
    parser.add_argument("--version", action="version", version=f"vpnprobe {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    ping_parser = commands.add_parser("ping", help="test one VPN or MTProto proxy URL")
    ping_parser.add_argument("url")
    ping_parser.add_argument("--timeout", type=float, metavar="SECONDS")
    ping_parser.add_argument("-s", "--speedtest", action="store_true")
    ping_parser.add_argument("--dc", metavar="1|2|3|4|5|ALL")
    ping_parser.add_argument("--via", metavar="SOCKS5_URL", help=VIA_HELP)
    ping_parser.add_argument("--xray-knife", default="xray-knife", metavar="PATH")
    ping_parser.add_argument("--hysteria", default="hysteria", metavar="PATH")
    ping_parser.add_argument("--xray", default="xray", metavar="PATH")
    ping_parser.add_argument("--tdjson-library", default="", metavar="PATH")
    subscription_parser = commands.add_parser(
        "subscription",
        aliases=["sub"],
        help="download and print VPN URLs from a subscription",
    )
    subscription_parser.add_argument("url")
    genconf_parser = commands.add_parser(
        "genconf",
        help="print a client configuration with a SOCKS5 inbound for a VPN or subscription URL",
    )
    genconf_parser.add_argument("url", help="VPN node URL or subscription URL")
    genconf_parser.add_argument(
        "-f", "--format", choices=FORMATS, default="xray", help="configuration format"
    )
    selection = genconf_parser.add_mutually_exclusive_group()
    selection.add_argument(
        "-i",
        "--index",
        type=int,
        metavar="N",
        help="live subscription node to use, from 0 (default random)",
    )
    selection.add_argument(
        "--hour",
        action="store_true",
        help="use the live subscription node at the current hour modulo their count",
    )
    genconf_parser.add_argument("--timeout", type=float, metavar="SECONDS")
    genconf_parser.add_argument("--via", metavar="SOCKS5_URL", help=VIA_HELP)
    genconf_parser.add_argument(
        "-p", "--port", type=int, default=DEFAULT_SOCKS_PORT, help="SOCKS5 port (default 1080)"
    )
    genconf_parser.add_argument(
        "-l", "--listen", default=DEFAULT_LISTEN, help="SOCKS5 address (default 127.0.0.1)"
    )
    genconf_parser.add_argument(
        "-v", "--verbose", action="store_true", help="describe the configuration on stderr"
    )
    genconf_parser.add_argument("--xray-knife", default="xray-knife", metavar="PATH")
    genconf_parser.add_argument("--hysteria", default="hysteria", metavar="PATH")
    genconf_parser.add_argument("--xray", default="xray", metavar="PATH")
    check_parser = commands.add_parser("check", help="check external runtime dependencies")
    check_parser.add_argument("--xray-knife", default="xray-knife", metavar="PATH")
    check_parser.add_argument("--hysteria", default="hysteria", metavar="PATH")
    check_parser.add_argument("--xray", default="xray", metavar="PATH")
    check_parser.add_argument("--tdjson-library", default="", metavar="PATH")
    setup_parser = commands.add_parser(
        "setup", help="check and offer to install missing external runtime dependencies"
    )
    setup_parser.add_argument(
        "-y", "--yes", action="store_true", help="answer yes to every installation question"
    )
    setup_parser.add_argument(
        "--pin",
        action="store_true",
        help="install the tested pinned versions instead of the latest releases",
    )
    return parser


def main() -> None:
    args = build_parser().parse_args()
    try:
        if args.command == "check":
            code = print_dependency_check(
                check_dependencies(
                    xray_knife_path=args.xray_knife,
                    hysteria_path=args.hysteria,
                    xray_path=args.xray,
                    tdjson_library=args.tdjson_library,
                )
            )
            raise SystemExit(code)
        if args.command == "setup":
            raise SystemExit(run_setup(yes=args.yes, pin=args.pin))
        if args.command in {"subscription", "sub"}:
            configs = asyncio.run(fetch_subscription(args.url, Settings()))
            print("\n".join(configs))
            raise SystemExit(0)
        if args.command == "genconf":
            raise SystemExit(_genconf(args))
        code = asyncio.run(
            ping(
                args.url,
                PingOptions(
                    timeout=args.timeout,
                    speedtest=args.speedtest,
                    dc=args.dc,
                    xray_knife_path=args.xray_knife,
                    hysteria_path=args.hysteria,
                    tdjson_library=args.tdjson_library,
                    via=args.via,
                    xray_path=args.xray,
                ),
            )
        )
    except (ProbeError, OSError) as exc:
        print(f"ERROR_COMMAND {str(exc).strip() or type(exc).__name__}", file=sys.stderr)
        raise SystemExit(2) from None
    raise SystemExit(code)


def _report(line: str) -> None:
    print(line, file=sys.stderr, flush=True)


def _genconf(args: argparse.Namespace) -> int:
    options = GenconfOptions(
        format=args.format,
        port=args.port,
        listen=args.listen,
        index=args.index,
        hour=args.hour,
        timeout=args.timeout,
        xray_knife_path=args.xray_knife,
        hysteria_path=args.hysteria,
        via=args.via,
        xray_path=args.xray,
    )
    report = _report if args.verbose else None
    try:
        config = asyncio.run(genconf(args.url, options, report))
    except NodeSelectionError as exc:
        print(f"ERR {exc}", file=sys.stderr)
        return 1
    print(json.dumps(config, indent=2), flush=True)
    return 0
