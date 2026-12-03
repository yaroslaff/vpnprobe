from __future__ import annotations

import importlib
import json
import sys
from datetime import datetime
from pathlib import Path

import pytest

from vpnprobe import cli
from vpnprobe.errors import ConfigurationError, NodeSelectionError, ProbeError
from vpnprobe.genconf import (
    GenconfOptions,
    genconf,
    generate_hysteria_config,
    node_label,
    select_index,
)
from vpnprobe.xray_config import generate_xray_config

genconf_module = importlib.import_module("vpnprobe.genconf")

GECKO = (
    "hysteria2://00000000-0000-4000-8000-000000000000@swe1.example:443"
    "?obfs=gecko&obfs-password=pw&security=tls&sni=swe1.example#swe1"
)
VLESS = "vless://id@example.com:443?security=reality"


def fake_xray_knife(tmp_path: Path, body: str) -> str:
    path = tmp_path / "xray-knife"
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(0o700)
    return str(path)


async def test_hysteria2_gecko_maps_to_salamander_with_packet_size() -> None:
    config = await generate_xray_config(GECKO, port=1081)
    assert config["inbounds"] == [
        {
            "tag": "socks",
            "listen": "127.0.0.1",
            "port": 1081,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
        }
    ]
    (outbound,) = config["outbounds"]
    assert outbound["settings"] == {"version": 2, "address": "swe1.example", "port": 443}
    stream = outbound["streamSettings"]
    assert stream["hysteriaSettings"] == {
        "version": 2,
        "auth": "00000000-0000-4000-8000-000000000000",
    }
    assert stream["tlsSettings"] == {"serverName": "swe1.example"}
    assert stream["finalmask"] == {
        "udp": [{"type": "salamander", "settings": {"password": "pw", "packetSize": "512-1200"}}]
    }


async def test_hysteria2_tls_options_and_plain_salamander() -> None:
    config = await generate_xray_config(
        "hysteria2://p%3Aa@[2001:db8::1]:443?insecure=1&pinSHA256=ab:cd"
        "&obfs=salamander&obfs-password=x"
    )
    stream = config["outbounds"][0]["streamSettings"]
    assert config["outbounds"][0]["settings"]["address"] == "2001:db8::1"
    assert stream["hysteriaSettings"]["auth"] == "p:a"
    assert stream["tlsSettings"] == {"allowInsecure": True, "pinnedPeerCertSha256": "ab:cd"}
    assert stream["finalmask"]["udp"][0]["settings"] == {"password": "x"}
    plain = await generate_xray_config("hysteria2://p@example.com:443")
    plain_stream = plain["outbounds"][0]["streamSettings"]
    assert plain_stream["tlsSettings"] == {"serverName": "example.com"}
    assert "finalmask" not in plain_stream


async def test_other_schemes_use_xray_knife_outbounds(tmp_path: Path) -> None:
    payload = json.dumps(
        {"inbounds": [{"port": 1080}], "outbounds": [{"protocol": "vless", "tag": "proxy"}]}
    )
    tool = fake_xray_knife(tmp_path, f"echo '{payload}'")
    config = await generate_xray_config(VLESS, port=2000, listen="0.0.0.0", xray_knife_path=tool)
    assert config["outbounds"] == [{"protocol": "vless", "tag": "proxy"}]
    assert config["inbounds"][0]["port"] == 2000
    assert config["inbounds"][0]["listen"] == "0.0.0.0"


@pytest.mark.parametrize(
    ("body", "error", "message"),
    (
        (
            "echo 'Error: invalid xray protocol' >&2; echo usage >&2; exit 1",
            ConfigurationError,
            "rejected the URL: Error: invalid xray protocol$",
        ),
        ("echo not-json", ProbeError, "malformed JSON"),
        ("echo '{\"outbounds\": []}'", ProbeError, "no outbound"),
        ("sleep 5", ProbeError, "within 0.1s"),
    ),
)
async def test_xray_knife_failures(
    tmp_path: Path, body: str, error: type[Exception], message: str
) -> None:
    tool = fake_xray_knife(tmp_path, body)
    with pytest.raises(error, match=message):
        await generate_xray_config(VLESS, xray_knife_path=tool, parse_timeout=0.1)


async def test_rejected_inputs(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="port"):
        await generate_xray_config(GECKO, port=0)
    with pytest.raises(ConfigurationError, match="Unsupported URL scheme"):
        await generate_xray_config("tg://proxy?server=a&port=1&secret=00")
    with pytest.raises(ConfigurationError, match="obfs-password"):
        await generate_xray_config("hysteria2://p@example.com:443?obfs=gecko")
    with pytest.raises(ProbeError, match="Cannot start xray-knife"):
        await generate_xray_config(VLESS, xray_knife_path=str(tmp_path / "missing"))


@pytest.mark.parametrize("verbose", (False, True))
def test_cli_prints_only_the_config_on_stdout(
    verbose: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    argv = ["vpnprobe", "genconf", GECKO, "-p", "1090"] + (["-v"] if verbose else [])
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit) as result:
        cli.main()
    assert result.value.code == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["inbounds"][0]["port"] == 1090
    if verbose:
        assert captured.err == "SOCKS5 127.0.0.1:1090 -> hysteria2 swe1.example (swe1)\n"
    else:
        assert captured.err == ""


SUBSCRIPTION = "https://sub.example/list"
NODES = [
    "hysteria2://p@a.example:443#A",
    "vless://id@b.example:443",
    "hysteria2://p@c.example:443#C",
    "hysteria2://p@d.example:443#D",
]


def test_hysteria_format() -> None:
    config = generate_hysteria_config(GECKO, port=1090, listen="::1")
    assert config["socks5"] == {"listen": "[::1]:1090"}
    assert config["obfs"] == {"type": "gecko", "gecko": {"password": "pw"}}
    with pytest.raises(ConfigurationError, match="requires a Hysteria2 URL"):
        generate_hysteria_config(VLESS)
    with pytest.raises(ConfigurationError, match="port"):
        generate_hysteria_config(GECKO, port=70000)


def test_select_index() -> None:
    assert select_index(3, None, hour=True, now=datetime(2026, 1, 1, 14)) == 2
    assert select_index(3, 1, hour=False) == 1
    assert 0 <= select_index(3, None, hour=False) < 3
    with pytest.raises(NodeSelectionError, match="Index 3 is out of range for 3 live nodes"):
        select_index(3, 3, hour=False)
    with pytest.raises(NodeSelectionError, match=r"for 1 live node$"):
        select_index(1, 1, hour=False)


def test_node_label_hides_credentials() -> None:
    assert (
        node_label("hysteria2://secret@a.example:443#My%20node") == "hysteria2 a.example (My node)"
    )
    assert node_label("vless://secret@[::1:443") == "vless ?"


@pytest.fixture
def subscription(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    probed: list[str] = []

    async def fetch(url: str, _settings: object) -> list[str]:
        assert url == SUBSCRIPTION
        return NODES

    async def check(
        node: str, _settings: object, _timeout: float | None, *, via: str | None = None
    ) -> str | None:
        assert via is None
        probed.append(node)
        return "timed out" if "c.example" in node else None

    monkeypatch.setattr(genconf_module, "fetch_subscription", fetch)
    monkeypatch.setattr(genconf_module, "check_vpn", check)
    return probed


async def test_subscription_selects_live_hysteria_node(subscription: list[str]) -> None:
    lines: list[str] = []
    config = await genconf(SUBSCRIPTION, GenconfOptions(format="hysteria", index=1), lines.append)
    assert config["server"] == "d.example:443"
    assert sorted(subscription) == sorted(node for node in NODES if "hysteria2" in node)
    assert sorted(lines[:3]) == [
        "ERR hysteria2 c.example (C): timed out",
        "OK hysteria2 a.example (A)",
        "OK hysteria2 d.example (D)",
    ]
    assert lines[3:] == [
        "Selected node 1 of 2 live: hysteria2 d.example (D)",
        "SOCKS5 127.0.0.1:1080 -> hysteria2 d.example (D)",
    ]


async def test_subscription_xray_keeps_order_and_rejects_bad_index(
    subscription: list[str],
) -> None:
    config = await genconf(SUBSCRIPTION, GenconfOptions(index=0))
    assert config["outbounds"][0]["settings"]["address"] == "a.example"
    with pytest.raises(NodeSelectionError, match="Index 3 is out of range for 3 live nodes"):
        await genconf(SUBSCRIPTION, GenconfOptions(index=3))


async def test_subscription_without_live_nodes(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fetch(_url: str, _settings: object) -> list[str]:
        return ["vless://id@b.example:443"]

    async def dead(
        _node: str, _settings: object, _timeout: float | None, *, via: str | None = None
    ) -> str | None:
        return "refused"

    monkeypatch.setattr(genconf_module, "fetch_subscription", fetch)
    monkeypatch.setattr(genconf_module, "check_vpn", dead)
    with pytest.raises(NodeSelectionError, match="no Hysteria2 node"):
        await genconf(SUBSCRIPTION, GenconfOptions(format="hysteria"))
    with pytest.raises(NodeSelectionError, match="no live node"):
        await genconf(SUBSCRIPTION)


@pytest.mark.parametrize(
    ("options", "message"),
    (
        (GenconfOptions(format="yaml"), "Unsupported format"),  # type: ignore[arg-type]
        (GenconfOptions(timeout=0), "timeout"),
        (GenconfOptions(index=-1), "negative"),
        (GenconfOptions(index=1, hour=True), "mutually exclusive"),
        (GenconfOptions(port=0), "port"),
        (GenconfOptions(hour=True), "only to subscription URLs"),
    ),
)
async def test_genconf_rejects_options(options: GenconfOptions, message: str) -> None:
    with pytest.raises(ConfigurationError, match=message):
        await genconf(GECKO, options)


def test_cli_no_live_node_exits_1(
    subscription: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sys, "argv", ["vpnprobe", "genconf", SUBSCRIPTION, "-i", "5"])
    with pytest.raises(SystemExit) as result:
        cli.main()
    assert result.value.code == 1
    assert capsys.readouterr() == ("", "ERR Index 5 is out of range for 3 live nodes\n")


async def test_via_is_used_for_probes_and_config(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str | None] = []

    async def fetch(_url: str, _settings: object) -> list[str]:
        return ["hysteria2://p@a.example:443#A"]

    async def check(
        _node: str, _settings: object, _timeout: float | None, *, via: str | None = None
    ) -> str | None:
        seen.append(via)
        return None

    monkeypatch.setattr(genconf_module, "fetch_subscription", fetch)
    monkeypatch.setattr(genconf_module, "check_vpn", check)
    lines: list[str] = []
    via = "socks5://user:secret@127.0.0.1:40000"
    config = await genconf(SUBSCRIPTION, GenconfOptions(via=via), lines.append)
    assert seen == [via]
    assert config["outbounds"][1]["tag"] == "upstream"
    assert lines[-1] == "SOCKS5 127.0.0.1:1080 -> hysteria2 a.example (A) via 127.0.0.1:40000"
    assert "secret" not in "".join(lines)


async def test_via_rejects_native_hysteria_format() -> None:
    with pytest.raises(ConfigurationError, match="native Hysteria client"):
        await genconf(GECKO, GenconfOptions(format="hysteria", via="socks5://127.0.0.1:1"))
    with pytest.raises(ConfigurationError, match="--via must be"):
        await genconf(GECKO, GenconfOptions(via="socks5://127.0.0.1"))
