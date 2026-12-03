from __future__ import annotations

import json
from pathlib import Path

import pytest

from vpnprobe.errors import ConfigurationError
from vpnprobe.xray_config import SocksUpstream, generate_xray_config, parse_socks_upstream

HYSTERIA = "hysteria2://pw@node.example:443?sni=node.example"


def test_parse_socks_upstream() -> None:
    assert parse_socks_upstream("socks5://127.0.0.1:40000") == SocksUpstream("127.0.0.1", 40000)
    assert parse_socks_upstream("socks5h://u%40x:p%3Aw@[::1]:1080/") == SocksUpstream(
        "::1", 1080, "u@x", "p:w"
    )
    for value in (
        "http://127.0.0.1:8080",
        "socks5://127.0.0.1",
        "socks5://127.0.0.1:99999",
        "socks5://127.0.0.1:1080/path",
        "socks5://127.0.0.1:1080?x=1",
    ):
        with pytest.raises(ConfigurationError, match="--via must be"):
            parse_socks_upstream(value)


def test_upstream_outbound_with_credentials() -> None:
    assert SocksUpstream("h", 1, "u", "p").outbound() == {
        "tag": "upstream",
        "protocol": "socks",
        "settings": {
            "servers": [{"address": "h", "port": 1, "users": [{"user": "u", "pass": "p"}]}]
        },
    }


async def test_via_chains_hysteria_outbound() -> None:
    config = await generate_xray_config(HYSTERIA, via="socks5://127.0.0.1:40000")
    proxy, upstream = config["outbounds"]
    assert proxy["streamSettings"]["sockopt"] == {"dialerProxy": "upstream"}
    assert upstream == {
        "tag": "upstream",
        "protocol": "socks",
        "settings": {"servers": [{"address": "127.0.0.1", "port": 40000}]},
    }


async def test_via_adds_stream_settings_to_xray_knife_outbound(tmp_path: Path) -> None:
    payload = json.dumps({"outbounds": [{"protocol": "shadowsocks", "tag": "proxy"}]})
    tool = tmp_path / "xray-knife"
    tool.write_text(f"#!/bin/sh\necho '{payload}'\n")
    tool.chmod(0o700)
    config = await generate_xray_config(
        "ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388",
        xray_knife_path=str(tool),
        via="socks5://127.0.0.1:40000",
    )
    assert config["outbounds"][0]["streamSettings"] == {"sockopt": {"dialerProxy": "upstream"}}
    assert [outbound["tag"] for outbound in config["outbounds"]] == ["proxy", "upstream"]


async def test_invalid_via_is_rejected_before_decoding() -> None:
    with pytest.raises(ConfigurationError, match="--via must be"):
        await generate_xray_config(HYSTERIA, via="socks5://nowhere")
