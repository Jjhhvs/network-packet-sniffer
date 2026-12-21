"""Unit tests for IPv4 header parsing (ip_parser.py)."""

from pathlib import Path
import struct
import sys

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ip_parser import get_protocol_name, parse_ipv4_header
from sample_packets import build_ipv4_packet


def test_parse_valid_ipv4_tcp_header() -> None:
    payload = b"hello-tcp"
    raw = build_ipv4_packet(
        src_ip="192.168.1.10",
        dst_ip="93.184.216.34",
        protocol=6,
        payload=payload,
        ttl=64,
        identification=1234,
        flags=0x2,
        tos=0x10,
    )

    header = parse_ipv4_header(raw)

    assert header.version == 4
    assert header.header_length == 20
    assert header.tos == 0x10
    assert header.total_length == 20 + len(payload)
    assert header.identification == 1234
    assert header.dont_fragment is True
    assert header.more_fragments is False
    assert header.fragment_offset == 0
    assert header.ttl == 64
    assert header.protocol == 6
    assert header.protocol_name == "TCP"
    assert header.src_ip == "192.168.1.10"
    assert header.dst_ip == "93.184.216.34"
    assert header.payload == payload


def test_parse_valid_ipv4_with_options() -> None:
    options = b"\x01\x01\x01\x00"  # 4-byte padded NOP options
    payload = b"opt-data"
    raw = build_ipv4_packet(
        src_ip="10.0.0.5",
        dst_ip="8.8.8.8",
        protocol=17,
        payload=payload,
        ttl=128,
        options=options,
    )

    header = parse_ipv4_header(raw)

    assert header.header_length == 24
    assert header.protocol_name == "UDP"
    assert header.ttl == 128
    assert header.total_length == 24 + len(payload)
    assert header.payload == payload


def test_parse_ipv4_trims_trailing_padding() -> None:
    payload = b"abc"
    raw = build_ipv4_packet("127.0.0.1", "127.0.0.1", 1, payload, ttl=64)
    padded = raw + (b"\x00" * 16)

    header = parse_ipv4_header(padded)

    assert header.protocol_name == "ICMP"
    assert header.payload == payload


def test_parse_ipv4_unknown_protocol_name() -> None:
    assert get_protocol_name(253) == "OTHER(253)"
    raw = build_ipv4_packet("192.0.2.1", "198.51.100.2", 89, b"ospf")
    header = parse_ipv4_header(raw)
    assert header.protocol_name == "OSPF"


def test_parse_ipv4_to_dict_and_summary() -> None:
    raw = build_ipv4_packet("192.168.0.1", "1.1.1.1", 17, b"1234", ttl=55)
    header = parse_ipv4_header(raw)

    metadata = header.to_dict()
    assert metadata["src_ip"] == "192.168.0.1"
    assert metadata["dst_ip"] == "1.1.1.1"
    assert metadata["ttl"] == 55
    assert metadata["payload_length"] == 4

    summary = header.format_summary()
    assert "192.168.0.1 -> 1.1.1.1" in summary
    assert "UDP" in summary
    assert "TTL: 55" in summary


def test_parse_ipv4_rejects_short_packet() -> None:
    with pytest.raises(ValueError, match="too short"):
        parse_ipv4_header(b"\x45\x00\x00\x14")


def test_parse_ipv4_rejects_non_ipv4_version() -> None:
    # Version 6 header nibble
    bad_packet = struct.pack("!BBHHHBBH4s4s", 0x65, 0, 20, 0, 0, 64, 6, 0, b"\x00" * 4, b"\x00" * 4)
    with pytest.raises(ValueError, match="Unsupported IP version"):
        parse_ipv4_header(bad_packet)


def test_parse_ipv4_rejects_invalid_ihl() -> None:
    # IHL = 4 (16 bytes < minimum 20)
    bad_packet = struct.pack("!BBHHHBBH4s4s", 0x44, 0, 20, 0, 0, 64, 6, 0, b"\x00" * 4, b"\x00" * 4)
    with pytest.raises(ValueError, match="Invalid IPv4 header length"):
        parse_ipv4_header(bad_packet)


def test_parse_ipv4_rejects_truncated_options_header() -> None:
    # IHL = 6 (24 bytes), but only 20 bytes present.
    bad_packet = struct.pack("!BBHHHBBH4s4s", 0x46, 0, 24, 0, 0, 64, 6, 0, b"\x00" * 4, b"\x00" * 4)
    with pytest.raises(ValueError, match="Truncated IPv4 header"):
        parse_ipv4_header(bad_packet)


def test_parse_ipv4_rejects_invalid_total_length() -> None:
    # total_length = 10 < header_length (20)
    bad_packet = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 10, 0, 0, 64, 6, 0, b"\x00" * 4, b"\x00" * 4)
    with pytest.raises(ValueError, match="total length"):
        parse_ipv4_header(bad_packet)


def test_parse_ipv4_rejects_non_bytes_input() -> None:
    with pytest.raises(TypeError, match="bytes-like"):
        parse_ipv4_header("not-bytes")  # type: ignore[arg-type]
