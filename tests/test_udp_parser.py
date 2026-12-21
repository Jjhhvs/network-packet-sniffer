"""Unit tests for UDP header parsing (udp_parser.py)."""

from pathlib import Path
import struct
import sys

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from packet_analyzer import analyze_packet
from sample_packets import build_ipv4_packet, build_udp_datagram
from udp_parser import get_udp_service_name, parse_udp_header


def test_parse_valid_udp_dns_datagram() -> None:
    payload = b"\x1a\x2b\x01\x00example-dns-query"
    datagram = build_udp_datagram(
        src_ip="192.168.1.15",
        dst_ip="8.8.8.8",
        src_port=54321,
        dst_port=53,
        payload=payload,
    )

    header = parse_udp_header(datagram)

    assert header.src_port == 54321
    assert header.dst_port == 53
    assert header.length == 8 + len(payload)
    assert header.payload == payload
    assert header.payload_length == len(payload)
    assert header.service_hint == "DNS"


def test_parse_udp_empty_payload() -> None:
    datagram = build_udp_datagram("127.0.0.1", "127.0.0.1", 50000, 123, b"")
    header = parse_udp_header(datagram)

    assert header.length == 8
    assert header.payload == b""
    assert header.payload_length == 0
    assert header.service_hint == "NTP"


def test_parse_udp_trims_trailing_padding() -> None:
    payload = b"hello-udp"
    datagram = build_udp_datagram("10.0.0.1", "10.0.0.2", 4000, 5353, payload)
    padded = datagram + (b"\x00" * 12)

    header = parse_udp_header(padded)

    assert header.payload == payload
    assert header.payload_length == len(payload)
    assert header.service_hint == "mDNS"


def test_udp_service_name_and_summary() -> None:
    assert get_udp_service_name(53) == "DNS"
    assert get_udp_service_name(123) == "NTP"
    assert get_udp_service_name(49999) == ""

    datagram = build_udp_datagram("192.168.1.2", "8.8.4.4", 53000, 53, b"dns")
    header = parse_udp_header(datagram)

    data = header.to_dict()
    assert data["src_port"] == 53000
    assert data["dst_port"] == 53
    assert data["payload_length"] == 3

    summary = header.format_summary()
    assert "UDP 53000 -> 53 (DNS)" in summary


def test_parse_udp_rejects_short_datagram() -> None:
    with pytest.raises(ValueError, match="too short"):
        parse_udp_header(b"\x00\x35\x00\x35")


def test_parse_udp_rejects_invalid_length_field() -> None:
    bad = struct.pack("!HHHH", 1234, 53, 4, 0)
    with pytest.raises(ValueError, match="Invalid UDP length"):
        parse_udp_header(bad)


def test_parse_udp_rejects_non_bytes_input() -> None:
    with pytest.raises(TypeError, match="bytes-like"):
        parse_udp_header(["bad"])  # type: ignore[arg-type]


def test_analyze_packet_end_to_end_udp() -> None:
    udp = build_udp_datagram("192.168.1.15", "8.8.8.8", 54321, 53, b"\x00\x01test")
    raw = build_ipv4_packet("192.168.1.15", "8.8.8.8", 17, udp, ttl=64)

    analyzed = analyze_packet(raw, packet_number=3)

    assert analyzed.is_valid is True
    assert analyzed.protocol_name == "UDP"
    assert analyzed.src_port == 54321
    assert analyzed.dst_port == 53
    assert analyzed.payload == b"\x00\x01test"
    # Non-printable bytes are safely replaced with '.' in ASCII preview.
    assert analyzed.payload_preview_ascii == "..test"
