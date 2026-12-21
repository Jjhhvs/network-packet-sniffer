"""Unit tests for TCP header parsing and safe payload inspection."""

from pathlib import Path
import struct
import sys

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from packet_analyzer import analyze_packet, format_hex_dump, sanitize_payload
from sample_packets import (
    FLAG_ACK,
    FLAG_FIN,
    FLAG_PSH,
    FLAG_RST,
    FLAG_SYN,
    build_ipv4_packet,
    build_tcp_segment,
)
from tcp_parser import decode_tcp_flags, parse_tcp_header


def test_parse_tcp_syn_packet() -> None:
    segment = build_tcp_segment(
        src_ip="192.168.1.15",
        dst_ip="93.184.216.34",
        src_port=52410,
        dst_port=80,
        flags=FLAG_SYN,
        seq=1001,
        ack=0,
        window_size=65535,
    )

    header = parse_tcp_header(segment)

    assert header.src_port == 52410
    assert header.dst_port == 80
    assert header.sequence == 1001
    assert header.acknowledgment == 0
    assert header.header_length == 20
    assert header.window_size == 65535
    assert header.active_flags == ["SYN"]
    assert header.flags_summary == "SYN"
    assert header.service_hint == "HTTP"
    assert header.payload == b""


def test_parse_tcp_multiple_flags_and_payload() -> None:
    payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    segment = build_tcp_segment(
        src_ip="192.168.1.15",
        dst_ip="93.184.216.34",
        src_port=55000,
        dst_port=443,
        flags=FLAG_ACK | FLAG_PSH,
        payload=payload,
        seq=500,
        ack=700,
    )

    header = parse_tcp_header(segment)

    assert header.flags["ACK"] is True
    assert header.flags["PSH"] is True
    assert header.flags["SYN"] is False
    assert header.flags_summary == "ACK, PSH"
    assert header.service_hint == "HTTPS"
    assert header.payload == payload


def test_parse_tcp_with_options() -> None:
    options = b"\x02\x04\x05\xb4"  # MSS option (4 bytes)
    payload = b"payload-after-options"
    segment = build_tcp_segment(
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=40000,
        dst_port=22,
        flags=FLAG_SYN | FLAG_ACK,
        payload=payload,
        options=options,
    )

    header = parse_tcp_header(segment)

    assert header.header_length == 24
    assert header.service_hint == "SSH"
    assert header.payload == payload


def test_decode_all_tcp_flags() -> None:
    flags = decode_tcp_flags(0xFF)
    assert all(flags.values())
    assert len(flags) == 8

    rst_fin = decode_tcp_flags(FLAG_RST | FLAG_FIN)
    assert rst_fin["RST"] is True
    assert rst_fin["FIN"] is True
    assert rst_fin["ACK"] is False


def test_parse_tcp_rejects_short_segment() -> None:
    with pytest.raises(ValueError, match="too short"):
        parse_tcp_header(b"\x00" * 10)


def test_parse_tcp_rejects_invalid_data_offset() -> None:
    # Data offset = 3 (12 bytes < minimum 20)
    bad = struct.pack("!HHLLBBHHH", 1234, 80, 0, 0, 3 << 4, FLAG_SYN, 1024, 0, 0)
    with pytest.raises(ValueError, match="Invalid TCP data offset"):
        parse_tcp_header(bad)


def test_parse_tcp_rejects_truncated_options() -> None:
    # Data offset = 6 (24 bytes), only 20 bytes provided.
    bad = struct.pack("!HHLLBBHHH", 1234, 80, 0, 0, 6 << 4, FLAG_SYN, 1024, 0, 0)
    with pytest.raises(ValueError, match="Truncated TCP header"):
        parse_tcp_header(bad)


def test_parse_tcp_rejects_non_bytes_input() -> None:
    with pytest.raises(TypeError, match="bytes-like"):
        parse_tcp_header(12345)  # type: ignore[arg-type]


def test_payload_redaction_masks_sensitive_headers() -> None:
    raw_payload = b"GET /api HTTP/1.1\r\nAuthorization: Bearer SECRET_TEST_VALUE\r\n\r\n"
    sanitized, was_redacted = sanitize_payload(raw_payload, max_bytes=128)

    assert was_redacted is True
    assert b"SECRET_TEST_VALUE" not in sanitized
    assert b"[REDACTED]" in sanitized

    dump_text, dump_redacted = format_hex_dump(raw_payload, max_bytes=128)
    assert dump_redacted is True
    assert "SECRET_TEST_VALUE" not in dump_text
    assert "redacted for safety" in dump_text


def test_analyze_packet_end_to_end_tcp() -> None:
    tcp = build_tcp_segment("192.168.1.5", "93.184.216.34", 51000, 80, FLAG_PSH | FLAG_ACK, b"Hello!")
    raw = build_ipv4_packet("192.168.1.5", "93.184.216.34", 6, tcp, ttl=64)

    analyzed = analyze_packet(raw, packet_number=7)

    assert analyzed.is_valid is True
    assert analyzed.packet_number == 7
    assert analyzed.protocol_name == "TCP"
    assert analyzed.src_ip == "192.168.1.5"
    assert analyzed.dst_ip == "93.184.216.34"
    assert analyzed.src_port == 51000
    assert analyzed.dst_port == 80
    assert analyzed.ttl == 64
    assert analyzed.payload == b"Hello!"
    assert "Hello!" in analyzed.payload_preview_ascii
