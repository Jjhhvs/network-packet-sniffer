"""Packet analyzer and safe payload inspector.

Coordinates IPv4, TCP, and UDP header parsing and provides sanitized
hexadecimal + ASCII payload previews that avoid exposing credentials or
sensitive application data.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import re
from typing import Dict, List, Optional, Tuple

from ip_parser import IPv4Header, parse_ipv4_header
from tcp_parser import TCPHeader, parse_tcp_header
from udp_parser import UDPHeader, parse_udp_header

# Limit payload previews so logs stay concise and private data is minimized.
DEFAULT_MAX_PREVIEW_BYTES = 64

# Patterns that indicate potential sensitive headers/parameters. Matching
# values are masked out before display or logging.
SENSITIVE_PATTERNS: Tuple[re.Pattern[bytes], ...] = (
    re.compile(rb"(?i)(authorization\s*:\s*)([^\r\n]+)"),
    re.compile(rb"(?i)(proxy-authorization\s*:\s*)([^\r\n]+)"),
    re.compile(rb"(?i)(cookie\s*:\s*)([^\r\n]+)"),
    re.compile(rb"(?i)(set-cookie\s*:\s*)([^\r\n]+)"),
    re.compile(rb"(?i)(x-api-key\s*:\s*)([^\r\n]+)"),
    re.compile(rb"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key)\s*[=:]\s*)([^\s&;\r\n]+)"),
    re.compile(rb"(?i)(pass\s+)([^\r\n]+)"),
    re.compile(rb"(?i)(bearer\s+)([A-Za-z0-9\-._~+/]+=*)"),
)


def sanitize_payload(payload: bytes, max_bytes: int = DEFAULT_MAX_PREVIEW_BYTES) -> Tuple[bytes, bool]:
    """Redact potential credential-like content and truncate payload bytes.

    Args:
        payload: Raw payload bytes from the transport/network layer.
        max_bytes: Maximum number of bytes to keep for inspection.

    Returns:
        A tuple ``(sanitized_bytes, was_redacted)``.
    """
    if not payload:
        return b"", False

    # Check the full payload up to a safe cap so redaction covers boundary cases.
    inspection_slice = bytes(payload[: max(max_bytes, 256)])
    redacted = False

    for pattern in SENSITIVE_PATTERNS:
        if pattern.search(inspection_slice):
            redacted = True
            inspection_slice = pattern.sub(rb"\1[REDACTED]", inspection_slice)

    return inspection_slice[:max_bytes], redacted


def to_safe_ascii(data: bytes) -> str:
    """Convert bytes into printable ASCII, replacing unsafe/binary bytes with '.'."""
    return "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in data)


def format_hex_dump(
    payload: bytes,
    max_bytes: int = DEFAULT_MAX_PREVIEW_BYTES,
    bytes_per_line: int = 16,
) -> Tuple[str, bool]:
    """Format payload bytes as a classic offset | hex | ASCII dump.

    Returns:
        A tuple ``(hex_dump_text, was_redacted)``.
    """
    if not payload:
        return "  (empty payload)", False

    preview, was_redacted = sanitize_payload(payload, max_bytes=max_bytes)
    lines: List[str] = []

    for offset in range(0, len(preview), bytes_per_line):
        chunk = preview[offset : offset + bytes_per_line]
        hex_part = " ".join(f"{byte:02X}" for byte in chunk)
        ascii_part = to_safe_ascii(chunk)
        lines.append(f"  {offset:04X}  {hex_part:<{bytes_per_line * 3 - 1}}  |{ascii_part}|")

    if len(payload) > len(preview) and not was_redacted:
        lines.append(f"  ... ({len(payload) - len(preview)} additional bytes omitted)")
    elif was_redacted:
        lines.append("  [Note: Potential sensitive data was redacted for safety.]")

    return "\n".join(lines), was_redacted


@dataclass
class AnalyzedPacket:
    """Complete analysis result for a single captured packet."""

    timestamp: str
    packet_number: int
    raw_length: int
    ip_header: Optional[IPv4Header] = None
    tcp_header: Optional[TCPHeader] = None
    udp_header: Optional[UDPHeader] = None
    payload: bytes = b""
    payload_preview_hex: str = ""
    payload_preview_ascii: str = ""
    payload_redacted: bool = False
    error: Optional[str] = None
    warnings: List[str] = field(default_factory=list)

    @property
    def protocol_name(self) -> str:
        """Return the highest-level identified protocol name."""
        if self.ip_header is None:
            return "UNKNOWN"
        return self.ip_header.protocol_name

    @property
    def src_ip(self) -> str:
        return self.ip_header.src_ip if self.ip_header else "N/A"

    @property
    def dst_ip(self) -> str:
        return self.ip_header.dst_ip if self.ip_header else "N/A"

    @property
    def src_port(self) -> Optional[int]:
        if self.tcp_header:
            return self.tcp_header.src_port
        if self.udp_header:
            return self.udp_header.src_port
        return None

    @property
    def dst_port(self) -> Optional[int]:
        if self.tcp_header:
            return self.tcp_header.dst_port
        if self.udp_header:
            return self.udp_header.dst_port
        return None

    @property
    def ttl(self) -> Optional[int]:
        return self.ip_header.ttl if self.ip_header else None

    @property
    def is_valid(self) -> bool:
        return self.error is None and self.ip_header is not None

    def to_metadata_dict(self) -> Dict[str, object]:
        """Return a flat metadata dictionary suitable for logging."""
        return {
            "packet_number": self.packet_number,
            "timestamp": self.timestamp,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "protocol": self.protocol_name,
            "length": self.ip_header.total_length if self.ip_header else self.raw_length,
            "ttl": self.ttl if self.ttl is not None else "",
            "src_port": self.src_port if self.src_port is not None else "",
            "dst_port": self.dst_port if self.dst_port is not None else "",
            "tcp_flags": self.tcp_header.flags_summary if self.tcp_header else "",
            "payload_length": len(self.payload),
            "payload_redacted": self.payload_redacted,
            "error": self.error or "",
        }

    def format_detailed(self, include_payload: bool = True, max_preview_bytes: int = DEFAULT_MAX_PREVIEW_BYTES) -> str:
        """Format a readable multi-line report for terminal display and TXT logs."""
        header = (
            f"[Packet #{self.packet_number}] {self.timestamp} | "
            f"Raw Size: {self.raw_length}B"
        )
        lines = [header]

        if self.error:
            lines.append(f"  Parse Error : {self.error}")
            return "\n".join(lines)

        if self.ip_header:
            lines.append(f"  IP Header   : {self.ip_header.format_summary()}")

        if self.tcp_header:
            lines.append(f"  TCP Header  : {self.tcp_header.format_summary()}")
        elif self.udp_header:
            lines.append(f"  UDP Header  : {self.udp_header.format_summary()}")
        elif self.ip_header:
            lines.append(
                f"  Transport   : {self.ip_header.protocol_name} "
                f"(non-TCP/UDP, Payload: {len(self.payload)}B)"
            )

        for warning in self.warnings:
            lines.append(f"  Warning     : {warning}")

        if include_payload:
            lines.append(f"  Payload ({len(self.payload)}B):")
            if self.payload:
                hex_dump, _ = format_hex_dump(self.payload, max_bytes=max_preview_bytes)
                lines.append(hex_dump)
            else:
                lines.append("    (no payload bytes)")

        return "\n".join(lines)


def analyze_packet(
    raw_data: bytes,
    packet_number: int = 1,
    timestamp: Optional[str] = None,
    max_preview_bytes: int = DEFAULT_MAX_PREVIEW_BYTES,
) -> AnalyzedPacket:
    """Parse and inspect a raw IPv4 packet safely without raising on malformed data.

    Args:
        raw_data: Raw packet bytes starting at the IPv4 header.
        packet_number: Sequential packet counter assigned by the capture session.
        timestamp: Optional ISO-like timestamp string. Defaults to local time.
        max_preview_bytes: Maximum payload bytes shown in hex/ASCII previews.

    Returns:
        An ``AnalyzedPacket`` containing parsed headers, safe payload previews,
        and any parse error or warning messages.
    """
    ts = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    packet_bytes = bytes(raw_data) if isinstance(raw_data, (bytes, bytearray, memoryview)) else b""

    result = AnalyzedPacket(
        timestamp=ts,
        packet_number=packet_number,
        raw_length=len(packet_bytes),
    )

    try:
        ip_header = parse_ipv4_header(packet_bytes)
    except (TypeError, ValueError) as exc:
        result.error = str(exc)
        return result

    result.ip_header = ip_header

    # Dispatch transport-layer parsing based on the IP protocol number.
    if ip_header.protocol == 6:  # TCP
        try:
            tcp_header = parse_tcp_header(ip_header.payload)
            result.tcp_header = tcp_header
            result.payload = tcp_header.payload
        except ValueError as exc:
            result.warnings.append(f"TCP parse failed: {exc}")
            result.payload = ip_header.payload
    elif ip_header.protocol == 17:  # UDP
        try:
            udp_header = parse_udp_header(ip_header.payload)
            result.udp_header = udp_header
            result.payload = udp_header.payload
        except ValueError as exc:
            result.warnings.append(f"UDP parse failed: {exc}")
            result.payload = ip_header.payload
    else:
        result.payload = ip_header.payload

    # Build sanitized payload previews (hex + safe ASCII).
    sanitized, was_redacted = sanitize_payload(result.payload, max_bytes=max_preview_bytes)
    result.payload_redacted = was_redacted
    result.payload_preview_hex = " ".join(f"{byte:02X}" for byte in sanitized)
    result.payload_preview_ascii = to_safe_ascii(sanitized)

    return result
