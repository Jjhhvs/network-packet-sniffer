"""TCP header parser for the Network Packet Sniffer.

Extracts TCP ports, sequence/acknowledgment numbers, header length, flags,
window size, checksum, urgent pointer, and payload bytes.
"""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Dict, List, Tuple

MIN_TCP_HEADER_LENGTH = 20

# Ordered TCP flag definitions (bit mask, short name).
TCP_FLAG_BITS: Tuple[Tuple[int, str], ...] = (
    (0x80, "CWR"),
    (0x40, "ECE"),
    (0x20, "URG"),
    (0x10, "ACK"),
    (0x08, "PSH"),
    (0x04, "RST"),
    (0x02, "SYN"),
    (0x01, "FIN"),
)

# Common TCP service labels for beginner-friendly packet output.
WELL_KNOWN_TCP_PORTS: Dict[int, str] = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    465: "SMTPS",
    587: "SMTP-SUB",
    993: "IMAPS",
    995: "POP3S",
    3306: "MYSQL",
    3389: "RDP",
    5432: "POSTGRES",
    8080: "HTTP-ALT",
}


def get_tcp_service_name(port: int) -> str:
    """Return a common service name for a TCP port, or an empty string."""
    return WELL_KNOWN_TCP_PORTS.get(port, "")


def decode_tcp_flags(flags_byte: int) -> Dict[str, bool]:
    """Decode the 8-bit TCP flags field into a dictionary of booleans."""
    return {name: bool(flags_byte & mask) for mask, name in TCP_FLAG_BITS}


@dataclass(frozen=True)
class TCPHeader:
    """Structured representation of a parsed TCP segment header."""

    src_port: int
    dst_port: int
    sequence: int
    acknowledgment: int
    header_length: int
    flags_raw: int
    flags: Dict[str, bool]
    window_size: int
    checksum: int
    urgent_pointer: int
    payload: bytes

    @property
    def active_flags(self) -> List[str]:
        """Return the list of active TCP flag names in standard order."""
        return [name for _, name in TCP_FLAG_BITS if self.flags.get(name, False)]

    @property
    def flags_summary(self) -> str:
        """Return a readable comma-separated list of active TCP flags."""
        active = self.active_flags
        return ", ".join(active) if active else "NONE"

    @property
    def service_hint(self) -> str:
        """Return a likely application protocol hint based on port numbers."""
        return (
            get_tcp_service_name(self.dst_port)
            or get_tcp_service_name(self.src_port)
        )

    def to_dict(self) -> Dict[str, object]:
        """Serialize TCP header metadata into a flat dictionary."""
        return {
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "sequence": self.sequence,
            "acknowledgment": self.acknowledgment,
            "header_length": self.header_length,
            "flags_raw": self.flags_raw,
            "flags": self.flags_summary,
            "window_size": self.window_size,
            "checksum": self.checksum,
            "urgent_pointer": self.urgent_pointer,
            "service_hint": self.service_hint,
            "payload_length": len(self.payload),
        }

    def format_summary(self) -> str:
        """Return a concise one-line summary of the TCP header."""
        service = f" ({self.service_hint})" if self.service_hint else ""
        return (
            f"TCP {self.src_port} -> {self.dst_port}{service} | "
            f"Flags: [{self.flags_summary}] | "
            f"Seq: {self.sequence} | Ack: {self.acknowledgment} | "
            f"Win: {self.window_size} | Payload: {len(self.payload)}B"
        )


def parse_tcp_header(raw_data: bytes) -> TCPHeader:
    """Parse a TCP header from raw transport-layer bytes.

    Args:
        raw_data: Raw bytes starting at the TCP header.

    Returns:
        A ``TCPHeader`` dataclass containing parsed fields and payload bytes.

    Raises:
        TypeError: If ``raw_data`` is not bytes-like.
        ValueError: If the data is too short or the TCP data offset is invalid.
    """
    if not isinstance(raw_data, (bytes, bytearray, memoryview)):
        raise TypeError("raw_data must be a bytes-like object.")

    segment = bytes(raw_data)
    if len(segment) < MIN_TCP_HEADER_LENGTH:
        raise ValueError(
            f"Segment too short for TCP header: expected at least "
            f"{MIN_TCP_HEADER_LENGTH} bytes, got {len(segment)}."
        )

    # Unpack the fixed 20-byte TCP header in network byte order (big-endian).
    (
        src_port,
        dst_port,
        sequence,
        acknowledgment,
        offset_reserved,
        flags_byte,
        window_size,
        checksum,
        urgent_pointer,
    ) = struct.unpack("!HHLLBBHHH", segment[:MIN_TCP_HEADER_LENGTH])

    data_offset = offset_reserved >> 4
    header_length = data_offset * 4

    if header_length < MIN_TCP_HEADER_LENGTH:
        raise ValueError(
            f"Invalid TCP data offset ({data_offset}): header length "
            f"{header_length} bytes is below minimum {MIN_TCP_HEADER_LENGTH}."
        )

    if header_length > len(segment):
        raise ValueError(
            f"Truncated TCP header: header length is {header_length} bytes, "
            f"but only {len(segment)} bytes are available."
        )

    flags = decode_tcp_flags(flags_byte)
    payload = segment[header_length:]

    return TCPHeader(
        src_port=src_port,
        dst_port=dst_port,
        sequence=sequence,
        acknowledgment=acknowledgment,
        header_length=header_length,
        flags_raw=flags_byte,
        flags=flags,
        window_size=window_size,
        checksum=checksum,
        urgent_pointer=urgent_pointer,
        payload=payload,
    )
