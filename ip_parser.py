"""IPv4 header parser for the Network Packet Sniffer.

Extracts standard IPv4 header fields from raw packet bytes using Python's
standard-library ``struct`` and ``socket`` modules.
"""

from __future__ import annotations

from dataclasses import dataclass
import socket
import struct
from typing import Dict

MIN_IPV4_HEADER_LENGTH = 20

# Mapping of common IANA IP protocol numbers to readable names.
PROTOCOL_NAMES: Dict[int, str] = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    41: "IPv6",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    89: "OSPF",
}


def get_protocol_name(protocol_number: int) -> str:
    """Return a human-readable protocol name for an IP protocol number."""
    return PROTOCOL_NAMES.get(protocol_number, f"OTHER({protocol_number})")


@dataclass(frozen=True)
class IPv4Header:
    """Structured representation of a parsed IPv4 packet header."""

    version: int
    header_length: int
    tos: int
    total_length: int
    identification: int
    flags: int
    fragment_offset: int
    ttl: int
    protocol: int
    protocol_name: str
    checksum: int
    src_ip: str
    dst_ip: str
    payload: bytes

    @property
    def dont_fragment(self) -> bool:
        """Return True if the Don't Fragment (DF) bit is set."""
        return bool(self.flags & 0x2)

    @property
    def more_fragments(self) -> bool:
        """Return True if the More Fragments (MF) bit is set."""
        return bool(self.flags & 0x1)

    def to_dict(self) -> Dict[str, object]:
        """Serialize header metadata into a JSON/CSV-friendly dictionary."""
        return {
            "version": self.version,
            "header_length": self.header_length,
            "tos": self.tos,
            "total_length": self.total_length,
            "identification": self.identification,
            "flags": self.flags,
            "fragment_offset": self.fragment_offset,
            "ttl": self.ttl,
            "protocol": self.protocol,
            "protocol_name": self.protocol_name,
            "checksum": self.checksum,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "payload_length": len(self.payload),
        }

    def format_summary(self) -> str:
        """Return a concise one-line summary of the IPv4 header."""
        return (
            f"IPv4 {self.src_ip} -> {self.dst_ip} | "
            f"Proto: {self.protocol_name} ({self.protocol}) | "
            f"Len: {self.total_length}B | TTL: {self.ttl}"
        )


def parse_ipv4_header(raw_data: bytes) -> IPv4Header:
    """Parse an IPv4 header from raw packet bytes.

    Args:
        raw_data: Raw packet bytes starting at the IPv4 header.

    Returns:
        An ``IPv4Header`` dataclass containing parsed fields and payload bytes.

    Raises:
        TypeError: If ``raw_data`` is not bytes-like.
        ValueError: If the packet is too short, not IPv4, or has invalid lengths.
    """
    if not isinstance(raw_data, (bytes, bytearray, memoryview)):
        raise TypeError("raw_data must be a bytes-like object.")

    packet = bytes(raw_data)
    if len(packet) < MIN_IPV4_HEADER_LENGTH:
        raise ValueError(
            f"Packet too short for IPv4 header: expected at least "
            f"{MIN_IPV4_HEADER_LENGTH} bytes, got {len(packet)}."
        )

    # Unpack the fixed 20-byte IPv4 header in network byte order (big-endian).
    (
        version_ihl,
        tos,
        total_length,
        identification,
        flags_fragment,
        ttl,
        protocol,
        checksum,
        src_addr,
        dst_addr,
    ) = struct.unpack("!BBHHHBBH4s4s", packet[:MIN_IPV4_HEADER_LENGTH])

    version = version_ihl >> 4
    ihl = version_ihl & 0x0F
    header_length = ihl * 4

    if version != 4:
        raise ValueError(f"Unsupported IP version: expected IPv4 (4), got {version}.")

    if header_length < MIN_IPV4_HEADER_LENGTH:
        raise ValueError(
            f"Invalid IPv4 header length (IHL={ihl}): {header_length} bytes "
            f"(minimum is {MIN_IPV4_HEADER_LENGTH})."
        )

    if header_length > len(packet):
        raise ValueError(
            f"Truncated IPv4 header: header length is {header_length} bytes, "
            f"but only {len(packet)} bytes are available."
        )

    if total_length < header_length:
        raise ValueError(
            f"Invalid IPv4 total length ({total_length}) is smaller than "
            f"header length ({header_length})."
        )

    # Trim any trailing link-layer padding if total_length fits within the buffer.
    packet_end = total_length if total_length <= len(packet) else len(packet)
    payload = packet[header_length:packet_end]

    flags = (flags_fragment >> 13) & 0x07
    fragment_offset = flags_fragment & 0x1FFF

    src_ip = socket.inet_ntoa(src_addr)
    dst_ip = socket.inet_ntoa(dst_addr)
    protocol_name = get_protocol_name(protocol)

    return IPv4Header(
        version=version,
        header_length=header_length,
        tos=tos,
        total_length=total_length,
        identification=identification,
        flags=flags,
        fragment_offset=fragment_offset,
        ttl=ttl,
        protocol=protocol,
        protocol_name=protocol_name,
        checksum=checksum,
        src_ip=src_ip,
        dst_ip=dst_ip,
        payload=payload,
    )
