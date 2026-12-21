"""UDP header parser for the Network Packet Sniffer.

Extracts UDP source/destination ports, datagram length, checksum, and payload
bytes using Python's standard-library ``struct`` module.
"""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Dict

UDP_HEADER_LENGTH = 8

# Common UDP service labels for beginner-friendly packet output.
WELL_KNOWN_UDP_PORTS: Dict[int, str] = {
    53: "DNS",
    67: "DHCP-SERVER",
    68: "DHCP-CLIENT",
    69: "TFTP",
    123: "NTP",
    137: "NETBIOS-NS",
    138: "NETBIOS-DGM",
    161: "SNMP",
    162: "SNMP-TRAP",
    500: "IKE",
    514: "SYSLOG",
    520: "RIP",
    1900: "SSDP",
    5353: "mDNS",
}


def get_udp_service_name(port: int) -> str:
    """Return a common service name for a UDP port, or an empty string."""
    return WELL_KNOWN_UDP_PORTS.get(port, "")


@dataclass(frozen=True)
class UDPHeader:
    """Structured representation of a parsed UDP datagram header."""

    src_port: int
    dst_port: int
    length: int
    checksum: int
    payload: bytes

    @property
    def payload_length(self) -> int:
        """Return the number of payload bytes extracted from the datagram."""
        return len(self.payload)

    @property
    def service_hint(self) -> str:
        """Return a likely application protocol hint based on port numbers."""
        return (
            get_udp_service_name(self.dst_port)
            or get_udp_service_name(self.src_port)
        )

    def to_dict(self) -> Dict[str, object]:
        """Serialize UDP header metadata into a flat dictionary."""
        return {
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "length": self.length,
            "checksum": self.checksum,
            "service_hint": self.service_hint,
            "payload_length": self.payload_length,
        }

    def format_summary(self) -> str:
        """Return a concise one-line summary of the UDP header."""
        service = f" ({self.service_hint})" if self.service_hint else ""
        return (
            f"UDP {self.src_port} -> {self.dst_port}{service} | "
            f"Len: {self.length}B | Payload: {self.payload_length}B | "
            f"Checksum: 0x{self.checksum:04X}"
        )


def parse_udp_header(raw_data: bytes) -> UDPHeader:
    """Parse a UDP header from raw transport-layer bytes.

    Args:
        raw_data: Raw bytes starting at the UDP header.

    Returns:
        A ``UDPHeader`` dataclass containing parsed fields and payload bytes.

    Raises:
        TypeError: If ``raw_data`` is not bytes-like.
        ValueError: If the datagram is too short or declares an invalid length.
    """
    if not isinstance(raw_data, (bytes, bytearray, memoryview)):
        raise TypeError("raw_data must be a bytes-like object.")

    datagram = bytes(raw_data)
    if len(datagram) < UDP_HEADER_LENGTH:
        raise ValueError(
            f"Datagram too short for UDP header: expected at least "
            f"{UDP_HEADER_LENGTH} bytes, got {len(datagram)}."
        )

    # Unpack the fixed 8-byte UDP header in network byte order (big-endian).
    src_port, dst_port, length, checksum = struct.unpack(
        "!HHHH", datagram[:UDP_HEADER_LENGTH]
    )

    if length < UDP_HEADER_LENGTH:
        raise ValueError(
            f"Invalid UDP length field ({length}): minimum valid length is "
            f"{UDP_HEADER_LENGTH} bytes."
        )

    # Respect the declared UDP length when it fits inside the captured buffer.
    payload_end = length if length <= len(datagram) else len(datagram)
    payload = datagram[UDP_HEADER_LENGTH:payload_end]

    return UDPHeader(
        src_port=src_port,
        dst_port=dst_port,
        length=length,
        checksum=checksum,
        payload=payload,
    )
