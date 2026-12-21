"""Realistic simulated IPv4/TCP/UDP/ICMP packets for offline testing and demos.

All packets in this module are synthetically constructed in memory with proper
network-byte-order headers and checksums so users can explore the sniffer
without administrator privileges or real network traffic.
"""

from __future__ import annotations

import socket
import struct
from typing import List

# TCP flag constants matching RFC 793 bit positions.
FLAG_FIN = 0x01
FLAG_SYN = 0x02
FLAG_RST = 0x04
FLAG_PSH = 0x08
FLAG_ACK = 0x10


def calculate_internet_checksum(data: bytes) -> int:
    """Compute the standard RFC 1071 16-bit one's-complement checksum."""
    if len(data) % 2 == 1:
        data += b"\x00"

    total = 0
    for i in range(0, len(data), 2):
        word = (data[i] << 8) + data[i + 1]
        total += word
        total = (total & 0xFFFF) + (total >> 16)

    return (~total) & 0xFFFF


def build_ipv4_packet(
    src_ip: str,
    dst_ip: str,
    protocol: int,
    payload: bytes,
    ttl: int = 64,
    identification: int = 1000,
    flags: int = 0x2,  # Don't Fragment (DF)
    tos: int = 0,
    options: bytes = b"",
) -> bytes:
    """Construct a valid IPv4 packet with calculated header checksum."""
    if len(options) % 4 != 0:
        raise ValueError("IPv4 options length must be a multiple of 4 bytes.")

    header_length = 20 + len(options)
    ihl = header_length // 4
    version_ihl = (4 << 4) | ihl
    total_length = header_length + len(payload)
    flags_fragment = (flags & 0x07) << 13
    src_bytes = socket.inet_aton(src_ip)
    dst_bytes = socket.inet_aton(dst_ip)

    header_without_checksum = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        tos,
        total_length,
        identification,
        flags_fragment,
        ttl,
        protocol,
        0,
        src_bytes,
        dst_bytes,
    ) + options

    checksum = calculate_internet_checksum(header_without_checksum)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        tos,
        total_length,
        identification,
        flags_fragment,
        ttl,
        protocol,
        checksum,
        src_bytes,
        dst_bytes,
    ) + options

    return header + payload


def build_tcp_segment(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    flags: int,
    payload: bytes = b"",
    seq: int = 1000,
    ack: int = 0,
    window_size: int = 64240,
    options: bytes = b"",
    urgent_pointer: int = 0,
) -> bytes:
    """Construct a valid TCP segment with pseudo-header checksum."""
    if len(options) % 4 != 0:
        raise ValueError("TCP options length must be a multiple of 4 bytes.")

    header_length = 20 + len(options)
    data_offset = (header_length // 4) << 4

    segment_without_checksum = struct.pack(
        "!HHLLBBHHH",
        src_port,
        dst_port,
        seq,
        ack,
        data_offset,
        flags,
        window_size,
        0,
        urgent_pointer,
    ) + options + payload

    pseudo_header = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
        0,
        6,  # TCP protocol number
        len(segment_without_checksum),
    )
    checksum = calculate_internet_checksum(pseudo_header + segment_without_checksum)

    header = struct.pack(
        "!HHLLBBHHH",
        src_port,
        dst_port,
        seq,
        ack,
        data_offset,
        flags,
        window_size,
        checksum,
        urgent_pointer,
    ) + options

    return header + payload


def build_udp_datagram(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes = b"",
) -> bytes:
    """Construct a valid UDP datagram with pseudo-header checksum."""
    length = 8 + len(payload)
    udp_without_checksum = struct.pack("!HHHH", src_port, dst_port, length, 0) + payload

    pseudo_header = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
        0,
        17,  # UDP protocol number
        length,
    )
    checksum = calculate_internet_checksum(pseudo_header + udp_without_checksum)
    if checksum == 0:
        checksum = 0xFFFF

    return struct.pack("!HHHH", src_port, dst_port, length, checksum) + payload


def _build_dns_query(domain: str, tx_id: int = 0x1A2B) -> bytes:
    """Build a minimal DNS A-record query payload."""
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in domain.split(".")) + b"\x00"
    question = labels + struct.pack("!HH", 1, 1)  # Type A, Class IN
    return header + question


def _build_dns_response(domain: str, answer_ip: str, tx_id: int = 0x1A2B) -> bytes:
    """Build a minimal DNS A-record response payload."""
    header = struct.pack("!HHHHHH", tx_id, 0x8180, 1, 1, 0, 0)
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in domain.split(".")) + b"\x00"
    question = labels + struct.pack("!HH", 1, 1)
    answer = struct.pack("!HHHLH", 0xC00C, 1, 1, 300, 4) + socket.inet_aton(answer_ip)
    return header + question + answer


def _build_icmp_echo_request(identifier: int = 1, sequence: int = 1, payload: bytes = b"ping-demo-data") -> bytes:
    """Build an ICMP Echo Request (Type 8, Code 0) message."""
    header_zero = struct.pack("!BBHHH", 8, 0, 0, identifier, sequence) + payload
    checksum = calculate_internet_checksum(header_zero)
    return struct.pack("!BBHHH", 8, 0, checksum, identifier, sequence) + payload


def generate_sample_packets() -> List[bytes]:
    """Generate a curated list of realistic, safe simulated IPv4 packets."""
    client_ip = "192.168.1.15"
    web_ip = "93.184.216.34"
    dns_ip = "8.8.8.8"
    ssh_ip = "192.168.1.50"
    ntp_ip = "129.6.15.28"
    mdns_ip = "224.0.0.251"

    packets: List[bytes] = []

    # 1-3: TCP three-way handshake (HTTP connection).
    packets.append(
        build_ipv4_packet(
            client_ip, web_ip, 6,
            build_tcp_segment(client_ip, web_ip, 52410, 80, FLAG_SYN, seq=100001, ack=0),
            ttl=64, identification=101,
        )
    )
    packets.append(
        build_ipv4_packet(
            web_ip, client_ip, 6,
            build_tcp_segment(web_ip, client_ip, 80, 52410, FLAG_SYN | FLAG_ACK, seq=200001, ack=100002),
            ttl=56, identification=201,
        )
    )
    packets.append(
        build_ipv4_packet(
            client_ip, web_ip, 6,
            build_tcp_segment(client_ip, web_ip, 52410, 80, FLAG_ACK, seq=100002, ack=200002),
            ttl=64, identification=102,
        )
    )

    # 4: Benign HTTP GET request.
    http_request = (
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"User-Agent: EduSnifferDemo/1.0\r\n\r\n"
    )
    packets.append(
        build_ipv4_packet(
            client_ip, web_ip, 6,
            build_tcp_segment(client_ip, web_ip, 52410, 80, FLAG_PSH | FLAG_ACK, http_request, seq=100002, ack=200002),
            ttl=64, identification=103,
        )
    )

    # 5: Benign HTTP 200 OK response.
    http_response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/plain\r\n\r\n"
        b"Welcome to example.com!"
    )
    packets.append(
        build_ipv4_packet(
            web_ip, client_ip, 6,
            build_tcp_segment(web_ip, client_ip, 80, 52410, FLAG_PSH | FLAG_ACK, http_response, seq=200002, ack=100002 + len(http_request)),
            ttl=56, identification=202,
        )
    )

    # 6-7: DNS query and response over UDP port 53.
    dns_query = _build_dns_query("example.com", tx_id=0x1A2B)
    packets.append(
        build_ipv4_packet(
            client_ip, dns_ip, 17,
            build_udp_datagram(client_ip, dns_ip, 54321, 53, dns_query),
            ttl=64, identification=104,
        )
    )
    dns_response = _build_dns_response("example.com", web_ip, tx_id=0x1A2B)
    packets.append(
        build_ipv4_packet(
            dns_ip, client_ip, 17,
            build_udp_datagram(dns_ip, client_ip, 53, 54321, dns_response),
            ttl=118, identification=301,
        )
    )

    # 8: SSH protocol banner (safe public handshake string).
    ssh_banner = b"SSH-2.0-OpenSSH_9.6p1 Debian-3\r\n"
    packets.append(
        build_ipv4_packet(
            ssh_ip, client_ip, 6,
            build_tcp_segment(ssh_ip, client_ip, 22, 52800, FLAG_PSH | FLAG_ACK, ssh_banner, seq=40010, ack=50001),
            ttl=64, identification=401,
        )
    )

    # 9: NTP time sync request over UDP port 123 (48-byte SNTP request).
    ntp_payload = b"\x1b" + (b"\x00" * 47)
    packets.append(
        build_ipv4_packet(
            client_ip, ntp_ip, 17,
            build_udp_datagram(client_ip, ntp_ip, 123, 123, ntp_payload),
            ttl=64, identification=105,
        )
    )

    # 10: mDNS service discovery query over UDP port 5353.
    mdns_query = _build_dns_query("local.service", tx_id=0x0001)
    packets.append(
        build_ipv4_packet(
            client_ip, mdns_ip, 17,
            build_udp_datagram(client_ip, mdns_ip, 5353, 5353, mdns_query),
            ttl=255, identification=106,
        )
    )

    # 11: ICMP Echo Request (non-TCP/UDP demonstration).
    icmp_echo = _build_icmp_echo_request(identifier=42, sequence=1, payload=b"edu-ping-001")
    packets.append(
        build_ipv4_packet(client_ip, dns_ip, 1, icmp_echo, ttl=64, identification=107)
    )

    # 12: Synthetic HTTP header demonstrating automatic privacy redaction.
    redaction_demo_payload = (
        b"GET /status HTTP/1.1\r\n"
        b"Authorization: Bearer DEMO_SYNTHETIC_PLACEHOLDER\r\n\r\n"
    )
    packets.append(
        build_ipv4_packet(
            client_ip, web_ip, 6,
            build_tcp_segment(client_ip, web_ip, 52412, 8080, FLAG_PSH | FLAG_ACK, redaction_demo_payload, seq=70001, ack=80001),
            ttl=64, identification=108,
        )
    )

    # 13: TCP FIN-ACK graceful connection teardown.
    packets.append(
        build_ipv4_packet(
            client_ip, web_ip, 6,
            build_tcp_segment(client_ip, web_ip, 52410, 80, FLAG_FIN | FLAG_ACK, seq=100100, ack=200080),
            ttl=64, identification=109,
        )
    )

    return packets
