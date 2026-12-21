"""Traffic statistics tracking for the Network Packet Sniffer.

Collects thread-safe counts of total packets, protocol breakdowns, byte totals,
unique IP addresses, and common ports to produce readable summaries and CSV
export rows.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
import threading
from typing import Dict, List, Optional, Tuple

from packet_analyzer import AnalyzedPacket


class TrafficStatistics:
    """Thread-safe accumulator for network traffic metrics."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        """Clear all recorded statistics and timestamps."""
        with self._lock:
            self._total_packets = 0
            self._tcp_packets = 0
            self._udp_packets = 0
            self._other_packets = 0
            self._malformed_packets = 0
            self._redacted_packets = 0
            self._total_bytes = 0
            self._src_ips: Counter[str] = Counter()
            self._dst_ips: Counter[str] = Counter()
            self._src_ports: Counter[int] = Counter()
            self._dst_ports: Counter[int] = Counter()
            self._protocols: Counter[str] = Counter()
            self._start_time: Optional[datetime] = None
            self._end_time: Optional[datetime] = None

    def mark_started(self) -> None:
        """Record the start time of a capture session."""
        with self._lock:
            if self._start_time is None:
                self._start_time = datetime.now()
            self._end_time = None

    def mark_stopped(self) -> None:
        """Record the stop time of a capture session."""
        with self._lock:
            if self._start_time is not None:
                self._end_time = datetime.now()

    def record_packet(self, packet: AnalyzedPacket) -> None:
        """Update counters from a single analyzed packet."""
        with self._lock:
            if self._start_time is None:
                self._start_time = datetime.now()

            self._total_packets += 1
            self._total_bytes += packet.raw_length

            if packet.payload_redacted:
                self._redacted_packets += 1

            if not packet.is_valid or packet.ip_header is None:
                self._malformed_packets += 1
                self._protocols["MALFORMED"] += 1
                return

            proto_name = packet.ip_header.protocol_name
            self._protocols[proto_name] += 1

            if packet.ip_header.protocol == 6:
                self._tcp_packets += 1
            elif packet.ip_header.protocol == 17:
                self._udp_packets += 1
            else:
                self._other_packets += 1

            self._src_ips[packet.ip_header.src_ip] += 1
            self._dst_ips[packet.ip_header.dst_ip] += 1

            if packet.src_port is not None:
                self._src_ports[packet.src_port] += 1
            if packet.dst_port is not None:
                self._dst_ports[packet.dst_port] += 1

    def snapshot(self) -> Dict[str, object]:
        """Return a consistent copy of all statistics for reporting."""
        with self._lock:
            start = self._start_time
            end = self._end_time or (datetime.now() if start else None)
            duration = (end - start).total_seconds() if start and end else 0.0

            return {
                "total_packets": self._total_packets,
                "tcp_packets": self._tcp_packets,
                "udp_packets": self._udp_packets,
                "other_packets": self._other_packets,
                "malformed_packets": self._malformed_packets,
                "redacted_packets": self._redacted_packets,
                "total_bytes": self._total_bytes,
                "unique_src_ips": sorted(self._src_ips.keys()),
                "unique_dst_ips": sorted(self._dst_ips.keys()),
                "src_ip_counts": dict(self._src_ips.most_common()),
                "dst_ip_counts": dict(self._dst_ips.most_common()),
                "top_src_ports": self._src_ports.most_common(10),
                "top_dst_ports": self._dst_ports.most_common(10),
                "dst_port_counts": dict(self._dst_ports.most_common()),
                "protocol_counts": dict(self._protocols.most_common()),
                "start_time": start.strftime("%Y-%m-%d %H:%M:%S") if start else "N/A",
                "end_time": (
                    self._end_time.strftime("%Y-%m-%d %H:%M:%S")
                    if self._end_time
                    else ("Active" if start else "N/A")
                ),
                "duration_seconds": round(duration, 2),
            }

    @property
    def total_packets(self) -> int:
        with self._lock:
            return self._total_packets

    def format_summary(self, top_n: int = 5) -> str:
        """Render a human-readable traffic statistics report."""
        data = self.snapshot()
        lines: List[str] = [
            "=" * 62,
            "                TRAFFIC STATISTICS SUMMARY",
            "=" * 62,
            f"  Session Start       : {data['start_time']}",
            f"  Session End         : {data['end_time']}",
            f"  Duration            : {data['duration_seconds']:.2f} s",
            "-" * 62,
            f"  Total Packets       : {data['total_packets']}",
            f"  TCP Packets         : {data['tcp_packets']}",
            f"  UDP Packets         : {data['udp_packets']}",
            f"  Other IP Packets    : {data['other_packets']}",
            f"  Malformed Packets   : {data['malformed_packets']}",
            f"  Redacted Previews   : {data['redacted_packets']}",
            f"  Total Bytes Captured: {data['total_bytes']} B",
            "-" * 62,
        ]

        src_ips: List[str] = data["unique_src_ips"]  # type: ignore[assignment]
        dst_ips: List[str] = data["unique_dst_ips"]  # type: ignore[assignment]
        src_counts: Dict[str, int] = data["src_ip_counts"]  # type: ignore[assignment]
        dst_counts: Dict[str, int] = data["dst_ip_counts"]  # type: ignore[assignment]
        top_dst_ports: List[Tuple[int, int]] = data["top_dst_ports"]  # type: ignore[assignment]

        lines.append(f"  Unique Source IPs ({len(src_ips)}):")
        if src_ips:
            for ip, count in list(src_counts.items())[:top_n]:
                lines.append(f"    - {ip:<18} ({count} packet(s))")
            if len(src_ips) > top_n:
                lines.append(f"    ... and {len(src_ips) - top_n} more")
        else:
            lines.append("    (none recorded)")

        lines.append(f"  Unique Destination IPs ({len(dst_ips)}):")
        if dst_ips:
            for ip, count in list(dst_counts.items())[:top_n]:
                lines.append(f"    - {ip:<18} ({count} packet(s))")
            if len(dst_ips) > top_n:
                lines.append(f"    ... and {len(dst_ips) - top_n} more")
        else:
            lines.append("    (none recorded)")

        if top_dst_ports:
            lines.append("  Top Destination Ports:")
            for port, count in top_dst_ports[:top_n]:
                lines.append(f"    - Port {port:<6}        ({count} packet(s))")

        lines.append("=" * 62)
        return "\n".join(lines)

    def to_csv_rows(self) -> List[List[object]]:
        """Build structured rows for saving traffic statistics to CSV."""
        data = self.snapshot()
        rows: List[List[object]] = [
            ["Summary", "Session Start", data["start_time"], "Capture start timestamp"],
            ["Summary", "Session End", data["end_time"], "Capture end timestamp"],
            ["Summary", "Duration (seconds)", data["duration_seconds"], "Total elapsed time"],
            ["Summary", "Total Packets", data["total_packets"], "All packets processed"],
            ["Summary", "TCP Packets", data["tcp_packets"], "IPv4 protocol 6"],
            ["Summary", "UDP Packets", data["udp_packets"], "IPv4 protocol 17"],
            ["Summary", "Other IP Packets", data["other_packets"], "e.g., ICMP, IGMP"],
            ["Summary", "Malformed Packets", data["malformed_packets"], "Failed header parsing"],
            ["Summary", "Redacted Previews", data["redacted_packets"], "Payloads masked for safety"],
            ["Summary", "Total Bytes", data["total_bytes"], "Sum of raw packet sizes"],
            [
                "Summary",
                "Unique Source IP Count",
                len(data["unique_src_ips"]),  # type: ignore[arg-type]
                "Distinct sender addresses",
            ],
            [
                "Summary",
                "Unique Destination IP Count",
                len(data["unique_dst_ips"]),  # type: ignore[arg-type]
                "Distinct receiver addresses",
            ],
        ]

        for proto, count in data["protocol_counts"].items():  # type: ignore[attr-defined]
            rows.append(["Protocol", proto, count, "Packet count by protocol"])

        for ip, count in data["src_ip_counts"].items():  # type: ignore[attr-defined]
            rows.append(["Source IP", ip, count, "Packets sent from this IP"])

        for ip, count in data["dst_ip_counts"].items():  # type: ignore[attr-defined]
            rows.append(["Destination IP", ip, count, "Packets sent to this IP"])

        for port, count in data["dst_port_counts"].items():  # type: ignore[attr-defined]
            rows.append(["Destination Port", port, count, "Packets targeting this port"])

        return rows
