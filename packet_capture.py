"""Raw socket capture engine and offline sample replay controller.

Designed for Windows (``SIO_RCVALL`` promiscuous IPv4 capture) and POSIX systems
with clear privilege checks, graceful permission error handling, and a
non-privileged offline sample mode for safe educational demonstrations.
"""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import socket
import threading
import time
from typing import Callable, List, Optional

from logger import PacketLogger
from packet_analyzer import AnalyzedPacket, analyze_packet
from sample_packets import generate_sample_packets
from traffic_statistics import TrafficStatistics

PacketCallback = Callable[[AnalyzedPacket], None]

# Windows socket error code for insufficient privileges (WSAEACCES).
WSA_EACCES = 10013


class PacketCapturePermissionError(PermissionError):
    """Raised when raw socket capture requires elevated privileges."""


def is_windows() -> bool:
    """Return True when running on Windows."""
    return platform.system().lower() == "windows"


def is_admin() -> bool:
    """Check whether the current process has administrator/root privileges."""
    if is_windows():
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def format_privilege_instructions() -> str:
    """Return clear, platform-appropriate instructions for elevated capture."""
    lines = [
        "",
        "[!] ADMINISTRATOR / ROOT PRIVILEGES REQUIRED",
        "-" * 60,
        "Live raw socket packet capture is restricted by the operating system",
        "to protect network privacy and security.",
        "",
    ]

    if is_windows():
        lines.extend([
            "To run live capture on Windows (authorized networks only):",
            "  1. Open the Start Menu and search for 'PowerShell' or 'Command Prompt'.",
            "  2. Right-click it and select 'Run as administrator'.",
            "  3. Navigate to this project folder:",
            "       cd <path-to>\\network-packet-sniffer",
            "  4. Run: python main.py",
        ])
    else:
        lines.extend([
            "To run live capture on Linux / macOS (authorized networks only):",
            "  1. Open a terminal in this project folder.",
            "  2. Run with sudo:",
            "       sudo python3 main.py",
        ])

    lines.extend([
        "",
        "No admin rights right now? Use the built-in Offline Sample Packet Mode",
        "from the menu (Option 1 -> Offline Sample Mode) or run:",
        "  python main.py --demo",
        "-" * 60,
    ])
    return "\n".join(lines)


def get_local_ipv4_addresses() -> List[str]:
    """Discover local IPv4 addresses available on the host machine."""
    addresses: List[str] = []

    def _add(ip: str) -> None:
        if ip and ip not in addresses:
            addresses.append(ip)

    # Probe the primary outbound interface without sending any traffic.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("10.255.255.255", 1))
            _add(probe.getsockname()[0])
    except OSError:
        pass

    # Add addresses associated with the local hostname.
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            _add(str(info[4][0]))
    except OSError:
        pass

    # Always provide loopback as a last-resort fallback.
    _add("127.0.0.1")
    return addresses


def _is_permission_os_error(exc: OSError) -> bool:
    """Return True if an OSError represents insufficient socket privileges."""
    if isinstance(exc, PermissionError):
        return True
    err_no = getattr(exc, "errno", None)
    win_err = getattr(exc, "winerror", None)
    return err_no in {errno.EACCES, errno.EPERM, WSA_EACCES} or win_err == WSA_EACCES


class PacketCaptureEngine:
    """Coordinates live raw socket capture or offline sample packet replay."""

    def __init__(
        self,
        stats: TrafficStatistics,
        logger: PacketLogger,
        on_packet: Optional[PacketCallback] = None,
    ) -> None:
        self.stats = stats
        self.logger = logger
        self.on_packet = on_packet
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._packet_counter = 0
        self._mode = "idle"
        self._last_error: Optional[str] = None
        self._active_socket: Optional[socket.socket] = None
        self._lock = threading.Lock()

    @property
    def is_running(self) -> bool:
        """Return True if a capture thread is currently active."""
        return self._thread is not None and self._thread.is_alive()

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def last_error(self) -> Optional[str]:
        return self._last_error

    def _create_raw_socket(self, interface_ip: str) -> socket.socket:
        """Create and configure a raw IPv4 socket for the current platform."""
        try:
            if is_windows():
                raw_sock = socket.socket(
                    socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP
                )
                raw_sock.bind((interface_ip, 0))
                raw_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                raw_sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            else:
                raw_sock = socket.socket(
                    socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP
                )
                raw_sock.bind((interface_ip, 0))
            raw_sock.settimeout(1.0)
            return raw_sock
        except OSError as exc:
            if _is_permission_os_error(exc):
                raise PacketCapturePermissionError(
                    "Permission denied while opening raw socket."
                ) from exc
            raise

    def _cleanup_socket(self, raw_sock: Optional[socket.socket]) -> None:
        """Disable Windows promiscuous mode and close the socket safely."""
        if raw_sock is None:
            return
        if is_windows():
            try:
                raw_sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except OSError:
                pass
        try:
            raw_sock.close()
        except OSError:
            pass

    def _process_raw_packet(self, raw_data: bytes) -> AnalyzedPacket:
        """Analyze one raw packet, update statistics, log it, and notify UI."""
        with self._lock:
            self._packet_counter += 1
            number = self._packet_counter

        analyzed = analyze_packet(raw_data, packet_number=number)
        self.stats.record_packet(analyzed)
        self.logger.log_packet(analyzed)

        if self.on_packet:
            self.on_packet(analyzed)

        return analyzed

    def start_live_capture(
        self,
        interface_ip: Optional[str] = None,
        max_packets: int = 0,
        reset_stats: bool = True,
    ) -> str:
        """Start live raw packet capture in a background thread.

        Raises:
            RuntimeError: If a capture session is already running.
            PacketCapturePermissionError: If elevated privileges are required.
            OSError: For other socket binding/interface errors.
        """
        if self.is_running:
            raise RuntimeError("A capture session is already running. Stop it first.")

        chosen_ip = interface_ip or get_local_ipv4_addresses()[0]

        # Open socket synchronously so permission/bind errors surface immediately.
        raw_sock = self._create_raw_socket(chosen_ip)

        if reset_stats:
            self.stats.reset()
            self._packet_counter = 0

        self._stop_event.clear()
        self._last_error = None
        self._mode = f"live ({chosen_ip})"
        self._active_socket = raw_sock
        self.stats.mark_started()
        self.logger.start_session_log(mode=self._mode)

        def _capture_loop() -> None:
            captured = 0
            try:
                while not self._stop_event.is_set():
                    if max_packets > 0 and captured >= max_packets:
                        break
                    try:
                        raw_data, _ = raw_sock.recvfrom(65535)
                    except socket.timeout:
                        continue
                    except OSError as exc:
                        if self._stop_event.is_set():
                            break
                        if _is_permission_os_error(exc):
                            self._last_error = "Permission error while reading from raw socket."
                        else:
                            self._last_error = f"Socket read error: {exc}"
                        break

                    if not raw_data:
                        continue
                    self._process_raw_packet(raw_data)
                    captured += 1
            finally:
                self._cleanup_socket(raw_sock)
                self._active_socket = None
                self.stats.mark_stopped()
                self.logger.finalize_session_log(self.stats)
                self._mode = "idle"

        self._thread = threading.Thread(
            target=_capture_loop, name="LivePacketCapture", daemon=True
        )
        self._thread.start()
        return chosen_ip

    def start_sample_capture(
        self,
        delay_seconds: float = 0.25,
        max_packets: int = 0,
        reset_stats: bool = True,
        blocking: bool = False,
    ) -> None:
        """Replay realistic simulated packets without requiring admin privileges."""
        if self.is_running:
            raise RuntimeError("A capture session is already running. Stop it first.")

        if reset_stats:
            self.stats.reset()
            self._packet_counter = 0

        self._stop_event.clear()
        self._last_error = None
        self._mode = "offline-sample"
        self.stats.mark_started()
        self.logger.start_session_log(mode=self._mode)

        sample_packets = generate_sample_packets()
        if max_packets > 0:
            sample_packets = sample_packets[:max_packets]

        def _replay_loop() -> None:
            try:
                for raw_data in sample_packets:
                    if self._stop_event.is_set():
                        break
                    self._process_raw_packet(raw_data)
                    if delay_seconds > 0 and not self._stop_event.is_set():
                        time.sleep(delay_seconds)
            finally:
                self.stats.mark_stopped()
                self.logger.finalize_session_log(self.stats)
                self._mode = "idle"

        if blocking:
            _replay_loop()
        else:
            self._thread = threading.Thread(
                target=_replay_loop, name="SamplePacketCapture", daemon=True
            )
            self._thread.start()

    def stop(self, timeout: float = 3.0) -> Optional[str]:
        """Signal the active capture session to stop and export stats CSV.

        Returns:
            String path of the exported CSV report, or ``None`` if export failed
            or no packets were recorded.
        """
        was_running = self.is_running
        self._stop_event.set()

        if self._active_socket is not None:
            self._cleanup_socket(self._active_socket)

        if was_running and self._thread is not None:
            self._thread.join(timeout=timeout)

        self._thread = None
        self._mode = "idle"
        self.stats.mark_stopped()

        if self.stats.total_packets > 0:
            csv_path = self.logger.save_statistics_csv(self.stats)
            return str(csv_path) if csv_path else None
        return None
