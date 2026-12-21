"""Logging subsystem for the Network Packet Sniffer.

Automatically creates timestamped TXT packet logs and CSV traffic statistics
reports inside the ``logs/`` directory, with robust error handling for file
system permissions and I/O errors.
"""

from __future__ import annotations

import csv
from datetime import datetime
from pathlib import Path
import threading
from typing import List, Optional, Sequence, Tuple

from packet_analyzer import AnalyzedPacket
from traffic_statistics import TrafficStatistics

PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_LOG_DIR = PROJECT_ROOT / "logs"
SAMPLE_LOG_DIR = PROJECT_ROOT / "sample_logs"


def generate_timestamp() -> str:
    """Return a filesystem-safe timestamp string."""
    return datetime.now().strftime("%Y%m%d_%H%M%S")


class PacketLogger:
    """Manages timestamped TXT packet logs and CSV statistics exports."""

    def __init__(self, log_dir: Optional[Path | str] = None) -> None:
        self.log_dir = Path(log_dir) if log_dir else DEFAULT_LOG_DIR
        self._lock = threading.Lock()
        self.current_log_path: Optional[Path] = None
        self.last_csv_path: Optional[Path] = None
        self.last_error: Optional[str] = None
        self._ensure_directory(self.log_dir)

    def _ensure_directory(self, directory: Path) -> bool:
        """Create a directory if it does not exist, catching I/O errors."""
        try:
            directory.mkdir(parents=True, exist_ok=True)
            return True
        except (PermissionError, OSError) as exc:
            self.last_error = f"Unable to create log directory '{directory}': {exc}"
            return False

    def start_session_log(self, mode: str = "live", filename: Optional[str] = None) -> Optional[Path]:
        """Initialize a new timestamped TXT packet log file for a capture session.

        Args:
            mode: Descriptive session mode (e.g., ``"live"`` or ``"offline-sample"``).
            filename: Optional explicit filename inside ``log_dir``.

        Returns:
            Path to the created log file, or ``None`` if creation failed.
        """
        with self._lock:
            if not self._ensure_directory(self.log_dir):
                return None

            log_name = filename or f"packet_log_{generate_timestamp()}.txt"
            target_path = self.log_dir / log_name
            started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            header_lines = [
                "=" * 72,
                "NETWORK PACKET SNIFFER - CAPTURED PACKET LOG",
                "=" * 72,
                f"Session Started : {started_at}",
                f"Capture Mode    : {mode}",
                "Privacy Notice  : Educational & authorized monitoring only.",
                "                  Potential credentials/tokens are automatically redacted.",
                "=" * 72,
                "",
            ]

            try:
                with target_path.open("w", encoding="utf-8") as handle:
                    handle.write("\n".join(header_lines))
                self.current_log_path = target_path
                self.last_error = None
                return target_path
            except (PermissionError, OSError, UnicodeError) as exc:
                self.last_error = f"Failed to initialize packet log '{target_path}': {exc}"
                self.current_log_path = None
                return None

    def log_packet(self, packet: AnalyzedPacket, include_payload: bool = True) -> bool:
        """Append one analyzed packet record to the active session log file."""
        with self._lock:
            if self.current_log_path is None:
                return False

            entry = packet.format_detailed(include_payload=include_payload) + "\n" + ("-" * 72) + "\n"
            try:
                with self.current_log_path.open("a", encoding="utf-8") as handle:
                    handle.write(entry)
                return True
            except (PermissionError, OSError, UnicodeError) as exc:
                self.last_error = f"Failed to write to packet log '{self.current_log_path}': {exc}"
                return False

    def finalize_session_log(self, stats: TrafficStatistics) -> bool:
        """Append the final traffic summary footer to the active session log."""
        with self._lock:
            if self.current_log_path is None:
                return False

            footer = "\n" + stats.format_summary() + "\n"
            try:
                with self.current_log_path.open("a", encoding="utf-8") as handle:
                    handle.write(footer)
                return True
            except (PermissionError, OSError, UnicodeError) as exc:
                self.last_error = f"Failed to finalize packet log '{self.current_log_path}': {exc}"
                return False

    def save_statistics_csv(
        self,
        stats: TrafficStatistics,
        filename: Optional[str] = None,
    ) -> Optional[Path]:
        """Export current traffic statistics to a CSV report file.

        Args:
            stats: ``TrafficStatistics`` instance containing session metrics.
            filename: Optional explicit filename inside ``log_dir``.

        Returns:
            Path to the written CSV file, or ``None`` on failure.
        """
        with self._lock:
            if not self._ensure_directory(self.log_dir):
                return None

            csv_name = filename or f"traffic_stats_{generate_timestamp()}.csv"
            target_path = self.log_dir / csv_name

            try:
                with target_path.open("w", newline="", encoding="utf-8") as handle:
                    writer = csv.writer(handle)
                    writer.writerow(["Category", "Metric / Item", "Value / Count", "Details"])
                    writer.writerows(stats.to_csv_rows())
                self.last_csv_path = target_path
                self.last_error = None
                return target_path
            except (PermissionError, OSError, csv.Error, UnicodeError) as exc:
                self.last_error = f"Failed to write CSV statistics report '{target_path}': {exc}"
                return None


def list_log_files(directories: Optional[Sequence[Path]] = None) -> List[Path]:
    """Return all TXT and CSV log files across the given directories, newest first."""
    search_dirs = directories if directories is not None else (DEFAULT_LOG_DIR, SAMPLE_LOG_DIR)
    found: List[Path] = []

    for directory in search_dirs:
        if not directory.exists() or not directory.is_dir():
            continue
        try:
            for item in directory.iterdir():
                if item.is_file() and item.suffix.lower() in {".txt", ".csv"}:
                    found.append(item)
        except (PermissionError, OSError):
            continue

    found.sort(key=lambda p: p.stat().st_mtime if p.exists() else 0.0, reverse=True)
    return found


def read_log_file(file_path: Path, max_lines: int = 200) -> Tuple[str, Optional[str]]:
    """Read a log file safely with line limiting.

    Returns:
        A tuple ``(content, error_message)``. When successful, ``error_message``
        is ``None``.
    """
    try:
        with file_path.open("r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except FileNotFoundError:
        return "", f"Log file not found: {file_path}"
    except (PermissionError, OSError) as exc:
        return "", f"Unable to read log file '{file_path}': {exc}"

    if len(lines) > max_lines:
        shown = "".join(lines[:max_lines])
        remaining = len(lines) - max_lines
        return f"{shown}\n... ({remaining} more line(s) omitted; open the file directly to view all.)", None

    return "".join(lines), None
