"""Command-line interface for the Network Packet Sniffer.

Educational cybersecurity tool for authorized network traffic monitoring,
IPv4/TCP/UDP header inspection, safe payload previews, traffic statistics,
and timestamped TXT/CSV logging.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
import threading
import time
from typing import Optional

from logger import (
    DEFAULT_LOG_DIR,
    SAMPLE_LOG_DIR,
    PacketLogger,
    list_log_files,
    read_log_file,
)
from packet_analyzer import AnalyzedPacket
from packet_capture import (
    PacketCaptureEngine,
    PacketCapturePermissionError,
    format_privilege_instructions,
    get_local_ipv4_addresses,
    is_admin,
)
from traffic_statistics import TrafficStatistics

BANNER = r"""
========================================================================
   _   _      _                      _      ____        _  __  __
  | \ | | ___| |___      _____  _ __| | __ / ___| _ __ (_)/ _|/ _| ___ _ __
  |  \| |/ _ \ __\ \ /\ / / _ \| '__| |/ / \___ \| '_ \| | |_| |_ / _ \ '__|
  | |\  |  __/ |_ \ V  V / (_) | |  |   <   ___) | | | | |  _|  _|  __/ |
  |_| \_|\___|\__| \_/\_/ \___/|_|  |_|\_\ |____/|_| |_|_|_| |_|  \___|_|

        Educational IPv4 / TCP / UDP Packet Inspector (Python 3)
========================================================================
  [NOTICE] Strictly for educational use & authorized networks only.
           Do NOT capture unauthorized traffic or sensitive credentials.
========================================================================
"""


class SnifferCLI:
    """Interactive terminal menu controller for the Network Packet Sniffer."""

    def __init__(self, log_dir: Optional[Path] = None, show_packets: bool = True) -> None:
        self.stats = TrafficStatistics()
        self.logger = PacketLogger(log_dir=log_dir)
        self.show_packets = show_packets
        self._print_lock = threading.Lock()
        self._csv_saved_for_count = -1
        self.engine = PacketCaptureEngine(
            stats=self.stats,
            logger=self.logger,
            on_packet=self._on_packet_captured,
        )

    def _on_packet_captured(self, packet: AnalyzedPacket) -> None:
        """Display packet details safely when live console printing is enabled."""
        if not self.show_packets:
            return
        with self._print_lock:
            print(packet.format_detailed(include_payload=True))
            print("-" * 72)

    def _prompt_int(self, prompt: str, default: int = 0, min_val: int = 0) -> int:
        """Read a non-negative integer from input with a safe default."""
        raw = input(prompt).strip()
        if not raw:
            return default
        try:
            value = int(raw)
            if value < min_val:
                print(f"[!] Value must be >= {min_val}. Using default ({default}).")
                return default
            return value
        except ValueError:
            print(f"[!] Invalid number. Using default ({default}).")
            return default

    def _select_interface(self) -> Optional[str]:
        """Prompt the user to pick an authorized local IPv4 interface."""
        addresses = get_local_ipv4_addresses()
        print("\nAvailable local IPv4 interfaces:")
        for idx, ip in enumerate(addresses, start=1):
            label = " (loopback)" if ip.startswith("127.") else ""
            print(f"  {idx}. {ip}{label}")

        raw = input(f"Select interface [1-{len(addresses)}] (default 1): ").strip()
        if not raw:
            return addresses[0]
        try:
            choice = int(raw)
            if 1 <= choice <= len(addresses):
                return addresses[choice - 1]
        except ValueError:
            pass
        print("[!] Invalid selection. Using default interface.")
        return addresses[0]

    def _print_status_line(self) -> None:
        """Display current capture state above the main menu."""
        state = f"RUNNING ({self.engine.mode})" if self.engine.is_running else "IDLE"
        priv = "Elevated (Admin/Root)" if is_admin() else "Standard User"
        print(f"\n[Status: {state} | Packets: {self.stats.total_packets} | Privileges: {priv}]")

    def handle_start_capture(self) -> None:
        """Start either live raw socket capture or offline sample packet mode."""
        if self.engine.is_running:
            print("\n[!] A capture session is already running. Choose 'Stop Packet Capture' first.")
            return

        print("\n--- START PACKET CAPTURE ---")
        print("  1. Offline Sample Packet Mode (No Admin Required - Recommended Demo)")
        print("  2. Live Raw Socket Capture (Requires Administrator/Root Privileges)")
        print("  3. Cancel")
        choice = input("Choose capture mode [1-3]: ").strip()

        if choice == "1":
            self._start_sample_mode()
        elif choice == "2":
            self._start_live_mode()
        elif choice == "3":
            print("Capture cancelled.")
        else:
            print("[!] Invalid choice. Returning to main menu.")

    def _start_sample_mode(self) -> None:
        """Run offline simulated packet capture safely without raw sockets."""
        count = self._prompt_int("Packets to simulate (0 = all 13 sample packets): ", default=0, min_val=0)
        print("\nStarting Offline Sample Packet Mode (no admin privileges needed)...")
        print("Tip: Select 'View Traffic Statistics' or 'Stop Packet Capture' after playback.\n")

        self._csv_saved_for_count = -1
        self.engine.start_sample_capture(
            delay_seconds=0.15,
            max_packets=count,
            reset_stats=True,
            blocking=True,
        )

        if self.logger.last_error:
            print(f"[!] Logging warning: {self.logger.last_error}")

        csv_path = self.engine.stop()
        self._csv_saved_for_count = self.stats.total_packets

        print("\n[OK] Offline sample packet capture completed.")
        if self.logger.current_log_path:
            print(f"     Packet log saved : {self.logger.current_log_path}")
        if csv_path:
            print(f"     Stats CSV saved  : {csv_path}")

    def _start_live_mode(self) -> None:
        """Attempt to start authorized live raw socket capture."""
        if not is_admin():
            print(format_privilege_instructions())
            proceed = input("Still attempt to open raw socket? (y/N): ").strip().lower()
            if proceed != "y":
                return

        interface_ip = self._select_interface()
        if not interface_ip:
            print("[!] No valid network interface selected.")
            return

        max_packets = self._prompt_int("Max packets to capture (0 = unlimited): ", default=0, min_val=0)
        self._csv_saved_for_count = -1

        try:
            bound_ip = self.engine.start_live_capture(
                interface_ip=interface_ip,
                max_packets=max_packets,
                reset_stats=True,
            )
        except PacketCapturePermissionError:
            print(format_privilege_instructions())
            return
        except OSError as exc:
            print(f"\n[!] Failed to bind raw socket on '{interface_ip}': {exc}")
            print("    Ensure the interface is active and no firewall rule blocks raw sockets.")
            return

        print(f"\n[OK] Live capture started on interface {bound_ip}.")
        if self.logger.current_log_path:
            print(f"     Logging to: {self.logger.current_log_path}")
        print("     Press Enter to watch/wait here, or type 'm' + Enter to return to the menu")
        print("     while capturing in the background (then use Option 2 to stop).\n")

        try:
            user_action = input().strip().lower()
            if user_action == "m":
                print("[INFO] Capture continues in background. Select Option 2 to stop.")
                return
            print("[INFO] Capturing... Press Ctrl+C to stop capture and return to menu.")
            while self.engine.is_running:
                time.sleep(0.3)
        except KeyboardInterrupt:
            print("\n[INFO] Stop requested via Ctrl+C.")
            self.handle_stop_capture()
            return

        if self.engine.last_error:
            print(f"\n[!] Capture stopped due to error: {self.engine.last_error}")

    def handle_stop_capture(self) -> None:
        """Stop an active capture session and export traffic statistics CSV."""
        was_running = self.engine.is_running
        total = self.stats.total_packets

        if not was_running and total == 0:
            print("\n[INFO] No active capture session or captured packets to stop.")
            return

        if not was_running and total == self._csv_saved_for_count:
            print("\n[INFO] Capture is already stopped and statistics CSV is already saved.")
            if self.logger.last_csv_path:
                print(f"       Last CSV report: {self.logger.last_csv_path}")
            return

        csv_path = self.engine.stop()
        if csv_path:
            self._csv_saved_for_count = self.stats.total_packets

        print(f"\n[OK] Capture stopped. Total packets processed: {self.stats.total_packets}")
        if self.logger.current_log_path:
            print(f"     TXT packet log : {self.logger.current_log_path}")
        if csv_path:
            print(f"     CSV stats file : {csv_path}")
        elif self.logger.last_error:
            print(f"[!] CSV export warning: {self.logger.last_error}")

    def handle_view_statistics(self) -> None:
        """Print the formatted traffic statistics summary."""
        print()
        print(self.stats.format_summary())

    def handle_view_logs(self) -> None:
        """List and display TXT/CSV log files from logs/ and sample_logs/."""
        files = list_log_files((self.logger.log_dir, SAMPLE_LOG_DIR))
        if not files:
            print("\n[INFO] No network log files found yet. Start a capture first.")
            return

        print("\n--- AVAILABLE NETWORK LOG FILES ---")
        for idx, file_path in enumerate(files, start=1):
            try:
                size_bytes = file_path.stat().st_size
            except OSError:
                size_bytes = 0
            folder_label = file_path.parent.name
            print(f"  {idx}. [{folder_label}] {file_path.name} ({size_bytes} bytes)")

        raw = input(f"\nEnter file number to view [1-{len(files)}] (or Enter to cancel): ").strip()
        if not raw:
            return
        try:
            choice = int(raw)
            if not (1 <= choice <= len(files)):
                print("[!] Invalid file number.")
                return
        except ValueError:
            print("[!] Please enter a valid number.")
            return

        selected = files[choice - 1]
        content, error = read_log_file(selected, max_lines=150)
        if error:
            print(f"\n[!] {error}")
            return

        print(f"\n=== Viewing: {selected} ===")
        print(content)
        print("=== End of preview ===")

    def run_menu(self) -> None:
        """Run the interactive main menu loop."""
        print(BANNER)
        while True:
            self._print_status_line()
            print("  1. Start Packet Capture")
            print("  2. Stop Packet Capture")
            print("  3. View Traffic Statistics")
            print("  4. View Network Logs")
            print("  5. Exit")

            choice = input("\nSelect an option [1-5]: ").strip()
            if choice == "1":
                self.handle_start_capture()
            elif choice == "2":
                self.handle_stop_capture()
            elif choice == "3":
                self.handle_view_statistics()
            elif choice == "4":
                self.handle_view_logs()
            elif choice == "5":
                if self.engine.is_running or (
                    self.stats.total_packets > 0
                    and self.stats.total_packets != self._csv_saved_for_count
                ):
                    self.handle_stop_capture()
                print("\nThank you for using Network Packet Sniffer. Stay ethical and secure!")
                break
            else:
                print("\n[!] Invalid option. Please enter a number between 1 and 5.")


def run_demo_mode(
    log_dir: Path,
    count: int = 0,
    delay: float = 0.0,
    log_filename: Optional[str] = None,
    csv_filename: Optional[str] = None,
) -> int:
    """Execute a complete non-interactive offline sample capture session."""
    print(BANNER)
    print("[MODE] Offline Sample Packet Demonstration (no admin privileges required)\n")

    stats = TrafficStatistics()
    logger = PacketLogger(log_dir=log_dir)

    def _display(packet: AnalyzedPacket) -> None:
        print(packet.format_detailed(include_payload=True))
        print("-" * 72)

    engine = PacketCaptureEngine(stats=stats, logger=logger, on_packet=_display)
    engine.start_sample_capture(
        delay_seconds=delay,
        max_packets=count,
        reset_stats=True,
        blocking=True,
    )

    # Optionally rename outputs if explicit filenames were requested (e.g., sample_logs).
    if log_filename and logger.current_log_path and logger.current_log_path.name != log_filename:
        target_log = logger.log_dir / log_filename
        try:
            logger.current_log_path.replace(target_log)
            logger.current_log_path = target_log
        except OSError as exc:
            print(f"[!] Could not rename packet log: {exc}")

    csv_path = logger.save_statistics_csv(stats, filename=csv_filename)

    print()
    print(stats.format_summary())
    print("\nGenerated Files:")
    if logger.current_log_path:
        print(f"  - Packet Log (TXT) : {logger.current_log_path}")
    if csv_path:
        print(f"  - Stats Report(CSV): {csv_path}")
    if logger.last_error:
        print(f"  [!] Logger error   : {logger.last_error}")
        return 1
    return 0


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    """Parse optional command-line flags."""
    parser = argparse.ArgumentParser(
        description="Network Packet Sniffer - Educational IPv4/TCP/UDP Packet Inspector"
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run offline sample packet capture mode (no administrator rights required).",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=0,
        help="Maximum number of packets to process in demo mode (0 = all sample packets).",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="Delay in seconds between sample packets in demo mode (default: 0.0).",
    )
    parser.add_argument(
        "--log-dir",
        type=str,
        default=str(DEFAULT_LOG_DIR),
        help="Directory where TXT and CSV logs should be saved.",
    )
    parser.add_argument(
        "--log-name",
        type=str,
        default=None,
        help="Optional explicit TXT log filename (used with --demo).",
    )
    parser.add_argument(
        "--csv-name",
        type=str,
        default=None,
        help="Optional explicit CSV stats filename (used with --demo).",
    )
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    """Application entry point."""
    args = parse_args(argv)
    log_dir = Path(args.log_dir)

    try:
        if args.demo:
            return run_demo_mode(
                log_dir=log_dir,
                count=max(args.count, 0),
                delay=max(args.delay, 0.0),
                log_filename=args.log_name,
                csv_filename=args.csv_name,
            )

        cli = SnifferCLI(log_dir=log_dir, show_packets=True)
        cli.run_menu()
        return 0
    except KeyboardInterrupt:
        print("\n\n[INFO] Program interrupted by user. Exiting safely.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
