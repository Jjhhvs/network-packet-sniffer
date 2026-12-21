# Network Packet Sniffer

A beginner-friendly, modular **command-line cybersecurity project** written in Python 3 that captures and inspects IPv4 network traffic, parses **IP, TCP, and UDP headers**, displays **safe hexadecimal and ASCII payload previews**, tracks **traffic statistics**, and exports timestamped **TXT and CSV logs**.

> **Educational & Ethical Notice:** This tool is strictly intended for learning and **authorized local network monitoring**. It does **not** perform packet injection, network attacks, credential harvesting, or unauthorized traffic interception. Potential sensitive headers/tokens are automatically redacted before display or logging.

---

## Project Objectives

- Understand raw socket programming and binary header unpacking (`struct` module).
- Inspect IPv4 headers: source/destination IPs, protocol type, total packet length, and TTL.
- Inspect TCP headers: source/destination ports, sequence/acknowledgment numbers, window size, and flags (`SYN`, `ACK`, `FIN`, `RST`, `PSH`, `URG`, `ECE`, `CWR`).
- Inspect UDP headers: source/destination ports, datagram length, checksum, and payload bytes.
- Present payload bytes safely using offset/hex/ASCII formatting with automatic credential redaction.
- Track real-time traffic statistics and save structured TXT/CSV audit logs.
- Work cleanly on **Windows** (as well as Linux/macOS) with an **offline sample packet mode** requiring no administrator privileges.

---

## Features

1. **Raw Packet Capture (`packet_capture.py`)**
   - Windows raw socket capture (`AF_INET`, `SOCK_RAW`, `IPPROTO_IP`, `SIO_RCVALL`).
   - Clean permission error detection with step-by-step Administrator/root instructions.
   - Local IPv4 interface selector and graceful background start/stop lifecycle.
   - Built-in **Offline Sample Packet Mode** using realistic simulated IPv4/TCP/UDP/ICMP packets.
2. **IPv4 Header Analysis (`ip_parser.py`)**
   - Parses Version, IHL, TOS, Total Length, Identification, Flags, Fragment Offset, TTL, Protocol Number/Name, Checksum, Source IP, and Destination IP.
   - Validates packet length, IP version, IHL, and total length.
3. **TCP Header Analysis (`tcp_parser.py`)**
   - Parses ports, sequence/ack numbers, data offset, all 8 TCP flag bits, window size, checksum, urgent pointer, and payload.
   - Maps common TCP ports (e.g., `22 SSH`, `80 HTTP`, `443 HTTPS`, `8080 HTTP-ALT`) for easier reading.
4. **UDP Header Analysis (`udp_parser.py`)**
   - Parses ports, datagram length, checksum, and payload bytes (trimming trailing link-layer padding when declared length is smaller).
   - Maps common UDP ports (e.g., `53 DNS`, `123 NTP`, `5353 mDNS`).
5. **Safe Payload Inspection (`packet_analyzer.py`)**
   - Formats payloads as classic 16-byte `offset | HEX | ASCII` dumps with non-printable bytes replaced by `.`.
   - Automatically detects and redacts potential credential patterns (`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `password=`, `token=`, `Bearer`, `PASS`).
6. **Traffic Statistics (`traffic_statistics.py`)**
   - Thread-safe counters for total packets, TCP/UDP/Other/Malformed packets, redacted previews, total bytes, unique source/destination IPs, and top destination ports.
7. **Logging System (`logger.py`)**
   - Automatically creates `logs/packet_log_YYYYMMDD_HHMMSS.txt` during capture.
   - Exports `logs/traffic_stats_YYYYMMDD_HHMMSS.csv` when stopping or finishing a session.
   - Handles directory/file permission and I/O errors gracefully.
8. **Command-Line Interface (`main.py`)**
   - Professional terminal banner and interactive menu:
     1. Start Packet Capture (Offline Sample Mode or Live Raw Socket Mode)
     2. Stop Packet Capture
     3. View Traffic Statistics
     4. View Network Logs
     5. Exit
   - Also supports `--demo` for one-command offline demonstration.

---

## Technologies Used

- **Python 3** (100% standard library for the application: `socket`, `struct`, `csv`, `threading`, `argparse`, `pathlib`, `re`, `ctypes`)
- **Raw Socket Programming** (`SIO_RCVALL` on Windows)
- **IPv4, TCP, UDP, and ICMP Protocol Specifications**
- **CSV & TXT File Logging**
- **Pytest** (automated unit testing)

---

## Project Structure

```text
network-packet-sniffer/
├── main.py
├── packet_capture.py
├── packet_analyzer.py
├── ip_parser.py
├── tcp_parser.py
├── udp_parser.py
├── traffic_statistics.py
├── logger.py
├── sample_packets.py
├── requirements.txt
├── README.md
├── logs/
├── sample_logs/
│   ├── sample_packet_log.txt
│   └── sample_traffic_stats.csv
└── tests/
    ├── test_ip_parser.py
    ├── test_tcp_parser.py
    └── test_udp_parser.py
```

---

## Installation Instructions

1. Ensure **Python 3.9+** is installed.
2. Open a terminal inside `network-packet-sniffer/`:
   ```powershell
   cd network-packet-sniffer
   ```
3. *(Optional, for running unit tests)* Install `pytest`:
   ```powershell
   pip install -r requirements.txt
   ```
   *(The sniffer itself requires no third-party packages.)*

---

## How to Run the Project

### Option A: Interactive Menu (Recommended)
```powershell
python main.py
```
From the menu, select **1. Start Packet Capture**, then choose:
- **1. Offline Sample Packet Mode** (works immediately without admin privileges), or
- **2. Live Raw Socket Capture** (requires Administrator on Windows or `sudo` on Linux/macOS).

### Option B: Quick Offline Demo (No Admin Required)
```powershell
python main.py --demo
```
Optional flags:
- `--count N`: Limit the number of simulated packets (e.g., `--count 5`).
- `--delay SEC`: Add a pause between packets (e.g., `--delay 0.2`).
- `--log-dir PATH`: Write logs to a custom folder.

### Option C: Live Capture on Windows (Authorized Networks Only)
1. Open **PowerShell** or **Command Prompt** as **Administrator**.
2. Navigate to `network-packet-sniffer/`.
3. Run:
   ```powershell
   python main.py
   ```
4. Choose **1 → 2 (Live Raw Socket Capture)**, pick your local IPv4 interface, and press `Ctrl+C` (or type `m` and return to menu to use **2. Stop Packet Capture**).

> On Linux/macOS, run `sudo python3 main.py`.

---

## How to Run Tests

Run the full unit test suite with `pytest`:
```powershell
python -m pytest -v
```

If `pytest` is not installed in your Python environment, you can still run the parser test functions directly or install `pytest` via `pip install -r requirements.txt`.

---

## Example Output

```text
[Packet #4] 2026-12-21 19:31:55.053 | Raw Size: 119B
  IP Header   : IPv4 192.168.1.15 -> 93.184.216.34 | Proto: TCP (6) | Len: 119B | TTL: 64
  TCP Header  : TCP 52410 -> 80 (HTTP) | Flags: [ACK, PSH] | Seq: 100002 | Ack: 200002 | Win: 64240 | Payload: 79B
  Payload (79B):
  0000  47 45 54 20 2F 69 6E 64 65 78 2E 68 74 6D 6C 20  |GET /index.html |
  0010  48 54 54 50 2F 31 2E 31 0D 0A 48 6F 73 74 3A 20  |HTTP/1.1..Host: |
  0020  65 78 61 6D 70 6C 65 2E 63 6F 6D 0D 0A 55 73 65  |example.com..Use|
  0030  72 2D 41 67 65 6E 74 3A 20 45 64 75 53 6E 69 66  |r-Agent: EduSnif|
  ... (15 additional bytes omitted)
```

Redaction example (synthetic demo packet #12):
```text
  0000  47 45 54 20 2F 73 74 61 74 75 73 20 48 54 54 50  |GET /status HTTP|
  0010  2F 31 2E 31 0D 0A 41 75 74 68 6F 72 69 7A 61 74  |/1.1..Authorizat|
  0020  69 6F 6E 3A 20 5B 52 45 44 41 43 54 45 44 5D 0D  |ion: [REDACTED].|
  0030  0A 0D 0A                                         |...|
  [Note: Potential sensitive data was redacted for safety.]
```

See generated reference artifacts in:
- [`sample_logs/sample_packet_log.txt`](sample_logs/sample_packet_log.txt)
- [`sample_logs/sample_traffic_stats.csv`](sample_logs/sample_traffic_stats.csv)

---

## Limitations & Ethical Considerations

### Limitations
- **IPv4 Only:** Current parsers decode IPv4 headers (`version == 4`). IPv6 packets are not parsed in this version.
- **Encrypted Traffic:** Protocols such as HTTPS/TLS and SSH encrypt their payloads, so only headers and opaque ciphertext bytes are visible (shown safely as `.` in ASCII previews).
- **OS Privileges:** Live raw socket capture requires Administrator privileges on Windows (`SIO_RCVALL`) or root/`CAP_NET_RAW` on Linux/macOS.
- **Loopback Visibility:** On Windows, `SIO_RCVALL` typically captures traffic on active LAN/Wi-Fi interfaces rather than loopback (`127.0.0.1`).
- **Educational Scope:** Does not reassemble fragmented IP packets or reconstruct full TCP streams.

### Ethical Considerations
- Only capture traffic on networks and devices you **own or have explicit written authorization** to monitor.
- Never attempt to intercept passwords, session tokens, private messages, or other users' confidential data.
- Follow all applicable organizational policies and local cyber/privacy laws.
- Store and share only sanitized, educational logs such as the simulated files in `sample_logs/`.
