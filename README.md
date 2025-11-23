# IoTGuard

IoTGuard is a lightweight, Python-based network security tool designed to discover, classify, and analyze IoT devices on your local network. It combines active scanning (ARP, Port Scan) with passive monitoring to provide a real-time view of your network's security posture.

## Features

-   **Device Discovery**:
    -   **Active Scan**: Uses ARP to quickly find devices on the local subnet.
    -   **Passive Monitoring**: Listens for network traffic to detect devices in real-time without active probing.
    -   **mDNS Discovery**: Resolves hostnames using Multicast DNS.

-   **Device Fingerprinting & Classification**:
    -   Identifies device vendors via MAC OUI lookup.
    -   Classifies devices as **IoT**, **Mobile**, **Desktop**, or **Router** using a rule-based engine and ML heuristics.
    -   Detects Operating System (OS) using Nmap (with Scapy fallback).

-   **Vulnerability Assessment**:
    -   Checks for open high-risk ports (Telnet, RTSP, unencrypted MQTT/HTTP).
    -   **CVE Lookup**: Queries the CIRCL CVE API to identify known vulnerabilities in detected services (e.g., outdated Apache/PHP versions).
    -   Calculates a **Risk Score** (0-10) for each device.

-   **Real-time Dashboard**:
    -   Visualizes network traffic volume per device.
    -   Displays device distribution and risk metrics.

-   **Reporting**:
    -   Exports scan results to **JSON** and **PDF**.
    -   PDF reports include an Executive Summary with charts and a Security Scorecard.

## Installation

### Prerequisites
-   Python 3.8+
-   [Npcap](https://npcap.com/) (for Windows) or `libpcap` (for Linux) - Required for Scapy.
-   (Optional) [Nmap](https://nmap.org/) - For enhanced OS fingerprinting.

### Setup

1.  **Clone the repository**:
    ```bash
    git clone https://github.com/yourusername/IoTGuard.git
    cd IoTGuard
    ```

2.  **Create a Virtual Environment**:
    ```bash
    python -m venv venv
    # Windows
    .\venv\Scripts\activate
    # Linux/Mac
    source venv/bin/activate
    ```

3.  **Install Dependencies**:
    ```bash
    pip install -r requirements.txt
    ```

## Usage

1.  **Run the Application**:
    Make sure your virtual environment is activated.
    ```bash
    python main.py
    ```

2.  **Using the Tool**:
    -   **Scanner Tab**:
        -   Click **"Scan Local Network (ARP)"** to perform an active scan.
        -   Wait for the list to populate.
        -   Passive monitoring runs in the background; new devices will appear automatically as they communicate.
    -   **Dashboard Tab**:
        -   View real-time traffic charts.
    -   **Export**:
        -   Select a device to see details.
        -   Click **"Export Report"** to generate `scan_report.pdf` and `scan_report.json`.

## Project Structure

-   `core/`: Core logic for discovery, fingerprinting, and vulnerability checks.
-   `ui/`: PySide6 (Qt) user interface components.
-   `db/`: SQLite database handling.
-   `reports/`: PDF and JSON export logic.
-   `resources/`: Static assets (icons, OUI database).
-   `tests/`: Unit tests.

## Disclaimer

This tool is for **educational and defensive purposes only**. Do not use this tool to scan networks you do not own or have explicit permission to test. The authors are not responsible for any misuse.
