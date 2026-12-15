# Network Traffic Capture and Analysis System
**HCL Cybersecurity Internship / Academic Project**

A modular, full-stack network monitoring and PCAP analysis platform built with **Python**, **TShark**, **Scapy**, **Pandas**, **Flask**, **Chart.js**, and **ReportLab**. Designed strictly for **isolated, authorized lab networks** and **offline PCAP analysis**.

---

## Features
- **Live Packet Capture (`capture.py`)**: Enumerates interfaces via TShark (`tshark -D`), enforces explicit lab authorization confirmation and safe `shell=False` subprocess execution, displays real-time packet/size telemetry, and saves PCAP files. Gracefully falls back to offline PCAP analysis when TShark is absent.
- **PCAP Validation & Protocol Identification (`analyzer.py`)**: Validates PCAP/PCAPNG headers, parses packets via Scapy without exposing raw payload contents, and classifies `TCP`, `UDP`, `DNS`, `HTTP`, `HTTPS / TLS`, `ICMP`, `ARP`, `DHCP`, `SSH`, and `Other`.
- **Endpoint & Communication Pattern Analysis (`endpoint_analysis.py`)**: Uses Pandas to compute 5-tuple endpoint communication tables, top source/destination IPs, incoming vs. outgoing traffic distribution, frequently used destination ports, TCP flag/handshake patterns, DNS query activity, and traffic volume timelines.
- **Rule-Based Potential Security Indicators (`security_detection.py`)**: Flags high packet bursts, repeated TCP SYN attempts / multi-port probing, unusual port activity, excessive ICMP traffic, repeated DNS queries, and elevated TCP RST / ARP churn—explicitly labeled as **Potential Security Indicators (Not Confirmed Attacks)**.
- **Cybersecurity Dashboard (`templates/`, `static/`)**: Dark navy/cyan responsive UI with 7 dedicated pages (Dashboard, Live Packet Capture, PCAP File Analysis, Protocol Analysis, Endpoint Analysis, Security Indicators, Reports), local offline-ready Chart.js charts, and searchable/filterable tables.
- **PDF Report Generation (`report_generator.py`)**: Generates downloadable multi-section PDF reports with ReportLab directly from active analyzed PCAP data.

---

## Project Architecture
```text
HCL Cyber Project/
├── app.py                   # Flask backend, routing, upload validation, API
├── capture.py               # TShark packet capture & interface manager
├── analyzer.py              # PCAP validation, Scapy parsing, protocol categorization
├── endpoint_analysis.py     # Pandas endpoint tables & communication pattern analytics
├── security_detection.py    # Rule-based potential security indicator heuristics
├── report_generator.py      # ReportLab PDF report generation
├── sample_traffic.py        # Synthetic isolated-lab PCAP generator
├── requirements.txt         # Python dependencies
├── captures/                # Saved/uploaded PCAP files (includes sample_lab_traffic.pcap)
├── reports/                 # Generated downloadable PDF reports
├── static/
│   ├── css/style.css        # Cybersecurity dark theme & responsive table layout
│   └── js/
│       ├── app.js           # Dashboard charts, polling, search/filter logic
│       └── chart.umd.min.js # Local Chart.js bundle (works offline in isolated labs)
├── templates/               # 7 Jinja2 HTML pages + base layout
└── tests/                   # Pytest unit & integration tests
```

---

## Installation & Running on Windows

### 1. Prerequisites
- **Python 3.10+** (tested on Python 3.11)
- *(Optional for Live Capture)* **Wireshark / TShark** + **Npcap**:
  - Install from [https://www.wireshark.org/](https://www.wireshark.org/) and ensure **TShark** and **Npcap** are selected during installation.
  - Add `C:\Program Files\Wireshark` to your `PATH` (or set `TSHARK_PATH` environment variable).
  - If TShark is not installed, all **Offline PCAP Analysis**, **Dashboard**, **Security Indicators**, and **PDF Reporting** features remain fully functional.

### 2. Set Up Virtual Environment & Dependencies
Open PowerShell in the project folder:
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 3. Generate Sample Lab Traffic (Optional — already included)
```powershell
python sample_traffic.py
```
This creates `captures/sample_lab_traffic.pcap` containing synthetic multi-protocol lab packets (`TCP`, `UDP`, `DNS`, `HTTP`, `HTTPS / TLS`, `ICMP`, `ARP`, `DHCP`, `SSH`) plus controlled lab test patterns.

### 4. Run the Application
```powershell
python app.py
```
Open your browser to: **http://127.0.0.1:5000**

---

## Testing Instructions

### Automated Test Suite (`pytest`)
Run all unit and integration tests:
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
Covered test suites:
- `tests/test_capture.py`: Missing TShark fallback, authorization check, interface parsing, capture start/stop lifecycle, fast PCAP packet counting.
- `tests/test_analyzer.py`: PCAP header validation and classification of all 9 required protocols.
- `tests/test_endpoint_analysis.py`: 5-tuple endpoint extraction, IP directionality, port services, TCP flags, DNS activity, and timeline aggregation.
- `tests/test_security_detection.py`: Rule-based detection across burst, SYN probing, unusual ports, ICMP, and DNS rules with non-attack labeling.
- `tests/test_report_generator.py`: End-to-end PDF generation from actual PCAP data.
- `tests/test_app.py`: All 7 Flask routes, `/api/analysis`, upload validation, capture authorization, and PDF download.

### Isolated Lab Testing Guidelines
1. Use a dedicated, isolated virtual network (e.g., VirtualBox/VMware Host-Only adapter or isolated lab VLAN with Attacker Kali VM, Victim Ubuntu/Windows VM, and Monitoring host) with explicit authorization.
2. Optionally restrict capturable interfaces by setting:
   ```powershell
   $env:ALLOWED_CAPTURE_INTERFACES="1,eth0"
   ```
3. In **Live Packet Capture**, select the lab interface, check the **Authorization Confirmation** box, start capture, generate benign and test traffic inside the lab (e.g., web requests, DNS lookups, Nmap scan, ICMP sweep), click **Stop Capture**, and click **Analyze Captured PCAP**.
4. Never capture traffic on public, corporate, or unauthorized networks.

---

## Alignment with HCL Project Guide (`HCL Project Guide.pdf`)

| HCL Project Guide Module / Step | Implementation in This Project |
| :--- | :--- |
| **1. Traffic Collection & Visibility** | TShark live PCAP capture (`capture.py`), offline `.pcap`/`.pcapng` upload, East-West (internal ↔ internal) vs. North-South (internal ↔ external) classification, plus `DNS`, `HTTP/S`, `SMB`, `SSH`, `RDP`, `SMTP`, `ICMP`, `ARP`, `DHCP` identification (`analyzer.py`). |
| **2. Baseline Behavior Profiling** | Top talkers (`top_communicating_ips`), standard ports & services, DNS query profiling, per-host sent/received profiling, and time-bucketed bandwidth/traffic baseline (`endpoint_analysis.py`). |
| **3. Anomaly Detection Logic** | Rule-based & behavioral detection for traffic spikes, unusual ports, port probing, brute-force/lateral movement (`SMB`/`RDP`/`SSH`), periodic beaconing, DNS tunneling indicators, and high outbound transfers (`security_detection.py`). |
| **4. Threat Detection & MITRE Mapping** | Every potential security indicator includes **MITRE ATT&CK technique mapping** (e.g. `T1046`, `T1110`, `T1021`, `T1071.004`, `T1498`, `T1048`) and non-accusatory analyst verification guidance. |
| **5. Incident Investigation & Timeline** | Searchable packet metadata explorer, 5-tuple endpoint table, TCP handshake/RST breakdown, and traffic volume timeline (`dashboard.html`, `endpoints.html`, `pcap_analysis.html`). |
| **6. Post-Detection Reporting & Deliverables** | Downloadable ReportLab PDF (`report_generator.py`) covering detection method, severity, affected systems, MITRE mapping, PCAP evidence tables, containment/mitigation actions, and Zero Trust / segmentation prevention recommendations. |


