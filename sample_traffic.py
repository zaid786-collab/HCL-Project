"""
Synthetic isolated-lab PCAP generator for testing and offline demonstration.

Generates realistic multi-protocol packets (TCP, UDP, DNS, HTTP, HTTPS/TLS,
ICMP, ARP, DHCP, SSH) alongside controlled lab anomaly patterns so every
dashboard chart, endpoint table, security rule, and PDF report section
can be demonstrated without live network exposure.
"""

from __future__ import annotations

from pathlib import Path
from typing import List

from scapy.all import ARP, BOOTP, DHCP, DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap


def generate_sample_pcap(output_path: Path) -> Path:
    """Create a synthetic multi-protocol PCAP file at `output_path`."""
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    base_ts = 1734250000.0
    packets: List = []
    t = base_ts

    def add_pkt(pkt, step: float = 0.25) -> None:
        nonlocal t
        pkt.time = t
        packets.append(pkt)
        t += step

    # 1. DHCP Discover & Offer on isolated lab subnet (192.168.50.0/24)
    add_pkt(
        Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(chaddr=b"\x00\x11\x22\x33\x44\x55")
        / DHCP(options=[("message-type", "discover"), "end"]),
        0.2,
    )
    add_pkt(
        Ether(src="00:aa:bb:cc:dd:01", dst="00:11:22:33:44:55")
        / IP(src="192.168.50.1", dst="192.168.50.10")
        / UDP(sport=67, dport=68)
        / BOOTP(yiaddr="192.168.50.10")
        / DHCP(options=[("message-type", "offer"), "end"]),
        0.3,
    )

    # 2. Normal ARP resolution
    for host_last in (10, 11, 12, 20, 30):
        add_pkt(
            Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
            / ARP(psrc="192.168.50.10", pdst=f"192.168.50.{host_last}", op=1),
            0.15,
        )
        add_pkt(
            Ether(src=f"00:11:22:33:44:{host_last:02x}", dst="00:11:22:33:44:55")
            / ARP(psrc=f"192.168.50.{host_last}", pdst="192.168.50.10", op=2),
            0.15,
        )

    # 3. Normal DNS queries & responses
    normal_domains = [
        "intranet.hcl-lab.local",
        "git.hcl-lab.local",
        "monitor.hcl-lab.local",
        "auth.hcl-lab.local",
    ]
    for i, domain in enumerate(normal_domains):
        sport = 53200 + i
        add_pkt(
            Ether()
            / IP(src="192.168.50.10", dst="192.168.50.2")
            / UDP(sport=sport, dport=53)
            / DNS(id=100 + i, rd=1, qd=DNSQR(qname=domain)),
            0.2,
        )
        add_pkt(
            Ether()
            / IP(src="192.168.50.2", dst="192.168.50.10")
            / UDP(sport=53, dport=sport)
            / DNS(id=100 + i, qr=1, aa=1, qd=DNSQR(qname=domain), an=DNSRR(rrname=domain, rdata="192.168.50.20")),
            0.2,
        )

    # 4. HTTPS / TLS session (192.168.50.10 <-> 192.168.50.20:443)
    for idx in range(6):
        cport = 54010 + idx
        add_pkt(Ether() / IP(src="192.168.50.10", dst="192.168.50.20") / TCP(sport=cport, dport=443, flags="S"), 0.1)
        add_pkt(Ether() / IP(src="192.168.50.20", dst="192.168.50.10") / TCP(sport=443, dport=cport, flags="SA"), 0.1)
        add_pkt(Ether() / IP(src="192.168.50.10", dst="192.168.50.20") / TCP(sport=cport, dport=443, flags="A"), 0.1)
        add_pkt(
            Ether()
            / IP(src="192.168.50.10", dst="192.168.50.20")
            / TCP(sport=cport, dport=443, flags="PA")
            / Raw(load=b"\x16\x03\x03\x00\x40" + b"TLSClientHelloLabData" * 4),
            0.15,
        )
        add_pkt(
            Ether()
            / IP(src="192.168.50.20", dst="192.168.50.10")
            / TCP(sport=443, dport=cport, flags="PA")
            / Raw(load=b"\x17\x03\x03\x01\x00" + b"TLSAppPayloadLab" * 16),
            0.15,
        )
        add_pkt(Ether() / IP(src="192.168.50.10", dst="192.168.50.20") / TCP(sport=cport, dport=443, flags="FA"), 0.1)

    # 5. HTTP internal dashboard & API traffic (port 80)
    for idx in range(5):
        cport = 55000 + idx
        add_pkt(Ether() / IP(src="192.168.50.11", dst="192.168.50.30") / TCP(sport=cport, dport=80, flags="S"), 0.1)
        add_pkt(Ether() / IP(src="192.168.50.30", dst="192.168.50.11") / TCP(sport=80, dport=cport, flags="SA"), 0.1)
        add_pkt(
            Ether()
            / IP(src="192.168.50.11", dst="192.168.50.30")
            / TCP(sport=cport, dport=80, flags="PA")
            / Raw(load=b"GET /status HTTP/1.1\r\nHost: monitor.hcl-lab.local\r\n\r\n"),
            0.2,
        )
        add_pkt(
            Ether()
            / IP(src="192.168.50.30", dst="192.168.50.11")
            / TCP(sport=80, dport=cport, flags="PA")
            / Raw(load=b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\n\r\n{\"status\":\"healthy\"}"),
            0.2,
        )

    # 6. SSH admin session (192.168.50.12 -> 192.168.50.20:22)
    add_pkt(Ether() / IP(src="192.168.50.12", dst="192.168.50.20") / TCP(sport=56100, dport=22, flags="S"), 0.1)
    add_pkt(Ether() / IP(src="192.168.50.20", dst="192.168.50.12") / TCP(sport=22, dport=56100, flags="SA"), 0.1)
    for _ in range(6):
        add_pkt(
            Ether()
            / IP(src="192.168.50.12", dst="192.168.50.20")
            / TCP(sport=56100, dport=22, flags="PA")
            / Raw(load=b"SSH-2.0-OpenSSH_LabClient_SessionData"),
            0.25,
        )

    # 7. Generic UDP & TCP telemetry (ports 5140, 9100)
    for idx in range(8):
        add_pkt(
            Ether()
            / IP(src="192.168.50.30", dst="192.168.50.40")
            / UDP(sport=41000 + idx, dport=5140)
            / Raw(load=b"syslog-telemetry-heartbeat-record-" + str(idx).encode()),
            0.2,
        )
        add_pkt(
            Ether()
            / IP(src="192.168.50.20", dst="192.168.50.40")
            / TCP(sport=42000 + idx, dport=9100, flags="PA")
            / Raw(load=b"metrics-exporter-frame-" + str(idx).encode()),
            0.2,
        )

    # 8. Controlled Lab Test Anomalies (to demonstrate Security Indicators):
    # 8a. Multi-port SYN probe + burst from lab scanner 192.168.50.99 -> 192.168.50.20
    probe_ports = [21, 22, 23, 25, 80, 110, 139, 443, 445, 3306, 3389, 8080]
    for idx, dport in enumerate(probe_ports):
        add_pkt(
            Ether()
            / IP(src="192.168.50.99", dst="192.168.50.20")
            / TCP(sport=61000 + idx, dport=dport, flags="S"),
            0.02,
        )
        if dport in (21, 23, 445, 3389):
            add_pkt(
                Ether()
                / IP(src="192.168.50.20", dst="192.168.50.99")
                / TCP(sport=dport, dport=61000 + idx, flags="RA"),
                0.01,
            )

    # 8b. High packet burst + unusual test port 4444 (30 packets in < 0.6s)
    for idx in range(30):
        add_pkt(
            Ether()
            / IP(src="192.168.50.99", dst="192.168.50.77")
            / TCP(sport=62000 + idx, dport=4444, flags="PA")
            / Raw(load=b"LAB_TEST_SIMULATION_PACKET"),
            0.015,
        )

    # 8c. ICMP ping sweep from 192.168.50.88 across 18 lab IPs
    for last_octet in range(1, 19):
        add_pkt(
            Ether()
            / IP(src="192.168.50.88", dst=f"192.168.50.{last_octet}")
            / ICMP(type=8, code=0),
            0.1,
        )

    # 8d. Repeated DNS lookups & DNS tunneling simulation from 192.168.50.77
    for idx in range(12):
        add_pkt(
            Ether()
            / IP(src="192.168.50.77", dst="192.168.50.2")
            / UDP(sport=57000 + idx, dport=53)
            / DNS(id=900 + idx, rd=1, qd=DNSQR(qname="telemetry-beacon.lab.local")),
            0.2,
        )
    add_pkt(
        Ether()
        / IP(src="192.168.50.77", dst="192.168.50.2")
        / UDP(sport=57099, dport=53)
        / DNS(id=999, rd=1, qd=DNSQR(qname="aGVsbG8td29ybGQtZXhmaWwtc2ltdWxhdGlvbi10ZXN0.tunnel.lab.local")),
        0.2,
    )

    # 8e. East-West SMB/RDP lateral movement simulation & North-South external HTTPS sample
    for idx in range(9):
        add_pkt(
            Ether()
            / IP(src="192.168.50.99", dst="192.168.50.30")
            / TCP(sport=63000 + idx, dport=445, flags="S"),
            0.08,
        )
    add_pkt(
        Ether()
        / IP(src="192.168.50.10", dst="93.184.216.34")
        / TCP(sport=58001, dport=443, flags="PA")
        / Raw(load=b"\x16\x03\x03\x00\x20ExternalLabHTTPSCheck"),
        0.2,
    )
    add_pkt(
        Ether()
        / IP(src="192.168.50.12", dst="192.168.50.25")
        / TCP(sport=58002, dport=25, flags="PA")
        / Raw(load=b"EHLO mail.hcl-lab.local\r\n"),
        0.2,
    )

    wrpcap(str(output), packets)
    return output


if __name__ == "__main__":
    dest = Path(__file__).resolve().parent / "captures" / "sample_lab_traffic.pcap"
    created = generate_sample_pcap(dest)
    print(f"Generated sample PCAP at {created} ({created.stat().st_size} bytes)")

