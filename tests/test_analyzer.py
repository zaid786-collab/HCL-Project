"""Unit tests for PCAP validation, parsing, and protocol identification."""

from pathlib import Path

import pytest
from scapy.all import ARP, BOOTP, DHCP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

from analyzer import PcapValidationError, parse_pcap_packets, summarize_packets, validate_pcap_file


def test_validate_pcap_rejects_invalid_files(tmp_path: Path):
    bad_file = tmp_path / "malicious.exe"
    bad_file.write_bytes(b"MZ" + b"\x00" * 64)
    with pytest.raises(PcapValidationError):
        validate_pcap_file(bad_file)

    tiny_file = tmp_path / "tiny.pcap"
    tiny_file.write_bytes(b"\xd4\xc3\xb2\xa1")
    with pytest.raises(PcapValidationError):
        validate_pcap_file(tiny_file)


def test_protocol_identification_all_required_protocols(tmp_path: Path):
    pcap_path = tmp_path / "protocols.pcap"
    pkts = [
        # TCP generic (port 9000)
        Ether() / IP(src="192.168.10.10", dst="192.168.10.20") / TCP(sport=50001, dport=9000, flags="S"),
        # UDP generic (port 9001)
        Ether() / IP(src="192.168.10.10", dst="192.168.10.20") / UDP(sport=50002, dport=9001) / Raw(load=b"hello"),
        # DNS
        Ether() / IP(src="192.168.10.10", dst="192.168.10.2") / UDP(sport=53100, dport=53) / DNS(rd=1, qd=DNSQR(qname="lab.internal")),
        # HTTP
        Ether() / IP(src="192.168.10.10", dst="192.168.10.50") / TCP(sport=51000, dport=80, flags="PA") / Raw(load=b"GET / HTTP/1.1\r\nHost: lab\r\n\r\n"),
        # HTTPS / TLS
        Ether() / IP(src="192.168.10.10", dst="192.168.10.51") / TCP(sport=51001, dport=443, flags="PA") / Raw(load=b"\x16\x03\x01\x00\x05hello"),
        # ICMP
        Ether() / IP(src="192.168.10.10", dst="192.168.10.1") / ICMP(type=8, code=0),
        # ARP
        Ether() / ARP(psrc="192.168.10.10", pdst="192.168.10.1", op=1),
        # DHCP
        Ether() / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67) / BOOTP() / DHCP(options=[("message-type", "discover"), "end"]),
        # SSH
        Ether() / IP(src="192.168.10.10", dst="192.168.10.60") / TCP(sport=52000, dport=22, flags="PA") / Raw(load=b"SSH-2.0-OpenSSH_9.0"),
    ]
    for i, pkt in enumerate(pkts):
        pkt.time = 1700000000.0 + i * 0.5
    wrpcap(str(pcap_path), pkts)

    records = parse_pcap_packets(pcap_path)
    assert len(records) == 9

    identified = {r["protocol"] for r in records}
    expected = {"TCP", "UDP", "DNS", "HTTP", "HTTPS / TLS", "ICMP", "ARP", "DHCP", "SSH"}
    assert expected.issubset(identified)

    dns_rec = next(r for r in records if r["protocol"] == "DNS")
    assert dns_rec["dns_query"] == "lab.internal"
    assert dns_rec["dns_is_query"] is True

    summary = summarize_packets(records)
    assert summary["total_packets"] == 9
    assert summary["unique_protocol_count"] == 9
    assert summary["duration_seconds"] == pytest.approx(4.0, abs=0.01)
    assert summary["total_bytes"] > 0

