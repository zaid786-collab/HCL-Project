"""Unit tests for rule-based security indicator detection."""

from security_detection import STATUS_LABEL, detect_security_indicators


def test_detects_all_indicator_categories_as_potential_indicators():
    records = []
    pkt_no = 1

    # 1. High burst (30 packets in same second) + unusual port 4444
    for i in range(30):
        records.append(
            {
                "packet_no": pkt_no,
                "timestamp": 1700000000.0 + (i * 0.01),
                "src_ip": "192.168.10.99",
                "dst_ip": "192.168.10.50",
                "src_port": 50000 + i,
                "dst_port": 4444,
                "transport": "TCP",
                "protocol": "TCP",
                "length": 64,
                "tcp_flags": "PA",
                "dns_query": None,
                "dns_is_query": False,
            }
        )
        pkt_no += 1

    # 2. Multi-port TCP SYN probing across 10 ports
    for port in range(20, 30):
        records.append(
            {
                "packet_no": pkt_no,
                "timestamp": 1700000002.0 + port * 0.05,
                "src_ip": "192.168.10.88",
                "dst_ip": "192.168.10.10",
                "src_port": 60000 + port,
                "dst_port": port,
                "transport": "TCP",
                "protocol": "TCP",
                "length": 60,
                "tcp_flags": "S",
                "dns_query": None,
                "dns_is_query": False,
            }
        )
        pkt_no += 1

    # 3. Excessive ICMP (18 packets)
    for i in range(18):
        records.append(
            {
                "packet_no": pkt_no,
                "timestamp": 1700000005.0 + i * 0.2,
                "src_ip": "192.168.10.77",
                "dst_ip": f"192.168.10.{i + 1}",
                "src_port": None,
                "dst_port": None,
                "transport": "ICMP",
                "protocol": "ICMP",
                "length": 74,
                "tcp_flags": "",
                "dns_query": None,
                "dns_is_query": False,
            }
        )
        pkt_no += 1

    # 4. Repeated DNS queries + DNS tunneling simulation (long domain)
    for i in range(12):
        records.append(
            {
                "packet_no": pkt_no,
                "timestamp": 1700000010.0 + i * 0.5,
                "src_ip": "192.168.10.66",
                "dst_ip": "192.168.10.2",
                "src_port": 54000 + i,
                "dst_port": 53,
                "transport": "UDP",
                "protocol": "DNS",
                "length": 82,
                "tcp_flags": "",
                "dns_query": "beacon-test.lab.local",
                "dns_is_query": True,
            }
        )
        pkt_no += 1

    records.append(
        {
            "packet_no": pkt_no,
            "timestamp": 1700000020.0,
            "src_ip": "192.168.10.66",
            "dst_ip": "192.168.10.2",
            "src_port": 54999,
            "dst_port": 53,
            "transport": "UDP",
            "protocol": "DNS",
            "length": 130,
            "tcp_flags": "",
            "dns_query": "aGVsbG8td29ybGQtZXhmaWwtc2ltdWxhdGlvbi10ZXN0.tunnel.lab.local",
            "dns_is_query": True,
        }
    )
    pkt_no += 1

    # 5. Lateral movement / brute-force SYN attempts on SMB (port 445)
    for i in range(9):
        records.append(
            {
                "packet_no": pkt_no,
                "timestamp": 1700000025.0 + i * 0.1,
                "src_ip": "192.168.10.88",
                "dst_ip": "192.168.10.30",
                "src_port": 62000 + i,
                "dst_port": 445,
                "transport": "TCP",
                "protocol": "SMB",
                "length": 66,
                "tcp_flags": "S",
                "dns_query": None,
                "dns_is_query": False,
            }
        )
        pkt_no += 1

    # 6. Regular-interval beaconing pattern (every 1.0s to 192.168.10.45:8443)
    for i in range(9):
        records.append(
            {
                "packet_no": pkt_no,
                "timestamp": 1700000040.0 + i * 1.0,
                "src_ip": "192.168.10.66",
                "dst_ip": "192.168.10.45",
                "src_port": 59000 + i,
                "dst_port": 8443,
                "transport": "TCP",
                "protocol": "HTTPS / TLS",
                "length": 120,
                "tcp_flags": "PA",
                "dns_query": None,
                "dns_is_query": False,
            }
        )
        pkt_no += 1

    res = detect_security_indicators(records)
    categories = {ind["category"] for ind in res["indicators"]}

    assert "High Packet Frequency" in categories
    assert "Unusual Port Activity" in categories
    assert "Repeated Connection Attempts" in categories
    assert "Excessive ICMP Traffic" in categories
    assert "Repeated DNS Queries" in categories
    assert "DNS Tunneling Indicator" in categories
    assert "Lateral Movement Signal" in categories
    assert "Beaconing Pattern" in categories

    for ind in res["indicators"]:
        assert ind["status_label"] == STATUS_LABEL
        assert "Potential" in ind["status_label"]
        assert ind["mitre_attack"].startswith("T")

    assert len(res["affected_systems"]) >= 4

    assert res["summary"]["total"] == len(res["indicators"])
    assert res["summary"]["high"] >= 1

