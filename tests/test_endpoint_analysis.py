"""Unit tests for endpoint extraction and communication pattern analysis."""

from endpoint_analysis import analyze_endpoints_and_patterns


def _sample_records():
    return [
        {
            "packet_no": 1,
            "timestamp": 1700000000.0,
            "timestamp_iso": "2023-11-14 22:13:20.000 UTC",
            "src_ip": "192.168.10.5",
            "dst_ip": "192.168.10.20",
            "src_port": 51000,
            "dst_port": 443,
            "transport": "TCP",
            "protocol": "HTTPS / TLS",
            "length": 74,
            "tcp_flags": "S",
            "dns_query": None,
            "dns_is_query": False,
            "info": "HTTPS / TLS [S]",
        },
        {
            "packet_no": 2,
            "timestamp": 1700000001.0,
            "timestamp_iso": "2023-11-14 22:13:21.000 UTC",
            "src_ip": "192.168.10.20",
            "dst_ip": "192.168.10.5",
            "src_port": 443,
            "dst_port": 51000,
            "transport": "TCP",
            "protocol": "HTTPS / TLS",
            "length": 74,
            "tcp_flags": "SA",
            "dns_query": None,
            "dns_is_query": False,
            "info": "HTTPS / TLS [SA]",
        },
        {
            "packet_no": 3,
            "timestamp": 1700000002.0,
            "timestamp_iso": "2023-11-14 22:13:22.000 UTC",
            "src_ip": "192.168.10.5",
            "dst_ip": "192.168.10.20",
            "src_port": 51000,
            "dst_port": 443,
            "transport": "TCP",
            "protocol": "HTTPS / TLS",
            "length": 320,
            "tcp_flags": "PA",
            "dns_query": None,
            "dns_is_query": False,
            "info": "HTTPS / TLS [PA]",
        },
        {
            "packet_no": 4,
            "timestamp": 1700000003.0,
            "timestamp_iso": "2023-11-14 22:13:23.000 UTC",
            "src_ip": "192.168.10.5",
            "dst_ip": "192.168.10.2",
            "src_port": 53001,
            "dst_port": 53,
            "transport": "UDP",
            "protocol": "DNS",
            "length": 88,
            "tcp_flags": "",
            "dns_query": "portal.lab.local",
            "dns_is_query": True,
            "info": "DNS Query: portal.lab.local",
        },
    ]


def test_endpoint_extraction_and_pattern_statistics():
    result = analyze_endpoints_and_patterns(_sample_records())

    # Endpoints table
    assert len(result["endpoints"]) == 3
    top_ep = result["endpoints"][0]
    assert top_ep["src_ip"] == "192.168.10.5"
    assert top_ep["dst_ip"] == "192.168.10.20"
    assert top_ep["dst_port"] == 443
    assert top_ep["packet_count"] == 2
    assert top_ep["total_bytes"] == 394

    # Top IPs & direction
    top_src = result["top_source_ips"][0]
    assert top_src["ip"] == "192.168.10.5"
    assert top_src["packets"] == 3

    ip_dir = {item["ip"]: item for item in result["ip_traffic_direction"]}
    assert ip_dir["192.168.10.5"]["packets_sent"] == 3
    assert ip_dir["192.168.10.5"]["packets_received"] == 1

    # Ports
    port_map = {p["port"]: p for p in result["top_destination_ports"]}
    assert port_map[443]["service"] == "HTTPS"
    assert port_map[53]["service"] == "DNS"

    # TCP patterns
    tcp = result["tcp_patterns"]
    assert tcp["syn_count"] == 1
    assert tcp["syn_ack_count"] == 1
    assert tcp["psh_ack_count"] == 1
    assert tcp["unanswered_syn_estimate"] == 0

    # DNS activity
    dns = result["dns_activity"]
    assert dns["total_queries"] == 1
    assert dns["unique_domains"] == 1
    assert dns["top_queried_domains"][0]["domain"] == "portal.lab.local"

    # Timeline
    assert len(result["timeline"]) == 4
    assert sum(b["packet_count"] for b in result["timeline"]) == 4

