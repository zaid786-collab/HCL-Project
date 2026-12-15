"""
Endpoint and communication pattern analysis module using Pandas.

Computes endpoint communication tables, active source/destination IPs,
frequently used ports, incoming/outgoing traffic distribution, TCP connection
patterns, DNS query activity, and traffic volume over time.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any, Dict, List

import pandas as pd

COMMON_PORT_SERVICES: Dict[int, str] = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP-Server",
    68: "DHCP-Client",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    587: "SMTP-TLS",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
}


def get_port_service_name(port: int) -> str:
    """Return a human-friendly service label for a port number."""
    return COMMON_PORT_SERVICES.get(port, "Custom/Ephemeral")


def _classify_ip_scope(ip_str: str) -> str:
    """Classify an IP address as Private/Lab, Loopback, Multicast/Broadcast, or Public/External."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return "Link-Layer/Other"

    if addr.is_loopback:
        return "Loopback"
    if addr.is_multicast or ip_str == "255.255.255.255":
        return "Multicast/Broadcast"
    if addr.is_private or addr.is_link_local:
        return "Private/Lab"
    return "Public/External"


def _compute_timeline(df: pd.DataFrame) -> List[Dict[str, Any]]:
    """Aggregate packet count and byte volume into evenly spaced time buckets."""
    if df.empty:
        return []

    min_ts = float(df["timestamp"].min())
    max_ts = float(df["timestamp"].max())
    span = max(0.0, max_ts - min_ts)

    if span <= 15:
        bucket_seconds = 1
    elif span <= 120:
        bucket_seconds = 5
    elif span <= 600:
        bucket_seconds = 15
    elif span <= 1800:
        bucket_seconds = 60
    else:
        bucket_seconds = 300

    bucket_df = df.copy()
    bucket_df["bucket"] = ((bucket_df["timestamp"] - min_ts) // bucket_seconds).astype(int)
    grouped = (
        bucket_df.groupby("bucket", as_index=False)
        .agg(packet_count=("packet_no", "count"), total_bytes=("length", "sum"))
        .sort_values("bucket")
    )

    timeline: List[Dict[str, Any]] = []
    for _, row in grouped.iterrows():
        b_idx = int(row["bucket"])
        bucket_ts = min_ts + b_idx * bucket_seconds
        label = datetime.fromtimestamp(bucket_ts, tz=timezone.utc).strftime("%H:%M:%S")
        timeline.append(
            {
                "bucket_index": b_idx,
                "bucket_seconds": bucket_seconds,
                "label": label,
                "packet_count": int(row["packet_count"]),
                "total_bytes": int(row["total_bytes"]),
            }
        )
    return timeline


def analyze_endpoints_and_patterns(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Perform endpoint extraction and communication pattern analysis on parsed packet records.
    """
    if not records:
        return {
            "endpoints": [],
            "top_source_ips": [],
            "top_destination_ips": [],
            "top_communicating_ips": [],
            "top_destination_ports": [],
            "top_source_ports": [],
            "ip_traffic_direction": [],
            "traffic_scope_breakdown": [],
            "east_west_north_south": {
                "east_west_packets": 0,
                "north_south_packets": 0,
                "broadcast_multicast_packets": 0,
                "other_packets": 0,
            },
            "bandwidth_baseline": {
                "avg_packets_per_bucket": 0.0,
                "peak_packets_per_bucket": 0,
                "avg_bytes_per_bucket": 0.0,
                "peak_bytes_per_bucket": 0,
            },
            "communication_frequency": [],
            "tcp_patterns": {
                "total_tcp_packets": 0,
                "syn_count": 0,
                "syn_ack_count": 0,
                "ack_only_count": 0,
                "psh_ack_count": 0,
                "fin_count": 0,
                "rst_count": 0,
                "unanswered_syn_estimate": 0,
            },
            "dns_activity": {
                "total_dns_packets": 0,
                "total_queries": 0,
                "unique_domains": 0,
                "top_queried_domains": [],
                "top_dns_clients": [],
            },
            "timeline": [],
        }

    df = pd.DataFrame(records)

    # 1. Endpoint communication table (5-tuple: src_ip, dst_ip, src_port, dst_port, protocol)
    ep_df = df.copy()
    ep_df["src_port_display"] = ep_df["src_port"].apply(lambda p: int(p) if pd.notna(p) else "-")
    ep_df["dst_port_display"] = ep_df["dst_port"].apply(lambda p: int(p) if pd.notna(p) else "-")

    ep_grouped = (
        ep_df.groupby(["src_ip", "dst_ip", "src_port_display", "dst_port_display", "protocol"], as_index=False)
        .agg(packet_count=("packet_no", "count"), total_bytes=("length", "sum"))
        .sort_values(by=["packet_count", "total_bytes"], ascending=False)
    )

    endpoints = [
        {
            "src_ip": str(row["src_ip"]),
            "dst_ip": str(row["dst_ip"]),
            "src_port": row["src_port_display"] if row["src_port_display"] == "-" else int(row["src_port_display"]),
            "dst_port": row["dst_port_display"] if row["dst_port_display"] == "-" else int(row["dst_port_display"]),
            "protocol": str(row["protocol"]),
            "packet_count": int(row["packet_count"]),
            "total_bytes": int(row["total_bytes"]),
        }
        for _, row in ep_grouped.iterrows()
    ]

    # 2. Most active source & destination IPs
    src_grouped = (
        df.groupby("src_ip", as_index=False)
        .agg(packets=("packet_no", "count"), bytes=("length", "sum"))
        .sort_values(by="packets", ascending=False)
    )
    dst_grouped = (
        df.groupby("dst_ip", as_index=False)
        .agg(packets=("packet_no", "count"), bytes=("length", "sum"))
        .sort_values(by="packets", ascending=False)
    )

    top_source_ips = [
        {"ip": str(r["src_ip"]), "packets": int(r["packets"]), "bytes": int(r["bytes"]), "scope": _classify_ip_scope(str(r["src_ip"]))}
        for _, r in src_grouped.head(15).iterrows()
    ]
    top_destination_ips = [
        {"ip": str(r["dst_ip"]), "packets": int(r["packets"]), "bytes": int(r["bytes"]), "scope": _classify_ip_scope(str(r["dst_ip"]))}
        for _, r in dst_grouped.head(15).iterrows()
    ]

    # 3. Incoming and outgoing traffic distribution per IP
    sent_map = {str(r["src_ip"]): (int(r["packets"]), int(r["bytes"])) for _, r in src_grouped.iterrows()}
    recv_map = {str(r["dst_ip"]): (int(r["packets"]), int(r["bytes"])) for _, r in dst_grouped.iterrows()}
    all_ips = set(sent_map.keys()) | set(recv_map.keys())

    ip_direction = []
    for ip in all_ips:
        p_out, b_out = sent_map.get(ip, (0, 0))
        p_in, b_in = recv_map.get(ip, (0, 0))
        ip_direction.append(
            {
                "ip": ip,
                "scope": _classify_ip_scope(ip),
                "packets_sent": p_out,
                "packets_received": p_in,
                "total_packets": p_out + p_in,
                "bytes_sent": b_out,
                "bytes_received": b_in,
                "total_bytes": b_out + b_in,
            }
        )
    ip_direction.sort(key=lambda item: (item["total_packets"], item["total_bytes"]), reverse=True)
    top_communicating_ips = ip_direction[:10]

    # Traffic scope breakdown + East-West (Internal <-> Internal) vs North-South (Internal <-> External)
    scope_counts: Dict[str, int] = {}
    ew_packets = 0
    ns_packets = 0
    bm_packets = 0
    other_scope_packets = 0
    for _, row in df.iterrows():
        s_scope = _classify_ip_scope(str(row["src_ip"]))
        d_scope = _classify_ip_scope(str(row["dst_ip"]))
        direction_label = f"{s_scope} -> {d_scope}"
        scope_counts[direction_label] = scope_counts.get(direction_label, 0) + 1

        if "Multicast/Broadcast" in (s_scope, d_scope):
            bm_packets += 1
        elif s_scope == "Private/Lab" and d_scope == "Private/Lab":
            ew_packets += 1
        elif "Public/External" in (s_scope, d_scope):
            ns_packets += 1
        else:
            other_scope_packets += 1

    traffic_scope_breakdown = [
        {"direction": k, "packet_count": v}
        for k, v in sorted(scope_counts.items(), key=lambda item: item[1], reverse=True)
    ]
    east_west_north_south = {
        "east_west_packets": ew_packets,
        "north_south_packets": ns_packets,
        "broadcast_multicast_packets": bm_packets,
        "other_packets": other_scope_packets,
    }

    # 4. Frequently used ports
    dst_port_df = df[df["dst_port"].notna()].copy()
    top_destination_ports: List[Dict[str, Any]] = []
    if not dst_port_df.empty:
        dst_port_df["dst_port_int"] = dst_port_df["dst_port"].astype(int)
        dp_grouped = (
            dst_port_df.groupby("dst_port_int", as_index=False)
            .agg(packet_count=("packet_no", "count"), total_bytes=("length", "sum"))
            .sort_values(by="packet_count", ascending=False)
        )
        top_destination_ports = [
            {
                "port": int(r["dst_port_int"]),
                "service": get_port_service_name(int(r["dst_port_int"])),
                "packet_count": int(r["packet_count"]),
                "total_bytes": int(r["total_bytes"]),
            }
            for _, r in dp_grouped.head(15).iterrows()
        ]

    src_port_df = df[df["src_port"].notna()].copy()
    top_source_ports: List[Dict[str, Any]] = []
    if not src_port_df.empty:
        src_port_df["src_port_int"] = src_port_df["src_port"].astype(int)
        sp_grouped = (
            src_port_df.groupby("src_port_int", as_index=False)
            .agg(packet_count=("packet_no", "count"), total_bytes=("length", "sum"))
            .sort_values(by="packet_count", ascending=False)
        )
        top_source_ports = [
            {
                "port": int(r["src_port_int"]),
                "service": get_port_service_name(int(r["src_port_int"])),
                "packet_count": int(r["packet_count"]),
                "total_bytes": int(r["total_bytes"]),
            }
            for _, r in sp_grouped.head(15).iterrows()
        ]

    # 5. Communication frequency between IP pairs
    pair_grouped = (
        df.groupby(["src_ip", "dst_ip"], as_index=False)
        .agg(
            packet_count=("packet_no", "count"),
            total_bytes=("length", "sum"),
            first_ts=("timestamp", "min"),
            last_ts=("timestamp", "max"),
        )
        .sort_values(by="packet_count", ascending=False)
    )
    communication_frequency = []
    for _, r in pair_grouped.head(15).iterrows():
        span = max(0.001, float(r["last_ts"]) - float(r["first_ts"]))
        rate = round(int(r["packet_count"]) / span, 2) if float(r["last_ts"]) > float(r["first_ts"]) else float(r["packet_count"])
        communication_frequency.append(
            {
                "src_ip": str(r["src_ip"]),
                "dst_ip": str(r["dst_ip"]),
                "packet_count": int(r["packet_count"]),
                "total_bytes": int(r["total_bytes"]),
                "packets_per_second": rate,
            }
        )

    # 6. TCP connection patterns
    tcp_df = df[df["transport"] == "TCP"]
    flags_series = tcp_df["tcp_flags"].fillna("")
    syn_count = int(flags_series.apply(lambda f: "S" in f and "A" not in f).sum())
    syn_ack_count = int(flags_series.apply(lambda f: "S" in f and "A" in f).sum())
    ack_only_count = int(flags_series.apply(lambda f: f == "A").sum())
    psh_ack_count = int(flags_series.apply(lambda f: "P" in f and "A" in f).sum())
    fin_count = int(flags_series.apply(lambda f: "F" in f).sum())
    rst_count = int(flags_series.apply(lambda f: "R" in f).sum())

    tcp_patterns = {
        "total_tcp_packets": int(len(tcp_df)),
        "syn_count": syn_count,
        "syn_ack_count": syn_ack_count,
        "ack_only_count": ack_only_count,
        "psh_ack_count": psh_ack_count,
        "fin_count": fin_count,
        "rst_count": rst_count,
        "unanswered_syn_estimate": max(0, syn_count - syn_ack_count),
    }

    # 7. DNS query activity
    dns_df = df[df["protocol"] == "DNS"]
    dns_queries_df = dns_df[dns_df["dns_is_query"] == True]  # noqa: E712
    top_queried_domains: List[Dict[str, Any]] = []
    top_dns_clients: List[Dict[str, Any]] = []
    unique_domains = 0

    if not dns_queries_df.empty:
        valid_q = dns_queries_df[dns_queries_df["dns_query"].notna()]
        unique_domains = int(valid_q["dns_query"].nunique()) if not valid_q.empty else 0
        if not valid_q.empty:
            q_grouped = (
                valid_q.groupby("dns_query", as_index=False)
                .agg(query_count=("packet_no", "count"))
                .sort_values(by="query_count", ascending=False)
            )
            top_queried_domains = [
                {"domain": str(r["dns_query"]), "query_count": int(r["query_count"])}
                for _, r in q_grouped.head(15).iterrows()
            ]
        c_grouped = (
            dns_queries_df.groupby("src_ip", as_index=False)
            .agg(query_count=("packet_no", "count"))
            .sort_values(by="query_count", ascending=False)
        )
        top_dns_clients = [
            {"ip": str(r["src_ip"]), "query_count": int(r["query_count"])}
            for _, r in c_grouped.head(10).iterrows()
        ]

    dns_activity = {
        "total_dns_packets": int(len(dns_df)),
        "total_queries": int(len(dns_queries_df)),
        "unique_domains": unique_domains,
        "top_queried_domains": top_queried_domains,
        "top_dns_clients": top_dns_clients,
    }

    # 8. Traffic volume over time & baseline profiling
    timeline = _compute_timeline(df)
    if timeline:
        pkt_vals = [b["packet_count"] for b in timeline]
        byte_vals = [b["total_bytes"] for b in timeline]
        bandwidth_baseline = {
            "avg_packets_per_bucket": round(sum(pkt_vals) / len(pkt_vals), 2),
            "peak_packets_per_bucket": max(pkt_vals),
            "avg_bytes_per_bucket": round(sum(byte_vals) / len(byte_vals), 2),
            "peak_bytes_per_bucket": max(byte_vals),
        }
    else:
        bandwidth_baseline = {
            "avg_packets_per_bucket": 0.0,
            "peak_packets_per_bucket": 0,
            "avg_bytes_per_bucket": 0.0,
            "peak_bytes_per_bucket": 0,
        }

    return {
        "endpoints": endpoints,
        "top_source_ips": top_source_ips,
        "top_destination_ips": top_destination_ips,
        "top_communicating_ips": top_communicating_ips,
        "top_destination_ports": top_destination_ports,
        "top_source_ports": top_source_ports,
        "ip_traffic_direction": ip_direction[:25],
        "traffic_scope_breakdown": traffic_scope_breakdown,
        "east_west_north_south": east_west_north_south,
        "bandwidth_baseline": bandwidth_baseline,
        "communication_frequency": communication_frequency,
        "tcp_patterns": tcp_patterns,
        "dns_activity": dns_activity,
        "timeline": timeline,
    }

