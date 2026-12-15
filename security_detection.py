"""
Rule-based and behavior-based potential security indicator detection module.

Analyzes parsed packet metadata for anomalous patterns aligned with the
HCL Network Traffic Analysis and Anomaly Detection framework:
- High packet frequency & traffic spikes
- Repeated connection attempts & port probing
- Brute-force & lateral movement signals (SSH, RDP, SMB)
- Unusual / non-standard port activity
- Excessive ICMP traffic
- Repeated DNS queries, beaconing periodicity & DNS tunneling indicators
- Potential outbound data exfiltration volume & TCP RST / ARP churn

All findings include MITRE ATT&CK mapping and are explicitly labeled as
*Potential Security Indicators* rather than confirmed attacks.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Dict, List

import pandas as pd

STATUS_LABEL = "Potential Security Indicator (Not a Confirmed Attack)"

UNUSUAL_PORTS: Dict[int, str] = {
    21: "FTP (cleartext file transfer)",
    23: "Telnet (unencrypted remote access)",
    135: "MSRPC",
    139: "NetBIOS Session",
    445: "SMB (lateral movement target)",
    1337: "Non-standard / commonly flagged lab port 1337",
    3389: "RDP (remote desktop)",
    4444: "Non-standard port 4444 (common reverse-shell test port)",
    5555: "Non-standard port 5555",
    5900: "VNC (remote desktop)",
    6667: "IRC",
    31337: "Non-standard port 31337",
}

AUTH_AND_LATERAL_PORTS: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    3389: "RDP",
    5985: "WinRM",
}

DEFAULT_THRESHOLDS: Dict[str, int] = {
    "burst_packets_per_sec": 25,
    "repeated_syn_count": 12,
    "port_scan_unique_ports": 8,
    "excessive_icmp_count": 15,
    "repeated_dns_same_domain": 10,
    "dns_tunnel_min_length": 45,
    "high_rst_count": 10,
    "excessive_arp_count": 15,
    "auth_brute_force_syn_count": 8,
    "beaconing_min_packets": 8,
    "exfil_outbound_bytes": 50000,
}


def _is_private_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_link_local
    except ValueError:
        return False


def _is_public_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return not (addr.is_private or addr.is_loopback or addr.is_multicast or addr.is_link_local)
    except ValueError:
        return False


def detect_security_indicators(
    records: List[Dict[str, Any]],
    thresholds: Dict[str, int] | None = None,
) -> Dict[str, Any]:
    """
    Evaluate rule-based and behavioral heuristics over parsed packet metadata.

    Returns a dictionary with `disclaimer`, `summary`, `affected_systems`, and `indicators`.
    """
    cfg = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    disclaimer = (
        "Heuristic and behavioral rules highlight potential security indicators based on "
        "traffic metadata thresholds. These observations are not confirmed attacks and should "
        "be correlated with authorized lab activity."
    )

    if not records:
        return {
            "disclaimer": disclaimer,
            "summary": {"total": 0, "high": 0, "medium": 0, "low": 0},
            "affected_systems": [],
            "indicators": [],
        }

    df = pd.DataFrame(records)
    indicators: List[Dict[str, Any]] = []
    affected_hosts: set[str] = set()
    idx = 1

    def add_indicator(
        category: str,
        severity: str,
        title: str,
        description: str,
        recommendation: str,
        mitre_attack: str,
        source_ip: str = "-",
        destination_ip: str = "-",
        observed_metric: str = "",
    ) -> None:
        nonlocal idx
        for ip_candidate in (source_ip, destination_ip):
            if ip_candidate not in ("-", "") and "target(" not in ip_candidate:
                affected_hosts.add(ip_candidate)

        indicators.append(
            {
                "id": f"IND-{idx:03d}",
                "category": category,
                "severity": severity,
                "status_label": STATUS_LABEL,
                "mitre_attack": mitre_attack,
                "title": title,
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "observed_metric": observed_metric,
                "description": description,
                "recommendation": recommendation,
            }
        )
        idx += 1

    # 1. Unusually high packet frequency / traffic spike (1-second burst per source IP)
    burst_df = df.copy()
    burst_df["sec_bucket"] = burst_df["timestamp"].astype(int)
    per_sec = burst_df.groupby(["src_ip", "sec_bucket"], as_index=False).agg(pkt_count=("packet_no", "count"))
    high_bursts = (
        per_sec[per_sec["pkt_count"] >= cfg["burst_packets_per_sec"]]
        .groupby("src_ip", as_index=False)["pkt_count"]
        .max()
    )
    for _, row in high_bursts.iterrows():
        peak = int(row["pkt_count"])
        severity = "High" if peak >= cfg["burst_packets_per_sec"] * 2 else "Medium"
        add_indicator(
            category="High Packet Frequency",
            severity=severity,
            mitre_attack="T1498 - Network Denial of Service",
            title="Traffic spike / high packet rate burst from source host",
            source_ip=str(row["src_ip"]),
            observed_metric=f"{peak} packets/sec (threshold: {cfg['burst_packets_per_sec']})",
            description=(
                f"Host {row['src_ip']} generated up to {peak} packets within a 1-second interval. "
                "This potential indicator may reflect automated scanning, stress testing, or flooding."
            ),
            recommendation="Verify whether a planned load test or scan was running; enforce rate limits if unexpected.",
        )

    # 2. Repeated connection attempts, multi-port probing, brute force, & lateral movement
    tcp_df = df[df["transport"] == "TCP"].copy()
    if not tcp_df.empty:
        syn_df = tcp_df[tcp_df["tcp_flags"].fillna("").apply(lambda f: "S" in f and "A" not in f)]
        if not syn_df.empty:
            pair_syn = (
                syn_df.groupby(["src_ip", "dst_ip"], as_index=False)
                .agg(syn_count=("packet_no", "count"), unique_ports=("dst_port", "nunique"))
            )
            for _, row in pair_syn.iterrows():
                syn_count = int(row["syn_count"])
                unique_ports = int(row["unique_ports"])
                if unique_ports >= cfg["port_scan_unique_ports"]:
                    add_indicator(
                        category="Repeated Connection Attempts",
                        severity="High",
                        mitre_attack="T1046 - Network Service Discovery",
                        title="Potential port-probing pattern (multiple destination ports)",
                        source_ip=str(row["src_ip"]),
                        destination_ip=str(row["dst_ip"]),
                        observed_metric=f"{unique_ports} distinct ports, {syn_count} SYN packets",
                        description=(
                            f"Host {row['src_ip']} sent TCP SYN packets to {unique_ports} distinct ports on "
                            f"{row['dst_ip']}. This is a potential indicator of Nmap/port enumeration."
                        ),
                        recommendation="Confirm authorized vulnerability discovery; apply host firewall & segmentation rules.",
                    )
                elif syn_count >= cfg["repeated_syn_count"]:
                    add_indicator(
                        category="Repeated Connection Attempts",
                        severity="Medium",
                        mitre_attack="T1110 - Brute Force",
                        title="Repeated TCP connection attempts to a single target",
                        source_ip=str(row["src_ip"]),
                        destination_ip=str(row["dst_ip"]),
                        observed_metric=f"{syn_count} SYN packets (threshold: {cfg['repeated_syn_count']})",
                        description=(
                            f"Host {row['src_ip']} initiated {syn_count} TCP SYN connection attempts to "
                            f"{row['dst_ip']}. May indicate retry loops, brute-force attempts, or SYN probing."
                        ),
                        recommendation="Inspect target authentication logs and client retry behavior.",
                    )

            # Brute-force / Lateral movement signals on remote-access ports (SSH/RDP/SMB)
            auth_syn = syn_df[syn_df["dst_port"].isin(AUTH_AND_LATERAL_PORTS.keys())]
            if not auth_syn.empty:
                auth_grouped = (
                    auth_syn.groupby(["src_ip", "dst_ip", "dst_port"], as_index=False)
                    .agg(attempts=("packet_no", "count"))
                )
                for _, row in auth_grouped[auth_grouped["attempts"] >= cfg["auth_brute_force_syn_count"]].iterrows():
                    dport = int(row["dst_port"])
                    svc = AUTH_AND_LATERAL_PORTS[dport]
                    east_west = _is_private_ip(str(row["src_ip"])) and _is_private_ip(str(row["dst_ip"]))
                    mitre = "T1021 - Remote Services" if east_west else "T1110 - Brute Force"
                    cat = "Lateral Movement Signal" if east_west and dport in (445, 3389, 22, 5985) else "Repeated Connection Attempts"
                    add_indicator(
                        category=cat,
                        severity="High",
                        mitre_attack=mitre,
                        title=f"Repeated {svc} (port {dport}) connection attempts",
                        source_ip=str(row["src_ip"]),
                        destination_ip=str(row["dst_ip"]),
                        observed_metric=f"{int(row['attempts'])} SYN attempts on {svc} ({dport})",
                        description=(
                            f"Host {row['src_ip']} initiated {int(row['attempts'])} connections to {svc} port {dport} "
                            f"on {row['dst_ip']}. May indicate credential brute-force or internal lateral movement."
                        ),
                        recommendation="Review auth logs, restrict admin ports via Zero Trust/MFA, and isolate host if unauthorized.",
                    )

        # High TCP RST volume (rejected/closed ports)
        rst_df = tcp_df[tcp_df["tcp_flags"].fillna("").apply(lambda f: "R" in f)]
        if not rst_df.empty:
            rst_by_pair = rst_df.groupby(["src_ip", "dst_ip"], as_index=False).agg(rst_count=("packet_no", "count"))
            for _, row in rst_by_pair[rst_by_pair["rst_count"] >= cfg["high_rst_count"]].iterrows():
                cnt = int(row["rst_count"])
                add_indicator(
                    category="Unexpected Communication Pattern",
                    severity="Medium",
                    mitre_attack="T1046 - Network Service Discovery",
                    title="Elevated TCP Reset (RST) responses observed",
                    source_ip=str(row["src_ip"]),
                    destination_ip=str(row["dst_ip"]),
                    observed_metric=f"{cnt} RST packets",
                    description=(
                        f"{cnt} TCP RST packets observed between {row['src_ip']} and {row['dst_ip']}. "
                        "Frequent resets often accompany closed-port probes or aborted sessions."
                    ),
                    recommendation="Check whether closed ports were probed or an application dropped connections.",
                )

    # 3. Unusual port activity
    port_df = df[df["dst_port"].notna()].copy()
    if not port_df.empty:
        port_df["dst_port_int"] = port_df["dst_port"].astype(int)
        flagged_ports = port_df[port_df["dst_port_int"].isin(UNUSUAL_PORTS.keys())]
        if not flagged_ports.empty:
            grouped_ports = (
                flagged_ports.groupby(["src_ip", "dst_ip", "dst_port_int"], as_index=False)
                .agg(pkt_count=("packet_no", "count"))
            )
            for _, row in grouped_ports.iterrows():
                port_num = int(row["dst_port_int"])
                cnt = int(row["pkt_count"])
                reason = UNUSUAL_PORTS[port_num]
                severity = "High" if port_num in (4444, 31337, 1337) else "Low"
                mitre = "T1571 - Non-Standard Port" if port_num in (4444, 31337, 1337, 5555) else "T1021 - Remote Services"
                add_indicator(
                    category="Unusual Port Activity",
                    severity=severity,
                    mitre_attack=mitre,
                    title=f"Traffic targeting monitored/unusual port {port_num}",
                    source_ip=str(row["src_ip"]),
                    destination_ip=str(row["dst_ip"]),
                    observed_metric=f"Port {port_num} ({cnt} packets)",
                    description=(
                        f"Observed {cnt} packets from {row['src_ip']} to {row['dst_ip']} on port {port_num} "
                        f"({reason})."
                    ),
                    recommendation="Verify if this service/port is expected and enforce egress/ingress filtering.",
                )

    # 4. Excessive ICMP traffic
    icmp_df = df[df["protocol"] == "ICMP"]
    if not icmp_df.empty:
        icmp_by_src = (
            icmp_df.groupby("src_ip", as_index=False)
            .agg(icmp_count=("packet_no", "count"), unique_targets=("dst_ip", "nunique"))
        )
        for _, row in icmp_by_src[icmp_by_src["icmp_count"] >= cfg["excessive_icmp_count"]].iterrows():
            cnt = int(row["icmp_count"])
            targets = int(row["unique_targets"])
            severity = "High" if cnt >= cfg["excessive_icmp_count"] * 2 else "Medium"
            add_indicator(
                category="Excessive ICMP Traffic",
                severity=severity,
                mitre_attack="T1018 - Remote System Discovery",
                title="High volume of ICMP packets from source host",
                source_ip=str(row["src_ip"]),
                destination_ip=f"{targets} target(s)",
                observed_metric=f"{cnt} ICMP packets across {targets} target(s)",
                description=(
                    f"Host {row['src_ip']} sent {cnt} ICMP packets to {targets} destination(s). "
                    "This is a potential indicator of an ICMP ping sweep or diagnostic flood."
                ),
                recommendation="Confirm whether network reachability testing or ping diagnostics were active.",
            )

    # 5. Repeated DNS queries & DNS tunneling indicators
    dns_q_df = df[(df["protocol"] == "DNS") & (df["dns_is_query"] == True) & (df["dns_query"].notna())]  # noqa: E712
    if not dns_q_df.empty:
        dns_grouped = (
            dns_q_df.groupby(["src_ip", "dns_query"], as_index=False)
            .agg(query_count=("packet_no", "count"))
        )
        for _, row in dns_grouped[dns_grouped["query_count"] >= cfg["repeated_dns_same_domain"]].iterrows():
            cnt = int(row["query_count"])
            domain = str(row["dns_query"])
            add_indicator(
                category="Repeated DNS Queries",
                severity="Medium",
                mitre_attack="T1071.004 - Application Layer Protocol: DNS",
                title=f"Repeated DNS lookups / potential beaconing for '{domain}'",
                source_ip=str(row["src_ip"]),
                observed_metric=f"{cnt} queries (threshold: {cfg['repeated_dns_same_domain']})",
                description=(
                    f"Host {row['src_ip']} issued {cnt} DNS queries for '{domain}'. "
                    "Repeated lookups can indicate DNS caching failure, polling, or C2 beaconing."
                ),
                recommendation="Inspect local DNS resolver configuration and process making repeated lookups.",
            )

        # DNS Tunneling heuristic (abnormally long domains / deep subdomain encoding)
        tunnel_candidates = dns_q_df[
            dns_q_df["dns_query"].apply(lambda q: len(str(q)) >= cfg["dns_tunnel_min_length"] or str(q).count(".") >= 4)
        ]
        if not tunnel_candidates.empty:
            t_grouped = (
                tunnel_candidates.groupby("src_ip", as_index=False)
                .agg(count=("packet_no", "count"), sample_domain=("dns_query", "first"))
            )
            for _, row in t_grouped.iterrows():
                sample = str(row["sample_domain"])
                add_indicator(
                    category="DNS Tunneling Indicator",
                    severity="High",
                    mitre_attack="T1071.004 - Application Layer Protocol: DNS",
                    title="Unusually long or deeply nested DNS query detected",
                    source_ip=str(row["src_ip"]),
                    observed_metric=f"{int(row['count'])} query(ies), len={len(sample)}",
                    description=(
                        f"Host {row['src_ip']} queried an unusually long/nested domain ('{sample[:60]}...'). "
                        "High-length subdomains are a potential indicator of DNS tunneling or data encoding."
                    ),
                    recommendation="Inspect DNS logs for encoded payloads and block unauthorized external DNS resolvers.",
                )

    # 6. Behavioral beaconing check (regular interval connections to same dst_ip:dst_port)
    if not port_df.empty:
        beacon_groups = port_df.groupby(["src_ip", "dst_ip", "dst_port_int"])
        for (src_ip, dst_ip, dport), grp in beacon_groups:
            if len(grp) < cfg["beaconing_min_packets"]:
                continue
            times = sorted(grp["timestamp"].tolist())
            deltas = [times[i] - times[i - 1] for i in range(1, len(times)) if times[i] > times[i - 1]]
            if len(deltas) >= cfg["beaconing_min_packets"] - 1:
                mean_delta = sum(deltas) / len(deltas)
                if mean_delta >= 0.1:
                    variance = sum((d - mean_delta) ** 2 for d in deltas) / len(deltas)
                    cv = (variance ** 0.5) / mean_delta
                    if cv <= 0.18:
                        add_indicator(
                            category="Beaconing Pattern",
                            severity="Medium",
                            mitre_attack="T1071 - Application Layer Protocol",
                            title=f"Periodic connection cadence detected to port {int(dport)}",
                            source_ip=str(src_ip),
                            destination_ip=str(dst_ip),
                            observed_metric=f"{len(grp)} pkts every ~{mean_delta:.2f}s (CV={cv:.2f})",
                            description=(
                                f"Host {src_ip} communicated with {dst_ip}:{int(dport)} at highly regular intervals "
                                f"(mean {mean_delta:.2f}s). Regular periodicity can indicate automated polling or C2 beaconing."
                            ),
                            recommendation="Validate whether this periodic traffic belongs to a legitimate telemetry/heartbeat service.",
                        )

    # 7. Potential outbound data exfiltration volume (Internal -> Public IP large bytes)
    ext_df = df[df.apply(lambda r: _is_private_ip(str(r["src_ip"])) and _is_public_ip(str(r["dst_ip"])), axis=1)]
    if not ext_df.empty:
        ext_grouped = ext_df.groupby(["src_ip", "dst_ip"], as_index=False).agg(total_bytes=("length", "sum"), pkts=("packet_no", "count"))
        for _, row in ext_grouped[ext_grouped["total_bytes"] >= cfg["exfil_outbound_bytes"]].iterrows():
            b = int(row["total_bytes"])
            add_indicator(
                category="Potential Data Exfiltration",
                severity="High",
                mitre_attack="T1048 - Exfiltration Over Alternative Protocol",
                title="High outbound data volume to external IP address",
                source_ip=str(row["src_ip"]),
                destination_ip=str(row["dst_ip"]),
                observed_metric=f"{b:,} bytes across {int(row['pkts'])} packets",
                description=(
                    f"Internal host {row['src_ip']} transferred {b:,} bytes to external IP {row['dst_ip']}. "
                    "Verify whether this outbound transfer aligns with authorized business/lab traffic."
                ),
                recommendation="Inspect egress proxy/firewall logs and verify destination reputation.",
            )

    # 8. Unexpected ARP / broadcast churn
    arp_df = df[df["protocol"] == "ARP"]
    if not arp_df.empty:
        arp_by_src = arp_df.groupby("src_ip", as_index=False).agg(arp_count=("packet_no", "count"))
        for _, row in arp_by_src[arp_by_src["arp_count"] >= cfg["excessive_arp_count"]].iterrows():
            cnt = int(row["arp_count"])
            add_indicator(
                category="Unexpected Communication Pattern",
                severity="Medium",
                mitre_attack="T1557.002 - ARP Cache Poisoning",
                title="Elevated ARP discovery / announcement activity",
                source_ip=str(row["src_ip"]),
                observed_metric=f"{cnt} ARP packets",
                description=(
                    f"Source {row['src_ip']} generated {cnt} ARP packets. High ARP rates can reflect "
                    "subnet discovery sweeps or potential ARP spoofing tests."
                ),
                recommendation="Verify ARP table consistency on lab switches and hosts.",
            )

    severity_rank = {"High": 0, "Medium": 1, "Low": 2}
    indicators.sort(key=lambda item: severity_rank.get(item["severity"], 3))

    summary = {
        "total": len(indicators),
        "high": sum(1 for i in indicators if i["severity"] == "High"),
        "medium": sum(1 for i in indicators if i["severity"] == "Medium"),
        "low": sum(1 for i in indicators if i["severity"] == "Low"),
    }

    return {
        "disclaimer": disclaimer,
        "summary": summary,
        "affected_systems": sorted(affected_hosts),
        "indicators": indicators,
    }
