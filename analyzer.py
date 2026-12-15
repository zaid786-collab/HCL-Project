"""
PCAP validation, Scapy-based packet parsing, and protocol identification module.

Extracts safe packet metadata (IPs, ports, protocols, TCP flags, DNS query names,
timestamps, lengths) without exposing raw payload contents, and summarizes traffic
statistics using Pandas.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd
from scapy.all import ARP, BOOTP, DHCP, DNS, DNSQR, ICMP, IP, IPv6, PcapReader, Raw, TCP, UDP, Ether
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest

# Valid PCAP and PCAPNG magic byte prefixes
_VALID_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",  # PCAPNG Section Header Block
}

MAX_PCAP_BYTES = 100 * 1024 * 1024  # 100 MB safety cap

_HTTP_PREFIXES = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"HTTP/1.",
    b"HTTP/2",
)


class PcapValidationError(ValueError):
    """Raised when an uploaded or selected file is not a valid PCAP/PCAPNG file."""


def validate_pcap_file(filepath: Path) -> None:
    """Validate existence, size bounds, extension, and PCAP/PCAPNG magic header."""
    path = Path(filepath)
    if not path.is_file():
        raise PcapValidationError(f"PCAP file not found: {path.name}")

    size = path.stat().st_size
    if size < 24:
        raise PcapValidationError(f"File '{path.name}' is too small ({size} bytes) to be a valid PCAP.")
    if size > MAX_PCAP_BYTES:
        raise PcapValidationError(f"File '{path.name}' exceeds maximum supported size ({MAX_PCAP_BYTES // (1024 * 1024)} MB).")

    with path.open("rb") as fh:
        magic = fh.read(4)
    if magic not in _VALID_PCAP_MAGICS:
        raise PcapValidationError(
            f"File '{path.name}' does not have a valid PCAP or PCAPNG header."
        )


def _format_tcp_flags(tcp_layer: TCP) -> str:
    """Return compact TCP flag string (e.g. 'S', 'SA', 'PA', 'R')."""
    return str(tcp_layer.flags) if tcp_layer.flags is not None else ""


def _identify_protocol(pkt: Any, sport: Optional[int], dport: Optional[int]) -> Tuple[str, str]:
    """
    Classify a Scapy packet into `(transport_protocol, classified_protocol)`.

    Supports: TCP, UDP, DNS, HTTP, HTTPS / TLS, ICMP, ARP, DHCP, SSH,
    SMB, RDP, SMTP, and Other.
    """
    if pkt.haslayer(ARP):
        return "ARP", "ARP"

    if pkt.haslayer(ICMP) or pkt.haslayer(ICMPv6EchoRequest) or pkt.haslayer(ICMPv6EchoReply):
        return "ICMP", "ICMP"

    ports = {p for p in (sport, dport) if p is not None}

    if pkt.haslayer(UDP):
        if pkt.haslayer(DHCP) or pkt.haslayer(BOOTP) or bool(ports & {67, 68}):
            return "UDP", "DHCP"
        if pkt.haslayer(DNS) or 53 in ports:
            return "UDP", "DNS"
        return "UDP", "UDP"

    if pkt.haslayer(TCP):
        raw_bytes = bytes(pkt[Raw].load[:16]) if pkt.haslayer(Raw) else b""

        if 53 in ports or pkt.haslayer(DNS):
            return "TCP", "DNS"
        if 22 in ports or raw_bytes.startswith(b"SSH-"):
            return "TCP", "SSH"
        if bool(ports & {445, 139}):
            return "TCP", "SMB"
        if 3389 in ports:
            return "TCP", "RDP"
        if bool(ports & {25, 587}):
            return "TCP", "SMTP"
        if bool(ports & {443, 8443}) or (
            len(raw_bytes) >= 3 and raw_bytes[0] in (0x14, 0x15, 0x16, 0x17) and raw_bytes[1] == 0x03
        ):
            return "TCP", "HTTPS / TLS"
        if bool(ports & {80, 8080, 8000}) or raw_bytes.startswith(_HTTP_PREFIXES):
            return "TCP", "HTTP"
        return "TCP", "TCP"

    if pkt.haslayer(IPv6) and pkt[IPv6].nh == 58:
        return "ICMP", "ICMP"

    return "Other", "Other"


def _extract_ip_addresses(pkt: Any) -> Tuple[str, str]:
    """Extract source and destination IP addresses, falling back to ARP/Ethernet addresses."""
    if pkt.haslayer(IP):
        return str(pkt[IP].src), str(pkt[IP].dst)
    if pkt.haslayer(IPv6):
        return str(pkt[IPv6].src), str(pkt[IPv6].dst)
    if pkt.haslayer(ARP):
        src = str(pkt[ARP].psrc or pkt[ARP].hwsrc or "Unknown")
        dst = str(pkt[ARP].pdst or pkt[ARP].hwdst or "Broadcast")
        return src, dst
    if pkt.haslayer(Ether):
        return str(pkt[Ether].src), str(pkt[Ether].dst)
    return "Unknown", "Unknown"


def _extract_dns_metadata(pkt: Any) -> Tuple[Optional[str], bool]:
    """Return safe DNS query name (if present) and whether packet is a DNS query."""
    if not pkt.haslayer(DNS):
        return None, False
    dns_layer = pkt[DNS]
    is_query = int(getattr(dns_layer, "qr", 0)) == 0
    if pkt.haslayer(DNSQR):
        qname_raw = pkt[DNSQR].qname
        if isinstance(qname_raw, bytes):
            qname = qname_raw.decode("utf-8", errors="replace").rstrip(".")
        else:
            qname = str(qname_raw).rstrip(".")
        return qname[:120], is_query
    return None, is_query


def _build_safe_info(
    protocol: str,
    transport: str,
    sport: Optional[int],
    dport: Optional[int],
    tcp_flags: str,
    dns_query: Optional[str],
    dns_is_query: bool,
    pkt: Any,
) -> str:
    """Build a concise, payload-free summary string for packet inspection tables."""
    if protocol == "ARP" and pkt.haslayer(ARP):
        op = "Request" if pkt[ARP].op == 1 else "Reply"
        return f"ARP {op}: {pkt[ARP].psrc} -> {pkt[ARP].pdst}"
    if protocol == "DNS":
        kind = "Query" if dns_is_query else "Response"
        return f"DNS {kind}: {dns_query}" if dns_query else f"DNS {kind}"
    if protocol == "ICMP":
        if pkt.haslayer(ICMP):
            icmp_type = pkt[ICMP].type
            if icmp_type == 8:
                return "ICMP Echo Request"
            if icmp_type == 0:
                return "ICMP Echo Reply"
            return f"ICMP Type {icmp_type}"
        return "ICMPv6 Message"
    if protocol == "DHCP":
        return f"DHCP/BOOTP ({sport} -> {dport})"
    if transport == "TCP":
        flag_text = f" [{tcp_flags}]" if tcp_flags else ""
        return f"{protocol}{flag_text} ({sport} -> {dport})"
    if transport == "UDP":
        return f"{protocol} ({sport} -> {dport})"
    return f"{protocol} Packet"


def parse_pcap_packets(filepath: Path, max_packets: int = 100000) -> List[Dict[str, Any]]:
    """
    Parse a validated PCAP/PCAPNG file into a list of structured packet metadata dicts.
    """
    path = Path(filepath)
    validate_pcap_file(path)

    records: List[Dict[str, Any]] = []
    try:
        with PcapReader(str(path)) as reader:
            for idx, pkt in enumerate(reader, start=1):
                if idx > max_packets:
                    break

                ts = float(getattr(pkt, "time", 0.0))
                ts_iso = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"
                src_ip, dst_ip = _extract_ip_addresses(pkt)

                sport: Optional[int] = None
                dport: Optional[int] = None
                tcp_flags = ""
                if pkt.haslayer(TCP):
                    sport = int(pkt[TCP].sport)
                    dport = int(pkt[TCP].dport)
                    tcp_flags = _format_tcp_flags(pkt[TCP])
                elif pkt.haslayer(UDP):
                    sport = int(pkt[UDP].sport)
                    dport = int(pkt[UDP].dport)

                transport, protocol = _identify_protocol(pkt, sport, dport)
                dns_query, dns_is_query = _extract_dns_metadata(pkt)
                info = _build_safe_info(protocol, transport, sport, dport, tcp_flags, dns_query, dns_is_query, pkt)

                records.append(
                    {
                        "packet_no": idx,
                        "timestamp": ts,
                        "timestamp_iso": ts_iso,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "src_port": sport,
                        "dst_port": dport,
                        "transport": transport,
                        "protocol": protocol,
                        "length": int(len(pkt)),
                        "tcp_flags": tcp_flags,
                        "dns_query": dns_query,
                        "dns_is_query": dns_is_query,
                        "info": info,
                    }
                )
    except PcapValidationError:
        raise
    except Exception as exc:
        raise PcapValidationError(f"Failed to parse PCAP file '{path.name}': {exc}") from exc

    return records


def summarize_packets(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Compute protocol distribution, IP counts, and general capture statistics with Pandas.
    """
    if not records:
        return {
            "total_packets": 0,
            "total_bytes": 0,
            "duration_seconds": 0.0,
            "start_time": None,
            "end_time": None,
            "unique_ip_count": 0,
            "unique_ips": [],
            "unique_protocol_count": 0,
            "unique_protocols": [],
            "avg_packet_size": 0.0,
            "packets_per_second": 0.0,
            "protocol_distribution": [],
            "transport_distribution": [],
        }

    df = pd.DataFrame(records)
    total_packets = int(len(df))
    total_bytes = int(df["length"].sum())
    min_ts = float(df["timestamp"].min())
    max_ts = float(df["timestamp"].max())
    duration = round(max(0.0, max_ts - min_ts), 3)

    start_iso = datetime.fromtimestamp(min_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    end_iso = datetime.fromtimestamp(max_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    all_ips = sorted(set(df["src_ip"].dropna().tolist()) | set(df["dst_ip"].dropna().tolist()))
    protocols = sorted(df["protocol"].dropna().unique().tolist())

    proto_grouped = (
        df.groupby("protocol", as_index=False)
        .agg(count=("packet_no", "count"), bytes=("length", "sum"))
        .sort_values(by="count", ascending=False)
    )
    protocol_distribution = [
        {
            "protocol": str(row["protocol"]),
            "count": int(row["count"]),
            "bytes": int(row["bytes"]),
            "percentage": round((int(row["count"]) / total_packets) * 100.0, 2),
        }
        for _, row in proto_grouped.iterrows()
    ]

    trans_grouped = (
        df.groupby("transport", as_index=False)
        .agg(count=("packet_no", "count"), bytes=("length", "sum"))
        .sort_values(by="count", ascending=False)
    )
    transport_distribution = [
        {
            "transport": str(row["transport"]),
            "count": int(row["count"]),
            "bytes": int(row["bytes"]),
            "percentage": round((int(row["count"]) / total_packets) * 100.0, 2),
        }
        for _, row in trans_grouped.iterrows()
    ]

    pps = round(total_packets / duration, 2) if duration > 0 else float(total_packets)

    return {
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "duration_seconds": duration,
        "start_time": start_iso,
        "end_time": end_iso,
        "unique_ip_count": len(all_ips),
        "unique_ips": all_ips,
        "unique_protocol_count": len(protocols),
        "unique_protocols": protocols,
        "avg_packet_size": round(total_bytes / total_packets, 1),
        "packets_per_second": pps,
        "protocol_distribution": protocol_distribution,
        "transport_distribution": transport_distribution,
    }

