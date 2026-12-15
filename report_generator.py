"""
PDF Report Generator module using ReportLab.

Generates a structured, executive-ready cybersecurity analysis PDF directly
from actual analyzed PCAP statistics, endpoints, communication patterns,
and potential security indicators.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def _format_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    for unit in ("KB", "MB", "GB"):
        num_bytes_f = num_bytes / 1024.0
        if num_bytes_f < 1024.0 or unit == "GB":
            return f"{num_bytes_f:.2f} {unit}"
        num_bytes = int(num_bytes_f)
    return f"{num_bytes} B"


def _styled_table(data: List[List[Any]], col_widths: List[float] | None = None) -> Table:
    tbl = Table(data, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#38bdf8")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 7),
                ("TOPPADDING", (0, 0), (-1, 0), 7),
                ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 1), (-1, -1), 8),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#f8fafc"), colors.HexColor("#eef2f7")]),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 1), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 1), (-1, -1), 4),
            ]
        )
    )
    return tbl


def _build_protocol_chart(protocol_dist: List[Dict[str, Any]]) -> Drawing | None:
    if not protocol_dist:
        return None
    top = protocol_dist[:8]
    drawing = Drawing(460, 160)
    chart = VerticalBarChart()
    chart.x = 45
    chart.y = 25
    chart.height = 115
    chart.width = 390
    chart.data = [[item["count"] for item in top]]
    chart.categoryAxis.categoryNames = [item["protocol"] for item in top]
    chart.categoryAxis.labels.boxAnchor = "ne"
    chart.categoryAxis.labels.angle = 20
    chart.categoryAxis.labels.fontSize = 7.5
    chart.valueAxis.valueMin = 0
    chart.valueAxis.labels.fontSize = 7.5
    chart.bars[0].fillColor = colors.HexColor("#0284c7")
    drawing.add(chart)
    return drawing


def _derive_observations(analysis_payload: Dict[str, Any]) -> List[str]:
    summary = analysis_payload.get("summary", {})
    patterns = analysis_payload.get("patterns", {})
    security = analysis_payload.get("security", {})

    observations: List[str] = []
    total_pkts = summary.get("total_packets", 0)
    protos = summary.get("protocol_distribution", [])
    if protos:
        top_p = protos[0]
        observations.append(
            f"Dominant protocol is {top_p['protocol']}, accounting for {top_p['count']} packets "
            f"({top_p['percentage']}% of {total_pkts} total packets)."
        )

    top_ips = patterns.get("top_communicating_ips", [])
    if top_ips:
        busiest = top_ips[0]
        observations.append(
            f"Most active host is {busiest['ip']} ({busiest['scope']}) with {busiest['total_packets']} "
            f"packets ({busiest['packets_sent']} sent / {busiest['packets_received']} received)."
        )

    tcp = patterns.get("tcp_patterns", {})
    if tcp.get("total_tcp_packets", 0) > 0:
        observations.append(
            f"TCP telemetry recorded {tcp.get('syn_count', 0)} SYN, {tcp.get('syn_ack_count', 0)} SYN-ACK, "
            f"and {tcp.get('rst_count', 0)} RST packets (estimated unanswered SYNs: {tcp.get('unanswered_syn_estimate', 0)})."
        )

    dns = patterns.get("dns_activity", {})
    if dns.get("total_queries", 0) > 0:
        observations.append(
            f"DNS activity included {dns['total_queries']} queries across {dns.get('unique_domains', 0)} unique domain(s)."
        )

    sec_sum = security.get("summary", {})
    observations.append(
        f"Rule-based heuristic checks flagged {sec_sum.get('total', 0)} potential security indicator(s) "
        f"({sec_sum.get('high', 0)} High, {sec_sum.get('medium', 0)} Medium, {sec_sum.get('low', 0)} Low)."
    )
    return observations


def generate_pdf_report(analysis_payload: Dict[str, Any], reports_dir: Path) -> Path:
    """
    Generate a PDF analysis report from `analysis_payload` inside `reports_dir`.
    Returns the path to the generated PDF file.
    """
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)

    source_file = analysis_payload.get("source_file") or "unknown_capture.pcap"
    stem = Path(source_file).stem
    timestamp_tag = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_path = reports_dir / f"traffic_report_{stem}_{timestamp_tag}.pdf"

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        textColor=colors.HexColor("#0f172a"),
        fontSize=19,
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#0369a1"),
        fontSize=12.5,
        spaceBefore=12,
        spaceAfter=5,
    )
    body_style = ParagraphStyle(
        "BodyClean",
        parent=styles["BodyText"],
        fontSize=9.2,
        leading=13,
        textColor=colors.HexColor("#1e293b"),
    )
    cell_style = ParagraphStyle(
        "CellText",
        parent=styles["BodyText"],
        fontSize=7.8,
        leading=10,
        textColor=colors.HexColor("#1e293b"),
    )

    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title="Network Traffic Capture and Analysis Report",
    )

    summary = analysis_payload.get("summary", {})
    patterns = analysis_payload.get("patterns", {})
    security = analysis_payload.get("security", {})

    story: List[Any] = []

    # 1. Project Overview
    story.append(Paragraph("Network Traffic Capture and Analysis Report", title_style))
    story.append(
        Paragraph(
            "<b>HCL Cybersecurity Internship / Academic Project</b> — Isolated Lab Traffic Analysis",
            body_style,
        )
    )
    story.append(Spacer(1, 6))
    generated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    story.append(
        Paragraph(
            f"<b>Analyzed Source File:</b> {source_file}<br/>"
            f"<b>Report Generated:</b> {generated_utc}<br/>"
            "<b>Scope &amp; Governance:</b> Generated strictly from captured/uploaded PCAP metadata "
            "for authorized, isolated lab network monitoring. Security findings represent potential "
            "indicators requiring analyst verification, not confirmed attacks.",
            body_style,
        )
    )

    # 2. Capture Duration and Packet Statistics
    story.append(Paragraph("1. Capture Duration and Packet Statistics", h2_style))
    stats_rows = [
        ["Metric", "Value", "Metric", "Value"],
        [
            "Total Packets",
            f"{summary.get('total_packets', 0):,}",
            "Total Data Transferred",
            _format_bytes(int(summary.get("total_bytes", 0))),
        ],
        [
            "Capture Duration",
            f"{summary.get('duration_seconds', 0)} seconds",
            "Packet Rate",
            f"{summary.get('packets_per_second', 0)} pkt/s",
        ],
        [
            "Unique IP Addresses",
            str(summary.get("unique_ip_count", 0)),
            "Unique Protocols",
            str(summary.get("unique_protocol_count", 0)),
        ],
        [
            "Start Time (UTC)",
            str(summary.get("start_time") or "-"),
            "End Time (UTC)",
            str(summary.get("end_time") or "-"),
        ],
    ]
    story.append(_styled_table(stats_rows, col_widths=[1.45 * inch, 2.0 * inch, 1.55 * inch, 2.2 * inch]))

    # 3. Protocol Distribution
    story.append(Paragraph("2. Protocol Distribution", h2_style))
    proto_dist = summary.get("protocol_distribution", [])
    if proto_dist:
        proto_rows = [["Protocol", "Packet Count", "Data Transferred", "Percentage"]]
        for item in proto_dist:
            proto_rows.append(
                [
                    item["protocol"],
                    f"{item['count']:,}",
                    _format_bytes(int(item["bytes"])),
                    f"{item['percentage']}%",
                ]
            )
        story.append(_styled_table(proto_rows, col_widths=[2.2 * inch, 1.5 * inch, 1.8 * inch, 1.7 * inch]))
        chart_drawing = _build_protocol_chart(proto_dist)
        if chart_drawing is not None:
            story.append(Spacer(1, 8))
            story.append(chart_drawing)
    else:
        story.append(Paragraph("No protocol records available.", body_style))

    # 4. Source and Destination Endpoint Analysis
    story.append(Paragraph("3. Source and Destination Endpoint Analysis", h2_style))
    endpoints = patterns.get("endpoints", [])[:15]
    if endpoints:
        ep_rows = [["Source IP", "Destination IP", "Src Port", "Dst Port", "Protocol", "Packets", "Bytes"]]
        for ep in endpoints:
            ep_rows.append(
                [
                    ep["src_ip"],
                    ep["dst_ip"],
                    str(ep["src_port"]),
                    str(ep["dst_port"]),
                    ep["protocol"],
                    f"{ep['packet_count']:,}",
                    _format_bytes(int(ep["total_bytes"])),
                ]
            )
        story.append(
            _styled_table(
                ep_rows,
                col_widths=[1.35 * inch, 1.35 * inch, 0.7 * inch, 0.7 * inch, 1.0 * inch, 0.8 * inch, 1.3 * inch],
            )
        )
    else:
        story.append(Paragraph("No endpoint flows recorded.", body_style))

    # 5. Communication Patterns
    story.append(Paragraph("4. Communication Patterns", h2_style))
    top_ports = patterns.get("top_destination_ports", [])[:8]
    if top_ports:
        port_rows = [["Destination Port", "Service Label", "Packet Count", "Data Transferred"]]
        for p in top_ports:
            port_rows.append(
                [
                    str(p["port"]),
                    p["service"],
                    f"{p['packet_count']:,}",
                    _format_bytes(int(p["total_bytes"])),
                ]
            )
        story.append(_styled_table(port_rows, col_widths=[1.4 * inch, 2.2 * inch, 1.6 * inch, 2.0 * inch]))
        story.append(Spacer(1, 6))

    tcp = patterns.get("tcp_patterns", {})
    dns = patterns.get("dns_activity", {})
    ewns = patterns.get("east_west_north_south", {})
    story.append(
        Paragraph(
            f"<b>Traffic Direction Visibility:</b> East-West (Internal)={ewns.get('east_west_packets', 0)} pkts, "
            f"North-South (External)={ewns.get('north_south_packets', 0)} pkts, "
            f"Broadcast/Multicast={ewns.get('broadcast_multicast_packets', 0)} pkts.<br/>"
            f"<b>TCP Connection Summary:</b> Total TCP={tcp.get('total_tcp_packets', 0)}, "
            f"SYN={tcp.get('syn_count', 0)}, SYN-ACK={tcp.get('syn_ack_count', 0)}, "
            f"FIN={tcp.get('fin_count', 0)}, RST={tcp.get('rst_count', 0)}, "
            f"Unanswered SYN Estimate={tcp.get('unanswered_syn_estimate', 0)}.<br/>"
            f"<b>DNS Query Activity:</b> Total DNS Packets={dns.get('total_dns_packets', 0)}, "
            f"Queries={dns.get('total_queries', 0)}, Unique Queried Domains={dns.get('unique_domains', 0)}.",
            body_style,
        )
    )

    # 6. Potential Security Indicators & MITRE ATT&CK Mapping
    story.append(Paragraph("5. Potential Security Indicators & MITRE ATT&CK Mapping", h2_style))
    affected_hosts = security.get("affected_systems", [])
    affected_str = ", ".join(affected_hosts[:12]) if affected_hosts else "None flagged"
    story.append(
        Paragraph(
            f"<b>Detection Method:</b> Rule-based &amp; behavioral threshold profiling<br/>"
            f"<b>Potentially Affected / Involved Hosts:</b> {affected_str}<br/>"
            f"<i>Disclaimer:</i> {security.get('disclaimer', 'Potential indicators require manual verification.')}",
            body_style,
        )
    )
    story.append(Spacer(1, 4))
    indicators = security.get("indicators", [])
    if indicators:
        ind_rows = [["ID", "Severity", "Category / MITRE ATT&CK", "Endpoints", "Observed Metric & Details"]]
        for ind in indicators[:20]:
            ind_rows.append(
                [
                    ind["id"],
                    ind["severity"],
                    Paragraph(
                        f"<b>{ind['category']}</b><br/>{ind.get('mitre_attack', '-')}<br/><i>Potential Indicator</i>",
                        cell_style,
                    ),
                    Paragraph(f"{ind['source_ip']} &rarr; {ind['destination_ip']}", cell_style),
                    Paragraph(f"<b>{ind['observed_metric']}</b><br/>{ind['description']}", cell_style),
                ]
            )
        story.append(
            _styled_table(
                ind_rows,
                col_widths=[0.6 * inch, 0.65 * inch, 1.65 * inch, 1.35 * inch, 2.95 * inch],
            )
        )
    else:
        story.append(Paragraph("No threshold-based potential security indicators were triggered.", body_style))

    # 7. Key Observations
    story.append(Paragraph("6. Key Observations", h2_style))
    for obs in _derive_observations(analysis_payload):
        story.append(Paragraph(f"&bull; {obs}", body_style))

    # 8. Mitigation, Recovery & Prevention Recommendations
    story.append(Paragraph("7. Conclusion, Mitigation & Prevention Recommendations", h2_style))
    story.append(
        Paragraph(
            "This automated analysis summarizes packet metadata, protocol distribution, East-West/North-South flows, "
            "and rule-based anomaly thresholds observed in the isolated lab capture.<br/><br/>"
            "<b>Mitigation &amp; Containment Actions:</b><br/>"
            "1. Validate all High/Medium potential security indicators against authorized lab test schedules.<br/>"
            "2. Temporarily isolate hosts exhibiting unexpected multi-port probing or lateral SMB/RDP attempts.<br/>"
            "3. Enforce egress filtering and block unauthorized external DNS resolvers or non-standard C2-like ports.<br/><br/>"
            "<b>Prevention &amp; Hardening Recommendations:</b><br/>"
            "4. Apply network segmentation (VLANs/micro-segmentation) and Zero Trust access controls for admin services (SSH/RDP/SMB).<br/>"
            "5. Tune detection thresholds against normal lab baselines and correlate PCAP findings with Zeek/Suricata logs.",
            body_style,
        )
    )

    doc.build(story)
    return out_path

