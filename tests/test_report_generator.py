"""Unit tests for PDF report generation."""

from pathlib import Path

from analyzer import parse_pcap_packets, summarize_packets
from endpoint_analysis import analyze_endpoints_and_patterns
from report_generator import generate_pdf_report
from sample_traffic import generate_sample_pcap
from security_detection import detect_security_indicators


def test_generate_pdf_report_from_actual_pcap(tmp_path: Path):
    pcap_path = tmp_path / "lab.pcap"
    generate_sample_pcap(pcap_path)

    records = parse_pcap_packets(pcap_path)
    payload = {
        "source_file": pcap_path.name,
        "summary": summarize_packets(records),
        "patterns": analyze_endpoints_and_patterns(records),
        "security": detect_security_indicators(records),
    }

    pdf_path = generate_pdf_report(payload, tmp_path / "reports")
    assert pdf_path.is_file()
    assert pdf_path.suffix == ".pdf"
    assert pdf_path.stat().st_size > 2000
    assert pdf_path.read_bytes().startswith(b"%PDF-")

