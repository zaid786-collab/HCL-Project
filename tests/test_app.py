"""End-to-end integration tests for the Flask web application and API."""

import io
from pathlib import Path

from scapy.all import IP, TCP, Ether, wrpcap

from app import create_app
from sample_traffic import generate_sample_pcap


def _make_test_client(tmp_path: Path):
    cap_dir = tmp_path / "captures"
    rep_dir = tmp_path / "reports"
    cap_dir.mkdir()
    rep_dir.mkdir()
    generate_sample_pcap(cap_dir / "sample_lab_traffic.pcap")
    app = create_app(captures_dir=cap_dir, reports_dir=rep_dir)
    app.config["TESTING"] = True
    return app.test_client(), cap_dir, rep_dir


def test_all_seven_pages_render_successfully(tmp_path: Path):
    client, _, _ = _make_test_client(tmp_path)
    routes = ["/", "/capture", "/pcap-analysis", "/protocols", "/endpoints", "/security", "/reports"]
    for route in routes:
        resp = client.get(route)
        assert resp.status_code == 200
        assert b"NetPulse Analyzer" in resp.data


def test_analysis_api_returns_real_sample_data(tmp_path: Path):
    client, _, _ = _make_test_client(tmp_path)
    resp = client.get("/api/analysis")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["source_file"] == "sample_lab_traffic.pcap"
    assert data["summary"]["total_packets"] > 50
    assert data["summary"]["unique_protocol_count"] >= 9
    assert len(data["patterns"]["endpoints"]) > 0
    assert data["security"]["summary"]["total"] >= 3


def test_pcap_upload_validation_and_analysis(tmp_path: Path):
    client, cap_dir, _ = _make_test_client(tmp_path)

    # Reject non-pcap extension
    bad_ext = client.post(
        "/api/pcap/upload",
        data={"file": (io.BytesIO(b"hello"), "script.py")},
        content_type="multipart/form-data",
    )
    assert bad_ext.status_code == 400

    # Reject spoofed .pcap with invalid magic bytes
    bad_magic = client.post(
        "/api/pcap/upload",
        data={"file": (io.BytesIO(b"MZ" + b"\x00" * 50), "spoofed.pcap")},
        content_type="multipart/form-data",
    )
    assert bad_magic.status_code == 400

    # Accept valid .pcap upload
    valid_pcap = tmp_path / "upload_src.pcap"
    pkts = [
        Ether() / IP(src="10.10.1.5", dst="10.10.1.10") / TCP(sport=5000, dport=443, flags="S"),
        Ether() / IP(src="10.10.1.10", dst="10.10.1.5") / TCP(sport=443, dport=5000, flags="SA"),
    ]
    wrpcap(str(valid_pcap), pkts)

    with valid_pcap.open("rb") as fh:
        ok = client.post(
            "/api/pcap/upload",
            data={"file": (fh, "lab_upload.pcap")},
            content_type="multipart/form-data",
        )
    assert ok.status_code == 200
    body = ok.get_json()
    assert body["total_packets"] == 2
    assert any(p.name.startswith("lab_upload_") for p in cap_dir.iterdir())


def test_capture_authorization_and_report_generation(tmp_path: Path):
    client, _, rep_dir = _make_test_client(tmp_path)

    # Authorization required
    unauth = client.post(
        "/api/capture/start",
        json={"interface_id": "1", "authorized": False},
    )
    assert unauth.status_code == 403

    # Generate & download PDF report
    gen = client.post("/api/reports/generate")
    assert gen.status_code == 200
    filename = gen.get_json()["filename"]
    assert (rep_dir / filename).is_file()

    dl = client.get(f"/api/reports/download/{filename}")
    assert dl.status_code == 200
    assert dl.data.startswith(b"%PDF-")

