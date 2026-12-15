"""Unit tests for TShark packet capture module."""

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from scapy.all import IP, TCP, Ether, wrpcap

from capture import (
    CaptureAuthorizationError,
    CaptureManager,
    TSharkUnavailableError,
    count_pcap_packets_fast,
    get_tshark_info,
    list_interfaces,
)


def test_missing_tshark_handled_gracefully(monkeypatch, tmp_path):
    monkeypatch.setattr("capture.find_tshark", lambda: None)
    info = get_tshark_info()
    assert info["available"] is False
    assert "Offline PCAP Analysis" in info["error"]

    listing = list_interfaces()
    assert listing["tshark_available"] is False
    assert listing["interfaces"] == []

    manager = CaptureManager(tmp_path)
    with pytest.raises(TSharkUnavailableError):
        manager.start_capture(interface_id="1", authorized=True)


def test_capture_requires_explicit_authorization(tmp_path):
    manager = CaptureManager(tmp_path)
    with pytest.raises(CaptureAuthorizationError):
        manager.start_capture(interface_id="1", authorized=False)


def test_list_interfaces_parses_tshark_output(monkeypatch):
    monkeypatch.setattr(
        "capture.get_tshark_info",
        lambda: {"available": True, "path": "C:/Program Files/Wireshark/tshark.exe", "version": "TShark 4.2", "error": None},
    )
    fake_proc = MagicMock(returncode=0, stdout="1. eth0 (Lab Ethernet)\n2. lo (Loopback)\n", stderr="")
    with patch("capture.subprocess.run", return_value=fake_proc):
        res = list_interfaces()

    assert res["tshark_available"] is True
    assert len(res["interfaces"]) == 2
    assert res["interfaces"][0]["id"] == "1"
    assert res["interfaces"][0]["name"] == "eth0"
    assert res["interfaces"][0]["description"] == "Lab Ethernet"


def test_start_and_stop_capture_lifecycle(monkeypatch, tmp_path):
    monkeypatch.setattr(
        "capture.get_tshark_info",
        lambda: {"available": True, "path": "tshark", "version": "TShark 4.2", "error": None},
    )
    monkeypatch.setattr(
        "capture.list_interfaces",
        lambda: {
            "tshark_available": True,
            "interfaces": [{"id": "1", "name": "eth0", "description": "Lab Interface", "allowed": True}],
            "error": None,
        },
    )

    mock_proc = MagicMock()
    mock_proc.poll.return_value = None
    mock_proc.returncode = None

    with patch("capture.subprocess.Popen", return_value=mock_proc) as mock_popen:
        manager = CaptureManager(tmp_path)
        status = manager.start_capture(interface_id="1", authorized=True, capture_name="test_lab", duration_seconds=30)

        assert status["running"] is True
        assert status["interface"]["name"] == "eth0"
        assert status["output_file"].startswith("test_lab_")
        assert status["output_file"].endswith(".pcap")
        # Ensure shell=False for command injection safety
        assert mock_popen.call_args.kwargs["shell"] is False

        stopped = manager.stop_capture()
        assert stopped["running"] is False
        mock_proc.terminate.assert_called_once()


def test_count_pcap_packets_fast(tmp_path: Path):
    pcap_file = tmp_path / "sample.pcap"
    pkts = [
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80)
        for _ in range(5)
    ]
    wrpcap(str(pcap_file), pkts)
    assert count_pcap_packets_fast(pcap_file) == 5

