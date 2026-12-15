"""
Flask backend application for the Network Traffic Capture and Analysis System.

Serves the 7 cybersecurity dashboard pages and REST API endpoints for
TShark live capture, offline PCAP upload/analysis, protocol/endpoint analytics,
security indicator inspection, and PDF report generation.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from flask import Flask, jsonify, render_template, request, send_from_directory
from werkzeug.utils import secure_filename

from analyzer import PcapValidationError, parse_pcap_packets, summarize_packets, validate_pcap_file
from capture import (
    CaptureAuthorizationError,
    CaptureError,
    CaptureManager,
    TSharkUnavailableError,
    count_pcap_packets_fast,
    get_tshark_info,
    list_interfaces,
)
from endpoint_analysis import analyze_endpoints_and_patterns
from security_detection import detect_security_indicators

BASE_DIR = Path(__file__).resolve().parent
CAPTURES_DIR = BASE_DIR / "captures"
REPORTS_DIR = BASE_DIR / "reports"
CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

ALLOWED_PCAP_EXTENSIONS = {".pcap", ".pcapng"}


class AnalysisStore:
    """Thread-safe container for the active analyzed PCAP dataset."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._source_file: Optional[str] = None
        self._records: List[Dict[str, Any]] = []
        self._summary: Dict[str, Any] = summarize_packets([])
        self._patterns: Dict[str, Any] = analyze_endpoints_and_patterns([])
        self._security: Dict[str, Any] = detect_security_indicators([])

    def load_pcap(self, filepath: Path) -> Dict[str, Any]:
        records = parse_pcap_packets(filepath)
        summary = summarize_packets(records)
        patterns = analyze_endpoints_and_patterns(records)
        security = detect_security_indicators(records)

        with self._lock:
            self._source_file = filepath.name
            self._records = records
            self._summary = summary
            self._patterns = patterns
            self._security = security
        return self.get_payload()

    def get_source_file(self) -> Optional[str]:
        with self._lock:
            return self._source_file

    def get_payload(self, packet_limit: int = 500) -> Dict[str, Any]:
        with self._lock:
            return {
                "source_file": self._source_file,
                "summary": self._summary,
                "patterns": self._patterns,
                "security": self._security,
                "recent_packets": self._records[:packet_limit],
            }


def create_app(captures_dir: Optional[Path] = None, reports_dir: Optional[Path] = None) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024  # 100 MB upload limit

    active_captures_dir = Path(captures_dir) if captures_dir else CAPTURES_DIR
    active_reports_dir = Path(reports_dir) if reports_dir else REPORTS_DIR
    active_captures_dir.mkdir(parents=True, exist_ok=True)
    active_reports_dir.mkdir(parents=True, exist_ok=True)

    capture_manager = CaptureManager(active_captures_dir)
    store = AnalysisStore()

    # Load sample lab PCAP on startup if present so dashboard renders real analyzed data
    sample_pcap = active_captures_dir / "sample_lab_traffic.pcap"
    if sample_pcap.is_file():
        try:
            store.load_pcap(sample_pcap)
        except PcapValidationError:
            pass

    def render_page(template: str, page_title: str, active_page: str):
        status = capture_manager.get_status()
        return render_template(
            template,
            page_title=page_title,
            active_page=active_page,
            active_source=store.get_source_file(),
            capture_running=status["running"],
        )

    # ---------------- Page Routes (7 Required Pages) ----------------
    @app.get("/")
    def dashboard_page():
        return render_page("dashboard.html", "Dashboard Overview", "dashboard")

    @app.get("/capture")
    def capture_page():
        return render_page("capture.html", "Live Packet Capture", "capture")

    @app.get("/pcap-analysis")
    def pcap_analysis_page():
        return render_page("pcap_analysis.html", "PCAP File Analysis", "pcap_analysis")

    @app.get("/protocols")
    def protocols_page():
        return render_page("protocols.html", "Protocol Analysis", "protocols")

    @app.get("/endpoints")
    def endpoints_page():
        return render_page("endpoints.html", "Endpoint Analysis", "endpoints")

    @app.get("/security")
    def security_page():
        return render_page("security.html", "Security Indicators", "security")

    @app.get("/reports")
    def reports_page():
        return render_page("reports.html", "Reports", "reports")

    # ---------------- API Routes ----------------
    @app.get("/api/health")
    def api_health():
        return jsonify({"status": "ok", "tshark": get_tshark_info(), "active_source": store.get_source_file()})

    @app.get("/api/analysis")
    def api_analysis():
        return jsonify(store.get_payload())

    @app.get("/api/capture/interfaces")
    def api_capture_interfaces():
        return jsonify(list_interfaces())

    @app.get("/api/capture/status")
    def api_capture_status():
        return jsonify(capture_manager.get_status())

    @app.post("/api/capture/start")
    def api_capture_start():
        body = request.get_json(silent=True) or {}
        try:
            status = capture_manager.start_capture(
                interface_id=str(body.get("interface_id", "")),
                authorized=bool(body.get("authorized", False)),
                capture_name=str(body.get("capture_name", "lab_capture")),
                duration_seconds=int(body.get("duration_seconds", 60)),
                packet_limit=int(body.get("packet_limit", 5000)),
            )
            return jsonify(status)
        except CaptureAuthorizationError as exc:
            return jsonify({"error": str(exc)}), 403
        except TSharkUnavailableError as exc:
            return jsonify({"error": str(exc)}), 503
        except (CaptureError, ValueError, TypeError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/capture/stop")
    def api_capture_stop():
        status = capture_manager.stop_capture()
        return jsonify(status)

    @app.get("/api/captures")
    def api_list_captures():
        active = store.get_source_file()
        files = []
        for path in sorted(active_captures_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            if not path.is_file() or path.suffix.lower() not in ALLOWED_PCAP_EXTENSIONS:
                continue
            stat = path.stat()
            files.append(
                {
                    "filename": path.name,
                    "size_bytes": stat.st_size,
                    "packet_count": count_pcap_packets_fast(path),
                    "modified_iso": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                    "active": path.name == active,
                }
            )
        return jsonify({"files": files})

    @app.post("/api/pcap/upload")
    def api_upload_pcap():
        if "file" not in request.files:
            return jsonify({"error": "No file field provided in upload."}), 400
        uploaded = request.files["file"]
        raw_name = uploaded.filename or ""
        safe_name = secure_filename(raw_name)
        if not safe_name:
            return jsonify({"error": "Invalid filename."}), 400

        ext = Path(safe_name).suffix.lower()
        if ext not in ALLOWED_PCAP_EXTENSIONS:
            return jsonify({"error": "Only .pcap and .pcapng files are supported."}), 400

        ts_prefix = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        dest_name = f"{Path(safe_name).stem}_{ts_prefix}{ext}"
        dest_path = (active_captures_dir / dest_name).resolve()
        if dest_path.parent != active_captures_dir.resolve():
            return jsonify({"error": "Invalid target path."}), 400

        uploaded.save(dest_path)
        try:
            validate_pcap_file(dest_path)
            payload = store.load_pcap(dest_path)
        except PcapValidationError as exc:
            dest_path.unlink(missing_ok=True)
            return jsonify({"error": str(exc)}), 400

        return jsonify(
            {
                "source_file": payload["source_file"],
                "total_packets": payload["summary"]["total_packets"],
            }
        )

    @app.post("/api/pcap/analyze/<path:filename>")
    def api_analyze_existing_pcap(filename: str):
        safe_name = secure_filename(filename)
        target = (active_captures_dir / safe_name).resolve()
        if target.parent != active_captures_dir.resolve() or not target.is_file():
            return jsonify({"error": "Requested PCAP file was not found."}), 404

        try:
            payload = store.load_pcap(target)
        except PcapValidationError as exc:
            return jsonify({"error": str(exc)}), 400

        return jsonify(
            {
                "source_file": payload["source_file"],
                "total_packets": payload["summary"]["total_packets"],
            }
        )

    @app.get("/api/reports")
    def api_list_reports():
        reports = []
        for path in sorted(active_reports_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            if not path.is_file() or path.suffix.lower() != ".pdf":
                continue
            stat = path.stat()
            reports.append(
                {
                    "filename": path.name,
                    "size_bytes": stat.st_size,
                    "created_iso": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                }
            )
        return jsonify({"reports": reports})

    @app.post("/api/reports/generate")
    def api_generate_report():
        try:
            from report_generator import generate_pdf_report
        except ImportError:
            return jsonify({"error": "PDF report generator module is not yet installed."}), 501

        payload = store.get_payload(packet_limit=1000)
        if not payload["source_file"] or payload["summary"]["total_packets"] == 0:
            return jsonify({"error": "No analyzed packet data available to generate a report."}), 400

        out_path = generate_pdf_report(payload, active_reports_dir)
        return jsonify({"filename": out_path.name, "size_bytes": out_path.stat().st_size})

    @app.get("/api/reports/download/<path:filename>")
    def api_download_report(filename: str):
        safe_name = secure_filename(filename)
        target = (active_reports_dir / safe_name).resolve()
        if target.parent != active_reports_dir.resolve() or not target.is_file() or target.suffix.lower() != ".pdf":
            return jsonify({"error": "Report not found."}), 404
        return send_from_directory(active_reports_dir, safe_name, as_attachment=True)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
