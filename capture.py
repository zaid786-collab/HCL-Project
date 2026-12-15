"""
TShark-based packet capture module for isolated, authorized lab networks.

Handles TShark discovery, interface enumeration, authorization enforcement,
safe subprocess execution (shell=False), live PCAP capture statistics, and
graceful fallback when TShark/Wireshark is not installed.
"""

from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import threading
import time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

# Standard PCAP magic numbers (little/big endian, microsecond & nanosecond)
_PCAP_MAGIC_LE = {0xA1B2C3D4, 0xA1B23C4D}
_PCAP_MAGIC_BE = {0xD4C3B2A1, 0x4D3CB2A1}
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_INTERFACE_LINE_RE = re.compile(r"^(\d+)\.\s+([^\s(]+)(?:\s+\((.+)\))?$")


class CaptureError(Exception):
    """Base exception for packet capture errors."""


class TSharkUnavailableError(CaptureError):
    """Raised when TShark binary cannot be located or executed."""


class CaptureAuthorizationError(CaptureError):
    """Raised when capture authorization or interface allowlist checks fail."""


@dataclass
class NetworkInterface:
    """Represents a network interface discovered via TShark."""

    id: str
    name: str
    description: str
    allowed: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def find_tshark() -> Optional[str]:
    """Locate the TShark executable safely without shell resolution."""
    env_path = os.environ.get("TSHARK_PATH", "").strip()
    if env_path and os.path.isfile(env_path):
        return env_path

    which_path = shutil.which("tshark")
    if which_path and os.path.isfile(which_path):
        return which_path

    common_paths = [
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
        "/usr/bin/tshark",
        "/usr/local/bin/tshark",
        "/opt/homebrew/bin/tshark",
    ]
    for candidate in common_paths:
        if os.path.isfile(candidate):
            return candidate
    return None


def get_tshark_info() -> Dict[str, Any]:
    """Return TShark availability, path, and version string."""
    tshark_path = find_tshark()
    if not tshark_path:
        return {
            "available": False,
            "path": None,
            "version": None,
            "error": (
                "TShark was not found on PATH or standard Wireshark locations. "
                "Install Wireshark (with TShark) for live capture, or use Offline PCAP Analysis."
            ),
        }

    try:
        proc = subprocess.run(
            [tshark_path, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            shell=False,
        )
        first_line = (proc.stdout or "").splitlines()[0].strip() if proc.stdout else "TShark detected"
        return {
            "available": proc.returncode == 0,
            "path": tshark_path,
            "version": first_line,
            "error": None if proc.returncode == 0 else (proc.stderr or "Failed to query TShark version."),
        }
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "available": False,
            "path": tshark_path,
            "version": None,
            "error": f"Unable to execute TShark: {exc}",
        }


def _get_allowed_interfaces_override() -> Optional[set[str]]:
    """
    Optional administrator allowlist via ALLOWED_CAPTURE_INTERFACES env var.
    Accepts comma-separated interface IDs or names.
    """
    raw = os.environ.get("ALLOWED_CAPTURE_INTERFACES", "").strip()
    if not raw:
        return None
    return {item.strip() for item in raw.split(",") if item.strip()}


def list_interfaces() -> Dict[str, Any]:
    """
    Enumerate available capture interfaces using `tshark -D`.

    Returns a dictionary containing `tshark_available`, `interfaces`, and optional `error`.
    """
    info = get_tshark_info()
    if not info["available"] or not info["path"]:
        return {
            "tshark_available": False,
            "interfaces": [],
            "error": info["error"],
        }

    try:
        proc = subprocess.run(
            [info["path"], "-D"],
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "tshark_available": False,
            "interfaces": [],
            "error": f"Failed to enumerate interfaces: {exc}",
        }

    if proc.returncode != 0:
        err = (proc.stderr or "").strip() or "TShark failed to list interfaces (check permissions/Npcap)."
        return {
            "tshark_available": True,
            "interfaces": [],
            "error": err,
        }

    allowlist = _get_allowed_interfaces_override()
    interfaces: List[NetworkInterface] = []

    for raw_line in (proc.stdout or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _INTERFACE_LINE_RE.match(line)
        if match:
            iface_id, iface_name, iface_desc = match.group(1), match.group(2), match.group(3) or match.group(2)
        else:
            # Fallback parser if TShark formats unusually
            parts = line.split(".", 1)
            if len(parts) == 2 and parts[0].strip().isdigit():
                iface_id = parts[0].strip()
                rest = parts[1].strip()
                iface_name = rest.split(" ", 1)[0]
                iface_desc = rest
            else:
                continue

        allowed = True
        if allowlist is not None:
            allowed = (iface_id in allowlist) or (iface_name in allowlist) or (iface_desc in allowlist)

        interfaces.append(
            NetworkInterface(
                id=iface_id,
                name=iface_name,
                description=iface_desc,
                allowed=allowed,
            )
        )

    return {
        "tshark_available": True,
        "interfaces": [iface.to_dict() for iface in interfaces],
        "error": None if interfaces else "No capture interfaces detected. Ensure Npcap/libpcap permissions are configured.",
    }


def count_pcap_packets_fast(pcap_path: Path) -> int:
    """
    Count complete packets in a standard PCAP file without loading payloads into memory.
    Safely handles partial writes while TShark is actively flushing to disk.
    """
    if not pcap_path.is_file():
        return 0

    try:
        file_size = pcap_path.stat().st_size
        if file_size < 24:
            return 0

        with pcap_path.open("rb") as fh:
            global_hdr = fh.read(24)
            if len(global_hdr) < 24:
                return 0
            magic = struct.unpack("<I", global_hdr[:4])[0]
            if magic in _PCAP_MAGIC_LE:
                endian = "<"
            elif magic in _PCAP_MAGIC_BE:
                endian = ">"
            else:
                return 0

            count = 0
            offset = 24
            while offset + 16 <= file_size:
                rec_hdr = fh.read(16)
                if len(rec_hdr) < 16:
                    break
                _, _, incl_len, _ = struct.unpack(f"{endian}IIII", rec_hdr)
                if incl_len > 262144:  # Sanity cap against corrupt lengths
                    break
                if offset + 16 + incl_len > file_size:
                    break
                fh.seek(incl_len, os.SEEK_CUR)
                offset += 16 + incl_len
                count += 1
            return count
    except OSError:
        return 0


class CaptureManager:
    """Thread-safe lifecycle manager for TShark live packet captures."""

    def __init__(self, captures_dir: Path) -> None:
        self.captures_dir = Path(captures_dir)
        self.captures_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._process: Optional[subprocess.Popen[str]] = None
        self._interface: Optional[Dict[str, Any]] = None
        self._output_path: Optional[Path] = None
        self._started_at: Optional[datetime] = None
        self._start_monotonic: Optional[float] = None
        self._stopped_monotonic: Optional[float] = None
        self._last_error: Optional[str] = None
        self._max_duration: int = 300

    def _refresh_process_state_locked(self) -> None:
        """Check if a running process has already exited (e.g., duration limit reached)."""
        if self._process is not None and self._process.poll() is not None:
            stderr_output = ""
            if self._process.stderr is not None:
                try:
                    stderr_output = self._process.stderr.read().strip()
                except OSError:
                    stderr_output = ""
            if self._process.returncode not in (0, None) and stderr_output:
                self._last_error = stderr_output
            self._process = None
            if self._stopped_monotonic is None:
                self._stopped_monotonic = time.monotonic()

    @staticmethod
    def _sanitize_label(label: str) -> str:
        cleaned = _SAFE_FILENAME_RE.sub("_", label.strip()).strip("._-")
        return cleaned[:48] if cleaned else "lab_capture"

    def start_capture(
        self,
        interface_id: str,
        authorized: bool,
        capture_name: str = "lab_capture",
        duration_seconds: int = 120,
        packet_limit: int = 5000,
    ) -> Dict[str, Any]:
        """
        Start a TShark capture on an explicitly authorized, validated interface.
        """
        if not authorized:
            raise CaptureAuthorizationError(
                "Explicit authorization confirmation is required. Capture is restricted to isolated, authorized lab networks only."
            )

        info = get_tshark_info()
        if not info["available"] or not info["path"]:
            raise TSharkUnavailableError(info["error"] or "TShark is not installed.")

        iface_listing = list_interfaces()
        interfaces = iface_listing.get("interfaces", [])
        selected = next(
            (iface for iface in interfaces if iface["id"] == str(interface_id) or iface["name"] == str(interface_id)),
            None,
        )
        if selected is None:
            raise CaptureError(f"Selected interface '{interface_id}' is unavailable or unrecognized.")
        if not selected.get("allowed", True):
            raise CaptureAuthorizationError(
                f"Interface '{selected['description']}' is not in the authorized lab interface allowlist."
            )

        safe_duration = max(5, min(int(duration_seconds), 600))
        safe_packet_limit = max(10, min(int(packet_limit), 50000))
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        safe_label = self._sanitize_label(capture_name)
        filename = f"{safe_label}_{timestamp}.pcap"
        output_path = (self.captures_dir / filename).resolve()

        if output_path.parent != self.captures_dir.resolve():
            raise CaptureError("Invalid capture output path.")

        with self._lock:
            self._refresh_process_state_locked()
            if self._process is not None:
                raise CaptureError("A capture session is already in progress. Stop it before starting a new one.")

            cmd = [
                info["path"],
                "-i",
                selected["id"],
                "-F",
                "pcap",
                "-w",
                str(output_path),
                "-a",
                f"duration:{safe_duration}",
                "-c",
                str(safe_packet_limit),
            ]

            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    shell=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                raise CaptureError(f"Failed to start TShark process: {exc}") from exc

            # Brief wait to catch immediate startup failures (e.g. invalid permissions)
            time.sleep(0.4)
            if proc.poll() is not None and proc.returncode != 0:
                err_msg = ""
                if proc.stderr is not None:
                    err_msg = proc.stderr.read().strip()
                raise CaptureError(err_msg or f"TShark exited unexpectedly with code {proc.returncode}.")

            self._process = proc
            self._interface = selected
            self._output_path = output_path
            self._started_at = datetime.now(timezone.utc)
            self._start_monotonic = time.monotonic()
            self._stopped_monotonic = None
            self._max_duration = safe_duration
            self._last_error = None

            return self.get_status_unlocked()

    def stop_capture(self) -> Dict[str, Any]:
        """Gracefully stop an active TShark capture and return capture summary."""
        with self._lock:
            self._refresh_process_state_locked()
            if self._process is not None:
                proc = self._process
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
                self._process = None
                self._stopped_monotonic = time.monotonic()

            status = self.get_status_unlocked()
            return status

    def get_status_unlocked(self) -> Dict[str, Any]:
        """Build status snapshot (caller must hold self._lock)."""
        running = self._process is not None and self._process.poll() is None
        output_file = self._output_path.name if self._output_path else None
        file_size = 0
        packet_count = 0
        if self._output_path and self._output_path.is_file():
            try:
                file_size = self._output_path.stat().st_size
                packet_count = count_pcap_packets_fast(self._output_path)
            except OSError:
                pass

        elapsed = 0.0
        if self._start_monotonic is not None and (running or self._output_path is not None):
            end_time = time.monotonic() if running else (self._stopped_monotonic or time.monotonic())
            elapsed = round(max(0.0, end_time - self._start_monotonic), 1)

        return {
            "running": running,
            "tshark_available": get_tshark_info()["available"],
            "interface": self._interface,
            "output_file": output_file,
            "output_path": str(self._output_path) if self._output_path else None,
            "started_at": self._started_at.isoformat() if self._started_at else None,
            "elapsed_seconds": elapsed,
            "max_duration_seconds": self._max_duration,
            "file_size_bytes": file_size,
            "packet_count": packet_count,
            "error": self._last_error,
        }

    def get_status(self) -> Dict[str, Any]:
        """Return thread-safe status of the current or most recent capture."""
        with self._lock:
            self._refresh_process_state_locked()
            return self.get_status_unlocked()
