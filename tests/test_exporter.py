import csv
import json

import pytest

from tcp_scanner.exporter import (
    ExportError,
    detect_format,
    export_csv,
    export_json,
    export_result,
    validate_output_path,
)
from tcp_scanner.results import PortResult, ScanResult


def make_result(extra_ports=()):
    ports = [
        PortResult(port=22, state="open", service="ssh", version="OpenSSH_9.6",
                   banner="SSH-2.0-OpenSSH_9.6", confidence="high", detection="banner", latency_ms=1.2),
        PortResult(port=23, state="closed", error="connection refused"),
        PortResult(port=80, state="filtered", error="timed out"),
        *extra_ports,
    ]
    return ScanResult(
        target="localhost", address="127.0.0.1", ip_version=4, hostname="localhost",
        started_at="2026-12-18T10:00:00+00:00", finished_at="2026-12-18T10:00:02+00:00",
        duration_seconds=2.0, config={"timeout": 2.0}, ports=ports, ports_requested=len(ports),
    )


def test_json_roundtrip(tmp_path):
    path = export_json(make_result(), tmp_path / "out.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["target"] == "localhost"
    assert data["summary"] == {"total": 3, "open": 1, "closed": 1, "filtered": 1}
    assert data["ports"][0]["service"] == "ssh"


def test_csv_content(tmp_path):
    path = export_csv(make_result(), tmp_path / "out.csv")
    with path.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 3
    assert rows[0]["port"] == "22" and rows[0]["service"] == "ssh" and rows[0]["address"] == "127.0.0.1"
    assert rows[1]["state"] == "closed" and rows[1]["error"] == "connection refused"
    assert rows[1]["service"] == ""


def test_csv_formula_injection_is_neutralized(tmp_path):
    evil = PortResult(port=8080, state="open", service="http", banner="=cmd|' /C calc'!A0")
    path = export_csv(make_result([evil]), tmp_path / "out.csv")
    with path.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert rows[-1]["banner"].startswith("'=")


def test_export_result_dispatches_on_extension(tmp_path):
    export_result(make_result(), tmp_path / "a.json")
    export_result(make_result(), tmp_path / "b.CSV")
    assert (tmp_path / "a.json").exists() and (tmp_path / "b.CSV").exists()


def test_unsupported_extension(tmp_path):
    with pytest.raises(ExportError, match="unsupported"):
        export_result(make_result(), tmp_path / "out.txt")
    with pytest.raises(ExportError):
        detect_format("noextension")


def test_missing_directory(tmp_path):
    with pytest.raises(ExportError, match="does not exist"):
        export_json(make_result(), tmp_path / "missing" / "out.json")


def test_output_is_directory(tmp_path):
    (tmp_path / "dir.json").mkdir()
    with pytest.raises(ExportError, match="directory"):
        validate_output_path(tmp_path / "dir.json")


def test_overwrite_and_no_temp_files_left(tmp_path):
    path = tmp_path / "out.json"
    path.write_text("old", encoding="utf-8")
    export_json(make_result(), path)
    assert json.loads(path.read_text(encoding="utf-8"))["target"] == "localhost"
    assert [p.name for p in tmp_path.iterdir()] == ["out.json"]
    