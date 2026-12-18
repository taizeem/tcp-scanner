import json

from tcp_scanner.connection import ConnectionResult, PortState
from tcp_scanner.fingerprint import ServiceInfo
from tcp_scanner.results import PortResult, ScanResult, port_result_from_connection


def test_closed_and_filtered_have_no_service():
    closed = port_result_from_connection(ConnectionResult("h", 81, PortState.CLOSED, error="connection refused"))
    filtered = port_result_from_connection(ConnectionResult("h", 82, PortState.FILTERED, error="timed out"))
    assert (closed.state, closed.service, closed.error) == ("closed", None, "connection refused")
    assert (filtered.state, filtered.error) == ("filtered", "timed out")


def test_open_with_fingerprint():
    info = ServiceInfo("ssh", "SSH-2.0-X", "X", "high", "banner")
    pr = port_result_from_connection(ConnectionResult("h", 22, PortState.OPEN, 1.5, inspection=info))
    assert (pr.service, pr.version, pr.banner, pr.confidence, pr.detection) == ("ssh", "X", "SSH-2.0-X", "high", "banner")
    assert pr.latency_ms == 1.5


def test_open_without_fingerprint_uses_port_hint():
    pr = port_result_from_connection(ConnectionResult("h", 22, PortState.OPEN, 1.0))
    assert (pr.service, pr.confidence, pr.detection) == ("ssh", "low", "port-hint")


def test_open_unknown_port_without_fingerprint():
    pr = port_result_from_connection(ConnectionResult("h", 50000, PortState.OPEN, 1.0))
    assert (pr.service, pr.confidence, pr.detection) == ("unknown", "none", "none")


def _result():
    ports = [
        PortResult(port=22, state="open", service="ssh"),
        PortResult(port=23, state="closed"),
        PortResult(port=24, state="closed"),
        PortResult(port=25, state="filtered"),
    ]
    return ScanResult(
        target="localhost", address="127.0.0.1", ip_version=4, hostname="localhost",
        started_at="2026-12-18T10:00:00+00:00", finished_at="2026-12-18T10:00:02+00:00",
        duration_seconds=2.0, config={"timeout": 2.0}, ports=ports, ports_requested=4,
    )


def test_summary_counts():
    s = _result().summary
    assert (s.total, s.open, s.closed, s.filtered) == (4, 1, 2, 1)


def test_open_ports_property():
    assert [p.port for p in _result().open_ports] == [22]


def test_to_dict_is_json_serializable():
    data = json.loads(json.dumps(_result().to_dict()))
    assert data["summary"]["open"] == 1
    assert data["ports"][0]["service"] == "ssh"
    assert data["tool"] == "tcp-scanner"
    assert data["interrupted"] is False