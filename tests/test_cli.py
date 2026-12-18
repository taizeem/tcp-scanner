import json
import socket

import pytest

from tcp_scanner.cli import build_parser, format_report, main
from tcp_scanner.results import PortResult, ScanResult


def _listening_socket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)
    return sock, sock.getsockname()[1]


def _closed_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def test_parser_defaults():
    args = build_parser().parse_args(["127.0.0.1"])
    assert args.timeout == 2.0 and args.concurrency == 100 and args.ports is None and not args.common


def test_parser_ports_and_options():
    args = build_parser().parse_args(["localhost", "-p", "22,80-82", "-t", "0.5", "-c", "20", "-o", "a.json", "-o", "b.csv"])
    assert args.ports == [22, 80, 81, 82]
    assert args.timeout == 0.5 and args.concurrency == 20
    assert args.output == ["a.json", "b.csv"]


@pytest.mark.parametrize(
    "argv",
    [
        ["127.0.0.1", "-p", "70000"],
        ["127.0.0.1", "-p", "abc"],
        ["127.0.0.1", "-t", "0"],
        ["127.0.0.1", "-t", "fast"],
        ["127.0.0.1", "-c", "0"],
        ["127.0.0.1", "-c", "5000"],
        ["not a host"],
        ["127.0.0.1", "-p", "22", "--common"],
        ["127.0.0.1", "-o", "results.txt"],
        ["127.0.0.1", "-o", "/nonexistent-dir/out.json"],
        [],
    ],
)
def test_invalid_arguments_exit_with_2(argv, capsys):
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 2


def test_public_target_refused(capsys):
    assert main(["8.8.8.8", "-p", "80"]) == 2
    assert "--allow-public" in capsys.readouterr().err


def test_scan_open_and_closed_with_json_and_csv(tmp_path, capsys):
    server, open_port = _listening_socket()
    closed_port = _closed_port()
    json_path, csv_path = tmp_path / "r.json", tmp_path / "r.csv"
    try:
        code = main([
            "127.0.0.1", "-p", f"{open_port},{closed_port}", "--no-banners", "-t", "1",
            "-o", str(json_path), "-o", str(csv_path),
        ])
    finally:
        server.close()
    out = capsys.readouterr().out
    assert code == 0
    assert f"{open_port}/tcp" in out and "1 open" in out
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["summary"]["open"] == 1 and data["summary"]["closed"] == 1
    assert csv_path.read_text(encoding="utf-8").startswith("target,address,port")


def test_format_report_modes():
    result = ScanResult(
        target="localhost", address="127.0.0.1", ip_version=4, hostname="localhost",
        started_at="t0", finished_at="t1", duration_seconds=1.234, config={},
        ports=[PortResult(port=22, state="open", service="ssh", confidence="low", detection="port-hint"),
               PortResult(port=23, state="closed", error="connection refused")],
        ports_requested=2, interrupted=True,
    )
    default = format_report(result)
    full = format_report(result, show_all=True)
    assert "22/tcp" in default and "23/tcp" not in default
    assert "23/tcp" in full
    assert "port-based guess" in default
    assert "1.23s" in default and "partial" in default
    assert "localhost (127.0.0.1)" in default


def test_format_report_no_open_ports():
    result = ScanResult(
        target="127.0.0.1", address="127.0.0.1", ip_version=4, hostname=None,
        started_at="t0", finished_at="t1", duration_seconds=0.1, config={},
        ports=[PortResult(port=23, state="closed")], ports_requested=1,
    )
    assert "No open ports found." in format_report(result)