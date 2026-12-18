"""Command-line interface for tcp-scanner."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from collections.abc import Sequence

from tcp_scanner import __version__
from tcp_scanner.config import (
    BANNER_TIMEOUT,
    DEFAULT_CONCURRENCY,
    DEFAULT_PORT_SPEC,
    DEFAULT_TIMEOUT,
    ConfigError,
    ScanConfig,
    validate_concurrency,
    validate_timeout,
)
from tcp_scanner.connection import ConnectionResult
from tcp_scanner.exporter import ExportError, export_result, validate_output_path
from tcp_scanner.ports import PortError, common_ports, parse_ports
from tcp_scanner.resolver import ResolutionError, validate_target
from tcp_scanner.results import PortResult, ScanResult
from tcp_scanner.runner import run_scan

NOTICE = "Note: scan only systems you own or are explicitly authorized to test."
DETAIL_WIDTH = 60


def _target_arg(value: str) -> str:
    try:
        validate_target(value)
    except ResolutionError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    return value.strip()


def _ports_arg(value: str) -> list[int]:
    try:
        return parse_ports(value)
    except PortError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _timeout_arg(value: str) -> float:
    try:
        return validate_timeout(float(value))
    except ValueError as exc:  # float() failure or ConfigError (a ValueError subclass)
        raise argparse.ArgumentTypeError(str(exc) if isinstance(exc, ConfigError) else f"invalid number: {value!r}") from exc


def _concurrency_arg(value: str) -> int:
    try:
        return validate_concurrency(int(value))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc) if isinstance(exc, ConfigError) else f"invalid integer: {value!r}") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tcp-scanner",
        description="TCP connect port scanner with service detection.",
        epilog="Use only on localhost, private lab networks, or systems you are explicitly authorized to test.",
    )
    parser.add_argument("target", type=_target_arg, help="hostname, IPv4 or IPv6 address to scan")

    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "-p", "--ports", type=_ports_arg, metavar="PORTS",
        help=f"ports to scan, e.g. 22 | 80,443 | 1-1024 | 22,80-90 (default: {DEFAULT_PORT_SPEC})",
    )
    group.add_argument("--common", action="store_true", help="scan a preset list of common ports")

    parser.add_argument("-t", "--timeout", type=_timeout_arg, default=DEFAULT_TIMEOUT, metavar="SECONDS",
                        help=f"connection timeout in seconds (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("-c", "--concurrency", type=_concurrency_arg, default=DEFAULT_CONCURRENCY, metavar="N",
                        help=f"maximum simultaneous connections (default: {DEFAULT_CONCURRENCY})")
    parser.add_argument("--banner-timeout", type=_timeout_arg, default=BANNER_TIMEOUT, metavar="SECONDS",
                        help=f"time to wait for a service banner (default: {BANNER_TIMEOUT})")
    parser.add_argument("--no-banners", action="store_true", help="skip service fingerprinting entirely")
    parser.add_argument("--no-probe", action="store_true",
                        help="only read greetings; never send the HTTP HEAD probe")
    parser.add_argument("-o", "--output", action="append", default=[], metavar="FILE",
                        help="export results to FILE (.json or .csv); may be repeated")
    parser.add_argument("--all", action="store_true", dest="show_all",
                        help="show closed and filtered ports too")
    parser.add_argument("--prefer-ipv6", action="store_true", help="prefer IPv6 when a hostname has both")
    parser.add_argument("--allow-public", action="store_true",
                        help="confirm you are authorized to scan a public (non-private) address")
    parser.add_argument("-v", "--verbose", action="count", default=0, help="-v for info, -vv for debug logging")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


class _Progress:
    """Minimal progress indicator on stderr, shown only on interactive terminals."""

    def __init__(self, total: int, enabled: bool) -> None:
        self.total = total
        self.enabled = enabled and total >= 100
        self.done = 0
        self.step = max(1, total // 100)

    def __call__(self, _result: ConnectionResult) -> None:
        self.done += 1
        if self.enabled and (self.done % self.step == 0 or self.done == self.total):
            sys.stderr.write(f"\rScanned {self.done}/{self.total} ports")
            sys.stderr.flush()

    def finish(self) -> None:
        if self.enabled:
            sys.stderr.write("\r" + " " * 40 + "\r")
            sys.stderr.flush()


def _details(port: PortResult) -> str:
    if port.state != "open":
        return port.error or ""
    text = port.version or port.banner or ""
    if port.detection == "port-hint":
        text = "port-based guess" + (f"; {text}" if text else "")
    return text if len(text) <= DETAIL_WIDTH else text[: DETAIL_WIDTH - 3] + "..."


def format_report(result: ScanResult, show_all: bool = False) -> str:
    host = result.target if result.target == result.address else f"{result.target} ({result.address})"
    lines = [
        f"Target:   {host} [IPv{result.ip_version}]",
        f"Started:  {result.started_at}",
        "",
    ]
    rows = [p for p in result.ports if show_all or p.state == "open"]
    if rows:
        lines.append(f"{'PORT':<10}{'STATE':<10}{'SERVICE':<16}{'CONFIDENCE':<12}DETAILS")
        for p in rows:
            lines.append(
                f"{f'{p.port}/tcp':<10}{p.state:<10}{(p.service or '-'):<16}{(p.confidence or '-'):<12}{_details(p)}"
            )
    else:
        lines.append("No open ports found.")

    s = result.summary
    lines += [
        "",
        f"Summary:  {s.open} open, {s.closed} closed, {s.filtered} filtered "
        f"({s.total}/{result.ports_requested} ports scanned)",
        f"Duration: {result.duration_seconds:.2f}s",
    ]
    if result.interrupted:
        lines.append("Scan interrupted: results are partial.")
    return "\n".join(lines)


def _configure_logging(verbosity: int) -> None:
    level = logging.WARNING if verbosity == 0 else logging.INFO if verbosity == 1 else logging.DEBUG
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s", stream=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(args.verbose)

    try:
        for output in args.output:
            validate_output_path(output)
    except ExportError as exc:
        parser.error(str(exc))

    if args.ports is not None:
        ports = args.ports
    elif args.common:
        ports = common_ports()
    else:
        ports = parse_ports(DEFAULT_PORT_SPEC)

    try:
        config = ScanConfig(
            timeout=args.timeout,
            concurrency=args.concurrency,
            banner_timeout=args.banner_timeout,
            grab_banners=not args.no_banners,
            send_probe=not args.no_probe,
            allow_public=args.allow_public,
            prefer_ipv6=args.prefer_ipv6,
        )
    except ConfigError as exc:
        parser.error(str(exc))

    print(NOTICE, file=sys.stderr)
    progress = _Progress(len(ports), enabled=sys.stderr.isatty())
    try:
        result = asyncio.run(run_scan(args.target, ports, config, on_result=progress))
    except ValueError as exc:  # ResolutionError, AuthorizationError and similar input problems
        progress.finish()
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        progress.finish()
        print("\nInterrupted.", file=sys.stderr)
        return 130
    except OSError as exc:
        progress.finish()
        print(f"error: {exc}", file=sys.stderr)
        return 1
    progress.finish()

    print(format_report(result, show_all=args.show_all))

    exit_code = 130 if result.interrupted else 0
    for output in args.output:
        try:
            path = export_result(result, output)
            print(f"Results written to {path}")
        except ExportError as exc:
            print(f"error: {exc}", file=sys.stderr)
            exit_code = 1
    return exit_code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())