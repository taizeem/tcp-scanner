"""Structured scan results and summary statistics."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from tcp_scanner import __version__
from tcp_scanner.connection import ConnectionResult, PortState
from tcp_scanner.fingerprint import ServiceInfo
from tcp_scanner.services import UNKNOWN_SERVICE, lookup_service


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class PortResult:
    port: int
    state: str
    service: str | None = None
    version: str | None = None
    banner: str | None = None
    confidence: str | None = None
    detection: str | None = None
    latency_ms: float | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScanSummary:
    total: int
    open: int
    closed: int
    filtered: int

    def to_dict(self) -> dict[str, int]:
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    address: str
    ip_version: int
    hostname: str | None
    started_at: str
    finished_at: str
    duration_seconds: float
    config: dict[str, Any]
    ports: list[PortResult]
    ports_requested: int = 0
    interrupted: bool = False

    @property
    def summary(self) -> ScanSummary:
        states = [p.state for p in self.ports]
        return ScanSummary(
            total=len(states),
            open=states.count(PortState.OPEN.value),
            closed=states.count(PortState.CLOSED.value),
            filtered=states.count(PortState.FILTERED.value),
        )

    @property
    def open_ports(self) -> list[PortResult]:
        return [p for p in self.ports if p.state == PortState.OPEN.value]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "tcp-scanner",
            "tool_version": __version__,
            "target": self.target,
            "address": self.address,
            "ip_version": self.ip_version,
            "hostname": self.hostname,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": self.duration_seconds,
            "interrupted": self.interrupted,
            "ports_requested": self.ports_requested,
            "config": self.config,
            "summary": self.summary.to_dict(),
            "ports": [p.to_dict() for p in self.ports],
        }


def port_result_from_connection(result: ConnectionResult) -> PortResult:
    """Convert a raw connection result (plus optional fingerprint) into a PortResult."""
    if result.state is not PortState.OPEN:
        return PortResult(
            port=result.port,
            state=result.state.value,
            latency_ms=result.latency_ms,
            error=result.error,
        )

    info = result.inspection if isinstance(result.inspection, ServiceInfo) else None
    if info is None:
        hint = lookup_service(result.port)
        return PortResult(
            port=result.port,
            state="open",
            service=hint or UNKNOWN_SERVICE,
            confidence="low" if hint else "none",
            detection="port-hint" if hint else "none",
            latency_ms=result.latency_ms,
        )
    return PortResult(
        port=result.port,
        state="open",
        service=info.name,
        version=info.version,
        banner=info.banner,
        confidence=info.confidence,
        detection=info.method,
        latency_ms=result.latency_ms,
    )