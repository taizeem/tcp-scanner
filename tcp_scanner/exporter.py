"""JSON and CSV export with safe, atomic file writes."""

from __future__ import annotations

import contextlib
import csv
import io
import json
import logging
import os
import tempfile
from pathlib import Path

from tcp_scanner.results import ScanResult

log = logging.getLogger(__name__)

CSV_FIELDS = (
    "target", "address", "port", "state", "service", "version",
    "confidence", "detection", "latency_ms", "banner", "error",
)
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


class ExportError(Exception):
    """Raised when results cannot be exported."""


def detect_format(path: str | os.PathLike[str]) -> str:
    suffix = Path(path).suffix.lower()
    if suffix == ".json":
        return "json"
    if suffix == ".csv":
        return "csv"
    raise ExportError(f"unsupported output file {str(path)!r}: use a .json or .csv extension")


def validate_output_path(path: str | os.PathLike[str]) -> Path:
    """Check an output path before scanning so a typo does not waste a long scan."""
    detect_format(path)
    target = Path(path)
    if target.is_dir():
        raise ExportError(f"output path is a directory: {target}")
    if not target.parent.is_dir():
        raise ExportError(f"directory does not exist: {target.parent}")
    return target


def result_to_json(result: ScanResult, indent: int = 2) -> str:
    return json.dumps(result.to_dict(), indent=indent, ensure_ascii=False) + "\n"


def _csv_safe(value: object) -> object:
    """Neutralize spreadsheet formula injection from server-controlled strings."""
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


def result_to_csv(result: ScanResult) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for port in result.ports:
        row = {
            "target": result.target,
            "address": result.address,
            "port": port.port,
            "state": port.state,
            "service": port.service,
            "version": port.version,
            "confidence": port.confidence,
            "detection": port.detection,
            "latency_ms": port.latency_ms,
            "banner": port.banner,
            "error": port.error,
        }
        writer.writerow({k: _csv_safe("" if v is None else v) for k, v in row.items()})
    return buffer.getvalue()


def _atomic_write(path: Path, text: str) -> None:
    """Write to a temp file in the same directory, then rename over the destination."""
    tmp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", newline="", dir=path.parent, delete=False,
            prefix=".tcp-scanner-", suffix=".tmp",
        ) as tmp:
            tmp_name = tmp.name
            tmp.write(text)
        os.replace(tmp_name, path)
    except OSError as exc:
        if tmp_name:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
        raise ExportError(f"cannot write {path}: {exc.strerror or exc}") from exc


def export_json(result: ScanResult, path: str | os.PathLike[str]) -> Path:
    target = validate_output_path(path)
    _atomic_write(target, result_to_json(result))
    return target


def export_csv(result: ScanResult, path: str | os.PathLike[str]) -> Path:
    target = validate_output_path(path)
    _atomic_write(target, result_to_csv(result))
    return target


def export_result(result: ScanResult, path: str | os.PathLike[str]) -> Path:
    """Export to JSON or CSV depending on the file extension."""
    if detect_format(path) == "json":
        return export_json(result, path)
    return export_csv(result, path)