"""Port parsing, validation and presets."""

from __future__ import annotations

MIN_PORT = 1
MAX_PORT = 65535
MAX_SPEC_LENGTH = 20_000

COMMON_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
    993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8000, 8080,
    8443, 9200, 11211, 27017,
)


class PortError(ValueError):
    """Raised when a port specification is invalid."""


def parse_port(token: str) -> int:
    """Parse a single port number."""
    token = token.strip()
    if not token.isascii() or not token.isdigit() or len(token) > 5:
        raise PortError(f"invalid port: {token!r}")
    value = int(token)
    if not MIN_PORT <= value <= MAX_PORT:
        raise PortError(f"port out of range ({MIN_PORT}-{MAX_PORT}): {value}")
    return value


def parse_ports(spec: str) -> list[int]:
    """Parse a spec like '22', '80,443', '1-1024' or '22,80-90' into a sorted, de-duplicated list."""
    if not isinstance(spec, str) or not spec.strip():
        raise PortError("empty port specification")
    if len(spec) > MAX_SPEC_LENGTH:
        raise PortError("port specification is too long")

    ports: dict[int, None] = {}
    for raw in spec.split(","):
        token = raw.strip()
        if not token:
            raise PortError("empty entry in port list")
        if "-" in token:
            start_text, _, end_text = token.partition("-")
            start = parse_port(start_text)
            end = parse_port(end_text)
            if start > end:
                raise PortError(f"invalid range (start > end): {token!r}")
            ports.update(dict.fromkeys(range(start, end + 1)))
        else:
            ports[parse_port(token)] = None
    return sorted(ports)


def common_ports() -> list[int]:
    """Return the preset list of commonly used TCP ports."""
    return sorted(COMMON_PORTS)