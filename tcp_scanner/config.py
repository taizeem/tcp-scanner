"""Configuration constants and the validated ScanConfig used across the scanner."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

DEFAULT_TIMEOUT = 2.0
MIN_TIMEOUT = 0.05
MAX_TIMEOUT = 60.0

DEFAULT_CONCURRENCY = 100
MIN_CONCURRENCY = 1
MAX_CONCURRENCY = 1000

BANNER_TIMEOUT = 1.5
PASSIVE_BANNER_WAIT = 0.5
BANNER_MAX_BYTES = 1024
BANNER_DISPLAY_CHARS = 512
INSPECT_TIMEOUT_CEILING = 10.0

DEFAULT_PORT_SPEC = "1-1024"
DNS_TIMEOUT = 10.0


class ConfigError(ValueError):
    """Raised when a configuration value is invalid."""


def validate_timeout(value: Any, name: str = "timeout") -> float:
    """Return value as a float if it is a sane timeout in seconds."""
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not (MIN_TIMEOUT <= value <= MAX_TIMEOUT)
    ):
        raise ConfigError(
            f"{name} must be a number between {MIN_TIMEOUT} and {MAX_TIMEOUT} seconds, got {value!r}"
        )
    return float(value)


def validate_concurrency(value: Any) -> int:
    """Return value as an int if it is an allowed concurrency level."""
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not (MIN_CONCURRENCY <= value <= MAX_CONCURRENCY)
    ):
        raise ConfigError(
            f"concurrency must be an integer between {MIN_CONCURRENCY} and {MAX_CONCURRENCY}, got {value!r}"
        )
    return value


@dataclass(frozen=True)
class ScanConfig:
    """Validated settings for one scan."""

    timeout: float = DEFAULT_TIMEOUT
    concurrency: int = DEFAULT_CONCURRENCY
    banner_timeout: float = BANNER_TIMEOUT
    grab_banners: bool = True
    send_probe: bool = True
    allow_public: bool = False
    prefer_ipv6: bool = False

    def __post_init__(self) -> None:
        validate_timeout(self.timeout, "timeout")
        validate_timeout(self.banner_timeout, "banner timeout")
        validate_concurrency(self.concurrency)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)