# tcp-scanner

A command-line TCP connect port scanner with concurrent scanning, service detection and JSON/CSV export. It uses only the Python standard library (`asyncio`, `socket`, `ipaddress`, `struct`, ...); no Nmap, Scapy or other scanning libraries.

> **Authorized use only.** Scan localhost, private lab networks and systems you own or have explicit written permission to test. Public addresses are refused unless you pass `--allow-public` to confirm authorization. This tool performs full TCP connects only; it has no stealth, evasion or exploitation features.

## Installation

Requires Python 3.10+ and [uv](https://docs.astral.sh/uv/). Linux is the supported platform.

```bash
git clone https://github.com/taizeem/tcp-scanner
cd tcp-scanner
uv sync
uv run tcp-scanner --help
```

## Usage

```bash
uv run tcp-scanner 127.0.0.1                       # ports 1-1024
uv run tcp-scanner 127.0.0.1 -p 22                 # single port
uv run tcp-scanner 127.0.0.1 -p 1-1024             # range
uv run tcp-scanner 127.0.0.1 -p 22,80,8000-8100    # list and ranges
uv run tcp-scanner 127.0.0.1 --common              # preset common ports
uv run tcp-scanner 127.0.0.1 --timeout 1
uv run tcp-scanner 127.0.0.1 --concurrency 100
uv run tcp-scanner localhost --prefer-ipv6
uv run tcp-scanner ::1 -p 22,80
uv run tcp-scanner 127.0.0.1 -o results.json -o results.csv
python -m tcp_scanner 127.0.0.1 -p 80
```

| Option | Description |
|---|---|
| `-p, --ports` | Ports: `22`, `80,443`, `1-1024`, `22,80-90` (default `1-1024`) |
| `--common` | Scan a preset list of common ports (mutually exclusive with `-p`) |
| `-t, --timeout` | Connection timeout in seconds (0.05-60, default 2) |
| `-c, --concurrency` | Max simultaneous connections (1-1000, default 100) |
| `--banner-timeout` | Time to wait for a service banner (default 1.5) |
| `--no-banners` | Skip service fingerprinting |
| `--no-probe` | Only read greetings; never send the HTTP HEAD probe |
| `-o, --output FILE` | Export to `.json` or `.csv`; repeatable |
| `--all` | Show closed and filtered ports in the terminal output |
| `--prefer-ipv6` | Prefer IPv6 if a hostname resolves to both |
| `--allow-public` | Confirm authorization to scan a public address |
| `-v / -vv` | Info / debug logging on stderr |

Exit codes: `0` success, `1` runtime or export error, `2` invalid input or refused target, `130` interrupted (Ctrl+C; partial results are still printed and exported).

## Port states

- **open**: the TCP handshake completed.
- **closed**: the host actively refused or reset the connection.
- **filtered**: no answer within the timeout, the network or host was unreachable, or the result is otherwise indeterminate (for example, local file-descriptor exhaustion). A timeout does not prove a firewall is present.

## Service detection

1. Listen briefly for a server-initiated greeting (SSH, FTP, SMTP, POP3, IMAP, MySQL, VNC, Telnet).
2. If nothing arrives, send a single `HEAD / HTTP/1.0` request and read the reply. This identifies HTTP servers and TLS endpoints (via the TLS record header in the response to the plaintext probe).
3. If no signature matches, fall back to the conventional service for that port number. This is reported as `confidence: low` and `detection: port-hint`. A port number is never treated as proof.

Confidence levels: `high` (protocol signature), `medium` (text greeting match), `low` (port hint only), `none` (unknown). Banners are sanitized to printable text and capped in length.

## Output formats

JSON (`-o results.json`) contains `target`, `address`, `ip_version`, `started_at`, `finished_at`, `duration_seconds`, `interrupted`, `config`, `summary` (`total`, `open`, `closed`, `filtered`) and a `ports` array (`port`, `state`, `service`, `version`, `banner`, `confidence`, `detection`, `latency_ms`, `error`).

CSV (`-o results.csv`) has one row per port with the same fields plus `target` and `address`. Cells beginning with `=`, `+`, `-`, `@`, tab or CR are prefixed with `'` to prevent spreadsheet formula injection from malicious banners. Files are written atomically (temp file plus rename).

## Development

```bash
uv sync
uv run pytest -v
uv run ruff check .
```

Layout: `tcp_scanner/` (`ports`, `resolver`, `safety`, `config`, `connection`, `scanner`, `services`, `fingerprint`, `results`, `runner`, `exporter`, `cli`) and `tests/`.

## Limitations

- TCP connect scanning only (no SYN/UDP scanning); each probe completes a full handshake and is visible in target logs.
- One address per scan: if a hostname resolves to several addresses, the first of the preferred family is used.
- Fingerprinting is heuristic and limited to the listed protocols. Services that stay silent and ignore HTTP are reported as `unknown`. Slow-greeting servers (over about 0.5 s) may be identified only via the probe response.
- TLS endpoints are recognized but not interrogated (no certificate or version inspection).
- Rate limiting by the target or an IDS can cause false `filtered` or `closed` results at high concurrency.
- Concurrency is capped by the process open-file limit (`ulimit -n`).
- Linux is the tested platform; Ctrl+C handling relies on POSIX signal handlers.
- Exports include all scanned ports, so a full 65535-port scan produces a large file.