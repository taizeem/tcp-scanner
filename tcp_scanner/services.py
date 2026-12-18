"""Port-to-service hints. A port number is only a hint, never proof of the running service."""

from __future__ import annotations

UNKNOWN_SERVICE = "unknown"

PORT_SERVICES: dict[int, str] = {
    7: "echo", 20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 67: "dhcp", 69: "tftp", 80: "http", 88: "kerberos", 110: "pop3",
    111: "rpcbind", 119: "nntp", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    139: "netbios-ssn", 143: "imap", 161: "snmp", 179: "bgp", 389: "ldap",
    443: "https", 445: "microsoft-ds", 465: "smtps", 514: "syslog", 515: "printer",
    587: "submission", 631: "ipp", 636: "ldaps", 873: "rsync", 993: "imaps",
    995: "pop3s", 1080: "socks", 1433: "mssql", 1521: "oracle", 1723: "pptp",
    2049: "nfs", 2375: "docker", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5672: "amqp", 5900: "vnc", 5984: "couchdb", 6379: "redis", 8000: "http-alt",
    8080: "http-alt", 8443: "https-alt", 8888: "http-alt", 9092: "kafka",
    9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
}


def lookup_service(port: int) -> str | None:
    """Return the conventional service name for a port, or None if unmapped."""
    return PORT_SERVICES.get(port)


def service_name(port: int) -> str:
    """Return the conventional service name, or 'unknown'."""
    return PORT_SERVICES.get(port, UNKNOWN_SERVICE)