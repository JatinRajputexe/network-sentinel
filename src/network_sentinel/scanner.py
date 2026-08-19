"""Small, authorized TCP connectivity checks with strict input guardrails."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable

from .models import PortResult, ScanResult

DEFAULT_PORTS = (22, 80, 443, 445, 3389, 5432, 3306, 8080)


def validate_target(target: str) -> str:
    """Accept one IP address or a DNS hostname, never networks or URLs."""
    candidate = target.strip().lower()
    if not candidate or any(token in candidate for token in ("/", "://", " ")):
        raise ValueError("Use one hostname or IP address; URLs and network ranges are not permitted.")
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        if not all(char.isalnum() or char in ".-" for char in candidate):
            raise ValueError("Target contains unsupported characters.")
    return candidate


def discover_host(target: str, timeout: float) -> bool:
    """Resolve the approved single target; no broadcast or ARP discovery."""
    try:
        socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return False
    return True


def check_ports(target: str, ports: Iterable[int] = DEFAULT_PORTS, timeout: float = 0.75) -> tuple[PortResult, ...]:
    """Perform bounded TCP connect checks for the supplied allowlist only."""
    results: list[PortResult] = []
    for port in ports:
        if not 1 <= port <= 65535:
            raise ValueError(f"Invalid TCP port: {port}")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            open_ = sock.connect_ex((target, port)) == 0
        results.append(PortResult(port=port, state="open" if open_ else "closed"))
    return tuple(results)


def scan(target: str, *, authorized: bool, ports: Iterable[int] = DEFAULT_PORTS, timeout: float = 0.75) -> ScanResult:
    if not authorized:
        raise PermissionError("Pass --authorized only when you are authorized to assess this target.")
    target = validate_target(target)
    reachable = discover_host(target, timeout)
    results = check_ports(target, ports, timeout) if reachable else ()
    return ScanResult.create(target, reachable, results)
