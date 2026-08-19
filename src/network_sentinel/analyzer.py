from .models import ScanResult


SENSITIVE_PORTS = {445: "SMB", 3389: "Remote Desktop", 3306: "MySQL", 5432: "PostgreSQL"}


def assess(result: ScanResult) -> list[dict[str, str | int]]:
    """Return simple inventory-oriented findings, not exploit guidance."""
    findings = []
    for port in result.ports:
        if port.state == "open" and port.port in SENSITIVE_PORTS:
            findings.append({
                "severity": "medium",
                "port": port.port,
                "message": f"{SENSITIVE_PORTS[port.port]} is reachable; confirm exposure is intended and access is restricted.",
            })
    return findings
