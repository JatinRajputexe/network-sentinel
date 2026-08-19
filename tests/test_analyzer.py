from network_sentinel.analyzer import assess
from network_sentinel.models import PortResult, ScanResult


def test_sensitive_open_port_creates_inventory_finding() -> None:
    result = ScanResult.create("192.168.1.10", True, (PortResult(445, "open"),))
    assert assess(result)[0]["severity"] == "medium"
