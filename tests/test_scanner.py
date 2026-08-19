import pytest

from network_sentinel.scanner import validate_target


def test_rejects_network_ranges() -> None:
    with pytest.raises(ValueError):
        validate_target("192.168.1.0/24")


def test_accepts_single_ip() -> None:
    assert validate_target("192.168.1.10") == "192.168.1.10"
