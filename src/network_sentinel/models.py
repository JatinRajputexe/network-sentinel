from dataclasses import dataclass, asdict
from datetime import datetime, timezone


@dataclass(frozen=True)
class PortResult:
    port: int
    state: str
    service: str | None = None
    banner: str | None = None


@dataclass(frozen=True)
class ScanResult:
    target: str
    reachable: bool
    ports: tuple[PortResult, ...]
    started_at: str

    @classmethod
    def create(cls, target: str, reachable: bool, ports: tuple[PortResult, ...]) -> "ScanResult":
        return cls(target, reachable, ports, datetime.now(timezone.utc).isoformat())

    def as_dict(self) -> dict:
        return {**asdict(self), "ports": [asdict(port) for port in self.ports]}
