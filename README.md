# Network Sentinel

Network Sentinel is a defensive network-assessment starter kit for inventories you own or are explicitly authorized to assess. It records basic host reachability, checks a small configurable allowlist of TCP ports, identifies services from an opt-in banner read, and stores results locally for historical review.

## Safety model

- Run scans only against systems you own or have written permission to assess.
- Targets must be explicit IP addresses or hostnames; ranges and CIDR notation are rejected.
- Scans require the `--authorized` acknowledgement.
- The default port list is deliberately small and configuration-controlled.
- No exploitation, credential attacks, evasion, or intrusive probing is included.

## Quick start

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dashboard,dev]"
network-sentinel scan 192.168.1.10 --authorized
network-sentinel history
```

To enable the local dashboard:

```powershell
network-sentinel dashboard
```

## Layout

```text
src/network_sentinel/  Application modules
tests/                 Unit tests
config/                Safe defaults
```

## Architecture

`CLI / dashboard → scan controller → discovery + port checks + service detection → risk analyzer → SQLite / reports`

The code is intentionally modular so that additional approved checks can be added behind the same target-validation and authorization guardrails.

## License

MIT. See [LICENSE](LICENSE).
