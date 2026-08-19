import argparse
import json

from .analyzer import assess
from .scanner import scan
from .storage import history, save


def main() -> None:
    parser = argparse.ArgumentParser(description="Guardrailed defensive network assessment")
    commands = parser.add_subparsers(dest="command", required=True)
    scan_parser = commands.add_parser("scan", help="Check an explicitly authorized single target")
    scan_parser.add_argument("target")
    scan_parser.add_argument("--authorized", action="store_true", help="Confirm you have permission to assess the target")
    scan_parser.add_argument("--timeout", type=float, default=0.75)
    commands.add_parser("history", help="Show locally stored scan timestamps")
    args = parser.parse_args()

    if args.command == "history":
        for target, timestamp in history():
            print(f"{timestamp}  {target}")
        return
    result = scan(args.target, authorized=args.authorized, timeout=args.timeout)
    save(result)
    print(json.dumps({"scan": result.as_dict(), "findings": assess(result)}, indent=2))


if __name__ == "__main__":
    main()
