"""Report-only interface. The process never grants access or selects a policy pin."""

import argparse
from pathlib import Path

import yaml

from .decision import error, evaluate
from .records import canonical, loads


def main():
    parser = argparse.ArgumentParser()
    for key in ("policy", "request", "evidence", "exception"):
        parser.add_argument("--" + key, type=Path, required=key != "exception")
    parser.add_argument("--pin", required=True)
    parser.add_argument("--at", required=True)
    args = parser.parse_args()
    try:
        result = evaluate(
            loads(args.policy.read_bytes(), authored=True),
            loads(args.request.read_bytes()),
            loads(args.evidence.read_bytes()),
            pin=args.pin,
            at=args.at,
            exception=loads(args.exception.read_bytes()) if args.exception else None,
        )
    except (ValueError, TypeError, OSError, RecursionError, yaml.YAMLError):
        result = error("invalid_records")
    print(canonical(result).decode())
    return {"allow": 0, "hold": 2, "deny": 3, "error": 4}[result["decision"]]


if __name__ == "__main__":
    raise SystemExit(main())
