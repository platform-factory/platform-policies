"""Read a disposable bundle against explicit test trust, in a separate process."""

import argparse
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from evaluator.decision import evaluate
from evaluator.records import canonical, digest, loads

from .package import verify


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("bundle", type=Path)
    parser.add_argument("key", type=Path)
    parser.add_argument("pin")
    parser.add_argument("request", type=Path)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--at", required=True)
    parser.add_argument("--test", action="store_true")
    a = parser.parse_args()
    p = verify(
        loads(a.bundle.read_bytes()),
        Ed25519PublicKey.from_public_bytes(a.key.read_bytes()),
        a.pin,
        consumer="comparison/v1",
        test=a.test,
    )
    decision = evaluate(
        p,
        loads(a.request.read_bytes()),
        loads(a.evidence.read_bytes()),
        pin=digest(p),
        at=a.at,
    )
    print(canonical(decision).decode())
    return 0 if decision["decision"] == "allow" else 1


if __name__ == "__main__":
    raise SystemExit(main())
