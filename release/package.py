"""Reproducible test bundles. No external executable code is loaded by a consumer."""

from base64 import b64decode, b64encode
from hashlib import sha256
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from evaluator.records import ROOT, VERSION, canonical, digest, loads, validate

CONSUMERS = ("comparison/v1", "admission/v1")
FILES = [
    "requirements.txt",
    "fixtures/orders/expected.json",
    "release/reference-v1.json",
    *sorted(
        p.relative_to(ROOT).as_posix()
        for pattern in ("schemas/v1/*.json", "evaluator/*.py", "release/*.py")
        for p in ROOT.glob(pattern)
    ),
]


def files():
    return {name: (ROOT / name).read_bytes().decode("utf-8") for name in FILES}


def manifest(policy, results, code):
    validate("policy", policy)
    # The protected installation supplies the complete canonical suite commitments.
    # An envelope cannot substitute its own baseline, even with a valid signature.
    reference = loads(code["release/reference-v1.json"])
    fingerprint = digest(results)
    if reference.get(policy["revision"]) != fingerprint:
        raise ValueError("Reference test coverage mismatch")
    return {
        "format": 1,
        "trust": "disposable",
        "evaluator": VERSION,
        "schemas": "v1",
        "consumers": list(CONSUMERS),
        "policyDigest": digest(policy),
        "revision": policy["revision"],
        "cases": 28,
        "suite": "orders-engine-reference-v1",
        "results": fingerprint,
        "files": {
            name: sha256(data.encode()).hexdigest() for name, data in code.items()
        },
    }


def assemble(policy, results, signer):
    code = files()
    bundle = {
        "manifest": manifest(policy, results, code),
        "files": code,
        "policy": policy,
        "tests": results,
    }
    return {
        "bundle": bundle,
        "signature": b64encode(signer.sign(canonical(bundle))).decode(),
    }


def verify(envelope, key, pin, *, consumer, test=False):
    """Key and envelope digest must be independently pinned in the reader."""
    if (
        test is not True
        or digest(envelope) != pin
        or set(envelope) != {"bundle", "signature"}
    ):
        raise ValueError("Untrusted package")
    bundle = envelope["bundle"]
    try:
        key.verify(b64decode(envelope["signature"], validate=True), canonical(bundle))
    except InvalidSignature as exc:
        raise ValueError("Signature mismatch") from exc
    if set(bundle) != {"manifest", "policy", "tests", "files"}:
        raise ValueError("Unexpected bundle fields")
    policy = bundle["policy"]
    local = files()
    if (
        consumer not in CONSUMERS
        or bundle["files"] != local
        or canonical(bundle["manifest"])
        != canonical(manifest(policy, bundle["tests"], local))
    ):
        raise ValueError("Incompatible package")
    return policy


def replay(revision=None):
    from evaluator.decision import evaluate
    from tests.test_cases import EXPECTED, scenario

    results = {}
    for i in range(1, 29):
        key = f"T{i:02}"
        result = evaluate(**scenario(i, revision=revision))
        if [result["decision"], result["reasons"][0]] != EXPECTED[key]:
            raise ValueError(key)
        results[key] = result
    return results


def demo(folder):
    from tests.test_records import examples

    folder.mkdir(exist_ok=True, parents=True)
    key = Ed25519PrivateKey.generate()
    (folder / "test.pub").write_bytes(key.public_key().public_bytes_raw())
    results = replay()
    if canonical(results) != canonical(replay()):
        raise ValueError("Non-deterministic decisions")
    policy = examples()[0]
    packages = {}
    for name, p in (
        ("current", policy),
        ("prior", dict(policy, revision="2026.11.example")),
    ):
        reference = replay(p["revision"])
        if reference["T01"]["policyDigest"] != digest(p):
            raise ValueError("Reference release evaluated a different policy")
        envelope = assemble(p, reference, key)
        file = folder / (name + ".json")
        file.write_bytes(canonical(envelope))
        pin = digest(envelope)
        verify(
            loads(file.read_bytes()),
            key.public_key(),
            pin,
            consumer=CONSUMERS[0],
            test=True,
        )
        packages[name] = pin
    (folder / "pins.json").write_bytes(canonical(packages))
    (folder / "results.json").write_bytes(canonical(results))
    print("28/28 twice", digest(results), packages)


if __name__ == "__main__":
    import sys

    demo(Path(sys.argv[1]))
