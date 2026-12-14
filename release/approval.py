"""Verify independent, signed final-head decisions from an out-of-band key directory."""

from base64 import b64decode
from datetime import timedelta

from cryptography.exceptions import InvalidSignature
from evaluator.authority import authorized
from evaluator.records import canonical, digest, instant

from .package import verify


def checked(receipt, key, purpose):
    if set(receipt) != {"body", "signature"}:
        raise ValueError("Unexpected receipt fields")
    body = receipt["body"]
    if body["purpose"] != purpose:
        raise ValueError("Wrong evidence type")
    try:
        key.verify(b64decode(receipt["signature"], validate=True), canonical(body))
    except InvalidSignature as exc:
        raise ValueError("Invalid receipt signature") from exc
    return body


def recent(body, at, max_seconds):
    if (
        not timedelta()
        <= instant(at) - instant(body["at"])
        < timedelta(seconds=max_seconds)
    ):
        raise ValueError("Review freshness")


def reviewed_pin(
    envelope,
    key,
    pin,
    head,
    authors,
    receipts,
    directory,
    teams,
    checks,
    required,
    *,
    at,
    max_seconds,
    previous,
    test=False,
):
    """Consumer pin transition. The current state and all trust maps are reader inputs."""
    policy = verify(envelope, key, pin, consumer="comparison/v1", test=test)
    if previous == pin:
        raise ValueError("No transition")
    facts, runs, keys = {}, {}, {key.public_bytes_raw()}
    for receipt in receipts:
        actor = receipt["body"]["actor"]
        public = directory[actor]
        body = checked(receipt, public, "policy-approval")
        recent(body, at, max_seconds)
        if (
            public.public_bytes_raw() in keys
            or actor in facts
            or (body["head"], body["pin"], body["previous"]) != (head, pin, previous)
        ):
            raise ValueError("Duplicate signer or wrong transition")
        keys.add(public.public_bytes_raw())
        facts[actor] = (head, body["state"], "User")
    for receipt in checks:
        issuer = receipt["body"]["issuer"]
        check = checked(receipt, required[issuer], "policy-validation")
        recent(check, at, max_seconds)
        if (
            issuer in runs
            or check["pin"] != pin
            or required[issuer].public_bytes_raw() in keys
        ):
            raise ValueError("Validation identity or target mismatch")
        keys.add(required[issuer].public_bytes_raw())
        runs[issuer] = (check["head"], check["conclusion"])
    if not authorized(head, authors, facts, teams, runs, set(required)):
        raise ValueError("Independent policy review and validation required")
    return {
        "previous": previous,
        "pin": pin,
        "head": head,
        "policyDigest": digest(policy),
        "reviews": sorted(facts),
        "checks": sorted(runs),
        "at": at,
        "test": test,
    }


def release_reviews(receipts, directory, groups, *, target, head, at, max_seconds):
    """Only registered human keys and current group memberships are eligible."""
    results, keys = [], set()
    for receipt in receipts:
        actor = receipt["body"]["actor"]
        public = directory[actor]
        body = checked(receipt, public, "release-approval")
        recent(body, at, max_seconds)
        if (
            public.public_bytes_raw() in keys
            or actor not in groups.get(body["group"], ())
            or body["state"] != "APPROVED"
            or (body["target"], body["head"]) != (target, head)
        ):
            raise ValueError("Ineligible or mismatched release review")
        keys.add(public.public_bytes_raw())
        results.append(
            {
                "actor": actor,
                "group": body["group"],
                "human": True,
                "target": target,
                "at": body["at"],
                "ref": digest(receipt)[7:],
            }
        )
    return results


def verified_exception(receipt, directory, groups, *, policy):
    """Verify the whole grant, even when expired, so the reconciler can notify."""
    from evaluator.records import validate

    body = receipt["body"]
    grant = validate("exception", body["grant"])
    checked(receipt, directory[grant["approver"]], "exception-approval")
    if (
        grant["group"] != policy["riskGroup"]
        or grant["approver"] not in groups.get(grant["group"], ())
        or body["policyDigest"] != digest(policy)
    ):
        raise ValueError("Wrong policy or designated risk owner")
    return grant
