"""Authenticated inventory adapter used by event reconciliation and release readers."""

from base64 import b64decode

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from evaluator.authority import roster
from evaluator.decision import target_id
from evaluator.records import digest, validate

from .approval import checked, recent, release_reviews, verified_exception
from .package import verify


def public(encoded):
    return Ed25519PublicKey.from_public_bytes(b64decode(encoded, validate=True))


def snapshot(packet, trust, at, *, consumer="comparison/v1"):
    """Trust data is delivered separately. Never let a request supply keys or the clock."""
    policy = verify(
        packet["package"],
        public(trust["packageKey"]),
        trust["packagePin"],
        consumer=consumer,
        test=trust.get("test") is True,
    )
    observation = checked(
        packet["observation"], public(trust["readerKey"]), "release-observation"
    )
    if digest(observation) != trust["observationPin"]:
        raise ValueError("Obsolete observation")
    if type(trust["maxAgeSeconds"]) is not int:
        raise ValueError("Invalid observation lifetime")
    max_age = min(trust["maxAgeSeconds"], policy["maxEvidenceSeconds"])
    recent(observation, at, max_age)
    request = validate("request", observation["request"])
    subject = target_id(request, policy)
    if trust["target"] != subject or observation["target"] != subject:
        raise ValueError("Target changed")
    directory = {k: public(v) for k, v in trust["directory"].items()}
    roots = [trust[k] for k in ("readerKey", "buildKey", "packageKey")] + list(
        trust["directory"].values()
    )
    if len({b64decode(k, validate=True) for k in roots}) != len(roots):
        raise ValueError("Conflicting identities")
    reviews = release_reviews(
        packet["reviews"],
        directory,
        trust["groups"],
        target=subject,
        head=request["change"],
        at=at,
        max_seconds=policy["maxEvidenceSeconds"],
    )
    exception = None
    if packet["exception"] is not None:
        exception = verified_exception(
            packet["exception"], directory, trust["groups"], policy=policy
        )
    evidence = dict(observation["evidence"], reviews=reviews, provenance=None)
    if evidence["target"] != subject or evidence["observedAt"] != observation["at"]:
        raise ValueError("Inconsistent snapshot")
    # Always merge the current deny list, including during a package rollback.
    if not roster(trust["revoked"]) or not isinstance(evidence["revoked"], list):
        raise ValueError("Malformed revocation list")
    evidence["revoked"] = sorted(set(evidence["revoked"]) | set(trust["revoked"]))
    validate("evidence", evidence)
    return observation, {
        "policy": policy,
        "pin": digest(policy),
        "request": request,
        "evidence": evidence,
        "exception": exception,
        "at": at,
    }
