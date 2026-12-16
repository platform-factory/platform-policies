"""Disposable signed inputs for isolated integration tests. No live trust import or export."""

from base64 import b64encode
from datetime import timedelta
from functools import lru_cache

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from evaluator.records import digest, instant, utc
from release.package import assemble, replay
from tests.test_approval import signed
from tests.test_cases import bind, scenario

suite = lru_cache(maxsize=1)(replay)


def unsigned_template(
    *,
    profile="http",
    domain="orders",
    workload="hello-world",
    environment="production",
    case=1,
):
    args = scenario(case)
    request = args["request"]
    request.update(
        profile=profile, domain=domain, workload=workload, environment=environment
    )
    facts = args["evidence"]
    facts["registration"].update(
        profile=profile,
        domain=domain,
        workload=workload,
        ownerGroup=domain + "-engineering",
    )
    for review in facts["reviews"]:
        if review["actor"] == "peer":
            review["group"] = domain + "-engineering"
    return args


def package_inputs(
    args,
    *,
    public_build_key,
    expected,
    manifests,
    child=None,
    declarations=(),
    package_key=None,
    reader_key=None,
    review_keys=None,
):
    """Simulated independent custody. No secrets in the return value."""
    policy, request, evidence = args["policy"], args["request"], args["evidence"]
    exception = args["exception"]
    child = child or []
    request["rendered"] = digest({"child": child, "objects": manifests})
    evidence["observedAt"] = args["at"]
    evidence["validUntil"] = utc(instant(args["at"]) + timedelta(hours=1))
    bind(policy, request, evidence, exception if exception else {})
    package_key = package_key or Ed25519PrivateKey.generate()
    reader_key = reader_key or Ed25519PrivateKey.generate()
    review_keys = review_keys or {
        k: Ed25519PrivateKey.generate() for k in ("peer", "security", "lead")
    }
    directory = {
        k: b64encode(v.public_key().public_bytes_raw()).decode()
        for k, v in review_keys.items()
    }
    groups = {
        evidence["registration"]["ownerGroup"]: ["peer"],
        policy["releaseGroup"]: ["lead"],
        policy["riskGroup"]: ["security"],
    }
    package = assemble(policy, suite(), package_key)
    target = evidence["target"]
    reviews = [
        signed(
            review_keys[r["actor"]],
            purpose="release-approval",
            actor=r["actor"],
            group=r["group"],
            state="APPROVED",
            at=args["at"],
            head=request["change"],
            target=target,
        )
        for r in evidence["reviews"]
    ]
    approval = (
        signed(
            review_keys["security"],
            purpose="exception-approval",
            grant=exception,
            policyDigest=digest(policy),
        )
        if exception
        else None
    )
    observation = signed(
        reader_key,
        purpose="release-observation",
        request=request,
        at=args["at"],
        evidence=dict(evidence, provenance=None, reviews=[]),
        target=target,
        child=child,
        manifests=manifests,
        expected=expected,
        secretNames=list(declarations),
    )
    packet = {
        "package": package,
        "observation": observation,
        "reviews": reviews,
        "exception": approval,
    }
    trust = {
        "test": True,
        "packagePin": digest(package),
        "observationPin": digest(observation["body"]),
        "target": target,
        "readerKey": b64encode(reader_key.public_key().public_bytes_raw()).decode(),
        "packageKey": b64encode(package_key.public_key().public_bytes_raw()).decode(),
        "buildKey": b64encode(public_build_key.public_bytes_raw()).decode(),
        "groups": groups,
        "directory": directory,
        "maxAgeSeconds": 3600,
        "revoked": [],
    }
    return packet, trust
