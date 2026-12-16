"""Pure release decision. All facts except the request come from trusted callers."""

from copy import deepcopy
from datetime import timedelta

from jsonschema import ValidationError

from .records import VERSION, digest, instant, utc, validate


def target_id(request, policy):
    return digest({"request": request, "policy": digest(policy)})


def error(reason):
    return {"decision": "error", "reasons": [reason]}


def rescan_subject(target, proof, scan):
    """Bind the new observation to the signed build without rewriting build history."""
    return {
        "purpose": "deployment-scan",
        "target": target,
        "build": proof["ref"],
        "inventory": proof["inventoryDigest"],
        "originalScan": proof["scanDigest"],
        "scan": scan,
    }


def evaluate(policy, request, evidence, *, pin, at, exception=None, rescan_pin=None):
    try:
        validate("policy", policy)
    except (ValueError, TypeError, ValidationError):
        return error("invalid_policy_schema")
    if pin != digest(policy):
        return error("invalid_policy_trust")
    try:
        validate("request", request)
        validate("evidence", evidence)
        now = instant(at)
        if utc(now) != at or now.microsecond:
            raise ValueError
        return _decide(policy, request, evidence, now, exception, rescan_pin)
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OverflowError,
        ValidationError,
    ):
        return error("invalid_records")


def _decide(policy, request, evidence, now, exception, rescan_pin):
    target = target_id(request, policy)
    env = request["environment"]
    rules = policy["environments"].get(env)
    registration = evidence["registration"]
    owner = registration and registration["ownerGroup"]
    denials, holds, approvals, deadlines, fixes, actions = [], [], [], [], [], []
    refs = [evidence["ref"]]
    authors = {evidence["actor"], *evidence["authors"]}
    max_age = timedelta(seconds=policy["maxEvidenceSeconds"])

    def fresh(start):
        start = instant(start)
        deadlines.append(start + max_age)
        return start <= now < start + max_age

    if evidence["target"] != target:
        denials.append("review_target_mismatch")
    if not registration:
        holds.append("owner_unresolved")
    elif any(
        request[k] != registration[k]
        for k in ("domain", "workload", "profile", "repository", "repositoryId")
    ):
        denials.append("repository_mismatch")
    if not rules or (registration and env not in registration["environments"]):
        denials.append("environment_not_authorized")
    deadlines.append(instant(evidence["validUntil"]))
    if not fresh(evidence["observedAt"]) or now >= deadlines[0]:
        holds.append("evidence_stale")
    risks = evidence["risks"]
    if risks is None:
        holds.append("risk_unresolved")
    extra = rules and (
        rules["additionalAuthority"]
        or set(risks or ()).intersection(policy["additionalAuthorityWhen"])
    )
    checks = {c["name"]: c for c in evidence["checks"]}
    if len(checks) != len(evidence["checks"]):
        denials.append("conflicting_checks")
    for name in policy["checks"]:
        check = checks.get(name)
        if not check:
            holds.append("check_required")
            continue
        refs.append(check["ref"])
        if check["target"] != target:
            denials.append("review_target_mismatch")
        if check["outcome"] == "failure":
            denials.append("check_failed")
        elif check["outcome"] != "success":
            holds.append("check_required")

    def approval(group, block, missing):
        candidates = [r for r in evidence["reviews"] if r["group"] == group]
        refs.extend(r["ref"] for r in candidates)
        eligible = set()
        for review in sorted(candidates, key=lambda r: (r["actor"], r["ref"])):
            if review["target"] != target:
                denials.append("review_target_mismatch")
            elif review["actor"] in block or not review["human"]:
                denials.append(missing)
            elif not fresh(review["at"]):
                holds.append("review_stale")
            else:
                approvals.append(review["ref"])
                eligible.add(review["actor"])
        if not candidates:
            holds.append(
                "release_review_required"
                if group == policy["releaseGroup"]
                else "peer_review_required"
            )
        return eligible

    peer = set()
    if owner and rules and (env == "production" or rules["peer"]):
        peer = approval(owner, authors, "independent_peer_missing")
    if extra:
        approval(
            policy["releaseGroup"], authors | peer, "independent_authority_missing"
        )

    proof = evidence["provenance"]
    if proof is None:
        holds.append("provenance_unavailable")
    else:
        refs.append(proof["ref"])
        if not proof["signed"]:
            denials.append("signature_required")
        if (
            proof["builder"] not in policy["builders"]
            or proof["recipe"] not in policy["recipes"]
        ):
            denials.append("builder_not_allowed")
        if any(
            proof[k] != request[k]
            for k in ("repository", "repositoryId", "image", "digest", "source")
        ):
            denials.append("subject_mismatch")

    scan = evidence["scan"]
    blocked = set()
    if not scan or scan["status"] != "complete" or instant(scan["at"]) > now:
        holds.append("scan_unavailable")
    elif scan["digest"] != request["digest"] or (
        proof
        and (
            rescan_pin != digest(rescan_subject(target, proof, scan))
            if rescan_pin is not None
            else scan["scanDigest"] != proof["scanDigest"]
        )
    ):
        denials.append("subject_mismatch")
    elif rules:
        # A stale scan can never grant eligibility. Preserve known obligations until
        # a fresh trusted scan demonstrates resolution on the exact digest.
        if rescan_pin:
            refs.append(rescan_pin[7:])
        if not fresh(scan["at"]):
            holds.append("scan_unavailable")
        seen = set()
        for finding in scan["findings"]:
            key = finding["id"]
            if key in seen or instant(finding["detected"]) > instant(scan["at"]):
                denials.append("conflicting_findings")
            seen.add(key)
            fixes.append(
                {
                    "finding": key,
                    "action": "initiate" if finding["fixAvailable"] else "monitor",
                    "due": utc(
                        instant(finding["detected"]) + timedelta(days=rules["dueDays"])
                    ),
                }
            )
            if finding["score"] is None:
                holds.append("score_unavailable")
            elif finding["score"] >= rules["blockAt"]:
                blocked.add(key)

    grant = None
    if blocked and exception is None:
        denials.append("threshold_exceeded")
    elif blocked:
        config = policy["exceptions"]
        try:
            grant = validate("exception", exception)
            start, end = instant(grant["startsAt"]), instant(grant["expiresAt"])
            if (
                not config["permitted"]
                or grant["group"] != policy["riskGroup"]
                or grant["approver"] in authors
                or instant(grant["approvedAt"]) > start
                or not timedelta()
                < end - start
                <= timedelta(seconds=config["maxSeconds"])
            ):
                raise ValueError
        except (ValueError, TypeError, ValidationError):
            grant = None
            denials.append("exception_invalid")
        else:
            refs.append(grant["approvalRef"])
            if grant["target"] != target or not blocked.issubset(grant["findings"]):
                denials.append("exception_scope_mismatch")
            # A newly blocked finding must not cancel an existing obligation.
            applies = grant["target"] == target and blocked.intersection(
                grant["findings"]
            )
            if applies and (grant["id"] in evidence["revoked"] or now >= end):
                reason = (
                    "exception_revoked"
                    if grant["id"] in evidence["revoked"]
                    else "exception_expired"
                )
                denials.append(reason)
                actions.append(
                    {
                        "action": config["onExpiry"],
                        "simulation": True,
                        "eventId": digest([grant["id"], target, grant["expiresAt"]]),
                    }
                )
            elif applies and now < start:
                deadlines.append(start)
                denials.append("exception_not_started")
            elif applies:
                if blocked.issubset(grant["findings"]):
                    approvals.append(grant["approvalRef"])
                deadlines.append(end)

    success = (
        "exception_active"
        if grant
        else "additional_review_satisfied"
        if extra
        else "correction_eligible"
        if evidence["previousDigest"]
        and evidence["previousDigest"] != request["digest"]
        and not fixes
        else "release_eligible"
        if fixes or not peer
        else "review_satisfied"
    )
    result = {
        "apiVersion": "platform-factory/v1",
        "kind": "ReleaseDecision",
        "decision": "deny" if denials else "hold" if holds else "allow",
        "reasons": list(dict.fromkeys(denials + holds)) or [success],
        "target": target,
        "request": deepcopy(request),
        "policyDigest": digest(policy),
        "evaluator": VERSION,
        "at": utc(now),
        "actor": evidence["actor"],
        "ownerGroup": owner,
        "registrationRevision": registration and registration["revision"],
        "evidence": sorted(set(refs)),
        "evidenceDigest": digest([evidence, exception]),
        "authorizations": sorted(set(approvals)),
        "exception": grant and grant["id"],
        "expiresAt": grant and grant["expiresAt"],
        "recheckAt": utc(min(deadlines)),
        "remediation": fixes,
        "existingActions": actions,
    }
    result["evaluationId"] = digest(result)
    return validate("result", result)
