"""Called from the protected base, with final effective reviews and directory facts."""

import re


def can_propose(actor, members, restricted=None):
    return actor in members and (restricted is None or actor in restricted)


def authorized(head, authors, reviews, teams, checks, required):
    """Checks maps trusted (name, issuer) pairs to (head, conclusion)."""
    if not re.fullmatch(r"[0-9a-f]{40}", head) or not authors or not required:
        return False
    if any(checks.get(key) != (head, "success") for key in required):
        return False
    eligible = {
        person
        for person, (revision, state, kind) in reviews.items()
        if revision == head
        and state == "APPROVED"
        and kind == "User"
        and person not in authors
    }
    return any(
        a != b
        for a in eligible.intersection(teams.get("security", ()))
        for b in eligible.intersection(teams.get("platform", ()))
    )
