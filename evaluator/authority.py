"""Called from the protected base, with final effective reviews and directory facts."""

import re


def roster(members):
    """Reject scalar strings and mappings before any identity membership check."""
    return isinstance(members, (list, tuple, set, frozenset)) and all(
        isinstance(person, str) and person.strip() and person == person.strip()
        for person in members
    )


def can_propose(actor, members, restricted=None):
    return (
        roster(members)
        and actor in members
        and (restricted is None or (roster(restricted) and actor in restricted))
    )


def authorized(head, authors, reviews, teams, checks, required):
    """Checks maps trusted (name, issuer) pairs to (head, conclusion)."""
    if (
        not re.fullmatch(r"[0-9a-f]{40}", head)
        or not authors
        or not roster(authors)
        or not required
        or not all(roster(teams.get(name)) for name in ("security", "platform"))
    ):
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
