import unittest

from evaluator.decision import evaluate, target_id
from evaluator.records import ROOT, digest, loads

from tests.test_records import examples

EXPECTED = loads((ROOT / "fixtures/orders/expected.json").read_bytes())
NOW = "2026-12-13T13:59:59Z"


def bind(p, r, e, x):
    target = target_id(r, p)
    for record in [e, x, *e["reviews"], *e["checks"]]:
        record["target"] = target


def scenario(case, action=None, revision=None):
    p, r, e, x = examples()
    if revision:
        p["revision"] = revision
    at = NOW
    if case == 2:
        p["environments"]["production"]["additionalAuthority"] = True
    if case in (3, 4):
        e["risks"] = ["publicExposureIncreased"]
    if case == 4:
        e["reviews"].append(
            dict(e["reviews"][0], actor="lead", group="release-board", ref="review-2")
        )
    if case == 5:
        e["reviews"][0]["actor"] = e["actor"]
    if case == 7:
        e["registration"] = None
    if case == 8:
        e["registration"]["repositoryId"] = "999"
    if case == 9:
        e["registration"]["environments"] = ["development", "staging"]
    if case == 10:
        e["risks"] = None
    if case == 12:
        p["allowUnsigned"] = True
    if case == 13:
        r["environment"] = "development"
    if case in (13, 25):
        e["provenance"]["signed"] = False
    if case == 14:
        e["provenance"]["builder"] = p["builders"][0][:-40] + "c" * 40
    if case == 15:
        e["provenance"]["digest"] = (
            "sha256:c219c6ac44d9386c54bdcb43330ba7536ea09e24e1beb8bc15d2e322eacf2267"
        )
    if case == 16:
        e["provenance"] = None
    if case == 17:
        e["scan"]["status"] = "failed"
    if case >= 18 and case != 26:
        e["scan"]["findings"] = [
            {
                "id": "EX-1",
                "score": 2 if case == 28 else 8,
                "fixAvailable": True,
                "detected": e["observedAt"],
            }
        ]
    if case in (20, 27):
        at = x["expiresAt"]
    if case == 21:
        at = "2026-12-13T14:00:01Z"
    if case == 23:
        del x["justificationRef"]
    if case == 24:
        e["revoked"] = [x["id"]]
    if case == 26:
        e["previousDigest"] = r["digest"]
        r["digest"] = e["scan"]["digest"] = e["provenance"]["digest"] = (
            "sha256:" + "f" * 64
        )
    if action:
        p["exceptions"]["onExpiry"] = action
    bind(p, r, e, x)
    if case == 6:
        r["overlay"] = "f" * 40
    if case == 22:
        x["target"] = target_id(dict(r, environment="staging"), p)
    return {
        "policy": p,
        "request": r,
        "evidence": e,
        "at": at,
        "pin": digest(p) if case != 11 else "untrusted",
        "exception": x if case in (*range(19, 26), 27) else None,
    }


class MatrixTest(unittest.TestCase):
    def test_matrix(self):
        for i in range(1, 29):
            with self.subTest(i=i):
                result = evaluate(**scenario(i))
                self.assertEqual(
                    [result["decision"], result["reasons"][0]], EXPECTED[f"T{i:02}"]
                )

    def test_freshness_and_conflicts(self):
        for mutate in (
            lambda e: e["checks"].clear(),
            lambda e: e.update(validUntil=NOW),
            lambda e: e["scan"].update(at="2025-01-01T00:00:00Z"),
            lambda e: e["reviews"].clear(),
        ):
            args = scenario(1)
            mutate(args["evidence"])
            self.assertEqual(evaluate(**args)["decision"], "hold")
        args = scenario(4)
        args["evidence"]["reviews"][1]["actor"] = "peer"
        self.assertEqual(evaluate(**args)["decision"], "deny")
        args = scenario(13)
        args["evidence"]["scan"] = None
        self.assertEqual(evaluate(**args)["decision"], "deny")

    def test_expiry_obligations(self):
        for mode in ("block-and-notify", "auto-remediate", "rollback", "suspend"):
            before, at, after = [evaluate(**scenario(i, mode)) for i in (19, 20, 21)]
            self.assertEqual(before["recheckAt"], before["expiresAt"])
            self.assertEqual(before["existingActions"], [])
            self.assertEqual(at["existingActions"], after["existingActions"])
            self.assertEqual(at["existingActions"][0]["action"], mode)
            self.assertTrue(at["existingActions"][0]["simulation"])
            self.assertTrue(
                all(
                    r["remediation"][0]["action"] == "initiate"
                    for r in (before, at, after)
                )
            )
        for changes in (
            {"approver": "engineer"},
            {"group": "other"},
            {"expiresAt": NOW[:11] + "11:00:00Z"},
            {"findings": ["EX-2"]},
            {"startsAt": "2026-12-13T13:59:59Z"},
        ):
            args = scenario(19)
            args["at"] = "2026-12-13T13:00:00Z"
            args["exception"].update(changes)
            self.assertEqual(evaluate(**args)["decision"], "deny")

    def test_review_order_and_stale_scan_obligations(self):
        args = scenario(1)
        reviews = args["evidence"]["reviews"]
        reviews.append(dict(reviews[0], actor="engineer", ref="self"))
        for _ in range(2):
            self.assertEqual(evaluate(**args)["reasons"], ["independent_peer_missing"])
            reviews.reverse()
        for case in (19, 24):
            result = evaluate(**(scenario(case) | {"at": "2026-12-15T14:00:00Z"}))
            self.assertEqual(result["decision"], "deny")
            self.assertIn("scan_unavailable", result["reasons"])
            self.assertEqual(result["existingActions"][0]["action"], "block-and-notify")
            self.assertEqual(result["remediation"][0]["action"], "initiate")
