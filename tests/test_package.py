import unittest
from base64 import b64encode
from copy import deepcopy

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from evaluator.decision import evaluate
from evaluator.records import ROOT, canonical, digest, loads
from release.package import assemble, replay, verify
from tests.test_cases import bind, scenario


class PackageTest(unittest.TestCase):
    def test_reader(self):
        key = Ed25519PrivateKey.generate()
        policy = scenario(1)["policy"]
        for p in (policy, dict(policy, revision="2026.11.example")):
            results = replay(p["revision"])
            self.assertEqual(results, replay(p["revision"]))
            env = assemble(p, results, key)
            self.assertEqual(env, assemble(p, results, key))

            def reader(obj, test=True, consumer="comparison/v1"):
                return verify(
                    obj, key.public_key(), digest(obj), test=test, consumer=consumer
                )

            args = scenario(24)
            args.update(policy=reader(env), pin=digest(p))
            bind(p, args["request"], args["evidence"], args["exception"])
            self.assertEqual(evaluate(**args)["reasons"], ["exception_revoked"])
            with self.assertRaises(ValueError):
                reader(env, False)
            with self.assertRaises(ValueError):
                reader(env, "false")
            with self.assertRaises(ValueError):
                reader(env, consumer="comparison/v2")
            bad = deepcopy(env)
            bad["bundle"]["policy"]["revision"] = "changed"
            with self.assertRaises(ValueError):
                reader(bad)
            with self.assertRaises(ValueError):
                verify(
                    bad,
                    key.public_key(),
                    digest(env),
                    consumer="admission/v1",
                    test=True,
                )

    def test_missing_case_cannot_be_replaced_by_filled_row_count(self):
        results = replay()
        results["fake"] = results.pop("T07")
        with self.assertRaises(ValueError):
            assemble(scenario(1)["policy"], results, Ed25519PrivateKey.generate())

    def test_approved_replays_cover_complete_results(self):
        approved = loads((ROOT / "release/reference-v1.json").read_bytes())
        self.assertEqual(set(approved), {"2026.11.example", "2026.12.example"})
        for revision, expected in approved.items():
            self.assertEqual(digest(replay(revision)), expected)

    def test_signed_partial_or_conflicting_receipts_are_rejected(self):
        key = Ed25519PrivateKey.generate()
        policy = scenario(1)["policy"]
        results = replay()
        good = assemble(policy, results, key)
        with self.assertRaises(ValueError):
            assemble(dict(policy, revision="2026.11.example"), results, key)
        for mutate in (
            lambda b: b["tests"]["T20"].update(existingActions=[]),
            lambda b: b["tests"]["T28"].update(remediation=[]),
            lambda b: b["tests"]["T01"].pop("evaluationId"),
            lambda b: b["manifest"].update(format=True),
            lambda b: b["manifest"].update(consumers="comparison/v1"),
            lambda b: b["manifest"].update(optionalTrust=True),
            lambda b: b["files"].update({"release/reference-v1.json": "{}"}),
        ):
            bundle = deepcopy(good["bundle"])
            mutate(bundle)
            bundle["manifest"]["results"] = digest(bundle["tests"])
            envelope = {
                "bundle": bundle,
                "signature": b64encode(key.sign(canonical(bundle))).decode(),
            }
            with self.assertRaises(ValueError):
                verify(
                    envelope,
                    key.public_key(),
                    digest(envelope),
                    consumer="comparison/v1",
                    test=True,
                )
