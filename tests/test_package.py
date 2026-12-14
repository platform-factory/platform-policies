import unittest
from copy import deepcopy

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from evaluator.decision import evaluate
from evaluator.records import digest
from release.package import assemble, replay, verify

from tests.test_cases import bind, scenario


class PackageTest(unittest.TestCase):
    def test_reader(self):
        key = Ed25519PrivateKey.generate()
        results = replay()
        self.assertEqual(results, replay())
        policy = scenario(1)["policy"]
        for p in (policy, dict(policy, revision="2026.11.example")):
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
