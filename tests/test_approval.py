import unittest
from base64 import b64encode

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from evaluator.decision import evaluate
from evaluator.records import canonical, digest
from release.approval import release_reviews, reviewed_pin
from release.package import assemble, replay
from tests.test_cases import NOW, scenario


def signed(key, **body):
    return {"body": body, "signature": b64encode(key.sign(canonical(body))).decode()}


class ReviewTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = {
            who: Ed25519PrivateKey.generate()
            for who in (
                "peer",
                "lead",
                "security",
                "platform",
                "contributor",
                "checks",
                "packager",
            )
        }
        cls.directory = {
            k: v.public_key()
            for k, v in cls.keys.items()
            if k not in {"checks", "packager"}
        }

    def test_policy_rotation(self):
        head = "f" * 40
        policy = scenario(1)["policy"]
        key = self.keys["packager"]
        results = replay()
        prior = dict(policy, revision="2026.11.example")
        previous = digest(assemble(prior, replay(prior["revision"]), key))
        env = assemble(policy, results, key)
        pin = digest(env)

        def approval(who, sha=head):
            return signed(
                self.keys[who],
                purpose="policy-approval",
                actor=who,
                at=NOW,
                head=sha,
                pin=pin,
                previous=previous,
                state="APPROVED",
            )

        checks = [
            signed(
                self.keys["checks"],
                purpose="policy-validation",
                issuer="validator",
                at=NOW,
                head=head,
                pin=pin,
                conclusion="success",
            )
        ]
        args = {
            "envelope": env,
            "key": key.public_key(),
            "pin": pin,
            "head": head,
            "authors": {"contributor"},
            "receipts": [approval("security"), approval("platform")],
            "directory": self.directory,
            "teams": {"security": {"security"}, "platform": {"platform"}},
            "checks": checks,
            "required": {"validator": self.keys["checks"].public_key()},
            "at": NOW,
            "max_seconds": 300,
            "previous": previous,
            "test": True,
        }
        self.assertEqual(reviewed_pin(**args)["policyDigest"], digest(policy))
        for change in (
            {"receipts": [approval("security"), approval("peer")]},
            {"receipts": [approval("security"), approval("platform", "0" * 40)]},
            {"receipts": [approval("security")] * 2},
            {"authors": {"platform"}},
            {"directory": self.directory | {"contributor": self.directory["platform"]}},
            {"directory": self.directory | {"contributor": key.public_key()}},
            {
                "directory": self.directory
                | {"contributor": self.keys["checks"].public_key()}
            },
            {"max_seconds": True},
            {"at": "2026-12-13T13:59:59.100Z"},
            {"previous": None},
            {"pin": previous},
            {"at": "2026-12-13T14:04:59Z"},
            {"checks": []},
            {"test": False},
        ):
            with self.assertRaises(ValueError):
                reviewed_pin(**(args | change))

    def test_exact_release(self):
        for case in (1, 4):
            args = scenario(case)
            e = args["evidence"]
            head = args["request"]["change"]
            receipts = [
                signed(
                    self.keys[r["actor"]],
                    actor=r["actor"],
                    group=r["group"],
                    at=NOW,
                    target=e["target"],
                    head=head,
                    state="APPROVED",
                    purpose="release-approval",
                )
                for r in e["reviews"]
            ]

            def read(groups, receipts=receipts, e=e, head=head):
                return release_reviews(
                    receipts,
                    self.directory,
                    groups,
                    target=e["target"],
                    head=head,
                    at=NOW,
                    max_seconds=60,
                )

            groups = {"orders-engineering": {"peer"}, "release-board": {"lead"}}
            e["reviews"] = read(groups)
            self.assertEqual(evaluate(**args)["decision"], "allow")
            with self.assertRaises(ValueError):
                read({})
            with self.assertRaises(ValueError):
                read(groups | {"orders-engineering": "another-peer"})
            receipts[0]["body"]["head"] = "a" * 40
            with self.assertRaises(ValueError):
                read(groups)

    def test_justification_expiry_and_scope_are_authenticated(self):
        from release.approval import verified_exception

        args = scenario(19)
        policy = args["policy"]
        receipt = signed(
            self.keys["security"],
            purpose="exception-approval",
            grant=args["exception"],
            policyDigest=digest(policy),
        )
        groups = {"risk-board": {"security"}}
        self.assertEqual(
            verified_exception(receipt, self.directory, groups, policy=policy),
            args["exception"],
        )
        with self.assertRaises(ValueError):
            verified_exception(receipt, self.directory, {}, policy=policy)
        with self.assertRaises(ValueError):
            verified_exception(
                receipt,
                self.directory,
                {"risk-board": "security-office"},
                policy=policy,
            )
        receipt["body"]["grant"]["expiresAt"] = "2026-12-14T14:00:00Z"
        with self.assertRaises(ValueError):
            verified_exception(receipt, self.directory, groups, policy=policy)
