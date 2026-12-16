import unittest
from base64 import b64encode

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from evaluator.records import digest
from release.package import assemble, replay
from release.snapshot import snapshot
from tests.test_approval import signed
from tests.test_cases import scenario


class InventoryTest(unittest.TestCase):
    def test_revocation_is_external_to_saved_release(self):
        args = scenario(19)
        p, r, e = args["policy"], args["request"], args["evidence"]
        keys = {
            name: Ed25519PrivateKey.generate()
            for name in ("reader", "build", "package", "peer", "security")
        }

        def pub(name):
            return b64encode(keys[name].public_key().public_bytes_raw()).decode()

        package = assemble(p, replay(), keys["package"])
        observation = signed(
            keys["reader"],
            purpose="release-observation",
            request=r,
            evidence=e,
            at=e["observedAt"],
            target=e["target"],
        )
        packet = {
            "observation": observation,
            "package": package,
            "reviews": [
                signed(
                    keys["peer"],
                    purpose="release-approval",
                    actor="peer",
                    group="orders-engineering",
                    at=e["observedAt"],
                    target=e["target"],
                    head=r["change"],
                    state="APPROVED",
                )
            ],
            "exception": signed(
                keys["security"],
                purpose="exception-approval",
                grant=args["exception"],
                policyDigest=digest(p),
            ),
        }
        trust = {
            "test": True,
            "readerKey": pub("reader"),
            "buildKey": pub("build"),
            "packageKey": pub("package"),
            "packagePin": digest(package),
            "observationPin": digest(observation["body"]),
            "target": e["target"],
            "maxAgeSeconds": 86400,
            "revoked": ["exception-1"],
            "directory": {name: pub(name) for name in ("peer", "security")},
            "groups": {"orders-engineering": ["peer"], "risk-board": ["security"]},
        }
        _, facts = snapshot(packet, trust, args["at"])
        self.assertIsNone(facts["evidence"]["provenance"])
        self.assertEqual(facts["evidence"]["revoked"], ["exception-1"])
        for changes in (
            {"readerKey": pub("build")},
            {"buildKey": pub("security")},
            {"maxAgeSeconds": 1},
            {"maxAgeSeconds": True},
            {"revoked": "exception-1"},
            {"revoked": {"exception-1": True}},
            {"groups": trust["groups"] | {"orders-engineering": "other-peer"}},
            {"test": False},
            {"target": "other"},
            {"observationPin": "old"},
        ):
            with self.assertRaises(ValueError):
                snapshot(packet, trust | changes, args["at"])

    def test_redacted_serialized_inputs(self):
        from evaluator.records import canonical, loads
        from fixtures.trial import package_inputs, unsigned_template

        for case in (1, 4, 19, 24):
            args = unsigned_template(case=case)
            packet, trust = package_inputs(
                args,
                public_build_key=Ed25519PrivateKey.generate().public_key(),
                expected={},
                manifests=[],
            )
            raw = canonical([packet, trust])
            self.assertNotIn(b"PRIVATE KEY", raw)
            _, facts = snapshot(*loads(raw), args["at"])
            self.assertIsNone(facts["evidence"]["provenance"])
            self.assertEqual(len(facts["evidence"]["reviews"]), 2 if case == 4 else 1)
