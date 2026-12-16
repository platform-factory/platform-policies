import unittest

from evaluator.records import ROOT, loads, validate, validator
from jsonschema import ValidationError


def examples():
    policy = loads((ROOT / "policies/v1/example.yaml").read_bytes(), authored=True)
    return (
        policy,
        *(
            loads((ROOT / "fixtures/orders" / (name + ".json")).read_bytes())
            for name in ("request", "evidence", "exception")
        ),
    )


class ContractTest(unittest.TestCase):
    def test_shapes(self):
        p, r, e, x = examples()
        for kind, value in zip(
            ("policy", "request", "evidence", "exception"), (p, r, e, x)
        ):
            validate(kind, value)
            for invalid in (dict(value, approved=True), dict(value, apiVersion="v2")):
                with self.assertRaises(ValidationError):
                    validate(kind, invalid)
        validator("result")
        self.assertNotEqual(r["source"], r["overlay"])
        for invalid in (
            dict(r, repositoryId=1),
            dict(r, domain="*"),
            dict(r, source=r["digest"]),
            {k: v for k, v in r.items() if k != "repositoryId"},
            loads((ROOT / "fixtures/orders/invalid-request.json").read_bytes()),
        ):
            with self.assertRaises(ValidationError):
                validate("request", invalid)
        validate(
            "evidence", loads((ROOT / "fixtures/orders/incomplete.json").read_bytes())
        )

    def test_ambiguous_input(self):
        for text, authored in [
            ('{"a":1,"a":2}', False),
            ("a: 1\na: 2", True),
            ('{"n":NaN}', False),
            ("x: &x 1\ny: *x", True),
        ]:
            with self.assertRaises(ValueError):
                loads(text, authored=authored)

    def test_no_embedded_line_ending(self):
        _, r, _, _ = examples()
        with self.assertRaises(ValidationError):
            validate("request", dict(r, repositoryId="123\n"))
        validate("result", {"decision": "error", "reasons": ["invalid_records"]})
