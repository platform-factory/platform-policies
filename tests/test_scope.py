import unittest

from evaluator.decision import evaluate
from tests.test_cases import scenario


class ScopeChanges(unittest.TestCase):
    def test_additional_findings_do_not_suppress_expiry_or_revocation(self):
        for case, reason in [
            (19, None),
            (20, "exception_expired"),
            (24, "exception_revoked"),
        ]:
            args = scenario(case)
            findings = args["evidence"]["scan"]["findings"]
            findings.append(dict(findings[0], id="EX-2"))
            result = evaluate(**args)
            self.assertEqual(result["decision"], "deny")
            self.assertIn("exception_scope_mismatch", result["reasons"])
            self.assertNotIn(args["exception"]["approvalRef"], result["authorizations"])
            self.assertEqual(len(result["existingActions"]), int(bool(reason)))
            if reason:
                self.assertIn(reason, result["reasons"])
            del findings[0]
            self.assertFalse(evaluate(**args)["existingActions"])
