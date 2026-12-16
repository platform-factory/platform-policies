import unittest

from evaluator.authority import authorized, can_propose


class AuthorityTest(unittest.TestCase):
    def test_contribution_has_no_review_authority(self):
        self.assertTrue(can_propose("guest", {"guest"}))
        self.assertFalse(can_propose("guest", {"guest"}, {"platform"}))
        self.assertFalse(can_propose("guest", {"guest"}, "other-guest"))
        self.assertFalse(can_propose("guest", "other-guest"))
        sha = "a" * 40
        approvals = {p: (sha, "APPROVED", "User") for p in ("guest", "a", "b")}
        checks = {("offline", 1): (sha, "success")}
        teams = {"security": {"guest", "a"}, "platform": {"guest", "a", "b"}}

        def allowed():
            return authorized(
                sha, {"guest"}, approvals, teams, checks, {("offline", 1)}
            )

        self.assertTrue(allowed())
        for invalid in ("a", {"a": True}):
            teams["security"] = invalid
            self.assertFalse(allowed())
        teams["security"] = {"guest", "a"}
        for invalid in [
            ("b" * 40, "APPROVED", "User"),
            (sha, "APPROVED", "Bot"),
            (sha, "DISMISSED", "User"),
        ]:
            approvals["b"] = invalid
            self.assertFalse(allowed())
        approvals["b"] = approvals["a"]
        checks.clear()
        self.assertFalse(allowed())

    def test_contributor_branch_cannot_replace_base_owners(self):
        import json
        import subprocess
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:

            def git(*args):
                return subprocess.check_output(
                    [
                        "git",
                        "-C",
                        directory,
                        "-c",
                        "user.name=fixture",
                        "-c",
                        "user.email=test@example.invalid",
                        "-c",
                        "commit.gpgsign=false",
                        "-c",
                        "core.hooksPath=/dev/null",
                        *args,
                    ],
                    text=True,
                ).strip()

            git("init", "-q", "-b", "main")
            path = Path(directory) / "members.json"
            path.write_text(json.dumps({"security": ["a"], "platform": ["b"]}))
            git("add", ".")
            git("commit", "-qm", "bootstrap")
            git("switch", "-qc", "outside-team")
            path.write_text(
                json.dumps(
                    {"security": ["guest", "accomplice"], "platform": ["accomplice"]}
                )
            )
            git("commit", "-qam", "change authority")
            head = git("rev-parse", "HEAD")
            base = json.loads(git("show", "main:members.json"))
            reviews = {
                p: (head, "APPROVED", "User") for p in ("guest", "accomplice", "a")
            }
            checks = {("validation", 1): (head, "success")}
            self.assertFalse(
                authorized(head, {"guest"}, reviews, base, checks, set(checks))
            )
            reviews["b"] = (head, "APPROVED", "User")
            self.assertTrue(
                authorized(head, {"guest"}, reviews, base, checks, set(checks))
            )
