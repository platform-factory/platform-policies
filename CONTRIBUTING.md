# Proposing a change

An organization member may read, branch and propose a change to a normal repository. Restricted repositories require an explicit invitation even to read. Use synthetic fixtures. Run the offline suite. Include a refusal test for any new authorization and state how to roll back. Never attach credentials, actual group rosters or exception narratives.

Both security and platform reviewers must approve the final head using the existing ownership map. This includes changes to the map, tests, workflow, release tooling, examples and docs. One person cannot fill both seats. Dismiss stale approvals. A privileged verifier reads final reviews, check origin and current memberships independently. Proposed code only runs on disposable unprivileged workers.
