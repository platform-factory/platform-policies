# Policy boundary

See ADR-0027 in the companion guide. These controls are a local candidate. Enterprise ratification and operator custody remain open.

| Decisions | Authority and test input |
|---|---|
| D1–D5 | The registered team proposes an exact release. The independent consumer selects the policy. Security and platform reviewers protect the package. [Illustrative release rules](../policies/v1/example.yaml) |
| D6–D11 | Enterprise directory owners manage membership, access reviews and MFA. The platform broker limits operations to approved actions, targets and time windows. [Synthetic operating limits](../operations/example.json) |
| D12–D17 | Security controls audit custody. The domain owns delivery and operational response. [Example notification routes](../examples/security/routes.json) and [retention inputs](../examples/security/retention.tfvars.json) |
| D18–D23 | Central recipes, trusted builders and signature verification remain mandatory. Available fixes stay active regardless of exceptions. [Decision tests](../fixtures/orders/expected.json) |
| D24 | The enterprise owns continuity and disaster planning. The original recovery finding remains open. |

The v1 signed release bundle covers the evaluator, release rules and schemas. Operational limits, retention and routes are examples for separately protected consumers. Do not assume a release signature authenticates those files. Evaluate and approve those configurations independently. No real directory, sign-in, receiver or key is included.
