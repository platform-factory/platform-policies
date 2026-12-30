# Platform policies

> **Not in use.** Platform Factory [archived this policy engine](https://github.com/platform-factory/platform-factory/blob/main/docs/production-controls.md) in December 2026. The current design does not run it, and the description below is from before that.

This offline reference answers whether a registered team can release an exact image and rendered configuration. The first consumer is the read-only platform-config fleet comparison. No repository push, signing credential or live access is needed.

Use Python 3.11 or newer. Run the commands from this directory.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: -r requirements.txt
.venv/bin/python -m pip check
.venv/bin/python -m unittest discover -s tests -v
```

## Who owns a decision

Security maintains enterprise policy, exception authority and the approved policy digest. Platform engineering maintains the evaluator, schemas and verification jobs. The registered domain team owns its service and its releases. Enterprise identity administrators own membership, MFA, recovery and evidence of coverage. Contributing code grants no operating permission.

Every managed release needs trusted central build and platform recipe evidence, an independent signature check, current inventory and scan, authorized scope and passing checks. Production needs independent peer approval. Policy selects additional authority, risk triggers, thresholds, response and deadlines. Exceptions are scoped, justified, approved and temporary. They cannot waive provenance or prevent fixes. Keep enterprise overrides, directory mappings, operational approvers and private evidence outside this repository.

Read [contribution rules](CONTRIBUTING.md), [bootstrap and rotation](docs/custody.md) and [security](SECURITY.md). The [policy boundary](docs/decisions.md) maps the enterprise decisions to their owners. External governance and enterprise continuity planning remain outside this package.

## Replay Orders

```sh
.venv/bin/python -m evaluator --policy policies/v1/example.yaml --pin "$(cat fixtures/orders/policy.pin)" --request fixtures/orders/request.json --evidence fixtures/orders/evidence.json --at 2026-12-13T13:59:59Z
.venv/bin/python -m release.package dist
```

The CLI returns 0 for allow, 2 for hold, 3 for deny and 4 for an evaluation error. Read the [contracts](docs/contracts.md) and [package checklist](release/README.md). Production in these examples is synthetic.
