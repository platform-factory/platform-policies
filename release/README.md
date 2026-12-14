# Test package and reader

Run the full suite first. Then run `python3 -B -m release.package dist`. The two synthetic policy revisions use the same compatible evaluator. The command generates a disposable in-memory Ed25519 key, repeats the 28-case engine regression matrix and writes public material only. Rebuilding with the same inputs and test key is deterministic. A new invocation rotates the disposable key. The regression receipt covers the engine and case policies. It does not approve any enterprise policy.

Only the protected consumer supplies the pin and public key. The demo stores these alongside the packages for inspection only. The reader matches all evaluator and schema bytes against the installed version and never executes package code. Never import trust from a proposal. Test trust is explicitly refused in operational mode. See [custody and release checklist](../docs/custody.md) before considering an operational signer.
