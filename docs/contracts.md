# v1 records

Use strict JSON for transport and safe, unambiguous YAML for authored policy. Additive authorization fields need a schema and coordinated reader upgrade. Unknown versions, duplicate keys, aliases, nonfinite numbers, unrecognized fields and unsupported records fail closed. Use ISO UTC whole seconds, full lower-case commit hashes and SHA-256 digests. The repository ID is a decimal string. Preserve source, overlay, rendered document digest and final change separately.

The request carries intent alone. The trusted executor derives a SHA-256 fingerprint of the canonical request and approved policy digest. Canonical bytes use Python sorted compact ASCII JSON, without nonfinite numbers. Each final review and check targets that fingerprint. Evidence is a normalized, authenticated snapshot supplied by a protected integration, including effective human memberships, scan content, signature verification and revocations. A raw CLI invocation can simulate these facts only. Null proof means unavailable. A verified absence is a denial. Exception approval covers the entire record, including findings, justification reference and bounded interval. Only authenticated current records may enter evaluation. Do not log the justification itself.

The result carries references, scheduled rechecks and actions on existing workloads separately. A hold or error stops advancement. A known violation takes precedence over a hold. Re-evaluate at deployment, expiry, revocation and on policy changes. A saved result is never a capability.

## Reader handoff

The release.snapshot module verifies the privately distributed policy pin, a signed observation and individual approval receipts. The reader chooses the target, human keys, directory snapshot, time, maximum observation age and current revocations outside the release record. Rotate reader and build keys independently. The observation includes the exact render, registered binding, authorized recipe and check results. Its digest must be the latest protected pin. Release reviews bind the final change and target. A designated risk owner signs the complete exception with its policy digest. The reader discards any prefilled provenance. A separate build verifier must populate it.

The approval directory and trust snapshot must themselves be protected, current and independently distributed to both verifiers. A receipt copied from an older policy cannot update that protected state. Read the current revocation set even during rollback. The fixture helper generates disposable keys for isolated testing only.
