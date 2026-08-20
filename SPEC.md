# Specification

Inputs are `SOURCE`, `CANDIDATE_TO_PUBLISH`, and a versioned `POLICY`. G1–G9 bind identity, inventory, diff authorization, cleanroom hygiene, provenance, disposable-copy tests, tester structure, typed claims, and permitted structural authority. Every required check must pass for `READY_FOR_HUMAN_GATE`; any failure is `HOLD`.

The deterministic tree identifier hashes sorted records of SHA-256, byte size, and POSIX relative path. Directory and file symlinks are explicitly inventoried, bound by their link bytes, never followed, and held as unsafe. Git metadata is supplementary and excluded from shipping identity; unintended Git material is a hygiene hold.

Policy path patterns use Python `fnmatch`. Differences not explicitly permitted or generated-expected are `UNKNOWN` and hold. Every policy-controlled candidate-relative object path uses one confined resolver. Test commands are JSON arrays executed without a shell in a disposable copy. Receipts bind copy birth, execution after-state, publication-candidate after-state, exit status, stream hashes, and required result membership.
