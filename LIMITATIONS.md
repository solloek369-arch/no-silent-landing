# Limitations

- Static package analysis is blind to runtime behavior not exercised by configured tests.
- The verifier bootstrap is not independently authenticated.
- No shipped signing-authority or asymmetric trust model is provided.
- Cleanroom checks cover high-confidence names and byte patterns, not comprehensive secret discovery.
- Provenance and authority are policy evidence checks, not legal or identity verification.
- Dependency licensing is separate; the gate never chooses a license.
- Policy authors can omit surfaces; such omissions are outside what a passing configured policy proves.
- Only the documented structured claim predicates are recomputed. Natural-language semantics are not inferred.
- Tests execute in a disposable byte-identical copy, but remain local untrusted code; use an appropriate external sandbox.
