# No Silent Landing Publication Gate V0.9.1

**STATUS: Experimental Research Preview**

**License: Apache-2.0**

No Silent Landing Publication Gate is a read-only pre-publication
correspondence gate. It binds a publication candidate to configured inventory,
tests, claims, provenance inputs and authority receipts, and includes synthetic
adversarial fixtures for known false-green failure modes.

```text
READY_FOR_HUMAN_GATE ≠ GO_PUBLIC
```

`READY_FOR_HUMAN_GATE` means only that the configured bounded checks reached
their human-review boundary. It is never publication approval.

## NOT CLAIMED

V0.9.1 does **not** claim:

- production readiness;
- security certification;
- legal or compliance certification;
- general validation;
- complete false-green coverage;
- novelty;
- universal semantic claim verification;
- human identity verification.

## KNOWN OPEN ATTACKS

1. Checker presence does not yet prove that the intended checker executed.
2. Free-form public prose is not yet mechanically bound to the typed predicate
   used as evidence.
3. Some ignored/cache surfaces such as `__pycache__` may escape current
   inventory coverage.
4. Current candidate identity does not bind every filesystem
   mode/executable-bit semantic.
5. Without stronger host isolation, equal before/after bytes do not prove that
   transient writes never occurred.
6. Policy mutation during execution needs stronger frozen-policy / terminal-
   policy correspondence.
7. Source mutation during execution needs terminal source re-binding.

These are known open attack vectors. They are not claimed to be fixed in
V0.9.1. This list is not claimed to be exhaustive.

If you find another false green, please report the smallest reproducible
witness.

## Research lineage

V0.9.1 is a bounded false-green repair of the frozen V0.9 candidate. The integrated candidate re-expresses selected bounded mechanisms and attack shapes from earlier donor lineages. It does not inherit the historical verification status of those donor products.

This candidate does not claim complete donor transplantation, inherited donor
validation, novelty, industry-first status, or complete framework integration.

## Bounded behavior

Configured tests run on an identity-bound disposable execution copy, not directly on the publication candidate. The receipt proves the execution-copy birth identity equals the candidate identity and separately records both after states.

The claim gate mechanically validates only supported structured predicates it knows how to recompute. It does not establish arbitrary semantic truth. Free prose is `NOT_ESTABLISHED_BY_GATE`.

It does not certify security, truth, legal compliance, provenance completeness,
human identity, or publication approval. The only runtime terminal states are
`READY_FOR_HUMAN_GATE` and `HOLD`.

## Running the bounded gate

Run from this directory:

```sh
PYTHONPATH=source python3 -m publication_gate.cli check \
  --source <SOURCE_ROOT> \
  --candidate <CANDIDATE_ROOT> \
  --policy policy.json \
  --out <RECEIPT_ROOT>
```
