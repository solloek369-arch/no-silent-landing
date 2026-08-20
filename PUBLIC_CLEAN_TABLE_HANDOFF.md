# Public-clean table handoff

This handoff asks exactly four questions. It is a preparation receipt, not a
publication act. The detached archive digest is printed by the final assembly
step because an archive cannot contain its own digest without changing it.

## Q1 — IDENTITY

Is the functional core byte-identical to frozen V0.9.1?

`YES`

## Q2 — PRIVACY

Does the complete public payload contain zero unwanted local/private
references, supported by raw zero-match scan evidence?

`YES`

## Q3 — HONESTY

Does README prominently contain `Experimental Research Preview`, `NOT
CLAIMED`, all seven known open attacks, and
`READY_FOR_HUMAN_GATE ≠ GO_PUBLIC`?

`YES`

## Q4 — INTEGRITY

Do existing packaging/integrity checks pass and does the final manifest
correspond exactly to the shipped bytes?

`YES`

### Deterministic manifest rule

`TREE.txt` is the C-locale sorted relative path list of every regular shipped
file, including `TREE.txt` and `MANIFEST.sha256`. `MANIFEST.sha256` contains a
SHA-256 line for every path in `TREE.txt` except `MANIFEST.sha256` itself,
using two spaces between digest and relative path. Symlinks are forbidden.

```text
PUBLIC_CANDIDATE_PATH=<PUBLIC_CANDIDATE_ROOT>
PUBLIC_ZIP_PATH=<DETACHED_PUBLIC_ZIP>
PUBLIC_ZIP_SHA256=<DETACHED_AFTER_BUILD>

FROZEN_V0_9_1_IDENTITY=PASS
FUNCTIONAL_CORE_BYTE_IDENTICAL=YES

LICENSE_FILE=Apache-2.0
NOTICE_PRESENT=YES

PUBLIC_CLEAN_GREP_MATCHES=0

KNOWN_OPEN_ATTACKS_IN_README=7
NOT_CLAIMED_BOUNDARY_PRESENT=YES
RESEARCH_PREVIEW_LABEL_PRESENT=YES
READY_FOR_HUMAN_GATE_NOT_GO_PUBLIC_PRESENT=YES

PACKAGING_INTEGRITY=PASS
MANIFEST_MISMATCHES=0
UNMANIFESTED_PAYLOADS=0
PATH_TRAVERSAL=0
DUPLICATE_ENTRIES=0
CASE_COLLISIONS=0
SYMLINKS=0

FUNCTIONAL_CODE_CHANGED=NO
NEW_TESTS_ADDED=NO
KNOWN_ATTACKS_REPAIRED=NO

COMMITS_CREATED=NO
PUSHES_CREATED=NO
GITHUB_MUTATED=NO
PUBLICATION_OCCURRED=NO

TERMINAL_STATUS=READY_FOR_LOEK_GO_PUBLIC
```
