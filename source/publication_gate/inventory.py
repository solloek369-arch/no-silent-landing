from pathlib import PurePosixPath

def check_inventory(manifest, policy):
    actual = {r["path"]: r for r in manifest}
    declared_rows = policy.get("shipping_set", [])
    declared = {r["path"]: r for r in declared_rows}
    duplicate = sorted({r["path"] for r in declared_rows if sum(x["path"] == r["path"] for x in declared_rows) > 1})
    findings = []
    for p in sorted(actual.keys() - declared.keys()): findings.append({"id":"G2_EXTRA_FILE", "path":p})
    for p in sorted(declared.keys() - actual.keys()): findings.append({"id":"G2_MISSING_REGISTERED_FILE", "path":p})
    for p in sorted(actual.keys() & declared.keys()):
        expected = declared[p].get("sha256")
        if expected and expected != actual[p]["sha256"]: findings.append({"id":"G2_MODIFIED_REGISTERED_FILE", "path":p})
    for p in duplicate: findings.append({"id":"G2_DUPLICATE_MEMBER", "path":p})
    for p in actual:
        q = PurePosixPath(p)
        if q.is_absolute() or ".." in q.parts: findings.append({"id":"G2_UNSAFE_PATH", "path":p})
    return findings
