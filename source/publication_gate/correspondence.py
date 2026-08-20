import fnmatch

def classify_diff(source_manifest, candidate_manifest, policy):
    src, dst = {r["path"]:r for r in source_manifest}, {r["path"]:r for r in candidate_manifest}
    permitted = policy.get("permitted_mutation_surfaces", [])
    generated = policy.get("generated_expected_surfaces", [])
    forbidden = policy.get("forbidden_mutation_surfaces", [])
    rows = []
    for path in sorted(set(src) | set(dst)):
        if path in src and path in dst and src[path]["sha256"] == dst[path]["sha256"]: continue
        change = "MODIFIED" if path in src and path in dst else ("ADDED" if path in dst else "REMOVED")
        if any(fnmatch.fnmatch(path, p) for p in forbidden): cls = "FORBIDDEN"
        elif any(fnmatch.fnmatch(path, p) for p in generated): cls = "GENERATED_EXPECTED"
        elif any(fnmatch.fnmatch(path, p) for p in permitted): cls = "AUTHORIZED"
        else: cls = "UNKNOWN"
        rows.append({"path":path, "change":change, "classification":cls})
    return rows
