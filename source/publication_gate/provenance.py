ALLOWED = {"PROJECT_SOURCE","THIRD_PARTY_LICENSED","JOINT_SOURCE","GENERATED","UNKNOWN"}

def classify(manifest, policy):
    declared = {x["path"]:x.get("provenance","UNKNOWN") for x in policy.get("shipping_set",[])}
    rows=[]
    for f in manifest:
        value=declared.get(f["path"],"UNKNOWN")
        if value not in ALLOWED: value="UNKNOWN"
        rows.append({"path":f["path"],"classification":value})
    return rows
