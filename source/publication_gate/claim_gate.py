from __future__ import annotations
from .bounded_path import resolve_bounded

ALLOWED_STATUS={"SUPPORTED_WITHIN_SCOPE","PARTIAL","NOT_ESTABLISHED"}
PREDICATES={"TEST_EXIT_EQUALS","CHECK_RESULT_EQUALS","FILE_PRESENT","FILE_ABSENT","TREE_ID_EQUALS","FINDING_PRESENT","FINDING_ABSENT"}
PERMITTED_EVIDENCE_TYPES={"TEST_RESULT","CHECK_RESULT","CANDIDATE_FILE","CANDIDATE_TREE","FINDING_SET"}

def build_registry(candidate, candidate_identity, test, checks):
    registry={"test:unit":{"type":"TEST_RESULT","belongs_to_current_object":test.get("candidate_tree_id")==candidate_identity["tree_id"],"result":"PASS" if not test.get("hold") else "HOLD","exit_status":test.get("exit_status")},"tree:candidate":{"type":"CANDIDATE_TREE","belongs_to_current_object":True,"result":"PASS","tree_id":candidate_identity["tree_id"]},"findings:current":{"type":"FINDING_SET","belongs_to_current_object":True,"result":"PASS","finding_ids":sorted({x for c in checks for x in c.get("finding_ids",[])})}}
    for c in checks: registry[f"check:{c['id']}"]={"type":"CHECK_RESULT","belongs_to_current_object":True,"result":c["result"]}
    for row in candidate_identity["manifest"]: registry[f"file:{row['path']}"]={"type":"CANDIDATE_FILE","belongs_to_current_object":True,"result":"PASS","present":True,"sha256":row["sha256"]}
    return registry

def evaluate(claims, registry, candidate, candidate_identity, test, checks):
    rows=[]; global_findings=[]; all_findings={x for c in checks for x in c.get("finding_ids",[])}
    for i,c in enumerate(claims):
        cid=c.get("id",f"claim-{i+1}"); declared=c.get("status","NOT_ESTABLISHED")
        status=declared if declared in ALLOWED_STATUS else "NOT_ESTABLISHED"; findings=[]
        refs=c.get("evidence",[])
        if status=="SUPPORTED_WITHIN_SCOPE":
            if not refs: findings.append("CLAIM_EVIDENCE_MISSING")
            for ref in refs:
                ev=registry.get(ref)
                if not ev or ev.get("type") not in PERMITTED_EVIDENCE_TYPES or not ev.get("belongs_to_current_object"):
                    findings.append("CLAIM_EVIDENCE_MISSING")
                elif ev.get("result") in {"HOLD","FAIL"}: findings.append("CLAIM_EVIDENCE_CONTRADICTION")
            pred=c.get("predicate")
            if pred not in PREDICATES:
                findings.append("CLAIM_NOT_ESTABLISHED_BY_GATE"); status="NOT_ESTABLISHED_BY_GATE"
            else:
                actual=False
                if pred=="TEST_EXIT_EQUALS": actual=test.get("exit_status")==c.get("expected") and c.get("test_id","unit")=="unit"
                elif pred=="CHECK_RESULT_EQUALS": actual=registry.get(f"check:{c.get('check_id')}",{}).get("result")==c.get("expected")
                elif pred in {"FILE_PRESENT","FILE_ABSENT"}:
                    r=resolve_bounded(candidate,c.get("path"),"CLAIM"); present=r["safe"] and f"file:{r.get('relative_path')}" in registry
                    actual=present if pred=="FILE_PRESENT" else not present
                elif pred=="TREE_ID_EQUALS": actual=candidate_identity["tree_id"]==c.get("expected")
                elif pred=="FINDING_PRESENT": actual=c.get("finding_id") in all_findings
                elif pred=="FINDING_ABSENT": actual=c.get("finding_id") not in all_findings
                if not actual: findings.append("CLAIM_EVIDENCE_CONTRADICTION")
        global_findings.extend(findings)
        rows.append({"id":cid,"claim":c.get("claim",""),"predicate":c.get("predicate"),"evidence":refs,"declared_status":declared,"gate_status":status,"public":bool(c.get("public",True)),"finding_ids":sorted(set(findings))})
    return rows,sorted(set(global_findings))
