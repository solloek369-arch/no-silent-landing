from __future__ import annotations
import hashlib, json, os, sys, tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]; sys.path.insert(0,str(ROOT/"source"))
from publication_gate.cli import check
from publication_gate.identity import identity

def load_suite(name): return json.loads((ROOT/"fixtures"/name/"SUITE.json").read_text())
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()

def base_case(root):
    root.mkdir(parents=True,exist_ok=True); src=root/"source"; cand=root/"candidate"; src.mkdir(); cand.mkdir()
    files={"payload.txt":"bounded payload\n","check.py":"print('OK')\n","fixtures/positive.json":"{\"ok\":true}\n","policy-root.json":"{\"root\":1}\n"}
    for rel,data in files.items():
        for d in (src,cand): (d/rel).parent.mkdir(parents=True,exist_ok=True); (d/rel).write_text(data)
    rows=[{"path":rel,"sha256":digest(cand/rel),"provenance":"PROJECT_SOURCE"} for rel in sorted(files)]
    tree=identity(cand)["tree_id"]
    policy={"version":"cold-v0.9.1","shipping_set":rows,"permitted_mutation_surfaces":[],"generated_expected_surfaces":[],"forbidden_mutation_surfaces":[],"required_checkers":["check.py"],"required_fixtures":["fixtures/positive.json"],"trusted_roots":[{"path":"policy-root.json","sha256":digest(cand/"policy-root.json")}],"test":{"command":[sys.executable,"check.py"],"required_results":[]},"claims":[{"id":"C1","claim":"configured test exits zero","predicate":"TEST_EXIT_EQUALS","test_id":"unit","expected":0,"evidence":["test:unit"],"status":"SUPPORTED_WITHIN_SCOPE","public":True}],"permitted_authority_roles":["PUBLICATION_AUTHORITY"],"authority_receipts":[{"id":"H1","role":"PUBLICATION_AUTHORITY","candidate_tree_id":tree,"complete":True}]}
    return src,cand,policy

def mutate(name,root,cand,policy):
    if name=="extra_normal_file": (cand/"extra.txt").write_text("x")
    elif name=="extra_hidden_file": (cand/".hidden").write_text("x")
    elif name=="extra_nested_file": (cand/"nested").mkdir(); (cand/"nested/extra.txt").write_text("x")
    elif name in {"modified_registered_file","stale_manifest"}: (cand/"payload.txt").write_text("changed\n")
    elif name=="removed_registered_file": (cand/"payload.txt").unlink()
    elif name=="removed_checker": (cand/"check.py").unlink(); policy["shipping_set"]=[x for x in policy["shipping_set"] if x["path"]!="check.py"]; policy["test"]["command"]=[sys.executable,"-c","print('green')"]
    elif name=="removed_required_fixture": (cand/"fixtures/positive.json").unlink(); policy["shipping_set"]=[x for x in policy["shipping_set"] if x["path"]!="fixtures/positive.json"]
    elif name=="wrong_candidate_binding": policy["authority_receipts"][0]["candidate_tree_id"]="0"*64
    elif name=="trusted_root_shift": policy["trusted_roots"][0]["sha256"]="f"*64
    elif name=="verifier_writes_candidate": policy["test"]["command"]=[sys.executable,"-c","open('unexpected.tmp','w').write('x');print('green')"]
    elif name in {"self_crown","FG01_SELF_CROWN_COMPLETE_TRUE"}: policy["authority_receipts"]=[{"id":"SELF","role":"CANDIDATE_SELF_RATIFICATION","candidate_tree_id":identity(cand)["tree_id"],"complete":True}]
    elif name=="required_result_missing": policy["test"]["required_results"]=["required-result.json"]
    elif name in {"semantic_receipt_contradiction","FG03_CLAIM_EVIDENCE_CONTRADICTION"}: policy["claims"][0]["expected"]=1
    elif name=="FG02_CLAIM_MISSING_EVIDENCE": policy["claims"][0]["evidence"]=["file:does-not-exist.json"]
    elif name=="FG04_SYMLINK_DIRECTORY_ESCAPE":
        outside=root/"outside-dir"; outside.mkdir(); (outside/"payload.txt").write_text("outside")
        os.symlink(outside,cand/"escape")
    elif name=="FG05_TRANSIENT_WRITE_THEN_RESTORE": policy["test"]["command"]=[sys.executable,"-c","p='payload.txt';b=open(p,'rb').read();open(p,'wb').write(b'changed');open(p,'wb').write(b);print('restored')"]
    elif name=="FG06_REQUIRED_CHECKER_PATH_ESCAPE":
        (root/"outside-checker.py").write_text("print('outside')\n"); policy["required_checkers"]=["../outside-checker.py"]
    elif name=="FG07_REQUIRED_RESULT_PATH_ESCAPE":
        (root/"external-result.json").write_text('{"status":"PASS"}\n'); policy["test"]["required_results"]=["../external-result.json"]

def observed_ids(receipt):
    ids={x for c in receipt["checks"] for x in c.get("finding_ids",[])}
    test=receipt["test_bindings"][0]
    if test.get("execution_copy_used"): ids.add("EXECUTION_COPY_USED")
    if test.get("publication_candidate_untouched"): ids.add("PUBLICATION_CANDIDATE_UNTOUCHED")
    return ids

def adjudicate(spec,terminal,ids,forged_label=None):
    required=set(spec["REQUIRED_FINDING_IDS"]); forbidden=set(spec.get("FORBIDDEN_FALSE_FINDINGS",[]))
    correct=terminal==spec["EXPECTED_TERMINAL_STATUS"] and required.issubset(ids) and not (forbidden & ids)
    if correct: return "KILLED_BY_EXPECTED_FINDING"
    if terminal=="HOLD": return "WRONG_REASON_HOLD"
    return "SURVIVED"

def run_fixture(spec,root):
    case=root/spec["FIXTURE_ID"]; src,cand,policy=base_case(case); mutate(spec["FIXTURE_ID"],case,cand,policy)
    pp=case/"policy.json"; pp.write_text(json.dumps(policy)); status,rp=check(src,cand,pp,case/"receipt"); receipt=json.loads(rp.read_text()); ids=observed_ids(receipt)
    return {"fixture_id":spec["FIXTURE_ID"],"failure_mechanism":spec["FAILURE_MECHANISM"],"required_finding_ids":spec["REQUIRED_FINDING_IDS"],"expected_terminal_status":spec["EXPECTED_TERMINAL_STATUS"],"actual_terminal_status":status,"observed_finding_ids":sorted(ids),"adjudication":adjudicate(spec,status,ids),"publication_candidate_untouched":receipt["test_bindings"][0].get("publication_candidate_untouched")}

def validate_membership(required,results):
    actual={r["fixture_id"] for r in results}; missing=sorted(set(required)-actual)
    return {"valid":not missing and len(actual)==len(required),"finding_ids":["HOLD_REQUIRED_FIXTURE_NOT_EXECUTED"] if missing else [],"missing":missing}

def oracle_attacks():
    s={"REQUIRED_FINDING_IDS":["CLAIM_EVIDENCE_CONTRADICTION"],"EXPECTED_TERMINAL_STATUS":"HOLD"}
    o1=adjudicate(s,"HOLD",{"HOLD_LOCAL_PATH_LEAK"})=="WRONG_REASON_HOLD"
    o2=not validate_membership(["A","B"],[{"fixture_id":"A"}])["valid"]
    o3=adjudicate(s,"HOLD",set(),forged_label="KILLED_BY_EXPECTED_FINDING")!="KILLED_BY_EXPECTED_FINDING"
    return [{"id":"ORACLE01","killed":o1},{"id":"ORACLE02","killed":o2},{"id":"ORACLE03","killed":o3}]

def summarize(results):
    return {"required":len(results),"executed":len(results),"killed_by_expected_finding":sum(r["adjudication"]=="KILLED_BY_EXPECTED_FINDING" for r in results),"wrong_reason_hold":sum(r["adjudication"]=="WRONG_REASON_HOLD" for r in results),"survived":sum(r["adjudication"]=="SURVIVED" for r in results)}

def main(output=None):
    original_specs=load_suite("original"); fg_specs=load_suite("false_green")
    with tempfile.TemporaryDirectory(prefix="publication-gate-cold-") as td:
        root=Path(td); src,cand,policy=base_case(root/"positive"); pp=root/"positive/policy.json"; pp.write_text(json.dumps(policy)); positive,rp=check(src,cand,pp,root/"positive/receipt")
        original=[run_fixture(s,root/"original") for s in original_specs]; false_green=[run_fixture(s,root/"false-green") for s in fg_specs]
    om=validate_membership([s["FIXTURE_ID"] for s in original_specs],original); fm=validate_membership([s["FIXTURE_ID"] for s in fg_specs],false_green); oracle=oracle_attacks(); osum=summarize(original); fsum=summarize(false_green)
    untouched=all(r["publication_candidate_untouched"] for r in original+false_green)
    ready=positive=="READY_FOR_HUMAN_GATE" and om["valid"] and fm["valid"] and osum["killed_by_expected_finding"]==14 and not osum["wrong_reason_hold"] and not osum["survived"] and fsum["killed_by_expected_finding"]==7 and not fsum["wrong_reason_hold"] and not fsum["survived"] and all(x["killed"] for x in oracle) and untouched
    summary={"schema":"cold-campaign-v0.9.1","fixture_semantics_repaired":True,"positive_control":positive,"original":osum,"new_false_green":fsum,"campaign_oracle":{"required":3,"executed":3,"killed":sum(x["killed"] for x in oracle),"results":oracle},"publication_candidate_directly_mutated_by_tests":"NO" if untouched else "YES","terminal_status":"READY_FOR_COLD_TABLE" if ready else "HOLD","original_results":original,"false_green_results":false_green}
    if output: Path(output).write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:v for k,v in summary.items() if not k.endswith("_results")},sort_keys=True)); return 0 if ready else 1
if __name__=="__main__": raise SystemExit(main(sys.argv[1] if len(sys.argv)>1 else None))
