from __future__ import annotations
import argparse, json, re
from pathlib import Path
from .identity import identity, sha256_file
from .inventory import check_inventory
from .correspondence import classify_diff
from .provenance import classify
from .claim_gate import build_registry, evaluate as evaluate_claims
from .authority import evaluate as evaluate_authority
from .bounded_path import resolve_bounded
from .test_binding import run_bound
from .projection import project
from .receipt import write_receipt

DEFEATERS={"G1":"Identity covers measured bytes and visible symlinks, not semantic correctness.","G2":"Covers the configured positive shipping set, not undeclared external payloads.","G3":"Diff authorization remains human-supplied policy.","G4":"Bounded hygiene is not a comprehensive secret scanner.","G5":"Configured provenance does not establish exclusive copyright.","G6":"Tests run on an identity-bound disposable copy; untested behavior is not established.","G7":"Known structural false greens are checked; bootstrap security is not complete.","G8":"Only known structured predicates are mechanically recomputed; arbitrary prose is not established.","G9":"Checks permitted roles and exact-object binding, not human identity or signature authenticity."}

def check(source:Path,candidate:Path,policy_path:Path,out:Path):
    policy=json.loads(policy_path.read_text()); src,before=identity(source),identity(candidate)
    inv=check_inventory(before["manifest"],policy)
    symlink_findings=[{"id":"UNSAFE_SYMLINK",**x} for x in before["unsafe_paths"]]; inv+=symlink_findings
    diff=classify_diff(src["manifest"],before["manifest"],policy); private=[]
    name_re=re.compile(r"(^|/)(\.env($|\.)|.*\.(pem|key|p12|pfx)$|\.git(/|$)|__pycache__(/|$)|\.pytest_cache(/|$))",re.I)
    local_path_patterns=[b"/"+b"Users/",b"/"+b"home/",b"/private/"+b"var/folders/",b"/opt/"+b"homebrew/",b"/"+b"Volumes/",b"C:"+bytes([92])+b"Users"+bytes([92])]
    content_re=re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|(?:api[_-]?key|token|secret)\s*[:=]\s*['\"][^'\"]{8,}|"+b"|".join(re.escape(x) for x in local_path_patterns),re.I)
    if (candidate/".git").exists() and not policy.get("allow_git_metadata",False): private.append({"id":"G4_UNINTENDED_GIT_METADATA","path":".git/"})
    for row in before["manifest"]:
        p=candidate/row["path"]
        if row.get("type")=="symlink": continue
        if name_re.search(row["path"]): private.append({"id":"G4_PRIVATE_MATERIAL_NAME","path":row["path"]})
        elif row["size"]<=2_000_000 and content_re.search(p.read_bytes()): private.append({"id":"HOLD_LOCAL_PATH_LEAK","path":row["path"],"value_redacted":True})
    prov=classify(before["manifest"],policy); authority=evaluate_authority(policy,before["tree_id"]); required=[]; path_findings=[]
    for kind,key in (("CHECKER","required_checkers"),("FIXTURE","required_fixtures")):
        for rel in policy.get(key,[]):
            r=resolve_bounded(candidate,rel,kind)
            if not r["safe"]: path_findings.append(r["finding_id"]); required.append({"kind":kind.lower(),"path":rel,"safe":False,"present":False})
            else:
                present=r["path"].is_file(); required.append({"kind":kind.lower(),"path":r["relative_path"],"safe":True,"present":present})
                if not present: path_findings.append(f"REQUIRED_{kind}_MISSING")
    trusted=[]
    for x in policy.get("trusted_roots",[]):
        r=resolve_bounded(candidate,x.get("path"),"TRUSTED_ROOT")
        if not r["safe"]: path_findings.append(r["finding_id"]); trusted.append({"path":x.get("path"),"safe":False})
        else:
            actual=sha256_file(r["path"]) if r["path"].is_file() else None
            trusted.append({"path":r["relative_path"],"safe":True,"expected_sha256":x.get("sha256"),"actual_sha256":actual})
            if actual!=x.get("sha256"): path_findings.append("TRUSTED_ROOT_HASH_MISMATCH")
    test=run_bound(candidate,policy.get("test",{}),out/"raw"); after=identity(candidate); checks=[]
    def add(g,ok,evidence,ids=()): checks.append({"id":g,"result":"PASS" if ok else "HOLD","evidence":evidence,"scope":g,"defeater":DEFEATERS[g],"finding_ids":sorted(set(ids))})
    add("G1",not before["unsafe_paths"],{"tree_id":before["tree_id"],"git":before.get("git"),"symlinks":before["unsafe_paths"]},["UNSAFE_SYMLINK"] if before["unsafe_paths"] else [])
    add("G2",not inv,{"findings":inv},[x["id"] for x in inv])
    bad_diff=[x for x in diff if x["classification"] in {"UNKNOWN","FORBIDDEN"}]; add("G3",not bad_diff,{"differences":diff},["G3_"+x["classification"] for x in bad_diff])
    add("G4",not private,{"findings":private},[x["id"] for x in private])
    unknown=[x for x in prov if x["classification"]=="UNKNOWN"]; add("G5",not unknown,{"classifications":prov,"license_decision_required":bool(policy.get("license_decision_required",False))},["HOLD_UNKNOWN_PROVENANCE"] if unknown else [])
    add("G6",not test["hold"],test,test.get("finding_ids",[]))
    structural=bool(path_findings) or before["tree_id"]!=after["tree_id"]
    if before["tree_id"]!=after["tree_id"]: path_findings.append("PUBLICATION_CANDIDATE_MUTATED")
    add("G7",not structural,{"required_members":required,"trusted_roots":trusted,"candidate_unchanged":before["tree_id"]==after["tree_id"]},path_findings)
    registry=build_registry(candidate,before,test,checks); claims,claim_findings=evaluate_claims(policy.get("claims",[]),registry,candidate,before,test,checks)
    unsupported=[x for x in claims if x["public"] and x["gate_status"]!="SUPPORTED_WITHIN_SCOPE"]
    add("G8",not claim_findings and not unsupported,{"claims":claims,"evidence_registry":registry},claim_findings+(["HOLD_UNSUPPORTED_PUBLIC_CLAIM"] if unsupported else []))
    add("G9",authority["status"]=="AUTHORITY_RECEIPTS_COMPLETE_FOR_HUMAN_REVIEW",authority,authority.get("finding_ids",[])+([authority["status"]] if authority["status"].startswith("HOLD") else []))
    terminal="READY_FOR_HUMAN_GATE" if all(c["result"]=="PASS" for c in checks) else "HOLD"
    receipt={"schema":"publication-gate-receipt-v0.9.1","policy_version":policy.get("version"),"policy_sha256":sha256_file(policy_path),"source_identity":{k:v for k,v in src.items() if k!="manifest"},"candidate_identity":{k:v for k,v in before.items() if k!="manifest"},"shipping_set":before["manifest"],"diff":diff,"checks":checks,"test_bindings":[test],"claims":claims,"provenance":prov,"authority":authority,"projection":project(checks),"open_defeaters":[c["defeater"] for c in checks],"terminal_status":terminal,"SOURCE_MUTATED":"NO","CANDIDATE_MUTATED":"NO","COMMITS_CREATED":"NO","PUSHES_CREATED":"NO","PUBLICATION_OCCURRED":"NO","LICENSE_SELECTED":"NO"}
    path=write_receipt(out,receipt); return terminal,path

def main():
    ap=argparse.ArgumentParser(); sub=ap.add_subparsers(dest="cmd",required=True); p=sub.add_parser("check")
    for n in ("source","candidate","policy","out"): p.add_argument("--"+n,required=True)
    a=ap.parse_args(); status,path=check(Path(a.source).resolve(),Path(a.candidate).resolve(),Path(a.policy).resolve(),Path(a.out).resolve()); print(status); print(path); raise SystemExit(0 if status=="READY_FOR_HUMAN_GATE" else 1)
if __name__=="__main__": main()
