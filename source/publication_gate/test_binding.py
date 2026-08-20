import hashlib, shutil, subprocess, tempfile
from pathlib import Path
from .identity import identity
from .bounded_path import resolve_bounded

def run_bound(candidate: Path, cfg, raw_dir: Path):
    before=identity(candidate); findings=[]
    command=cfg.get("command")
    if not isinstance(command,list) or not command:
        return {"configured":False,"candidate_tree_id":before["tree_id"],"exit_status":None,"command":command,"required_results":[],"finding_ids":["TEST_COMMAND_MISSING"],"hold":True,"execution_copy_used":False,"publication_candidate_untouched":True}
    raw_dir.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="publication-gate-execution-") as td:
        execution=Path(td)/"candidate"; shutil.copytree(candidate,execution,symlinks=True)
        birth=identity(execution)
        if birth["tree_id"]!=before["tree_id"]: findings.append("EXECUTION_COPY_BIRTH_ID_MISMATCH")
        try:
            p=subprocess.run(command,cwd=execution,capture_output=True,timeout=int(cfg.get("timeout_seconds",120)))
            stdout,stderr=p.stdout,p.stderr; code=p.returncode
        except (OSError,subprocess.TimeoutExpired) as e:
            stdout=b""; stderr=str(e).encode(); code=125
        after_exec=identity(execution); req=[]
        for rel in cfg.get("required_results",[]):
            resolved=resolve_bounded(execution,rel,"RESULT")
            if not resolved["safe"]:
                findings.append(resolved["finding_id"]); req.append({"path":rel,"safe":False,"present":False}); continue
            q=resolved["path"]; present=q.is_file()
            if not present: findings.append("REQUIRED_RESULT_MISSING")
            req.append({"path":rel,"safe":True,"present":present,"sha256":hashlib.sha256(q.read_bytes()).hexdigest() if present else None})
        allowed={r["path"] for r in req if r.get("present")}
        born={r["path"]:r["sha256"] for r in birth["manifest"]}; ended={r["path"]:r["sha256"] for r in after_exec["manifest"]}
        unexpected=sorted(p for p in set(born)|set(ended) if born.get(p)!=ended.get(p) and p not in allowed)
        if unexpected: findings.append("EXECUTION_COPY_CHANGED")
    (raw_dir/"test.stdout").write_bytes(stdout); (raw_dir/"test.stderr").write_bytes(stderr)
    after_candidate=identity(candidate); untouched=before["tree_id"]==after_candidate["tree_id"]
    if not untouched: findings.append("PUBLICATION_CANDIDATE_MUTATED")
    if code!=0: findings.append("TEST_EXIT_NONZERO")
    hold=bool(findings)
    return {"configured":True,"tested_object":"BYTE_IDENTICAL_EXECUTION_COPY_OF_CANDIDATE","execution_copy_used":True,"execution_copy_birth_id":birth["tree_id"],"candidate_tree_id":before["tree_id"],"execution_copy_after_id":after_exec["tree_id"],"publication_candidate_after_id":after_candidate["tree_id"],"publication_candidate_untouched":untouched,"exit_status":code,"command":command,"stdout_sha256":hashlib.sha256(stdout).hexdigest(),"stderr_sha256":hashlib.sha256(stderr).hexdigest(),"required_results":req,"unexpected_execution_changes":unexpected,"finding_ids":sorted(set(findings)),"hold":hold}
