def evaluate(policy, candidate_tree):
    rows=[]; findings=[]
    permitted=set(policy.get("permitted_authority_roles",[]))
    for r in policy.get("authority_receipts",[]):
        bound=r.get("candidate_tree_id")==candidate_tree
        role=r.get("role")
        self_ratifying=isinstance(role,str) and ("SELF" in role.upper() or "RATIFICATION" in role.upper())
        role_permitted=role in permitted and not self_ratifying
        if self_ratifying: findings.append("AUTHORITY_SELF_RATIFICATION")
        elif not role_permitted: findings.append("AUTHORITY_ROLE_NOT_PERMITTED")
        if not bound: findings.append("AUTHORITY_CANDIDATE_BINDING_MISMATCH")
        rows.append({"receipt_id":r.get("id","unnamed"),"role":role,"role_permitted":role_permitted,"candidate_bound":bound,"declared_complete":bool(r.get("complete")),"complete":bool(r.get("complete")) and bound and role_permitted})
    joint=any(x.get("provenance")=="JOINT_SOURCE" for x in policy.get("shipping_set",[]))
    complete=bool(rows) and all(r["complete"] for r in rows)
    if joint: complete=complete and any(r.get("role")=="JOINT_PUBLICATION_AUTHORITY" and r["complete"] for r in rows)
    status="AUTHORITY_RECEIPTS_COMPLETE_FOR_HUMAN_REVIEW" if complete else ("HOLD_SELF_RATIFICATION" if "AUTHORITY_SELF_RATIFICATION" in findings else ("HOLD_AUTHORITY_ROLE_NOT_PERMITTED" if "AUTHORITY_ROLE_NOT_PERMITTED" in findings else "HOLD_AUTHORITY_INCOMPLETE"))
    return {"permitted_roles":sorted(permitted),"receipts":rows,"joint_source_present":joint,"finding_ids":sorted(set(findings)),"status":status}
