def project(checks):
    rows=[]
    for c in checks:
        state="GREEN" if c["result"]=="PASS" else ("LOOK HERE" if c["result"]=="HOLD" else "OPEN")
        rows.append({"display_state":state,"source_finding_ids":c.get("finding_ids",[]),"policy_rule":c["id"],"why_this_projection":c["result"],"defeater":c["defeater"]})
    return rows
