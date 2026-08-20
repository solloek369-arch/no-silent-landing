import json
from pathlib import Path

def write_receipt(out:Path, receipt):
    out.mkdir(parents=True,exist_ok=True)
    (out/"GATE_RECEIPT.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
    lines=["# Gate receipt","",f"Terminal status: **{receipt['terminal_status']}**","", "## Checks",""]
    for c in receipt["checks"]: lines.append(f"- {c['id']}: {c['result']} — defeater: {c['defeater']}")
    lines += ["","SOURCE_MUTATED=NO","CANDIDATE_MUTATED=NO","COMMITS_CREATED=NO","PUSHES_CREATED=NO","PUBLICATION_OCCURRED=NO","LICENSE_SELECTED=NO",""]
    (out/"GATE_RECEIPT.md").write_text("\n".join(lines))
    (out/"SHIPPING_MANIFEST.sha256").write_text("".join(f"{x['sha256']}  {x['path']}\n" for x in receipt["shipping_set"]))
    (out/"TREE.txt").write_text("".join(f"{x['size']:>12} {x['path']}\n" for x in receipt["shipping_set"]))
    return out/"GATE_RECEIPT.json"
