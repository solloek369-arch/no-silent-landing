from __future__ import annotations
from pathlib import Path, PurePosixPath

def resolve_bounded(root: Path, candidate_relative, kind: str):
    """Resolve one policy path without following a symlink outside the bound root."""
    finding = f"{kind.upper()}_PATH_OUTSIDE_BOUND_ROOT"
    if not isinstance(candidate_relative, str) or not candidate_relative:
        return {"safe": False, "relative_path": str(candidate_relative), "finding_id": finding, "reason": "EMPTY_OR_NON_STRING"}
    pure = PurePosixPath(candidate_relative.replace("\\", "/"))
    if pure.is_absolute() or ".." in pure.parts or candidate_relative.startswith(("/", "\\")):
        return {"safe": False, "relative_path": candidate_relative, "finding_id": finding, "reason": "ABSOLUTE_OR_TRAVERSAL"}
    root_real = root.resolve()
    current = root_real
    for part in pure.parts:
        current = current / part
        if current.is_symlink():
            return {"safe": False, "relative_path": candidate_relative, "finding_id": finding, "reason": "SYMLINK_COMPONENT"}
    try:
        current.resolve(strict=False).relative_to(root_real)
    except ValueError:
        return {"safe": False, "relative_path": candidate_relative, "finding_id": finding, "reason": "RESOLVES_OUTSIDE_ROOT"}
    return {"safe": True, "relative_path": pure.as_posix(), "path": current, "finding_id": None, "reason": "SAFE_WITHIN_BOUND_ROOT"}
