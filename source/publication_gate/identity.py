from __future__ import annotations
import hashlib, os, subprocess
from pathlib import Path

IGNORED = {".git", "__pycache__", ".pytest_cache", ".mypy_cache"}

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def shipping_manifest(root: Path):
    rows, unsafe = [], []
    def walk(directory: Path):
        for entry in sorted(os.scandir(directory), key=lambda e: e.name):
            p = Path(entry.path); rel = p.relative_to(root).as_posix()
            if entry.is_symlink():
                raw = os.readlink(p); raw_bytes = raw.encode("utf-8", "surrogateescape")
                try: link_type = "directory" if entry.is_dir(follow_symlinks=True) else "file"
                except OSError: link_type = "unknown"
                safe_target = raw if not Path(raw).is_absolute() and ".." not in Path(raw).parts else None
                item = {"path": rel, "symlink_type": link_type}
                if safe_target is not None: item["target"] = safe_target
                unsafe.append(item)
                rows.append({"path": rel, "size": len(raw_bytes), "sha256": hashlib.sha256(b"SYMLINK\0" + raw_bytes).hexdigest(), "type": "symlink"})
            elif entry.is_dir(follow_symlinks=False):
                if entry.name not in IGNORED: walk(p)
            elif entry.is_file(follow_symlinks=False):
                rows.append({"path": rel, "size": p.stat().st_size, "sha256": sha256_file(p), "type": "file"})
    walk(root)
    return rows, unsafe

def tree_id(rows) -> str:
    h = hashlib.sha256()
    for row in rows:
        h.update(f"{row['sha256']}  {row['size']}  {row['path']}\n".encode())
    return h.hexdigest()

def identity(root: Path):
    rows, unsafe = shipping_manifest(root)
    result = {"path": "<BOUND_ROOT>", "tree_id": tree_id(rows), "manifest": rows, "unsafe_paths": unsafe}
    try:
        top = subprocess.run(["git", "-C", str(root), "rev-parse", "--show-toplevel"], capture_output=True, text=True, timeout=5)
        if top.returncode == 0 and Path(top.stdout.strip()).resolve() == root.resolve():
            def git(*args):
                p = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, timeout=5)
                return p.stdout.strip() if p.returncode == 0 else None
            result["git"] = {"head": git("rev-parse", "HEAD"), "tree": git("rev-parse", "HEAD^{tree}"), "worktree_status": git("status", "--porcelain=v1")}
    except (OSError, subprocess.TimeoutExpired):
        pass
    return result
