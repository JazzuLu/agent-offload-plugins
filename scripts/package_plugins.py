#!/usr/bin/env python3
"""Build deterministic .tar.gz archives, SHA256SUMS, and tree_sha256 pins for every official plugin."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGINS_DIR = REPO_ROOT / "plugins"
DIST_DIR = REPO_ROOT / "dist"
FIXED_MTIME = 1704067200  # 2024-01-01T00:00:00Z for reproducible tarballs


def _compute_tree_sha256(plugin_dir: pathlib.Path) -> str:
    """Matches agent-offload plugin_registry.compute_tree_sha256 byte-for-byte."""
    root = plugin_dir.resolve()
    files: list[tuple[str, pathlib.Path, int]] = []

    def _walk(cur_dir: pathlib.Path, rel_prefix: str) -> None:
        with os.scandir(cur_dir) as it:
            entries = sorted(it, key=lambda e: e.name)
        for entry in entries:
            if entry.name in (".git", "__pycache__", ".DS_Store"):
                continue
            full_path = cur_dir / entry.name
            st = os.lstat(full_path)
            if full_path.is_symlink():
                raise ValueError(f"Refusing symlink inside plugin tree: {full_path}")
            rel_posix = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
            if full_path.is_dir():
                _walk(full_path, rel_posix)
            elif full_path.is_file():
                files.append((rel_posix, full_path, st.st_size))

    _walk(root, "")
    files.sort(key=lambda item: item[0])
    hasher = hashlib.sha256()
    for rel_posix, full_path, size in files:
        hasher.update(f"F\0{rel_posix}\0{size}\0".encode("utf-8"))
        hasher.update(full_path.read_bytes())
    return hasher.hexdigest()


def _git_head_sha() -> str | None:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        return out if len(out) == 40 else None
    except Exception:
        return None


def _pack_plugin(plugin_dir: pathlib.Path, out_dir: pathlib.Path) -> dict[str, object]:
    manifest = json.loads((plugin_dir / "ao-plugin.json").read_text(encoding="utf-8"))
    pid = str(manifest["id"])
    version = str(manifest["version"])
    slug = plugin_dir.name
    tree_sha = _compute_tree_sha256(plugin_dir)

    archive_name = f"ao-plugin-{slug}-{version}.tar.gz"
    archive_path = out_dir / archive_name

    files: list[pathlib.Path] = []
    for dirpath, dirnames, filenames in os.walk(plugin_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in ("__pycache__", ".git"))
        for fname in sorted(filenames):
            if fname.endswith((".pyc", ".pyo")) or fname == ".DS_Store":
                continue
            fpath = pathlib.Path(dirpath) / fname
            if fpath.is_symlink():
                raise ValueError(f"Refusing symlink inside plugin tree: {fpath}")
            files.append(fpath)
    files.sort(key=lambda p: p.relative_to(plugin_dir).as_posix())

    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=FIXED_MTIME) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf:
            for fpath in files:
                rel = fpath.relative_to(plugin_dir).as_posix()
                data = fpath.read_bytes()
                ti = tarfile.TarInfo(name=f"{slug}/{rel}")
                ti.size = len(data)
                ti.mtime = FIXED_MTIME
                ti.mode = 0o755 if fpath.suffix == ".py" else 0o644
                ti.uid = 0
                ti.gid = 0
                ti.uname = ""
                ti.gname = ""
                tf.addfile(ti, io.BytesIO(data))
    archive_bytes = buf.getvalue()
    archive_path.write_bytes(archive_bytes)
    archive_sha = hashlib.sha256(archive_bytes).hexdigest()

    return {
        "id": pid,
        "slug": slug,
        "version": version,
        "subdir": f"plugins/{slug}",
        "tree_sha256": tree_sha,
        "archive": archive_name,
        "archive_sha256": archive_sha,
        "size_bytes": len(archive_bytes),
    }


def main() -> int:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    plugin_dirs = sorted(p for p in PLUGINS_DIR.iterdir() if p.is_dir() and (p / "ao-plugin.json").is_file())
    if not plugin_dirs:
        print("No plugins found under plugins/", file=sys.stderr)
        return 1

    records: list[dict[str, object]] = []
    checksum_lines: list[str] = []
    for pdir in plugin_dirs:
        rec = _pack_plugin(pdir, DIST_DIR)
        records.append(rec)
        checksum_lines.append(f"{rec['archive_sha256']}  {rec['archive']}")
        print(f"packed {rec['id']}@{rec['version']} -> dist/{rec['archive']} (tree_sha256={rec['tree_sha256']})")

    (DIST_DIR / "SHA256SUMS.txt").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
    manifest_out = {
        "schema_version": 1,
        "commit_sha": _git_head_sha(),
        "plugins": records,
    }
    (DIST_DIR / "pins.json").write_text(json.dumps(manifest_out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
