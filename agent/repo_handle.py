#!/usr/bin/env python3
"""P1.3 — scoped repo acquisition for structure-driven context resolution.

Real CVE repos (linux/android/chromium) are too big to full-clone on a shared box. This fetches
ONLY the vulnerable commit, blobless (trees, no file blobs until touched), sparse to the file's
directory + repo-root headers. GitHub allows fetching a commit by SHA, so we init+fetch the exact
SHA shallowly. A local symbol/clone cache amortises reruns. Fail-open everywhere: any failure
returns None, and the caller then resolves nothing -> the model abstains (never a fabricated repo).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess

# Projects safe to clone for a first measurement pass. linux/android/chromium are intentionally
# excluded (huge); add them only with a bigger disk/time budget.
SMALL_PROJECTS = {
    "openssl", "ffmpeg", "vim", "tcpdump", "libpng", "libtiff", "curl", "wireshark", "git",
    "redis", "sqlite", "libarchive", "openjpeg", "freetype", "harfbuzz", "exiv2", "ImageMagick",
    "libxml2", "binutils", "file", "jasper", "lua", "yara", "gpac", "radare2", "libsndfile",
    "ghostscript", "libjpeg-turbo", "mruby", "hdf5", "njs", "libming", "bento4",
}


def _slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", s)[:80]


def project_name(project_url: str) -> str:
    return _slug((project_url or "").rstrip("/").split("/")[-1].replace(".git", ""))


def _du_mb(path: str) -> float:
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total / (1024 * 1024)


def prepare_repo(project_url: str, commit_id: str, filepath: str, cache_dir: str,
                 *, allow=None, max_mb: int = 400, timeout: int = 240) -> str | None:
    """Blobless, shallow, sparse checkout of project_url@commit_id. Returns a local repo path with
    the file's neighbourhood checked out, or None (fail-open). Cached by (project, commit)."""
    if not project_url or not commit_id:
        return None
    if allow is not None and project_name(project_url) not in allow:
        return None
    os.makedirs(cache_dir, exist_ok=True)
    dest = os.path.join(cache_dir, project_name(project_url) + "_" + commit_id[:12])
    ok_marker = os.path.join(dest, ".prepared")
    if os.path.exists(ok_marker):
        return dest
    if os.path.isdir(dest):
        shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest, exist_ok=True)

    def git(*args, t=timeout):
        return subprocess.run(["git", "-C", dest, *args], capture_output=True, text=True, timeout=t)

    try:
        subprocess.run(["git", "init", "-q", dest], capture_output=True, text=True, timeout=30)
        git("remote", "add", "origin", project_url)
        git("config", "extensions.partialClone", "origin")
        git("sparse-checkout", "init", "--cone")
        subdir = os.path.dirname(filepath or "")
        if subdir:
            git("sparse-checkout", "set", subdir)
        r = git("fetch", "--filter=blob:none", "--depth", "1", "origin", commit_id)
        if r.returncode != 0:
            shutil.rmtree(dest, ignore_errors=True)
            return None
        co = git("checkout", "-q", commit_id)
        if co.returncode != 0:
            git("checkout", "-q", "FETCH_HEAD")
        if _du_mb(dest) > max_mb:
            shutil.rmtree(dest, ignore_errors=True)
            return None
        open(ok_marker, "w").close()
        return dest
    except (subprocess.SubprocessError, OSError):
        shutil.rmtree(dest, ignore_errors=True)
        return None
