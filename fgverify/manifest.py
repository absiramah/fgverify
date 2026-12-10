"""Run manifest: what produced a result (Section V-C).

Records software versions, platform, command line, seeds, parameters and the
SHA-256 of every input and output file, so a reader can check that a table
came from these files and this code.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from typing import Dict, Iterable, Optional

from . import __version__


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _pkg_versions() -> Dict[str, str]:
    out = {}
    for name in ("numpy", "scipy", "matplotlib"):
        try:
            mod = __import__(name)
            out[name] = getattr(mod, "__version__", "?")
        except ImportError:
            out[name] = "not installed"
    return out


def _git_commit() -> Optional[str]:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True,
                              cwd=os.path.dirname(__file__)).stdout.strip()
    except Exception:
        return None


def write(path: str, params: dict, files: Iterable[str] = ()) -> dict:
    man = {
        "tool": "fgverify", "version": __version__, "git_commit": _git_commit(),
        "time_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "python": sys.version, "platform": platform.platform(), "machine": platform.machine(),
        "processor": platform.processor(), "cpu_count": os.cpu_count(),
        "packages": _pkg_versions(), "argv": sys.argv, "params": params,
        "files": {f: sha256(f) for f in files if os.path.isfile(f)},
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(man, fh, indent=2, default=str)
    return man
