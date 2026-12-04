# SPDX-License-Identifier: Apache-2.0
"""``PUBLISH_ALLOWLIST.txt`` lists exactly the tracked files.

A file added without an allowlist entry would be left out of publication, and
an entry for a deleted file would be cleared for nothing. Regenerate the list
from ``git ls-files`` when either happens.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
ALLOWLIST = ROOT / "PUBLISH_ALLOWLIST.txt"


def _listed() -> list[str]:
    entries = []
    for line in ALLOWLIST.read_text(encoding="utf-8").splitlines():
        path = line.split("#", 1)[0].strip()
        if path:
            entries.append(path)
    return entries


def test_allowlist_matches_git_ls_files() -> None:
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout: the allowlist is checked against `git ls-files`")
    tracked = subprocess.run(
        ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.split("\n")
    tracked = [t for t in tracked if t]
    assert sorted(_listed()) == sorted(tracked)
