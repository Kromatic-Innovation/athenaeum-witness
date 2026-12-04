# SPDX-License-Identifier: Apache-2.0
"""Write a Python stub that a test can run as an executable, on any OS.

The tier tests fake the Secure Enclave helper, the ``tpm2_*`` tools and
``powershell`` with small Python scripts. On macOS and Linux a script with a
``#!`` line and the executable bit is enough. Windows runs neither, so there
the script is wrapped in a ``.exe`` launcher, the same one pip uses for
console scripts (distlib's), which runs the script with this interpreter.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


def write_stub(path: Path, source: str) -> Path:
    """Write *source* (a Python script, optionally with a ``#!`` line) as an
    executable at *path* and return the path to run.

    On Windows the returned path is ``<path>.exe``, and *path* itself keeps
    the source, so a test can read it back and patch it. The ``.exe`` is
    found by its bare name on ``PATH``, as a real tool would be.
    """
    path.write_text(source, encoding="utf-8")
    if os.name != "nt":
        path.chmod(0o700)
        return path

    from pip._vendor.distlib.scripts import ScriptMaker

    body = source.split("\n", 1)[1] if source.startswith("#!") else source
    src_dir = path.parent / f".{path.name}.stub-src"
    src_dir.mkdir(exist_ok=True)
    (src_dir / path.name).write_text("#!python\n" + body, encoding="utf-8")
    maker = ScriptMaker(str(src_dir), str(path.parent), add_launchers=True)
    maker.executable = sys.executable
    maker.clobber = True
    maker.force = True  # *path* holds the source, which distlib would call up to date
    made = [Path(p) for p in maker.make(path.name)]
    exe = path.with_name(path.name + ".exe")
    if exe not in made:
        raise RuntimeError(f"distlib did not make {exe}: {made}")
    return exe
