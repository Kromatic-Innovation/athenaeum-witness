# SPDX-License-Identifier: Apache-2.0
"""``athenaeum_witness.__version__`` must equal the ``pyproject.toml`` version.

Every ledger line stamps ``hook_version`` from ``__version__``, and the
release workflow checks only the tag against ``pyproject.toml``, so a drift
between the two would ship silently.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import athenaeum_witness

PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"


def test_version_matches_pyproject() -> None:
    declared = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]["version"]
    assert athenaeum_witness.__version__ == declared
