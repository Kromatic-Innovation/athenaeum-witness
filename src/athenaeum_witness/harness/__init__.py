# SPDX-License-Identifier: Apache-2.0
"""Harness-specific athenaeum-witness adapters.

Each submodule turns one harness's own hook stdin/env shape into a
:func:`athenaeum_witness.ledger.append_line` call -- the harness-agnostic
``athenaeum_witness.ledger``/``athenaeum_witness.canon`` modules know nothing about
any of them. Zero ``athenaeum`` imports anywhere under this package, same as
the rest of ``athenaeum-witness`` (enforced by
``tests/test_athenaeum_witness_boundary.py``).

- :mod:`athenaeum_witness.harness.claude_code` -- Claude Code's
  ``UserPromptSubmit``/``SessionEnd`` hooks.

This package root imports none of its own submodules at import time, for the
same reason :mod:`athenaeum_witness` itself does not.
"""

from __future__ import annotations

__all__: list[str] = []
