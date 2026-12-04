# SPDX-License-Identifier: Apache-2.0
"""athenaeum-witness — a harness-agnostic prompt witness ledger.

**Experimental.** This package and its console script are pre-1.0 and carry
no semver compatibility promise yet; their flags, formats and import paths may
change in a minor release.

This is a standalone library and CLI that works with any LLM harness. It is
standard-library only at import time, and it imports nothing from
``athenaeum``, the knowledge pipeline it was extracted from (enforced by
``tests/test_athenaeum_witness_boundary.py``). It contains no operator-specific
paths or secret references.

Dependency direction is one way only: ``athenaeum`` may depend on
``athenaeum-witness``; this package never depends back.

**Public API.** Every name in :data:`__all__` is importable from here
(``from athenaeum_witness import open_ledger``) and defined in
:mod:`athenaeum_witness.api`; see ``README.md`` ("Public API"). Integrators should
need nothing else; every other name in the submodules is internal and may
change without notice.

Submodules (see ``README.md`` for the full design):

- :mod:`athenaeum_witness.canon` — text normalization, digests, canonical JSON.
- :mod:`athenaeum_witness.ledger` — the hash-chained witness ledger (record format v2),
  appender, tolerant reader, chain verifier, and the ``_LedgerIndex`` lookup.
- :mod:`athenaeum_witness.cli` — the ``athenaeum-witness`` console script.

This module intentionally imports none of its own submodules at package
import time, so a bare ``import athenaeum_witness`` costs nothing beyond this
docstring and ``__version__``: the public names are loaded from
:mod:`athenaeum_witness.api` on first access (PEP 562).
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

# Single-sourced from the installed distribution's metadata, so it can never
# drift from ``pyproject.toml`` (the merge process bumps only that file).
try:
    __version__ = version("athenaeum-witness")
except PackageNotFoundError:  # running from a source tree that is not installed
    __version__ = "0+unknown"

__all__ = [
    "__version__",
    "normalize",
    "digest",
    "open_ledger",
    "Ledger",
    "WitnessLine",
    "ChainReport",
    "verify_line",
    "LineVerdict",
    "TrustedKey",
    "VerifierPolicy",
    "make_enrolment",
    "verify_enrolment",
    "Enrolment",
    "device_identity",
    "sign_statement",
    "verify_statement",
    "Attestation",
    "timestamp_digest",
    "verify_attestation",
    "record_turn",
    "close_session",
    "PROMPT_KINDS",
    "slash_args_segment",
]


def __getattr__(name: str) -> object:
    if name in __all__:
        from athenaeum_witness import api

        return getattr(api, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
