# SPDX-License-Identifier: Apache-2.0
"""The test suite's environment contract, as code.

Some tests depend on properties of the MACHINE, not of athenaeum-witness. A test
that cannot run because the environment does not meet a documented
precondition must **skip, with that precondition named** -- never fail, and
never pass vacuously. This module is the one place those preconditions are
written down.

Usage, at the top of a test (or in a class-scoped fixture)::

    from tests.env_contract import require

    def test_something_needing_an_enforced_append_only_flag() -> None:
        require("append_only_protection_enforced")

STRICT MODE (``ATHENAEUM_WITNESS_TEST_ENV_CONTRACT=strict``) turns every skip here
into a FAILURE, for an environment that is supposed to satisfy every property.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Callable

import pytest

#: Env var that promotes a contract skip to a failure. See the module docstring.
STRICT_ENV_VAR = "ATHENAEUM_WITNESS_TEST_ENV_CONTRACT"


def _append_only_protection_enforced_unmet() -> str | None:
    # athenaeum_witness.ledger._apply_append_only_protection runs `chflags uappnd`
    # (macOS) / `chattr +a` (Linux) on a ledger partition as a best-effort
    # tamper guard. On macOS that flag is enforced for an ordinary process; on
    # Linux it needs CAP_LINUX_IMMUTABLE, which a non-root CI/dev process does
    # not hold, so `chattr +a` there is silently a no-op. A counter-example
    # test that proves the flag is "really being set" by expecting a rewrite
    # to raise can only be a real check where the
    # OS actually enforces it -- this probe tells the two cases apart instead
    # of guessing from `sys.platform` alone (a root Linux process DOES enforce
    # it, same as macOS).
    import subprocess
    import tempfile

    if sys.platform == "darwin":
        set_cmd, clear_cmd = "chflags", "nouappnd"
        set_args = ["chflags", "uappnd"]
    elif sys.platform.startswith("linux"):
        set_cmd, clear_cmd = "chattr", "-a"
        set_args = ["chattr", "+a"]
    else:
        return f"no append-only mechanism is defined for {sys.platform!r}"
    with tempfile.TemporaryDirectory() as tmp:
        probe = Path(tmp) / "probe.txt"
        probe.write_bytes(b"x")
        try:
            subprocess.run(set_args + [str(probe)], capture_output=True, timeout=5, check=False)
        except (OSError, subprocess.SubprocessError):
            return f"the `{set_cmd}` binary is not available on this host"
        enforced = False
        try:
            probe.write_bytes(b"y")
        except PermissionError:
            enforced = True
        finally:
            subprocess.run(
                [set_cmd, clear_cmd, str(probe)],
                capture_output=True,
                timeout=5,
                check=False,
            )
        if not enforced:
            return (
                f"`{set_cmd}` ran but the OS did not actually enforce the "
                "append-only flag against a rewrite -- likely a non-root "
                "process without the needed capability (true for CI and most "
                "contributor shells on Linux)"
            )
    return None


def _append_only_mechanism_defined_unmet() -> str | None:
    # The ledger protects partitions with `chflags uappnd` (macOS) or
    # `chattr +a` (Linux). Windows has neither, so nothing is protected there
    # and nothing is registered for the suite's guard to clear.
    if sys.platform == "darwin" or sys.platform.startswith("linux"):
        return None
    return f"no append-only mechanism is defined for {sys.platform!r}"


def _posix_file_modes_unmet() -> str | None:
    # Windows keeps only a read-only bit, so a file created 0o600 reads back
    # as 0o666. Owner-only access there is a matter of the ACL on the user's
    # profile directory, which these tests do not inspect.
    if os.name == "nt":
        return "Windows keeps no POSIX permission bits (a 0o600 file reads back as 0o666)"
    return None


#: name -> (one-line description for the docs, probe returning the unmet reason)
PROPERTIES: dict[str, tuple[str, Callable[[], str | None]]] = {
    "append_only_protection_enforced": (
        "the host OS actually enforces the append-only flag "
        "`athenaeum_witness.ledger._apply_append_only_protection` applies "
        "(`chflags uappnd` on macOS; `chattr +a` on Linux, which needs a "
        "capability a non-root process does not have).",
        _append_only_protection_enforced_unmet,
    ),
    "append_only_mechanism_defined": (
        "the ledger has an append-only mechanism for this OS (macOS and Linux; "
        "not Windows), so creating a partition registers it as protected.",
        _append_only_mechanism_defined_unmet,
    ),
    "posix_file_modes": (
        "the OS stores POSIX permission bits, so a file created 0o600 reads "
        "back as 0o600 (not Windows).",
        _posix_file_modes_unmet,
    ),
}


def strict() -> bool:
    """True when an unmet contract property must FAIL rather than skip."""
    return os.environ.get(STRICT_ENV_VAR, "").strip().lower() == "strict"


def unmet(name: str) -> str | None:
    """The reason *name* is unmet in this environment, or ``None`` if it is met."""
    try:
        _, probe = PROPERTIES[name]
    except KeyError:
        raise KeyError(
            f"unknown environment-contract property {name!r}; "
            f"known: {sorted(PROPERTIES)}"
        ) from None
    return probe()


def require(name: str) -> None:
    """Skip the current test when the *name* contract property is unmet.

    Fails instead of skipping under ``ATHENAEUM_WITNESS_TEST_ENV_CONTRACT=strict``.
    """
    reason = unmet(name)
    if reason is None:
        return
    message = f"environment contract {name!r} unmet: {reason}"
    if strict():
        pytest.fail(
            f"{message}\n(a contract SKIP is a failure under "
            f"{STRICT_ENV_VAR}=strict -- see tests/env_contract.py)"
        )
    pytest.skip(message)
