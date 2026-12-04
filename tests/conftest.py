# SPDX-License-Identifier: Apache-2.0
"""Suite-wide pytest configuration.

``tests.fixtures.athenaeum_witness_append_only_guard`` clears the append-only
flag the ledger sets on its own temp files after every test, and fails the
session if any test leaves a protected file behind (see that module's
docstring).
"""

pytest_plugins = [
    "tests.fixtures.athenaeum_witness_append_only_guard",
]

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _isolated_user_config_dir(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Point the per-account config dir (device key, session keys, warn stamp)
    at a fresh temp dir, so no test creates a key in, or reads one from, the
    real home. A test that needs a different layout sets the variables itself."""
    config = tmp_path_factory.mktemp("config")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config))
    monkeypatch.setenv("APPDATA", str(config))
