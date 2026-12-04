# SPDX-License-Identifier: Apache-2.0
"""Real-hardware tier tests. Skipped unless opted in.

Every other tier test runs against a mocked helper or keystore, so it runs on
every platform in CI. The tests here talk to the real device: they need the
built Secure Enclave helper on a Mac with a usable enclave, and they create a
real, non-exportable key. Set ``ATHENAEUM_WITNESS_REAL_HARDWARE_TESTS=1`` to run
them, and point ``ATHENAEUM_WITNESS_SE_HELPER`` at the built helper
(``tools/athenaeum-witness-se/.build/release/athenaeum-witness-se``).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from athenaeum_witness import secure_enclave, signing

#: Env var that opts in to the real-hardware tests.
OPT_IN_ENV_VAR = "ATHENAEUM_WITNESS_REAL_HARDWARE_TESTS"

pytestmark = pytest.mark.skipif(
    os.environ.get(OPT_IN_ENV_VAR, "").strip() != "1",
    reason=f"real-hardware tests are opt-in: set {OPT_IN_ENV_VAR}=1",
)


@pytest.fixture
def helper() -> Path:
    if sys.platform != "darwin":
        pytest.fail(f"{OPT_IN_ENV_VAR}=1 is set, but the Secure Enclave tier needs macOS")
    value = os.environ.get("ATHENAEUM_WITNESS_SE_HELPER")
    if not value or not Path(value).is_file():
        pytest.fail(
            f"{OPT_IN_ENV_VAR}=1 is set, but ATHENAEUM_WITNESS_SE_HELPER does not name "
            "the built helper"
        )
    return Path(value)


def test_secure_enclave_key_signs_and_verifies(helper: Path, tmp_path: Path) -> None:
    provider = secure_enclave.generate_secure_enclave_key(helper, tmp_path / "se.key")
    payload = b"athenaeum-witness real-hardware check"
    signature = provider.sign(payload)
    assert signing.signature_defect(signature, secure_enclave.ALGORITHM) is None
    assert signing.verify_signature(
        payload, signature, provider.public_key(), secure_enclave.ALGORITHM
    )
    assert not signing.verify_signature(
        payload + b"!", signature, provider.public_key(), secure_enclave.ALGORITHM
    )
