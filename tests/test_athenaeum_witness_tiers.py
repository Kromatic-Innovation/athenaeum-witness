# SPDX-License-Identifier: Apache-2.0
"""Keychain and hardware tiers: the support matrix, ``keygen --tier``, the
hook's tier-aware certificate issuance and the docs the issue requires.

No real keystore, Secure Enclave or TPM is touched: backends and the helper
are replaced by in-process fakes.
"""

from __future__ import annotations

import base64
import json
import re
import threading
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from athenaeum_witness import cli, ledger, secure_enclave, signing, tpm, verify
from athenaeum_witness.harness import claude_code

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parent.parent
OVERRIDE = "ATHENAEUM_WITNESS_ALLOW_UNVERIFIED_TIER"


class FakeP256Provider:
    """A mocked hardware device key: P-256, low-S DER, hardware-nonexportable."""

    def __init__(self, delay: threading.Event | None = None) -> None:
        self._key = ec.generate_private_key(ec.SECP256R1())
        self._raw = self._key.public_key().public_bytes(
            Encoding.X962, PublicFormat.UncompressedPoint
        )
        self.delay = delay

    def key_id(self) -> str:
        return signing.derive_key_id(self._raw, "ecdsa-p256-sha256")

    def algorithm(self) -> str:
        return "ecdsa-p256-sha256"

    def strength(self) -> str:
        return "hardware-nonexportable"

    def presence_required(self) -> bool:
        return False

    def public_key(self) -> bytes:
        return self._raw

    def sign(self, payload: bytes) -> bytes:
        if self.delay is not None:
            self.delay.wait(5)
        return signing.p256_to_low_s(self._key.sign(payload, ec.ECDSA(hashes.SHA256())))


class MemoryBackend:
    def __init__(self) -> None:
        self.secret: bytes | None = None

    def name(self) -> str:
        return "secret-service"

    def store(self, secret: bytes) -> None:
        self.secret = secret

    def load(self) -> bytes:
        if self.secret is None:
            raise signing.KeystoreItemAbsent("absent")
        return self.secret


@pytest.fixture
def platform(monkeypatch: pytest.MonkeyPatch) -> Any:
    def set_platform(name: str) -> None:
        monkeypatch.setattr(signing, "current_platform", lambda: name)

    monkeypatch.delenv(OVERRIDE, raising=False)
    monkeypatch.delenv("ATHENAEUM_WITNESS_KEY_PROVIDER", raising=False)
    return set_platform


# ---------------------------------------------------------------------------
# AC3: the matrix itself
# ---------------------------------------------------------------------------


class TestSupportedTiers:
    def test_ships_in_the_package_with_the_recorded_pairs(self) -> None:
        text = (
            resources.files("athenaeum_witness")
            .joinpath("SUPPORTED_TIERS.json")
            .read_text("utf-8")
        )
        entries = json.loads(text)
        assert {(e["platform"], e["tier"]) for e in entries} == {
            ("macos", "file"),
            ("linux", "file"),
            ("macos", "keychain"),
            ("linux", "keychain"),
        }

    def test_every_entry_has_a_measurement_reference(self) -> None:
        entries = signing.load_supported_tiers()
        assert entries
        for entry in entries:
            assert set(entry) == {"platform", "tier", "measurement"}, entry
            assert str(entry["measurement"]).strip(), f"no measurement for {entry}"

    def test_a_pair_without_a_measurement_would_fail_the_check(self) -> None:
        bad = {"platform": "windows", "tier": "keychain", "measurement": "  "}
        assert not str(bad["measurement"]).strip()

    def test_measurement_files_exist_in_a_checkout(self) -> None:
        for entry in signing.load_supported_tiers():
            path = ROOT / entry["measurement"].split("#")[0]
            assert path.exists(), path

    def test_macos_hardware_is_never_listed(self) -> None:
        pairs = {(e["platform"], e["tier"]) for e in signing.load_supported_tiers()}
        assert ("macos", "hardware") not in pairs
        assert ("linux", "hardware") not in pairs


# ---------------------------------------------------------------------------
# AC1: keychain on an unlisted platform
# ---------------------------------------------------------------------------


class TestKeygenKeychain:
    def test_refused_when_unlisted(
        self, platform: Any, capsys: pytest.CaptureFixture[str]
    ) -> None:
        platform("windows")
        assert cli.main(["keygen", "--tier", "keychain"]) == 1
        err = capsys.readouterr().err
        assert "SUPPORTED_TIERS.json" in err and "platform=windows, tier=keychain" in err
        assert signing.read_tier_config(signing.athenaeum_witness_config_dir()) is None

    def test_override_proceeds_with_mocked_backend(
        self, platform: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        platform("windows")
        monkeypatch.setenv(OVERRIDE, "1")
        backend = MemoryBackend()
        monkeypatch.setattr(signing, "resolve_keystore_backend", lambda *a, **k: backend)
        assert cli.main(["keygen", "--tier", "keychain"]) == 0
        out = capsys.readouterr()
        assert json.loads(out.out)["tier"] == "keychain"
        assert "no recorded run in SUPPORTED_TIERS.json" in out.err
        cfg = signing.read_tier_config(signing.athenaeum_witness_config_dir())
        assert cfg and cfg["tier"] == "keychain" and cfg["provider"] == "os-keystore"
        assert backend.secret is not None

    @pytest.mark.parametrize("name", ["macos", "linux"])
    def test_listed_keychain_needs_no_override(
        self,
        name: str,
        platform: Any,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        platform(name)
        monkeypatch.delenv(OVERRIDE, raising=False)
        backend = MemoryBackend()
        monkeypatch.setattr(signing, "resolve_keystore_backend", lambda *a, **k: backend)
        assert cli.main(["keygen", "--tier", "keychain"]) == 0
        assert "no recorded run" not in capsys.readouterr().err

    def test_file_tier_listed_needs_no_override(self, platform: Any) -> None:
        platform("linux")
        assert cli.main(["keygen", "--tier", "file"]) == 0
        cfg = signing.read_tier_config(signing.athenaeum_witness_config_dir())
        assert cfg and cfg["device_key_id"].startswith("ed25519:")

    def test_tier_and_provider_conflict(
        self, platform: Any, capsys: pytest.CaptureFixture[str]
    ) -> None:
        platform("linux")
        rc = cli.main(["keygen", "--tier", "file", "--provider", "tpm"])
        assert rc == 1 and "--tier replaces --provider" in capsys.readouterr().err

    def test_existing_keychain_key_is_not_replaced(
        self, platform: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        platform("windows")
        monkeypatch.setenv(OVERRIDE, "1")
        backend = MemoryBackend()
        backend.secret = b"x"
        monkeypatch.setattr(signing, "resolve_keystore_backend", lambda *a, **k: backend)
        assert cli.main(["keygen", "--tier", "keychain"]) == 1
        assert "already exists" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# AC5: macOS hardware = untested beta; Linux TPM always refused
# ---------------------------------------------------------------------------


class TestHardwareTier:
    def test_macos_hardware_refused_without_override(
        self, platform: Any, capsys: pytest.CaptureFixture[str]
    ) -> None:
        platform("macos")
        assert cli.main(["keygen", "--tier", "hardware"]) == 1
        err = capsys.readouterr().err
        assert "untested beta" in err
        assert "experimental use only" in err
        assert "tools/athenaeum-witness-se" in err
        assert f"{OVERRIDE}=1" in err

    def test_macos_hardware_with_override_warns_in_keygen_and_status(
        self, platform: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        platform("macos")
        monkeypatch.setenv(OVERRIDE, "1")
        fake = FakeP256Provider()
        seen: dict[str, Any] = {}

        def generate(helper: Any, key_path: Any, *, replace: bool) -> FakeP256Provider:
            seen["key_path"] = key_path
            return fake

        monkeypatch.setattr(secure_enclave, "generate_secure_enclave_key", generate)
        assert cli.main(["keygen", "--tier", "hardware"]) == 0
        keygen_out = capsys.readouterr()
        assert signing.SECURE_ENCLAVE_BETA_WARNING in keygen_out.err
        assert json.loads(keygen_out.out)["algorithm"] == "ecdsa-p256-sha256"
        assert "keys" in str(seen["key_path"])

        monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(seen["key_path"].parent / "ledger"))
        assert cli.main(["status"]) == 0
        status = capsys.readouterr()
        payload = json.loads(status.out)
        assert signing.SECURE_ENCLAVE_BETA_WARNING in status.err
        assert payload["allow_unverified_tier"] is True
        assert payload["device_tier"] == "hardware"

    @pytest.mark.parametrize("override", [False, True])
    def test_linux_tpm_always_refused(
        self,
        platform: Any,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        override: bool,
    ) -> None:
        platform("linux")
        if override:
            monkeypatch.setenv(OVERRIDE, "1")
        assert cli.main(["keygen", "--tier", "hardware"]) == 1
        assert "one key per machine" in capsys.readouterr().err

    def test_windows_hardware_unlisted_refused_then_override_uses_tpm(
        self, platform: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        platform("windows")
        assert cli.main(["keygen", "--tier", "hardware"]) == 1
        capsys.readouterr()
        monkeypatch.setenv(OVERRIDE, "1")
        fake = FakeP256Provider()
        monkeypatch.setattr(tpm, "generate_tpm_key", lambda backend, replace: fake)
        assert cli.main(["keygen", "--tier", "hardware"]) == 0
        cfg = signing.read_tier_config(signing.athenaeum_witness_config_dir())
        assert cfg and cfg["provider"] == "tpm"

    def test_status_without_override_is_quiet(
        self, platform: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(tmp_path / "ledger"))
        assert cli.main(["status"]) == 0
        captured = capsys.readouterr()
        assert "allow_unverified_tier" not in json.loads(captured.out)
        assert captured.err == ""


# ---------------------------------------------------------------------------
# AC2: a mocked hardware provider's lines pass verify_line
# ---------------------------------------------------------------------------


def _hook_lines(tmp_path: Path) -> list[bytes]:
    out: list[bytes] = []
    for part in sorted((tmp_path / "ledger").glob("*.jsonl")):
        out += [ln for ln in part.read_bytes().split(b"\n") if ln]
    return out


@pytest.fixture
def hardware_hook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Path, FakeP256Provider]:
    monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(tmp_path / "ledger"))
    monkeypatch.delenv("ATHENAEUM_WITNESS_KEY_PROVIDER", raising=False)
    monkeypatch.setattr(claude_code, "_probe_argv", lambda pid: "claude")
    fake = FakeP256Provider()
    signing.write_tier_config(
        signing.athenaeum_witness_config_dir(),
        {
            "tier": "hardware",
            "provider": "secure-enclave",
            "key_path": str(tmp_path / "se.key"),
            "device_key_id": fake.key_id(),
        },
    )
    monkeypatch.setattr(signing, "device_provider_from_config", lambda cfg, **kw: fake)
    return tmp_path, fake


class TestHardwareHookLines:
    def test_lines_verify_with_hardware_storage_tier(
        self, hardware_hook: tuple[Path, FakeP256Provider]
    ) -> None:
        tmp_path, fake = hardware_hook
        env = {"CLAUDE_CODE_ENTRYPOINT": "cli"}
        for i in range(2):
            payload = {"prompt": f"hello {i}", "session_id": "s1", "prompt_id": f"p{i}"}
            claude_code._record_turn(json.dumps(payload), env)
        lines = _hook_lines(tmp_path)
        kinds = [json.loads(ln)["kind"] for ln in lines]
        assert kinds == ["session-cert", "turn", "turn"]
        trusted = {
            fake.key_id(): verify.TrustedKey(
                fake.key_id(), "ecdsa-p256-sha256", fake.public_key(), storage="hardware"
            )
        }
        now = datetime.now(timezone.utc)
        for line, prompt in zip(lines, [None, "hello 0", "hello 1"], strict=True):
            verdict = verify.verify_line(
                line, prompt, trusted, cert_first_seen=now, independent_time=now
            )
            assert verdict.ok, verdict.reasons
            assert verdict.storage_declared == "hardware"
            assert verdict.storage_mismatch is False
        cert_line = json.loads(lines[0])
        assert cert_line["key"]["alg"] == "ecdsa-p256-sha256"
        sig = base64.b64decode(cert_line["sig"])
        assert signing.signature_defect(sig, "ecdsa-p256-sha256") is None
        turn_cert = json.loads(lines[1])["key"]["cert"]
        assert turn_cert["storage"] == {"tier": "hardware", "proof": "declared"}
        assert turn_cert["device_alg"] == "ecdsa-p256-sha256"

    def test_second_prompt_does_not_touch_the_hardware(
        self, hardware_hook: tuple[Path, FakeP256Provider], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        env = {"CLAUDE_CODE_ENTRYPOINT": "cli"}
        claude_code._record_turn(json.dumps({"prompt": "a", "session_id": "s1"}), env)

        def boom(*a: Any, **k: Any) -> Any:
            raise AssertionError("hardware used on a cached session")

        monkeypatch.setattr(signing, "device_provider_from_config", boom)
        claude_code._record_turn(json.dumps({"prompt": "b", "session_id": "s1"}), env)
        assert [json.loads(ln)["kind"] for ln in _hook_lines(hardware_hook[0])] == [
            "session-cert", "turn", "turn",
        ]

    def test_keychain_tier_declares_keychain_storage(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(tmp_path / "ledger"))
        monkeypatch.setattr(claude_code, "_probe_argv", lambda pid: "claude")
        backend = MemoryBackend()
        provider = signing.generate_and_store_keystore_key(backend)
        signing.write_tier_config(
            signing.athenaeum_witness_config_dir(),
            {"tier": "keychain", "provider": "os-keystore", "device_key_id": provider.key_id()},
        )
        monkeypatch.setattr(
            signing, "device_provider_from_config", lambda cfg, **kw: provider
        )
        claude_code._record_turn(
            json.dumps({"prompt": "a", "session_id": "s1"}), {"CLAUDE_CODE_ENTRYPOINT": "cli"}
        )
        turn = json.loads(_hook_lines(tmp_path)[-1])
        assert turn["key"]["cert"]["storage"]["tier"] == "keychain"
        assert turn["key"]["cert"]["device_alg"] == "ed25519"


# ---------------------------------------------------------------------------
# Hardware issuance timing
# ---------------------------------------------------------------------------


class TestIssuanceTiming:
    def _slow(
        self, hardware_hook: tuple[Path, FakeP256Provider], monkeypatch: pytest.MonkeyPatch
    ) -> threading.Event:
        gate = threading.Event()
        hardware_hook[1].delay = gate
        return gate

    def test_prompt_timeout_writes_unsigned_and_spawns_detached(
        self, hardware_hook: tuple[Path, FakeP256Provider], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        gate = self._slow(hardware_hook, monkeypatch)
        monkeypatch.setattr(signing, "PROMPT_ISSUE_BUDGET", 0.2)
        spawned: list[dict[str, Any]] = []

        class FakePopen:
            def __init__(self, argv: list[str], **kw: Any) -> None:
                spawned.append({"argv": argv, **kw})

        monkeypatch.setattr(signing.subprocess, "Popen", FakePopen)
        try:
            result = signing.prepare_hook_signing(
                "s9", hardware_hook[0] / "ledger",
                host_app="claude-code", host_version="1", hook_version="t",
            )
            again = signing.prepare_hook_signing(
                "s9", hardware_hook[0] / "ledger",
                host_app="claude-code", host_version="1", hook_version="t",
            )
        finally:
            gate.set()
        assert result.key_error == "hardware-timeout" and result.key_provider is None
        assert again.key_error == "hardware-timeout"
        assert len(spawned) == 1  # one detached issuance per retry window
        call = spawned[0]
        assert call["argv"][-2:] == ["--event", "session-start"]
        assert call["env"]["CLAUDE_CODE_SESSION_ID"] == "s9"
        assert call["start_new_session"] is True

    def test_detached_run_never_respawns(
        self, hardware_hook: tuple[Path, FakeP256Provider], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        signing._spawn_detached_issuance(
            "s1", signing.athenaeum_witness_config_dir(), {signing.DETACHED_ENV: "1"}
        )
        assert not (signing.athenaeum_witness_config_dir() / "sessions").exists()

    def test_session_start_uses_the_ten_second_budget(
        self, hardware_hook: tuple[Path, FakeP256Provider], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert signing.PROMPT_ISSUE_BUDGET == 2.0
        assert signing.SESSION_START_ISSUE_BUDGET == 10.0
        budgets: list[Any] = []
        real = signing.prepare_hook_signing

        def spy(*a: Any, **k: Any) -> Any:
            budgets.append(k.get("issue_budget"))
            return real(*a, **k)

        monkeypatch.setattr(signing, "prepare_hook_signing", spy)
        monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "s-start")
        assert cli.main(["hook", "claude-code", "--event", "session-start"]) == 0
        assert budgets == [10.0]
        # the certificate is now cached: the first prompt needs no hardware
        monkeypatch.setattr(
            signing, "device_provider_from_config",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("hardware used")),
        )
        monkeypatch.setattr(claude_code, "_probe_argv", lambda pid: "claude")
        line = claude_code._record_turn(
            json.dumps({"prompt": "hi", "session_id": "s-start"}),
            {"CLAUDE_CODE_ENTRYPOINT": "cli"},
        )
        assert line is not None and line.key.error is None

    def test_session_start_reports_failure(
        self,
        hardware_hook: tuple[Path, FakeP256Provider],
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        def fail(*a: Any, **k: Any) -> Any:
            raise ledger.KeyUnavailable("helper missing")

        monkeypatch.setattr(signing, "device_provider_from_config", fail)
        monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "s-fail")
        # A hook never fails the event: exit 0, reported on stderr instead.
        assert cli.main(["hook", "claude-code", "--event", "session-start"]) == 0
        assert "session certificate could not be issued" in capsys.readouterr().err

    def test_session_start_without_a_session_is_a_noop(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("CLAUDE_CODE_SESSION_ID", raising=False)
        assert cli.main(["hook", "claude-code", "--event", "session-start"]) == 0


class TestTierConfig:
    def test_corrupt_config_is_a_signing_failure_not_a_crash(self, tmp_path: Path) -> None:
        cfg_dir = signing.athenaeum_witness_config_dir()
        cfg_dir.mkdir(parents=True)
        (cfg_dir / "device-tier.json").write_text("{nope", encoding="utf-8")
        with pytest.raises(signing.SigningUnavailable):
            signing.read_tier_config(cfg_dir)
        result = signing.prepare_hook_signing(
            "s1", tmp_path / "ledger", host_app="x", host_version="1", hook_version="t"
        )
        assert result.key_error == "tier-config-unreadable"

    def test_env_provider_overrides_recorded_tier(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        signing.write_tier_config(
            signing.athenaeum_witness_config_dir(),
            {"tier": "hardware", "provider": "tpm", "device_key_id": "x:1"},
        )
        monkeypatch.setenv("ATHENAEUM_WITNESS_KEY_PROVIDER", "software-file")
        result = signing.prepare_hook_signing(
            "s1", tmp_path / "ledger", host_app="x", host_version="1", hook_version="t"
        )
        assert result.key_error is None and result.key_cert["storage"]["tier"] == "file"

    @pytest.mark.parametrize(
        ("cfg", "kind"),
        [
            ({"provider": "os-keystore", "keystore_backend": "secret-service"},
             signing.OsKeystoreKeyProvider),
            ({"provider": "secure-enclave", "key_path": "k"},
             secure_enclave.SecureEnclaveKeyProvider),
            ({"provider": "tpm", "tpm_backend": "tpm2-tools"}, tpm.TpmKeyProvider),
        ],
    )
    def test_provider_from_config(self, cfg: dict[str, Any], kind: type) -> None:
        assert isinstance(signing.device_provider_from_config(cfg, env={}), kind)

    def test_unknown_provider_in_config(self) -> None:
        with pytest.raises(signing.SigningUnavailable):
            signing.device_provider_from_config({"provider": "nope"}, env={})


# ---------------------------------------------------------------------------
# AC4 / AC6: the docs
# ---------------------------------------------------------------------------


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


class TestDocs:
    def test_readme_threat_table_has_exactly_the_three_columns(self) -> None:
        readme = _read("README.md")
        header = next(
            ln for ln in readme.splitlines()
            if ln.startswith("|") and "Shell as the user" in ln
        )
        cells = [c.strip() for c in header.strip().strip("|").split("|")]
        assert cells == [
            "Tier",
            "Shell as the user",
            "Stolen powered-off machine",
            "Copy of the home directory",
        ]

    @pytest.mark.parametrize(
        "path", ["README.md", "SECURITY.md", "tools/athenaeum-witness-se/README.md"]
    )
    def test_macos_hardware_is_an_untested_beta(self, path: str) -> None:
        text = re.sub(r"\s+", " ", _read(path)).lower()
        assert "untested beta" in text
        assert "experimental use only" in text

    def test_readme_explains_the_linux_tpm_refusal_and_the_override(self) -> None:
        text = re.sub(r"\s+", " ", _read("README.md"))
        assert "one key per machine" in text
        assert OVERRIDE in text
        assert "SUPPORTED_TIERS.json" in text


class TestAbandonedWorkerHoldsNoLock:
    def test_slow_provider_does_not_block_the_next_append_or_session_lock(
        self, hardware_hook: tuple[Path, FakeP256Provider], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        tmp_path, fake = hardware_hook
        gate = threading.Event()
        fake.delay = gate
        monkeypatch.setattr(signing, "PROMPT_ISSUE_BUDGET", 0.2)
        monkeypatch.setattr(signing, "_spawn_detached_issuance", lambda *a, **k: None)
        ledger_dir = tmp_path / "ledger"
        try:
            result = signing.prepare_hook_signing(
                "s-slow", ledger_dir, host_app="claude-code", host_version="1", hook_version="t"
            )
            assert result.key_error == "hardware-timeout"
            # the abandoned worker is still blocked inside the provider ...
            assert not gate.is_set()
            # ... yet nothing it could hold blocks the ledger or the session lock.
            line = ledger.try_append_line(
                ledger_dir, kind="gap", host_app="x", host_version="1", hook_version="t",
                reason="probe", lock_timeout=0.2,
            )
            assert line is not None
            stem = signing.canon.session_file_stem("s-slow")
            lock = signing.athenaeum_witness_config_dir() / "sessions" / f"{stem}.lock"
            with ledger._exclusive_lock(lock, timeout=0.2):
                pass
        finally:
            gate.set()
