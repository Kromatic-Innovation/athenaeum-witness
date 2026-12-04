# SPDX-License-Identifier: Apache-2.0
"""Tests for the ``athenaeum-witness`` console script.

The ``keygen --provider os-keystore`` path is exercised end to end in
``tests/test_athenaeum_witness_os_keystore.py``, which already owns the fake
keystore; the ``keygen --provider secure-enclave`` path is likewise
exercised end to end in ``tests/test_athenaeum_witness_secure_enclave.py``,
which owns the fake Swift-helper stub (``_write_fake_helper``, imported
below); ``keygen --provider tpm`` is exercised end to end in
``tests/test_athenaeum_witness_tpm.py``, which owns the fake ``tpm2-tools``
suite (``write_fake_tpm2_tools``, imported below) -- what lives here for
all three is the parser shape, plus one end-to-end smoke class per
provider for the CLI's own JSON reporting.

The ``TestUpgradeFindingsRegression`` and ``TestDigestForSubjectInvariant``
classes near the bottom are regression coverage for an earlier PR review
findings 1 and 2 -- see each test's docstring.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

from athenaeum_witness import anchor as anchor_mod
from athenaeum_witness import api, canon, cli, ledger, secure_enclave, tpm
from tests.env_contract import require
from tests.test_athenaeum_witness_anchor import _install_fake_opentimestamps
from tests.test_athenaeum_witness_secure_enclave import _write_fake_helper
from tests.test_athenaeum_witness_tpm import write_fake_tpm2_tools


class TestBuildParser:
    def test_status_subcommand_registered(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args(["status"])
        assert args.command == "status"
        assert args.harness == "claude-code"

    def test_status_accepts_harness_and_dir_overrides(self, tmp_path: Path) -> None:
        parser = cli.build_parser()
        args = parser.parse_args(["status", "--harness", "codex", "--dir", str(tmp_path)])
        assert args.harness == "codex"
        assert args.dir == str(tmp_path)

    def test_keygen_subcommand_registered(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args(["keygen"])
        assert args.command == "keygen"
        assert args.harness == "claude-code"
        assert args.key_path is None
        assert args.force is False

    def test_keygen_defaults_to_software_file(self) -> None:
        """The default must stay ``software-file``: the os-keystore adapter adds a
        tier, it does not change where an existing operator's key lives."""
        args = cli.build_parser().parse_args(["keygen"])
        assert args.provider == "software-file"
        assert args.keystore_backend is None

    def test_keygen_accepts_os_keystore_provider(self) -> None:
        args = cli.build_parser().parse_args(["keygen", "--provider", "os-keystore"])
        assert args.provider == "os-keystore"

    @pytest.mark.parametrize(
        "backend", ["macos-keychain", "secret-service", "windows-dpapi"]
    )
    def test_keygen_accepts_every_keystore_backend(self, backend: str) -> None:
        args = cli.build_parser().parse_args(
            ["keygen", "--provider", "os-keystore", "--keystore-backend", backend]
        )
        assert args.keystore_backend == backend

    def test_keygen_accepts_secure_enclave_provider(self) -> None:
        args = cli.build_parser().parse_args(["keygen", "--provider", "secure-enclave"])
        assert args.provider == "secure-enclave"
        assert args.se_helper is None

    def test_keygen_accepts_se_helper_override(self, tmp_path: Path) -> None:
        args = cli.build_parser().parse_args(
            [
                "keygen",
                "--provider",
                "secure-enclave",
                "--se-helper",
                str(tmp_path / "athenaeum-witness-se"),
            ]
        )
        assert args.se_helper == str(tmp_path / "athenaeum-witness-se")

    def test_keygen_accepts_tpm_provider(self) -> None:
        args = cli.build_parser().parse_args(["keygen", "--provider", "tpm"])
        assert args.provider == "tpm"
        assert args.tpm_backend is None
        assert args.tpm_key_id is None
        assert args.tpm_powershell is None

    @pytest.mark.parametrize("backend", ["tpm2-tools", "windows-platform-crypto"])
    def test_keygen_accepts_every_tpm_backend(self, backend: str) -> None:
        args = cli.build_parser().parse_args(
            ["keygen", "--provider", "tpm", "--tpm-backend", backend]
        )
        assert args.tpm_backend == backend

    def test_keygen_accepts_tpm_key_id_and_powershell_overrides(self, tmp_path: Path) -> None:
        args = cli.build_parser().parse_args(
            [
                "keygen",
                "--provider",
                "tpm",
                "--tpm-key-id",
                "0x81010099",
                "--tpm-powershell",
                str(tmp_path / "pwsh"),
            ]
        )
        assert args.tpm_key_id == "0x81010099"
        assert args.tpm_powershell == str(tmp_path / "pwsh")

    def test_keygen_rejects_an_unknown_tpm_backend(self) -> None:
        with pytest.raises(SystemExit):
            cli.build_parser().parse_args(
                ["keygen", "--provider", "tpm", "--tpm-backend", "quantum-dongle"]
            )

    def test_keygen_rejects_an_unknown_provider(self) -> None:
        with pytest.raises(SystemExit):
            cli.build_parser().parse_args(["keygen", "--provider", "hardware-presence"])

    def test_keygen_rejects_an_unknown_keystore_backend(self) -> None:
        with pytest.raises(SystemExit):
            cli.build_parser().parse_args(
                ["keygen", "--provider", "os-keystore", "--keystore-backend", "keychain"]
            )

    def test_keygen_accepts_key_path_and_force(self, tmp_path: Path) -> None:
        parser = cli.build_parser()
        args = parser.parse_args(["keygen", "--key-path", str(tmp_path / "k.pem"), "--force"])
        assert args.key_path == str(tmp_path / "k.pem")
        assert args.force is True

    def test_no_subcommand_has_no_func(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args([])
        assert getattr(args, "func", None) is None


class TestKeygenCommand:
    def test_generates_a_key_at_the_given_path(self, tmp_path: Path) -> None:
        key_path = tmp_path / "k.pem"
        rc = cli.main(["keygen", "--key-path", str(key_path)])
        assert rc == 0
        assert key_path.exists()
        require("posix_file_modes")
        assert stat.S_IMODE(key_path.stat().st_mode) == 0o600

    def test_prints_key_id_and_path_not_material(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        key_path = tmp_path / "k.pem"
        rc = cli.main(["keygen", "--key-path", str(key_path)])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["key_path"] == str(key_path)
        assert payload["algorithm"] == "ed25519"
        assert payload["strength"] == "software-file"
        assert payload["key_id"].startswith("ed25519:")
        assert "BEGIN" not in json.dumps(payload)

    def test_refuses_to_overwrite_without_force(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        key_path = tmp_path / "k.pem"
        assert cli.main(["keygen", "--key-path", str(key_path)]) == 0
        capsys.readouterr()
        rc = cli.main(["keygen", "--key-path", str(key_path)])
        assert rc == 1
        err_payload = json.loads(capsys.readouterr().err)
        assert "error" in err_payload

    def test_force_overwrites_an_existing_key(self, tmp_path: Path) -> None:
        key_path = tmp_path / "k.pem"
        assert cli.main(["keygen", "--key-path", str(key_path)]) == 0
        first_bytes = key_path.read_bytes()
        assert cli.main(["keygen", "--key-path", str(key_path), "--force"]) == 0
        assert key_path.read_bytes() != first_bytes


class TestKeygenCliSecureEnclave:
    """``athenaeum-witness keygen --provider secure-enclave``,
    against the real fake-helper executable
    ``tests/test_athenaeum_witness_secure_enclave.py`` owns -- the behavioural
    cases (failure modes, warnings, argv hygiene) live there; this is the
    CLI's own JSON-reporting contract, alongside the existing os-keystore
    coverage in ``tests/test_athenaeum_witness_os_keystore.py``'s
    ``TestKeygenCliOsKeystore``.
    """

    def test_reports_the_key_path_and_strength(
        self, tmp_path: Path, capfd: pytest.CaptureFixture[str]
    ) -> None:
        helper = _write_fake_helper(tmp_path)
        key_path = tmp_path / "keys" / "se.key"
        rc = cli.main(
            [
                "keygen",
                "--provider",
                "secure-enclave",
                "--se-helper",
                str(helper),
                "--key-path",
                str(key_path),
            ]
        )
        assert rc == 0
        payload = json.loads(capfd.readouterr().out)
        assert payload["key_path"] == str(key_path)
        assert payload["strength"] == "hardware-nonexportable"
        assert payload["algorithm"] == "ecdsa-p256-sha256"
        assert payload["key_id"].startswith("ecdsa-p256-sha256:")

    def test_prints_no_key_material_on_stdout_or_stderr(
        self, tmp_path: Path, capfd: pytest.CaptureFixture[str]
    ) -> None:
        helper = _write_fake_helper(tmp_path)
        key_path = tmp_path / "se.key"
        argv = [
            "keygen",
            "--provider",
            "secure-enclave",
            "--se-helper",
            str(helper),
            "--key-path",
            str(key_path),
        ]
        assert cli.main(argv) == 0
        raw_scalar = key_path.read_bytes().hex()
        captured = capfd.readouterr()
        for stream in (captured.out, captured.err):
            assert raw_scalar not in stream

    def test_refuses_an_existing_key_and_exits_1(
        self, tmp_path: Path, capfd: pytest.CaptureFixture[str]
    ) -> None:
        helper = _write_fake_helper(tmp_path)
        key_path = tmp_path / "se.key"
        argv = [
            "keygen",
            "--provider",
            "secure-enclave",
            "--se-helper",
            str(helper),
            "--key-path",
            str(key_path),
        ]
        assert cli.main(argv) == 0
        first = json.loads(capfd.readouterr().out)["key_id"]
        assert cli.main(argv) == 1
        err = capfd.readouterr().err
        assert "already exists" in json.loads(err)["error"]
        # And the existing key is untouched.
        assert cli.main([*argv, "--force"]) == 0
        second = json.loads(capfd.readouterr().out)["key_id"]
        assert first != second

    def test_force_rotates_the_key(
        self, tmp_path: Path, capfd: pytest.CaptureFixture[str]
    ) -> None:
        helper = _write_fake_helper(tmp_path)
        key_path = tmp_path / "se.key"
        argv = [
            "keygen",
            "--provider",
            "secure-enclave",
            "--se-helper",
            str(helper),
            "--key-path",
            str(key_path),
        ]
        assert cli.main(argv) == 0
        first = json.loads(capfd.readouterr().out)["key_id"]
        assert cli.main([*argv, "--force"]) == 0
        second = json.loads(capfd.readouterr().out)["key_id"]
        assert first != second

    def test_an_unreachable_helper_exits_1_with_a_json_error(
        self, tmp_path: Path, capfd: pytest.CaptureFixture[str]
    ) -> None:
        rc = cli.main(
            [
                "keygen",
                "--provider",
                "secure-enclave",
                "--se-helper",
                str(tmp_path / "does-not-exist"),
                "--key-path",
                str(tmp_path / "se.key"),
            ]
        )
        assert rc == 1
        captured = capfd.readouterr()
        assert captured.out == ""
        payload = json.loads(captured.err)
        assert "not installed" in payload["error"]
        assert payload["key_path"] == str(tmp_path / "se.key")

    def test_a_readback_failure_after_a_successful_store_exits_1_honestly(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
    ) -> None:
        """The key IS stored by then (`generate_secure_enclave_key` already
        read it back once internally before returning), so the CLI's own,
        separate `provider.key_id()` call failing afterward must say so
        rather than letting a traceback imply nothing happened -- mirrors
        `tests/test_athenaeum_witness_os_keystore.py`'s
        ``TestKeygenCliReportsAReadBackFailureHonestly``.
        """
        key_path = tmp_path / "se.key"
        key_path.write_bytes(b"\x01" * 32)
        broken_provider = secure_enclave.SecureEnclaveKeyProvider(
            helper_path=tmp_path / "does-not-exist", key_path=key_path
        )
        monkeypatch.setattr(
            secure_enclave,
            "generate_secure_enclave_key",
            lambda helper, key, replace=False: broken_provider,
        )
        rc = cli.main(
            [
                "keygen",
                "--provider",
                "secure-enclave",
                "--se-helper",
                str(tmp_path / "unused"),
                "--key-path",
                str(key_path),
            ]
        )
        assert rc == 1
        captured = capfd.readouterr()
        assert captured.out == ""
        payload = json.loads(captured.err)
        assert "stored but could not be read back" in payload["error"]
        assert payload["key_path"] == str(key_path)

    def test_the_software_file_path_is_unchanged(
        self, tmp_path: Path, capfd: pytest.CaptureFixture[str]
    ) -> None:
        """A regression floor for the default: adding a third tier must
        not move an existing operator's key or change what keygen reports
        for the first two."""
        key_path = tmp_path / "k.pem"
        assert cli.main(["keygen", "--key-path", str(key_path)]) == 0
        payload = json.loads(capfd.readouterr().out)
        assert payload["strength"] == "software-file"
        assert "se_helper" not in payload


class TestKeygenCliTpm:
    """``athenaeum-witness keygen --provider tpm``, against
    the real fake ``tpm2-tools`` suite ``tests/test_athenaeum_witness_tpm.py``
    owns -- the behavioural cases (failure modes, warnings, argv hygiene)
    live there; this is the CLI's own JSON-reporting contract, alongside
    the existing os-keystore / secure-enclave coverage above.
    """

    @pytest.fixture
    def tpm2_env(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        bin_dir = tmp_path / "bin"
        write_fake_tpm2_tools(bin_dir)
        store_dir = tmp_path / "tpm-store"
        store_dir.mkdir()
        monkeypatch.setenv("FAKE_TPM2_STORE", str(store_dir))
        monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
        return store_dir

    def test_a_bad_backend_env_var_is_a_json_error_not_a_traceback(
        self, tpm2_env: Path, monkeypatch: pytest.MonkeyPatch,
        capfd: pytest.CaptureFixture[str]
    ) -> None:
        """`--tpm-backend` is `choices=`-bound, so an unrecognized backend
        name can only arrive through the env var argparse never sees.
        `_keygen_os_keystore` already wraps its resolver's `ValueError` for
        exactly this reason; this pins that `_keygen_tpm` does too, rather
        than letting a typo'd env var reach the operator as a traceback."""
        monkeypatch.setenv("ATHENAEUM_WITNESS_TPM_BACKEND", "not-a-real-backend")
        rc = cli.main(["keygen", "--provider", "tpm", "--harness", "claude-code"])
        assert rc == 1
        err = capfd.readouterr().err
        assert "not-a-real-backend" in err
        assert json.loads(err.strip())["error"]

    def test_reports_the_backend_and_strength(
        self, tpm2_env: Path, capfd: pytest.CaptureFixture[str]
    ) -> None:
        rc = cli.main(
            [
                "keygen",
                "--provider",
                "tpm",
                "--tpm-backend",
                "tpm2-tools",
                "--tpm-key-id",
                "0x81010050",
            ]
        )
        assert rc == 0
        payload = json.loads(capfd.readouterr().out)
        assert payload["tpm_backend"] == "tpm2-tools"
        assert payload["strength"] == "hardware-nonexportable"
        assert payload["algorithm"] == "ecdsa-p256-sha256"
        assert payload["key_id"].startswith("ecdsa-p256-sha256:")

    def test_prints_no_key_material_on_stdout_or_stderr(
        self, tpm2_env: Path, capfd: pytest.CaptureFixture[str]
    ) -> None:
        argv = [
            "keygen",
            "--provider",
            "tpm",
            "--tpm-backend",
            "tpm2-tools",
            "--tpm-key-id",
            "0x81010051",
        ]
        assert cli.main(argv) == 0
        raw_scalar = next(tpm2_env.iterdir()).read_bytes().hex()
        captured = capfd.readouterr()
        for stream in (captured.out, captured.err):
            assert raw_scalar not in stream

    def test_refuses_an_existing_key_and_exits_1(
        self, tpm2_env: Path, capfd: pytest.CaptureFixture[str]
    ) -> None:
        argv = [
            "keygen",
            "--provider",
            "tpm",
            "--tpm-backend",
            "tpm2-tools",
            "--tpm-key-id",
            "0x81010052",
        ]
        assert cli.main(argv) == 0
        first = json.loads(capfd.readouterr().out)["key_id"]
        assert cli.main(argv) == 1
        err = capfd.readouterr().err
        assert "already exists" in json.loads(err)["error"]
        assert cli.main([*argv, "--force"]) == 0
        second = json.loads(capfd.readouterr().out)["key_id"]
        assert first != second

    def test_force_rotates_the_key(
        self, tpm2_env: Path, capfd: pytest.CaptureFixture[str]
    ) -> None:
        argv = [
            "keygen",
            "--provider",
            "tpm",
            "--tpm-backend",
            "tpm2-tools",
            "--tpm-key-id",
            "0x81010053",
        ]
        assert cli.main(argv) == 0
        first = json.loads(capfd.readouterr().out)["key_id"]
        assert cli.main([*argv, "--force"]) == 0
        second = json.loads(capfd.readouterr().out)["key_id"]
        assert first != second

    def test_an_unreachable_backend_exits_1_with_a_json_error(
        self, tmp_path: Path, capfd: pytest.CaptureFixture[str]
    ) -> None:
        rc = cli.main(
            [
                "keygen",
                "--provider",
                "tpm",
                "--tpm-backend",
                "tpm2-tools",
                "--tpm-key-id",
                "0x81010054",
            ]
        )
        assert rc == 1
        captured = capfd.readouterr()
        assert captured.out == ""
        payload = json.loads(captured.err)
        assert "not installed" in payload["error"]
        assert payload["tpm_backend"] == "tpm2-tools"

    def test_a_readback_failure_after_a_successful_store_exits_1_honestly(
        self, tpm2_env: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
    ) -> None:
        """The key IS created by then (`generate_tpm_key` already read it
        back once internally before returning), so the CLI's own, separate
        `provider.key_id()` call failing afterward must say so rather than
        letting a traceback imply nothing happened -- mirrors
        ``TestKeygenCliSecureEnclave``'s own equivalent test."""
        backend = tpm.Tpm2ToolsBackend(handle="0x81010055")
        tpm.generate_tpm_key(backend)
        broken_provider = tpm.TpmKeyProvider(
            tpm.Tpm2ToolsBackend(handle="does-not-exist-handle")
        )
        monkeypatch.setattr(
            tpm, "generate_tpm_key", lambda backend, replace=False: broken_provider
        )
        rc = cli.main(
            [
                "keygen",
                "--provider",
                "tpm",
                "--tpm-backend",
                "tpm2-tools",
                "--tpm-key-id",
                "0x81010056",
            ]
        )
        assert rc == 1
        captured = capfd.readouterr()
        assert captured.out == ""
        payload = json.loads(captured.err)
        assert "created but could not be read back" in payload["error"]
        assert payload["tpm_backend"] == "tpm2-tools"

    def test_the_software_file_path_is_unchanged(
        self, tmp_path: Path, capfd: pytest.CaptureFixture[str]
    ) -> None:
        """A regression floor for the default: adding a fourth tier must
        not move an existing operator's key or change what keygen reports
        for the first two."""
        key_path = tmp_path / "k.pem"
        assert cli.main(["keygen", "--key-path", str(key_path)]) == 0
        payload = json.loads(capfd.readouterr().out)
        assert payload["strength"] == "software-file"
        assert "tpm_backend" not in payload


class TestStatusCommand:
    def test_status_on_empty_ledger(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = cli.main(["status", "--dir", str(tmp_path)])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["seq"] is None
        assert payload["chain_ok"] is True
        assert payload["partitions"] == []
        assert payload["key_strength"] == "none"

    def test_status_reports_head_seq_and_chain_ok(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        for i in range(3):
            ledger.append_line(
                tmp_path,
                kind="turn",
                host_app="claude-code",
                host_version="1",
                hook_version="athenaeum-witness 0.1.0",
                session="s1",
                turn=i,
                prompt_id=f"p{i}",
                prompt_kind="human",
                channel="interactive",
            )
        rc = cli.main(["status", "--dir", str(tmp_path)])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["seq"] == 3
        assert payload["chain_ok"] is True
        assert payload["partitions"] == ledger.list_partitions(tmp_path)

    def test_status_never_prints_digests(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        ledger.append_line(
            tmp_path,
            kind="turn",
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
            session="s1",
            turn=0,
            prompt_id="p0",
            prompt_kind="human",
            prompt_digest=canon.digest(canon.normalize("super secret prompt text")),
            raw_digest=canon.digest("super secret prompt text"),
            channel="interactive",
        )
        rc = cli.main(["status", "--dir", str(tmp_path)])
        assert rc == 0
        out = capsys.readouterr().out
        assert "sha256:" not in out
        payload = json.loads(out)
        assert set(payload.keys()) == {
            "ledger_dir",
            "seq",
            "chain_ok",
            "first_break_seq",
            "partitions",
            "key_strength",
            "duplicate_turn_lines",
            "device_tier",
        }


# ---------------------------------------------------------------------------
# the Claude Code adapter AC — `athenaeum-witness hook claude-code --event session-end`
# ---------------------------------------------------------------------------


class TestHookClaudeCodeSubcommand:
    def test_registered_with_required_event_choice(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args(["hook", "claude-code", "--event", "session-end"])
        assert args.command == "hook"
        assert args.harness_command == "claude-code"
        assert args.event == "session-end"

    def test_unrecognized_event_is_rejected_by_argparse(self) -> None:
        parser = cli.build_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["hook", "claude-code", "--event", "pre-tool-use"])

    def test_every_hook_event_is_registered(self) -> None:
        parser = cli.build_parser()
        for event in ("user-prompt-submit", "session-start", "session-end"):
            assert parser.parse_args(["hook", "claude-code", "--event", event]).event == event

    def test_session_end_writes_a_session_close_line(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(tmp_path))
        monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "cli-sess")
        ledger.append_line(
            tmp_path,
            kind="turn",
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
            session="cli-sess",
            turn=1,
            prompt_id="p1",
            prompt_kind="human",
            channel="interactive",
        )

        rc = cli.main(["hook", "claude-code", "--event", "session-end"])

        assert rc == 0
        lines = list(ledger._iter_lines(tmp_path))
        close_lines = [ln for ln in lines if ln.kind == "session-close"]
        assert len(close_lines) == 1
        assert close_lines[0].session == "cli-sess"
        assert close_lines[0].turns == 1
        assert close_lines[0].turns_witnessed == 1

    def test_session_end_with_no_session_id_env_is_a_noop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(tmp_path))
        monkeypatch.delenv("CLAUDE_CODE_SESSION_ID", raising=False)

        rc = cli.main(["hook", "claude-code", "--event", "session-end"])

        assert rc == 0
        assert ledger.list_partitions(tmp_path) == []


class TestAnchorCommandParsing:
    """Parser-level coverage for ``anchor``. Behavioral
    coverage of the adapters themselves lives in
    ``tests/test_athenaeum_witness_anchor.py`` -- this file only exercises the
    CLI wiring: argument parsing, ledger-line production, and the
    empty-ledger error path. ``opentimestamps`` is genuinely not installed
    in this environment, so every test below sees the OpenTimestamps pass
    degrade to ``status: "failed"`` -- exactly the mandatory-fallback AC
    these tests pin: ``local-clock`` still anchors regardless.
    """

    def test_anchor_subcommand_registered(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args(["anchor", "--subject", "x"])
        assert args.command == "anchor"
        assert args.subject == "x"
        assert args.upgrade is False
        assert args.verify is False
        assert args.block_source is None
        assert args.timeout == 10.0


class TestAnchorCommand:
    def test_anchor_on_an_empty_ledger_without_subject_errors(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = cli.main(["anchor", "--dir", str(tmp_path)])
        assert rc == 1
        err = json.loads(capsys.readouterr().err)
        assert "error" in err

    def test_anchor_with_explicit_subject_always_writes_a_local_clock_line(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = cli.main(["anchor", "--dir", str(tmp_path), "--subject", "my-subject"])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        ops = {r["op"]: r for r in payload["results"]}
        local_result = next(
            r for r in payload["results"] if r["attestation"]["source"] == "local-clock"
        )
        assert local_result["attestation"]["status"] == "complete"
        ots_result = next(
            r for r in payload["results"] if r["attestation"]["source"] == "opentimestamps"
        )
        assert ots_result["attestation"]["status"] == "failed"  # opentimestamps not installed
        assert "verify" not in ops  # --verify was not passed

        # The anchor lines are signed: one session-cert line certifies the
        # anchor session's key first.
        lines = list(ledger._iter_lines(tmp_path))
        assert [line.kind for line in lines] == ["session-cert", "anchor", "anchor"]
        assert all(line.sig and line.session == api.ANCHOR_SESSION for line in lines[1:])
        assert ledger._verify_chain(tmp_path).ok

    def test_anchor_defaults_to_the_chain_head_subject(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        head = ledger.append_line(
            tmp_path,
            kind="turn",
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
            session="s1",
            turn=0,
            prompt_id="p0",
            prompt_kind="human",
            channel="interactive",
        )
        rc = cli.main(["anchor", "--dir", str(tmp_path)])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        expected_subject = f"witness:{head.ledger_id}:{head.seq}"
        assert all(r["subject"] == expected_subject for r in payload["results"])

    def test_verify_flag_adds_a_verify_result_without_an_extra_ledger_line(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        args = [
            "anchor",
            "--dir",
            str(tmp_path),
            "--subject",
            "x",
            "--verify",
            "--block-source",
            "offline",
        ]
        rc = cli.main(args)
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        verify_results = [r for r in payload["results"] if r.get("op") == "verify"]
        assert len(verify_results) == 1
        assert verify_results[0]["verify_result"]["verify_source"] == "offline"

        # verify never appends a ledger line of its own -- still exactly two
        # anchor lines (local-clock + opentimestamps), after the session-cert
        # line that signs them.
        lines = list(ledger._iter_lines(tmp_path))
        assert [line.kind for line in lines] == ["session-cert", "anchor", "anchor"]

    def test_upgrade_flag_is_a_safe_no_op_with_no_prior_ots_attestation(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = cli.main(["anchor", "--dir", str(tmp_path), "--subject", "x", "--upgrade"])
        assert rc == 0
        assert ledger._verify_chain(tmp_path).ok

    def test_repeated_anchor_calls_each_append_their_own_lines(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        for _ in range(2):
            rc = cli.main(["anchor", "--dir", str(tmp_path), "--subject", "x"])
            assert rc == 0
            capsys.readouterr()
        # Four anchor lines; the anchor session's certificate is issued once
        # and reused by the second run.
        kinds = [line.kind for line in ledger._iter_lines(tmp_path)]
        assert kinds.count("anchor") == 4
        assert kinds.count("session-cert") == 1
        assert ledger._verify_chain(tmp_path).ok


class TestDigestForSubjectInvariant:
    """Regression coverage for an earlier review finding #1:
    a subject's digest must be a pure function of the subject, never of
    when it was resolved.
    """

    def test_digest_for_an_explicit_witness_subject_matches_the_lines_own_hash(
        self, tmp_path: Path
    ) -> None:
        first = ledger.append_line(
            tmp_path,
            kind="turn",
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
            session="s1",
            turn=0,
            prompt_id="p0",
            prompt_kind="human",
            channel="interactive",
        )
        subject = f"witness:{first.ledger_id}:{first.seq}"
        digest = api._digest_for_subject(tmp_path, subject)

        assert digest == first.line_hash()
        # The failure mode this guards: hashing the subject STRING instead
        # of resolving the line it names produces a different value.
        assert digest != canon.digest(subject)

    def test_a_subjects_digest_does_not_change_once_the_chain_head_moves_past_it(
        self, tmp_path: Path
    ) -> None:
        first = ledger.append_line(
            tmp_path,
            kind="turn",
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
            session="s1",
            turn=0,
            prompt_id="p0",
            prompt_kind="human",
            channel="interactive",
        )
        subject = f"witness:{first.ledger_id}:{first.seq}"
        digest_while_head = api._digest_for_subject(tmp_path, subject)
        assert digest_while_head == first.line_hash()

        for i in range(1, 4):
            ledger.append_line(
                tmp_path,
                kind="turn",
                host_app="claude-code",
                host_version="1",
                hook_version="athenaeum-witness 0.1.0",
                session="s1",
                turn=i,
                prompt_id=f"p{i}",
                prompt_kind="human",
                channel="interactive",
            )

        digest_after_head_moved = api._digest_for_subject(tmp_path, subject)
        assert digest_after_head_moved == digest_while_head

    def test_a_subject_with_no_matching_ledger_line_falls_back_to_a_string_hash(
        self, tmp_path: Path
    ) -> None:
        digest = api._digest_for_subject(tmp_path, "witness:pw-nonexistent:999")
        assert digest == canon.digest("witness:pw-nonexistent:999")

    def test_an_arbitrary_label_subject_falls_back_to_a_string_hash(self, tmp_path: Path) -> None:
        digest = api._digest_for_subject(tmp_path, "my-custom-subject")
        assert digest == canon.digest("my-custom-subject")


class TestFindLatestPendingOtsAttestation:
    """Unit coverage for the helper :func:`_find_latest_pending_ots_attestation`
    introduces, used by ``--upgrade`` with no ``--subject``."""

    def test_finds_a_pending_subject_even_after_the_chain_head_moved_past_it(
        self, tmp_path: Path
    ) -> None:
        ledger.append_line(
            tmp_path,
            kind="anchor",
            host_app="claude-code",
            host_version="",
            hook_version="athenaeum-witness 0.1.0",
            extra={
                "subject": "witness:pw-x:1",
                "digest": "sha256:" + "aa" * 32,
                "op": "anchor",
                "attestation": {
                    "source": "opentimestamps",
                    "status": "pending",
                    "claimed_time": "t",
                    "proof_path": "anchors/w.ots",
                    "detail": {},
                },
            },
        )
        # Unrelated later activity moves the chain head away from that line.
        ledger.append_line(
            tmp_path,
            kind="turn",
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
            session="s1",
            turn=0,
            prompt_id="p0",
            prompt_kind="human",
            channel="interactive",
        )

        found = api._find_latest_pending_ots_attestation(tmp_path)
        assert found is not None
        subject, digest, att = found
        assert subject == "witness:pw-x:1"
        assert digest == "sha256:" + "aa" * 32
        assert att.status == "pending"

        # The failure mode this guards: resolving from the (now different)
        # chain head instead would name an entirely different subject.
        head_subject, _ = api._resolve_subject_and_digest(tmp_path, None)
        assert head_subject != subject

    def test_a_later_complete_line_for_the_same_subject_clears_it_from_consideration(
        self, tmp_path: Path
    ) -> None:
        for status in ("pending", "complete"):
            ledger.append_line(
                tmp_path,
                kind="anchor",
                host_app="claude-code",
                host_version="",
                hook_version="athenaeum-witness 0.1.0",
                extra={
                    "subject": "witness:pw-x:1",
                    "digest": "sha256:" + "aa" * 32,
                    "op": "anchor",
                    "attestation": {
                        "source": "opentimestamps",
                        "status": status,
                        "claimed_time": "t",
                        "proof_path": "anchors/w.ots",
                        "detail": {},
                    },
                },
            )
        assert api._find_latest_pending_ots_attestation(tmp_path) is None

    def test_returns_none_when_nothing_is_pending(self, tmp_path: Path) -> None:
        assert api._find_latest_pending_ots_attestation(tmp_path) is None


class TestUpgradeFindingsRegression:
    """CLI-level regression coverage for an earlier review, findings #1 and #2."""

    def test_upgrade_without_subject_targets_the_pending_subject_not_the_moved_head(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Finding #1: before the fix, ``--upgrade`` with no ``--subject``
        re-derived the subject from the CURRENT chain head -- which
        anchoring itself had already moved past "alpha" -- so it targeted a
        subject that was never anchored and could never upgrade.
        """
        ns = _install_fake_opentimestamps(monkeypatch)
        url = anchor_mod.DEFAULT_CALENDARS[0]
        ns.submit_responses[url] = lambda digest: ns.Timestamp(
            digest, attestations={ns.PendingAttestation()}
        )

        rc = cli.main(["anchor", "--dir", str(tmp_path), "--subject", "alpha"])
        assert rc == 0
        capsys.readouterr()

        # Unrelated activity moves the chain head away from "alpha".
        ledger.append_line(
            tmp_path,
            kind="turn",
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
            session="s1",
            turn=0,
            prompt_id="p0",
            prompt_kind="human",
            channel="interactive",
        )

        alpha_att = api._find_latest_ots_attestation(tmp_path, "alpha")
        assert alpha_att is not None
        assert alpha_att.status == "pending"
        key = (url, alpha_att.detail["commitment_hex"])
        ns.get_timestamp_responses[key] = lambda commitment: ns.Timestamp(
            commitment, attestations={ns.PendingAttestation()}
        )

        rc = cli.main(["anchor", "--dir", str(tmp_path), "--upgrade"])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        ots_result = next(
            r for r in payload["results"] if r["attestation"]["source"] == "opentimestamps"
        )
        assert ots_result["subject"] == "alpha"
        assert ots_result["op"] == "upgrade"

    def test_upgrade_against_a_complete_attestation_is_a_no_op_and_never_resubmits(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Finding #2: ``--upgrade`` against an already-``complete``
        attestation must report it unchanged, never re-submit. No calendar
        is stubbed here at all -- if the no-op guard did not fire, the
        fallthrough ``ots.anchor()`` call would hit a real (guard-blocked)
        network attempt and degrade to ``status: "failed"``, which is the
        discriminating signal a weaker assertion (e.g. "did not raise")
        would miss.
        """
        subject = "beta"
        complete_detail = {
            "calendar": "https://a.pool.opentimestamps.org",
            "commitment_hex": "bb" * 32,
            "digest_hex": "bb" * 32,
        }
        complete_att = {
            "source": "opentimestamps",
            "status": "complete",
            "claimed_time": "2026-10-28T00:00:00.000Z",
            "proof_path": "anchors/beta.ots",
            "detail": complete_detail,
        }
        ledger.append_line(
            tmp_path,
            kind="anchor",
            host_app="claude-code",
            host_version="",
            hook_version="athenaeum-witness 0.1.0",
            extra={
                "subject": subject,
                "digest": "sha256:" + "bb" * 32,
                "op": "anchor",
                "attestation": complete_att,
            },
        )

        rc = cli.main(["anchor", "--dir", str(tmp_path), "--subject", subject, "--upgrade"])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        ots_result = next(
            r for r in payload["results"] if r["attestation"]["source"] == "opentimestamps"
        )
        assert ots_result["op"] == "upgrade"
        assert ots_result["attestation"]["status"] == "complete"
        assert ots_result["attestation"]["proof_path"] == "anchors/beta.ots"
        assert ots_result["attestation"]["detail"] == complete_detail


# ---------------------------------------------------------------------------
# verify / demo
# ---------------------------------------------------------------------------


class TestVerifySubcommand:
    def test_parser_requires_transcript_and_ledger(self) -> None:
        with pytest.raises(SystemExit):
            cli.build_parser().parse_args(["verify"])

    def test_parses_json_flag(self, tmp_path: Path) -> None:
        args = cli.build_parser().parse_args(
            ["verify", "--transcript", "t.json", "--ledger", str(tmp_path), "--json"]
        )
        assert args.command == "verify"
        assert args.json is True

    def _write_transcript(self, path: Path, records: list[dict]) -> None:
        path.write_text(json.dumps(records), encoding="utf-8")

    def test_exit_0_when_every_human_turn_witnessed(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        ledger.append_line(
            tmp_path,
            kind="turn",
            host_app="claude-code",
            host_version="",
            hook_version="athenaeum-witness 0.1.0",
            session="s1",
            turn=1,
            prompt_id="p1",
            prompt_kind="human",
            prompt_digest=canon.digest(canon.normalize("hello")),
            raw_digest=canon.digest("hello"),
            prompt_chars=5,
            channel="interactive",
        )
        transcript = tmp_path / "t.json"
        self._write_transcript(
            transcript, [{"role": "human", "text": "hello", "session": "s1", "prompt_id": "p1"}]
        )
        rc = cli.main(["verify", "--transcript", str(transcript), "--ledger", str(tmp_path)])
        assert rc == 0
        out = capsys.readouterr().out
        assert "witnessed" in out

    def test_exit_1_when_a_human_turn_is_not_witnessed(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        transcript = tmp_path / "t.json"
        self._write_transcript(
            transcript, [{"role": "human", "text": "ghost", "session": "s1", "prompt_id": "p1"}]
        )
        rc = cli.main(["verify", "--transcript", str(transcript), "--ledger", str(tmp_path)])
        assert rc == 1

    def test_json_output_shape(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        transcript = tmp_path / "t.json"
        self._write_transcript(
            transcript, [{"role": "machine", "text": "<task-notification>x</task-notification>"}]
        )
        rc = cli.main(
            ["verify", "--transcript", str(transcript), "--ledger", str(tmp_path), "--json"]
        )
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is True
        assert payload["verdicts"][0]["verdict"] == "machine-authored"


class TestDemoSubcommand:
    def test_parser_defaults(self, tmp_path: Path) -> None:
        args = cli.build_parser().parse_args(["demo"])
        assert args.command == "demo"
        assert args.synthetic is False
        assert args.transcript is None
        assert args.out == "demo.html"

    def test_synthetic_mode_writes_html_with_no_script_tag(self, tmp_path: Path) -> None:
        out = tmp_path / "demo.html"
        rc = cli.main(["demo", "--out", str(out)])
        assert rc == 0
        text = out.read_text(encoding="utf-8")
        assert "<script" not in text.lower()
        assert "Verified transcript" in text
        assert "Tampered transcript" in text

    def test_real_mode_requires_ledger(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        transcript = tmp_path / "t.json"
        transcript.write_text(json.dumps([{"role": "human", "text": "hi"}]), encoding="utf-8")
        rc = cli.main(["demo", "--transcript", str(transcript), "--out", str(tmp_path / "d.html")])
        assert rc == 2

    def test_synthetic_and_transcript_are_mutually_exclusive(self, tmp_path: Path) -> None:
        transcript = tmp_path / "t.json"
        transcript.write_text(json.dumps([{"role": "human", "text": "hi"}]), encoding="utf-8")
        rc = cli.main(
            [
                "demo",
                "--synthetic",
                "--transcript",
                str(transcript),
                "--ledger",
                str(tmp_path),
                "--out",
                str(tmp_path / "d.html"),
            ]
        )
        assert rc == 2

    def test_real_mode_writes_mode_0600_and_warns_on_stderr(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        ledger.append_line(
            tmp_path,
            kind="turn",
            host_app="claude-code",
            host_version="",
            hook_version="athenaeum-witness 0.1.0",
            session="s1",
            turn=1,
            prompt_id="p1",
            prompt_kind="human",
            prompt_digest=canon.digest(canon.normalize("hi")),
            raw_digest=canon.digest("hi"),
            prompt_chars=2,
            channel="interactive",
        )
        transcript = tmp_path / "t.json"
        transcript.write_text(
            json.dumps([{"role": "human", "text": "hi", "session": "s1", "prompt_id": "p1"}]),
            encoding="utf-8",
        )
        out = tmp_path / "real-demo.html"
        rc = cli.main(
            [
                "demo",
                "--transcript",
                str(transcript),
                "--ledger",
                str(tmp_path),
                "--out",
                str(out),
            ]
        )
        assert rc == 0
        require("posix_file_modes")
        assert stat.S_IMODE(out.stat().st_mode) == 0o600
        err = capsys.readouterr().err
        assert "do not publish" in err.lower()
        assert "real" in err.lower()


class TestClearAppendOnlyBestEffort:
    """An earlier review finding #3: a throwaway synthetic-demo ledger
    may get `chattr +a`'d by `ledger.append_line` on a host that actually
    has the capability to make it stick, which then makes a plain
    `shutil.rmtree` of the temp dir raise `PermissionError`. This container
    does not have that capability (chattr silently no-ops here), so these
    tests exercise the mechanism directly via a stubbed `subprocess.run`
    rather than relying on a real immutable file.

    They still drive `cli._clear_append_only_best_effort`, which is the
    contract callers depend on, but the cleanup-guard change moved the implementation
    next to the apply path it undoes, so the `sys.platform` and
    `subprocess.run` they stub are now `ledger`'s -- patching `cli`'s would
    silently stub nothing and assert over an empty call list.
    """

    def test_invokes_chattr_minus_a_on_linux_for_every_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "2026-01.jsonl").write_text("{}\n", encoding="utf-8")
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / "ledger.lock").write_text("", encoding="utf-8")

        calls: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(ledger.sys, "platform", "linux")
        monkeypatch.setattr(ledger.subprocess, "run", fake_run)

        cli._clear_append_only_best_effort(tmp_path)

        assert len(calls) == 2
        for cmd in calls:
            assert cmd[:2] == ["chattr", "-a"]

    def test_invokes_chflags_nouappnd_on_macos(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "2026-01.jsonl").write_text("{}\n", encoding="utf-8")
        calls: list[list[str]] = []
        monkeypatch.setattr(ledger.sys, "platform", "darwin")
        monkeypatch.setattr(
            ledger.subprocess,
            "run",
            lambda cmd, **kw: (calls.append(cmd), subprocess.CompletedProcess(cmd, 0))[1],
        )

        cli._clear_append_only_best_effort(tmp_path)

        assert calls == [["chflags", "nouappnd", str(tmp_path / "2026-01.jsonl")]]

    def test_is_a_noop_on_an_unsupported_platform(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "2026-01.jsonl").write_text("{}\n", encoding="utf-8")
        calls: list[list[str]] = []
        monkeypatch.setattr(ledger.sys, "platform", "win32")
        monkeypatch.setattr(ledger.subprocess, "run", lambda cmd, **kw: calls.append(cmd))

        cli._clear_append_only_best_effort(tmp_path)

        assert calls == []

    def test_tolerates_a_missing_chattr_binary(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "2026-01.jsonl").write_text("{}\n", encoding="utf-8")
        monkeypatch.setattr(ledger.sys, "platform", "linux")

        def raising_run(cmd: list[str], **kwargs: object) -> None:
            raise FileNotFoundError("chattr: command not found")

        monkeypatch.setattr(ledger.subprocess, "run", raising_run)

        cli._clear_append_only_best_effort(tmp_path)  # must not raise

    def test_demo_synthetic_mode_clears_attributes_before_cleanup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """End-to-end: `athenaeum-witness demo` (synthetic) must call the
        clearing helper before its temp ledger directory is removed, so the
        fix is actually wired into the command, not just unit-tested in
        isolation."""
        calls: list[Path] = []
        original = cli._clear_append_only_best_effort

        def spy(root: Path) -> None:
            calls.append(root)
            original(root)

        monkeypatch.setattr(cli, "_clear_append_only_best_effort", spy)
        out = tmp_path / "demo.html"
        rc = cli.main(["demo", "--out", str(out)])
        assert rc == 0
        assert len(calls) == 1
        assert not calls[0].exists()  # cleaned up afterward


class TestMissingSignExtra:
    """On a bare install (no ``cryptography``), ``keygen`` and ``demo
    --synthetic`` exit 1 with an install hint on stderr instead of an
    uncaught ``ModuleNotFoundError`` traceback."""

    @staticmethod
    def _hide_cryptography(monkeypatch: pytest.MonkeyPatch) -> None:
        import sys

        loaded = [m for m in sys.modules if m.startswith("cryptography.")]
        for name in loaded:
            monkeypatch.setitem(sys.modules, name, None)
        monkeypatch.setitem(sys.modules, "cryptography", None)

    def test_keygen_prints_install_hint(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        self._hide_cryptography(monkeypatch)
        key_path = tmp_path / "k.pem"
        rc = cli.main(["keygen", "--key-path", str(key_path)])
        assert rc == 1
        err = json.loads(capsys.readouterr().err.strip().splitlines()[-1])
        assert err["hint"] == "pip install cryptography"
        assert not key_path.exists()

    def test_demo_synthetic_prints_install_hint(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        self._hide_cryptography(monkeypatch)
        out = tmp_path / "demo.html"
        rc = cli.main(["demo", "--synthetic", "--out", str(out)])
        assert rc == 1
        err = json.loads(capsys.readouterr().err.strip().splitlines()[-1])
        assert err["hint"] == "pip install cryptography"
        assert not out.exists()

    def test_unrelated_missing_module_still_raises(self) -> None:
        exc = ModuleNotFoundError("No module named 'cryptographyx'", name="cryptographyx")
        assert cli._is_missing_cryptography(exc) is False


# ---------------------------------------------------------------------------
# hook claude-code: the standalone per-turn hook command
# ---------------------------------------------------------------------------


def _feed_stdin(monkeypatch: pytest.MonkeyPatch, data: bytes) -> None:
    import io
    import sys

    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data), encoding="utf-8"))


class TestHookCommandNeverFails:
    @pytest.mark.parametrize(
        "stdin",
        [b"", b"{not json", b"\xff\xfe\x00garbage", b"[1, 2, 3]", b'"a string"', b"null"],
    )
    def test_malformed_stdin_exits_0_with_empty_stdout(
        self,
        stdin: bytes,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(tmp_path))
        _feed_stdin(monkeypatch, stdin)
        rc = cli.main(["hook", "claude-code", "--event", "user-prompt-submit"])
        assert rc == 0
        assert capsys.readouterr().out == ""

    def test_valid_stdin_appends_a_signed_turn_line(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(tmp_path))
        payload = {"prompt": "hello", "session_id": "s-hook", "prompt_id": "p-hook"}
        _feed_stdin(monkeypatch, json.dumps(payload).encode())
        assert cli.main(["hook", "claude-code", "--event", "user-prompt-submit"]) == 0
        assert capsys.readouterr().out == ""
        turns = [ln for ln in ledger._iter_lines(tmp_path) if ln.kind == "turn"]
        assert len(turns) == 1
        assert turns[0].prompt_id == "p-hook" and turns[0].session == "s-hook"
        assert turns[0].prompt_digest == canon.digest(canon.normalize("hello"))
        assert turns[0].key.error is None

    def test_a_failure_exits_0_and_warns_once_a_day(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from athenaeum_witness.harness import claude_code

        def boom(raw: str, env: object) -> None:
            raise OSError("ledger directory is read-only")

        monkeypatch.setattr(claude_code, "_record_turn", boom)
        for _ in range(2):
            _feed_stdin(monkeypatch, b'{"prompt": "x"}')
            assert cli.main(["hook", "claude-code", "--event", "user-prompt-submit"]) == 0
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err.count("hook claude-code --event user-prompt-submit failed") == 1
        assert "ledger directory is read-only" in captured.err

    def test_stdout_written_inside_the_hook_is_swallowed(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from athenaeum_witness.harness import claude_code

        monkeypatch.setattr(claude_code, "_record_turn", lambda raw, env: print("leak"))
        _feed_stdin(monkeypatch, b"{}")
        assert cli.main(["hook", "claude-code", "--event", "user-prompt-submit"]) == 0
        assert capsys.readouterr().out == ""

    def test_session_end_takes_the_session_from_stdin(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(tmp_path))
        monkeypatch.delenv("CLAUDE_CODE_SESSION_ID", raising=False)
        _feed_stdin(monkeypatch, b'{"session_id": "from-stdin", "hook_event_name": "SessionEnd"}')
        assert cli.main(["hook", "claude-code", "--event", "session-end"]) == 0
        assert capsys.readouterr().out == ""
        closes = [ln for ln in ledger._iter_lines(tmp_path) if ln.kind == "session-close"]
        assert [ln.session for ln in closes] == ["from-stdin"]


class TestStatusWarnsOnDoubleRegistration:
    def _turn(self, path: Path, prompt_id: str, text: str, ts: str | None = None) -> None:
        ledger.append_line(
            path,
            ts=ts,
            kind="turn",
            host_app="claude-code",
            host_version="",
            hook_version="t",
            session="s1",
            turn=1,
            prompt_id=prompt_id,
            prompt_kind="human",
            prompt_digest=canon.digest(canon.normalize(text)),
            raw_digest=canon.digest(text),
            channel="interactive",
        )

    def test_two_lines_for_the_same_prompt_warn(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        self._turn(tmp_path, "p1", "hello")
        self._turn(tmp_path, "p1", "hello")
        assert cli.main(["status", "--dir", str(tmp_path)]) == 0
        captured = capsys.readouterr()
        assert json.loads(captured.out)["duplicate_turn_lines"] == 1
        assert "registered twice" in captured.err

    def test_the_same_prompt_typed_again_later_does_not_warn(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # "continue" queued mid-turn reuses the prompt id, but not 5 s apart.
        self._turn(tmp_path, "p1", "continue", ts="2026-11-29T10:00:00.000Z")
        self._turn(tmp_path, "p1", "continue", ts="2026-11-29T10:00:30.000Z")
        assert cli.main(["status", "--dir", str(tmp_path)]) == 0
        captured = capsys.readouterr()
        assert json.loads(captured.out)["duplicate_turn_lines"] == 0
        assert "registered twice" not in captured.err

    def test_two_lines_within_the_window_warn(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        self._turn(tmp_path, "p1", "continue", ts="2026-11-29T10:00:00.000Z")
        self._turn(tmp_path, "p1", "continue", ts="2026-11-29T10:00:00.350Z")
        assert cli.main(["status", "--dir", str(tmp_path)]) == 0
        assert json.loads(capsys.readouterr().out)["duplicate_turn_lines"] == 1

    def test_a_reused_prompt_id_for_a_different_prompt_does_not_warn(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # The harness reuses a prompt id when a prompt is typed mid-turn.
        self._turn(tmp_path, "p1", "hello")
        self._turn(tmp_path, "p1", "and another thing")
        assert cli.main(["status", "--dir", str(tmp_path)]) == 0
        captured = capsys.readouterr()
        assert json.loads(captured.out)["duplicate_turn_lines"] == 0
        assert "registered twice" not in captured.err


# ---------------------------------------------------------------------------
# verify --transcript <claude-code jsonl>
# ---------------------------------------------------------------------------

_SESSION = "11111111-2222-3333-4444-555555555555"


def _user_record(prompt_id: str | None, content: object, **extra: object) -> dict:
    record: dict = {
        "type": "user",
        "sessionId": _SESSION,
        "uuid": f"u-{prompt_id}",
        "message": {"role": "user", "content": content},
    }
    if prompt_id is not None:
        record["promptId"] = prompt_id
    record.update(extra)
    return record


@pytest.fixture
def cc_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict:
    """A ledger written by the real hook and a Claude Code transcript of the
    same session with one record of each verdict."""
    from athenaeum_witness import statements
    from athenaeum_witness.harness import claude_code

    ledger_dir = tmp_path / "ledger"
    monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(ledger_dir))
    env = {"CLAUDE_CODE_ENTRYPOINT": "cli"}

    def hook(prompt: str, prompt_id: str) -> None:
        payload = {"prompt": prompt, "session_id": _SESSION, "prompt_id": prompt_id}
        assert claude_code._record_turn(json.dumps(payload), env) is not None

    hook("first prompt, signed", "p-signed")
    hook("/review the diff", "p-slash")
    hook("what I really typed", "p-edited")
    monkeypatch.setenv("ATHENAEUM_WITNESS_KEY_PROVIDER", "none")
    hook("written with signing off", "p-unsigned")
    monkeypatch.delenv("ATHENAEUM_WITNESS_KEY_PROVIDER")

    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps(statements.make_enrolment("test laptop")), encoding="utf-8")

    lines = [
        {"type": "summary", "summary": "not a record"},
        _user_record("p-signed", "first prompt, signed"),
        {"type": "assistant", "message": {"role": "assistant", "content": "ok"}},
        _user_record(
            "p-signed",
            [{"type": "tool_result", "tool_use_id": "t1", "content": "tool output"}],
        ),
        _user_record("p-meta", [{"type": "text", "text": "skill body"}], isMeta=True),
        _user_record(
            "p-slash",
            "<command-message>review</command-message>\n<command-name>/review</command-name>\n"
            "<command-args>the diff</command-args>",
        ),
        _user_record("p-edited", "what the transcript now claims"),
        _user_record("p-unsigned", "written with signing off"),
        _user_record("p-inserted", "a prompt nobody typed"),
    ]
    transcript = tmp_path / "session.jsonl"
    transcript.write_text("\n".join(json.dumps(r) for r in lines) + "\n{torn", encoding="utf-8")
    return {"ledger": ledger_dir, "keys": keys, "transcript": transcript, "lines": lines}


class TestVerifyClaudeCodeTranscript:
    def _run(self, cc: dict, *extra: str) -> list[str]:
        return [
            "verify",
            "--transcript",
            str(cc["transcript"]),
            "--ledger",
            str(cc["ledger"]),
            *extra,
        ]

    def test_reports_signed_unsigned_and_tampered_distinctly(
        self, cc_fixture: dict, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = cli.main(self._run(cc_fixture, "--keys", str(cc_fixture["keys"]), "--json"))
        assert rc == 1
        report = json.loads(capsys.readouterr().out)
        verdicts = {r["prompt_id"]: r["verdict"] for r in report["records"]}
        assert verdicts == {
            "p-signed": "signed",
            "p-slash": "signed",
            "p-edited": "tampered",
            "p-unsigned": "unsigned",
            "p-inserted": "not-witnessed",
        }
        by_id = {r["prompt_id"]: r for r in report["records"]}
        assert by_id["p-edited"]["reasons"] == ["prompt-digest-mismatch"]
        assert by_id["p-unsigned"]["reasons"] == ["unsigned-line"]
        assert by_id["p-signed"]["storage_declared"] == "file"
        assert by_id["p-signed"]["storage_enrolled"] == "file"
        assert report["chain_ok"] is True and report["ok"] is False

    def test_text_output_has_one_line_per_record_and_no_prompt_text(
        self, cc_fixture: dict, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert cli.main(self._run(cc_fixture, "--keys", str(cc_fixture["keys"]))) == 1
        out = capsys.readouterr().out.splitlines()
        assert [line.split()[1] for line in out[:-1]] == [
            "signed",
            "signed",
            "tampered",
            "unsigned",
            "not-witnessed",
        ]
        assert out[-1].startswith("FAILED: 2 signed, 1 unsigned, 1 tampered, 1 not-witnessed")
        joined = "\n".join(out)
        for record in cc_fixture["lines"]:
            content = record.get("message", {}).get("content")
            if isinstance(content, str) and record.get("type") == "user":
                assert content not in joined

    def test_without_keys_trusts_the_local_device_key(
        self, cc_fixture: dict, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cli.main(self._run(cc_fixture, "--json"))
        captured = capsys.readouterr()
        assert "trusting this account's device key" in captured.err
        verdicts = [r["verdict"] for r in json.loads(captured.out)["records"]]
        assert verdicts[0] == "signed"

    def test_a_key_not_enrolled_is_unknown_key(
        self, cc_fixture: dict, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from athenaeum_witness import statements

        other = tmp_path / "other-keys.json"
        other.write_text(
            json.dumps([statements.make_enrolment("other", config_dir=tmp_path / "other")]),
            encoding="utf-8",
        )
        cli.main(self._run(cc_fixture, "--keys", str(other), "--json"))
        by_id = {r["prompt_id"]: r for r in json.loads(capsys.readouterr().out)["records"]}
        assert by_id["p-signed"]["verdict"] == "unknown-key"
        assert by_id["p-edited"]["verdict"] == "tampered"

    def test_a_forged_signature_is_tampered(
        self, cc_fixture: dict, capsys: pytest.CaptureFixture[str]
    ) -> None:
        part = next(cc_fixture["ledger"].glob("*.jsonl"))
        lines = part.read_bytes().split(b"\n")
        for i, raw in enumerate(lines):
            if b'"p-signed"' in raw:
                obj = json.loads(raw)
                obj["prompt_chars"] = obj["prompt_chars"] + 1  # still canonical, no longer signed
                lines[i] = canon.canonical_json(obj)
        ledger.clear_append_only_protection_under(cc_fixture["ledger"])
        part.write_bytes(b"\n".join(lines))
        cli.main(self._run(cc_fixture, "--keys", str(cc_fixture["keys"]), "--json"))
        report = json.loads(capsys.readouterr().out)
        first = report["records"][0]
        assert first["verdict"] == "tampered"
        assert "bad-line-signature" in first["reasons"]
        assert report["chain_ok"] is False

    def test_every_record_signed_exits_0(
        self, cc_fixture: dict, capsys: pytest.CaptureFixture[str]
    ) -> None:
        transcript = cc_fixture["transcript"]
        transcript.write_text(
            json.dumps(_user_record("p-signed", "first prompt, signed")) + "\n", encoding="utf-8"
        )
        rc = cli.main(self._run(cc_fixture, "--keys", str(cc_fixture["keys"])))
        assert rc == 0
        assert capsys.readouterr().out.splitlines()[-1] == "ok: 1 signed; chain ok"

    def test_a_record_repeated_is_tampered(
        self, cc_fixture: dict, capsys: pytest.CaptureFixture[str]
    ) -> None:
        record = json.dumps(_user_record("p-signed", "first prompt, signed"))
        cc_fixture["transcript"].write_text(f"{record}\n{record}\n", encoding="utf-8")
        cli.main(self._run(cc_fixture, "--keys", str(cc_fixture["keys"]), "--json"))
        records = json.loads(capsys.readouterr().out)["records"]
        assert [r["verdict"] for r in records] == ["signed", "tampered"]
        assert records[1]["reasons"] == ["replayed-line"]

    def test_the_same_prompt_witnessed_twice_matches_two_lines(
        self, cc_fixture: dict, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from athenaeum_witness.harness import claude_code

        env = {"CLAUDE_CODE_ENTRYPOINT": "cli"}
        for _ in range(2):  # queued mid-turn: the harness reuses the prompt id
            payload = {"prompt": "continue", "session_id": _SESSION, "prompt_id": "p-q"}
            assert claude_code._record_turn(json.dumps(payload), env) is not None
            payload = {"prompt": "yes", "session_id": _SESSION}
            assert claude_code._record_turn(json.dumps(payload), env) is not None
        records = [
            _user_record("p-q", "continue"),
            _user_record("p-q", "continue"),
            _user_record(None, "yes"),
            _user_record(None, "yes"),
            _user_record(None, "yes"),
        ]
        cc_fixture["transcript"].write_text(
            "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
        )
        cli.main(self._run(cc_fixture, "--keys", str(cc_fixture["keys"]), "--json"))
        got = json.loads(capsys.readouterr().out)["records"]
        assert [r["verdict"] for r in got] == ["signed", "signed", "signed", "signed", "tampered"]
        assert got[0]["seq"] != got[1]["seq"] and got[2]["seq"] != got[3]["seq"]
        assert got[4]["reasons"] == ["replayed-line"]

    def test_bad_keys_file_exits_2(
        self, cc_fixture: dict, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bad = tmp_path / "bad.json"
        enrolment = json.loads(cc_fixture["keys"].read_text(encoding="utf-8"))
        enrolment["label"] = "edited after signing"
        bad.write_text(json.dumps(enrolment), encoding="utf-8")
        assert cli.main(self._run(cc_fixture, "--keys", str(bad))) == 2
        assert "statement 1" in capsys.readouterr().err

    def test_missing_transcript_exits_2(self, tmp_path: Path) -> None:
        assert cli.main(["verify", "--transcript", str(tmp_path / "nope.jsonl")]) == 2

    def test_ledger_defaults_to_the_hook_ledger(
        self, cc_fixture: dict, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # ATHENAEUM_WITNESS_DIR (set by the fixture) is where the hook wrote.
        argv = ["verify", "--transcript", str(cc_fixture["transcript"]), "--json"]
        cli.main(argv)
        records = json.loads(capsys.readouterr().out)["records"]
        assert records[0]["seq"] is not None


class TestDemoV2:
    def test_synthetic_demo_html_contains_a_verified_v2_line(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        out = tmp_path / "demo.html"
        assert cli.main(["demo", "--synthetic", "--out", str(out)]) == 0
        page = out.read_text(encoding="utf-8")
        assert "Ledger lines (format v2)" in page
        assert "<strong>verify_line: verified" in page
        start = page.index('<pre class="text v2-line">') + len('<pre class="text v2-line">')
        shown = page[start : page.index("</pre>", start)]
        line = json.loads(shown.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&"))
        assert line["v"] == 2 and line["kind"] == "turn"
        assert line["key"]["cert"]["storage"]["tier"] == "file"
        assert "sig" in line


class TestClaudeCodeTranscriptRecords:
    def test_record_selection(self, tmp_path: Path) -> None:
        from athenaeum_witness import verify

        lines = [
            _user_record("a", [{"type": "text", "text": "one"}, {"type": "text", "text": "two"}]),
            _user_record("b", [{"type": "image", "source": {}}]),
            _user_record("c", "summary", isCompactSummary=True),
            _user_record("d", "<local-command-stdout>ok</local-command-stdout>"),
            _user_record("e", "sub-agent prompt", isSidechain=True),
            _user_record("f", ["not a block"]),
            {"type": "user", "message": "not a message"},
            [1, 2],
        ]
        path = tmp_path / "t.jsonl"
        path.write_text("\n".join(json.dumps(r) for r in lines) + "\n\n", encoding="utf-8")
        records = verify.load_claude_code_transcript(path)
        got = [(r["prompt_id"], r["text"], r["line_no"]) for r in records]
        assert got == [("a", "one\ntwo", 1)]

    def test_a_record_without_prompt_id_matches_by_session_and_digest(
        self, cc_fixture: dict, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cc_fixture["transcript"].write_text(
            json.dumps(_user_record(None, "first prompt, signed")) + "\n", encoding="utf-8"
        )
        rc = cli.main(
            ["verify", "--transcript", str(cc_fixture["transcript"]),
             "--ledger", str(cc_fixture["ledger"]), "--keys", str(cc_fixture["keys"])]
        )
        assert rc == 0
        assert capsys.readouterr().out.startswith("0: signed")

    def test_keys_file_one_statement_per_line(
        self, cc_fixture: dict, tmp_path: Path
    ) -> None:
        from athenaeum_witness import statements, verify

        enrolment = json.loads(cc_fixture["keys"].read_text(encoding="utf-8"))
        other = statements.make_enrolment("other", config_dir=tmp_path / "other")
        path = tmp_path / "keys.jsonl"
        path.write_text(f"{json.dumps(enrolment)}\n\n{json.dumps(other)}\n", encoding="utf-8")
        keys = verify.load_trusted_keys(path)
        expected = [enrolment["device"]["key_id"], other["device"]["key_id"]]
        assert [k.key_id for k in keys] == expected
        assert {k.storage for k in keys} == {"file"}
        path.write_text(f"{json.dumps(enrolment)}\nnot json\n", encoding="utf-8")
        with pytest.raises(ValueError, match="line 2"):
            verify.load_trusted_keys(path)
