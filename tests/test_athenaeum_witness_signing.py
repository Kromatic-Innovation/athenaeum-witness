# SPDX-License-Identifier: Apache-2.0
"""Tests for athenaeum_witness.signing.

Every path builds filesystem paths from ``tmp_path`` and monkeypatched env
vars only -- never a hardcoded machine-specific home-directory literal (the
public-safe-lint gate rejects that shape even in test fixtures).
"""

from __future__ import annotations

import base64
import builtins
import hashlib
import json
import logging
import os
import stat
from pathlib import Path

import pytest

from athenaeum_witness import canon, cli, ledger, signing
from tests.env_contract import require

# ---------------------------------------------------------------------------
# Protocol shape
# ---------------------------------------------------------------------------


class TestProtocolCompatibility:
    def test_key_provider_is_structurally_a_key_provider_like(self) -> None:
        """Every KeyProvider must satisfy ledger.KeyProviderLike (the
        minimal shape the ledger actually calls) -- asserted with
        isinstance, not left to inspection."""
        provider = signing.NoneKeyProvider()
        assert isinstance(provider, signing.KeyProvider)
        assert isinstance(provider, ledger.KeyProviderLike)

    def test_software_file_provider_also_satisfies_both(self, tmp_path: Path) -> None:
        provider = signing.SoftwareFileKeyProvider(tmp_path / "k.pem")
        assert isinstance(provider, signing.KeyProvider)
        assert isinstance(provider, ledger.KeyProviderLike)

    def test_key_provider_has_public_key_that_key_provider_like_lacks(self) -> None:
        assert not hasattr(ledger.KeyProviderLike, "public_key")
        provider = signing.NoneKeyProvider()
        assert provider.public_key() == b""


# ---------------------------------------------------------------------------
# key_id parity with the upstream receipt sealer's derive_key_id
# ---------------------------------------------------------------------------


def _reference_derive_key_id(public_key_raw: bytes) -> str:
    """FROZEN verbatim copy of ``athenaeum.receipt_sealers.derive_key_id``.

    athenaeum-witness must not import that project, but its Ed25519 key ids must
    stay identical to it, so the reference is pinned here. Changing this copy
    is a key-id format break, not a refactor.
    """
    return f"ed25519:{hashlib.sha256(public_key_raw).hexdigest()[:16]}"


class TestDeriveKeyIdParity:
    @pytest.mark.parametrize(
        "raw",
        (
            b"\x00" * 32,
            b"\xff" * 32,
            bytes(range(32)),
        ),
    )
    def test_matches_receipt_sealers_derive_key_id(self, raw: bytes) -> None:
        assert signing.derive_key_id(raw, "ed25519") == _reference_derive_key_id(raw)

    def test_shape(self) -> None:
        key_id = signing.derive_key_id(b"\x01" * 32, "ed25519")
        assert key_id.startswith("ed25519:")
        assert len(key_id) == len("ed25519:") + 16

    def test_parity_is_not_vacuous(self) -> None:
        raw = b"\x42" * 32
        mine = signing.derive_key_id(raw, "ed25519")
        theirs = _reference_derive_key_id(raw)
        assert mine == theirs
        assert mine != signing.derive_key_id(b"\x43" * 32, "ed25519")


# ---------------------------------------------------------------------------
# Strength vocabulary and presence_required
# ---------------------------------------------------------------------------


class TestStrengthVocabulary:
    def test_vocabulary_order(self) -> None:
        assert signing.STRENGTHS == (
            "none",
            "software-file",
            "os-keystore",
            "hardware-nonexportable",
            "hardware-presence",
        )

    def test_none_adapter_presence_required_false(self) -> None:
        assert signing.NoneKeyProvider().presence_required() is False

    def test_software_file_adapter_presence_required_false(self, tmp_path: Path) -> None:
        assert signing.SoftwareFileKeyProvider(tmp_path / "k.pem").presence_required() is False

    def test_none_adapter_strength(self) -> None:
        assert signing.NoneKeyProvider().strength() == "none"

    def test_software_file_adapter_strength(self, tmp_path: Path) -> None:
        assert signing.SoftwareFileKeyProvider(tmp_path / "k.pem").strength() == "software-file"

    def test_none_adapter_never_signs(self) -> None:
        with pytest.raises(ledger.KeyUnavailable):
            signing.NoneKeyProvider().sign(b"payload")


# ---------------------------------------------------------------------------
# software-file round trip
# ---------------------------------------------------------------------------


class TestSoftwareFileRoundTrip:
    def test_generate_write_sign_verify(self, tmp_path: Path) -> None:
        provider = signing.generate_and_write_key(tmp_path / "k.pem")
        sig = provider.sign(b"hello world")
        assert signing.verify_signature(b"hello world", sig, provider.public_key(), "ed25519")

    def test_altering_payload_invalidates_signature(self, tmp_path: Path) -> None:
        provider = signing.generate_and_write_key(tmp_path / "k.pem")
        sig = provider.sign(b"hello world")
        assert not signing.verify_signature(b"hello WORLD", sig, provider.public_key(), "ed25519")

    def test_round_trip_through_append_line_and_verify_chain(self, tmp_path: Path) -> None:
        provider = signing.generate_and_write_key(tmp_path / "k.pem")
        ledger_dir = tmp_path / "ledger"
        line = ledger.append_line(
            ledger_dir,
            kind="turn",
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
            session="s1",
            turn=0,
            prompt_id="p0",
            prompt_kind="human",
            prompt_digest=canon.digest(canon.normalize("hi")),
            raw_digest=canon.digest("hi"),
            prompt_chars=2,
            channel="interactive",
            resumed=False,
            key_provider=provider,
        )
        assert line.key.strength == "software-file"
        assert line.sig is not None
        verification = ledger._verify_chain(
            ledger_dir, public_keys={provider.key_id(): provider.public_key()}
        )
        assert verification.ok
        assert verification.signed_lines == 1
        assert verification.unsigned_lines == 0
        assert verification.unverified_signed_lines == 0
        assert verification.invalid_signature_seqs == ()

    def test_altering_a_single_field_invalidates_the_signature(self, tmp_path: Path) -> None:
        """AC: 'A software-file round-trip verifies. Altering a single
        field invalidates the signature.'"""
        provider = signing.generate_and_write_key(tmp_path / "k.pem")
        ledger_dir = tmp_path / "ledger"
        ledger.append_line(
            ledger_dir,
            kind="turn",
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
            session="s1",
            turn=0,
            prompt_id="p0",
            prompt_kind="human",
            prompt_digest=canon.digest(canon.normalize("hi")),
            raw_digest=canon.digest("hi"),
            prompt_chars=2,
            channel="interactive",
            resumed=False,
            key_provider=provider,
        )
        partition = next(ledger_dir.glob("*.jsonl"))
        raw = partition.read_text(encoding="utf-8")
        tampered = raw.replace('"resumed":false', '"resumed":true')
        assert tampered != raw, "the fixture did not actually change anything"
        # Clear whatever append-only protection `ledger.append_line` applied
        # to this partition before rewriting it, mirroring
        # `cli._clear_append_only_best_effort` -- without this, the rewrite
        # below raises PermissionError on a host that enforces the flag
        # (stock macOS; see the append-only enforcement fix cause 1).
        cli._clear_append_only_best_effort(ledger_dir)
        partition.write_text(tampered, encoding="utf-8")

        verification = ledger._verify_chain(
            ledger_dir, public_keys={provider.key_id(): provider.public_key()}
        )
        assert verification.invalid_signature_seqs == (1,)


# ---------------------------------------------------------------------------
# Degrade paths: missing key file / cryptography absent
# ---------------------------------------------------------------------------


class TestSoftwareFileDegradePaths:
    def setup_method(self) -> None:
        signing.reset_warned_for_tests()

    def teardown_method(self) -> None:
        signing.reset_warned_for_tests()

    def test_missing_key_file_leads_to_unsigned_line_never_raises(self, tmp_path: Path) -> None:
        provider = signing.SoftwareFileKeyProvider(tmp_path / "does-not-exist.pem")
        ledger_dir = tmp_path / "ledger"
        line = ledger.append_line(
            ledger_dir,
            kind="turn",
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
            session="s1",
            turn=0,
            prompt_id="p0",
            prompt_kind="human",
            prompt_digest=canon.digest(canon.normalize("hi")),
            raw_digest=canon.digest("hi"),
            prompt_chars=2,
            channel="interactive",
            resumed=False,
            key_provider=provider,
        )
        assert line.key.strength == "none"
        assert line.key.error == "KeyUnavailable"
        assert line.sig is None

    def test_cryptography_not_installed_leads_to_unsigned_line_never_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Simulate ``cryptography`` missing by making every import whose
        top-level name is ``cryptography`` raise ImportError -- cryptography
        IS installed in dev/CI, so this patches the import site rather than
        skipping the test."""
        key_path = tmp_path / "k.pem"
        signing.generate_and_write_key(key_path)  # needs the real library once

        real_import = builtins.__import__

        def fake_import(name: str, *args: object, **kwargs: object) -> object:
            if name == "cryptography" or name.startswith("cryptography."):
                raise ImportError("simulated: cryptography is not installed")
            return real_import(name, *args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(builtins, "__import__", fake_import)

        provider = signing.SoftwareFileKeyProvider(key_path)
        ledger_dir = tmp_path / "ledger"
        line = ledger.append_line(
            ledger_dir,
            kind="turn",
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
            session="s1",
            turn=0,
            prompt_id="p0",
            prompt_kind="human",
            prompt_digest=canon.digest(canon.normalize("hi")),
            raw_digest=canon.digest("hi"),
            prompt_chars=2,
            channel="interactive",
            resumed=False,
            key_provider=provider,
        )
        assert line.key.strength == "none"
        assert line.key.error == "KeyUnavailable"
        assert line.sig is None


class TestWarnOnce:
    def setup_method(self) -> None:
        signing.reset_warned_for_tests()

    def teardown_method(self) -> None:
        signing.reset_warned_for_tests()

    def test_exactly_one_warning_per_process_across_two_failures(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        provider = signing.SoftwareFileKeyProvider(tmp_path / "missing.pem")
        caplog.set_level(logging.WARNING, logger="athenaeum_witness.signing")
        with pytest.raises(ledger.KeyUnavailable):
            provider.sign(b"first")
        with pytest.raises(ledger.KeyUnavailable):
            provider.sign(b"second")
        warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
        assert len(warnings) == 1

    def test_a_second_distinct_provider_instance_still_only_warns_once(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The dedupe is process-wide, not per-instance: a fresh provider
        constructed after the first failure must not re-warn."""
        caplog.set_level(logging.WARNING, logger="athenaeum_witness.signing")
        p1 = signing.SoftwareFileKeyProvider(tmp_path / "missing-1.pem")
        p2 = signing.SoftwareFileKeyProvider(tmp_path / "missing-2.pem")
        with pytest.raises(ledger.KeyUnavailable):
            p1.sign(b"x")
        with pytest.raises(ledger.KeyUnavailable):
            p2.sign(b"y")
        warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
        assert len(warnings) == 1


# ---------------------------------------------------------------------------
# keygen: mode 0600, never leaks key material
# ---------------------------------------------------------------------------


class TestKeygenFilePermissions:
    def test_generated_key_file_is_mode_0600(self, tmp_path: Path) -> None:
        key_path = tmp_path / "k.pem"
        signing.generate_and_write_key(key_path)
        require("posix_file_modes")
        mode = stat.S_IMODE(key_path.stat().st_mode)
        assert mode == 0o600

    def test_refuses_to_overwrite_an_existing_key(self, tmp_path: Path) -> None:
        key_path = tmp_path / "k.pem"
        signing.generate_and_write_key(key_path)
        with pytest.raises(FileExistsError):
            signing.generate_and_write_key(key_path)


class TestKeygenNeverLeaksKeyMaterial:
    def test_cli_keygen_prints_no_key_material(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """AC: 'Its key material never appears in stdout, stderr or logs; a
        test captures all three.'

        The only BEGIN/END banner pair that may ever exist is the one
        ``cryptography``'s own ``private_bytes`` writes straight to the key
        FILE -- never to stdout, stderr, or a log record."""
        from athenaeum_witness import cli

        caplog.set_level(logging.DEBUG)
        key_path = tmp_path / "k.pem"
        rc = cli.main(["keygen", "--key-path", str(key_path)])
        assert rc == 0

        captured = capsys.readouterr()
        log_text = "\n".join(r.getMessage() for r in caplog.records)

        key_material = key_path.read_bytes()
        assert b"-----BEGIN" in key_material and b"-----END" in key_material

        for surface_name, surface in (
            ("stdout", captured.out),
            ("stderr", captured.err),
            ("logs", log_text),
        ):
            assert "BEGIN" not in surface, f"key banner leaked into {surface_name}"
            assert "END PRIVATE KEY" not in surface, f"key banner leaked into {surface_name}"

    def test_direct_generate_and_write_key_prints_nothing(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        caplog.set_level(logging.DEBUG)
        signing.generate_and_write_key(tmp_path / "k.pem")
        captured = capsys.readouterr()
        log_text = "\n".join(r.getMessage() for r in caplog.records)
        assert captured.out == ""
        assert captured.err == ""
        assert "BEGIN" not in log_text


# ---------------------------------------------------------------------------
# resolve_key_path / resolve_key_provider
# ---------------------------------------------------------------------------


class TestResolveKeyPath:
    def test_override_wins(self, tmp_path: Path) -> None:
        got = signing.resolve_key_path("claude-code", override=tmp_path / "explicit.pem")
        assert got == tmp_path / "explicit.pem"

    def test_env_wins_over_default(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("ATHENAEUM_WITNESS_KEY_PATH", str(tmp_path / "from-env.pem"))
        monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(tmp_path / "ledgerdir"))
        got = signing.resolve_key_path("claude-code")
        assert got == tmp_path / "from-env.pem"

    def test_default_is_under_the_user_config_dir_never_the_ledger_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("ATHENAEUM_WITNESS_KEY_PATH", raising=False)
        monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(tmp_path / "ledgerdir"))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
        monkeypatch.setenv("APPDATA", str(tmp_path / "cfg"))
        got = signing.resolve_key_path("claude-code")
        assert got == tmp_path / "cfg" / "athenaeum-witness" / "keys" / "ed25519.pem"
        assert (tmp_path / "ledgerdir") not in got.parents


class TestResolveKeyProvider:
    def test_none_returns_none(self) -> None:
        assert signing.resolve_key_provider("claude-code", provider="none") is None

    def test_default_is_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("ATHENAEUM_WITNESS_KEY_PROVIDER", raising=False)
        assert signing.resolve_key_provider("claude-code") is None

    def test_env_selects_software_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ATHENAEUM_WITNESS_KEY_PROVIDER", "software-file")
        got = signing.resolve_key_provider("claude-code", key_path=tmp_path / "k.pem")
        assert isinstance(got, signing.SoftwareFileKeyProvider)
        assert got.key_path == tmp_path / "k.pem"

    def test_argument_wins_over_env(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("ATHENAEUM_WITNESS_KEY_PROVIDER", "software-file")
        got = signing.resolve_key_provider("claude-code", provider="none")
        assert got is None

    def test_unknown_provider_raises(self) -> None:
        with pytest.raises(ValueError, match="unknown ATHENAEUM_WITNESS_KEY_PROVIDER"):
            signing.resolve_key_provider("claude-code", provider="hardware-presence")


# ---------------------------------------------------------------------------
# _verify_chain signature-status extension
# ---------------------------------------------------------------------------


def _append_turn(d: Path, **kwargs: object) -> ledger.WitnessLine:
    defaults: dict[str, object] = {
        "kind": "turn",
        "host_app": "claude-code",
        "host_version": "2.1.308",
        "hook_version": "athenaeum-witness 0.1.0",
        "session": "s1",
        "turn": 0,
        "prompt_id": "p0",
        "prompt_kind": "human",
        "prompt_digest": canon.digest(canon.normalize("hi")),
        "raw_digest": canon.digest("hi"),
        "prompt_chars": 2,
        "channel": "interactive",
        "resumed": False,
        "signals": {"entrypoint": "cli"},
    }
    defaults.update(kwargs)
    return ledger.append_line(d, **defaults)  # type: ignore[arg-type]


class TestVerifyChainSignatureStatus:
    def test_defaults_preserve_pre_2150_behaviour(self, tmp_path: Path) -> None:
        _append_turn(tmp_path, prompt_id="p0", turn=0)
        _append_turn(tmp_path, prompt_id="p1", turn=1)
        v = ledger._verify_chain(tmp_path)
        assert v.ok
        assert v.lines_checked == 2
        assert v.unsigned_lines == 2
        assert v.signed_lines == 0
        assert v.invalid_signature_seqs == ()

    def test_mixed_signed_and_unsigned_lines_are_counted(self, tmp_path: Path) -> None:
        provider = signing.generate_and_write_key(tmp_path / "k.pem")
        _append_turn(tmp_path, prompt_id="p0", turn=0)  # unsigned
        _append_turn(tmp_path, prompt_id="p1", turn=1, key_provider=provider)  # signed
        v = ledger._verify_chain(tmp_path)
        assert v.lines_checked == 2
        assert v.unsigned_lines == 1
        assert v.signed_lines == 1
        assert v.unverified_signed_lines == 1  # no public_keys supplied

    def test_signed_line_verifies_when_public_key_supplied(self, tmp_path: Path) -> None:
        provider = signing.generate_and_write_key(tmp_path / "k.pem")
        _append_turn(tmp_path, prompt_id="p0", turn=0, key_provider=provider)
        v = ledger._verify_chain(tmp_path, public_keys={provider.key_id(): provider.public_key()})
        assert v.ok
        assert v.unverified_signed_lines == 0
        assert v.invalid_signature_seqs == ()

    def test_tampered_signed_line_is_reported_invalid_not_ok_false(self, tmp_path: Path) -> None:
        """Signature validity is reported separately from chain ``ok`` --
        tampering a signed line's own content breaks ITS signature but does
        not, by itself, retroactively break the hash chain that only checks
        ``prev`` on the NEXT line."""
        provider = signing.generate_and_write_key(tmp_path / "k.pem")
        _append_turn(tmp_path, prompt_id="p0", turn=0, key_provider=provider)
        _append_turn(tmp_path, prompt_id="p1", turn=1, key_provider=provider)
        partition = next(tmp_path.glob("*.jsonl"))
        lines = partition.read_text(encoding="utf-8").splitlines()
        import json as _json

        first = _json.loads(lines[0])
        first["prompt_chars"] = 999999
        lines[0] = _json.dumps(first, sort_keys=True, separators=(",", ":"))
        # Clear append-only protection before the rewrite -- see the comment
        # at the other rewrite site in this file (the append-only enforcement fix cause 1).
        cli._clear_append_only_best_effort(tmp_path)
        partition.write_text("\n".join(lines) + "\n", encoding="utf-8")

        v = ledger._verify_chain(tmp_path, public_keys={provider.key_id(): provider.public_key()})
        assert 1 in v.invalid_signature_seqs

    def test_unknown_key_id_counts_as_unverified_not_invalid(self, tmp_path: Path) -> None:
        provider = signing.generate_and_write_key(tmp_path / "k.pem")
        _append_turn(tmp_path, prompt_id="p0", turn=0, key_provider=provider)
        other = signing.generate_and_write_key(tmp_path / "other.pem")
        v = ledger._verify_chain(tmp_path, public_keys={other.key_id(): other.public_key()})
        assert v.unverified_signed_lines == 1
        assert v.invalid_signature_seqs == ()


# ---------------------------------------------------------------------------
# key-rotate: a line signed by both keys
# ---------------------------------------------------------------------------


class TestKeyRotate:
    def test_key_rotate_line_verifies_under_both_keys(self, tmp_path: Path) -> None:
        old = signing.generate_and_write_key(tmp_path / "old.pem")
        new = signing.generate_and_write_key(tmp_path / "new.pem")
        line = signing.append_key_rotate_line(
            tmp_path,
            old_provider=old,
            new_provider=new,
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
        )
        assert line.kind == "key-rotate"
        new_ok, prior_ok = signing.verify_key_rotate_signatures(
            line, old_public_key=old.public_key(), new_public_key=new.public_key()
        )
        assert new_ok
        assert prior_ok

    def test_key_rotate_line_signature_verifies_through_verify_chain(
        self, tmp_path: Path
    ) -> None:
        """The sign side and the verify side must agree on which fields the
        signature covers.

        They did not. The appender serializes the payload BEFORE writing
        `sig` and before the `extra_signers` loop writes `prior_sig`, so a
        countersignature is outside the signed bytes by construction.
        `_verify_chain` rebuilt the payload dropping only `sig`, so it fed the
        verifier a dict that still contained `prior_sig` -- and a perfectly
        valid `key-rotate` line's own signature could never verify. The
        sibling test below passes no `public_keys`, which is why it did not
        catch this: with no keys supplied, nothing is verified at all.
        """
        old = signing.generate_and_write_key(tmp_path / "old.pem")
        new = signing.generate_and_write_key(tmp_path / "new.pem")
        line = signing.append_key_rotate_line(
            tmp_path,
            old_provider=old,
            new_provider=new,
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
        )

        v = ledger._verify_chain(tmp_path, public_keys={new.key_id(): new.public_key()})

        assert v.invalid_signature_seqs == ()
        assert v.unverified_signed_lines == 0
        assert v.signed_lines == 1
        assert line.kind == "key-rotate"

    def test_a_failed_prior_signer_does_not_invalidate_the_new_key_signature(
        self, tmp_path: Path
    ) -> None:
        """When the OLD key is unavailable, `prior_sig_error` is written --
        also after the payload is serialized.

        A verifier carrying its own field list would exclude `prior_sig` and
        include `prior_sig_error`, so the new key's signature would fail on a
        rotation that is otherwise fine. This is the second shape of the same
        drift, which is why there is now one `ledger.signed_payload`.
        """

        class _UnavailableOldKey:
            def key_id(self) -> str:
                return "ed25519:0000000000000000"

            def algorithm(self) -> str:
                return "ed25519"

            def strength(self) -> str:
                return "software-file"

            def presence_required(self) -> bool:
                return False

            def public_key(self) -> bytes:
                return b"\x00" * 32

            def sign(self, payload: bytes) -> bytes:
                raise ledger.KeyUnavailable("old key is gone")

        new = signing.generate_and_write_key(tmp_path / "new.pem")
        line = signing.append_key_rotate_line(
            tmp_path,
            old_provider=_UnavailableOldKey(),
            new_provider=new,
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
        )

        assert line.to_dict().get("prior_sig") is None
        assert line.to_dict().get("prior_sig_error") == "KeyUnavailable"

        v = ledger._verify_chain(tmp_path, public_keys={new.key_id(): new.public_key()})
        assert v.invalid_signature_seqs == ()

        new_ok, prior_ok = signing.verify_key_rotate_signatures(
            line, old_public_key=b"\x00" * 32, new_public_key=new.public_key()
        )
        assert new_ok
        assert not prior_ok

    def test_key_rotate_line_is_accepted_by_the_chain_verifier(self, tmp_path: Path) -> None:
        old = signing.generate_and_write_key(tmp_path / "old.pem")
        new = signing.generate_and_write_key(tmp_path / "new.pem")
        signing.append_key_rotate_line(
            tmp_path,
            old_provider=old,
            new_provider=new,
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
        )
        assert ledger._verify_chain(tmp_path).ok

    def test_tampering_new_sig_only_breaks_new_verification_only(self, tmp_path: Path) -> None:
        old = signing.generate_and_write_key(tmp_path / "old.pem")
        new = signing.generate_and_write_key(tmp_path / "new.pem")
        line = signing.append_key_rotate_line(
            tmp_path,
            old_provider=old,
            new_provider=new,
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
        )
        d = line.to_dict()
        d["sig"] = base64.b64encode(b"\x00" * 64).decode("ascii")
        tampered = ledger.WitnessLine.from_dict(d)
        new_ok, prior_ok = signing.verify_key_rotate_signatures(
            tampered, old_public_key=old.public_key(), new_public_key=new.public_key()
        )
        assert not new_ok
        assert prior_ok

    def test_tampering_prior_sig_only_breaks_prior_verification_only(self, tmp_path: Path) -> None:
        old = signing.generate_and_write_key(tmp_path / "old.pem")
        new = signing.generate_and_write_key(tmp_path / "new.pem")
        line = signing.append_key_rotate_line(
            tmp_path,
            old_provider=old,
            new_provider=new,
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
        )
        d = line.to_dict()
        d["prior_sig"] = base64.b64encode(b"\x00" * 64).decode("ascii")
        tampered = ledger.WitnessLine.from_dict(d)
        new_ok, prior_ok = signing.verify_key_rotate_signatures(
            tampered, old_public_key=old.public_key(), new_public_key=new.public_key()
        )
        assert new_ok
        assert not prior_ok

    def test_tampering_shared_payload_breaks_both(self, tmp_path: Path) -> None:
        old = signing.generate_and_write_key(tmp_path / "old.pem")
        new = signing.generate_and_write_key(tmp_path / "new.pem")
        line = signing.append_key_rotate_line(
            tmp_path,
            old_provider=old,
            new_provider=new,
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
        )
        d = line.to_dict()
        d["prior_key"] = {**d["prior_key"], "strength": "hardware-presence"}
        tampered = ledger.WitnessLine.from_dict(d)
        new_ok, prior_ok = signing.verify_key_rotate_signatures(
            tampered, old_public_key=old.public_key(), new_public_key=new.public_key()
        )
        assert not new_ok
        assert not prior_ok

    def test_extra_signer_failure_does_not_block_the_append(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A hanging/unavailable OLD key during rotation must not block the
        append -- the 'hook never blocks' rule applies to every signer, not
        just the primary one."""
        new = signing.generate_and_write_key(tmp_path / "new.pem")

        class _BrokenOldProvider:
            def key_id(self) -> str:
                return "ed25519:deadbeefdeadbeef"

            def algorithm(self) -> str:
                return "ed25519"

            def strength(self) -> str:
                return "software-file"

            def presence_required(self) -> bool:
                return False

            def sign(self, payload: bytes) -> bytes:
                raise ledger.KeyUnavailable("old key is gone")

            def public_key(self) -> bytes:
                return b"\x00" * 32

        line = signing.append_key_rotate_line(
            tmp_path,
            old_provider=_BrokenOldProvider(),
            new_provider=new,
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
        )
        assert line.kind == "key-rotate"
        assert line.sig is not None  # the new key still signed fine
        d = line.to_dict()
        assert "prior_sig" not in d
        assert d.get("prior_sig_error") == "KeyUnavailable"


class TestVerifyChainOnUntrustedInput:
    """`_verify_chain` reads a file that corruption and tampering both reach.

    It must report what it finds, never raise -- a verifier that crashes on a
    one-byte edit tells an attacker's edit apart from a disk error by
    crashing on both.
    """

    def _append_raw(self, ledger_dir: Path, obj: dict[str, object]) -> None:
        partitions = ledger.list_partitions(ledger_dir)
        assert partitions
        with (ledger_dir / partitions[-1]).open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(obj) + "\n")

    def test_a_signed_line_whose_key_is_not_an_object_does_not_raise(
        self, tmp_path: Path
    ) -> None:
        provider = signing.generate_and_write_key(tmp_path / "k.pem")
        ledger.append_line(
            tmp_path,
            kind="gap",
            host_app="claude-code",
            host_version="1",
            hook_version="athenaeum-witness 0.1.0",
            reason="seed",
            key_provider=provider,
        )
        # `raw.get("key") or {}` returns the STRING here, and `str.get` does
        # not exist -- an AttributeError straight out of the verifier.
        self._append_raw(tmp_path, {"v": 2, "seq": 2, "sig": "AAAA", "key": "not-an-object"})

        v = ledger._verify_chain(tmp_path, public_keys={provider.key_id(): provider.public_key()})

        assert v.lines_checked == 2
        assert v.signed_lines == 2
        assert v.unverified_signed_lines == 1
        assert not v.ok  # the junk line still breaks the hash chain


class TestKeygenNeverDestroysAnExistingKey:
    """Losing a signing key is unrecoverable in a way most data loss is not.

    Every line it ever signed becomes permanently unverifiable, and there is
    no second copy anywhere to restore from -- so `--force` must never reach
    a state where the old key is gone and the new one is not yet written.
    """

    def test_force_replaces_the_key_atomically(self, tmp_path: Path) -> None:
        key_path = tmp_path / "k.pem"
        # Both providers are bound to the same PATH and read it lazily, so
        # compare the ids as captured at the time, not the live calls.
        first_id = signing.generate_and_write_key(key_path).key_id()
        first_bytes = key_path.read_bytes()

        second_id = signing.generate_and_write_key(key_path, replace=True).key_id()

        assert second_id != first_id
        assert key_path.read_bytes() != first_bytes
        require("posix_file_modes")
        assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
        assert [q.name for q in tmp_path.iterdir()] == ["k.pem"]

    def test_a_failure_mid_generation_leaves_the_existing_key_intact(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        key_path = tmp_path / "k.pem"
        original = signing.generate_and_write_key(key_path)
        before = key_path.read_bytes()

        real_replace = os.replace

        def _boom(src: object, dst: object) -> None:
            raise OSError("disk full")

        monkeypatch.setattr(os, "replace", _boom)
        # Matched on the INJECTED message on purpose: a bare `OSError` would
        # also be satisfied by the `FileExistsError` an unlink-free
        # `O_EXCL` open raises, so the test would pass against the very code
        # it is meant to rule out.
        with pytest.raises(OSError, match="disk full"):
            signing.generate_and_write_key(key_path, replace=True)
        monkeypatch.setattr(os, "replace", real_replace)

        assert key_path.read_bytes() == before
        assert signing.SoftwareFileKeyProvider(key_path).key_id() == original.key_id()
        # And no temp file is left lying around with key material in it.
        assert [p.name for p in tmp_path.iterdir()] == ["k.pem"]

    def test_without_force_an_existing_key_is_still_refused(self, tmp_path: Path) -> None:
        key_path = tmp_path / "k.pem"
        signing.generate_and_write_key(key_path)
        with pytest.raises(FileExistsError):
            signing.generate_and_write_key(key_path)


# ---------------------------------------------------------------------------
# Hook signing: device key, session key, session certificate (issue #9)
# ---------------------------------------------------------------------------

import subprocess  # noqa: E402
import sys  # noqa: E402
from datetime import timedelta  # noqa: E402

from athenaeum_witness.harness import claude_code  # noqa: E402

_SRC = str(Path(signing.__file__).resolve().parent.parent)

_HOOK_SCRIPT = """
import json, sys
from athenaeum_witness.harness import claude_code
line = claude_code._record_turn(sys.argv[1], {"CLAUDE_PID": "1"})
print(json.dumps(line.to_dict()))
if sys.argv[2:] == ["modules"]:
    print(json.dumps(sorted(m for m in sys.modules if m.startswith("cryptography"))))
"""


@pytest.fixture(autouse=True)
def _clear_child_ledger_protection(tmp_path: Path):
    """A child process that wrote ``tmp_path/ledger`` registered the
    append-only flag in its own registry; clear it from here."""
    yield
    ledger.clear_append_only_protection_under(tmp_path / "ledger")


def _child_env(tmp_path: Path, **extra: str) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": _SRC,
        "HOME": str(tmp_path / "home"),
        "XDG_CONFIG_HOME": str(tmp_path / "cfg"),
        "APPDATA": str(tmp_path / "cfg"),
        "ATHENAEUM_WITNESS_DIR": str(tmp_path / "ledger"),
    }
    # A Windows child needs these to start at all (SYSTEMROOT for the crypto
    # and socket DLLs, TEMP for tempfile).
    for name in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP"):
        if name in os.environ:
            env[name] = os.environ[name]
    env.update(extra)
    return env


def _run_hook_child(
    tmp_path: Path, prompt: str = "hello", session: str = "s-child", *tail: str, **env: str
) -> subprocess.CompletedProcess[str]:
    raw = json.dumps({"prompt": prompt, "session_id": session})
    return subprocess.run(
        [sys.executable, "-c", _HOOK_SCRIPT, raw, *tail],
        env=_child_env(tmp_path, **env),
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )


def _ledger_lines(ledger_dir: Path) -> list[dict[str, object]]:
    return [ln.to_dict() for ln in ledger._iter_lines(ledger_dir)]


def _config(tmp_path: Path) -> Path:
    return tmp_path / "cfg" / "athenaeum-witness"


def _line_verifies(line: dict[str, object], public_key: bytes) -> bool:
    return signing.verify_signature(
        ledger.signed_payload(line),
        base64.b64decode(str(line["sig"])),
        public_key,
        "ed25519",
    )


def _hook_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    ledger_dir = tmp_path / "ledger"
    monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(ledger_dir))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "cfg"))
    monkeypatch.delenv("ATHENAEUM_WITNESS_KEY_PROVIDER", raising=False)
    monkeypatch.setattr(claude_code, "_probe_argv", lambda pid: "claude")
    return ledger_dir


def _turn(session: str = "s-1", prompt: str = "hi") -> str:
    return json.dumps({"prompt": prompt, "session_id": session})


class TestConfigDir:
    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX layout")
    def test_xdg_then_home_dot_config(self, tmp_path: Path) -> None:
        assert signing.user_config_dir({"XDG_CONFIG_HOME": str(tmp_path / "x")}) == tmp_path / "x"
        home = tmp_path / "h"
        import unittest.mock

        with unittest.mock.patch.dict(os.environ, {"HOME": str(home)}):
            assert signing.user_config_dir({}) == home / ".config"

    def test_keys_are_never_under_the_ledger_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ledger_dir = _hook_env(tmp_path, monkeypatch)
        claude_code._record_turn(_turn(), {})
        assert not list(ledger_dir.rglob("*.key"))
        assert list((_config(tmp_path) / "keys").glob("*.key"))


class TestDeviceKey:
    def test_created_on_first_use_then_reused(self, tmp_path: Path) -> None:
        first = signing.load_or_create_device_key(tmp_path / "keys")
        second = signing.load_or_create_device_key(tmp_path / "keys")
        assert first.key_id() == second.key_id()
        assert first.key_id().startswith("ed25519:")
        hex_id = first.key_id().split(":", 1)[1]
        assert (tmp_path / "keys" / f"{hex_id}.key").stat().st_size == 32
        assert (tmp_path / "keys" / "current").read_text() == hex_id + "\n"
        assert signing.load_device_key(tmp_path / "empty") is None

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
    def test_key_files_are_mode_0600_whatever_the_umask(self, tmp_path: Path) -> None:
        old = os.umask(0o000)
        try:
            signing.load_or_create_device_key(tmp_path / "keys")
        finally:
            os.umask(old)
        for path in (tmp_path / "keys").iterdir():
            require("posix_file_modes")
            assert stat.S_IMODE(path.stat().st_mode) == 0o600, path.name

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
    def test_session_key_file_is_mode_0600(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _hook_env(tmp_path, monkeypatch)
        claude_code._record_turn(_turn("s-mode"), {})
        stem = canon.session_file_stem("s-mode")
        key = _config(tmp_path) / "sessions" / f"{stem}.key"
        require("posix_file_modes")
        assert stat.S_IMODE(key.stat().st_mode) == 0o600
        assert key.stat().st_size == 32

    def test_tampered_key_file_is_refused_not_silently_replaced(self, tmp_path: Path) -> None:
        dev = signing.load_or_create_device_key(tmp_path / "keys")
        hex_id = dev.key_id().split(":", 1)[1]
        (tmp_path / "keys" / f"{hex_id}.key").write_bytes(b"\x01" * 32)
        with pytest.raises(signing.SigningUnavailable) as err:
            signing.load_or_create_device_key(tmp_path / "keys")
        assert err.value.reason == "key-unreadable"

    def test_two_racing_processes_converge_on_one_key(self, tmp_path: Path) -> None:
        """Two real hook processes with no key yet: exactly one key file, and
        both lines verify under it."""
        barrier = tmp_path / "go"
        script = (
            "import os, time\n"
            f"barrier = {str(barrier)!r}\n"
            "while not os.path.exists(barrier): time.sleep(0.001)\n" + _HOOK_SCRIPT
        )
        procs = [
            subprocess.Popen(
                [sys.executable, "-c", script, _turn(f"race-{i}", "x")],
                env=_child_env(tmp_path),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for i in range(2)
        ]
        barrier.write_text("go")
        outputs = []
        for proc in procs:
            out, err = proc.communicate(timeout=60)
            assert proc.returncode == 0, err
            outputs.append(json.loads(out.splitlines()[0]))

        keys = _config(tmp_path) / "keys"
        assert len(list(keys.glob("*.key"))) == 1
        device = signing.load_device_key(keys)
        assert device is not None
        for line in outputs:
            cert = line["key"]["cert"]
            assert cert["device_key_id"] == device.key_id()
            assert signing.verify_session_cert(cert, device.public_key())
            assert _line_verifies(line, base64.b64decode(cert["session_key"]))


class TestHookSignsEveryLine:
    def test_first_prompt_issues_a_certificate_and_signs_the_turn(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ledger_dir = _hook_env(tmp_path, monkeypatch)
        line = claude_code._record_turn(_turn("s-1"), {})
        assert line is not None

        lines = _ledger_lines(ledger_dir)
        assert [ln["kind"] for ln in lines] == ["session-cert", "turn"]
        cert_line, turn = lines
        cert = cert_line["cert"]
        device = signing.load_device_key(_config(tmp_path) / "keys")
        assert device is not None

        assert set(cert) == {
            "cert_id", "session_key", "device_key_id", "device_alg", "storage",
            "not_before", "not_after", "ledger_id", "session", "sig",
        }  # fmt: skip
        assert cert["storage"] == {"tier": "file", "proof": "declared"}
        assert cert["device_key_id"] == device.key_id()
        assert cert["device_alg"] == "ed25519"
        assert cert["ledger_id"] == turn["ledger_id"] == ledger.read_ledger_id(ledger_dir)
        assert cert["session"] == "s-1"
        assert signing.verify_session_cert(cert, device.public_key())
        assert cert["cert_id"] == canon.object_digest(
            {k: v for k, v in cert.items() if k != "cert_id"}
        )
        # not_after is not_before plus twelve hours.
        fmt = "%Y-%m-%dT%H:%M:%S.%fZ"
        from datetime import datetime

        assert datetime.strptime(cert["not_after"], fmt) - datetime.strptime(
            cert["not_before"], fmt
        ) == timedelta(hours=12)

        # The certificate line is signed by the device key, as a "line".
        assert cert_line["key"]["id"] == device.key_id()
        assert _line_verifies(cert_line, device.public_key())
        # The turn is signed by the session key and embeds the certificate.
        assert turn["key"]["cert"] == cert
        assert turn["key"]["id"] == signing.derive_key_id(
            base64.b64decode(cert["session_key"]), "ed25519"
        )
        assert turn["key"]["strength"] == "software-file"
        assert "error" not in turn["key"]
        assert _line_verifies(turn, base64.b64decode(cert["session_key"]))
        assert ledger._verify_chain(ledger_dir).ok

    def test_certificate_is_reused_for_later_prompts_and_the_close(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ledger_dir = _hook_env(tmp_path, monkeypatch)
        monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "s-1")
        for _ in range(3):
            claude_code._record_turn(_turn("s-1"), {})
        claude_code._session_close({"CLAUDE_CODE_SESSION_ID": "s-1"})

        lines = _ledger_lines(ledger_dir)
        assert [ln["kind"] for ln in lines] == [
            "session-cert", "turn", "turn", "turn", "session-close"
        ]  # fmt: skip
        cert = lines[0]["cert"]
        for line in lines[1:]:
            assert line["key"]["cert"] == cert
            assert _line_verifies(line, base64.b64decode(cert["session_key"]))

    def test_sessions_get_their_own_keys(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ledger_dir = _hook_env(tmp_path, monkeypatch)
        claude_code._record_turn(_turn("a"), {})
        claude_code._record_turn(_turn("b"), {})
        certs = [ln["cert"] for ln in _ledger_lines(ledger_dir) if ln["kind"] == "session-cert"]
        assert len(certs) == 2
        assert certs[0]["session_key"] != certs[1]["session_key"]
        assert certs[0]["device_key_id"] == certs[1]["device_key_id"]

    def test_expired_certificate_is_reissued_lazily(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ledger_dir = _hook_env(tmp_path, monkeypatch)
        monkeypatch.setattr(signing, "SESSION_CERT_TTL", timedelta(seconds=-5))
        claude_code._record_turn(_turn("s-exp"), {})
        monkeypatch.undo()
        _hook_env(tmp_path, monkeypatch)
        claude_code._record_turn(_turn("s-exp"), {})
        claude_code._record_turn(_turn("s-exp"), {})

        kinds = [ln["kind"] for ln in _ledger_lines(ledger_dir)]
        # expired -> a second certificate on the next prompt, then it is reused
        assert kinds == ["session-cert", "turn", "session-cert", "turn", "turn"]
        certs = [ln["cert"] for ln in _ledger_lines(ledger_dir) if ln["kind"] == "session-cert"]
        assert certs[0]["session_key"] != certs[1]["session_key"]

    def test_unknown_session_gets_a_single_prompt_certificate(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ledger_dir = _hook_env(tmp_path, monkeypatch)
        monkeypatch.delenv("CLAUDE_CODE_SESSION_ID", raising=False)
        for _ in range(2):
            claude_code._record_turn('{"prompt": "no id"}', {})

        lines = _ledger_lines(ledger_dir)
        assert [ln["kind"] for ln in lines] == ["session-cert", "turn"] * 2
        assert lines[0]["cert"]["session_key"] != lines[2]["cert"]["session_key"]
        for cert_line, turn in (lines[0:2], lines[2:4]):
            assert turn["session"] == "unknown"
            assert turn["key"]["cert"] == cert_line["cert"]
            assert _line_verifies(turn, base64.b64decode(cert_line["cert"]["session_key"]))
        # Nothing about an unknown session is persisted: no key to reuse.
        assert not (_config(tmp_path) / "sessions").exists()

    def test_hostile_session_id_never_reaches_a_config_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _hook_env(tmp_path, monkeypatch)
        hostile = "../../etc/passwd"
        claude_code._record_turn(_turn(hostile), {})
        names = sorted(p.name for p in (_config(tmp_path) / "sessions").iterdir())
        stem = canon.session_file_stem(hostile)
        assert names == [f"{stem}.cert", f"{stem}.key", f"{stem}.lock"]

    def test_a_replaced_ledger_does_not_reuse_the_old_certificate(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ledger_dir = _hook_env(tmp_path, monkeypatch)
        claude_code._record_turn(_turn("s-1"), {})
        monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(tmp_path / "ledger2"))
        claude_code._record_turn(_turn("s-1"), {})
        (cert_a,) = [ln["cert"] for ln in _ledger_lines(ledger_dir) if ln["kind"] == "session-cert"]
        (cert_b,) = [
            ln["cert"] for ln in _ledger_lines(tmp_path / "ledger2") if ln["kind"] == "session-cert"
        ]
        assert cert_a["ledger_id"] != cert_b["ledger_id"]

    def test_hook_run_in_a_child_process_signs(self, tmp_path: Path) -> None:
        out = _run_hook_child(tmp_path).stdout.splitlines()
        turn = json.loads(out[0])
        assert turn["sig"]
        assert turn["key"]["cert"]["storage"] == {"tier": "file", "proof": "declared"}

    def test_provider_none_switches_signing_off_without_loading_cryptography(
        self, tmp_path: Path
    ) -> None:
        out = _run_hook_child(
            tmp_path, "hi", "s-none", "modules", ATHENAEUM_WITNESS_KEY_PROVIDER="none"
        ).stdout.splitlines()
        turn, modules = json.loads(out[0]), json.loads(out[1])
        assert "sig" not in turn
        assert turn["key"]["strength"] == "none" and "error" not in turn["key"]
        assert modules == []
        assert not _config(tmp_path).exists()

    def test_unwired_provider_writes_unsigned_with_an_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _hook_env(tmp_path, monkeypatch)
        monkeypatch.setenv("ATHENAEUM_WITNESS_KEY_PROVIDER", "os-keystore")
        line = claude_code._record_turn(_turn(), {})
        assert line is not None and line.sig is None
        assert line.key.error == "unsupported-provider"


class TestNoSerializationImport:
    def test_signed_hook_run_never_imports_cryptography_serialization(
        self, tmp_path: Path
    ) -> None:
        """Fresh interpreter, real signed hook run (key creation, certificate
        issue, signature), then look at ``sys.modules``."""
        out = _run_hook_child(tmp_path, "hi", "s-ser", "modules").stdout.splitlines()
        turn, modules = json.loads(out[0]), json.loads(out[1])
        assert turn["sig"] and turn["key"]["cert"]  # it really signed
        assert "cryptography.hazmat.primitives.asymmetric.ed25519" in modules
        assert "cryptography.hazmat.primitives.serialization" not in modules


class TestSigningFailureDegrades:
    @staticmethod
    def _hide_cryptography(monkeypatch: pytest.MonkeyPatch) -> None:
        real_import = builtins.__import__

        def fake_import(name: str, *args: object, **kwargs: object) -> object:
            if name == "cryptography" or name.startswith("cryptography."):
                raise ImportError("simulated: cryptography is not installed")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", fake_import)

    def test_cryptography_missing_writes_an_unsigned_line_with_the_reason(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        ledger_dir = _hook_env(tmp_path, monkeypatch)
        self._hide_cryptography(monkeypatch)
        line = claude_code._record_turn(_turn(), {})
        monkeypatch.undo()
        assert line is not None
        assert line.sig is None
        assert line.key.error == "cryptography-missing"
        assert line.key.cert is None
        assert [ln["kind"] for ln in _ledger_lines(ledger_dir)] == ["turn"]
        assert "cryptography-missing" in capsys.readouterr().err

    def test_unreadable_device_key_writes_an_unsigned_line(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _hook_env(tmp_path, monkeypatch)
        keys = _config(tmp_path) / "keys"
        keys.mkdir(parents=True)
        (keys / "current").write_text("0123456789abcdef\n")  # names a missing key
        line = claude_code._record_turn(_turn(), {})
        assert line is not None and line.sig is None
        assert line.key.error == "key-unreadable"

    def test_a_signer_that_times_out_leaves_an_unsigned_line_with_an_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _hook_env(tmp_path, monkeypatch)
        claude_code._record_turn(_turn("s-slow"), {})  # cert cached

        def _timeout(*_args: object) -> bytes:
            raise TimeoutError("signing exceeded 2s")

        monkeypatch.setattr(ledger, "_run_sign_with_timeout", _timeout)
        line = claude_code._record_turn(_turn("s-slow"), {})
        assert line is not None and line.sig is None
        assert line.key.error == "TimeoutError"

    def test_warning_is_printed_once_a_day(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg = tmp_path / "cfg"
        signing._warn_once_per_day(cfg, "first", today="2030-01-01")
        signing._warn_once_per_day(cfg, "second", today="2030-01-01")
        signing._warn_once_per_day(cfg, "third", today="2030-01-02")
        assert capsys.readouterr().err.splitlines() == ["first", "third"]
        assert (cfg / "warn-stamp").read_text().strip() == "2030-01-02"

    def test_repeated_failures_warn_once_in_the_hook(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _hook_env(tmp_path, monkeypatch)
        keys = _config(tmp_path) / "keys"
        keys.mkdir(parents=True)
        (keys / "current").write_text("not a pointer\n")
        for _ in range(3):
            claude_code._record_turn(_turn(), {})
        assert capsys.readouterr().err.count("could not sign") == 1


class TestKeyRotateSignatureKind:
    def test_key_rotate_lines_are_signed_under_their_own_domain(self) -> None:
        body = {"v": 2, "kind": "key-rotate", "seq": 1}
        assert ledger.signed_payload(body) == canon.signing_input("key-rotate", body)
        other = {"v": 2, "kind": "turn", "seq": 1}
        assert ledger.signed_payload(other) == canon.signing_input("line", other)


class TestSignedLinesPassTheLeakCheck:
    """A signed turn line and its session-cert line carry long opaque fields
    (signatures) that are not prompt text; the leak check must not flag them."""

    def test_signed_lines_have_no_oversized_fields(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ledger_dir = _hook_env(tmp_path, monkeypatch)
        assert claude_code._record_turn(_turn("s-1"), {}) is not None
        lines = _ledger_lines(ledger_dir)
        assert [ln["kind"] for ln in lines] == ["session-cert", "turn"]
        for line in lines:
            assert line["sig"]
            assert ledger.find_oversized_fields(line) == []


class TestEnsureLedgerIdLocks:
    def test_creation_holds_the_ledger_lock(self, tmp_path: Path) -> None:
        (tmp_path / ledger.LEDGER_ID_FILENAME).write_bytes(b"")
        with ledger._exclusive_lock(tmp_path / "ledger.lock", timeout=1.0):
            with pytest.raises(TimeoutError):
                ledger.ensure_ledger_id(tmp_path)
        created = ledger.ensure_ledger_id(tmp_path)
        assert len(created) == 32
        assert ledger.read_ledger_id(tmp_path) == created

    def test_an_existing_id_is_read_without_the_lock(self, tmp_path: Path) -> None:
        first = ledger.ensure_ledger_id(tmp_path)
        with ledger._exclusive_lock(tmp_path / "ledger.lock", timeout=1.0):
            assert ledger.ensure_ledger_id(tmp_path) == first
