# SPDX-License-Identifier: Apache-2.0
"""Tests for enrolment statements, device identity and the statement signer."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

import pytest

from athenaeum_witness import canon, cli, signing, statements


def _pub(identity: dict[str, Any]) -> bytes:
    return base64.b64decode(identity["public_key"])


class TestDeviceIdentity:
    def test_shape_and_matches_device_key(self, tmp_path: Path) -> None:
        ident = statements.device_identity(tmp_path)
        assert set(ident) == {"key_id", "alg", "public_key", "storage"}
        key = signing.load_device_key(tmp_path / "keys")
        assert key is not None
        assert ident["key_id"] == key.key_id()
        assert ident["alg"] == "ed25519"
        assert _pub(ident) == key.public_key()
        assert ident["storage"] == {"tier": "file", "proof": "declared"}

    def test_creates_device_key_once_and_is_stable(self, tmp_path: Path) -> None:
        assert signing.load_device_key(tmp_path / "keys") is None
        first = statements.device_identity(tmp_path)
        assert statements.device_identity(tmp_path) == first

    def test_default_dir_is_the_hook_device_key(self) -> None:
        ident = statements.device_identity()
        key = signing.load_device_key(signing.athenaeum_witness_config_dir() / "keys")
        assert key is not None and key.key_id() == ident["key_id"]


class TestEnrolment:
    def test_round_trip(self, tmp_path: Path) -> None:
        e = statements.make_enrolment("laptop", tmp_path)
        assert set(e) == {"v", "kind", "device", "label", "created", "sig"}
        assert e["v"] == 2 and e["kind"] == "enrolment" and e["label"] == "laptop"
        assert e["device"] == statements.device_identity(tmp_path)
        assert statements.verify_enrolment(e)
        assert statements.verify_enrolment(json.loads(json.dumps(e)))

    def test_signed_under_enrolment_domain(self, tmp_path: Path) -> None:
        e = statements.make_enrolment("x", tmp_path)
        assert signing.verify_signature(
            canon.signing_input("enrolment", e),
            base64.b64decode(e["sig"]),
            _pub(e["device"]),
            "ed25519",
        )

    @pytest.mark.parametrize(
        "path,value",
        [
            (("v",), 3),
            (("kind",), "install-link"),
            (("label",), "other"),
            (("created",), "2000-01-01T00:00:00.000Z"),
            (("device", "key_id"), "ed25519:0000000000000000"),
            (("device", "alg"), "ecdsa-p256-sha256"),
            (("device", "public_key"), base64.b64encode(b"\x01" * 32).decode()),
            (("device", "storage"), {"tier": "hardware", "proof": "declared"}),
            (("device", "storage", "proof"), "attested"),
            (("sig",), base64.b64encode(b"\x00" * 64).decode()),
        ],
    )
    def test_any_field_change_fails(
        self, tmp_path: Path, path: tuple[str, ...], value: Any
    ) -> None:
        e = statements.make_enrolment("laptop", tmp_path)
        bad = copy.deepcopy(e)
        node = bad
        for part in path[:-1]:
            node = node[part]
        node[path[-1]] = value
        assert not statements.verify_enrolment(bad)

    def test_extra_or_missing_fields_fail(self, tmp_path: Path) -> None:
        e = statements.make_enrolment("laptop", tmp_path)
        assert not statements.verify_enrolment({**e, "extra": 1})
        assert not statements.verify_enrolment({**e, "device": {**e["device"], "extra": 1}})
        for key in e:
            assert not statements.verify_enrolment({k: v for k, v in e.items() if k != key})
        for key in e["device"]:
            dev = {k: v for k, v in e["device"].items() if k != key}
            assert not statements.verify_enrolment({**e, "device": dev})

    def test_garbage_does_not_raise(self) -> None:
        assert not statements.verify_enrolment({})
        assert not statements.verify_enrolment({"v": 2})  # type: ignore[arg-type]

    def test_non_base64_sig_fails(self, tmp_path: Path) -> None:
        e = statements.make_enrolment("laptop", tmp_path)
        assert not statements.verify_enrolment({**e, "sig": "!!notbase64"})

    def test_other_devices_signature_fails(self, tmp_path: Path) -> None:
        a = statements.make_enrolment("a", tmp_path / "a")
        b = statements.make_enrolment("a", tmp_path / "b")
        assert not statements.verify_enrolment({**a, "sig": b["sig"]})


class TestStatements:
    @pytest.mark.parametrize(
        "kind", ["line", "session-cert", "enrolment", "key-rotate", "bogus", ""]
    )
    def test_disallowed_kinds_raise(self, tmp_path: Path, kind: str) -> None:
        with pytest.raises(statements.StatementKindError):
            statements.sign_statement(kind, {"a": 1}, tmp_path)
        with pytest.raises(ValueError):
            statements.verify_statement(kind, {"a": 1}, "AAAA", b"\x00" * 32)

    def test_allow_list_is_only_install_link(self) -> None:
        assert statements.STATEMENT_KINDS == ("install-link",)

    def test_install_link_round_trip(self, tmp_path: Path) -> None:
        payload = {"athenaeum_key": "abc", "n": 1}
        sig = statements.sign_statement("install-link", payload, tmp_path)
        pub = _pub(statements.device_identity(tmp_path))
        assert statements.verify_statement("install-link", payload, sig, pub)
        assert not statements.verify_statement("install-link", {**payload, "n": 2}, sig, pub)
        assert not statements.verify_statement("install-link", payload, "!!", pub)
        assert not statements.verify_statement("install-link", {"f": 1.5}, sig, pub)

    def test_install_link_sig_is_not_an_enrolment_or_cert_signature(
        self, tmp_path: Path
    ) -> None:
        """Sign an enrolment-shaped body as install-link: the same bytes minus
        the domain tag must not verify under the real enrolment / cert verifiers."""
        e = statements.make_enrolment("laptop", tmp_path)
        body = {k: v for k, v in e.items() if k != "sig"}
        sig = statements.sign_statement("install-link", body, tmp_path)
        assert statements.verify_statement(
            "install-link", body, sig, _pub(e["device"])
        )
        assert not statements.verify_enrolment({**e, "sig": sig})

        device = signing.load_device_key(tmp_path / "keys")
        assert device is not None
        cert = signing._issue_session_cert(
            device,
            b"\x07" * 32,
            session="s",
            ledger_id="L",
            not_before=signing._utc(),
        )
        cert_body = {k: v for k, v in cert.items() if k != "sig"}
        link_sig = statements.sign_statement("install-link", cert_body, tmp_path)
        assert not signing.verify_session_cert({**cert, "sig": link_sig}, device.public_key())
        assert signing.verify_session_cert(cert, device.public_key())


class TestEnrolCli:
    def test_enrol_prints_verifiable_json(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert cli.main(["enrol", "--label", "my laptop"]) == 0
        e = json.loads(capsys.readouterr().out)
        assert e["label"] == "my laptop" and e["kind"] == "enrolment"
        assert statements.verify_enrolment(e)
        assert e["device"] == statements.device_identity()

    def test_label_required(self) -> None:
        with pytest.raises(SystemExit):
            cli.main(["enrol"])

    def test_signing_unavailable_reports_json_error(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        def boom(_label: str) -> Any:
            raise signing.SigningUnavailable("key-create-failed")

        monkeypatch.setattr(statements, "make_enrolment", boom)
        assert cli.main(["enrol", "--label", "x"]) == 1
        assert json.loads(capsys.readouterr().err) == {"error": "key-create-failed"}


class TestHardwareDeviceTier:
    @pytest.fixture
    def hw(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
        from tests.test_athenaeum_witness_tiers import FakeP256Provider

        fake = FakeP256Provider()
        signing.write_tier_config(
            tmp_path,
            {"tier": "hardware", "provider": "secure-enclave", "device_key_id": fake.key_id()},
        )
        monkeypatch.setattr(signing, "device_provider_from_config", lambda cfg, **kw: fake)
        return fake

    def test_identity_comes_from_the_recorded_provider(self, tmp_path: Path, hw: Any) -> None:
        ident = statements.device_identity(tmp_path)
        assert ident["alg"] == "ecdsa-p256-sha256"
        assert ident["key_id"] == hw.key_id()
        assert _pub(ident) == hw.public_key()
        assert ident["storage"] == {"tier": "hardware", "proof": "declared"}
        assert signing.load_device_key(tmp_path / "keys") is None

    def test_enrolment_verifies_and_fails_after_field_change(
        self, tmp_path: Path, hw: Any
    ) -> None:
        e = statements.make_enrolment("laptop", tmp_path)
        assert e["device"]["storage"]["tier"] == "hardware"
        assert signing.signature_defect(base64.b64decode(e["sig"]), "ecdsa-p256-sha256") is None
        assert statements.verify_enrolment(e)
        for mutate in (
            lambda d: d.update(label="other"),
            lambda d: d.update(created="2000-01-01T00:00:00.000Z"),
            lambda d: d["device"].update(storage={"tier": "file", "proof": "declared"}),
        ):
            bad = copy.deepcopy(e)
            mutate(bad)
            assert not statements.verify_enrolment(bad)

    def test_high_s_enrolment_is_rejected(self, tmp_path: Path, hw: Any) -> None:
        from cryptography.hazmat.primitives.asymmetric.utils import (
            decode_dss_signature,
            encode_dss_signature,
        )

        e = statements.make_enrolment("x", tmp_path)
        r, s = decode_dss_signature(base64.b64decode(e["sig"]))
        e["sig"] = base64.b64encode(encode_dss_signature(r, signing.P256_ORDER - s)).decode()
        assert not statements.verify_enrolment(e)

    def test_statement_round_trip_with_alg(self, tmp_path: Path, hw: Any) -> None:
        payload = {"a": 1}
        sig = statements.sign_statement("install-link", payload, tmp_path)
        pub = hw.public_key()
        assert statements.verify_statement(
            "install-link", payload, sig, pub, alg="ecdsa-p256-sha256"
        )
        assert not statements.verify_statement("install-link", payload, sig, pub)
        assert not statements.verify_statement(
            "install-link", {"a": 2}, sig, pub, alg="ecdsa-p256-sha256"
        )
