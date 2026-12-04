# SPDX-License-Identifier: Apache-2.0
"""``verify.verify_line``: one ledger line, checked alone against enrolled
device keys (docs/format.md, "Verifying a line").

Positive lines come from the real hook path (``_record_turn``). Negative cases
are hand-built and re-signed after each mutation, so only the targeted step
fails and ``reasons`` is asserted exactly.
"""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from athenaeum_witness import canon, ledger, signing, verify
from athenaeum_witness.harness import claude_code

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

LEDGER_ID = "ab" * 16
P256 = "ecdsa-p256-sha256"
T0 = datetime(2026, 11, 28, 10, 0, 0, tzinfo=timezone.utc)
PROMPT = "Hello   World"


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def iso(when: datetime) -> str:
    return ledger._now_iso_ms(when)


def raw_public(key: Any) -> bytes:
    if isinstance(key, Ed25519PrivateKey):
        return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def sign_with(key: Any, payload: bytes, *, high_s: bool = False) -> bytes:
    if isinstance(key, Ed25519PrivateKey):
        return key.sign(payload)
    r, s = decode_dss_signature(key.sign(payload, ec.ECDSA(hashes.SHA256())))
    n = signing.P256_ORDER
    low = min(s, n - s)
    return encode_dss_signature(r, (n - low) if high_s else low)


class Device:
    def __init__(self, alg: str = "ed25519", **trusted: Any) -> None:
        self.alg = alg
        self.key: Any = (
            Ed25519PrivateKey.generate()
            if alg == "ed25519"
            else ec.generate_private_key(ec.SECP256R1())
        )
        self.public = raw_public(self.key)
        self.key_id = signing.derive_key_id(self.public, alg)
        self.trusted = verify.TrustedKey(self.key_id, alg, self.public, **trusted)

    def keys(self) -> dict[str, verify.TrustedKey]:
        return {self.key_id: self.trusted}

    def cert(
        self, session_key: Ed25519PrivateKey, *, lifetime: timedelta = timedelta(hours=12),
        not_before: datetime = T0, high_s: bool = False, **over: Any,
    ) -> dict[str, Any]:
        cert: dict[str, Any] = {
            "session_key": b64(raw_public(session_key)),
            "device_key_id": self.key_id,
            "device_alg": self.alg,
            "storage": {"tier": "file", "proof": "declared"},
            "not_before": iso(not_before),
            "not_after": iso(not_before + lifetime),
            "ledger_id": LEDGER_ID,
            "session": "s1",
        }
        cert.update(over)
        cert["cert_id"] = canon.object_digest({k: v for k, v in cert.items() if k != "cert_id"})
        cert["sig"] = b64(
            sign_with(self.key, canon.signing_input("session-cert", cert), high_s=high_s)
        )
        return cert


def build_line(
    device: Device, *, ts: datetime = T0 + timedelta(minutes=5), seq: int = 1,
    prompt: str = PROMPT, cert_over: dict[str, Any] | None = None,
    cert_kw: dict[str, Any] | None = None, **over: Any,
) -> bytes:
    """A signed turn line (raw canonical bytes) under a fresh session key."""
    sk = Ed25519PrivateKey.generate()
    cert = device.cert(sk, **(cert_kw or {}), **(cert_over or {}))
    line: dict[str, Any] = {
        "v": 2, "ledger_id": LEDGER_ID, "seq": seq, "kind": "turn", "ts": iso(ts),
        "host": {"app": "claude-code", "version": ""}, "hook_version": "t",
        "prev": "sha256:" + "0" * 64,
        "key": {
            "id": signing.derive_key_id(raw_public(sk), "ed25519"), "alg": "ed25519",
            "strength": "software-file", "presence": False, "cert": cert,
        },
        "session": "s1", "turn": seq, "prompt_id": f"p{seq}", "prompt_kind": "human",
        "prompt_digest": canon.digest(canon.normalize(prompt)), "raw_digest": canon.digest(prompt),
        "prompt_chars": len(prompt),
        "segments": [{"kind": "typed", "start": 0, "end": 5, "digest": "sha256:a"},
                     {"kind": "pasted", "start": 5, "end": 13, "digest": "sha256:b"}],
        "channel": "interactive", "resumed": False, "signals": {},
    }
    line.update(over)
    return resign(line, sk)


def resign(line: dict[str, Any], session_key: Ed25519PrivateKey) -> bytes:
    line.pop("sig", None)
    line["sig"] = b64(session_key.sign(ledger.signed_payload(line)))
    return canon.canonical_json(line)


def mutate(raw: bytes, fn: Any, session_key: Any = None) -> bytes:
    """Decode, apply *fn*, and emit canonical bytes WITHOUT re-signing."""
    obj = json.loads(raw)
    fn(obj)
    return canon.canonical_json(obj)


def check(raw: bytes, device: Device, **kw: Any) -> verify.LineVerdict:
    kw.setdefault("prompt_text", PROMPT)
    return verify.verify_line(raw, kw.pop("prompt_text"), device.keys(), **kw)


@pytest.fixture(params=["ed25519", P256])
def device(request: pytest.FixtureRequest) -> Device:
    return Device(request.param)


# ---------------------------------------------------------------------------
# A real hook line passes
# ---------------------------------------------------------------------------


@pytest.fixture
def hook_ledger(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[list[bytes], Device]:
    monkeypatch.setenv("ATHENAEUM_WITNESS_DIR", str(tmp_path / "ledger"))
    env = {"CLAUDE_CODE_ENTRYPOINT": "cli"}
    for i in range(2):
        payload = {"prompt": f"hello {i}", "session_id": "s1", "prompt_id": f"p{i}"}
        claude_code._record_turn(json.dumps(payload), env)
    lines: list[bytes] = []
    for part in sorted((tmp_path / "ledger").glob("*.jsonl")):
        lines += [ln for ln in part.read_bytes().split(b"\n") if ln]
    provider = signing.load_device_key(signing.athenaeum_witness_config_dir() / "keys")
    assert provider is not None
    dev = Device.__new__(Device)
    dev.alg, dev.public, dev.key_id = "ed25519", provider.public_key(), provider.key_id()
    dev.trusted = verify.TrustedKey(dev.key_id, "ed25519", dev.public, storage="file")
    return lines, dev


class TestHookLines:
    def test_hook_turn_line_passes(self, hook_ledger: Any) -> None:
        lines, dev = hook_ledger
        turns = [ln for ln in lines if json.loads(ln)["kind"] == "turn"]
        assert len(turns) == 2
        now = datetime.now(timezone.utc)
        v = verify.verify_line(
            turns[0], "hello 0", dev.keys(), cert_first_seen=now, independent_time=now
        )
        assert v.ok, v.reasons
        assert v.time_bound == "window"
        assert v.storage_declared == "file" and v.storage_enrolled == "file"
        assert v.storage_mismatch is False
        assert v.presence == "not-evaluated"
        assert v.prompt_checked and v.cert_id and v.line_hash

    def test_out_of_order_lines_both_verify_then_replay_rejected(self, hook_ledger: Any) -> None:
        lines, dev = hook_ledger
        turns = [ln for ln in lines if json.loads(ln)["kind"] == "turn"]
        second = verify.verify_line(turns[1], "hello 1", dev.keys())
        first = verify.verify_line(turns[0], "hello 0", dev.keys())
        assert second.ok and first.ok, (second.reasons, first.reasons)
        again = verify.verify_line(
            turns[1], "hello 1", dev.keys(), seen={second.line_hash}
        )
        assert not again.ok and again.reasons == ("replayed-line",)

    def test_hook_session_cert_line_passes(self, hook_ledger: Any) -> None:
        lines, dev = hook_ledger
        cert_line = next(ln for ln in lines if json.loads(ln)["kind"] == "session-cert")
        v = verify.verify_line(cert_line, None, dev.keys())
        assert v.ok, v.reasons

    def test_trailing_newline_and_str_accepted(self, hook_ledger: Any) -> None:
        lines, dev = hook_ledger
        turn = next(ln for ln in lines if json.loads(ln)["kind"] == "turn")
        assert verify.verify_line(turn + b"\n", "hello 0", list(dev.keys().values())).ok
        assert verify.verify_line(turn.decode() + "\n", "hello 0", dev.keys()).ok


# ---------------------------------------------------------------------------
# Checklist: one test per step
# ---------------------------------------------------------------------------


class TestValid:
    def test_valid_line_passes(self, device: Device) -> None:
        v = check(build_line(device), device)
        assert v.ok and v.reasons == ()
        assert v.human is True and v.channel == "interactive"
        assert v.segments == {"typed": {"count": 1, "chars": 5}, "pasted": {"count": 1, "chars": 8}}

    def test_prompt_text_none_skips_step_7(self, device: Device) -> None:
        v = check(build_line(device), device, prompt_text=None)
        assert v.ok and v.prompt_checked is False


class TestStep1Canonical:
    def test_non_canonical_bytes(self, device: Device) -> None:
        raw = build_line(device)
        spaced = json.dumps(json.loads(raw), indent=1).encode()
        assert check(spaced, device).reasons == ("not-canonical",)

    def test_undecodable(self, device: Device) -> None:
        assert check(b"{nope", device).reasons == ("not-canonical",)

    def test_duplicate_key(self, device: Device) -> None:
        raw = build_line(device)
        dup = raw[:-1] + b',"v":2}'
        assert "not-canonical" in check(dup, device).reasons

    def test_bad_version(self, device: Device) -> None:
        raw = build_line(device, v=3)
        assert check(raw, device).reasons == ("bad-version",)


class TestStep2DeviceKey:
    def test_unknown_device_key(self, device: Device) -> None:
        raw = build_line(device)
        v = verify.verify_line(raw, PROMPT, {})
        assert v.reasons == ("unknown-device-key",)

    def test_alg_mismatch(self, device: Device) -> None:
        raw = build_line(device)
        other = "ecdsa-p256-sha256" if device.alg == "ed25519" else "ed25519"
        keys = {device.key_id: verify.TrustedKey(device.key_id, other, device.public)}
        assert verify.verify_line(raw, PROMPT, keys).reasons == ("alg-mismatch",)

    def test_bad_cert_signature(self, device: Device) -> None:
        raw = build_line(device)
        imposter = Device(device.alg)
        keys = {device.key_id: verify.TrustedKey(device.key_id, device.alg, imposter.public)}
        assert verify.verify_line(raw, PROMPT, keys).reasons == ("bad-cert-signature",)

    def test_cert_signed_for_other_kind_is_rejected(self, device: Device) -> None:
        sk = Ed25519PrivateKey.generate()
        cert = device.cert(sk)
        cert["sig"] = b64(sign_with(device.key, canon.signing_input("line", cert)))
        line = json.loads(build_line(device))
        line["key"] = {**line["key"], "id": signing.derive_key_id(raw_public(sk), "ed25519"),
                       "cert": cert}
        raw = resign(line, sk)
        assert check(raw, device).reasons == ("bad-cert-signature",)

    def test_tampered_cert_id(self, device: Device) -> None:
        raw = build_line(device)
        bad = mutate(raw, lambda o: o["key"]["cert"].update(cert_id="sha256:" + "1" * 64))
        # also breaks the line signature, which covers key.cert
        assert "bad-cert-id" in check(bad, device).reasons

    def test_p256_high_s_cert_signature(self) -> None:
        dev = Device(P256)
        v = check(build_line(dev, cert_kw={"high_s": True}), dev)
        assert v.reasons == ("high-s-signature",)

    def test_p256_non_minimal_der_cert_signature(self) -> None:
        dev = Device(P256)
        sk = Ed25519PrivateKey.generate()
        cert = dev.cert(sk)
        r, s = decode_dss_signature(base64.b64decode(cert["sig"]))
        # same (r, s) in a padded, non-minimal DER encoding
        def der_int(n: int) -> bytes:
            body = b"\x00\x00" + n.to_bytes(32, "big")
            return b"\x02" + bytes([len(body)]) + body
        body = der_int(r) + der_int(s)
        cert["sig"] = b64(b"\x30" + bytes([len(body)]) + body)
        line = json.loads(build_line(dev))
        line["key"] = {**line["key"], "id": signing.derive_key_id(raw_public(sk), "ed25519"),
                       "cert": cert}
        assert check(resign(line, sk), dev).reasons == ("non-canonical-signature",)


class TestHighSAcceptance:
    def test_cert_id_unchanged_by_s_replacement_and_high_s_rejected(self) -> None:
        dev = Device(P256)
        sk = Ed25519PrivateKey.generate()
        low = dev.cert(sk)
        r, s = decode_dss_signature(base64.b64decode(low["sig"]))
        assert s <= signing.P256_ORDER // 2
        assert check(build_line(dev, cert_kw={"high_s": False}), dev).ok
        high = {**low, "sig": b64(encode_dss_signature(r, signing.P256_ORDER - s))}
        # cert_id excludes sig, so it is unchanged and recomputes the same
        assert high["cert_id"] == low["cert_id"] == canon.object_digest(
            {k: v for k, v in high.items() if k != "cert_id"}
        )
        # the replaced signature is still mathematically valid ...
        assert signing.verify_signature(
            canon.signing_input("session-cert", high),
            base64.b64decode(high["sig"]), dev.public, P256,
        )
        # ... and is rejected by the verifier
        line = json.loads(build_line(dev))
        line["key"] = {**line["key"], "id": signing.derive_key_id(raw_public(sk), "ed25519"),
                       "cert": high}
        v = check(resign(line, sk), dev)
        assert v.reasons == ("high-s-signature",)
        assert v.cert_id == low["cert_id"]

    def test_p256_to_low_s_is_idempotent_and_valid(self) -> None:
        dev = Device(P256)
        payload = b"x"
        high = sign_with(dev.key, payload, high_s=True)
        assert signing.signature_defect(high, P256) == "high-s-signature"
        low = signing.p256_to_low_s(high)
        assert signing.signature_defect(low, P256) is None
        assert signing.p256_to_low_s(low) == low
        assert signing.verify_signature(payload, low, dev.public, P256)


class TestStep3LineSignature:
    def test_bad_line_signature(self, device: Device) -> None:
        raw = build_line(device)
        bad = mutate(raw, lambda o: o.update(channel="headless"))
        assert check(bad, device).reasons == ("bad-line-signature",)

    def test_signed_under_wrong_session_key(self, device: Device) -> None:
        line = json.loads(build_line(device))
        raw = resign(line, Ed25519PrivateKey.generate())
        assert check(raw, device).reasons == ("bad-line-signature",)

    def test_key_id_mismatch(self, device: Device) -> None:
        sk = Ed25519PrivateKey.generate()
        line = json.loads(build_line(device))
        line["key"]["id"] = "ed25519:0000000000000000"
        # signed by the cert's real session key? no: re-sign with a matching key
        cert = device.cert(sk)
        line["key"]["cert"] = cert
        assert check(resign(line, sk), device).reasons == ("key-id-mismatch",)

    def test_unsigned_line(self, device: Device) -> None:
        raw = mutate(build_line(device), lambda o: o.pop("sig"))
        assert "unsigned-line" in check(raw, device).reasons

    def test_line_signature_does_not_verify_as_key_rotate_kind(self, device: Device) -> None:
        sk = Ed25519PrivateKey.generate()
        line = json.loads(build_line(device))
        line["key"] = {**line["key"], "id": signing.derive_key_id(raw_public(sk), "ed25519"),
                       "cert": device.cert(sk)}
        line["sig"] = b64(sk.sign(canon.signing_input("key-rotate",
                          {k: v for k, v in line.items() if k != "sig"})))
        assert check(canon.canonical_json(line), device).reasons == ("bad-line-signature",)


class TestStep4Binding:
    def test_ledger_id_mismatch(self, device: Device) -> None:
        raw = build_line(device, cert_over={"ledger_id": "cd" * 16})
        assert check(raw, device).reasons == ("cert-binding-mismatch",)

    def test_session_mismatch(self, device: Device) -> None:
        raw = build_line(device, cert_over={"session": "other"})
        assert check(raw, device).reasons == ("cert-binding-mismatch",)


class TestStep5Lifetime:
    def test_thirty_day_certificate_rejected_under_default_policy(self, device: Device) -> None:
        raw = build_line(device, cert_kw={"lifetime": timedelta(days=30)})
        assert check(raw, device).reasons == ("cert-lifetime-exceeded",)

    def test_policy_sets_the_limit(self, device: Device) -> None:
        raw = build_line(device, cert_kw={"lifetime": timedelta(days=30)})
        wide = verify.VerifierPolicy(max_cert_lifetime=timedelta(days=31))
        assert check(raw, device, policy=wide).ok

    def test_twelve_hours_exactly_is_accepted(self, device: Device) -> None:
        assert check(build_line(device, cert_kw={"lifetime": timedelta(hours=12)}), device).ok


class TestStep6Window:
    def test_ts_before_window(self, device: Device) -> None:
        raw = build_line(device, ts=T0 - timedelta(seconds=1))
        assert check(raw, device).reasons == ("ts-outside-cert-window",)

    def test_ts_after_window(self, device: Device) -> None:
        raw = build_line(device, ts=T0 + timedelta(hours=12, seconds=1))
        assert check(raw, device).reasons == ("ts-outside-cert-window",)


class TestStep7Prompt:
    def test_prompt_digest_mismatch(self, device: Device) -> None:
        v = check(build_line(device), device, prompt_text="something else")
        assert v.reasons == ("prompt-digest-mismatch",)

    def test_normalisation_is_tolerated(self, device: Device) -> None:
        assert check(build_line(device), device, prompt_text="  hello world ").ok


class TestStep8Replay:
    def test_replayed_line(self, device: Device) -> None:
        raw = build_line(device)
        first = check(raw, device)
        assert first.ok
        assert check(raw, device, seen=frozenset({first.line_hash})).reasons == ("replayed-line",)

    def test_whitespace_variant_does_not_evade_replay(self, device: Device) -> None:
        raw = build_line(device)
        first = check(raw, device)
        spaced = json.dumps(json.loads(raw), indent=1).encode()
        v = check(spaced, device, seen={first.line_hash})
        assert set(v.reasons) == {"not-canonical", "replayed-line"}


class TestStep9Revocation:
    def revoked(self, alg: str = "ed25519") -> Device:
        return Device(alg, revoked_at=T0 + timedelta(hours=1))

    def test_revoked_without_independent_time(self) -> None:
        dev = self.revoked()
        assert check(build_line(dev), dev).reasons == ("key-revoked",)

    def test_revoked_with_late_independent_time(self) -> None:
        dev = self.revoked()
        v = check(build_line(dev), dev, independent_time=T0 + timedelta(hours=2))
        assert v.reasons == ("key-revoked",)

    def test_revoked_but_independently_dated_before_is_accepted(self) -> None:
        dev = self.revoked()
        assert check(build_line(dev), dev, independent_time=T0 + timedelta(minutes=5)).ok

    def test_is_revoked_at_helper(self) -> None:
        assert signing.is_revoked_at(None, None) is False
        assert signing.is_revoked_at(T0, T0) is True


# ---------------------------------------------------------------------------
# time_bound, storage, accumulation
# ---------------------------------------------------------------------------


class TestTimeBound:
    def test_first_seen_near_not_before_is_window(self, device: Device) -> None:
        v = check(build_line(device), device, cert_first_seen=T0 + timedelta(minutes=9))
        assert v.ok and v.time_bound == "window"

    def test_late_first_seen_is_revocation_only_not_a_rejection(self, device: Device) -> None:
        v = check(build_line(device), device, cert_first_seen=T0 + timedelta(hours=3))
        assert v.ok and v.time_bound == "revocation-only"

    def test_no_first_seen_is_revocation_only(self, device: Device) -> None:
        assert check(build_line(device), device).time_bound == "revocation-only"

    def test_anchor_time_can_bound(self, device: Device) -> None:
        v = check(build_line(device), device, anchor_time=T0 + timedelta(minutes=1))
        assert v.time_bound == "window"


class TestStorage:
    def test_mismatch_is_reported_not_rejected(self) -> None:
        dev = Device(storage="hardware-nonexportable")
        v = check(build_line(dev), dev)
        assert v.ok and v.storage_mismatch is True
        assert (v.storage_declared, v.storage_enrolled) == ("file", "hardware-nonexportable")

    def test_unknown_enrolled_tier_is_not_a_mismatch(self, device: Device) -> None:
        v = check(build_line(device), device)
        assert v.storage_enrolled is None and v.storage_mismatch is False


class TestAccumulation:
    def test_every_failed_step_is_reported(self, device: Device) -> None:
        raw = build_line(
            device, ts=T0 + timedelta(days=40), cert_over={"ledger_id": "cd" * 16},
            cert_kw={"lifetime": timedelta(days=30)},
        )
        v = check(raw, device, prompt_text="nope", seen=frozenset({check(raw, device).line_hash}))
        assert set(v.reasons) == {
            "cert-binding-mismatch", "cert-lifetime-exceeded", "ts-outside-cert-window",
            "prompt-digest-mismatch", "replayed-line",
        }
        assert set(v.reasons) <= set(verify.LINE_REASONS)


# ---------------------------------------------------------------------------
# session-cert and key-rotate lines
# ---------------------------------------------------------------------------


def build_session_cert_line(device: Device, **cert_over: Any) -> bytes:
    sk = Ed25519PrivateKey.generate()
    cert = device.cert(sk, **cert_over)
    line = {
        "v": 2, "ledger_id": LEDGER_ID, "seq": 1, "kind": "session-cert", "ts": iso(T0),
        "host": {"app": "claude-code", "version": ""}, "hook_version": "t",
        "prev": "sha256:" + "0" * 64, "cert": cert,
        "key": {"id": device.key_id, "alg": device.alg, "strength": "software-file",
                "presence": False},
    }
    line["sig"] = b64(sign_with(device.key, ledger.signed_payload(line)))
    return canon.canonical_json(line)


class TestSessionCertLine:
    def test_valid(self, device: Device) -> None:
        assert verify.verify_line(build_session_cert_line(device), None, device.keys()).ok

    def test_unknown_device(self, device: Device) -> None:
        v = verify.verify_line(build_session_cert_line(device), None, {})
        assert v.reasons == ("unknown-device-key",)

    def test_lifetime(self, device: Device) -> None:
        raw = build_session_cert_line(device, lifetime=timedelta(days=30))
        assert verify.verify_line(raw, None, device.keys()).reasons == ("cert-lifetime-exceeded",)

    def test_cert_for_other_device(self, device: Device) -> None:
        other = Device(device.alg)
        sk = Ed25519PrivateKey.generate()
        line = json.loads(build_session_cert_line(device))
        line["cert"] = other.cert(sk)
        line["sig"] = b64(sign_with(device.key, ledger.signed_payload(line)))
        v = verify.verify_line(canon.canonical_json(line), None, device.keys())
        assert v.reasons == ("cert-binding-mismatch", "bad-cert-signature")


def build_rotate(old: Device, new: Device, *, high_s_old: bool = False) -> bytes:
    line: dict[str, Any] = {
        "v": 2, "ledger_id": LEDGER_ID, "seq": 3, "kind": "key-rotate", "ts": iso(T0),
        "host": {"app": "claude-code", "version": ""}, "hook_version": "t",
        "prev": "sha256:" + "0" * 64,
        "key": {"id": new.key_id, "alg": new.alg, "strength": "software-file", "presence": False},
        "prior_key": {"id": old.key_id, "alg": old.alg, "strength": "software-file",
                      "presence": False},
    }
    payload = ledger.signed_payload(line)
    assert payload.startswith(b"athenaeum-witness/v2/key-rotate\x00")
    line["sig"] = b64(sign_with(new.key, payload))
    line["prior_sig"] = b64(sign_with(old.key, payload, high_s=high_s_old))
    return canon.canonical_json(line)


class TestKeyRotateLine:
    def keys(self, *devs: Device) -> dict[str, verify.TrustedKey]:
        return {d.key_id: d.trusted for d in devs}

    @pytest.mark.parametrize("old_alg,new_alg", [("ed25519", "ed25519"), ("ed25519", P256),
                                                 (P256, "ed25519")])
    def test_both_signatures_verify(self, old_alg: str, new_alg: str) -> None:
        old, new = Device(old_alg), Device(new_alg)
        v = verify.verify_line(build_rotate(old, new), None, self.keys(old, new))
        assert v.ok, v.reasons

    def test_missing_prior_signature_fails(self) -> None:
        old, new = Device(), Device()
        raw = mutate(build_rotate(old, new), lambda o: o.pop("prior_sig"))
        v = verify.verify_line(raw, None, self.keys(old, new))
        assert v.reasons == ("bad-prior-signature",)

    def test_unknown_old_key(self) -> None:
        old, new = Device(), Device()
        v = verify.verify_line(build_rotate(old, new), None, self.keys(new))
        assert v.reasons == ("unknown-device-key",)

    def test_high_s_prior_signature_rejected(self) -> None:
        old, new = Device(P256), Device()
        v = verify.verify_line(build_rotate(old, new, high_s_old=True), None, self.keys(old, new))
        assert v.reasons == ("bad-prior-signature",)

    def test_revoked_old_key(self) -> None:
        old, new = Device(revoked_at=T0 - timedelta(hours=1)), Device()
        v = verify.verify_line(build_rotate(old, new), None, self.keys(old, new),
                               independent_time=T0)
        assert v.reasons == ("key-revoked",)

    def test_verify_key_rotate_helper(self) -> None:
        old, new = Device(), Device()
        line = json.loads(build_rotate(old, new))
        assert signing.verify_key_rotate(
            line, old_public_key=old.public, old_alg=old.alg,
            new_public_key=new.public, new_alg=new.alg,
        ) == (True, True)


# ---------------------------------------------------------------------------
# Signing side: P-256 signers emit low-S
# ---------------------------------------------------------------------------


class TestSignersEmitLowS:
    def test_tpm_normaliser_folds_high_s(self) -> None:
        from athenaeum_witness import tpm

        dev = Device(P256)
        high = sign_with(dev.key, b"m", high_s=True)
        r, s = decode_dss_signature(high)
        for raw in (r.to_bytes(32, "big") + s.to_bytes(32, "big"), high):
            out = tpm._normalize_signature_to_der(raw, backend_name="t")
            assert signing.signature_defect(out, P256) is None
            assert signing.verify_signature(b"m", out, dev.public, P256)


class TestUntrustedDepth:
    def test_a_deeply_nested_line_is_rejected_not_raised(self) -> None:
        depth = 5000
        raw = '{"kind":"turn","v":2,"x":' + "[" * depth + "]" * depth + "}"
        result = verify.verify_line(raw, None, [])
        assert not result.ok
        assert result.reasons == ("not-canonical",)
