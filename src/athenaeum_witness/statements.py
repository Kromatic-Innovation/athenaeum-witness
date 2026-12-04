# SPDX-License-Identifier: Apache-2.0
"""Device-key statements: the enrolment and the allow-listed statement signer.

Layering: above :mod:`signing` and :mod:`canon`; no I/O beyond the device key.

An **enrolment** is a statement by the device key about itself: ``{v, kind:
"enrolment", device {key_id, alg, public_key, storage}, label, created, sig}``.
It proves *possession* of the device private key at the time it was made. It
does **not** prove who the holder is, which account or person they are, or that
the ``label`` is true; the ``label`` is whatever the caller typed. Who accepts
an enrolment, and how, is the integrator's business (out of scope here).

:func:`sign_statement` lets an integrator have the device key sign a payload
of its own, but only for kinds on a closed allow-list (:data:`STATEMENT_KINDS`),
so the device key never becomes a general signing oracle. This release has one
kind, ``install-link``. ``line``, ``session-cert``, ``enrolment`` and
``key-rotate`` can never be requested through it; adding a kind needs a release.
Every signature goes through :func:`canon.signing_input`, so the kind is inside
the signed bytes and a signature for one kind never verifies as another.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from athenaeum_witness import canon, ledger, signing

__all__ = [
    "STATEMENT_KINDS",
    "StatementKindError",
    "device_identity",
    "make_enrolment",
    "verify_enrolment",
    "sign_statement",
    "verify_statement",
]

#: The closed allow-list for :func:`sign_statement` / :func:`verify_statement`.
STATEMENT_KINDS: tuple[str, ...] = ("install-link",)

_ENROLMENT_KEYS = frozenset({"v", "kind", "device", "label", "created", "sig"})
_DEVICE_KEYS = frozenset({"key_id", "alg", "public_key", "storage"})


class StatementKindError(ValueError):
    """A statement kind that is not on the allow-list."""


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


#: Algorithms the device tiers produce: ed25519 (file, keychain) and low-S DER
#: ECDSA P-256 (hardware).
_DEVICE_ALGS = ("ed25519", "ecdsa-p256-sha256")


def _device(config_dir: str | Path | None) -> tuple[Any, str]:
    """``(device key provider, storage tier)``: the provider the hook signs
    certificates with, so ``enrol`` and the hook agree on one key. That is the
    tier ``keygen --tier`` recorded, else the file-tier key (created on first
    use). There is no hook deadline here, so the provider is simply called."""
    base = Path(config_dir) if config_dir is not None else signing.athenaeum_witness_config_dir()
    cfg = signing.read_tier_config(base)
    if cfg is not None and cfg["tier"] != "file":
        provider = signing.device_provider_from_config(
            cfg, timeout=signing.SESSION_START_ISSUE_BUDGET
        )
        return provider, str(cfg["tier"])
    return signing.load_or_create_device_key(base / "keys"), "file"


def _identity(device: Any, tier: str) -> dict[str, Any]:
    return {
        "key_id": device.key_id(),
        "alg": device.algorithm(),
        "public_key": _b64(device.public_key()),
        "storage": {"tier": tier, "proof": "declared"},
    }


def _verify(payload: bytes, sig: bytes, public: bytes, alg: str) -> bool:
    if alg not in _DEVICE_ALGS or signing.signature_defect(sig, alg) is not None:
        return False
    return signing.verify_signature(payload, sig, public, alg)


def device_identity(config_dir: str | Path | None = None) -> dict[str, Any]:
    """``{key_id, alg, public_key, storage}`` of this account's device key
    (``public_key`` is base64 of the raw key). Creates the device key if absent."""
    return _identity(*_device(config_dir))


def make_enrolment(label: str, config_dir: str | Path | None = None) -> dict[str, Any]:
    """An ``enrolment`` statement, signed by the device key under the
    ``enrolment`` domain. Proves possession of the key, not identity."""
    device, tier = _device(config_dir)
    body: dict[str, Any] = {
        "v": 2,
        "kind": "enrolment",
        "device": _identity(device, tier),
        "label": label,
        "created": ledger._now_iso_ms(),
    }
    body["sig"] = _b64(device.sign(canon.signing_input("enrolment", body)))
    return body


def verify_enrolment(enrolment: Mapping[str, Any]) -> bool:
    """``True`` iff *enrolment* is well formed, its ``device.key_id`` is derived
    from its ``device.public_key``, and ``sig`` verifies under that key as an
    ``enrolment``. Never raises. Proves possession only."""
    try:
        if set(enrolment) != _ENROLMENT_KEYS:
            return False
        if enrolment["v"] != 2 or enrolment["kind"] != "enrolment":
            return False
        if not isinstance(enrolment["label"], str) or not isinstance(enrolment["created"], str):
            return False
        device = enrolment["device"]
        if set(device) != _DEVICE_KEYS or device["alg"] not in _DEVICE_ALGS:
            return False
        public = base64.b64decode(str(device["public_key"]), validate=True)
        if device["key_id"] != signing.derive_key_id(public, device["alg"]):
            return False
        sig = base64.b64decode(str(enrolment["sig"]), validate=True)
        return _verify(canon.signing_input("enrolment", enrolment), sig, public, device["alg"])
    except (KeyError, ValueError, TypeError, binascii.Error, canon.CanonicalError):
        return False


def _require_allowed(kind: str) -> None:
    if kind not in STATEMENT_KINDS:
        raise StatementKindError(
            f"statement kind {kind!r} is not allowed; must be one of {STATEMENT_KINDS}"
        )


def sign_statement(
    kind: str, payload: Mapping[str, Any], config_dir: str | Path | None = None
) -> str:
    """Base64 device-key signature over ``signing_input(kind, payload)``.

    Raises :class:`StatementKindError` for any *kind* not in
    :data:`STATEMENT_KINDS` (so ``session-cert``, ``line``, ``enrolment``,
    ``key-rotate`` and unknown kinds all raise)."""
    _require_allowed(kind)
    device, _tier = _device(config_dir)
    return _b64(device.sign(canon.signing_input(kind, payload)))


def verify_statement(
    kind: str,
    payload: Mapping[str, Any],
    sig: str,
    public_key: bytes,
    alg: str = "ed25519",
) -> bool:
    """``True`` iff *sig* (base64) verifies over ``signing_input(kind, payload)``
    under *public_key* (raw Ed25519 by default; for ``ecdsa-p256-sha256`` the
    X9.63 point, with a minimal-DER low-S signature). Raises :class:`StatementKindError` for a
    disallowed kind; otherwise never raises."""
    _require_allowed(kind)
    try:
        raw = base64.b64decode(sig, validate=True)
        return _verify(canon.signing_input(kind, payload), raw, public_key, alg)
    except (ValueError, TypeError, binascii.Error, canon.CanonicalError):
        return False
