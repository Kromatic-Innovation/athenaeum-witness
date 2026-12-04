# SPDX-License-Identifier: Apache-2.0
"""Canonical text normalization, digests, and canonical JSON.

Layering: L0. Standard library only, no I/O, no imports of any other
``athenaeum-witness`` module and (per the package boundary) never of
``athenaeum``.

:func:`normalize` is byte-identical to ``athenaeum.transcript_verify.
_normalize`` by construction (``" ".join(text.split()).lower()``) — see
``tests/test_athenaeum_witness_canon.py``'s parity test, which calls both
functions over a shared fixture corpus and asserts equality. The athenaeum
function is deliberately NOT turned into a re-export of this one: an L0/L1
athenaeum leaf must not depend on a package that the extraction may later
extract to a separate repository, so the two implementations are kept as
independent, pinned-identical copies rather than one depending on the other.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

__all__ = [
    "MAX_SAFE_INTEGER",
    "DOMAIN_PREFIX",
    "SIGNATURE_KINDS",
    "GENESIS_TAG",
    "CanonicalError",
    "normalize",
    "digest",
    "canonical_json",
    "loads_canonical",
    "is_canonical",
    "signing_input",
    "object_digest",
    "genesis_prev",
    "session_file_stem",
]

#: Integers MUST satisfy ``abs(n) < 2**53`` (the interoperable JSON integer
#: range). ``MAX_SAFE_INTEGER`` is the largest accepted magnitude.
MAX_SAFE_INTEGER = 2**53 - 1

#: Domain-separation prefix of every v2 signature input.
DOMAIN_PREFIX = "athenaeum-witness/v2/"

#: The signature kinds. A signature over one kind never verifies as another
#: because the kind is part of the signed bytes (see :func:`signing_input`).
SIGNATURE_KINDS: tuple[str, ...] = (
    "line",
    "session-cert",
    "enrolment",
    "key-rotate",
    "install-link",
)

#: Domain tag hashed with the ledger id to give a v2 ledger's genesis ``prev``.
GENESIS_TAG = DOMAIN_PREFIX + "genesis\x00"


class CanonicalError(ValueError):
    """A value or document that the v2 canonical encoding refuses."""



def normalize(text: str) -> str:
    """Lowercase + collapse whitespace for tolerant, hash-stable comparison.

    Identical in behavior (and, per its own test, in literal source shape)
    to ``athenaeum.transcript_verify._normalize``.
    """
    return " ".join(text.split()).lower()


def digest(text: str) -> str:
    """``"sha256:<hex>"`` over *text*'s exact UTF-8 bytes.

    Callers decide whether to normalize first — this function never
    normalizes on its own, so it is equally correct for ``prompt_digest``
    (``digest(normalize(prompt))``) and ``raw_digest``
    (``digest(prompt)``, the exact bytes).
    """
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _check(obj: Any, path: str) -> None:
    """Raise :class:`CanonicalError` when *obj* is not encodable canonically."""
    if obj is None or isinstance(obj, (bool, str)):
        return
    if isinstance(obj, int):
        if abs(obj) > MAX_SAFE_INTEGER:
            raise CanonicalError(f"integer at {path} is outside +/-(2**53 - 1)")
    elif isinstance(obj, float):
        raise CanonicalError(f"float at {path}: floats are not permitted")
    elif isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise CanonicalError(f"non-string key {key!r} at {path}")
            _check(value, f"{path}.{key}")
    elif isinstance(obj, (list, tuple)):
        for i, item in enumerate(obj):
            _check(item, f"{path}[{i}]")
    else:
        raise TypeError(f"{type(obj).__name__} at {path} is not JSON serialisable")


def canonical_json(obj: Any) -> bytes:
    """The v2 canonical encoding: UTF-8 JSON with keys in Unicode code-point
    order, ``,``/``:`` separators, no whitespace, ``ensure_ascii=False``.

    Refuses (:class:`CanonicalError`, a :class:`ValueError`) floats, NaN and
    Infinity, non-string keys, and integers with ``abs(n) >= 2**53``. A
    ``bool`` is encoded as ``true``/``false``, never as an integer.

    This is the exact byte sequence every hash and signature in the ledger is
    computed over, so determinism is load bearing: two processes handed the
    same logical object produce the same bytes, independent of dict insertion
    order, locale, or platform. Normative statement: ``docs/format.md``.
    """
    _check(obj, "$")
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _reject_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise CanonicalError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _parse_int(text: str) -> int:
    if text == "-0":
        raise CanonicalError("negative zero is not canonical")
    value = int(text)
    if abs(value) > MAX_SAFE_INTEGER:
        raise CanonicalError("integer is outside +/-(2**53 - 1)")
    return value


def _reject_float(text: str) -> Any:
    raise CanonicalError(f"float {text!r}: floats are not permitted")


def _reject_constant(text: str) -> Any:
    raise CanonicalError(f"{text} is not permitted")


def loads_canonical(data: bytes | str) -> Any:
    """Strict decoder: the reader-side counterpart of :func:`canonical_json`.

    Rejects duplicate object keys, floats (any number with a fraction or
    exponent), ``NaN``/``Infinity``, integers with ``abs(n) >= 2**53``, ``-0``
    and invalid UTF-8, all with :class:`CanonicalError` (a ``ValueError``).
    Accepts non-canonical whitespace and key order; use :func:`is_canonical`
    to check the exact byte form.
    """
    text = data.decode("utf-8") if isinstance(data, (bytes, bytearray)) else data
    return json.loads(
        text,
        object_pairs_hook=_reject_pairs,
        parse_int=_parse_int,
        parse_float=_reject_float,
        parse_constant=_reject_constant,
    )


def is_canonical(data: bytes) -> bool:
    """``True`` iff *data* decodes strictly and re-encodes to the same bytes."""
    try:
        return canonical_json(loads_canonical(data)) == data
    except (ValueError, TypeError, RecursionError):
        return False


def _without_sig(obj: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in obj.items() if k != "sig"}


def signing_input(kind: str, obj: Mapping[str, Any]) -> bytes:
    """The bytes a v2 signature covers:
    ``b"athenaeum-witness/v2/" + kind + b"\\x00" + canonical_json(obj without "sig")``.

    Raises :class:`ValueError` for a *kind* not in :data:`SIGNATURE_KINDS`.
    """
    if kind not in SIGNATURE_KINDS:
        raise ValueError(f"unknown signature kind {kind!r}; must be one of {SIGNATURE_KINDS}")
    return DOMAIN_PREFIX.encode("ascii") + kind.encode("ascii") + b"\x00" + canonical_json(
        _without_sig(obj)
    )


def object_digest(obj: Mapping[str, Any]) -> str:
    """``"sha256:<hex>"`` of ``canonical_json(obj without "sig")`` -- the
    identifier rule for objects that carry a signature."""
    return "sha256:" + hashlib.sha256(canonical_json(_without_sig(obj))).hexdigest()


def genesis_prev(ledger_id: str) -> str:
    """The ``prev`` of a v2 ledger's first line:
    ``"sha256:" + hex(SHA-256(GENESIS_TAG + UTF-8(ledger_id)))``."""
    return "sha256:" + hashlib.sha256((GENESIS_TAG + ledger_id).encode("utf-8")).hexdigest()


def session_file_stem(session_id: str) -> str:
    """Filename stem for per-session files: the first 32 hex characters of
    SHA-256 over the UTF-8 session id. The id comes from hook stdin and is
    untrusted; it MUST NOT be used in a path directly."""
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:32]
