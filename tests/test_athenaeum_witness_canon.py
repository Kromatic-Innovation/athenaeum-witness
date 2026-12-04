# SPDX-License-Identifier: Apache-2.0
"""Tests for athenaeum_witness.canon.

The normalizer parity tests bind ``athenaeum_witness.canon.normalize`` to the
normalizer of the receipt format athenaeum-witness digests must stay compatible
with. That normalizer lives in another project, which this package must not
depend on, so ``_reference_normalize`` below is a FROZEN verbatim copy of it
(``athenaeum.transcript_verify._normalize``). Both functions are actually
CALLED over a shared fixture corpus and compared -- never one re-exporting the
other. If the upstream normalizer ever changes, this copy must not follow it
silently: changing it is a ledger-format break.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

from athenaeum_witness import canon


def _reference_normalize(text: str) -> str:
    """Frozen copy of the upstream receipt normalizer (see module docstring)."""
    return " ".join(text.split()).lower()



#: Non-ASCII, tabs, CRLF, and empty input, as the issue's AC names explicitly,
#: plus a few adjacent edge shapes (mixed whitespace, emoji, all-whitespace).
_CORPUS: tuple[str, ...] = (
    "",
    "   ",
    "Hello World",
    "hello\tworld",
    "hello\r\nworld",
    "  leading and trailing  ",
    "MIXED Case TEXT",
    "café éèê naïve",  # accented non-ASCII
    "日本語のテキスト",  # CJK
    "emoji \U0001f600 test",
    "tabs\t\t\tand\n\n\nnewlines",
    "a non-breaking space",  # NBSP is not split by str.split()
    "single",
)


class TestNormalizeParity:
    @pytest.mark.parametrize("text", _CORPUS)
    def test_matches_transcript_verify_normalize(self, text: str) -> None:
        assert canon.normalize(text) == _reference_normalize(text)

    def test_parity_is_not_vacuous(self) -> None:
        """Prove the two functions could actually disagree if one were
        wrong -- a corpus of only no-op inputs would pass trivially."""
        assert canon.normalize("  Hello\tWORLD  ") == "hello world"
        assert _reference_normalize("  Hello\tWORLD  ") == "hello world"

    def test_source_shape_matches(self) -> None:
        """Belt-and-suspenders: the two functions are pinned to the exact
        same one-line implementation, not just the same observed output
        over this corpus."""
        import inspect

        pw_src = inspect.getsource(canon.normalize).strip().splitlines()[-1].strip()
        ath_src = inspect.getsource(_reference_normalize).strip().splitlines()[-1].strip()
        assert pw_src == ath_src == 'return " ".join(text.split()).lower()'


class TestDigest:
    def test_shape(self) -> None:
        d = canon.digest("hello")
        assert d.startswith("sha256:")
        assert len(d) == len("sha256:") + 64

    def test_matches_raw_sha256(self) -> None:
        text = "hello world"
        assert canon.digest(text) == "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()

    def test_different_text_different_digest(self) -> None:
        assert canon.digest("a") != canon.digest("b")

    def test_empty_string(self) -> None:
        assert canon.digest("") == "sha256:" + hashlib.sha256(b"").hexdigest()


class TestUtteranceDigestRecomputeParity:
    """AC: 'existing receipt utterance_digest values in a fixture ledger
    recompute byte-identically.'

    The upstream receipt format's ``utterance_digest`` is
    ``sha256(_normalize(matched_text)).hexdigest()`` with no "sha256:"
    prefix (see ``_matching_human_utterance`` returning the already-
    normalized text, then ``hashlib.sha256(matched.encode()).hexdigest()``
    at the call site). There is no historical ledger with real values to
    pull from, so this fixture recomputes the SAME relationship from the
    reference code path and asserts athenaeum-witness reproduces it
    byte-for-byte.
    """

    @pytest.mark.parametrize(
        "raw_utterance",
        (
            "I think we should use Postgres for this.",
            "Café\tnaïve\r\ntext with  weird   whitespace",
            "",
        ),
    )
    def test_athenaeum_witness_digest_matches_receipt_utterance_digest(
        self, raw_utterance: str
    ) -> None:
        # The upstream receipt call path: normalize,
        # then sha256-hexdigest with no prefix.
        normalized = _reference_normalize(raw_utterance)
        utterance_digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()

        # athenaeum-witness's own path: normalize, then canon.digest (which adds
        # the "sha256:" prefix) over the normalized text.
        pw_digest = canon.digest(canon.normalize(raw_utterance))

        assert pw_digest == "sha256:" + utterance_digest


class TestCanonicalJson:
    def test_sorts_keys(self) -> None:
        assert canon.canonical_json({"b": 1, "a": 2}) == b'{"a":2,"b":1}'

    def test_compact_separators(self) -> None:
        assert canon.canonical_json({"a": [1, 2], "b": "x"}) == b'{"a":[1,2],"b":"x"}'

    def test_ensure_ascii_false_keeps_utf8_bytes(self) -> None:
        out = canon.canonical_json({"a": "café"})
        assert out == '{"a":"café"}'.encode("utf-8")
        assert b"\\u" not in out

    def test_deterministic_regardless_of_input_dict_order(self) -> None:
        a = {"z": 1, "a": 2, "m": 3}
        b = {"a": 2, "m": 3, "z": 1}
        assert canon.canonical_json(a) == canon.canonical_json(b)

    def test_nested_structures(self) -> None:
        obj = {"seq": 1, "segments": [{"kind": "typed", "start": 0, "end": 3}]}
        out = canon.canonical_json(obj)
        assert out == json_round_trip_bytes(obj)


def json_round_trip_bytes(obj: object) -> bytes:
    import json

    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


class TestCanonicalJsonRefusals:
    @pytest.mark.parametrize("value", [1.5, 0.0, 1e300, float("nan"), float("inf"), -float("inf")])
    def test_floats_nan_and_infinity_are_refused(self, value: float) -> None:
        with pytest.raises(ValueError):
            canon.canonical_json({"a": value})
        with pytest.raises(ValueError):
            canon.canonical_json([value])

    @pytest.mark.parametrize("value", [2**53, 2**53 + 1, 2**64, -(2**53), -(2**63)])
    def test_integers_of_2_pow_53_or_more_are_refused(self, value: int) -> None:
        with pytest.raises(canon.CanonicalError):
            canon.canonical_json({"n": value})

    def test_the_largest_safe_integers_are_accepted(self) -> None:
        top = 2**53 - 1
        assert canon.MAX_SAFE_INTEGER == top
        assert canon.canonical_json([top, -top]) == f"[{top},-{top}]".encode()

    def test_bool_is_json_true_false_not_an_integer(self) -> None:
        assert canon.canonical_json({"a": True, "b": False}) == b'{"a":true,"b":false}'

    @pytest.mark.parametrize("key", [1, None, b"k", ("a",)])
    def test_non_string_keys_are_refused(self, key: object) -> None:
        with pytest.raises(canon.CanonicalError):
            canon.canonical_json({key: 1})

    def test_nested_values_are_checked(self) -> None:
        with pytest.raises(ValueError):
            canon.canonical_json({"a": [{"b": {"c": 0.5}}]})

    def test_duplicate_keys_are_refused_by_the_strict_decoder(self) -> None:
        with pytest.raises(canon.CanonicalError, match="duplicate"):
            canon.loads_canonical(b'{"a":1,"a":2}')
        with pytest.raises(canon.CanonicalError, match="duplicate"):
            canon.loads_canonical(b'{"x":{"a":1,"b":2,"a":3}}')

    @pytest.mark.parametrize(
        "doc",
        [b'{"a":1.0}', b'{"a":1e2}', b'{"a":NaN}', b'{"a":Infinity}', b'{"a":-Infinity}',
         b'{"a":9007199254740992}', b'{"a":-9007199254740992}', b'{"a":-0}'],
    )  # fmt: skip
    def test_strict_decoder_refuses_floats_nan_big_ints_and_negative_zero(self, doc: bytes) -> None:
        with pytest.raises(ValueError):
            canon.loads_canonical(doc)

    def test_strict_decoder_refuses_invalid_utf8(self) -> None:
        with pytest.raises(ValueError):
            canon.loads_canonical(b'{"a":"\xff"}')

    def test_strict_decoder_accepts_the_safe_range_boundary(self) -> None:
        assert canon.loads_canonical(b"[9007199254740991,-9007199254740991]") == [
            2**53 - 1,
            -(2**53 - 1),
        ]

    def test_is_canonical_checks_the_exact_bytes(self) -> None:
        assert canon.is_canonical(b'{"a":1,"b":[true,null,"x"]}')
        assert not canon.is_canonical(b'{"b":1,"a":2}')  # key order
        assert not canon.is_canonical(b'{"a": 1}')  # whitespace
        assert not canon.is_canonical(b'{"a":1,"a":1}')  # duplicate
        assert not canon.is_canonical(b'{"a":1.5}')


class TestKeyOrderIsCodePointOrder:
    def test_non_ascii_keys_sort_by_code_point(self) -> None:
        obj = {"é": 1, "z": 2, "a": 3, "Z": 4, "ÿ": 5}
        out = canon.canonical_json(obj)
        assert out == '{"Z":4,"a":3,"z":2,"é":1,"ÿ":5}'.encode()

    def test_astral_plane_sorts_after_bmp_unlike_utf16(self) -> None:
        # U+FFFF < U+1F600 by code point. In UTF-16 the emoji is the
        # surrogate pair D83D DE00, which sorts BEFORE U+FFFF.
        bmp, astral = "￿", "\U0001f600"
        assert sorted([astral, bmp], key=lambda k: k.encode("utf-16-be")) == [astral, bmp]
        out = canon.canonical_json({astral: 1, bmp: 2})
        assert out == f'{{"{bmp}":2,"{astral}":1}}'.encode()

    def test_control_characters_are_escaped_and_other_text_is_literal(self) -> None:
        assert canon.canonical_json({"a": "\x00\n\x1f\"\\é"}) == (
            b'{"a":"\\u0000\\n\\u001f\\"\\\\\xc3\xa9"}'
        )


class TestSigningInput:
    def test_domain_constants(self) -> None:
        assert canon.DOMAIN_PREFIX == "athenaeum-witness/v2/"
        assert canon.SIGNATURE_KINDS == (
            "line",
            "session-cert",
            "enrolment",
            "key-rotate",
            "install-link",
        )

    @pytest.mark.parametrize("kind", canon.SIGNATURE_KINDS)
    def test_formula(self, kind: str) -> None:
        obj = {"b": 1, "a": "x", "sig": "ignored"}
        assert canon.signing_input(kind, obj) == (
            b"athenaeum-witness/v2/" + kind.encode() + b"\x00" + b'{"a":"x","b":1}'
        )

    def test_one_signature_cannot_be_replayed_as_another_kind(self) -> None:
        obj = {"a": 1}
        inputs = {canon.signing_input(k, obj) for k in canon.SIGNATURE_KINDS}
        assert len(inputs) == len(canon.SIGNATURE_KINDS)

    def test_unknown_kind_raises(self) -> None:
        with pytest.raises(ValueError, match="unknown signature kind"):
            canon.signing_input("turn", {})

    def test_only_the_top_level_sig_is_dropped(self) -> None:
        assert canon.signing_input("line", {"a": {"sig": 1}, "sig": 2}) == (
            b'athenaeum-witness/v2/line\x00{"a":{"sig":1}}'
        )

    def test_object_digest_hashes_the_payload_without_sig(self) -> None:
        a = canon.object_digest({"a": 1, "sig": "x"})
        assert a == canon.object_digest({"a": 1, "sig": "y"}) == canon.object_digest({"a": 1})
        assert a == "sha256:" + hashlib.sha256(b'{"a":1}').hexdigest()

    def test_genesis_prev_formula(self) -> None:
        lid = "0123456789abcdef0123456789abcdef"
        want = hashlib.sha256(b"athenaeum-witness/v2/genesis\x00" + lid.encode()).hexdigest()
        assert canon.genesis_prev(lid) == "sha256:" + want

    def test_session_file_stem_is_32_hex_of_sha256(self) -> None:
        stem = canon.session_file_stem("../../etc/passwd")
        assert stem == hashlib.sha256(b"../../etc/passwd").hexdigest()[:32]
        assert len(stem) == 32 and "/" not in stem and "." not in stem


class TestFormatDocMatchesModule:
    """The module is the source of truth; ``docs/format.md`` is checked
    against it, never the reverse."""

    DOC = Path(__file__).resolve().parents[1] / "docs" / "format.md"

    def test_doc_names_every_tag_and_constant_from_the_module(self) -> None:
        text = self.DOC.read_text(encoding="utf-8")
        assert canon.DOMAIN_PREFIX in text
        for kind in canon.SIGNATURE_KINDS:
            assert f"`{kind}`" in text, kind
        assert canon.GENESIS_TAG.replace("\x00", "\\x00") in text
        assert str(canon.MAX_SAFE_INTEGER) in text
        assert "2^53" in text

    def test_doc_lists_no_signature_kind_the_module_lacks(self) -> None:
        text = self.DOC.read_text(encoding="utf-8")
        section = text.split("## Signature kinds", 1)[1].split("\n## ", 1)[0]
        listed = re.findall(r"^\| `([a-z-]+)` \|", section, flags=re.MULTILINE)
        assert tuple(listed) == canon.SIGNATURE_KINDS
