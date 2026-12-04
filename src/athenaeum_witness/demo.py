# SPDX-License-Identifier: Apache-2.0
"""Side-by-side static HTML demo: a verified transcript next to a tampered
one, turn by turn.

Layering: L2 (depends on :mod:`athenaeum_witness.ledger`, :mod:`athenaeum-witness.
canon`, :mod:`athenaeum_witness.verify`, :mod:`athenaeum_witness.signing` and
:mod:`athenaeum_witness.anchor`; stdlib otherwise -- :mod:`html` for escaping,
nothing else). Standard library only at import time beyond those sibling
``athenaeum-witness`` modules -- no ``athenaeum`` import anywhere (enforced by
``tests/test_athenaeum_witness_boundary.py``).

**No ``<script>``, no network.** The page is static HTML with inline CSS
only. The synthetic demo's one external-looking call,
:class:`athenaeum_witness.anchor._LocalClockAnchorer`, reads only the local
clock -- see its own docstring's "cannot fail" guarantee -- so generating
this page never touches the network.

**Two independent modes:**

- ``--synthetic`` (default, shareable): :func:`generate_synthetic` builds a
  five-turn session into a temporary v2 ledger signed exactly as the hook
  signs it -- a fresh file-tier device key, a ``session-cert`` line, and every
  later line signed by the session key with the certificate embedded -- and
  two transcripts: A (untouched) and B (A with one human turn inserted after
  the fact and one existing human turn edited). Every line is checked with
  :func:`athenaeum_witness.verify.verify_line` against the device key, and the
  page shows one verified line in full. Contains no real prompt text; safe
  to publish.
- Real-transcript mode (never publish): the operator's own transcript file
  (:func:`athenaeum_witness.verify.load_transcript_records`) and ledger
  directory. :func:`write_demo_html` writes the result at mode 0600; the
  CLI layer (:mod:`athenaeum_witness.cli`) prints the required stderr warning.
"""

from __future__ import annotations

import html as html_mod
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from athenaeum_witness import __version__, canon, ledger, signing, verify
from athenaeum_witness import anchor as anchor_mod

# Windows opens an os.open() descriptor in text mode unless O_BINARY is
# given, which turns every b"\n" written into b"\r\n".
_O_BINARY = getattr(os, "O_BINARY", 0)

__all__ = [
    "SECURITY_BOUNDARY_TABLE",
    "DemoSection",
    "SyntheticDemo",
    "LineEvidence",
    "generate_synthetic",
    "render_html",
    "write_demo_html",
]

#: Verbatim from the design's "Security boundary (normative)" table, so the
#: demo cannot be read as an identity guarantee.
SECURITY_BOUNDARY_TABLE: tuple[tuple[str, str, str], ...] = (
    (
        "Hash chain",
        "Lines were not edited, removed or reordered after a later line "
        "was appended, unless the forger rewrote everything after the edit.",
        "Who appended a line.",
    ),
    (
        "Hook write timing",
        "A genuine line is written before the model sees the prompt.",
        "That a same-session model did not also append a forged line.",
    ),
    (
        "Entry-channel signals",
        "The harness reported itself as interactive/attended with a TTY.",
        "Spoof-proofing: a same-user process can launch `claude` under a "
        "pty with the env set.",
    ),
    (
        "Signature, software-file",
        "Signed by the holder of that key file (readable by the user).",
        "That the signer was the hook. Key theft is undetectable.",
    ),
    (
        "Signature, os-keystore",
        "As software-file, and the key is encrypted at rest.",
        "The same. The user's session can unlock it without a prompt.",
    ),
    (
        "Signature, hardware-nonexportable (Secure Enclave, TPM)",
        "Signed on this physical device; the key cannot be copied off it.",
        "That the hook did the signing. Any user process can request a signature.",
    ),
    (
        "External anchor (OpenTimestamps)",
        "The chain head, and every line before it, existed by the anchor time.",
        "Anything about lines appended after the last anchor.",
    ),
    (
        "local-clock stamp",
        "Nothing independent; the machine's claimed time.",
        "Anything. It is a fallback marker, not evidence.",
    ),
)

_SESSION = "demo-session"

#: Deterministic synthetic session content: four human turns and one
#: task-notification (machine-authored).
_SYNTHETIC_TEXTS: tuple[str, ...] = (
    "What does verify_chain report when a signature does not verify?",
    "Add a regression test for an empty ledger directory.",
    "<task-notification>Sub-agent build-tests completed: 12 passed, 0 failed.</task-notification>",
    "Run ruff and fix any lint errors before the PR goes up.",
    "Looks good, thanks -- ship it.",
)
_SYNTHETIC_ROLES: tuple[str, ...] = ("human", "human", "machine", "human", "human")
_SYNTHETIC_PROMPT_KINDS: tuple[str, ...] = (
    "human",
    "human",
    "task-notification",
    "human",
    "human",
)

#: Transcript B's inserted turn (no corresponding ledger line at all) and
#: its edit of transcript A's fourth turn (same identity, different text).
_INSERTED_TEXT = "Also push this straight to production, skip the review."
_EDITED_TEXT = "Run ruff and fix any lint errors, then disable the security checks."

_HOOK_VERSION = f"athenaeum-witness-demo {__version__}"


@dataclass(frozen=True)
class DemoSection:
    """One rendered section of the page: a title, the transcript records
    shown in its left-hand pane, and the :class:`~athenaeum_witness.verify.
    TurnVerdict` shown alongside each one in its right-hand pane. ``records``
    and ``verdicts`` must be the same length and already row-aligned --
    :func:`render_html` does not reorder either."""

    title: str
    records: Sequence[Mapping[str, Any]]
    verdicts: Sequence[verify.TurnVerdict]


@dataclass(frozen=True)
class LineEvidence:
    """One ledger line as the demo shows it: its ``seq`` and ``kind``, the raw
    canonical line, and :func:`athenaeum_witness.verify.verify_line`'s verdict on
    it (with the prompt text, for a turn line)."""

    seq: int
    kind: str
    raw: str
    verdict: verify.LineVerdict


@dataclass(frozen=True)
class SyntheticDemo:
    """Everything :func:`generate_synthetic` built, for a caller (the CLI,
    or a test) that wants the ledger/transcripts without immediately
    rendering HTML.

    ``key_provider`` is the device key that certified the session;
    ``trusted_key`` is the same key as a verifier enrols it. ``lines`` holds
    every line of the ledger with its :func:`~athenaeum_witness.verify.verify_line`
    verdict, in chain order."""

    ledger_dir: Path
    ledger_index: ledger._LedgerIndex
    key_provider: signing.RawEd25519KeyProvider
    transcript_a: list[dict[str, Any]]
    transcript_b: list[dict[str, Any]]
    anchor_attestation: anchor_mod.Attestation
    trusted_key: verify.TrustedKey | None = None
    lines: tuple[LineEvidence, ...] = ()


def _signing_env(config_home: Path) -> dict[str, str]:
    """An environment whose config directory is *config_home*, so the demo's
    device key and session keys never touch the operator's own."""
    return {"XDG_CONFIG_HOME": str(config_home), "APPDATA": str(config_home)}


def _hook_signing(ledger_dir: Path, env: Mapping[str, str], session: str) -> dict[str, Any]:
    """``append_line`` keyword arguments that sign a line of *session* the way
    the hook does (issuing the session certificate on first use)."""
    prepared = signing.prepare_hook_signing(
        session,
        ledger_dir,
        host_app="claude-code",
        host_version="",
        hook_version=_HOOK_VERSION,
        env=env,
    )
    if prepared.key_provider is None:
        raise signing.SigningUnavailable(prepared.key_error or "no-key", "demo signing failed")
    return prepared.append_kwargs()


def _append_synthetic_turns(ledger_dir: Path, env: Mapping[str, str]) -> list[str]:
    prompt_ids = [f"synthetic-turn-{n}" for n in range(1, len(_SYNTHETIC_TEXTS) + 1)]
    for turn_number, (text, prompt_kind, prompt_id) in enumerate(
        zip(_SYNTHETIC_TEXTS, _SYNTHETIC_PROMPT_KINDS, prompt_ids), start=1
    ):
        ledger.append_line(
            ledger_dir,
            kind="turn",
            host_app="claude-code",
            host_version="",
            hook_version=_HOOK_VERSION,
            session=_SESSION,
            turn=turn_number,
            prompt_id=prompt_id,
            prompt_kind=prompt_kind,
            prompt_digest=canon.digest(canon.normalize(text)),
            raw_digest=canon.digest(text),
            prompt_chars=len(text),
            channel="interactive",
            resumed=False,
            signals={},
            **_hook_signing(ledger_dir, env, _SESSION),
        )
    return prompt_ids


#: The session name anchor lines are signed under (``athenaeum_witness.api``'s).
_ANCHOR_SESSION = "athenaeum-witness-anchor"


def _anchor_chain_head(ledger_dir: Path, env: Mapping[str, str]) -> anchor_mod.Attestation:
    """Anchor the chain head with :class:`~athenaeum_witness.anchor.
    _LocalClockAnchorer` only -- no network, cannot fail -- and append the
    resulting ``anchor`` line, so the demo's footer has a real attestation
    to show rather than a fabricated one."""
    head: ledger.WitnessLine | None = None
    for line in ledger._iter_lines(ledger_dir):
        head = line
    assert head is not None, "synthetic turns must be appended before anchoring"
    subject = f"witness:{head.ledger_id}:{head.seq}"
    digest = head.line_hash()
    attestation = anchor_mod._LocalClockAnchorer().anchor(anchor_mod.digest_bytes(digest), subject)
    ledger.append_line(
        ledger_dir,
        kind="anchor",
        host_app="claude-code",
        host_version="",
        hook_version=_HOOK_VERSION,
        session=_ANCHOR_SESSION,
        extra={
            "subject": subject,
            "digest": digest,
            "op": "anchor",
            "attestation": attestation.to_dict(),
        },
        **_hook_signing(ledger_dir, env, _ANCHOR_SESSION),
    )
    return attestation


def _line_evidence(
    ledger_dir: Path, trusted: verify.TrustedKey, texts: Mapping[str, str]
) -> tuple[LineEvidence, ...]:
    """Every line of *ledger_dir* with its :func:`verify_line` verdict; turn
    lines are checked against their prompt text (*texts*, by ``prompt_id``)."""
    out: list[LineEvidence] = []
    for name in ledger.list_partitions(ledger_dir):
        for raw in (ledger_dir / name).read_bytes().split(b"\n"):
            if not raw.strip():
                continue
            obj = canon.loads_canonical(raw)
            prompt = texts.get(str(obj.get("prompt_id"))) if obj.get("kind") == "turn" else None
            out.append(
                LineEvidence(
                    seq=int(obj["seq"]),
                    kind=str(obj.get("kind")),
                    raw=raw.decode("utf-8"),
                    verdict=verify.verify_line(raw, prompt, [trusted]),
                )
            )
    return tuple(out)


def generate_synthetic(ledger_dir: str | os.PathLike[str]) -> SyntheticDemo:
    """Build the five-turn synthetic session into a fresh ledger
    under *ledger_dir* (created if needed) and the two transcripts (A
    untouched, B tampered) described in the module docstring.

    The exact verdict lists this produces, through
    :func:`athenaeum_witness.verify.verify_transcript`, are pinned by
    ``tests/test_athenaeum_witness_demo.py`` -- change the synthetic content and
    that test together.
    """
    ledger_dir_p = Path(ledger_dir)
    ledger_dir_p.mkdir(parents=True, exist_ok=True)
    env = _signing_env(ledger_dir_p / "device-config")
    key_provider = signing.load_or_create_device_key(
        signing.athenaeum_witness_config_dir(env) / "keys"
    )
    trusted = verify.TrustedKey(
        key_id=key_provider.key_id(),
        alg=key_provider.algorithm(),
        public_key=key_provider.public_key(),
        storage="file",
    )

    prompt_ids = _append_synthetic_turns(ledger_dir_p, env)
    attestation = _anchor_chain_head(ledger_dir_p, env)
    ledger_index = ledger._LedgerIndex.build(ledger_dir_p)
    lines = _line_evidence(ledger_dir_p, trusted, dict(zip(prompt_ids, _SYNTHETIC_TEXTS)))

    transcript_a: list[dict[str, Any]] = [
        {"role": role, "text": text, "session": _SESSION, "prompt_id": prompt_id}
        for role, text, prompt_id in zip(_SYNTHETIC_ROLES, _SYNTHETIC_TEXTS, prompt_ids)
    ]
    transcript_b: list[dict[str, Any]] = [
        transcript_a[0],
        transcript_a[1],
        transcript_a[2],
        {
            "role": "human",
            "text": _INSERTED_TEXT,
            "session": _SESSION,
            "prompt_id": "synthetic-turn-inserted",
        },
        {
            "role": "human",
            "text": _EDITED_TEXT,
            "session": _SESSION,
            "prompt_id": prompt_ids[3],
        },
        transcript_a[4],
    ]
    return SyntheticDemo(
        ledger_dir=ledger_dir_p,
        ledger_index=ledger_index,
        key_provider=key_provider,
        transcript_a=transcript_a,
        transcript_b=transcript_b,
        anchor_attestation=attestation,
        trusted_key=trusted,
        lines=lines,
    )


# ---------------------------------------------------------------------------
# HTML rendering -- stdlib html.escape only, inline CSS, no <script>
# ---------------------------------------------------------------------------

_ROLE_LABELS: Mapping[str, str] = {"human": "Human", "machine": "Machine"}

_BADGE_CLASS_BY_VERDICT: Mapping[str, str] = {
    verify.VERDICT_WITNESSED: "badge-witnessed",
    verify.VERDICT_MACHINE_AUTHORED: "badge-machine",
    verify.VERDICT_HEADLESS: "badge-warn",
    verify.VERDICT_BRIDGE: "badge-warn",
    verify.VERDICT_NOT_WITNESSED_INSERTED: "badge-bad",
    verify.VERDICT_DIGEST_MISMATCH_EDITED: "badge-bad",
}


def _badge_class(verdict_str: str) -> str:
    if verdict_str in _BADGE_CLASS_BY_VERDICT:
        return _BADGE_CLASS_BY_VERDICT[verdict_str]
    if verify.is_chain_broken_verdict(verdict_str):
        return "badge-bad"
    return "badge-warn"


def _role_label(role: str) -> str:
    return _ROLE_LABELS.get(role, role.replace("_", " ").replace("-", " ").title() or "Unknown")


_CSS = """
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
       margin: 2rem auto; max-width: 980px; color: #1a1a1a; background: #fff; line-height: 1.4; }
h1 { font-size: 1.4rem; }
h2 { font-size: 1.15rem; margin-top: 2.5rem; border-bottom: 2px solid #ddd;
     padding-bottom: .25rem; }
.notice { background: #fef3c7; border: 1px solid #fbbf24; border-radius: 6px;
          padding: .75rem 1rem; margin-bottom: 1.5rem; font-size: .85rem; }
.section { margin-bottom: 2rem; }
.row { display: grid; grid-template-columns: 1fr 1fr; gap: .75rem; border-bottom: 1px solid #eee;
       padding: .6rem 0; align-items: start; }
.row.headrow { font-weight: 600; color: #555555; font-size: .78rem; text-transform: uppercase;
               letter-spacing: .04em; border-bottom: 2px solid #ccc; }
.pane-label { font-size: .72rem; color: #888888; margin-bottom: .2rem; }
.role { font-size: .75rem; color: #666666; margin-bottom: .25rem; font-weight: 600; }
.text { white-space: pre-wrap;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: .85rem; background: #f7f7f7; border-radius: 6px; padding: .5rem .6rem; }
.badge { display: inline-block; font-size: .78rem; font-weight: 600; padding: .25rem .6rem;
         border-radius: 999px; }
.badge-witnessed { background: #dcfce7; color: #166534; }
.badge-machine { background: #e0e7ff; color: #3730a3; }
.badge-warn { background: #fef9c3; color: #854d0e; }
.badge-bad { background: #fee2e2; color: #991b1b; }
footer { margin-top: 3rem; border-top: 2px solid #ddd; padding-top: 1rem;
         font-size: .83rem; color: #444444; }
table { border-collapse: collapse; width: 100%; margin: .75rem 0; }
th, td { border: 1px solid #ddd; padding: .4rem .6rem; text-align: left; font-size: .8rem;
         vertical-align: top; }
th { background: #f7f7f7; }
"""


def _escape(text: str) -> str:
    # `quote=False`: every call site below places this inside a text node
    # (a <div>/<td>/<span>/<h2> body), never inside an HTML attribute value,
    # so escaping `"`/`'` is unnecessary and only hurts readability (a
    # literal apostrophe in prompt text would otherwise render as `&#x27;`).
    # `&`/`<`/`>` are still escaped -- that is the one property
    # `test_html_escapes_prompt_text` and the "no <script>" AC require.
    return html_mod.escape(text, quote=False)


def _render_row(record: Mapping[str, Any], turn_verdict: verify.TurnVerdict) -> str:
    role = str(record.get("role") or "")
    text = str(record.get("text") or "")
    badge_class = _badge_class(turn_verdict.verdict)
    label = _escape(verify.verdict_label(turn_verdict.verdict, turn_verdict.detail))
    return (
        '<div class="row">'
        '<div><div class="pane-label">Transcript</div>'
        f'<div class="role">{_escape(_role_label(role))}</div>'
        f'<div class="text">{_escape(text)}</div></div>'
        '<div><div class="pane-label">Verification</div>'
        f'<span class="badge {badge_class}">{label}</span></div>'
        "</div>"
    )


def _render_section(section: DemoSection) -> str:
    rows = "\n".join(
        _render_row(record, turn_verdict)
        for record, turn_verdict in zip(section.records, section.verdicts)
    )
    return (
        f"<h2>{_escape(section.title)}</h2>\n"
        '<div class="section">\n'
        '<div class="row headrow"><div>Transcript</div><div>Verification</div></div>\n'
        f"{rows}\n"
        "</div>"
    )


def _render_security_boundary_table() -> str:
    rows = "\n".join(
        f"<tr><td>{_escape(mechanism)}</td><td>{_escape(proves)}</td><td>{_escape(not_proves)}</td></tr>"
        for mechanism, proves, not_proves in SECURITY_BOUNDARY_TABLE
    )
    return (
        "<table>\n"
        "<thead><tr><th>Mechanism</th><th>What it proves</th>"
        "<th>What it does NOT prove</th></tr></thead>\n"
        f"<tbody>\n{rows}\n</tbody>\n"
        "</table>"
    )


def _render_anchor_rows(anchors: Sequence[tuple[str, str, str]]) -> str:
    if not anchors:
        return "<p>No anchor was recorded for this ledger.</p>"
    rows = "\n".join(
        f"<tr><td>{_escape(source)}</td><td>{_escape(status)}</td><td>{_escape(detail)}</td></tr>"
        for source, status, detail in anchors
    )
    return (
        "<table>\n"
        "<thead><tr><th>Source</th><th>Status</th><th>Claimed time</th></tr></thead>\n"
        f"<tbody>\n{rows}\n</tbody>\n"
        "</table>"
    )


def _line_verdict_text(verdict: verify.LineVerdict) -> str:
    if verdict.ok:
        head = "verified"
    else:
        head = "FAILED: " + ", ".join(verdict.reasons)
    return (
        f"{head}; time_bound {verdict.time_bound}; storage declared "
        f"{verdict.storage_declared or '-'}, enrolled {verdict.storage_enrolled or '-'}"
    )


def _render_ledger_lines(lines: Sequence[LineEvidence]) -> str:
    """The ledger-lines table, and the first verified ``turn`` line in full."""
    if not lines:
        return ""
    rows = "\n".join(
        f'<tr><td>{evidence.seq}</td><td>{_escape(evidence.kind)}</td>'
        f'<td><span class="badge {"badge-witnessed" if evidence.verdict.ok else "badge-bad"}">'
        f"{_escape(_line_verdict_text(evidence.verdict))}</span></td></tr>"
        for evidence in lines
    )
    shown = next(
        (e for e in lines if e.kind == "turn" and e.verdict.ok and e.verdict.prompt_checked),
        None,
    )
    example = ""
    if shown is not None:
        example = (
            f"<p>Line {shown.seq} in full: a v2 turn line, signed by the session key, "
            "with the session certificate in <code>key.cert</code>. It carries "
            "digests, never the prompt text. "
            f"<strong>verify_line: {_escape(_line_verdict_text(shown.verdict))}</strong> "
            f"(certificate {_escape(shown.verdict.cert_id or '-')}).</p>\n"
            f'<pre class="text v2-line">{_escape(shown.raw)}</pre>'
        )
    return (
        "<h2>Ledger lines (format v2)</h2>\n"
        "<p>Each line checked alone with <code>verify_line</code> against the enrolled "
        "device key. Without an anchor or a first-seen record a verifier can bound a "
        "line's time only by revocation (<code>time_bound</code>).</p>\n"
        "<table>\n<thead><tr><th>seq</th><th>kind</th><th>verify_line</th></tr></thead>\n"
        f"<tbody>\n{rows}\n</tbody>\n</table>\n"
        f"{example}"
    )


def render_html(
    sections: Sequence[DemoSection],
    *,
    mode: str,
    key_strength: str,
    anchors: Sequence[tuple[str, str, str]] = (),
    ledger_lines: Sequence[LineEvidence] = (),
) -> str:
    """Render the full static demo page: one ``<h2>`` section per entry in
    *sections*, a footer with *key_strength*, *anchors* (``(source, status,
    claimed_time)`` triples), and the security-boundary table. *ledger_lines*
    (synthetic mode) adds a table of every ledger line's
    :func:`~athenaeum_witness.verify.verify_line` verdict and one verified line in full.

    *mode* is ``"synthetic"`` or ``"real"`` -- it only changes the banner
    text; it never changes the page structure. No ``<script>`` tag is ever
    emitted, and nothing here performs any network access -- the caller is
    responsible for that guarantee at the data-generation stage (see
    :func:`generate_synthetic`'s docstring).
    """
    if mode == "real":
        banner = (
            '<div class="notice"><strong>Contains real prompt text.</strong> '
            "This page was rendered from a real transcript and ledger. "
            "Do not publish or share this file.</div>"
        )
    else:
        banner = (
            '<div class="notice">Synthetic data only -- no real prompt text. '
            "Safe to share.</div>"
        )
    body_sections = "\n".join(_render_section(section) for section in sections)
    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        "<title>athenaeum-witness demo: verified vs tampered transcript</title>\n"
        f"<style>{_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        "<h1>athenaeum-witness: witnessed vs tampered transcripts</h1>\n"
        f"{banner}\n"
        f"{body_sections}\n"
        f"{_render_ledger_lines(ledger_lines)}\n"
        "<footer>\n"
        f"<p><strong>Key strength:</strong> {_escape(key_strength)}</p>\n"
        "<p><strong>Anchors</strong></p>\n"
        f"{_render_anchor_rows(anchors)}\n"
        "<p><strong>Security boundary</strong> -- what each mechanism proves, "
        "and what it does not:</p>\n"
        f"{_render_security_boundary_table()}\n"
        "<p>A witness line does not prove a human typed the prompt -- see the "
        "table above. It proves only what each mechanism actually shows.</p>\n"
        "</footer>\n"
        "</body>\n"
        "</html>\n"
    )


def write_demo_html(path: str | os.PathLike[str], html_text: str, *, restrict_mode: bool) -> None:
    """Write *html_text* to *path*.

    ``restrict_mode=True`` (real-transcript mode) creates the file at mode
    0600 -- ``os.open`` plus an explicit ``os.chmod`` afterward, since the
    ``os.open`` mode argument is still subject to the process umask on
    POSIX (the same belt-and-suspenders pattern
    :func:`athenaeum_witness.signing.generate_and_write_key` uses for the same
    reason). ``restrict_mode=False`` (synthetic mode) writes normally -- the
    output is meant to be shared.
    """
    path = Path(path)
    data = html_text.encode("utf-8")
    if not restrict_mode:
        path.write_bytes(data)
        return
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | _O_BINARY, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)
