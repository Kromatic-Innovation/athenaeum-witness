# athenaeum-witness record format v2

Status: normative. The key words MUST, MUST NOT, SHOULD and MAY are used as in
RFC 2119. The reference implementation is `src/athenaeum_witness/canon.py` (encoding,
domain tags, genesis) and `src/athenaeum_witness/ledger.py` (lines, chain). If this
document and those modules disagree, `tests/test_athenaeum_witness_canon.py` fails.

## Names on the wire

The package was renamed from `promptwitness` to `athenaeum-witness` before v2
was first released, so every v2 constant that embedded the old name uses the
new one. No v2 line written under the old name is accepted. The one constant
that keeps the old name belongs to v1, which was in use before the rename:

| Constant | Value | Where |
| --- | --- | --- |
| Signature domain prefix | `athenaeum-witness/v2/` | `canon.DOMAIN_PREFIX` |
| v2 genesis input | `athenaeum-witness/v2/genesis\x00` + `ledger_id` | `canon.genesis_prev` |
| Anchor line session | `athenaeum-witness-anchor` | `api.ANCHOR_SESSION` |
| `gap` line `host.app` | `athenaeum-witness` | `ledger.py` |
| `hook_version` prefix | `athenaeum-witness <version>` | the hook and the library |
| OS keystore service | `athenaeum-witness-signing-key` | `signing.py` |
| Windows TPM key name | `athenaeum-witness-tpm-<harness>` | `tpm.py` |
| v1 genesis input (kept) | `promptwitness-genesis\x00` + `ledger_id` | `ledger._genesis_prev_v1` |

The v1 genesis keeps its name because existing v1 ledgers are chained to it;
changing it would turn every v1 chain into a break.

## Canonical encoding

Every hash and every signature in a v2 ledger is computed over canonical JSON.
An encoder MUST produce, and a verifier MUST re-derive, exactly these bytes:

1. UTF-8, no byte-order mark. Output is one line; the ledger adds a single `\n`
   after each line.
2. Object keys are sorted by Unicode code point (not by UTF-16 code unit: U+FFFF
   sorts before U+1F600).
3. Separators are `,` and `:`. No whitespace outside strings.
4. Strings are written literally (`ensure_ascii` false). Only `"` and `\` and the
   control characters U+0000 to U+001F are escaped: `\"`, `\\`, `\b`, `\f`,
   `\n`, `\r`, `\t`, and `\u00xx` (lowercase hex) for the rest. `/` and all
   other characters, including U+007F and U+2028, are not escaped. A string
   MUST NOT contain a lone surrogate.
5. Numbers are integers only, written in decimal with no leading zeros, no `+`,
   no fraction and no exponent. An integer MUST satisfy `|n| < 2^53`, that is
   `-9007199254740991` to `9007199254740991` inclusive (`MAX_SAFE_INTEGER`),
   in both signs. `-0` MUST NOT be written.
6. Floats, `NaN`, `Infinity` and `-Infinity` MUST NOT appear.
7. Object keys MUST be strings and MUST be unique within an object.
8. `true`, `false` and `null` are the JSON literals. A boolean is never an integer.

Writers MUST refuse a value that does not conform (`canonical_json` raises).
Readers MUST refuse a document with a duplicate key, a float, `NaN`/`Infinity`,
an out-of-range integer or invalid UTF-8 (`loads_canonical` raises). A line is
canonical only if re-encoding its decoded value gives the same bytes
(`is_canonical`).

## Signature kinds

Every signature covers

    "athenaeum-witness/v2/" + kind + "\x00" + canonical_json(object without "sig")

where `kind` is one of the following and "without sig" removes the top-level
`sig` member only. A verifier MUST reject a kind it does not know. Because the
kind is inside the signed bytes, a signature made for one kind never verifies as
another.

| Kind | Signs |
|------|-------|
| `line` | a ledger line |
| `session-cert` | a per-session key certificate, signed by the device key |
| `enrolment` | a device key enrolment |
| `key-rotate` | a key rotation |
| `install-link` | an install link |

`signing_input(kind, obj)` returns these bytes. The ledger signs lines with
kind `line`, except `key-rotate` lines, which use kind `key-rotate`. A
`session-cert` object is signed under `session-cert`; the other kinds are
reserved for the objects that introduce them.

Identifiers derived from a signed object MUST hash the payload without `sig`:
`object_digest(obj) = "sha256:" + hex(SHA-256(canonical_json(obj without "sig")))`.
ECDSA P-256 signatures are DER encoded and MUST be low-S.

## Enrolment and statements

An **enrolment** is a canonical JSON object signed by the device key under kind
`enrolment`:

| Field | Notes |
|-------|-------|
| `v` | `2` |
| `kind` | `"enrolment"` |
| `device` | `{key_id, alg, public_key, storage}`: `alg` `"ed25519"`, `public_key` base64 of the raw key, `key_id` derived from it, `storage` as in a session certificate |
| `label` | free text chosen by the caller |
| `created` | `ts` format |
| `sig` | base64 signature over `signing_input("enrolment", enrolment)` |

A verifier MUST reject an enrolment with missing or extra members, a `key_id`
that is not derived from `public_key`, or a bad `sig`. An enrolment proves
possession of the device key; it does not prove identity, and `label` is
unverified. `athenaeum-witness enrol --label <name>` prints one.

`statements.sign_statement(kind, payload)` signs `signing_input(kind, payload)`
with the device key (base64), for a closed allow-list of kinds. This release
allows only `install-link`; `line`, `session-cert`, `enrolment`, `key-rotate`
and unknown kinds are refused, so the device key cannot be asked to sign
another kind's bytes. Adding a kind needs a release.

## Ledger directory

    <ledger_dir>/ledger.lock      exclusive lock held for every append
    <ledger_dir>/ledger_id        the ledger id
    <ledger_dir>/YYYY-MM.jsonl    partitions, one continuous chain

`ledger_id` is 128 random bits written as 32 lowercase hex characters followed
by `\n`. It is created on the first v2 write with an exclusive create
(`O_EXCL`); a writer that loses the race reads the winner's value. It is never
derived from a path. A file that does not hold exactly 32 lowercase hex
characters MUST be refused.

Per-session files (the hook's `state/` cache, and any later per-session key
file) are named by `session_file_stem(session_id)`: the first 32 hex characters
of SHA-256 over the UTF-8 session id. The session id comes from hook input and
is untrusted; it MUST NOT appear in a path.

## Line fields

A v2 line is a canonical JSON object. `v` is the integer `2`.

| Field | Type | Notes |
|-------|------|-------|
| `v` | integer | `2` |
| `ledger_id` | string | 32 lowercase hex; equals the `ledger_id` file |
| `seq` | integer | starts at 1 for the first v2 line, increases by 1 |
| `kind` | string | `turn`, `session-close`, `anchor`, `key-rotate`, `gap` or `session-cert` |
| `ts` | string | UTC, `YYYY-MM-DDTHH:MM:SS.mmmZ`; selects the partition |
| `host` | object | `{app: string, version: string}`; replaces v1 `harness`/`harness_version` |
| `hook_version` | string | |
| `prev` | string | `sha256:` + 64 hex; the previous line's hash, or the genesis |
| `key` | object | `{id, alg, strength, presence, cert?, error?}` |
| `sig` | string | base64 signature; omitted when unsigned |

`turn` lines add `session`, `turn`, `prompt_id`, `prompt_kind`, `prompt_digest`,
`raw_digest`, `prompt_chars`, `segments`, `channel`, `resumed`, `signals`.
`session-close` adds `session`, `turns`, `last_seq`, `turns_witnessed`. `gap`
adds `reason`. `session-cert` adds `cert` (see Signing keys). `anchor` adds
`subject`, `digest`, `op` and `attestation`; a signed `anchor` line also adds
`session`, the signing session its `key.cert` is bound to (the anchor writer
uses the fixed session name `athenaeum-witness-anchor`). `key-rotate` adds the
fields its writer supplies.
`ledger_meta` appears on the first line of a ledger. Readers MUST ignore fields
they do not know. A line MUST NOT carry a principal or a model field.

No prompt text is recorded, only digests, lengths, offsets and labels.

### Reserved fields

- `presence` (object): reserved for a presence claim. Writers of this version do
  not populate it; readers MUST preserve it. A verifier that does not evaluate
  `presence` MUST report it as `not-evaluated`, never as passed or failed.

## Signing keys and session certificates

The hook signs with a per-session Ed25519 key. A device key, one per OS account
per device, signs a certificate for each session key. The device key is stored
outside the ledger directory (`<user config dir>/athenaeum-witness/keys/`), the
session key beside it (`.../sessions/<session_file_stem>.key`); both are raw
32-byte seeds, mode 0600. `key_id` is `"ed25519:" + hex(SHA-256(raw public
key))[:16]`.

A **session certificate** is a canonical JSON object:

| Field | Notes |
|-------|-------|
| `cert_id` | `object_digest` of the certificate without `cert_id` and `sig` |
| `session_key` | base64 of the raw 32-byte session public key |
| `device_key_id` | `key_id` of the signing device key |
| `device_alg` | `"ed25519"` |
| `storage` | `{tier, proof}`; `tier` is `file`, `keychain` or `hardware`, set from the provider that holds the device key (the file tier writes `{"tier": "file", "proof": "declared"}`). `proof` is a claim, not evidence |
| `not_before`, `not_after` | `ts` format; `not_after` is `not_before` plus 12 hours |
| `ledger_id` | the ledger it was issued for |
| `session` | the session id as the hook saw it (`unknown` when there was none) |
| `sig` | base64 Ed25519 signature by the device key over `signing_input("session-cert", cert)` |

It is first written as the `cert` field of a `session-cert` line. That line is
itself an ordinary line: its `sig` is the device key's, kind `line`, and its
`key.id` is the device key's. Every later line of the session carries the
certificate as `key.cert`, is signed by the session key (kind `line`, with
`key.cert` inside the signed bytes), and has `key.id` equal to the `key_id` of
`cert.session_key`. A verifier checks, in order: the line signature under
`cert.session_key`; that `key.id` matches it; `cert_id`; the certificate
signature under the device key named by `device_key_id`; and
`not_before <= ts <= not_after` and `cert.ledger_id == ledger_id`.

For the file tier the certificate adds no security: both keys are files the
same account can read. It exists so every storage tier has one verification
path.

A line the hook could not sign carries no `sig` and no `key.cert`, has
`key.strength` `none`, and carries `key.error`, a short reason
(`cryptography-missing`, `key-unreadable`, `key-create-failed`,
`unsupported-provider`, `TimeoutError`, ...). An unsigned line is not a forged
one; a verifier reports it as unsigned.

`key-rotate` lines are signed (by both keys) under the `key-rotate` signature
kind; every other line under `line`.

## Verifying a line

`verify_line(line, prompt_text, keys, *, policy, independent_time=None,
cert_first_seen=None, anchor_time=None, seen=frozenset())` checks one line
alone. It is pure: the caller keeps the replay set and the register of when each
certificate was first seen. There is NO sequence or `prev` check, because a
remote verifier receives lines out of order. `keys` maps `key_id` to a
`TrustedKey {key_id, alg, public_key, storage, revoked_at}`; `public_key` is raw
Ed25519 (32 bytes) or the X9.63 uncompressed P-256 point, `alg` is `ed25519` or
`ecdsa-p256-sha256`. The policy defaults are `max_cert_lifetime` 12 hours and
`freshness_skew` 10 minutes; the verifier sets them, never the signer.

Every step that can still run after a failure runs, and each failure adds a
reason code:

| Step | Check | Reason code |
|------|-------|-------------|
| 1 | the bytes re-encode byte-for-byte; `v` is 2 | `not-canonical`, `bad-version` |
| 2 | the device key named by `cert.device_key_id` is enrolled; its `alg` matches `cert.device_alg`; `cert_id` recomputes; the certificate signature verifies under `session-cert`; a P-256 signature is minimal DER and low-S | `unknown-device-key`, `alg-mismatch`, `bad-cert-id`, `bad-cert-signature`, `non-canonical-signature`, `high-s-signature` |
| 3 | the line signature verifies under `cert.session_key` (kind `line`); `key.id` is that key's id | `bad-line-signature`, `key-id-mismatch`, `unsigned-line`, `missing-cert` |
| 4 | `cert.ledger_id` and `cert.session` equal the line's | `cert-binding-mismatch` |
| 5 | `not_after - not_before` at most `max_cert_lifetime` | `cert-lifetime-exceeded`, `bad-time` |
| 6 | `not_before <= ts <= not_after` | `ts-outside-cert-window` |
| 7 | `prompt_digest` equals `digest(normalize(prompt_text))`; skipped, with `prompt_checked` false, when no text is given | `prompt-digest-mismatch` |
| 8 | `line_hash` is not in `seen` (the hash is over the canonical re-encoding, so whitespace cannot dodge it) | `replayed-line` |
| 9 | a revoked device key is accepted only if `independent_time` is before `revoked_at` | `key-revoked` |

A `session-cert` line is checked the same way with the device key as signer (no
session key, no prompt). A `key-rotate` line needs both keys enrolled and both
signatures (`sig` by the new key, `prior_sig` by the old, kind `key-rotate`)
valid; a failed prior signature is `bad-prior-signature`; revocation applies to
both keys.

`time_bound` is `window` when `cert_first_seen` (or `anchor_time`) is within
`freshness_skew` of `not_before`, else `revocation-only`. A late first sighting
is not a rejection: certificate dates alone prove nothing, because a device key
signs any certificate a same-account process hands it, so they bound the line
only if the verifier saw the certificate early.

The verdict also reports `storage_declared` (the certificate's claim),
`storage_enrolled` (the verifier's record) and `storage_mismatch` (reported, not
a rejection); `human`, `channel` and `segments` (count and characters per kind,
typed versus pasted) as the line claims them; `line_hash`; `cert_id`; and
`presence`, always `not-evaluated`.

## Verifying a Claude Code transcript

Informative. `athenaeum-witness verify --transcript <session.jsonl> [--keys FILE]`
(`athenaeum_witness.verify.verify_claude_code_transcript`) applies the line check
above to a Claude Code session transcript.

**User records.** A transcript line is a user record when it is a JSON object
with `type` `"user"` and `message.role` `"user"`, and is none of: a tool result
(any `tool_result` content block), `isMeta`, `isSidechain` (a sub-agent's
record), `isCompactSummary`, or local command output (content starting with
`<local-command-stdout>`, `<local-command-stderr>` or `<local-command-caveat>`).
Its text is `message.content` when that is a string, else its `text` blocks
joined by `\n`. Lines that are not JSON objects are skipped.

**Finding the line.** The `turn` line is found by the record's `promptId`
(among lines of the same `sessionId` when there are any), preferring the line
whose `prompt_digest` matches; else by `(sessionId, prompt_digest)`. A slash
command is stored in the transcript expanded into `<command-name>` and
`<command-args>` tags, while the hook saw the typed line, so the typed form
`<name> <args>` is tried as a second text. When the `promptId` has lines but
none matches, the last is used, so the edit is reported rather than hidden.

**Verdicts.** Each record gets one, from `verify_line(line, text, keys,
seen=...)` with a replay set shared across the transcript:

| Verdict | Meaning |
|---------|---------|
| `signed` | `verify_line` returned no reason. |
| `unsigned` | The line has no `sig` and its prompt digest matches. |
| `unknown-key` | The only reason is `unknown-device-key`. |
| `tampered` | Any other reason, including `prompt-digest-mismatch`, a bad signature or certificate, and `replayed-line` (a second record matched a line already used). |
| `not-witnessed` | No line matches the record. |

The hash chain is checked once for the whole ledger. The command exits 0 only
when every record is `signed` and the chain is intact.

**Keys file.** `--keys` names a file of enrolment statements (see
[Enrolment and statements](#enrolment-and-statements)): one JSON object, a JSON
array, or one object per line. Each MUST pass `verify_enrolment`; its
`device.key_id`, `device.alg` and `device.public_key` become a `TrustedKey`
whose `storage` is `device.storage.tier`. Without `--keys` the command trusts
the account's own device key, if one exists.

## Chain

`line_hash = "sha256:" + hex(SHA-256(canonical_json(line including sig)))`.
`prev` of a line is the `line_hash` of the line before it.

The genesis `prev` of a v2 ledger, carried by its first line, is

    "sha256:" + hex(SHA-256("athenaeum-witness/v2/genesis\x00" + UTF-8(ledger_id)))

where `ledger_id` is the 32 ASCII characters. `genesis_prev(ledger_id)` computes it.

## v1 lines (legacy)

A line whose `v` is below 2, or absent, is a v1 line. A reader MUST accept it
and MUST report it as `unsigned-legacy`. A v1 line's `sig`, if any, is not
evaluated and not counted as signed. v1 lines carry `harness` and
`harness_version`; a reader maps them to `host.app` and `host.version` for
display and leaves the line's bytes untouched. Nothing is migrated: v1 lines
are never rewritten.

A directory may hold v1 lines followed by v2 lines. The v1 lines form their own
chain, checked against the v1 genesis
`SHA-256("promptwitness-genesis\x00" + ledger_id)`. The first v2 line after them
starts a new chain: `seq` 1, `prev` equal to the v2 genesis of the new
`ledger_id`. That transition is not a chain break. A v1 line that follows a v2
line is a break.
