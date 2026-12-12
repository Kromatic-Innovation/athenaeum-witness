# athenaeum-witness

A tamper-evident, hash-chained ledger that witnesses the prompts an LLM
harness receives, written by the harness's own prompt hook before the model
sees the prompt.

It records a digest of each prompt, never the prompt text. Later you can
check a transcript against the ledger and see, turn by turn, which prompts
were witnessed and which were not: an edited turn, a turn nobody typed, or a
gap in the chain.

> **Experimental.** athenaeum-witness is pre-1.0. Flags, on-disk formats and
> import paths may change in a minor release.

Claude Code is the one harness with an adapter today
(`athenaeum_witness.harness.claude_code`). The ledger, signing and anchoring
layers do not depend on any harness.

## What it proves, and what it does not

Read this section before relying on a ledger.

The prompt hook runs as the same OS user, with the same environment, as the
model's own shell tool. **Unless you add a separate OS user, no file and no
key on the machine is out of the model's reach.** Any process running as that
user can run the same append code, recompute a valid chain hash, and ask any
key to sign. `chflags uappnd` / `chattr +a` can be cleared by the file's
owner; only `sappnd` cannot, and setting it needs root.

So a ledger line does **not** prove that a human typed the prompt. Each
mechanism proves only this:

| Mechanism | What it proves | What it does NOT prove |
|---|---|---|
| Hash chain | Lines were not edited, removed or reordered after a later line was appended, unless the forger rewrote everything after the edit. | Who appended a line. |
| Hook write timing | A genuine line is written before the model sees the prompt. | That a same-session model did not also append a forged line. |
| Entry-channel signals | The harness reported itself as interactive/attended with a TTY. | Spoof-proofing: a same-user process can launch the harness under a pty with the environment set. |
| Signature, `software-file` (the hook's default) | Signed by the holder of the session key, which a device key certified. Both are files readable by the user. | That the signer was the hook. Key theft is undetectable, and the certificate adds no security at this tier. |
| Signature, `os-keystore` | As `software-file`, and the key is encrypted at rest. | The same. The user's session can unlock it without a prompt. |
| Signature, `hardware-nonexportable` (Windows TPM; macOS Secure Enclave is an untested beta, no claim) | Windows TPM, once a real-hardware run is recorded: signed on this physical device; the key cannot be copied off it. Secure Enclave: nothing is claimed. | That the hook did the signing. Any user process can request a signature. |
| External anchor (OpenTimestamps) | The chain head, and every line before it, existed by the anchor time. | Anything about lines appended after the last anchor. |
| `local-clock` stamp | Nothing independent; the machine's claimed time. | Anything. It is a fallback marker, not evidence. |

Per-signature user presence (a `hardware-presence` tier, such as a Touch ID
prompt per signature) would prove physical presence. No adapter for it is
built (design ruling 1, below); the protocol keeps the seam only.

**Attack windows that stay open.** These are honest limits, not closed ones:

- **Live in-session forgery.** A misaligned or prompt-injected model appends
  a forged human-kind line before the next anchor, and edits the transcript
  to match. Periodic in-session anchoring bounds the window to the anchoring
  interval, and cross-checks (prompt id, origin kind, entry point, record
  order, per-session monotonic turn and timestamp) raise the bar. Only
  presence-gated signing would close it.
- **Deleting the whole ledger.** Detectable only through anchor records you
  have copied somewhere off the machine.
- **Editing the hook configuration.** Out of scope. Every line records the
  hook version, so a stretch with no witness lines is visible as missing
  lines.

`witnessed` is defined narrowly: *a witness line written by the harness hook
for an interactive, human-kind prompt (or slash-command arguments) whose
digest matches, with an intact chain.* It does **not** mean "a verified
human identity".

## Install

```sh
pip install athenaeum-witness                # ledger, signing (cryptography), verify, status, local-clock anchors
pip install 'athenaeum-witness[anchor]'      # + OpenTimestamps anchoring
```

If pip reports "Could not find a version that satisfies the requirement" and
mentions `Requires-Python >=3.13`, your default `python3` is older. Install
with a 3.13 or later interpreter explicitly, for example
`python3.13 -m venv .venv && .venv/bin/pip install athenaeum-witness`.
If you install this way, the command is `.venv/bin/athenaeum-witness`. Use its
absolute path wherever this README says `athenaeum-witness`, including all
three hook commands in `settings.json`: Claude Code runs hook commands without
activating the virtual environment, so a plain `athenaeum-witness` is not found
and nothing is recorded.

Python 3.13 or later. `cryptography` is a runtime dependency: the hook signs
every line. OpenTimestamps is optional and imported lazily; a missing one
degrades to a `failed` anchor, never to a blocked hook. If `cryptography` is
broken or missing anyway, the hook writes an unsigned line with
`key.error = "cryptography-missing"` rather than blocking, and `keygen` and
`demo --synthetic` exit 1 with an install hint.

**Network and processes.** Only anchoring touches the network: OpenTimestamps
anchoring contacts the public calendars (`a.pool.opentimestamps.org`,
`b.pool.opentimestamps.org`, `a.pool.eternitywall.com`), and checking a proof
queries a public block explorer (`blockstream.info` by default;
`ATHENAEUM_WITNESS_OTS_BLOCK_SOURCE` overrides it, `offline` disables it). The
hook may start detached background processes of its own (a periodic anchor run,
and a session-certificate retry), and may run small local tools: `ps` to tell
an interactive prompt from a scripted one, the OS append-only file attribute
command, and the keychain, TPM or Secure Enclave helper for the key tier you
chose.

## Use

```sh
athenaeum-witness hook claude-code --event user-prompt-submit   # UserPromptSubmit hook: witness the prompt
athenaeum-witness hook claude-code --event session-start        # SessionStart hook: issue the session certificate
athenaeum-witness hook claude-code --event session-end          # SessionEnd hook: append a session-close line
athenaeum-witness enrol --label <name>         # print a signed enrolment statement for the device key
athenaeum-witness status                       # head seq, chain_ok, partitions, key strength
athenaeum-witness anchor                       # anchor the chain head (local-clock + OpenTimestamps)
athenaeum-witness verify --transcript SESSION.jsonl [--keys FILE]   # one verdict per user record
athenaeum-witness demo --synthetic             # static HTML: a verified transcript beside a tampered one
athenaeum-witness keygen --tier file|keychain|hardware   # choose the device key's tier (optional)
```

`athenaeum-witness <command> --help` lists each command's flags.

### Registering the hooks (Claude Code)

Add the three hook commands to `$HOME/.claude/settings.json` (or a project's
`.claude/settings.json`). Nothing else is needed: the hook creates the device
key and signs every line on first use.

```json
{
  "hooks": {
    "UserPromptSubmit": [
      { "hooks": [{ "type": "command", "command": "athenaeum-witness hook claude-code --event user-prompt-submit" }] }
    ],
    "SessionStart": [
      { "hooks": [{ "type": "command", "command": "athenaeum-witness hook claude-code --event session-start" }] }
    ],
    "SessionEnd": [
      { "hooks": [{ "type": "command", "command": "athenaeum-witness hook claude-code --event session-end" }] }
    ]
  }
}
```

The hook command never blocks or changes a turn: it never raises, never writes
to stdout (Claude Code would add stdout to the model's context) and always
exits 0. A failure is reported on stderr at most once a day (stamp file
`<config>/athenaeum-witness/hook-warn-stamp`). The session id is taken from
`CLAUDE_CODE_SESSION_ID`, else from the hook's stdin `session_id`.
`SessionStart` is optional; it gives a hardware-tier device key 10 s to issue
the certificate instead of the prompt's 2 s.

Register `user-prompt-submit` once. If it is registered twice (say in both the
user and the project settings), every prompt gets two lines with the same
`prompt_id` and digest, written within seconds of each other; `athenaeum-witness
status` reports them as `duplicate_turn_lines` and warns on stderr. (A prompt
typed again while a turn runs also reuses the `prompt_id`, but not within 5 s,
so it is not counted.)

An integration that runs in-process can call `athenaeum_witness.record_turn(raw,
env)` instead (see [Public API](#public-api)). That call raises on failure, so
the caller must catch it.

### Verifying a transcript

```sh
athenaeum-witness verify --transcript "$HOME/.claude/projects/<project>/<session>.jsonl" --keys enrolled.json
```

`verify` reads a Claude Code session transcript, finds the ledger line of each
user record (by `promptId`, then by session and prompt digest), checks it with
[`verify_line`](#verifying-a-single-line) including the prompt text, and prints
one verdict per record, never the prompt text:

| Verdict | Meaning |
|---|---|
| `signed` | A ledger line witnesses this prompt and every check passed under an enrolled device key. |
| `unsigned` | A ledger line witnesses this prompt, but it was written unsigned (signing off or failed; the line's `key.error` says why). |
| `unknown-key` | The line is consistent but signed under a device key you have not enrolled. |
| `tampered` | A line matches the record but a check failed: the text was edited, a signature or certificate does not verify, or the record repeats a prompt already counted. The failing reason codes are printed. |
| `not-witnessed` | No ledger line matches: a prompt nobody's hook saw. |

It exits 0 only when every record is `signed` and the hash chain is intact.
`--keys` is a file of enrolment statements (`athenaeum-witness enrol` output; one,
a JSON array, or one per line). Without it, `verify` trusts this account's own
device key, which is the right check for your own ledger and no check at all of
someone else's. `--ledger DIR` overrides the ledger directory, and `--json`
prints the full report. A file holding a JSON array of `{role, text, session,
prompt_id}` objects is still read in the older per-turn format, which checks the
chain and digests but no signature.

**What a `signed` verdict means.** It means the line was signed by a session key
that an enrolled device key certified, for this ledger and session, and that the
prompt text matches the digest. It does not mean a human typed it: see
[the table above](#what-it-proves-and-what-it-does-not). Two fields qualify it:

- **`time_bound`.** `window` when the verifier saw the certificate (or an anchor)
  within 10 minutes of its `not_before`; otherwise `revocation-only`. A device
  key signs any certificate a same-account process asks for, so certificate
  dates alone bound nothing; without an early sighting the only time limit is
  the key's revocation. The CLI has no first-seen register, so it reports
  `revocation-only`; use `verify_line(..., cert_first_seen=...)` to keep one.
- **`storage`, declared versus enrolled.** `storage=<declared>/<enrolled>`: the
  tier the certificate claims (`file`, `keychain`, `hardware`, always
  `proof: "declared"`) and the tier you recorded when you enrolled the key. Only
  the enrolled tier is your own knowledge. A mismatch is reported, never a
  rejection.

`human=yes` says only that the line claims an interactive, human-kind prompt.
The format is specified in [`docs/format.md`](docs/format.md#verifying-a-claude-code-transcript).

### Public API

Everything an integration needs is importable from the package root, and
`athenaeum_witness.__all__` is the whole supported surface:

```python
from athenaeum_witness import open_ledger, record_turn, close_session, TrustedKey

record_turn(hook_stdin, env)            # UserPromptSubmit: append a signed turn line
close_session(env)                      # SessionEnd: append the session-close line

ledger = open_ledger()                  # or open_ledger(path); creates nothing
for line in ledger.find(session=sid):   # also prompt_id=, digest= (prompt or raw digest)
    ledger.is_witnessable_human(line)
report = ledger.verify(keys)            # ChainReport: hash chain + verify_line per line
ledger.anchor_head()                    # anchor the head, write signed anchor lines
ledger.spawn_anchor_if_due(60)          # at most one detached anchor per 60 minutes
for att in ledger.attestations():       # each with .proof (OTS bytes) and .ledger_seq
    ...
```

| Name | What it is |
|------|------------|
| `normalize`, `digest` | Text normalization and `sha256:` digests, as the ledger records them |
| `open_ledger`, `Ledger`, `WitnessLine`, `ChainReport` | The ledger facade and what it returns |
| `verify_line`, `LineVerdict`, `TrustedKey`, `VerifierPolicy` | Single-line verification ([below](#verifying-a-single-line)) |
| `make_enrolment`, `verify_enrolment`, `Enrolment`, `device_identity` | Enrolment ([below](#enrolment-and-statements)) |
| `sign_statement`, `verify_statement` | Allow-listed device-key statements |
| `Attestation`, `timestamp_digest`, `verify_attestation` | Anchoring, with or without a ledger ([below](#anchoring)) |
| `record_turn`, `close_session` | The Claude Code hook entry points |
| `PROMPT_KINDS` | Every `prompt_kind`, mapped to whether it counts as human (including `launch-argument` and `subagent`) |
| `slash_args_segment` | The `slash-args` span of a slash-command prompt |

`Ledger.verify(keys)` takes enrolled device keys (`TrustedKey`, or a mapping by
`key_id`). It reports the hash chain (`report.chain`, `first_break_seq`), a
`LineVerdict` per line (`report.verdicts`), signed lines that fail
(`failed_seqs`) and unsigned lines (`unsigned_seqs`, reported but not counted
as forged). `report.ok` means an unbroken chain and no failed signed line.

Use `spawn_anchor_if_due` rather than spawning `python -m athenaeum_witness.cli
anchor` yourself, and `Attestation.proof` rather than reading `<ledger>/anchors/`.

### Where the ledger lives

`$ATHENAEUM_WITNESS_DIR`, else `$XDG_STATE_HOME/athenaeum-witness/<harness>/`, else
`$HOME/.local/state/athenaeum-witness/<harness>/`. Keep it out of any repository you
push: prompt digests of short prompts can be recovered by dictionary attack.

The ledger is one continuous hash chain across monthly `<YYYY-MM>.jsonl`
partitions. Each line is one canonical-JSON object (sorted keys, compact
separators, UTF-8). `line_hash = sha256(canonical_json(line))`, each line's
`prev` is the previous line's hash, and the signature covers the line
without `sig`. Appends take an exclusive lock, write a `gap` line after a
torn tail, then append and fsync. Prompt lengths and paste offsets are kept;
prompt text never is.

## Signing tiers

Strength, weakest to strongest: `none` < `software-file` < `os-keystore` <
`hardware-nonexportable` (< `hardware-presence`, seam only). Pick one with
`ATHENAEUM_WITNESS_KEY_PROVIDER`. The hook never blocks on signing: a failed or
slow (2s) signature writes the line with `strength: none` and a `key.error`.

#### The hook signs by default (`software-file`)

With `ATHENAEUM_WITNESS_KEY_PROVIDER` unset (or `software-file`) the hook signs
every line it writes, with no setup. `ATHENAEUM_WITNESS_KEY_PROVIDER=none` turns
signing off. To make the keychain or hardware tier the device key, run
`athenaeum-witness keygen --tier keychain|hardware` (see "Choosing a tier" below);
the hook then reads the recorded choice. Any other
`ATHENAEUM_WITNESS_KEY_PROVIDER` value writes unsigned lines with
`key.error = "unsupported-provider"`.

- **Device key.** A raw 32-byte Ed25519 key, one per OS account per device, at
  `<config>/athenaeum-witness/keys/<id>.key` (mode 0600), named by `keys/current`.
  `<config>` is `$XDG_CONFIG_HOME`, else `$HOME/.config` (`%APPDATA%` on
  Windows). It is created on first use; processes racing the first run
  converge on one key. It is never stored in the ledger directory, so copying
  or shipping a ledger does not copy the key.
- **Session key and certificate.** On a session's first prompt the hook
  creates a session key (`<config>/athenaeum-witness/sessions/<hashed id>.key`,
  mode 0600) and appends a `session-cert` line: the session key's public half,
  signed by the device key, valid for 12 hours, with
  `storage {tier: "file", proof: "declared"}`. Every later line of the session
  is signed by the session key and embeds that certificate as `key.cert`. A
  session with no id gets a single-prompt certificate and its key is never
  stored. An expired certificate is replaced on the next prompt; nothing
  renews in the background. Field layout: [`docs/format.md`](docs/format.md).
- **For the file tier the certificate adds no security.** Both keys are files
  the same account can read, so anything that can read one can read the other.
  The certificate exists so every tier has one verification path (line, session
  key, certificate, device key).
- **Failure.** If a key cannot be read or created, `cryptography` is missing,
  or signing times out, the line is written unsigned with `key.error` set, and
  one warning goes to stderr at most once a day (stamp file
  `<config>/athenaeum-witness/warn-stamp`).
- **Cost.** Signing adds about 7 to 15 ms to a hook run on `macos-latest` and
  about 13 ms on `ubuntu-latest`: the median of 120 paired signed and unsigned
  runs per CI job, measured on GitHub-hosted runners on 2026-12-08 (eight
  macOS jobs, one Linux job). Nearly all of it is loading `cryptography`, so it
  grows and shrinks with the machine's speed. It has not been measured on
  Windows or on a physical machine. CI (`scripts/measure_hook_latency.py`)
  fails if signing costs more than 10 ms beyond loading `cryptography`, or if
  the median added time exceeds 40 ms, and checks that a hook made 30 ms
  slower fails the 10 ms limit. That check times the slowed hook in the same
  rounds as the unchanged one and confirms the delay showed up there. It
  injects 30 ms rather than 20 ms because on a noisy runner the overhead
  figure has moved by about 10 ms between jobs (athenaeum-witness#19).

#### The `os-keystore` tier

**What it protects, stated plainly: the key at rest, and nothing else.** The
Ed25519 seed is held by the OS keystore, which encrypts it on disk, so a
stolen laptop, a disk image or a backup yields no usable signing key. That is
exactly what `software-file` (a plaintext PEM, mode 0600) does not give you.

**The user's own session can still read the key.** Unlocking is what makes
this tier free of per-turn friction, and it is also its limit: any process
running as that user can ask the keystore for the seed and produce a
signature indistinguishable from the hook's. `presence_required()` is
`False`, and an `os-keystore` signature therefore proves nothing about a
human being present. It says only that someone with this user's session
signed. Changing that needs a hardware tier, not this one.

| Platform | Mechanism | Where the secret goes |
|---|---|---|
| macOS | `security -i` (`add-generic-password`, `find-generic-password -w`) | Keychain item; the command text, secret included, arrives on stdin, never argv |
| Linux | `secret-tool store` / `lookup` | Secret Service item; the secret is read from stdin |
| Windows | `CryptProtectData` / `CryptUnprotectData` via `ctypes` | a protected blob, mode 0600, written atomically |

The macOS and Linux rows have a recorded run (Linux in a container); Windows
DPAPI does not, so `keygen --tier keychain` refuses it on Windows (see
"Choosing a tier").

Make it the hook's device key with `athenaeum-witness keygen --tier keychain`
(see "Choosing a tier" below: the tier gate applies). Like the file tier, it refuses to replace an existing key without `--force`,
because replacing a signing key makes every line it ever signed permanently
unverifiable. A locked keychain or a timeout is never read as "no key here".

#### Hardware tiers

- **Secure Enclave (macOS): untested beta, for experimental use only.** A
  non-exportable P-256 key reached through the small Swift helper in
  [`tools/athenaeum-witness-se/`](tools/athenaeum-witness-se/). It has never run on
  real hardware under this project's test record, and **no security claim is
  made for this tier.** No signed helper is shipped: you build `athenaeum-witness-se`
  from source yourself. It is never listed in `SUPPORTED_TIERS.json` in this
  release, so `keygen --tier hardware` on macOS refuses unless you opt in with
  `ATHENAEUM_WITNESS_ALLOW_UNVERIFIED_TIER=1`; `keygen` and `status` then print the
  same untested-beta warning.
- **TPM, Windows (Platform Crypto Provider).** A non-exportable P-256 key.
  Unlisted until a real-hardware run is recorded.
- **TPM, Linux (`tpm2-tools`): always refused.** The TPM holds one key per
  machine, at one fixed handle with no auth value, and anyone who can boot the
  machine can use it, whichever account they are. Not even
  `ATHENAEUM_WITNESS_ALLOW_UNVERIFIED_TIER=1` lifts this.

A hardware key cannot be copied off the device, but any process running as the
user can still ask it to sign.

#### Choosing a tier

`athenaeum-witness keygen --tier file|keychain|hardware` creates the device key of
that tier and records the choice (`<config>/athenaeum-witness/device-tier.json`),
so the hook issues session certificates with it. The certificate's
`storage.tier` is the tier the provider declares: `file`, `keychain` or
`hardware`. Hardware certificates are P-256 with low-S DER signatures.

`src/athenaeum_witness/SUPPORTED_TIERS.json` lists the `{platform, tier,
measurement}` entries that have a recorded run; each `measurement` names that
run and where it ran. `keygen --tier` refuses any pair not listed, naming the
missing record.

| Platform | Tier | Status | Recorded run |
|---|---|---|---|
| macOS | `file` | Listed | CI `latency` job on GitHub-hosted `macos-latest` virtual machines |
| Linux | `file` | Listed | CI `latency` job on GitHub-hosted `ubuntu-latest` virtual machines |
| macOS | `keychain` (Keychain) | Listed | A physical Mac (macOS 26, Apple silicon): [`docs/measurements/macos-keychain.md`](docs/measurements/macos-keychain.md) |
| Linux | `keychain` (Secret Service) | Listed | **A container, not a physical machine**: Debian 13 with `gnome-keyring` 48 on a D-Bus session: [`docs/measurements/linux-keychain-secret-service-container.md`](docs/measurements/linux-keychain-secret-service-container.md). A desktop session (a keyring locked at login, KWallet) was not run. |
| Windows | `file` | Not listed | No recorded run |
| Windows | `keychain` (DPAPI) | Not listed | No recorded run: no Windows machine was available for one |
| Windows | `hardware` (TPM through CNG) | Not listed | No recorded run: no Windows machine was available for one |
| macOS | `hardware` (Secure Enclave) | Never listed in this release | Untested beta, see "Hardware tiers" |
| Linux | `hardware` (TPM) | Always refused | See "Hardware tiers" |

A keychain-tier run is recorded with `scripts/measure_keychain_tier.py`. `ATHENAEUM_WITNESS_ALLOW_UNVERIFIED_TIER=1` exists only
to perform those runs; `status` shows it when set.

**Hardware certificate timing.** If you register
`athenaeum-witness hook claude-code --event session-start` as a session-start hook,
the certificate is issued there with a 10 s budget and the first prompt finds it
cached. Without it, the first prompt issues it within the hook's 2 s timeout. If
issuance fails, that line is written unsigned (`key.error`) and a detached
issuance is started so a later prompt finds the certificate.

#### What each tier survives

| Tier | Shell as the user | Stolen powered-off machine | Copy of the home directory |
|---|---|---|---|
| `file` | Not protected: both keys are readable files. | Not protected by athenaeum-witness. | Not protected: the copy contains the keys. |
| `keychain` (macOS via `security`; Linux Secret Service; Windows DPAPI, unlisted until a run is recorded) | Not protected: the seed comes back to Python, so any same-account process can read it. | Protected at rest, only against someone without the login password. | Protected at rest, only against someone without the login password. |
| `hardware`, Windows TPM (unlisted until a run is recorded) | A process can ask the key to sign; it cannot copy the key. | The key stays in the TPM; no further claim. | The key is not in the copy. |
| `hardware`, macOS Secure Enclave (untested beta, experimental use only) | No security claim. | No security claim. | No security claim. |
| `hardware`, Linux TPM | Refused. | Refused. | Refused. |

## Verifying a single line

A remote verifier gets lines one at a time, in any order, so
`athenaeum_witness.verify.verify_line(line, prompt_text, keys, policy=...)` checks
one line alone against enrolled device keys (`TrustedKey`) with limits the
verifier sets (`VerifierPolicy`: certificate lifetime at most 12 hours, 10
minutes of freshness skew by default). It checks the canonical bytes, the
device-signed certificate (ECDSA P-256 signatures must be low-S DER), the line
signature, the certificate's binding to the line, its lifetime and window, the
prompt digest, replay (the caller keeps the `seen` set) and revocation. There is
no sequence check. The verdict lists a stable reason code per failed step and
reports `time_bound` (`window` or `revocation-only`), declared versus enrolled
storage, and `presence: "not-evaluated"`. The checklist is in
[`docs/format.md`](docs/format.md#verifying-a-line).

## Enrolment and statements

`athenaeum-witness enrol --label <name>` prints an `enrolment` statement: the device
key's `{key_id, alg, public_key, storage}`, your label and a creation time,
signed by the device key. It proves possession of that key, not who you are;
the label is whatever you typed. Like the hook, `enrol` creates the device key
if it does not exist yet. `athenaeum_witness.statements` also offers
`sign_statement(kind, payload)` / `verify_statement(...)` for a closed
allow-list of kinds (this release: `install-link` only); `line`,
`session-cert`, `enrolment` and `key-rotate` cannot be requested, so the device
key is not a general signing oracle. Format: [`docs/format.md`](docs/format.md#enrolment-and-statements).

## Anchoring

An anchor stamps the chain head with a time a third party can vouch for.

- **local-clock**, always written: the machine's own claim, a fallback
  marker only.
- **OpenTimestamps** (`[anchor]` extra): commits the head to public
  calendars and, once upgraded, to Bitcoin. Verification uses a public block
  explorer by default (`ATHENAEUM_WITNESS_OTS_BLOCK_SOURCE`), and the source used
  is recorded with each check.

`athenaeum-witness anchor --upgrade` completes pending OpenTimestamps proofs.

`athenaeum-witness anchor` and `Ledger.anchor_head()` write one `anchor` line per
method, signed like a turn line: a session key certified by the device key,
under the fixed session name `athenaeum-witness-anchor` (the line carries it as
`session`, so `verify_line` checks the binding). The certificate is cached and
reused, so a `session-cert` line appears only when it is first issued or has
expired. `ATHENAEUM_WITNESS_KEY_PROVIDER=none` writes the anchor lines unsigned.
`Ledger.attestations()` returns every recorded attestation with the proof bytes
(`Attestation.proof`) and the `seq` of its line. `timestamp_digest(digest)`
timestamps any digest without a ledger, and `verify_attestation(att)` checks
one against a block source (`block_source="offline"` for no network).

## Design rulings

These decisions shape the code; changing one is a design change, not a
refactor.

1. **No per-signature user presence.** No presence-gated key adapter is
   built; the `presence_required` / `hardware-presence` seam is kept.
2. **Periodic in-session anchoring**, chain head only. The hook spawns a
   detached anchoring process when an anchor is due and never waits on the
   network.
3. **OpenTimestamps verification uses a public block explorer by default**,
   configurable, with the source recorded per check. No local node required.
4. **Slash-command arguments count as human-typed**, tagged `slash-args`.
5. **Prompt lengths and paste offsets are recorded; prompt text never is.**

## Development

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
ruff check .
pytest
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the branch model and the package
boundary, and [SECURITY.md](SECURITY.md) to report a vulnerability. Changes
are recorded in [CHANGELOG.md](CHANGELOG.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
