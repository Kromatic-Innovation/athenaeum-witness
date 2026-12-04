# Security Policy

## Supported versions

athenaeum-witness is pre-1.0 and has no long-term-support branches. Security fixes
are made for the latest minor release line only. A fix ships as a new patch
release of the latest version; older minor lines are not patched, so upgrade to
receive a fix.

| Version | Security fixes |
| --- | --- |
| Latest minor release line (the newest `0.x` on PyPI) | Yes |
| Any older release | No |

## Reporting a vulnerability

Report security vulnerabilities privately, by email to
**open-source@kromatic.com** with the subject prefix
`[athenaeum-witness security]`, or through GitHub's private vulnerability reporting
on the repository's Security tab. Do **not** open a public issue for a security
problem.

Include:

- a description of the vulnerability and its impact
- steps to reproduce (ideally a minimal failing test)
- the affected version or commit SHA

We aim to acknowledge a report within 3 business days, to confirm it (or explain
why it is not a vulnerability) within 10 business days, and to ship a fix and a
public advisory within 30 business days of confirmation.

## Scope

athenaeum-witness is a tamper-evidence tool, so a way to defeat the evidence is a
vulnerability even when nothing is crashed or leaked. In scope:

- **Undetected tampering.** Any edit, insertion, deletion or reordering of
  ledger lines, or of a transcript turn, that `athenaeum-witness verify` reports as
  witnessed with an intact chain.
- **Signature and key handling.** Signature forgery or verification bypass,
  key material written to stdout, stderr, logs or world-readable files, and
  weaknesses in the `software-file` and `os-keystore` providers and the
  Windows TPM provider. The macOS Secure Enclave tier (`athenaeum-witness-se`) is
  an untested beta for experimental use only and carries no security claim, so
  it is reported as a bug, not as a broken guarantee. The Linux TPM is refused
  as a device tier and is not a supported provider.
- **Anchoring.** Accepting an OpenTimestamps proof that does not
  commit to the claimed chain head.
- **Prompt confidentiality.** Prompt text reaching the ledger, logs or the
  synthetic demo page. (Digests of short prompts can be recovered by dictionary
  attack; that is documented in the README, not a vulnerability.)
- **File-system handling.** Path traversal, symlink attacks or unsafe file
  modes in the ledger directory, key files or demo output.

**The macOS hardware tier (Secure Enclave, `athenaeum-witness-se`) is an untested
beta, for experimental use only.** It has no recorded real-hardware run and no
signed helper is shipped; no security claim is made for it, and a weakness
found in it is reported as a bug, not as a broken guarantee. The Linux TPM tier
is refused outright.

The limits listed in the README section "What it proves, and what it does not"
are known limitations, not vulnerabilities.

## Out of scope

- Vulnerabilities in `cryptography` or `opentimestamps` (report them upstream).
- Attacks that need control of the account the harness runs as, beyond what the
  README already lists as detectable.
- Social-engineering attacks against maintainers.
