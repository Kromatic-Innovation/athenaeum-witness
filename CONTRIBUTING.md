# Contributing to athenaeum-witness

Thank you for your interest in contributing.

## Development setup

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
ruff check .
pytest
```

This matches what CI installs. The `anchor` extra is deliberately not
installed: the OpenTimestamps tests use a fake module, and the
missing-dependency paths are tested against a bare install.

CI runs the suite on Linux, macOS and Windows, and builds the Secure Enclave
helper (`tools/athenaeum-witness-se`, unsigned) on macOS.

Hardware-backed signing tests (TPM, macOS Secure Enclave, OS keystore) run
against fakes, so they need no special hardware and run on every OS. The fakes
are small Python scripts written with `tests/fixtures/stub_executable.py`,
which wraps them in an `.exe` launcher on Windows. A test that depends on the
machine itself, such as a file system that enforces the append-only attribute
or POSIX permission bits, names that precondition in `tests/env_contract.py`
and skips with the reason when it is unmet, rather than failing.

The tests that use real hardware (`tests/test_athenaeum_witness_real_hardware.py`)
are skipped unless you set `ATHENAEUM_WITNESS_REAL_HARDWARE_TESTS=1`; see
`tools/athenaeum-witness-se/README.md`. CI never sets it.

`PUBLISH_ALLOWLIST.txt` must list exactly the files `git ls-files` lists (a
test checks this). Add an entry when you add a file, and remove it when you
delete one.

## Making a change

1. Open an issue first for anything larger than a small fix, so the approach
   can be agreed before you write it.
2. Branch from `develop` and open your pull request against `develop`. `main`
   is the release branch and is only ever fast-forwarded from `develop`.
3. Add or update tests for the behaviour you change. `ruff check` and `pytest`
   must pass.
4. Add a line under `[Unreleased]` in `CHANGELOG.md` for any user-visible
   change.

The package boundary is enforced by `tests/test_athenaeum_witness_boundary.py`.
athenaeum-witness imports only the standard library and its own modules at import
time, and loads its optional dependencies lazily. Keep it that way.

## How releases happen

Contributors only ever target `develop`. A maintainer advances `main` by
running `.github/workflows/promote-main.yml` by hand (`workflow_dispatch`): it
checks that CI passed on the `develop` commit and fast-forwards `main` to it.
The workflow authenticates as the maintainers' organization GitHub App, whose
credentials live in the organization's own secret store, so it runs only in
this repository, not in a fork; it is the same template the maintainers use
in their other open-source projects. A release is then a `v*` tag on `main`,
which `.github/workflows/release.yml` publishes to PyPI through Trusted
Publishing.

## Maintainers

athenaeum-witness has one maintainer, Tristan Kromer, and the repository is
owned by Kromatic's GitHub organization. If the project stops
being maintained, the repository will be archived and this file will say so.

## Security issues

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).

## Licence

athenaeum-witness is licensed under Apache-2.0. Contributions are accepted under
the same licence (Apache-2.0 section 5). No CLA or sign-off is required.

## Code of conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
