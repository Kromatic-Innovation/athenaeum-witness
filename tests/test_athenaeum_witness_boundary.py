# SPDX-License-Identifier: Apache-2.0
"""The athenaeum-witness import-boundary guard.

athenaeum-witness must stay harness-agnostic and independent of athenaeum, the
knowledge pipeline it was extracted from: athenaeum depends on athenaeum-witness,
never the other way round. Two independent checks:

1. An AST scan: no ``import athenaeum`` (or ``from athenaeum import ...``)
   anywhere under ``src/athenaeum_witness/``, at any import depth (including a
   function-local/deferred import).
2. A subprocess that runs ``import athenaeum_witness.cli`` and asserts no
   ``athenaeum*`` module ever entered ``sys.modules`` -- proving the boundary
   holds at RUNTIME, not just syntactically (a ``TYPE_CHECKING``-guarded
   import, or one reached only via ``importlib``, would pass the AST scan but
   not this).

athenaeum is not installed in this repository's environment, so on its own a
runtime import of it would surface as an ImportError rather than as a hit in
``sys.modules``. The runtime check therefore puts an importable STUB
``athenaeum`` package on ``PYTHONPATH``: an athenaeum-witness module that imports
athenaeum then loads cleanly and is caught by name, the same way it would be
next to a real athenaeum install. Both checks have a negative control that
proves they fire on a planted ``import athenaeum``.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ATHENAEUM_WITNESS_SRC = REPO_ROOT / "src" / "athenaeum_witness"


def _module_files(root: Path) -> list[Path]:
    files = sorted(root.rglob("*.py"))
    assert files, f"no .py files found under {root} -- scan is broken"
    return files


def _athenaeum_imports(root: Path) -> list[str]:
    """Every ``athenaeum`` import under *root*, as ``relpath:lineno``."""
    offenders: list[str] = []
    for path in _module_files(root):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "athenaeum" or alias.name.startswith("athenaeum."):
                        offenders.append(f"{path.relative_to(root)}:{node.lineno}")
            elif isinstance(node, ast.ImportFrom):
                if node.module and (
                    node.module == "athenaeum" or node.module.startswith("athenaeum.")
                ):
                    offenders.append(f"{path.relative_to(root)}:{node.lineno}")
    return offenders


def _write_stub_athenaeum(base: Path) -> Path:
    stub_root = base / "stub-site"
    (stub_root / "athenaeum").mkdir(parents=True)
    (stub_root / "athenaeum" / "__init__.py").write_text("", encoding="utf-8")
    return stub_root


def _athenaeum_modules_loaded_by(import_stmt: str, extra_path: list[Path]) -> list[str]:
    probe = (
        "import sys, json\n"
        f"{import_stmt}\n"
        "hits = sorted(\n"
        "    m for m in sys.modules\n"
        "    if m == 'athenaeum' or m.startswith('athenaeum.')\n"
        ")\n"
        "print(json.dumps(hits))\n"
    )
    env = dict(os.environ)
    paths = [str(p) for p in extra_path]
    if env.get("PYTHONPATH"):
        paths.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(paths)
    result = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        env=env,
    )
    assert result.returncode == 0, (
        f"subprocess failed (stdout={result.stdout!r}, stderr={result.stderr!r})"
    )
    return json.loads(result.stdout.strip().splitlines()[-1])


class TestNoAthenaeumImportAnywhere:
    def test_ast_scan_finds_no_athenaeum_import(self) -> None:
        offenders = _athenaeum_imports(ATHENAEUM_WITNESS_SRC)
        assert not offenders, f"athenaeum import(s) found under src/athenaeum_witness/: {offenders}"

    def test_scan_is_not_vacuous(self) -> None:
        """A sanity floor: the AST walk above must actually visit real
        import statements, or a broken scan would pass by finding nothing."""
        total_imports = 0
        for path in _module_files(ATHENAEUM_WITNESS_SRC):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    total_imports += 1
        assert total_imports >= 5, "expected several real import statements across the package"

    def test_scan_catches_a_planted_athenaeum_import(self, tmp_path: Path) -> None:
        """Negative control: the scan fires on every import shape it claims
        to cover, including a function-local one."""
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        (pkg / "top.py").write_text("import athenaeum\n", encoding="utf-8")
        (pkg / "sub.py").write_text("from athenaeum.cli import main\n", encoding="utf-8")
        (pkg / "lazy.py").write_text(
            "def f():\n    import athenaeum.receipts as r\n    return r\n", encoding="utf-8"
        )
        (pkg / "clean.py").write_text("import json\nimport athenaeumx\n", encoding="utf-8")
        assert sorted(_athenaeum_imports(pkg)) == ["lazy.py:2", "sub.py:1", "top.py:1"]


class TestNoAthenaeumModuleAtRuntime:
    def test_importing_the_cli_loads_no_athenaeum_module(self, tmp_path: Path) -> None:
        stub = _write_stub_athenaeum(tmp_path)
        hits = _athenaeum_modules_loaded_by("import athenaeum_witness.cli", [stub])
        assert hits == [], f"athenaeum module(s) loaded by importing athenaeum_witness.cli: {hits}"

    def test_runtime_probe_catches_a_module_that_imports_athenaeum(self, tmp_path: Path) -> None:
        """Negative control: a module that imports athenaeum at import time
        is reported by the same probe the real check uses."""
        stub = _write_stub_athenaeum(tmp_path)
        (stub / "leaky_module.py").write_text("import athenaeum\n", encoding="utf-8")
        hits = _athenaeum_modules_loaded_by("import leaky_module", [stub])
        assert hits == ["athenaeum"]
