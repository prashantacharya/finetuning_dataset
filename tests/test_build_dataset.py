"""Offline tests for src/build_dataset.py (run with: pytest)."""

from __future__ import annotations

import importlib
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
bd = importlib.import_module("build_dataset")


# ---- URL parsing -----------------------------------------------------------

@pytest.mark.parametrize("url,sha,pr", [
    ("https://github.com/o/r/commit/" + "a" * 40, "a" * 40, None),
    ("https://github.com/o/r/commit/" + "b" * 40 + "#diff-123", "b" * 40, None),
    ("https://github.com/o/r/pull/12", None, 12),
    ("https://github.com/o/r/pull/12/commits", None, 12),
    ("https://github.com/o/r/pull/12/commits/" + "c" * 40, "c" * 40, None),
    ("https://opendev.org/x/proj/commit/" + "d" * 40, "d" * 40, None),
])
def test_parse_fix_url(url, sha, pr):
    ref = bd.parse_fix_url(url)
    assert ref is not None and ref.sha == sha and ref.pr_number == pr


def test_parse_fix_url_rejects_other_urls():
    assert bd.parse_fix_url("https://github.com/o/r/issues/3") is None
    assert bd.parse_fix_url("https://example.com/advisory") is None


def test_project_key_is_case_insensitive():
    a = bd.parse_fix_url("https://github.com/Owner/Repo/commit/" + "a" * 40)
    b = bd.parse_fix_url("https://github.com/owner/repo/commit/" + "a" * 40)
    assert a.project == b.project


# ---- Function extraction ---------------------------------------------------

SOURCE = '''
import os

def top(a):
    """Doc."""
    def inner():
        return a
    return inner()

class C:
    @staticmethod
    def m(x):
        return x

if os.name == "nt":
    def dup(): pass
else:
    def dup():
        return 1
'''


def test_extract_functions():
    funcs = bd.extract_functions(SOURCE)
    assert set(funcs) == {"top", "C.m"}  # nested folded in, dup dropped
    assert funcs["top"].header == 'def top(a):\n    """Doc."""'
    assert funcs["C.m"].code.startswith("@staticmethod\ndef m(x):")


def test_extract_functions_python2_returns_none():
    assert bd.extract_functions("print 'hello'\n") is None


def test_cosmetic_changes_have_equal_dump():
    a = bd.extract_functions('def f(x):\n    """A."""\n    return x  # c\n')["f"]
    b = bd.extract_functions('def f( x ):\n    """B."""\n\n    return x\n')["f"]
    c = bd.extract_functions('def f(x):\n    return abs(x)\n')["f"]
    assert a.dump == b.dump != c.dump


@pytest.mark.parametrize("path,excluded", [
    ("pkg/mod.py", False),
    ("tests/test_mod.py", True),
    ("pkg/test_mod.py", True),
    ("pkg/mod_test.py", True),
    ("docs/conf.py", True),
    ("conftest.py", True),
    ("pkg/testing_utils.py", False),
])
def test_is_excluded_path(path, excluded):
    assert bd.is_excluded_path(path) is excluded


def test_assign_splits_keeps_projects_whole_and_is_deterministic():
    sizes = {"big": 50, "a": 10, "b": 10, "c": 10, "d": 10, "e": 5, "f": 5}
    fr = {"train": 0.8, "validation": 0.1, "test": 0.1}
    first = bd.assign_splits(sizes, fr)
    assert first == bd.assign_splits(sizes, fr)
    assert set(first) == set(sizes)
    assert first["big"] == "train"
    assert {"validation", "test"} <= set(first.values())


# ---- End to end on a local repository --------------------------------------

def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(cwd), *args], check=True,
                          capture_output=True, text=True).stdout.strip()


@pytest.fixture
def upstream(tmp_path: Path) -> tuple[Path, str]:
    """A repository whose last commit 'fixes' a function."""
    up = tmp_path / "upstream"
    up.mkdir()
    _git(up, "init", "-q")
    _git(up, "config", "user.email", "t@example.com")
    _git(up, "config", "user.name", "t")
    _git(up, "config", "uploadpack.allowFilter", "true")
    _git(up, "config", "uploadpack.allowAnySHA1InWant", "true")
    (up / "pkg").mkdir()
    (up / "tests").mkdir()
    (up / "pkg" / "app.py").write_text(
        "import subprocess\n\n"
        "def run(cmd):\n    return subprocess.call(cmd, shell=True)\n\n"
        "def untouched():\n    return 1\n\n"
        "def cosmetic(x):\n    return x\n"
    )
    (up / "tests" / "test_app.py").write_text("def test_run():\n    pass\n")
    (up / "README").write_text("v1\n")
    _git(up, "add", "-A")
    _git(up, "commit", "-q", "-m", "initial")
    (up / "pkg" / "app.py").write_text(
        "import subprocess\n\n"
        "def run(cmd):\n    return subprocess.call(cmd.split(), shell=False)\n\n"
        "def untouched():\n    return 1\n\n"
        "def cosmetic(x):\n    # just a comment\n    return x\n"
    )
    (up / "tests" / "test_app.py").write_text("def test_run():\n    assert True\n")
    (up / "README").write_text("v2\n")
    _git(up, "commit", "-q", "-am", "fix shell injection")
    return up, _git(up, "rev-parse", "HEAD")


def test_process_commit_end_to_end(tmp_path: Path, upstream):
    up, sha = upstream
    repo = bd.GitRepo(tmp_path / "cache" / "repo", up.as_uri(), timeout=60)
    res = bd.process_commit(repo, "local/o/r", sha)

    assert res.error is None and res.parent
    assert [s["function"] for s in res.samples] == ["run"]
    sample = res.samples[0]
    assert "shell=True" in sample["vulnerable_code"]
    assert "shell=False" in sample["fixed_code"]
    assert sample["header"] == "def run(cmd):"
    assert res.stats["functions_cosmetic_change_only"] == 1
    assert res.stats["files_test_or_docs"] == 1
    assert res.stats["files_not_python"] == 1
