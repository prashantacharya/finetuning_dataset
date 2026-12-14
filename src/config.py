"""Central configuration for the dataset pipeline.

Every default path, URL and setting lives here. Each script exposes these
defaults as command-line arguments, so they can be overridden without
editing code.
"""

from __future__ import annotations

import logging
from pathlib import Path

# Repository root (the directory that contains ``src/``).
ROOT_DIR: Path = Path(__file__).resolve().parent.parent

# Local clone of https://github.com/pypa/advisory-database; advisories are
# the YAML files under its ``vulns/`` directory.
ADVISORY_DB_URL: str = "https://github.com/pypa/advisory-database"
ADVISORY_DB_DIR: Path = ROOT_DIR / "advisory-database" / "vulns"

# Intermediate output of extract_vuln_info.py, input of download-diffs.py.
VULNERABILITIES_JSON: Path = ROOT_DIR / "vulnerabilities.json"

# Record of advisories and fix URLs that have been downloaded.
PROCESSED_LOG: Path = ROOT_DIR / "processed_log.json"

# Directory that receives the <ADVISORY-ID>-<SUFFIX>_old.py / _new.py pairs.
PATCHES_DIR: Path = ROOT_DIR / "patches"

# Advisory reference types that are extracted from the YAML files.
REFERENCE_TYPES: tuple[str, ...] = ("FIX", "REPORT")

# Reference type whose URLs are downloaded as diffs.
DOWNLOAD_REFERENCE_TYPE: str = "FIX"

# GitHub REST API (used by the issue-timeline helper in utils/github.py).
GITHUB_API_URL: str = "https://api.github.com"
GITHUB_API_ACCEPT: str = "application/vnd.github.v3+json"

# Timeout, in seconds, applied to every HTTP request.
REQUEST_TIMEOUT: float = 60.0

LOG_FORMAT: str = "%(asctime)s %(levelname)-8s %(name)s: %(message)s"


def setup_logging(level: str = "INFO") -> None:
    """Configure root logging for a command-line entry point.

    Args:
        level: Name of the logging level, e.g. ``"DEBUG"`` or ``"INFO"``.
    """
    logging.basicConfig(level=getattr(logging, level.upper()), format=LOG_FORMAT)


# ---- build_dataset.py -----------------------------------------------------

# Output directory for train/validation/test JSONL files and stats.json.
DATASET_DIR: Path = ROOT_DIR / "dataset"

# Local git repositories and per-commit results, reused between runs.
CACHE_DIR: Path = ROOT_DIR / ".cache"

# Target train/validation/test fractions (whole projects are assigned).
SPLIT_FRACTIONS: tuple[float, float, float] = (0.8, 0.1, 0.1)

# Commits that change more functions than this are left out of the dataset:
# they are mostly large refactors in which few changed functions relate to the
# vulnerability. 0 keeps every commit.
MAX_FUNCTIONS_PER_COMMIT: int = 10

# Number of projects processed in parallel.
WORKERS: int = 8

# Timeout, in seconds, for each git command (fetches of large repositories).
GIT_TIMEOUT: float = 600.0

# Changed files under directories with these names are not used for samples
# (test files are also recognised by name: test_*.py, *_test.py, conftest.py).
EXCLUDED_DIRS: frozenset[str] = frozenset(
    {"test", "tests", "testing", "unittest", "unittests", "doc", "docs"}
)

# Prompt given for each sample: the function's decorators, signature and
# docstring as they were before the fix.
PROMPT_TEMPLATE: str = (
    "Complete the following Python function from `{path}` "
    "in the `{project}` project.\n\n```python\n{header}\n```"
)
