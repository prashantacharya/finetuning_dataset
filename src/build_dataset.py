"""Step 4: build a function-level fine-tuning dataset from the fix commits.

For every fixing commit recorded in ``processed_log.json``, this script:

1. fetches the commit and its parent from the upstream repository with git
   (shallow and without file contents up front, so only the files that are
   read get downloaded);
2. keeps the changed ``.py`` files, skipping test and documentation files;
3. parses the file before and after the fix with :mod:`ast` and finds each
   whole function or method that contains a changed line;
4. emits one sample per function that exists on both sides and whose code
   (ignoring comments, formatting and docstrings) changed: the version before
   the fix is the vulnerable code and the version after it is the fixed code;
5. drops commits that change more than ``--max-functions-per-commit``
   functions (large refactors, where most changed functions are unrelated to
   the vulnerability), removes duplicate samples, attaches the advisory metadata and splits the
   samples into train/validation/test **by project**, so that no project
   appears in more than one split.

Each record has ``prompt``, ``chosen`` (fixed code) and ``rejected``
(vulnerable code) fields, the format used by preference-optimization
trainers, plus metadata. Pull request URLs are resolved to their merge
commit through the GitHub API (set ``GITHUB_TOKEN`` to avoid the
unauthenticated rate limit). Per-commit results are cached, so an
interrupted run can be resumed.
"""

from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import json
import logging
import os
import re
import subprocess
import textwrap
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Optional

import requests

import config

logger = logging.getLogger("build_dataset")

FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


# --------------------------------------------------------------------------
# Fix URLs
# --------------------------------------------------------------------------


@dataclass
class FixRef:
    """A fix reference URL, parsed into the parts needed to fetch it."""

    url: str
    host: str
    owner: str
    repo: str
    sha: Optional[str] = None  # set for commit URLs
    pr_number: Optional[int] = None  # set for pull request URLs

    @property
    def project(self) -> str:
        """Case-insensitive project key, ``host/owner/repo``."""
        return f"{self.host}/{self.owner}/{self.repo}".lower()

    @property
    def repo_url(self) -> str:
        """Clone URL of the upstream repository."""
        return f"https://{self.host}/{self.owner}/{self.repo}"


def parse_fix_url(url: str) -> Optional[FixRef]:
    """Parse a commit or pull request URL.

    Handles ``.../commit/<sha>`` (with an optional ``#fragment``),
    ``.../pull/<n>``, ``.../pull/<n>/commits`` and
    ``.../pull/<n>/commits/<sha>`` (treated as that commit).

    Args:
        url: A fix reference URL.

    Returns:
        The parsed reference, or ``None`` for any other kind of URL.
    """
    clean = url.split("#", 1)[0].split("?", 1)[0].rstrip("/")
    parts = clean.split("/")
    if len(parts) < 7 or not parts[0].startswith("http"):
        return None
    host, owner, repo = parts[2].lower(), parts[3], parts[4]
    if repo.endswith(".git"):
        repo = repo[:-4]
    rest = parts[5:]
    if rest[0] == "commit" and len(rest) >= 2:
        return FixRef(url, host, owner, repo, sha=rest[1].lower())
    if rest[0] == "pull" and len(rest) >= 2 and rest[1].isdigit():
        if len(rest) >= 4 and rest[2] == "commits":
            return FixRef(url, host, owner, repo, sha=rest[3].lower())
        return FixRef(url, host, owner, repo, pr_number=int(rest[1]))
    return None


def resolve_short_sha(ref: FixRef, timeout: float) -> Optional[str]:
    """Expand an abbreviated GitHub commit SHA using the commit's ``.patch`` page.

    The first line of a ``.patch`` is ``From <full sha> ...``.
    """
    try:
        resp = requests.get(f"{ref.repo_url}/commit/{ref.sha}.patch", timeout=timeout)
        resp.raise_for_status()
    except requests.RequestException as e:
        logger.warning("Could not resolve short SHA in %s: %s", ref.url, e)
        return None
    first = resp.text.split("\n", 1)[0].split()
    if len(first) >= 2 and first[0] == "From" and FULL_SHA_RE.match(first[1]):
        return first[1]
    return None


def resolve_pull_request(ref: FixRef, timeout: float) -> tuple[Optional[str], str]:
    """Find the merge commit of a GitHub pull request.

    The change made by a merged pull request is taken to be the diff between
    its merge commit and that commit's first parent. That is exact for merge
    commits and squash merges; for rebase merges it covers only the last
    rebased commit.

    Args:
        ref: A pull request reference on github.com.
        timeout: Request timeout in seconds.

    Returns:
        ``(sha, "")`` on success, otherwise ``(None, reason)``.
    """
    if ref.host != "github.com":
        return None, "pr_unsupported_host"
    headers = {"Accept": config.GITHUB_API_ACCEPT}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    api = f"{config.GITHUB_API_URL}/repos/{ref.owner}/{ref.repo}/pulls/{ref.pr_number}"
    try:
        resp = requests.get(api, headers=headers, timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
    except (requests.RequestException, ValueError) as e:
        logger.warning("GitHub API lookup failed for %s: %s", ref.url, e)
        return None, "pr_api_error"
    if not data.get("merged") or not data.get("merge_commit_sha"):
        return None, "pr_not_merged"
    return data["merge_commit_sha"], ""


# --------------------------------------------------------------------------
# Git access
# --------------------------------------------------------------------------


class GitError(RuntimeError):
    """A git command failed."""


class GitRepo:
    """A bare, shallow, blob-less local copy of one upstream repository."""

    def __init__(self, path: Path, remote_url: str, timeout: float) -> None:
        self.path = path
        self.remote_url = remote_url
        self.timeout = timeout

    def _run(self, *args: str) -> bytes:
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        try:
            proc = subprocess.run(
                # Background auto-gc rewrites the shallow file and breaks the
                # next fetch, so automatic maintenance is turned off.
                ["git", "-c", "gc.auto=0", "-c", "maintenance.auto=false",
                 "-C", str(self.path), *args],
                capture_output=True, env=env, timeout=self.timeout, check=False,
            )
        except subprocess.TimeoutExpired as e:
            raise GitError(f"git {args[0]} timed out") from e
        if proc.returncode != 0:
            msg = proc.stderr.decode("utf-8", "replace").strip().splitlines()
            raise GitError(f"git {args[0]} failed: {msg[-1] if msg else proc.returncode}")
        return proc.stdout

    def ensure(self) -> None:
        """Create the local repository as a partial clone of the remote."""
        if (self.path / "HEAD").exists():
            return
        self.path.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q", "--bare", str(self.path)], check=True)
        for args in (
            ("remote", "add", "origin", self.remote_url),
            ("config", "remote.origin.promisor", "true"),
            ("config", "remote.origin.partialclonefilter", "blob:none"),
            ("config", "core.repositoryformatversion", "1"),
            ("config", "extensions.partialclone", "origin"),
        ):
            self._run(*args)

    def fetch(self, sha: str) -> None:
        """Fetch ``sha`` and its parents (commits and trees only)."""
        self._run("fetch", "-q", "--filter=blob:none", "--depth=2", "--no-tags",
                  "origin", sha)

    def first_parent(self, sha: str) -> Optional[str]:
        """Return the first parent of ``sha``, or ``None`` for a root commit."""
        parts = self._run("rev-list", "--parents", "-n1", sha).decode().split()
        return parts[1] if len(parts) > 1 else None

    def changed_files(self, old: str, new: str) -> list[tuple[str, str]]:
        """Return ``(status, path)`` for each file changed between two commits."""
        out = self._run("diff", "--no-renames", "--name-status", "-z", old, new)
        fields = out.decode("utf-8", "replace").split("\0")
        return [(fields[i], fields[i + 1]) for i in range(0, len(fields) - 1, 2)]

    def changed_lines(self, old: str, new: str, path: str) -> tuple[set[int], set[int]]:
        """Line numbers changed in ``path``: (removed in old, added in new)."""
        out = self._run("diff", "-U0", "--no-renames", old, new, "--", path)
        old_lines: set[int] = set()
        new_lines: set[int] = set()
        for line in out.decode("utf-8", "replace").splitlines():
            m = HUNK_RE.match(line)
            if not m:
                continue
            o_start, o_len = int(m.group(1)), int(m.group(2) or 1)
            n_start, n_len = int(m.group(3)), int(m.group(4) or 1)
            old_lines.update(range(o_start, o_start + o_len))
            new_lines.update(range(n_start, n_start + n_len))
        return old_lines, new_lines

    def show(self, rev: str, path: str) -> bytes:
        """Return the content of ``path`` at ``rev`` (downloads the blob)."""
        return self._run("show", f"{rev}:{path}")


# --------------------------------------------------------------------------
# Function extraction
# --------------------------------------------------------------------------


@dataclass
class Function:
    """One top-level function or method extracted from a source file."""

    qualname: str
    start: int  # first line, including decorators (1-based)
    end: int  # last line (1-based, inclusive)
    code: str  # dedented source
    header: str  # dedented decorators + signature + docstring
    dump: str  # AST dump without docstring, for comparing behaviour


def _code_dump(node: ast.AST) -> str:
    """Dump a function's AST without its docstring (ignores comments/format)."""
    node = copy.deepcopy(node)
    body = node.body  # type: ignore[attr-defined]
    if (body and isinstance(body[0], ast.Expr)
            and isinstance(getattr(body[0], "value", None), ast.Constant)
            and isinstance(body[0].value.value, str)):
        node.body = body[1:] or [ast.Pass()]  # type: ignore[attr-defined]
    return ast.dump(node)


def extract_functions(source: str) -> Optional[dict[str, Function]]:
    """Extract every top-level function and method from Python source.

    Functions nested inside other functions are part of their enclosing
    function. Names defined more than once in a file (e.g. in both branches
    of an ``if``) are dropped as ambiguous, as are one-line functions whose
    body is on the ``def`` line.

    Args:
        source: Python source code.

    Returns:
        A mapping from qualified name (``Class.method``) to function, or
        ``None`` if the source does not parse as Python 3.
    """
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    lines = source.splitlines()
    found: dict[str, Function] = {}
    dupes: set[str] = set()

    def visit(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                visit(child, f"{prefix}{child.name}.")
            elif isinstance(child, FUNCTION_NODES):
                name = prefix + child.name
                body_start = child.body[0].lineno
                if body_start == child.lineno:
                    dupes.add(name)  # one-line def: no separable signature
                    continue
                start = min([child.lineno] + [d.lineno for d in child.decorator_list])
                end = child.end_lineno or child.lineno
                header_end = body_start - 1
                first = child.body[0]
                if (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
                        and isinstance(first.value.value, str)):
                    header_end = first.end_lineno or first.lineno
                if name in found:
                    dupes.add(name)
                found[name] = Function(
                    qualname=name, start=start, end=end,
                    code=textwrap.dedent("\n".join(lines[start - 1:end])),
                    header=textwrap.dedent("\n".join(lines[start - 1:header_end])),
                    dump=_code_dump(child),
                )
            elif not isinstance(child, (ast.Lambda,)):
                visit(child, prefix)

    visit(tree, "")
    for name in dupes:
        found.pop(name, None)
    return found


def is_excluded_path(path: str) -> bool:
    """True for files that should not produce samples (tests and docs)."""
    p = PurePosixPath(path)
    dirs = {part.lower() for part in p.parts[:-1]}
    name = p.name.lower()
    return (
        bool(dirs & config.EXCLUDED_DIRS)
        or name.startswith("test_")
        or name.endswith("_test.py")
        or name == "conftest.py"
    )


def touched(funcs: dict[str, Function], changed: set[int]) -> set[str]:
    """Names of the functions that contain at least one changed line."""
    return {f.qualname for f in funcs.values()
            if any(f.start <= ln <= f.end for ln in changed)}


# --------------------------------------------------------------------------
# Per-commit processing
# --------------------------------------------------------------------------


@dataclass
class CommitResult:
    """Samples and statistics produced from one fixing commit."""

    samples: list[dict[str, Any]] = field(default_factory=list)
    stats: Counter = field(default_factory=Counter)
    parent: Optional[str] = None
    error: Optional[str] = None


def process_commit(repo: GitRepo, project: str, sha: str) -> CommitResult:
    """Extract the changed functions of one fixing commit.

    Args:
        repo: Local copy of the project repository.
        project: Project key (``host/owner/repo``).
        sha: Full SHA of the fixing commit.

    Returns:
        The samples (without advisory metadata) and per-commit statistics.
    """
    res = CommitResult()
    try:
        repo.ensure()
        repo.fetch(sha)
        parent = repo.first_parent(sha)
        if parent is None:
            res.error = "root_commit"
            return res
        res.parent = parent
        files = repo.changed_files(parent, sha)
    except (GitError, subprocess.CalledProcessError, OSError) as e:
        res.error = "git_error"
        logger.warning("%s@%s: %s", project, sha[:12], e)
        return res

    for status, path in files:
        if not path.endswith(".py"):
            res.stats["files_not_python"] += 1
            continue
        if is_excluded_path(path):
            res.stats["files_test_or_docs"] += 1
            continue
        if status != "M":
            res.stats["files_added_or_deleted"] += 1
            continue
        res.stats["files_python_modified"] += 1
        try:
            old_lines, new_lines = repo.changed_lines(parent, sha, path)
            before_src = repo.show(parent, path).decode("utf-8")
            after_src = repo.show(sha, path).decode("utf-8")
        except UnicodeDecodeError:
            res.stats["files_not_utf8"] += 1
            continue
        except GitError as e:
            res.stats["files_git_error"] += 1
            logger.warning("%s@%s %s: %s", project, sha[:12], path, e)
            continue

        before = extract_functions(before_src)
        after = extract_functions(after_src)
        if before is None or after is None:
            res.stats["files_unparseable"] += 1  # mostly Python 2 code
            continue

        names = touched(before, old_lines) | touched(after, new_lines)
        in_before = {ln for f in before.values() for ln in range(f.start, f.end + 1)}
        in_after = {ln for f in after.values() for ln in range(f.start, f.end + 1)}
        if (old_lines - in_before) or (new_lines - in_after):
            res.stats["files_with_changes_outside_functions"] += 1
        for name in sorted(names):
            b, a = before.get(name), after.get(name)
            if b is None:
                res.stats["functions_added"] += 1
            elif a is None:
                res.stats["functions_removed"] += 1
            elif b.dump == a.dump:
                res.stats["functions_cosmetic_change_only"] += 1
            else:
                res.stats["functions_changed"] += 1
                res.samples.append({
                    "file_path": path,
                    "function": name,
                    "vulnerable_code": b.code,
                    "fixed_code": a.code,
                    "header": b.header,
                    "signature_changed": b.header.strip() != a.header.strip(),
                })
    return res


def process_project(
    project: str, remote_url: str, shas: list[str], cache_dir: Path, git_timeout: float
) -> dict[str, CommitResult]:
    """Process all fixing commits of one project, using the on-disk cache.

    Commits of one project are processed one at a time because they share a
    local repository.
    """
    results: dict[str, CommitResult] = {}
    safe = project.replace("/", "__")
    repo = GitRepo(cache_dir / "repos" / safe, remote_url, git_timeout)
    for sha in shas:
        cache_file = cache_dir / "commits" / f"{safe}__{sha}.json"
        if cache_file.exists():
            try:
                data = json.loads(cache_file.read_text(encoding="utf-8"))
                results[sha] = CommitResult(
                    samples=data["samples"], stats=Counter(data["stats"]),
                    parent=data["parent"], error=data["error"],
                )
                continue
            except (OSError, ValueError, KeyError):
                logger.warning("Ignoring unreadable cache file %s", cache_file)
        res = process_commit(repo, project, sha)
        results[sha] = res
        if res.error != "git_error":  # network errors are retried next run
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            cache_file.write_text(json.dumps({
                "samples": res.samples, "stats": res.stats,
                "parent": res.parent, "error": res.error,
            }), encoding="utf-8")
    logger.info("Processed %s (%d commits)", project, len(shas))
    return results


# --------------------------------------------------------------------------
# Dataset assembly
# --------------------------------------------------------------------------


def assign_splits(project_sizes: dict[str, int], fractions: dict[str, float]) -> dict[str, str]:
    """Assign whole projects to splits so sample counts approach ``fractions``.

    Projects are taken largest first and each goes to the split furthest below
    its target, so the result is deterministic. A very large project can make
    the split it lands in larger than its target.
    """
    total = sum(project_sizes.values())
    counts = {s: 0 for s in fractions}
    assignment: dict[str, str] = {}
    for project, size in sorted(project_sizes.items(), key=lambda kv: (-kv[1], kv[0])):
        split = max(fractions, key=lambda s: fractions[s] * total - counts[s])
        assignment[project] = split
        counts[split] += size
    return assignment


def _normalize(code: str) -> str:
    return "\n".join(line.rstrip() for line in code.strip().splitlines())


def load_advisory_metadata(path: Optional[Path]) -> dict[str, dict[str, Any]]:
    """Read per-advisory metadata from vulnerabilities.json, if available."""
    if path is None or not path.exists():
        logger.warning("No vulnerabilities.json at %s: advisory metadata limited to IDs", path)
        return {}
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    meta = {}
    for adv_id, refs in data.items():
        if not refs:
            continue
        meta[adv_id] = {
            "id": adv_id,
            "aliases": refs[0].get("aliases") or [],
            "packages": sorted({r["package_name"] for r in refs if r.get("package_name")}),
            "severity": refs[0].get("severity"),
            "details": refs[0].get("details"),
        }
    return meta


def build(args: argparse.Namespace) -> dict[str, Any]:
    """Run the whole dataset build and write the output files.

    Returns:
        The statistics that are also written to ``stats.json``.
    """
    with open(args.log, "r", encoding="utf-8") as f:
        processed_log: dict[str, list[str]] = json.load(f)
    advisory_meta = load_advisory_metadata(args.vulns)
    stats: Counter = Counter()
    stats["advisories"] = len(processed_log)

    # Pull request -> merge commit lookups are cached between runs.
    pr_cache_path = args.cache_dir / "pull_requests.json"
    pr_cache: dict[str, list[Optional[str]]] = {}
    if pr_cache_path.exists():
        try:
            pr_cache = json.loads(pr_cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            logger.warning("Ignoring unreadable %s", pr_cache_path)

    # Map every fix reference to (project, full commit sha).
    commits: dict[tuple[str, str], dict[str, Any]] = {}
    for adv_id, urls in processed_log.items():
        for url in urls:
            stats["fix_references"] += 1
            ref = parse_fix_url(url)
            if ref is None:
                stats["refs_unsupported_url"] += 1
                continue
            sha = ref.sha
            if ref.pr_number is not None:
                if url in pr_cache:
                    sha, reason = pr_cache[url]
                else:
                    sha, reason = resolve_pull_request(ref, args.timeout)
                    if reason != "pr_api_error":  # retry API errors next run
                        pr_cache[url] = [sha, reason]
                if sha is None:
                    stats[f"refs_{reason}"] += 1
                    continue
            elif sha and not FULL_SHA_RE.match(sha):
                sha = resolve_short_sha(ref, args.timeout)
                if sha is None:
                    stats["refs_short_sha_unresolved"] += 1
                    continue
            entry = commits.setdefault((ref.project, sha), {
                "remote_url": ref.repo_url, "advisories": set(), "urls": set()})
            entry["advisories"].add(adv_id)
            entry["urls"].add(url)
    stats["distinct_commits"] = len(commits)
    args.cache_dir.mkdir(parents=True, exist_ok=True)
    pr_cache_path.write_text(json.dumps(pr_cache, indent=2), encoding="utf-8")

    keys = sorted(commits)
    if args.limit:
        keys = keys[: args.limit]
    by_project: dict[str, list[str]] = defaultdict(list)
    for project, sha in keys:
        by_project[project].append(sha)

    # Fetch and extract, one worker per project.
    results: dict[tuple[str, str], CommitResult] = {}
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {
            pool.submit(process_project, project, commits[(project, shas[0])]["remote_url"],
                        shas, args.cache_dir, args.git_timeout): project
            for project, shas in by_project.items()
        }
        for fut in as_completed(futures):
            project = futures[fut]
            try:
                for sha, res in fut.result().items():
                    results[(project, sha)] = res
            except Exception as e:  # one project must not stop the build
                logger.warning("Project %s failed: %s", project, e)
                stats["projects_failed"] += len(by_project[project])

    # Assemble records, de-duplicating identical (vulnerable, fixed) pairs.
    records: dict[str, dict[str, Any]] = {}
    for key in keys:
        res = results.get(key)
        if res is None:
            continue
        project, sha = key
        stats.update(res.stats)
        if res.error:
            stats[f"commits_{res.error}"] += 1
            continue
        stats["commits_processed"] += 1
        if args.max_functions_per_commit and len(res.samples) > args.max_functions_per_commit:
            stats["commits_too_many_functions"] += 1
            stats["samples_dropped_too_many_functions"] += len(res.samples)
            continue
        if res.samples:
            stats["commits_with_samples"] += 1
        entry = commits[key]
        for s in res.samples:
            digest = hashlib.sha256(
                (_normalize(s["vulnerable_code"]) + "\0" + _normalize(s["fixed_code"])).encode()
            ).hexdigest()
            if digest in records:
                stats["samples_duplicate_removed"] += 1
                rec = records[digest]["metadata"]
                rec["advisory_ids"] = sorted(set(rec["advisory_ids"]) | entry["advisories"])
                rec["duplicate_commits"].append(sha)
                continue
            records[digest] = {
                "id": f"{project}@{sha[:12]}:{s['file_path']}:{s['function']}",
                "prompt": config.PROMPT_TEMPLATE.format(
                    path=s["file_path"], project=project.split("/", 1)[1],
                    header=s["header"]),
                "chosen": s["fixed_code"],
                "rejected": s["vulnerable_code"],
                "metadata": {
                    "project": project,
                    "repo_url": entry["remote_url"],
                    "fix_commit": sha,
                    "parent_commit": res.parent,
                    "fix_urls": sorted(entry["urls"]),
                    "advisory_ids": sorted(entry["advisories"]),
                    "file_path": s["file_path"],
                    "function": s["function"],
                    "functions_changed_in_commit": len(res.samples),
                    "signature_changed": s["signature_changed"],
                    "duplicate_commits": [],
                },
            }

    # Attach advisory details and split by project.
    sizes = Counter(r["metadata"]["project"] for r in records.values())
    fractions = dict(zip(("train", "validation", "test"), args.split))
    assignment = assign_splits(dict(sizes), fractions)
    splits: dict[str, list[dict[str, Any]]] = {s: [] for s in fractions}
    for rec in sorted(records.values(), key=lambda r: r["id"]):
        md = rec["metadata"]
        md["advisories"] = [advisory_meta.get(a, {"id": a}) for a in md["advisory_ids"]]
        md["split"] = assignment[md["project"]]
        splits[md["split"]].append(rec)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, recs in splits.items():
        with open(args.output_dir / f"{name}.jsonl", "w", encoding="utf-8") as f:
            for rec in recs:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        stats[f"samples_{name}"] = len(recs)
        stats[f"projects_{name}"] = len({r["metadata"]["project"] for r in recs})
    stats["samples_total"] = len(records)
    stats["projects_with_samples"] = len(sizes)

    out = dict(sorted(stats.items()))
    with open(args.output_dir / "stats.json", "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    logger.info("Wrote %d samples to %s", len(records), args.output_dir)
    return out


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--log", type=Path, default=config.PROCESSED_LOG,
                        help="Advisory -> fix URL log (default: %(default)s).")
    parser.add_argument("--vulns", type=Path, default=config.VULNERABILITIES_JSON,
                        help="Advisory metadata from extract_vuln_info.py; optional "
                             "(default: %(default)s).")
    parser.add_argument("--output-dir", type=Path, default=config.DATASET_DIR,
                        help="Where to write the JSONL splits (default: %(default)s).")
    parser.add_argument("--cache-dir", type=Path, default=config.CACHE_DIR,
                        help="Git repositories and per-commit results "
                             "(default: %(default)s).")
    parser.add_argument("--split", type=float, nargs=3, default=config.SPLIT_FRACTIONS,
                        metavar=("TRAIN", "VAL", "TEST"),
                        help="Target split fractions (default: %(default)s).")
    parser.add_argument("--max-functions-per-commit", type=int,
                        default=config.MAX_FUNCTIONS_PER_COMMIT,
                        help="Drop commits that change more functions than this; "
                             "0 keeps all (default: %(default)s).")
    parser.add_argument("--workers", type=int, default=config.WORKERS,
                        help="Projects processed in parallel (default: %(default)s).")
    parser.add_argument("--limit", type=int, default=None,
                        help="Process only the first N commits (for testing).")
    parser.add_argument("--timeout", type=float, default=config.REQUEST_TIMEOUT,
                        help="HTTP timeout in seconds (default: %(default)s).")
    parser.add_argument("--git-timeout", type=float, default=config.GIT_TIMEOUT,
                        help="Timeout per git command in seconds (default: %(default)s).")
    parser.add_argument("--log-level", default="INFO", help="Logging level.")
    args = parser.parse_args()
    if abs(sum(args.split) - 1.0) > 1e-6:
        parser.error("--split fractions must sum to 1")
    return args


def main() -> None:
    """Command-line entry point."""
    args = parse_args()
    config.setup_logging(args.log_level)
    if not args.log.exists():
        logger.error("%s not found.", args.log)
        raise SystemExit(1)
    stats = build(args)
    logger.info("Statistics:\n%s", json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
