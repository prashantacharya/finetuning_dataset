# Design notes

## Which advisory references are used

Each advisory in the PyPA Advisory Database has a `references` list. Two
reference types are useful for this dataset:

1. **`FIX`**: usually a link to the commit (or pull request) that fixed the
   vulnerability. Its diff can be read directly and split into a "before"
   (vulnerable) and an "after" (fixed) version of the code. This is the
   path the pipeline uses to build the dataset.
2. **`REPORT`**: usually a link to a GitHub issue. The issue's timeline can
   be fetched from the GitHub API to find the pull request that references
   it (`src/utils/github.py`, demonstrated by `src/main.py`). Some reported
   issues have no fix linked from them.

`src/extract_vuln_info.py` extracts both types into `vulnerabilities.json`,
but `src/download-diffs.py` downloads only `FIX` references. The
`REPORT` → pull request lookup exists as a helper and is not yet part of
the pipeline.

## How a diff becomes a pair

`src/utils/parse_diffs.py` turns one diff into one pair:

- removed (`-`) lines go only into the "before" file;
- added (`+`) lines go only into the "after" file;
- unchanged context lines from the diff go into both.

Every file and hunk in the diff is concatenated into that one pair, and hunk
headers are dropped. So a pair is the changed region of the fix together
with its surrounding context, not a whole source file.

## De-duplication and resuming

- Within one advisory, only one fix URL per repository (`owner/repo`) is
  downloaded.
- Every successful URL is written to `processed_log.json` at the end of a run.
  On the next run, URLs already in the log are skipped, so the download can
  be resumed. To rebuild from scratch, point `--log` at a new file.

## Runtime

In one full run, downloading all fixes took 9 min 39 s. That figure is from a
single run on the author's machine and connection.

## Function-level dataset (`src/build_dataset.py`)

The diff-based pairs in `patches/` are fragments: changed lines plus a few
lines of context, from every file in the fix, joined together. They are kept
as the raw record of each fix. The fine-tuning dataset is built differently:

- **Source of code.** Each fixing commit and its first parent are fetched with
  git (`--depth=2 --filter=blob:none`), and the full files are read at both
  commits. A merged pull request is represented by its merge commit, compared
  with that commit's first parent (exact for merge and squash merges; only the
  last commit for rebase merges). Unmerged pull requests are skipped.
- **Unit of a sample.** One top-level function or method that contains a
  changed line and exists both before and after the fix. Nested functions are
  part of their enclosing function. Whole functions are used because hunks
  usually do not parse and lack the context needed to see the flaw.
- **What is dropped, and counted in `stats.json`:** non-Python files; files
  under test or documentation directories or named like tests; added, deleted
  or renamed files; files that do not parse as Python 3 (mostly Python 2
  code); functions that were added or removed by the fix (there is no
  counterpart); functions whose change is only comments, formatting or the
  docstring (compared on the AST); changes outside any function.
- **Large commits.** Commits that change more than 10 functions
  (`--max-functions-per-commit`) are left out. In the 2026-12-13 build these
  were 26 commits holding 991 candidate samples, almost half of the total;
  one LangChain commit alone changed 447 functions. Such commits are mostly
  refactors in which few changed functions relate to the vulnerability.
- **De-duplication.** Advisories that share a fixing commit produce one set of
  samples, carrying all their advisory IDs. Samples with identical before and
  after code (e.g. the same fix cherry-picked to several release branches) are
  kept once.
- **Splits.** Whole projects are assigned to train, validation or test, so the
  same codebase never appears on both sides. Projects are assigned largest
  first to the split furthest below its target, which is deterministic.
- **Prompt.** The function's decorators, signature and docstring before the
  fix. `chosen` is the fixed function and `rejected` the vulnerable one, both
  in full.

### Known limitations

- Not every function changed by a fix commit is security-relevant: a commit
  can refactor or touch unrelated code alongside the fix. Samples from commits
  that change many functions are noisier; `functions_changed_in_commit` is
  recorded so they can be filtered.
- Nothing checks that the fixed code is actually secure or that the
  vulnerable code is exploitable; the labels come from the advisory linking
  the commit as its fix.
- Fixes implemented by adding a new function (e.g. a new validator) and
  calling it produce a sample only for the calling function.
