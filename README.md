# Vulnerable/fixed code pairs from the PyPA Advisory Database

This repository builds a dataset that pairs vulnerable code from Python
packages with the code after the commit that fixed it. Each pair comes from a
security advisory in the [PyPA Advisory Database](https://github.com/pypa/advisory-database):
the advisory's fix reference points to the fixing commit or pull request in
the upstream open-source project, and that change gives the code before the
fix (vulnerable) and after it (fixed). The dataset is built for research on
secure code generation, including fine-tuning, preference optimization, and
machine unlearning.

## How the pipeline works

1. **Read advisories.** `src/extract_vuln_info.py` reads every advisory YAML
   file in a local clone of the PyPA Advisory Database. For each advisory it
   keeps the references of type `FIX` and `REPORT`, along with the affected
   package name, details, aliases and severity, and writes them to
   `vulnerabilities.json`.
2. **Follow fix references.** `src/download-diffs.py` takes each `FIX`
   reference whose URL is a commit (`/commit/`) or a pull request (`/pull/`)
   and downloads its diff (`<url>.diff`). Within one advisory, only one fix URL
   per repository is used. `REPORT` references are extracted in step 1 but
   are not downloaded.
3. **Save raw diff pairs.** `src/utils/parse_diffs.py` splits each diff into
   two texts: removed lines go into the "before" text, added lines into the
   "after" text, and the diff's unchanged context lines into both. All files
   and hunks of one diff are concatenated into a single pair, saved as
   `patches/<ADVISORY-ID>-<SUFFIX>_old.py` (vulnerable) and `..._new.py`
   (fixed). These are fragments, kept as the raw record of each fix. Each
   successfully processed URL is recorded in `processed_log.json`.
4. **Build the fine-tuning dataset.** `src/build_dataset.py` takes the fix
   commits recorded in `processed_log.json` and, for each one:
   - fetches the commit and its parent with git and reads the full changed
     files at both commits (merged pull requests are resolved to their merge
     commit through the GitHub API);
   - keeps modified `.py` files, skipping test and documentation files;
   - parses both versions with Python's `ast` and extracts each **whole
     function or method** that contains a changed line and exists before and
     after the fix, skipping changes that only touch comments, formatting or
     docstrings;
   - skips commits that change more than 10 functions (configurable), which
     are mostly large refactors;
   - removes duplicate samples, attaches the advisory metadata, and splits the
     samples into train/validation/test **by project**, so no codebase appears
     in more than one split.

More detail on these choices and their limitations is in
[docs/design-notes.md](docs/design-notes.md).

## Coverage

### Fix references (`processed_log.json`)

| | Count |
|---|---|
| Advisories (PYSEC IDs) with at least one downloaded fix | 1,592 |
| Fix references downloaded (advisory → URL entries) | 1,604 |
| Distinct fix URLs | 991 (897 commits, 94 pull requests) |
| Upstream projects (`host/owner/repo`) | 348 |
| Raw diff pairs in `patches/` | about 1,600 (one per fix reference) |

Several advisories can share the same fixing commit, so there are fewer
distinct URLs than fix references; in `patches/`, those advisories get
identical pairs. Most of the sharing is in `tensorflow/tensorflow`, which
accounts for 808 of the 1,604 fix references (269 distinct URLs).

### Function-level dataset (`build_dataset.py`)

From a build on 2026-12-13 with the default settings:

| | Count |
|---|---|
| Distinct fix commits | 990 |
| Commits that could not be fetched (removed or private upstream) | 4 |
| Commits left out for changing more than 10 functions | 26 |
| Commits that produced at least one sample | 505 |
| Projects with at least one sample | 250 |
| Samples (train / validation / test) | 1,110 (888 / 111 / 111) |

Most commits that produce no sample fix non-Python code, for example the C++
code of TensorFlow or the C code of Pillow, or only add new functions. The
full breakdown of what was kept and dropped is written to
`dataset/stats.json`.

The advisory database changes and upstream repositories can disappear, so a
new run will produce somewhat different counts.

## Dataset format

`build_dataset.py` writes `dataset/train.jsonl`, `dataset/validation.jsonl`,
`dataset/test.jsonl` and `dataset/stats.json`. Each line is one sample:

| Field | Content |
|---|---|
| `id` | `<project>@<commit>:<file>:<function>` |
| `prompt` | Instruction plus the function's decorators, signature and docstring before the fix |
| `chosen` | The whole function after the fix (fixed code) |
| `rejected` | The whole function before the fix (vulnerable code) |
| `metadata` | Project, repository URL, fix and parent commit, fix URLs, file path, function name, number of functions changed in the commit, whether the signature changed, split, and the advisories (ID, aliases, affected packages, severity, details) |

The `prompt`/`chosen`/`rejected` fields follow the format commonly used by
preference-optimization trainers. For supervised fine-tuning use `prompt` and
`chosen`; for unlearning, `rejected` gives the code to forget.

## Repository structure

```
.
├── README.md
├── requirements.txt
├── requirements-dev.txt      # adds pytest
├── processed_log.json        # advisory ID -> fix URLs processed in the build
├── docs/
│   └── design-notes.md       # design decisions and limitations
├── src/
│   ├── config.py             # default paths, URLs and settings
│   ├── extract_vuln_info.py  # step 1: advisories -> vulnerabilities.json
│   ├── download-diffs.py     # steps 2-3: fix URLs -> diffs -> raw pairs
│   ├── build_dataset.py      # step 4: fix commits -> function-level JSONL dataset
│   ├── main.py               # helper: find the pull requests linked from a GitHub issue
│   └── utils/
│       ├── parse_diffs.py    # diff -> (before, after) text pair
│       └── github.py         # GitHub issue-timeline helpers (used by main.py)
└── tests/
    └── test_build_dataset.py # offline tests for step 4
```

Generated and downloaded data (`advisory-database/`, `vulnerabilities.json`,
`patches/`, `dataset/`, `.cache/`) is not committed.

## Requirements

- Python 3.9 or newer
- `git`
- Network access to GitHub
- The Python packages in `requirements.txt` (`requests`, `PyYAML`)

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Running the pipeline

Run the commands from the repository root.

```bash
# 1. Get the advisory database (default location: ./advisory-database)
git clone --depth 1 https://github.com/pypa/advisory-database

# 2. Extract FIX/REPORT references -> vulnerabilities.json
python src/extract_vuln_info.py

# 3. Download fix diffs and write raw pairs to patches/
#    (--dry-run lists what would be downloaded, without network access or writes)
python src/download-diffs.py

# 4. Build the function-level dataset -> dataset/
export GITHUB_TOKEN=...   # optional: avoids the GitHub API rate limit for pull requests
python src/build_dataset.py
```

Step 4 needs only `processed_log.json`, which is committed, and uses
`vulnerabilities.json` for advisory details when it is present. So
`python src/build_dataset.py` on its own rebuilds the dataset from the
recorded fix commits. A full build took under 4 minutes on the author's
machine; git data is cached in `.cache/`, so an interrupted build resumes
where it stopped.

`download-diffs.py` skips every URL already listed in its log. The committed
`processed_log.json` lists the whole original build, so to rebuild the raw
pairs from scratch, give the script a new log file:

```bash
python src/download-diffs.py --log rebuild_log.json
```

Every path and setting can be overridden on the command line (`--help` on
each script); the defaults are in `src/config.py`. Failures (a URL that
cannot be downloaded, a commit that cannot be fetched, a file that does not
parse) are logged and skipped, and the run continues.

To run the tests:

```bash
pip install -r requirements-dev.txt
pytest
```

To look up the pull requests linked from a GitHub issue (the `REPORT`
reference path, which is not part of the pipeline):

```bash
python src/main.py --org <owner> --repo <repo> --issue <number>
```

## Intended use

The dataset is intended for research on secure code generation: for example,
fine-tuning models on fixed code, using vulnerable/fixed pairs as rejected/
preferred examples in preference optimization, or as forget/retain data in
machine unlearning experiments.

Labels come from the advisories: a function is "vulnerable" because the
advisory links the commit that changed it as the fix. Nothing verifies that
every changed function is security-relevant or that the fixed version is
secure; see the limitations in [docs/design-notes.md](docs/design-notes.md).

## Data provenance

The dataset is derived entirely from public sources: the advisories in the
PyPA Advisory Database and the commits and pull requests of the upstream
open-source repositories those advisories link to. The code in each sample
remains under the license of its upstream project.
