"""Step 2: download the diff of each FIX reference and save it as a code pair.

Reads ``vulnerabilities.json`` (written by extract_vuln_info.py). For every
FIX reference URL that is a commit or pull request, downloads ``<url>.diff``,
splits it into before/after code with :func:`utils.parse_diffs.parse_diff`,
and writes ``<ADVISORY-ID>-<SUFFIX>_old.py`` and ``..._new.py`` to the output
directory. Processed URLs are recorded in ``processed_log.json`` so that an
interrupted run can be resumed; URLs already in the log are skipped.

Within one advisory, only the first successfully downloaded FIX URL per
repository (``owner/repo``) is used.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
from pathlib import Path
from string import ascii_uppercase
from typing import Any

import requests

import config
from utils.parse_diffs import parse_diff

logger = logging.getLogger("download_diffs")


def load_json(path: Path, default: Any = None) -> Any:
    """Load a JSON file, or return ``default`` if it does not exist.

    Args:
        path: File to read.
        default: Value returned when ``path`` does not exist. If ``None``,
            a missing file is an error.

    Returns:
        The decoded JSON content.
    """
    if not path.exists() and default is not None:
        return default
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def fetch_diff_from_github_url(url: str, timeout: float = config.REQUEST_TIMEOUT) -> str:
    """Download the unified diff of a commit or pull request URL.

    The diff is fetched by appending ``.diff`` to the URL.

    Args:
        url: A URL containing ``/commit/`` or ``/pull/``.
        timeout: Request timeout in seconds.

    Returns:
        The response body.

    Raises:
        ValueError: If the URL is neither a commit nor a pull request URL.
        requests.RequestException: On a network error or non-2xx status.
    """
    if "/commit/" in url or "/pull/" in url:
        response = requests.get(f"{url}.diff", timeout=timeout)
        response.raise_for_status()
        return response.text
    raise ValueError("Unsupported URL type for diff fetching")


def write_pair(base_filename: Path, old_code: str, new_code: str) -> None:
    """Write one before/after pair as ``<base>_old.py`` and ``<base>_new.py``."""
    with open(f"{base_filename}_old.py", "w", encoding="utf-8") as f:
        f.write(old_code)
    with open(f"{base_filename}_new.py", "w", encoding="utf-8") as f:
        f.write(new_code)


def process_advisory(
    pysec_key: str,
    fixes: list[dict[str, Any]],
    processed_log: dict[str, list[str]],
    output_dir: Path,
    timeout: float,
    dry_run: bool = False,
) -> dict[str, int]:
    """Download and save the code pairs for one advisory.

    ``processed_log`` is updated in place with every URL that succeeded.
    A failure on one URL is logged and does not stop the others.

    Args:
        pysec_key: Advisory ID, used as the output file prefix.
        fixes: Reference records for the advisory from vulnerabilities.json.
        processed_log: Mapping from advisory ID to already-processed URLs.
        output_dir: Directory that receives the pair files.
        timeout: Request timeout in seconds.
        dry_run: If true, only report which URLs would be downloaded.

    Returns:
        Counts for this advisory: ``saved``, ``skipped`` and ``failed``.
    """
    stats = {"saved": 0, "skipped": 0, "failed": 0}
    processed_urls = processed_log.get(pysec_key, [])
    seen_repos: set[str] = set()
    suffix_counter = 0

    for entry in fixes:
        if entry["type"] != config.DOWNLOAD_REFERENCE_TYPE:
            continue

        url = entry["url"]
        repo_key = "/".join(url.split("/")[3:5])  # e.g. "cocagne/pysrp"

        if url in processed_urls:
            logger.debug("Already processed: %s", url)
            stats["skipped"] += 1
            continue

        if repo_key in seen_repos:
            logger.debug("Skipped duplicate repo within %s: %s", pysec_key, repo_key)
            stats["skipped"] += 1
            continue

        if dry_run:
            if "/commit/" not in url and "/pull/" not in url:
                logger.debug("[dry run] Would fail (not a commit/PR URL): %s", url)
                stats["failed"] += 1
                continue
            logger.info("[dry run] Would download %s for %s", url, pysec_key)
            seen_repos.add(repo_key)
            stats["saved"] += 1
            continue

        try:
            diff_text = fetch_diff_from_github_url(url, timeout=timeout)
            patches = parse_diff(diff_text)

            if not isinstance(patches, list):  # parse_diff returns a single pair
                patches = [patches]

            for patch in patches:
                old_code, new_code = patch
                suffix = ascii_uppercase[suffix_counter]
                suffix_counter += 1

                base_filename = output_dir / f"{pysec_key}-{suffix}"
                write_pair(base_filename, old_code, new_code)
                logger.info("Saved patch: %s_old.py and _new.py", base_filename)

            processed_log.setdefault(pysec_key, []).append(url)
            seen_repos.add(repo_key)
            stats["saved"] += 1

        except Exception as e:  # log and skip: one bad URL must not stop the run
            logger.warning("Failed to process %s: %s", url, e)
            stats["failed"] += 1

    return stats


def run(
    vulns_path: Path,
    log_path: Path,
    output_dir: Path,
    timeout: float = config.REQUEST_TIMEOUT,
    dry_run: bool = False,
) -> None:
    """Process every advisory in ``vulns_path`` and save the updated log.

    Args:
        vulns_path: Path to vulnerabilities.json.
        log_path: Path to the processed log; created if missing.
        output_dir: Directory that receives the pair files.
        timeout: Request timeout in seconds.
        dry_run: If true, make no network requests and write no files.
    """
    vuln_data = load_json(vulns_path)
    processed_log = load_json(log_path, default={})

    if not dry_run:
        os.makedirs(output_dir, exist_ok=True)

    totals = {"saved": 0, "skipped": 0, "failed": 0}
    for pysec_key, fixes in vuln_data.items():
        try:
            stats = process_advisory(
                pysec_key, fixes, processed_log, output_dir, timeout, dry_run
            )
        except (KeyError, TypeError, AttributeError) as e:
            # Malformed record in vulnerabilities.json: skip this advisory.
            logger.warning("Skipping advisory %s: malformed record (%s)", pysec_key, e)
            totals["failed"] += 1
            continue
        for k, v in stats.items():
            totals[k] += v

    verb = "would download" if dry_run else "saved"
    logger.info(
        "Done: %d URLs %s, %d skipped, %d failed",
        totals["saved"], verb, totals["skipped"], totals["failed"],
    )

    if dry_run:
        return
    with open(log_path, "w", encoding="utf-8") as f:
        json.dump(processed_log, f, indent=2)
    logger.info("Updated log written to %s", log_path)


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--vulns", type=Path, default=config.VULNERABILITIES_JSON,
                        help="Input from extract_vuln_info.py (default: %(default)s).")
    parser.add_argument("--log", type=Path, default=config.PROCESSED_LOG,
                        help="Processed-URL log; URLs already in it are skipped "
                             "(default: %(default)s).")
    parser.add_argument("--output-dir", type=Path, default=config.PATCHES_DIR,
                        help="Where to write the pairs (default: %(default)s).")
    parser.add_argument("--timeout", type=float, default=config.REQUEST_TIMEOUT,
                        help="HTTP timeout in seconds (default: %(default)s).")
    parser.add_argument("--dry-run", action="store_true",
                        help="List the URLs that would be downloaded; no network "
                             "requests, no files written.")
    parser.add_argument("--log-level", default="INFO", help="Logging level.")
    return parser.parse_args()


def main() -> None:
    """Command-line entry point."""
    args = parse_args()
    config.setup_logging(args.log_level)
    if not args.vulns.exists():
        logger.error("%s not found. Run src/extract_vuln_info.py first.", args.vulns)
        raise SystemExit(1)
    run(args.vulns, args.log, args.output_dir, args.timeout, args.dry_run)


if __name__ == "__main__":
    main()
