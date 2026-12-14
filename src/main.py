"""Look up the pull requests linked from a GitHub issue.

This is a standalone helper for REPORT references (advisory links to GitHub
issues). It is not the dataset pipeline's entry point and is not called by
extract_vuln_info.py or download-diffs.py.

Example:
    python src/main.py --org admesh --repo admesh --issue 28
"""

from __future__ import annotations

import argparse
import logging

import config
from utils import github as gh

logger = logging.getLogger("main")


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--org", default="admesh", help="Repository owner.")
    parser.add_argument("--repo", default="admesh", help="Repository name.")
    parser.add_argument("--issue", type=int, default=28, help="Issue number.")
    parser.add_argument("--timeout", type=float, default=config.REQUEST_TIMEOUT,
                        help="HTTP timeout in seconds.")
    parser.add_argument("--log-level", default="INFO", help="Logging level.")
    return parser.parse_args()


def main() -> None:
    """Fetch the issue timeline and log every pull request URL found in it."""
    args = parse_args()
    config.setup_logging(args.log_level)

    timeline_data = gh.get_issues_timeline(
        args.org, args.repo, args.issue, timeout=args.timeout
    )
    pr_urls = gh.get_pr_from_issue_timeline(timeline_data)

    if pr_urls:
        logger.info("Pull Request URLs found:")
        for url in pr_urls:
            logger.info(url)
    else:
        logger.info("No pull request URLs found in the timeline.")


if __name__ == "__main__":
    main()
