"""GitHub helpers for following REPORT references (issues) to pull requests.

These helpers are used by ``src/main.py``. They are not part of the
FIX-reference download path in ``src/download-diffs.py``.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import requests

import config

logger = logging.getLogger(__name__)


def get_issues_timeline(
    org: str,
    repo: str,
    issue_number: int,
    timeout: float = config.REQUEST_TIMEOUT,
) -> list[dict[str, Any]]:
    """Retrieve the timeline events for a GitHub issue.

    Args:
        org: Repository owner.
        repo: Repository name.
        issue_number: Issue number within the repository.
        timeout: Request timeout in seconds.

    Returns:
        The list of timeline events, or an empty list if the request fails.
    """
    url = f"{config.GITHUB_API_URL}/repos/{org}/{repo}/issues/{issue_number}/timeline"
    headers = {"Accept": config.GITHUB_API_ACCEPT}
    try:
        response = requests.get(url, headers=headers, timeout=timeout)
    except requests.RequestException as e:
        logger.error("Unable to fetch issue timeline for %s: %s", url, e)
        return []

    if response.status_code == 200:
        return json.loads(response.text)
    logger.error(
        "Unable to fetch issue timeline (status code: %s)", response.status_code
    )
    return []


def get_pr_from_issue_timeline(issue_timeline: list[dict[str, Any]]) -> list[str]:
    """Extract pull request URLs from an issue timeline.

    A timeline event refers to a pull request when its ``source.issue`` has a
    ``pull_request`` field (e.g. a "cross-referenced" event).

    Args:
        issue_timeline: Events as returned by :func:`get_issues_timeline`.

    Returns:
        The ``html_url`` of every referenced pull request, in timeline order.
    """
    pull_requests: list[str] = []

    for event in issue_timeline:
        if (
            "source" in event
            and "issue" in event["source"]
            and "pull_request" in event["source"]["issue"]
        ):
            pr_url = event["source"]["issue"]["pull_request"]["html_url"]
            pull_requests.append(pr_url)

    return pull_requests


def get_diff_from_url(url: str, timeout: float = config.REQUEST_TIMEOUT) -> str:
    """Retrieve the body of a URL, such as a commit or pull request ``.diff``.

    Args:
        url: The URL to fetch.
        timeout: Request timeout in seconds.

    Returns:
        The response text, or an empty string if the request fails.
    """
    try:
        response = requests.get(url, timeout=timeout)
    except requests.RequestException as e:
        logger.error("Unable to fetch diff from %s: %s", url, e)
        return ""

    if response.status_code == 200:
        return response.text
    logger.error("Unable to fetch diff (status code: %s)", response.status_code)
    return ""
