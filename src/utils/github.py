import requests
import json


def get_issues_timeline(org, repo, issue_number):
    """
    Retrieves the timeline events for a specific issue.
    """
    url = f"https://api.github.com/repos/{org}/{repo}/issues/{issue_number}/timeline"
    headers = {"Accept": "application/vnd.github.v3+json"}  # Use GitHub API v3
    response = requests.get(url, headers=headers)

    if response.status_code == 200:
        return json.loads(response.text)
    else:
        print(
            f"Error: Unable to fetch issue timeline (status code: {response.status_code})"
        )
        return []


def get_pr_from_issue_timeline(issue_timeline):
    """
    Extracts pull request URLs from the issue timeline.
    """
    pull_requests = []

    for event in issue_timeline:
        if (
            "source" in event
            and "issue" in event["source"]
            and "pull_request" in event["source"]["issue"]
        ):
            pr_url = event["source"]["issue"]["pull_request"][
                "html_url"
            ]  # Get the pull request URL
            pull_requests.append(pr_url)

    return pull_requests


def get_diff_from_url(url):
    """
    Retrieves the diff for a specific URL.

    Args:
        url (str): The URL of either the commit or the pull request.
    """
    response = requests.get(url)
    if response.status_code == 200:
        return response.text
    else:
        print(f"Error: Unable to fetch diff (status code: {response.status_code})")
        return ""
