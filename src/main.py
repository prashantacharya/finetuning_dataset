from utils import github as gh

if __name__ == "__main__":
    # Replace 'org', 'repo', and 'issue_number' with appropriate values
    org = "admesh"
    repo = "admesh"
    issue_number = 28

    # Fetch the issue timeline
    timeline_data = gh.get_issues_timeline(org, repo, issue_number)

    # Extract pull request URLs
    pr_urls = gh.get_pr_from_issue_timeline(timeline_data)

    if pr_urls:
        print("Pull Request URLs found:")
        for url in pr_urls:
            print(url)
    else:
        print("No pull request URLs found in the timeline.")
