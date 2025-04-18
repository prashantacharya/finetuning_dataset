## Findings till this point

The advisory repository has two types of useful information in references section of yaml files.

1. TYPE: FIX - This contains links to commits. So, someway we could simply read the diffs,
   create two versions of the code and create a dataset with bad code examples and good code examples.

2. TYPE: REPORT - This contains links to GitHub issues. I have created a script to fetch timeline of the issue,
   and then the script will find out the pull request for the particular issue.

Some of the issues do not have a fix.
