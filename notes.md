## Findings till this point

The advisory repository has two types of useful information in references section of yaml files.

1. TYPE: FIX - This contains links to commits. So, someway we could simply read the diffs,
   create two versions of the code and create a dataset with bad code examples and good code examples.

2. TYPE: REPORT - This contains links to GitHub issues. I have created a script to fetch timeline of the issue,
   and then the script will find out the pull request for the particular issue.

Some of the issues do not have a fix.

# Questions and discussions

1. Can we use LLM finetuned on a language and see if the secure patterns to a different language?

2. Should I change the diagram on my background document?

It took me 9m 39s to download all the vulnerable code and fixes.

# Todo

1. How to estimate the cost for finetuning?
2. Create a notion document where I talk about data cleaning process and share with Dr. Walden.
3. Share the presentation with Dr. Walden.

# Stopping criteria

1. If it is better than prompting.
2. We will use bandit.
