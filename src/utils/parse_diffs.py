"""Turn a unified diff into a (before, after) pair of code strings."""

from __future__ import annotations


def parse_diff(diff_text: str) -> tuple[str, str]:
    """Split a unified diff into the code before and after the change.

    Header lines (``diff``, ``index``, ``---``, ``+++``) and anything before
    the first ``@@`` hunk header are skipped. Inside hunks:

    * lines starting with ``-`` go only to the "before" text,
    * lines starting with ``+`` go only to the "after" text,
    * all other lines (unchanged context) go to both.

    All files and hunks in the diff are concatenated into one pair; hunk
    headers are dropped, so the hunks are joined without separators.

    Args:
        diff_text: The unified diff, e.g. the body of a GitHub ``.diff`` URL.

    Returns:
        A ``(before, after)`` tuple of newline-joined strings.
    """
    original: list[str] = []
    modified: list[str] = []
    in_hunk = False

    for line in diff_text.splitlines():
        # Skip diff headers and file markers
        if line.startswith("diff ") or line.startswith("index "):
            continue
        if line.startswith("--- ") or line.startswith("+++ "):
            continue
        if line.startswith("@@"):
            in_hunk = True
            continue
        if not in_hunk:
            continue

        if line.startswith("-"):
            original.append(line[1:])
        elif line.startswith("+"):
            modified.append(line[1:])
        else:
            # Context line (unchanged)
            original.append(line[1:] if line.startswith(" ") else line)
            modified.append(line[1:] if line.startswith(" ") else line)

    return "\n".join(original), "\n".join(modified)
