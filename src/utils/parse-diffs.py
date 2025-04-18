def parse_diff(diff_text):
    original = []
    modified = []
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
