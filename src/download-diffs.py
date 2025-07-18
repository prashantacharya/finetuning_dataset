import os
import requests
import json
from string import ascii_uppercase
from pathlib import Path
from utils.parse_diffs import parse_diff

# Paths
root_dir = Path(__file__).resolve().parent.parent
json_path = root_dir / "vulnerabilities.json"
log_path = root_dir / "processed_log.json"
output_dir = root_dir / "patches"

# Load data
with open(json_path, "r", encoding="utf-8") as f:
    vuln_data = json.load(f)

os.makedirs(output_dir, exist_ok=True)

# Load or initialize log
if log_path.exists():
    with open(log_path, "r", encoding="utf-8") as f:
        processed_log = json.load(f)
else:
    processed_log = {}


def fetch_diff_from_github_url(url):
    if "/commit/" in url or "/pull/" in url:
        response = requests.get(f"{url}.diff")
        response.raise_for_status()
        return response.text
    raise ValueError("Unsupported URL type for diff fetching")


# Loop through vulnerabilities
for pysec_key, fixes in vuln_data.items():
    processed_urls = processed_log.get(pysec_key, [])
    seen_repos = set()
    suffix_counter = 0

    for entry in fixes:
        if entry["type"] != "FIX":
            continue

        url = entry["url"]
        repo_key = url.split("/")[3:5]  # e.g., ['cocagne', 'pysrp']
        repo_key = "/".join(repo_key)

        if url in processed_urls:
            print(f"Already processed: {url}")
            continue

        if repo_key in seen_repos:
            print(f"Skipped duplicate repo within {pysec_key}: {repo_key}")
            continue

        try:
            diff_text = fetch_diff_from_github_url(url)
            patches = parse_diff(diff_text)

            if not isinstance(patches, list):  # If function returns single patch
                patches = [patches]

            for patch in patches:
                old_code, new_code = patch
                suffix = ascii_uppercase[suffix_counter]
                suffix_counter += 1

                base_filename = output_dir / f"{pysec_key}-{suffix}"
                with open(f"{base_filename}_old.py", "w", encoding="utf-8") as f:
                    f.write(old_code)
                with open(f"{base_filename}_new.py", "w", encoding="utf-8") as f:
                    f.write(new_code)

                print(f"Saved patch: {base_filename}_old.py and _new.py")

            processed_log.setdefault(pysec_key, []).append(url)
            seen_repos.add(repo_key)

        except Exception as e:
            print(f"Failed to process {url}: {e}")

# Save updated log
with open(log_path, "w", encoding="utf-8") as f:
    json.dump(processed_log, f, indent=2)
