import os
import glob
import yaml
import json


def find_yaml_files(base_dir):
    pattern = os.path.join(base_dir, "**", "*.yaml")
    return glob.glob(pattern, recursive=True)


def parse_yaml_file(filepath):
    with open(filepath, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    pysec_id = data.get("id")
    affected = data.get("affected", [])
    package_names = []
    for pkg in affected:
        package = pkg.get("package", {})
        name = package.get("name")
        if name:
            package_names.append(name)
    if not package_names:
        package_names = [None]
    vulnerabilities = []
    for ref in data.get("references", []):
        if ref.get("type") in ("FIX", "REPORT"):
            for pkg_name in package_names:
                vulnerabilities.append(
                    {
                        "type": ref.get("type"),
                        "url": ref.get("url"),
                        "package_name": pkg_name,
                        "details": data.get("details"),
                        "aliases": data.get("aliases"),
                        "severity": data.get("severity"),
                    }
                )
    if vulnerabilities:
        return pysec_id, vulnerabilities
    return None, None


def main():
    base_dir = os.path.join(
        os.path.dirname(__file__), "..", "advisory-database", "vulns"
    )
    yaml_files = find_yaml_files(base_dir)
    result = {}
    for filepath in yaml_files:
        pysec_id, vulns = parse_yaml_file(filepath)
        if pysec_id and vulns:
            result[pysec_id] = vulns

    # Write the result to a JSON file
    output_path = os.path.join(os.path.dirname(__file__), "..", "vulnerabilities.json")
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    print(f"Vulnerabilities written to {output_path}")


if __name__ == "__main__":
    main()
