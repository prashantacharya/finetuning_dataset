"""Step 1: extract FIX and REPORT references from the PyPA Advisory Database.

Reads every advisory YAML file under a local clone of
https://github.com/pypa/advisory-database and writes ``vulnerabilities.json``:
a mapping from advisory ID to its FIX/REPORT references.
"""

from __future__ import annotations

import argparse
import glob
import json
import logging
import os
from pathlib import Path
from typing import Any, Optional

import yaml

import config

logger = logging.getLogger("extract_vuln_info")


def find_yaml_files(base_dir: str | os.PathLike[str]) -> list[str]:
    """Recursively list every ``*.yaml`` file under ``base_dir``.

    Args:
        base_dir: Directory to search, e.g. ``advisory-database/vulns``.

    Returns:
        Paths of the YAML files, in ``glob`` order.
    """
    pattern = os.path.join(base_dir, "**", "*.yaml")
    return glob.glob(pattern, recursive=True)


def parse_yaml_file(
    filepath: str | os.PathLike[str],
    reference_types: tuple[str, ...] = config.REFERENCE_TYPES,
) -> tuple[Optional[str], Optional[list[dict[str, Any]]]]:
    """Extract the references of the given types from one advisory.

    One record is produced per (reference, affected package) combination. If
    the advisory lists no affected package, ``package_name`` is ``None``.

    Args:
        filepath: Path to an advisory YAML file.
        reference_types: Reference ``type`` values to keep.

    Returns:
        ``(advisory_id, records)``, or ``(None, None)`` if the advisory has no
        reference of the requested types. Each record has the keys ``type``,
        ``url``, ``package_name``, ``details``, ``aliases`` and ``severity``.
    """
    with open(filepath, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    pysec_id = data.get("id")
    affected = data.get("affected", [])
    package_names: list[Optional[str]] = []
    for pkg in affected:
        package = pkg.get("package", {})
        name = package.get("name")
        if name:
            package_names.append(name)
    if not package_names:
        package_names = [None]
    vulnerabilities = []
    for ref in data.get("references", []):
        if ref.get("type") in reference_types:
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


def extract(advisory_dir: Path, output_path: Path) -> dict[str, list[dict[str, Any]]]:
    """Parse every advisory under ``advisory_dir`` and write the JSON output.

    Advisories that cannot be read or parsed are logged and skipped.

    Args:
        advisory_dir: The ``vulns/`` directory of the advisory database clone.
        output_path: Where to write ``vulnerabilities.json``.

    Returns:
        The mapping from advisory ID to reference records that was written.
    """
    yaml_files = find_yaml_files(advisory_dir)
    if not yaml_files:
        logger.warning("No YAML files found under %s", advisory_dir)
    logger.info("Found %d advisory files under %s", len(yaml_files), advisory_dir)

    result: dict[str, list[dict[str, Any]]] = {}
    failed = 0
    for filepath in yaml_files:
        try:
            pysec_id, vulns = parse_yaml_file(filepath)
        except (OSError, yaml.YAMLError, AttributeError, TypeError) as e:
            # AttributeError/TypeError: the file parsed but is not a mapping
            # with the expected structure (e.g. an empty file).
            failed += 1
            logger.warning("Skipping %s: %s", filepath, e)
            continue
        if pysec_id and vulns:
            result[pysec_id] = vulns

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    logger.info(
        "Wrote %d advisories with FIX/REPORT references to %s (%d files skipped)",
        len(result), output_path, failed,
    )
    return result


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--advisory-dir", type=Path, default=config.ADVISORY_DB_DIR,
                        help="vulns/ directory of the advisory database clone "
                             "(default: %(default)s).")
    parser.add_argument("--output", type=Path, default=config.VULNERABILITIES_JSON,
                        help="Output JSON path (default: %(default)s).")
    parser.add_argument("--log-level", default="INFO", help="Logging level.")
    return parser.parse_args()


def main() -> None:
    """Command-line entry point."""
    args = parse_args()
    config.setup_logging(args.log_level)
    if not args.advisory_dir.is_dir():
        logger.error(
            "Advisory directory %s does not exist. Clone %s first.",
            args.advisory_dir, config.ADVISORY_DB_URL,
        )
        raise SystemExit(1)
    extract(args.advisory_dir, args.output)


if __name__ == "__main__":
    main()
