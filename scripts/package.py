#!/usr/bin/env python3
"""Create a clean submission ZIP of the repository.

By default the archive includes the Git history but excludes build products,
generated datasets, Python caches and temporary files.  The script fails if an
excluded path slips into the archive.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import zipfile
from pathlib import Path

EXCLUDED_DIRS = (
    "build",
    "data/generated",
    "results/tmp",
    "__pycache__",
    ".pytest_cache",
)
EXCLUDED_SUFFIXES = (".o", ".d", ".pyc", ".pyo")
EXCLUDED_NAMES = (
    "index.lock",
    # LaTeX intermediates for the final report only. Do not exclude .log
    # globally: data/sample_syslog.log and the syslog fixtures are inputs.
    "final_report.aux",
    "final_report.log",
    "final_report.out",
    "final_report.toc",
)


def is_excluded(relative: Path, include_git: bool) -> bool:
    parts = relative.parts
    if not include_git and parts and parts[0] == ".git":
        return True
    for excluded in EXCLUDED_DIRS:
        excluded_parts = tuple(excluded.split("/"))
        if len(parts) >= len(excluded_parts) and parts[:len(excluded_parts)] == excluded_parts:
            return True
    if relative.name in EXCLUDED_NAMES:
        return True
    if relative.suffix in EXCLUDED_SUFFIXES:
        return True
    if relative.name.endswith(".zip"):
        return True
    return False


def main(argv: list[str]) -> int:
    repo = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=repo.parent / "Parallel-Log-SIEM-Analytics-submission.zip",
    )
    parser.add_argument("--no-git", action="store_true",
                        help="exclude the .git directory from the archive")
    args = parser.parse_args(argv)

    output = args.output.resolve()
    if output.exists():
        output.unlink()
    output.parent.mkdir(parents=True, exist_ok=True)

    included = 0
    excluded = 0
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(repo.rglob("*")):
            relative = path.relative_to(repo)
            if is_excluded(relative, include_git=not args.no_git):
                if path.is_file():
                    excluded += 1
                continue
            if path.is_symlink():
                archive.write(path, relative.as_posix())
                included += 1
            elif path.is_file():
                archive.write(path, relative.as_posix())
                included += 1

    names = set(zipfile.ZipFile(output).namelist())
    leaks = [
        name for name in names
        if name.startswith("build/")
        or name.startswith("data/generated/")
        or "__pycache__/" in name
        or name.endswith(EXCLUDED_SUFFIXES)
    ]
    if leaks:
        output.unlink()
        print(f"error: archive contains excluded paths: {leaks[:5]}", file=sys.stderr)
        return 1

    status = subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain"],
        text=True,
        stdout=subprocess.PIPE,
        check=False,
    ).stdout.strip()
    size_mib = output.stat().st_size / (1024 * 1024)
    print(f"wrote {output}")
    print(f"included_files={included} excluded_files={excluded} size_mib={size_mib:.2f}")
    print(f"git_history={'included' if '.git/HEAD' in names else 'excluded'}")
    if status:
        print("warning: working tree is dirty; commit changes before submitting",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
