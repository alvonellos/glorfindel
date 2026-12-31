#!/usr/bin/env python3
"""Print the changelog entry of the version in Cargo.toml.

With --check, print "version=X" for GitHub Actions instead. Fails if CHANGELOG.md
has no dated entry for the version, so nothing is released without notes.

Added 2026-12-31 (Claude, for alvonellos).
"""

import os
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def entry(changelog: str, version: str) -> str:
    """The text below "## [version] - YYYY-MM-DD", up to the next version.

    >>> entry("## [1.0.0] - 2026-12-31\\n- New.\\n\\n## [0.9.0] - 2026-01-01\\n", "1.0.0")
    '- New.'
    >>> entry("## [Unreleased]\\n- New.\\n", "1.0.0")
    Traceback (most recent call last):
    SystemExit: CHANGELOG.md has no dated entry for 1.0.0
    """
    start = re.search(rf"^## \[{re.escape(version)}\] - \d{{4}}-\d\d-\d\d$", changelog, re.M)
    if not start:
        raise SystemExit(f"CHANGELOG.md has no dated entry for {version}")
    return re.split(r"^## ", changelog[start.end():], maxsplit=1, flags=re.M)[0].strip()


def signing(windows: bool, macos: bool) -> str:
    """Say which files are not signed.

    >>> signing(True, True)
    ''
    >>> "Windows and macOS" in signing(False, False)
    True
    """
    unsigned = [name for name, done in (("Windows", windows), ("macOS", macos)) if not done]
    if not unsigned:
        return ""
    return (
        f"\n\nThe files for {' and '.join(unsigned)} are not signed, so the system will warn "
        "about them. Compare them with SHA256SUMS, or run "
        "`gh attestation verify <file> --repo alvonellos/glorfindel`."
    )


if __name__ == "__main__":
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    notes = entry((ROOT / "CHANGELOG.md").read_text(), version)
    if "--check" in sys.argv:
        print(f"version={version}")
    else:
        yes = lambda name: os.environ.get(name) == "true"
        print(notes + signing(yes("WINDOWS_SIGNED"), yes("MACOS_SIGNED")))
