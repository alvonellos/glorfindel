#!/usr/bin/env python3
"""Check that there is at least one line of test for every line of code.

Counts Rust lines that hold more than a comment. Test lines are files in tests/
folders or named *tests.rs, modules marked #[cfg(test)], and examples inside
documentation. The rule applies to the workspace as a whole; the table shows
each crate, to see where tests are thin.

Added 2026-12-31 (Claude; the rule is alvonellos's).
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def count(source: str, only_tests: bool = False) -> tuple[int, int]:
    """Lines of code and lines of test in one file.

    >>> count("fn a() {}\\n// note\\n\\n#[cfg(test)]\\nmod tests {\\n    fn b() {}\\n}\\n")
    (1, 4)
    >>> count("/// ```\\n/// a();\\n/// ```\\nfn a() {}")
    (1, 1)
    >>> count("fn a() {}\\nfn b() {}", only_tests=True)
    (0, 2)
    >>> count("#[cfg(test)]\\nmod tests;\\nfn a() {}")
    (1, 2)
    """
    code = tests = 0
    example = in_tests = False
    for line in source.splitlines():
        text = line.strip()
        doc = re.match(r"//[/!] ?(.*)", text)
        if doc:
            if doc[1].startswith("```"):
                example = not example
            elif example and doc[1].strip():
                tests += 1
            continue
        if not text or text.startswith("//"):
            continue
        if line == "#[cfg(test)]":
            in_tests = True
        if only_tests or in_tests:
            tests += 1
        else:
            code += 1
        # rustfmt puts the end of a top-level item in the first column.
        if in_tests and (line == "}" or line.startswith(("mod ", "use ")) and line.endswith(";")):
            in_tests = False
    return code, tests


def main() -> int:
    total = [0, 0]
    print(f"{'crate':24}{'code':>8}{'test':>8}{'ratio':>8}")
    for crate in sorted((ROOT / "crates").iterdir()):
        sums = [0, 0]
        for path in crate.rglob("*.rs"):
            parts = path.relative_to(crate).parts
            found = count(path.read_text(), parts[0] == "tests" or path.name.endswith("tests.rs"))
            sums = [a + b for a, b in zip(sums, found)]
        total = [a + b for a, b in zip(total, sums)]
        print(f"{crate.name:24}{sums[0]:8}{sums[1]:8}{sums[1] / max(sums[0], 1):8.2f}")
    print(f"{'all':24}{total[0]:8}{total[1]:8}{total[1] / max(total[0], 1):8.2f}")
    # The rule is 1.00. Until every crate is there, the minimum only ever goes up.
    minimum = float((ROOT / "scripts/minimum-test-ratio").read_text())
    return 0 if total[1] / total[0] >= minimum else 1


if __name__ == "__main__":
    sys.exit(main())
