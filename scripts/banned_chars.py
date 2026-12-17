"""Find em dashes, en dashes, arrows and emoji, literal or escaped

    python3 banned_chars.py            every tracked file in the current repo
    python3 banned_chars.py FILE...    just these

Escapes and HTML entities count, since they render the same character.
Exit status 0 is clean, 1 means something was found.
"""

from __future__ import annotations

import re
import subprocess
import sys
import unicodedata
from pathlib import Path

_RANGES = [
    (0x2013, 0x2014),  # en and em dash
    (0x2190, 0x21FF),  # arrows
    (0x2700, 0x27FF),  # dingbats and more arrows
    (0x2900, 0x297F),
    (0x2B00, 0x2BFF),
    (0x1F300, 0x1FAFF),  # emoji
]
_CLASS = "".join(f"\\U{low:08x}-\\U{high:08x}" for low, high in _RANGES)
_LITERAL = re.compile(f"[{_CLASS}]")
_HEX = r"(201[34]|21[9a-f][0-9a-f]|27[0-9a-f]{2}|29[0-7][0-9a-f]|2b[0-9a-f]{2}|1f[3-9a][0-9a-f]{2})"
_ESCAPED = re.compile(
    rf"\\u\{{?0*{_HEX}\}}?|\\U0*{_HEX}|&#x0*{_HEX};|&#821[12];|&(mdash|ndash|[lrudh]arr|[lrudh]Arr);",
    re.IGNORECASE,
)


def check(path: Path) -> list[str]:
    data = path.read_bytes()
    if b"\0" in data:
        return []
    found = []
    for number, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
        if hit := _LITERAL.search(line):
            name = unicodedata.name(hit.group(), "unnamed").lower()
            found.append(f"{path}:{number}: {name}")
        elif hit := _ESCAPED.search(line):
            found.append(f"{path}:{number}: escaped {hit.group()}")
    return found


def tracked() -> list[Path]:
    listed = subprocess.run(["git", "ls-files", "-z"], capture_output=True, check=True)
    return [Path(name) for name in listed.stdout.decode().split("\0") if name]


def main(argv: list[str]) -> int:
    paths = [Path(arg) for arg in argv] or tracked()
    found = [hit for path in paths if path.is_file() for hit in check(path)]
    for hit in found:
        print(hit)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
