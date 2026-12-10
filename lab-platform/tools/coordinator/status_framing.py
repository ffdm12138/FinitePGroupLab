"""Pure boundary recognizer for adjacent Markdown generated projections.

Keep this outside snapshot.py so formatting logic stays narrow and module-size
checks do not tempt removal of protective history-preservation cases.
"""
from __future__ import annotations

import re


_GENERATED_BLOCK = re.compile(
    r"<!-- GENERATED: (?P<name>[^>\r\n]+) -->.*?"
    r"<!-- /GENERATED: (?P=name) -->",
    re.DOTALL,
)


def generated_only_tail(tail: str) -> bool:
    """True only when all non-whitespace content is paired generated blocks."""
    matches = list(_GENERATED_BLOCK.finditer(tail))
    if not matches or _GENERATED_BLOCK.sub("", tail).strip():
        return False
    names = [match["name"] for match in matches]
    return (
        re.findall(r"<!-- GENERATED: ([^>\r\n]+) -->", tail) == names
        and re.findall(r"<!-- /GENERATED: ([^>\r\n]+) -->", tail) == names
    )
