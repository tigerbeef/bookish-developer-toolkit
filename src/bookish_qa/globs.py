"""Small, predictable glob matcher for scan-root-relative paths (case-sensitive).

``*``, ``?`` and ``[...]`` never cross a ``/``; a ``**`` segment matches zero or more directories.
A pattern is matched against the whole relative path: ``README.md`` is the root file only and
``**/README.md`` is one anywhere.
"""

from __future__ import annotations

import fnmatch
import re
from functools import lru_cache


@lru_cache(maxsize=512)
def _segment(pattern: str) -> re.Pattern[str]:
    return re.compile(fnmatch.translate(pattern))


def glob_match(pattern: str, path: str) -> bool:
    """True if ``path`` (``/``-separated, relative) matches ``pattern``.

    Dynamic programming over (pattern segment, path segment), so the cost is
    O(len(pattern) * len(path)) however many ``**`` segments there are.
    """
    pats = tuple(pattern.strip("/").split("/"))
    parts = tuple(path.split("/"))
    n, m = len(pats), len(parts)
    # ok[j]: pats[i:] matches parts[j:], computed from i = n down to 0
    ok = [j == m for j in range(m + 1)]
    for i in range(n - 1, -1, -1):
        cur = [False] * (m + 1)
        if pats[i] == "**":
            running = False
            for j in range(m, -1, -1):  # '**' consumes zero or more segments
                running = running or ok[j]
                cur[j] = running
        else:
            rx = _segment(pats[i])
            for j in range(m):
                cur[j] = ok[j + 1] and rx.match(parts[j]) is not None
        ok = cur
    return ok[0]
