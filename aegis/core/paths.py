"""Path helpers shared by the scanner and the shields."""

from __future__ import annotations

import os
from pathlib import Path


def norm(path: str | os.PathLike[str]) -> str:
    """Case-folded, separator-normalised form used for every path comparison."""
    return os.path.normcase(os.path.normpath(str(path)))


def is_under(path: str, root: str) -> bool:
    """True when `path` is `root` itself or lives somewhere below it.

    Both arguments must already be `norm()`-ed. A plain `startswith` is not
    enough: an exclusion of `C:\\Users\\X\\Doc` must not swallow
    `C:\\Users\\X\\Documents`.
    """
    if path == root:
        return True
    if not root.endswith(os.sep):
        root += os.sep
    return path.startswith(root)


def is_under_any(path: str, roots: list[str]) -> bool:
    return any(is_under(path, root) for root in roots)


def norm_all(paths) -> list[str]:
    return [norm(Path(p)) for p in paths if p]
