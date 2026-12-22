"""Filesystem helpers that repair permissions and clean trees without following symlinks."""

from __future__ import annotations

import contextlib
import os
import stat
from pathlib import Path


def make_owner_writable(path: Path) -> None:
    """Add owner write permission to a regular file or directory, never through a symlink."""
    try:
        info = os.lstat(path)
    except OSError:
        return
    if stat.S_ISLNK(info.st_mode):
        return
    mode = info.st_mode
    new_mode = mode | stat.S_IRUSR | stat.S_IWUSR
    if stat.S_ISDIR(mode):
        new_mode |= stat.S_IXUSR
    with contextlib.suppress(OSError):
        os.chmod(path, new_mode)


def make_tree_removable(directory: Path) -> None:
    """Best-effort repair of owner permissions in a tree. Symlinks are never followed."""
    try:
        root_info = os.lstat(directory)
    except OSError:
        return
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        return
    for dirpath, dirnames, filenames in os.walk(directory, topdown=False, followlinks=False):
        for filename in filenames:
            make_owner_writable(Path(dirpath) / filename)
        for dirname in dirnames:
            make_owner_writable(Path(dirpath) / dirname)
    make_owner_writable(directory)
