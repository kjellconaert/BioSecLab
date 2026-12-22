"""Shared test helpers for platform-specific behaviour."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

POSIX_ONLY = pytest.mark.skipif(
    os.name == "nt",
    reason="Requires POSIX shell scripts or POSIX-only operating system APIs.",
)


def make_symlink_or_skip(
    target: Path | str,
    link: Path,
    *,
    target_is_directory: bool = False,
) -> None:
    """Create a symbolic link, or skip the test when the OS does not permit it."""
    try:
        link.symlink_to(target, target_is_directory=target_is_directory)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symbolic links are not available on this machine: {exc}")


def resolve_openssl_or_skip() -> str:
    """Resolve the host OpenSSL executable, or skip when it is not installed."""
    from bioseclab.modules.gate.crypto import GateCryptoError, resolve_openssl_executable

    try:
        return resolve_openssl_executable("openssl")
    except GateCryptoError:
        pytest.skip("OpenSSL is not installed in this environment.")
