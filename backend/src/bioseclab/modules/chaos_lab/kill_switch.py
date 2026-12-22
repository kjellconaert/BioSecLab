"""File-backed kill switch for Pipeline Chaos Lab.

The kill switch fails closed: an unreadable, malformed, or symlinked switch file is treated
as active so Chaos Lab refuses new work and cancels active runs.
"""

from __future__ import annotations

import contextlib
import json
import os
import stat
import tempfile
from datetime import datetime
from pathlib import Path

from bioseclab.domain import ensure_utc, utc_now
from bioseclab.modules.chaos_lab.models import KillSwitchState


class ChaosKillSwitch:
    def __init__(self, path: Path) -> None:
        self._path = Path(path).expanduser()

    @property
    def path(self) -> Path:
        return self._path

    def status(self) -> KillSwitchState:
        try:
            info = os.lstat(self._path)
        except FileNotFoundError:
            return KillSwitchState(active=False)
        except OSError:
            return KillSwitchState(
                active=True, reason="Kill switch file is unreadable; failing closed."
            )
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            return KillSwitchState(
                active=True,
                reason="Kill switch path is not a regular file; failing closed.",
            )
        if info.st_size > 4096:
            return KillSwitchState(
                active=True, reason="Kill switch file is oversized; failing closed."
            )
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return KillSwitchState(
                active=True, reason="Kill switch file is malformed; failing closed."
            )
        if not isinstance(raw, dict) or raw.get("active") is not True:
            return KillSwitchState(
                active=True, reason="Kill switch file has an invalid state; failing closed."
            )
        reason = raw.get("reason")
        activated_at = _parse_time(raw.get("activated_at"))
        return KillSwitchState(
            active=True,
            reason=reason[:500] if isinstance(reason, str) and reason.strip() else None,
            activated_at=activated_at,
        )

    def is_active(self) -> bool:
        return self.status().active

    def activate(self, reason: str) -> KillSwitchState:
        now = utc_now()
        clean_reason = reason.strip()[:500] or "Chaos Lab kill switch activated."
        payload = {
            "active": True,
            "reason": clean_reason,
            "activated_at": now.isoformat(),
        }
        parent = self._path.parent
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, raw_temp = tempfile.mkstemp(prefix=".chaos-kill-", dir=parent)
        temp_path = Path(raw_temp)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temp_path, 0o600)
            os.replace(temp_path, self._path)
        finally:
            with contextlib.suppress(OSError):
                temp_path.unlink()
        return self.status()

    def reset(self) -> KillSwitchState:
        with contextlib.suppress(FileNotFoundError):
            self._path.unlink()
        return KillSwitchState(active=False)


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return ensure_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except ValueError:
        return None
