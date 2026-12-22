"""Native file and folder picker dialogs for the local desktop workbench.

Dialogs open on the machine that runs the backend. They use only operating-system
components (no extra Python packages): the Win32 common dialogs and shell folder
browser on Windows, ``zenity``/``kdialog``/Tk on Linux, and ``osascript`` on macOS.
When no graphical dialog is available, the caller receives a clear error and the
manual path field in the workbench remains usable.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import sys
import threading
from typing import Any, Literal

from bioseclab.errors import BioSecLabError

PickerKind = Literal["file", "directory"]
_DIALOG_LOCK = threading.Lock()


class FileDialogError(BioSecLabError):
    """Raised when the native picker cannot open or another picker is busy."""

    code = "FILE_DIALOG_UNAVAILABLE"


def _default_title(kind: PickerKind) -> str:
    return "Select a folder" if kind == "directory" else "Select a file"


def select_path(kind: PickerKind) -> str | None:
    """Open a native picker and return the selected path, or ``None`` when cancelled."""
    if kind not in ("file", "directory"):
        raise FileDialogError("Unsupported picker kind.", code="FILE_DIALOG_INVALID_KIND")
    if not _DIALOG_LOCK.acquire(blocking=False):
        raise FileDialogError(
            "A file dialog is already open. Finish or cancel it first.",
            code="FILE_DIALOG_BUSY",
        )
    try:
        title = _default_title(kind)
        if os.name == "nt":
            return _select_windows(kind, title)
        if sys.platform == "darwin":
            return _select_macos(kind)
        return _select_linux(kind, title)
    finally:
        _DIALOG_LOCK.release()


def _select_windows(kind: PickerKind, title: str) -> str | None:  # pragma: no cover - GUI
    import ctypes

    windll: Any = ctypes.windll  # type: ignore[attr-defined]
    ole32: Any = windll.ole32
    shell32: Any = windll.shell32
    user32: Any = windll.user32
    initialized = ole32.CoInitializeEx(None, 0x2) in (0, 1)  # COINIT_APARTMENTTHREADED
    try:
        owner = int(user32.GetForegroundWindow() or 0)
        if kind == "directory":
            return _select_windows_directory(shell32, ole32, owner, title)
        return _select_windows_file(windll.comdlg32, owner, title)
    finally:
        if initialized:
            ole32.CoUninitialize()


def _select_windows_file(comdlg32: Any, owner: int, title: str) -> str | None:  # pragma: no cover
    import ctypes
    from ctypes import wintypes

    class OpenFileNameW(ctypes.Structure):
        _fields_ = [
            ("lStructSize", ctypes.c_uint32),
            ("hwndOwner", ctypes.c_void_p),
            ("hInstance", ctypes.c_void_p),
            ("lpstrFilter", ctypes.c_wchar_p),
            ("lpstrCustomFilter", ctypes.c_wchar_p),
            ("nMaxCustFilter", ctypes.c_uint32),
            ("nFilterIndex", ctypes.c_uint32),
            ("lpstrFile", ctypes.c_wchar_p),
            ("nMaxFile", ctypes.c_uint32),
            ("lpstrFileTitle", ctypes.c_wchar_p),
            ("nMaxFileTitle", ctypes.c_uint32),
            ("lpstrInitialDir", ctypes.c_wchar_p),
            ("lpstrTitle", ctypes.c_wchar_p),
            ("Flags", ctypes.c_uint32),
            ("nFileOffset", ctypes.c_uint16),
            ("nFileExtension", ctypes.c_uint16),
            ("lpstrDefExt", ctypes.c_wchar_p),
            ("lCustData", ctypes.c_void_p),
            ("lpfnHook", ctypes.c_void_p),
            ("lpTemplateName", ctypes.c_wchar_p),
            ("pvReserved", ctypes.c_void_p),
            ("dwReserved", ctypes.c_uint32),
            ("FlagsEx", ctypes.c_uint32),
        ]

    buffer = ctypes.create_unicode_buffer(32768)
    dialog = OpenFileNameW()
    dialog.lStructSize = ctypes.sizeof(OpenFileNameW)
    dialog.hwndOwner = owner
    dialog.lpstrFilter = "All files\x00*.*\x00"
    dialog.nFilterIndex = 1
    dialog.lpstrFile = ctypes.cast(buffer, ctypes.c_wchar_p)
    dialog.nMaxFile = len(buffer)
    dialog.lpstrTitle = title
    ofn_explorer = 0x00080000
    ofn_filemustexist = 0x00001000
    ofn_pathmustexist = 0x00000800
    ofn_nochangedir = 0x00000008
    dialog.Flags = ofn_explorer | ofn_filemustexist | ofn_pathmustexist | ofn_nochangedir
    comdlg32.GetOpenFileNameW.argtypes = [ctypes.POINTER(OpenFileNameW)]
    comdlg32.GetOpenFileNameW.restype = wintypes.BOOL
    if not comdlg32.GetOpenFileNameW(ctypes.byref(dialog)):
        return None
    return buffer.value or None


def _select_windows_directory(
    shell32: Any, ole32: Any, owner: int, title: str
) -> str | None:  # pragma: no cover - GUI
    import ctypes
    from ctypes import wintypes

    class BrowseInfoW(ctypes.Structure):
        _fields_ = [
            ("hwndOwner", ctypes.c_void_p),
            ("pidlRoot", ctypes.c_void_p),
            ("pszDisplayName", ctypes.c_wchar_p),
            ("lpszTitle", ctypes.c_wchar_p),
            ("ulFlags", ctypes.c_uint32),
            ("lpfn", ctypes.c_void_p),
            ("lParam", ctypes.c_void_p),
            ("iImage", ctypes.c_int),
        ]

    display_name = ctypes.create_unicode_buffer(260)
    browse = BrowseInfoW()
    browse.hwndOwner = owner
    browse.pidlRoot = None
    browse.pszDisplayName = ctypes.cast(display_name, ctypes.c_wchar_p)
    browse.lpszTitle = title
    # BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX
    browse.ulFlags = 0x0001 | 0x0040 | 0x0010
    shell32.SHBrowseForFolderW.argtypes = [ctypes.POINTER(BrowseInfoW)]
    shell32.SHBrowseForFolderW.restype = ctypes.c_void_p
    shell32.SHGetPathFromIDListW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    shell32.SHGetPathFromIDListW.restype = wintypes.BOOL
    ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    pidl = shell32.SHBrowseForFolderW(ctypes.byref(browse))
    if not pidl:
        return None
    try:
        path_buffer = ctypes.create_unicode_buffer(32768)
        if shell32.SHGetPathFromIDListW(pidl, ctypes.cast(path_buffer, ctypes.c_wchar_p)):
            return path_buffer.value or None
        return None
    finally:
        ole32.CoTaskMemFree(pidl)


def _select_macos(kind: PickerKind) -> str | None:  # pragma: no cover - GUI
    prompt = "Select a folder" if kind == "directory" else "Select a file"
    command = "choose folder" if kind == "directory" else "choose file"
    script = f'POSIX path of ({command} with prompt "{prompt}")'
    try:
        completed = subprocess.run(
            ["osascript", "-e", script],
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise FileDialogError("The native file dialog could not be opened.") from None
    if completed.returncode != 0:
        return None
    selected = completed.stdout.strip()
    return selected or None


def _select_linux(kind: PickerKind, title: str) -> str | None:
    if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
        raise FileDialogError(
            "No graphical display is available for a file dialog. Enter the path manually."
        )
    zenity = shutil.which("zenity")
    if zenity:
        command = [zenity, "--file-selection", f"--title={title}"]
        if kind == "directory":
            command.append("--directory")
        result, path = _run_dialog(command)
        if result:
            return path or None
    kdialog = shutil.which("kdialog")
    if kdialog:
        if kind == "directory":
            command = [kdialog, "--getexistingdirectory", "--title", title]
        else:
            command = [kdialog, "--getopenfilename", "--title", title]
        result, path = _run_dialog(command)
        if result:
            return path or None
    try:
        return _select_tkinter(kind, title)
    except FileDialogError:
        raise
    except Exception:
        raise FileDialogError(
            "No graphical file dialog is available on this machine. "
            "Install zenity or kdialog, or enter the path manually."
        ) from None


def _run_dialog(command: list[str]) -> tuple[bool, str]:
    """Run a dialog command. Return (tool_was_available, selected_path)."""
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    except FileNotFoundError:
        return False, ""
    except (OSError, subprocess.TimeoutExpired):
        return True, ""
    if completed.returncode != 0:
        return True, ""
    return True, completed.stdout.strip()


def _select_tkinter(kind: PickerKind, title: str) -> str | None:
    import tkinter
    from tkinter import filedialog

    root = tkinter.Tk()
    try:
        root.withdraw()
        with contextlib.suppress(tkinter.TclError):
            root.attributes("-topmost", True)
        if kind == "directory":
            selected = filedialog.askdirectory(parent=root, title=title, mustexist=True)
        else:
            selected = filedialog.askopenfilename(parent=root, title=title)
        return str(selected) or None
    finally:
        with contextlib.suppress(Exception):
            root.destroy()
