"""Desktop launcher helpers for local single-node use.

The release launchers and ``bioseclab launch`` use these helpers to start the
local backend on loopback, pick a free port when needed, and open the workbench
in a desktop window. Preferred order:

1. A native window through ``pywebview`` when it is installed and a graphical
   session is available.
2. A standalone Chromium/Edge app window (``--app=``) with a dedicated profile.
3. The default browser.
"""

from __future__ import annotations

import importlib
import importlib.util
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

import uvicorn

from bioseclab import API_VERSION
from bioseclab.api import create_app
from bioseclab.config import Settings


def default_app_data_dir() -> Path:
    """Return the per-user data directory used by desktop launches."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "BioSecLab" / "data"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "BioSecLab" / "data"
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "bioseclab"


def find_available_port(host: str, preferred: int) -> int:
    """Return the preferred loopback port when free, otherwise a free OS-assigned port."""
    candidate = preferred if 1 <= preferred <= 65535 else 0
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    bind_host = host

    def _try_bind(port: int) -> int | None:
        try:
            with socket.socket(family, socket.SOCK_STREAM) as probe:
                probe.bind((bind_host, port))
                address = probe.getsockname()
                return int(address[1])
        except OSError:
            return None

    if candidate:
        bound = _try_bind(candidate)
        if bound is not None:
            return bound
    bound = _try_bind(0)
    if bound is None:
        raise OSError(f"Could not bind a local port on {host}.")
    return bound


def prepare_desktop_settings(
    settings: Settings,
    *,
    host: str | None = None,
    port: int | None = None,
) -> Settings:
    """Apply desktop defaults without changing explicitly configured settings.

    When the data directory still uses the relative default ``./data``, desktop
    launches use a stable per-user data directory so the workbench behaves the
    same whichever folder it is started from.
    """
    updates: dict[str, object] = {}
    if settings.data_dir == Path("./data"):
        data_dir = default_app_data_dir()
        updates["data_dir"] = data_dir
        if settings.database_url == "sqlite:///./data/bioseclab.sqlite3":
            database_path = (data_dir / "bioseclab.sqlite3").as_posix()
            updates["database_url"] = f"sqlite:///{database_path}"
    if host is not None:
        updates["api_host"] = host
    if port is not None:
        updates["api_port"] = port
    return Settings.model_validate({**settings.model_dump(), **updates})


def server_url(settings: Settings) -> str:
    """Return the local web workbench URL for the configured loopback address."""
    host = settings.api_host
    display_host = f"[{host}]" if ":" in host else host
    return f"http://{display_host}:{settings.api_port}"


def _wait_for_server(
    host: str,
    port: int,
    stop: threading.Event,
    timeout: float,
) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and not stop.is_set():
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def _has_graphical_session() -> bool:
    if os.name == "nt" or sys.platform == "darwin":
        return True
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def _native_window_available() -> bool:
    if not _has_graphical_session():
        return False
    try:
        return importlib.util.find_spec("webview") is not None
    except (ImportError, ValueError):
        return False


def _browser_candidates() -> list[Path]:
    candidates: list[Path] = []
    if os.name == "nt":
        roots: list[Path] = []
        for env_key in ("ProgramFiles(x86)", "ProgramFiles", "ProgramW6432"):
            base = os.environ.get(env_key)
            if base:
                roots.append(Path(base))
        local = os.environ.get("LOCALAPPDATA")
        if local:
            roots.append(Path(local))
        for root in roots:
            candidates.extend(
                [
                    root / "Microsoft" / "Edge" / "Application" / "msedge.exe",
                    root / "Google" / "Chrome" / "Application" / "chrome.exe",
                    root / "Chromium" / "Application" / "chrome.exe",
                    root / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe",
                ]
            )
        for name in ("msedge", "chrome", "chromium", "brave"):
            found = shutil.which(name)
            if found:
                candidates.append(Path(found))
    elif sys.platform != "darwin":
        for name in (
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
            "microsoft-edge",
            "microsoft-edge-stable",
            "brave-browser",
        ):
            found = shutil.which(name)
            if found:
                candidates.append(Path(found))
    return [candidate for candidate in candidates if candidate.is_file()]


def build_app_window_command(url: str, profile_dir: Path) -> tuple[str, ...] | None:
    """Return an argv that opens ``url`` in a standalone app window, if available."""
    candidates = _browser_candidates()
    if not candidates:
        return None
    browser = candidates[0]
    return (
        str(browser),
        f"--app={url}",
        f"--user-data-dir={profile_dir}",
        "--window-size=1440,900",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-features=msEdgeFirstRunExperience,Translate",
    )


def _open_native_window(url: str, *, title: str = "BioSecLab") -> bool:
    """Open the workbench in a native window. Return False when pywebview cannot run."""
    if not _native_window_available():
        return False
    try:
        webview: Any = importlib.import_module("webview")
        window = webview.create_window(
            title,
            url,
            width=1440,
            height=900,
            min_size=(1024, 640),
            text_select=True,
        )
        kwargs: dict[str, Any] = {}
        if os.name == "nt":
            kwargs["gui"] = "edgechromium"
        elif sys.platform == "darwin":
            kwargs["gui"] = "cocoa"
        webview.start(**kwargs)
        return window is not None
    except Exception:
        return False


def _stop_server(server: uvicorn.Server, thread: threading.Thread) -> None:
    server.should_exit = True
    thread.join(timeout=10.0)
    if thread.is_alive():
        server.force_exit = True
        thread.join(timeout=5.0)


def _serve_in_thread(
    settings: Settings,
) -> tuple[uvicorn.Server, threading.Thread]:
    app = create_app(settings)
    config = uvicorn.Config(
        app,
        host=settings.api_host,
        port=settings.api_port,
        log_level="info",
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, name="bioseclab-server", daemon=True)
    thread.start()
    return server, thread


def _open_in_browser_when_ready(
    settings: Settings,
    url: str,
    stop: threading.Event,
    ready_timeout: float,
) -> None:
    health_path = f"/api/{API_VERSION}/health"
    if not _wait_for_server(settings.api_host, settings.api_port, stop, ready_timeout):
        if not stop.is_set():
            print(f"BioSecLab server did not become ready. Open {url} manually.", flush=True)
        return
    print(f"BioSecLab is ready at {url}{health_path}", flush=True)
    try:
        opened = webbrowser.open(url)
    except Exception:  # pragma: no cover - browser integration is host-specific
        opened = False
    if not opened:
        print(f"Open this address in your browser: {url}", flush=True)


def launch_server(
    settings: Settings,
    *,
    open_browser: bool = True,
    prefer_browser: bool = False,
    ready_timeout: float = 30.0,
) -> None:
    """Serve the workbench on loopback and open a window or the default browser.

    ``open_browser=False`` only starts the server. Otherwise a native desktop
    window is tried first (unless ``prefer_browser`` is true), then a standalone
    browser app window, then the default browser.
    """
    url = server_url(settings)
    if not open_browser:
        uvicorn.run(
            create_app(settings),
            host=settings.api_host,
            port=settings.api_port,
            log_level="info",
        )
        return

    window_command: tuple[str, ...] | None = None
    if not prefer_browser:
        window_command = build_app_window_command(url, settings.data_dir / "app-window")

    if not prefer_browser and (_native_window_available() or window_command is not None):
        server, thread = _serve_in_thread(settings)
        stop = threading.Event()
        try:
            if not _wait_for_server(settings.api_host, settings.api_port, stop, ready_timeout):
                raise RuntimeError("The local server did not start in time.")
            print(
                f"BioSecLab is running at {url}. Close the BioSecLab window to stop.",
                flush=True,
            )
            opened = False
            if not prefer_browser and _native_window_available():
                opened = _open_native_window(url)
            if not opened and window_command is not None:
                profile_dir = settings.data_dir / "app-window"
                profile_dir.mkdir(parents=True, exist_ok=True)
                try:
                    process = subprocess.Popen(
                        list(window_command),
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        shell=False,
                    )
                except OSError:
                    process = None
                if process is not None:
                    try:
                        process.wait()
                    except KeyboardInterrupt:
                        process.terminate()
                    opened = True
            if not opened:
                print(f"Open this address in your browser: {url}", flush=True)
                webbrowser.open(url)
                while thread.is_alive():
                    thread.join(timeout=0.5)
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            _stop_server(server, thread)
        return

    stop = threading.Event()
    app = create_app(settings)
    config = uvicorn.Config(
        app,
        host=settings.api_host,
        port=settings.api_port,
        log_level="info",
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(
        target=_open_in_browser_when_ready,
        args=(settings, url, stop, ready_timeout),
        daemon=True,
    )
    thread.start()
    try:
        server.run()
    finally:
        stop.set()
