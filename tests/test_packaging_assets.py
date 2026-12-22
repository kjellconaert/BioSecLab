"""Consistency checks for committed packaging sources."""

from __future__ import annotations

import plistlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKAGING = REPO_ROOT / "packaging"


def test_macos_info_plist_is_valid_and_uses_build_placeholders() -> None:
    plist_path = PACKAGING / "macos" / "Info.plist"
    with plist_path.open("rb") as handle:
        plist = plistlib.load(handle)

    assert plist["CFBundleExecutable"] == "BioSecLab"
    assert plist["CFBundleIconFile"] == "bioseclab.icns"
    assert plist["CFBundleIdentifier"] == "dev.bioseclab.app"
    assert plist["CFBundlePackageType"] == "APPL"
    assert plist["CFBundleShortVersionString"] == "__VERSION__"
    assert plist["CFBundleVersion"] == "__BUILD_VERSION__"
    assert plist["NSAppTransportSecurity"]["NSAllowsLocalNetworking"] is True


def test_macos_icon_is_committed() -> None:
    icon = PACKAGING / "assets" / "bioseclab.icns"
    assert icon.is_file()
    assert icon.read_bytes()[:4] == b"icns"


def test_macos_build_sources_are_present() -> None:
    macos = PACKAGING / "macos"
    for name in ("build-app.sh", "launcher.sh", "README-MACOS.txt", "Info.plist"):
        assert (macos / name).is_file(), name

    launcher = (macos / "launcher.sh").read_text(encoding="utf-8")
    assert "BIOSECLAB_FRONTEND_DIST_DIR" in launcher
    assert "bioseclab launch" in launcher
    assert "-psn_" in launcher

    build_script = (macos / "build-app.sh").read_text(encoding="utf-8")
    assert "codesign" in build_script
    assert "MACOS_SIGN_IDENTITY" in build_script
    assert "MACOS_NOTARY_PROFILE" in build_script
    assert "hdiutil" in build_script
    assert "__VERSION__" in build_script


def test_cross_platform_build_scripts_are_present() -> None:
    assert (PACKAGING / "linux" / "build-appimage.sh").is_file()
    assert (PACKAGING / "windows" / "build-portable.ps1").is_file()
    assert (PACKAGING / "windows" / "launcher.c").is_file()
    assert (REPO_ROOT / ".github" / "workflows" / "release.yml").is_file()


def test_shell_scripts_use_lf_line_endings() -> None:
    for relative in (
        "linux/build-appimage.sh",
        "linux/AppRun",
        "macos/build-app.sh",
        "macos/launcher.sh",
    ):
        content = (PACKAGING / relative).read_bytes()
        assert b"\r\n" not in content, relative
