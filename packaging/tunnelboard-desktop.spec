# -*- mode: python ; coding: utf-8 -*-

import json
import os
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files

from tunnelboard.desktop_packaging import (
    bundled_linux_entries,
    linux_system_library_names,
)


root = Path(os.environ["TUNNELBOARD_BUILD_ROOT"]).resolve()
target = os.environ["TUNNELBOARD_BUILD_TARGET"]
version = os.environ["TUNNELBOARD_BUILD_VERSION"]
images = Path(os.environ["TUNNELBOARD_BUILD_DRIVER_IMAGES"]).resolve()
catalogue_modules = Path(os.environ["TUNNELBOARD_BUILD_CATALOGUE_MODULES"]).resolve()
icons = Path(os.environ["TUNNELBOARD_BUILD_ICONS"]).resolve()
metadata = Path(os.environ["TUNNELBOARD_BUILD_METADATA"]).resolve()
native_resources = Path(os.environ["TUNNELBOARD_BUILD_NATIVE_RESOURCES"]).resolve()
minimum_system_version = os.environ.get("TUNNELBOARD_BUILD_MINIMUM_SYSTEM_VERSION")
windows_version_file_value = os.environ.get("TUNNELBOARD_BUILD_WINDOWS_VERSION_FILE")
windows_version_file = (
    Path(windows_version_file_value).resolve()
    if windows_version_file_value
    else None
)

hidden_by_target = {
    "macos-arm64": [
        "webview.platforms.cocoa",
        "pystray._darwin",
        "AppKit",
        "Foundation",
        "PyObjCTools.AppHelper",
        "ptyprocess",
        "keyring.backends.macOS",
    ],
    "linux-x86_64": [
        "webview.platforms.gtk",
        "pystray._gtk",
        "ptyprocess",
        "keyring.backends.SecretService",
        "secretstorage",
        "jeepney",
    ],
    "windows-x86_64": [
        "webview.platforms.edgechromium",
        "pystray._win32",
        "winpty",
        "keyring.backends.Windows",
        "win32ctypes.pywin32.win32cred",
    ],
}
hidden_by_target["macos-x86_64"] = hidden_by_target["macos-arm64"]
hidden_by_target["linux-arm64"] = hidden_by_target["linux-x86_64"]
hidden_by_target["windows-arm64"] = hidden_by_target["windows-x86_64"]
excluded_by_target = {
    "macos-arm64": [
        # cryptography backs only the Linux Secret Service vault. Excluding it keeps
        # a build environment that happens to have it installed from shipping it.
        "cryptography",
        "gi",
        "tkinter",
        "_tkinter",
        "pystray._appindicator",
        "pystray._gtk",
        "pystray._win32",
        "pystray._xorg",
        "webview.platforms.edgechromium",
        "webview.platforms.gtk",
        "webview.platforms.qt",
        "webview.platforms.winforms",
    ],
    "linux-x86_64": [
        "AppKit",
        "Foundation",
        "PyObjCTools",
        "_tkinter",
        "tkinter",
        "pystray._darwin",
        "pystray._win32",
        "webview.platforms.cocoa",
        "webview.platforms.edgechromium",
        "webview.platforms.qt",
        "webview.platforms.winforms",
    ],
    "windows-x86_64": [
        "AppKit",
        # Linux Secret Service only; see the macOS entry.
        "cryptography",
        "Foundation",
        "PyObjCTools",
        "_tkinter",
        "gi",
        "tkinter",
        "pystray._appindicator",
        "pystray._darwin",
        "pystray._gtk",
        "pystray._xorg",
        "webview.platforms.cocoa",
        "webview.platforms.gtk",
        "webview.platforms.qt",
    ],
}
excluded_by_target["macos-x86_64"] = excluded_by_target["macos-arm64"]
excluded_by_target["linux-arm64"] = excluded_by_target["linux-x86_64"]
excluded_by_target["windows-arm64"] = excluded_by_target["windows-x86_64"]
if target not in hidden_by_target:
    raise SystemExit(f"unsupported PyInstaller target: {target}")
if target.startswith("macos-") and not minimum_system_version:
    raise SystemExit("the macOS minimum system version is required")
if not target.startswith("macos-") and minimum_system_version:
    raise SystemExit("a minimum system version is valid only for the macOS target")
if target.startswith("windows-"):
    if windows_version_file is None or not windows_version_file.is_file():
        raise SystemExit("the Windows version resource is required")
elif windows_version_file is not None:
    raise SystemExit("a Windows version resource is valid only for the Windows target")
native_names = (
    ("tunnelboard-routing-service.exe", "sing-box.exe")
    if target.startswith("windows-")
    else ("tunnelboard-routing-service", "sing-box")
)
native_names += ("routing-service.manifest.json",)
for name in native_names:
    if not (native_resources / name).is_file():
        raise SystemExit(f"missing native routing resource: {name}")

datas = [
    (str(root / "web/build"), "web/build"),
    (str(root / "templates"), "templates"),
    (str(root / "clients.example.json"), "."),
    (str(root / "QUICK_START.md"), "docs"),
    (str(images / "driver-images.manifest.json"), "."),
    (str(images / "*.tar.gz"), "driver-images"),
    (str(icons), "icons"),
    (str(root / "packaging/licenses"), "licenses"),
    (str(metadata / "build-info.json"), "."),
    (str(metadata / "sbom.json"), "."),
    *[
        (str(native_resources / name), "native/routing-service")
        for name in native_names
    ],
]
datas += collect_data_files("tunnelboard_tunnel_contract")
datas += collect_data_files("tunnelboard", includes=["localization/catalogues/*.json"])

excluded = [
    "fastapi",
    "uvicorn",
    "starlette",
    "pydantic",
    "httpx",
    "websockets",
    "watchfiles",
    "PyInstaller",
    "setuptools",
    "pip",
    "pytest",
    "keyrings",
    "keyring.backends.file",
    "keyring.backends.kwallet",
    "keyring.backends.libsecret",
    "keyring.backends.chainer",
    "keyring.backends.null",
    *excluded_by_target[target],
]
target_arch = {
    "macos-arm64": "arm64",
    "macos-x86_64": "x86_64",
}.get(target)

analysis = Analysis(
    [str(root / "packaging/desktop_entry.py")],
    pathex=[
        str(catalogue_modules),
        str(root),
        str(root / "drivers/contract/src"),
    ],
    binaries=[],
    datas=datas,
    hiddenimports=[
        "_tunnelboard_embedded_catalogue",
        "tunnelboard_tunnel_contract",
        "tunnelboard_tunnel_contract.models",
        "tunnelboard_tunnel_contract.protocol",
        *hidden_by_target[target],
    ],
    hookspath=[str(root / "packaging/hooks")],
    excludes=excluded,
    noarchive=False,
)
if target.startswith("linux-"):
    system_libraries = linux_system_library_names(analysis.binaries)
    analysis.binaries = bundled_linux_entries(analysis.binaries, system_libraries)
    analysis.datas = bundled_linux_entries(analysis.datas, system_libraries)
    analysis.scripts = bundled_linux_entries(analysis.scripts, system_libraries)
pyz = PYZ(analysis.pure)
executable = EXE(
    pyz,
    analysis.scripts,
    [],
    exclude_binaries=True,
    name="TunnelBoard",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    target_arch=target_arch,
    version=str(windows_version_file) if windows_version_file is not None else None,
    icon=str(icons / ("tunnelboard.ico" if target.startswith("windows-") else "tunnelboard.icns")),
)
collection = COLLECT(
    executable,
    analysis.binaries,
    analysis.datas,
    strip=False,
    upx=False,
    name="TunnelBoard",
)
if target.startswith("macos-"):
    app = BUNDLE(
        collection,
        name="TunnelBoard.app",
        icon=str(icons / "tunnelboard.icns"),
        bundle_identifier="app.tunnelboard.desktop",
        version=version,
        target_arch=target_arch,
        info_plist={
            "CFBundleDisplayName": "TunnelBoard",
            "CFBundleName": "TunnelBoard",
            "CFBundleDevelopmentRegion": "en",
            "CFBundleLocalizations": ["en", "pt-BR"],
            "LSMinimumSystemVersion": minimum_system_version,
            "NSHighResolutionCapable": True,
        },
    )
