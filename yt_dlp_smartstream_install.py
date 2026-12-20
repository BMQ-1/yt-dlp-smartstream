"""
Cross-platform installer for standalone yt-dlp / yt-dlp.exe binaries.
Copies the yt_dlp_plugins modules into yt-dlp's user config plugins directory
without creating __init__.py files (preserving PEP 420 namespace semantics).
"""

import json
import os
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

PACKAGE_NAME = "yt-dlp-smartstream"
PYPI_JSON_URL = f"https://pypi.org/pypi/{PACKAGE_NAME}/json"


def _resolve_plugins_target() -> Path:
    try:
        from yt_dlp.utils import get_user_config_dirs
        config_dirs = [Path(d) for d in get_user_config_dirs("yt-dlp")]
    except Exception:
        config_dirs = []

    if os.name == "nt":
        appdata = os.environ.get("APPDATA")
        base_dir = (
            Path(appdata) / "yt-dlp"
            if appdata
            else (config_dirs[0] if config_dirs else Path.home() / "AppData" / "Roaming" / "yt-dlp")
        )
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME")
        base_dir = (
            Path(xdg) / "yt-dlp"
            if xdg
            else (config_dirs[0] if config_dirs else Path.home() / ".config" / "yt-dlp")
        )

    return base_dir / "plugins" / "smartstream" / "yt_dlp_plugins"


def _find_source_plugins_root(target_base: Path) -> Path:
    # Prefer the sibling yt_dlp_plugins directory installed alongside this module
    sibling = Path(__file__).resolve().parent / "yt_dlp_plugins"
    if sibling.is_dir() and (sibling / "extractor" / "smartstream_common.py").is_file():
        return sibling
    target_resolved = target_base.resolve()
    try:
        import yt_dlp_plugins
        for p in getattr(yt_dlp_plugins, "__path__", []):
            cand = Path(p)
            if cand.resolve() == target_resolved:
                continue
            if cand.is_dir() and (cand / "extractor" / "smartstream_common.py").is_file():
                return cand
    except Exception:
        pass
    return sibling


def install() -> Path:
    target_base = _resolve_plugins_target()
    plugins_root = _find_source_plugins_root(target_base)
    if not plugins_root.is_dir():
        print(f"[-] Source plugins directory not found: {plugins_root}")
        sys.exit(1)

    for sub in ("extractor", "postprocessor"):
        s_dir = plugins_root / sub
        t_dir = target_base / sub
        if s_dir.is_dir():
            t_dir.mkdir(parents=True, exist_ok=True)
            for file in s_dir.glob("*.py"):
                if file.name == "__init__.py":
                    continue
                dest_file = t_dir / file.name
                if file.resolve() == dest_file.resolve():
                    continue
                shutil.copy2(file, dest_file)
                print(f"[+] Installed plugin module ({sub}): {dest_file}")

    print("\n[SUCCESS] yt-dlp-smartstream installed into yt-dlp user plugins folder:")
    print(f"Target: {target_base.parent}")
    print("You can now run standard `yt-dlp` from any terminal!")
    return target_base.parent


def uninstall() -> Path:
    plugin_root = _resolve_plugins_target().parent
    if plugin_root.exists():
        shutil.rmtree(plugin_root)
        print(f"[+] Removed yt-dlp-smartstream plugin folder: {plugin_root}")
    else:
        print(f"[i] No plugin folder found at: {plugin_root}")
    return plugin_root


def installed_version() -> str:
    try:
        from importlib.metadata import version
        return version(PACKAGE_NAME)
    except Exception:
        return "unknown"


def latest_version(timeout: int = 10) -> str:
    """Return the latest version published on PyPI (raises on network errors)."""
    with urllib.request.urlopen(PYPI_JSON_URL, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))["info"]["version"]


def _version_key(v: str):
    parts = []
    for chunk in v.split("."):
        digits = "".join(ch for ch in chunk if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def update(check_only: bool = False) -> int:
    """Check PyPI for a newer release; unless check_only, upgrade via pip and refresh the plugin folder.

    Returns 0 when up to date / updated, 10 when check_only finds an update, 1 on error.
    """
    current = installed_version()
    try:
        latest = latest_version()
    except Exception as e:
        print(f"[-] Could not reach PyPI: {e}")
        return 1

    print(f"Installed: {current}\nLatest:    {latest}")
    if current != "unknown" and _version_key(latest) <= _version_key(current):
        print("[i] Already up to date.")
        return 0
    if check_only:
        print(f"[i] Update available. Run: {Path(sys.executable).name} -m pip install -U {PACKAGE_NAME}")
        return 10

    cmd = [sys.executable, "-m", "pip", "install", "--upgrade", PACKAGE_NAME]
    print(f"[+] Running: {' '.join(cmd)}")
    if subprocess.call(cmd) != 0:
        print("[-] pip upgrade failed.")
        return 1

    # Refresh the standalone yt-dlp user plugin folder only if it was installed before.
    if _resolve_plugins_target().parent.exists():
        print("[+] Refreshing yt-dlp user plugin folder with the new version...")
        subprocess.call([sys.executable, "-m", "yt_dlp_smartstream_install"])
    print(f"[SUCCESS] {PACKAGE_NAME} updated to {installed_version()}")
    return 0


def update_main() -> None:
    sys.exit(update(check_only="--check" in sys.argv[1:]))


def main() -> None:
    args = sys.argv[1:]
    if "--uninstall" in args:
        uninstall()
    elif "--update" in args or "--check" in args:
        sys.exit(update(check_only="--check" in args))
    else:
        install()


if __name__ == "__main__":
    main()
