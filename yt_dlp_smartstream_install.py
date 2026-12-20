"""
Cross-platform installer for standalone yt-dlp / yt-dlp.exe binaries.
Copies the yt_dlp_plugins modules into yt-dlp's user config plugins directory
without creating __init__.py files (preserving PEP 420 namespace semantics).
"""

import os
import shutil
import sys
from pathlib import Path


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


def main() -> None:
    if "--uninstall" in sys.argv[1:]:
        uninstall()
    else:
        install()


if __name__ == "__main__":
    main()
