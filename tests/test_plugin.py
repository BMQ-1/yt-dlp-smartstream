"""Standalone unit tests for yt-dlp-smartstream (no StreamVortex dependency)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

# Ensure local standalone package wins over any roaming/editable install
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if sys.path[0] != _REPO_ROOT:
    sys.path.insert(0, _REPO_ROOT)

# Keep yt_dlp_plugins imports pinned to this repo even if an older copy exists in yt-dlp's roaming plugin dir
import yt_dlp  # noqa: E402, F401
sys.meta_path = [f for f in sys.meta_path if type(f).__name__ != "PluginFinder"]
import yt_dlp_plugins  # noqa: E402
_LOCAL_PLUGINS_DIR = str(Path(_REPO_ROOT) / "yt_dlp_plugins")
yt_dlp_plugins.__path__ = [_LOCAL_PLUGINS_DIR]


class TestSmartStreamPlugin(unittest.TestCase):
    def test_no_init_py_in_namespace_package(self):
        root = Path(__file__).resolve().parent.parent / "yt_dlp_plugins"
        init_files = list(root.rglob("__init__.py"))
        self.assertEqual(init_files, [], f"Forbidden __init__.py found: {init_files}")

    def test_plugin_imports_and_names(self):
        from yt_dlp_plugins.extractor.tiktok_smart import TikTokSmartLiveIE, TikTokSmartVideoIE
        from yt_dlp_plugins.extractor.universal_smart import UniversalSmartIE
        from yt_dlp_plugins.postprocessor.smartstream_fixup import SmartStreamFixupPP

        self.assertEqual(TikTokSmartLiveIE.IE_NAME, "tiktok:smartlive")
        self.assertEqual(TikTokSmartVideoIE.IE_NAME, "tiktok:smartvideo")
        self.assertEqual(UniversalSmartIE.IE_NAME, "smartstream")
        self.assertIsNotNone(SmartStreamFixupPP)

    def test_direct_hls_in_sniffer_and_universal_ie(self):
        from yt_dlp_plugins.extractor.smartstream_sniffer import smart_sniff
        from yt_dlp_plugins.extractor.universal_smart import UniversalSmartIE

        hls_url = "https://cdn.example.com/live/channel.m3u8?token=abc"
        sniffed = smart_sniff(hls_url)
        self.assertIsNotNone(sniffed)
        self.assertEqual(sniffed.stream_type, "hls")
        self.assertEqual(sniffed.url, hls_url)

        ie = UniversalSmartIE()
        result = ie._sniff(hls_url, timeout=5)
        self.assertEqual(len(result["streams"]), 1)
        self.assertEqual(result["streams"][0]["protocol"], "hls")

    def test_classify_and_build_formats_headers(self):
        from yt_dlp_plugins.extractor.smartstream_common import build_formats, classify

        fmt_dict = {"url": "https://pull-hls.example.com/playlist.m3u8", "id": "hls-1080p"}
        self.assertEqual(classify(fmt_dict), "hls")

        class DummyIE:
            def _extract_m3u8_formats(self, *args, **kwargs):
                return [{"url": fmt_dict["url"], "format_id": "hls-1080p"}]

        headers = {"Referer": "https://example.com/", "User-Agent": "CustomUA"}
        built = build_formats(DummyIE(), fmt_dict, "vid1", headers, live=True)
        self.assertEqual(len(built), 1)
        self.assertEqual(built[0]["http_headers"], headers)
        self.assertTrue(built[0]["is_live"])

    def test_tiktok_sigi_state_extraction(self):
        from yt_dlp_plugins.extractor.tiktok_resolver import (
            _extract_from_universal_data,
            _extract_html_live_or_room_id,
        )

        stream_data = json.dumps({
            "data": {
                "origin": {
                    "main": {
                        "hls": "https://pull-hls.example.com/origin.m3u8",
                        "flv": "https://pull-flv.example.com/origin.flv",
                        "sdk_params": '{"vbitrate": 3000000, "resolution": "1080x1920"}',
                    }
                }
            }
        })
        sigi = {
            "LiveRoom": {
                "liveRoomUserInfo": {
                    "user": {"uniqueId": "examplecreator", "roomId": "7709929342315088661"},
                    "liveRoom": {
                        "title": "Live Show",
                        "status": 2,
                        "streamData": {"pull_data": {"stream_data": stream_data}},
                    },
                }
            }
        }
        res = _extract_from_universal_data(sigi, "examplecreator")
        self.assertIsNotNone(res)
        self.assertEqual(res.media_id, "7709929342315088661")
        self.assertEqual(res.formats[0].quality_id, "hls-origin")

        html = f'<html><script id="SIGI_STATE">{json.dumps(sigi)}</script></html>'
        res_html, rid = _extract_html_live_or_room_id(html, "examplecreator", "https://www.tiktok.com/@examplecreator/live")
        self.assertIsNotNone(res_html)
        self.assertEqual(rid, "7709929342315088661")

    def test_default_auth_mode_is_non_interactive(self):
        from yt_dlp.utils import ExtractorError
        from yt_dlp_plugins.extractor import smartstream_common as C, tiktok_resolver as tr, tiktok_smart

        ie = tiktok_smart.TikTokSmartLiveIE()
        auth_err = tr.TikTokAuthRequiredError("creator1", "1234567890", 4003110)
        with patch.object(tiktok_smart, "HAS_LOCAL_MODULE", True), \
             patch.object(C, "arg", side_effect=lambda _ie, _k, d="": d), \
             patch.object(tiktok_smart, "resolve_tiktok_live", side_effect=auth_err), \
             patch.object(tiktok_smart, "launch_tiktok_login_browser") as m_login, \
             patch("builtins.input") as m_input:
            with self.assertRaises(ExtractorError) as ctx:
                ie._resolve("creator1", "https://www.tiktok.com/@creator1/live", 10)
            self.assertIn("IS LIVE", str(ctx.exception))
            m_login.assert_not_called()
            m_input.assert_not_called()

    def test_bridge_missing_streamvortex_raises_clean_error(self):
        import importlib.util
        from yt_dlp_plugins.extractor import smartstream_common as C

        with patch.object(importlib.util, "find_spec", return_value=None):
            with self.assertRaises(C.BridgeError) as ctx:
                C.run_bridge(object(), "https://example.com/live", 5)
            self.assertIn("not installed", str(ctx.exception).lower())

    def test_interrupted_live_fixup_prunes_active_map(self):
        from yt_dlp_plugins.postprocessor.smartstream_fixup import (
            _ACTIVE_DOWNLOADS,
            _ACTIVE_LOCK,
            emergency_fixup,
        )

        with tempfile.TemporaryDirectory() as td:
            final_mp4 = Path(td) / "live_recording.mp4"
            part_file = Path(td) / "live_recording.mp4.part"
            part_file.write_bytes((bytes([0x47]) + bytes(187)) * 32)

            abs_final = str(final_mp4.resolve())
            with _ACTIVE_LOCK:
                _ACTIVE_DOWNLOADS[abs_final] = {"tmp": str(part_file.resolve())}

            emergency_fixup(reason="Unit Test")

            self.assertTrue(final_mp4.exists() or (Path(td) / "live_recording.ts").exists())
            self.assertFalse(part_file.exists())
            with _ACTIVE_LOCK:
                self.assertNotIn(abs_final, _ACTIVE_DOWNLOADS)

    def test_installer_prefers_local_sibling_plugins(self):
        import yt_dlp_smartstream_install as inst

        target = inst._resolve_plugins_target()
        src = inst._find_source_plugins_root(target)
        self.assertEqual(src.resolve(), Path(_LOCAL_PLUGINS_DIR).resolve())

    def test_universal_ie_forwards_context_flags_and_all_streams(self):
        from yt_dlp_plugins.extractor import smartstream_common as C, smartstream_sniffer as ss, universal_smart as us

        ie = us.UniversalSmartIE()
        fake_sniff = ss.SniffedStream(
            url="https://cdn.example.com/master.m3u8",
            stream_type="hls",
            page_title="Demo",
            headers={"Referer": "https://example.com/"},
            all_streams=[
                {"url": "https://cdn.example.com/master.m3u8", "type": "hls"},
                {"url": "https://cdn.example.com/backup.flv", "type": "flv"},
            ],
        )
        with patch.object(C, "_context", return_value={"user_agent": "TestUA", "proxy": "http://127.0.0.1:8080"}), \
             patch.object(C, "flag", side_effect=lambda _ie, key, default=True: key == "no_sandbox"), \
             patch.object(us, "smart_sniff", return_value=fake_sniff) as m_sniff:
            res = ie._sniff("https://example.com/live/demo", timeout=12)

        m_sniff.assert_called_once_with(
            "https://example.com/live/demo",
            timeout=12,
            user_agent="TestUA",
            proxy="http://127.0.0.1:8080",
            no_sandbox=True,
            ignore_https_errors=False,
        )
        self.assertEqual([s["url"] for s in res["streams"]], [
            "https://cdn.example.com/master.m3u8",
            "https://cdn.example.com/backup.flv",
        ])
        self.assertEqual(res["streams"][0]["id"], "main")
        self.assertEqual(res["streams"][1]["protocol"], "flv")

    def test_update_check_and_upgrade(self):
        import yt_dlp_smartstream_install as inst

        with patch.object(inst, "installed_version", return_value="1.0.0"), \
             patch.object(inst, "latest_version", return_value="1.1.0"), \
             patch.object(inst.subprocess, "call", return_value=0) as m_call:
            self.assertEqual(inst.update(check_only=True), 10)
            m_call.assert_not_called()

        with patch.object(inst, "installed_version", return_value="1.0.0"), \
             patch.object(inst, "latest_version", return_value="1.1.0"), \
             patch.object(inst, "_resolve_plugins_target", return_value=Path("/nonexistent/x/yt_dlp_plugins")), \
             patch.object(inst.subprocess, "call", return_value=0) as m_call:
            self.assertEqual(inst.update(), 0)
            cmd = m_call.call_args_list[0][0][0]
            self.assertEqual(cmd[1:5], ["-m", "pip", "install", "--upgrade"])
            self.assertEqual(m_call.call_count, 1)

    def test_update_up_to_date_and_network_error(self):
        import yt_dlp_smartstream_install as inst

        with patch.object(inst, "installed_version", return_value="1.1.0"), \
             patch.object(inst, "latest_version", return_value="1.1.0"), \
             patch.object(inst.subprocess, "call") as m_call:
            self.assertEqual(inst.update(), 0)
            m_call.assert_not_called()

        with patch.object(inst, "latest_version", side_effect=OSError("offline")):
            self.assertEqual(inst.update(), 1)

    def test_installer_uninstall_removes_target_root(self):
        import yt_dlp_smartstream_install as inst

        with tempfile.TemporaryDirectory() as td:
            fake_plugins = Path(td) / "plugins" / "smartstream" / "yt_dlp_plugins"
            fake_plugins.mkdir(parents=True)
            (fake_plugins / "dummy.py").write_text("# test\n", encoding="utf-8")
            with patch.object(inst, "_resolve_plugins_target", return_value=fake_plugins):
                removed = inst.uninstall()
            self.assertEqual(removed, fake_plugins.parent)
            self.assertFalse(fake_plugins.parent.exists())


if __name__ == "__main__":
    unittest.main()
