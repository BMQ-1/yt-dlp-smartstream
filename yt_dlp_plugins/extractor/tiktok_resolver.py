"""
Robust multi-tier TikTok Live & Video Resolver.
Bypasses Akamai/Slardar WAF challenges and extracts all multi-bitrate HLS, FLV, and MP4 streams
across Webcast APIs, curl_cffi TLS impersonation, TikTokLive client, HTML state extraction
(SIGI_STATE & __UNIVERSAL_DATA_FOR_REHYDRATION__), and Playwright browser XHR interception.
"""

import json
import logging
import os
import re
import time
import urllib.request
import urllib.parse
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

try:
    from .smartstream_sniffer import DEFAULT_USER_AGENT
except Exception:
    DEFAULT_USER_AGENT = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    )

M3U8_OR_FLV_REGEX = re.compile(
    r'(https?://[^\s"\'<>\\]+\.(?:m3u8|flv)(?:[^\s"\'<>\\]*))',
    re.IGNORECASE
)
_ROOM_ID_REGEX = re.compile(r'"roomId"\s*:\s*"?(\d{8,})"?')
_QUALITY_ORDER = {
    "origin": 0, "origion": 0, "uhd": 1, "uhd_60": 1, "full_hd1": 2,
    "hd1": 3, "hd": 3, "sd2": 4, "sd": 4, "sd1": 5, "ld": 5, "ao": 6,
}

TIKTOK_COOKIES_FILE = Path.home() / ".yt-dlp-smartstream" / "tiktok_cookies.json"
TIKTOK_BROWSER_PROFILE = Path.home() / ".yt-dlp-smartstream" / "tiktok_browser_profile"
AUTH_GATED_STATUS_CODES = {4003110, 4003157, 20003}


class TikTokAuthRequiredError(Exception):
    """Raised when TikTok confirms a creator is live but gates stream URLs behind login/18+."""

    def __init__(
        self,
        uploader: str,
        room_id: str = "",
        status_code: Optional[int] = None,
        message: str = "",
        reason: str = "",
    ):
        self.uploader = uploader
        self.room_id = room_id or ""
        self.status_code = status_code
        self.reason = reason or ""
        rid_part = f" (room {self.room_id})" if self.room_id else ""
        detail_parts = []
        if self.status_code:
            detail_parts.append(f"status {self.status_code}")
        if self.reason:
            detail_parts.append(self.reason)
        code_part = f" [{', '.join(detail_parts)}]" if detail_parts else ""
        default_msg = (
            f"@{uploader} IS LIVE{rid_part}, but TikTok restricts stream access to logged-in accounts{code_part}. "
            'Retry with --extractor-args "smartstream:auth=interactive" once to sign in, or pass --cookies / --cookies-from-browser.'
        )
        self.message = message or default_msg
        super().__init__(self.message)


@dataclass
class StreamQuality:
    quality_id: str
    url: str
    protocol: str  # 'm3u8_native', 'https', or 'http'
    ext: str       # 'mp4' or 'flv'
    width: Optional[int] = None
    height: Optional[int] = None
    vcodec: Optional[str] = None
    tbr: Optional[int] = None
    format_note: Optional[str] = None


@dataclass
class TikTokMediaResult:
    media_id: str
    uploader: str
    title: str
    is_live: bool
    formats: List[StreamQuality] = field(default_factory=list)
    http_headers: Dict[str, str] = field(default_factory=dict)
    thumbnail: Optional[str] = None
    duration: Optional[float] = None
    raw_data: Dict[str, Any] = field(default_factory=dict)
    direct_url: Optional[str] = None

    def __post_init__(self):
        if not self.direct_url and self.formats:
            self.direct_url = self.formats[0].url


# Backwards compatibility alias
TikTokLiveResult = TikTokMediaResult


def _clean_stream_url(u: str) -> str:
    """Unescapes JSON/HTML escaped slashes and unicode sequences in stream URLs."""
    if not u:
        return ""
    cleaned = u.replace("\\u002F", "/").replace("\\u0026", "&").replace("\\/", "/").strip()
    return cleaned


def parse_netscape_cookies_file(path: Path) -> Dict[str, str]:
    """Extracts TikTok cookies from a Netscape/Mozilla format cookies.txt file."""
    out: Dict[str, str] = {}
    try:
        p = Path(path)
        if not p.exists() or not p.is_file():
            return out
        for raw_line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) >= 7:
                domain, _, _, _, _, name, value = parts[:7]
                if "tiktok.com" in domain.lower() and name and value:
                    out[name] = value
    except Exception:
        pass
    return out


def load_saved_tiktok_cookies(path: Optional[Path] = None) -> Dict[str, str]:
    """Loads saved TikTok cookies from ~/.streamvortex/tiktok_cookies.json."""
    target = Path(path) if path else TIKTOK_COOKIES_FILE
    try:
        if not target.exists():
            return {}
        data = json.loads(target.read_text(encoding="utf-8", errors="ignore"))
        if isinstance(data, dict):
            cookies = data.get("cookies", data)
            if isinstance(cookies, dict):
                return {str(k): str(v) for k, v in cookies.items() if k and isinstance(v, (str, int, float)) and str(v)}
    except Exception:
        pass
    return {}


def save_tiktok_cookies(cookies: Dict[str, str], path: Optional[Path] = None) -> Path:
    """Persists TikTok cookies dict to ~/.streamvortex/tiktok_cookies.json."""
    target = Path(path) if path else TIKTOK_COOKIES_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    clean = {str(k): str(v) for k, v in (cookies or {}).items() if k and v}
    if clean.get("sessionid") and not clean.get("sessionid_ss"):
        clean["sessionid_ss"] = clean["sessionid"]
    elif clean.get("sessionid_ss") and not clean.get("sessionid"):
        clean["sessionid"] = clean["sessionid_ss"]
    payload = {
        "updated_at": int(time.time()),
        "has_sessionid": bool(clean.get("sessionid") or clean.get("sessionid_ss")),
        "cookies": clean,
    }
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return target


def clear_saved_tiktok_cookies(path: Optional[Path] = None) -> bool:
    """Removes saved TikTok cookie vault file (keeps browser profile if separate)."""
    target = Path(path) if path else TIKTOK_COOKIES_FILE
    try:
        if target.exists():
            target.unlink()
            return True
    except Exception:
        pass
    return False


def get_tiktok_session_info() -> Dict[str, Any]:
    """Returns current TikTok session status for CLI & StreamVortex Studio UI."""
    cookies = load_saved_tiktok_cookies()
    has_sid = bool(cookies.get("sessionid") or cookies.get("sessionid_ss"))
    updated_at = None
    try:
        if TIKTOK_COOKIES_FILE.exists():
            raw = json.loads(TIKTOK_COOKIES_FILE.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(raw, dict):
                updated_at = raw.get("updated_at")
    except Exception:
        pass
    return {
        "authenticated": has_sid,
        "has_sessionid": has_sid,
        "cookie_count": len(cookies),
        "has_browser_profile": TIKTOK_BROWSER_PROFILE.exists(),
        "cookies_file": str(TIKTOK_COOKIES_FILE),
        "updated_at": updated_at,
    }


def launch_tiktok_login_browser(timeout: int = 180, mode: str = "qrcode") -> Dict[str, Any]:
    """
    Opens a visible Chromium persistent window on TikTok login (default QR scan view) so the user
    can sign in once (bypassing Windows 11 DPAPI Edge/Chrome encryption). Captures sessionid & all
    TikTok cookies into ~/.streamvortex/tiktok_cookies.json automatically as soon as login completes.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return {"ok": False, "error": "Playwright is not installed in this environment."}

    login_url = "https://www.tiktok.com/login/qrcode" if mode == "qrcode" else "https://www.tiktok.com/login"
    TIKTOK_BROWSER_PROFILE.mkdir(parents=True, exist_ok=True)
    captured: Dict[str, str] = {}
    try:
        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(
                user_data_dir=str(TIKTOK_BROWSER_PROFILE),
                headless=False,
                viewport={"width": 1100, "height": 800},
                args=["--disable-blink-features=AutomationControlled"],
            )
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            try:
                page.goto(login_url, wait_until="domcontentloaded", timeout=30000)
            except Exception:
                page.goto("https://www.tiktok.com/login", wait_until="domcontentloaded", timeout=30000)

            deadline = time.time() + max(15, int(timeout))
            logged_in = False
            while time.time() < deadline:
                if ctx.pages == []:
                    break
                try:
                    for c in ctx.cookies(["https://www.tiktok.com", "https://webcast.tiktok.com"]):
                        if c.get("name") and c.get("value") and "tiktok.com" in (c.get("domain") or ""):
                            captured[c["name"]] = c["value"]
                    if captured.get("sessionid") or captured.get("sessionid_ss"):
                        logged_in = True
                        # Wait briefly for TikTok post-login redirect cookies to settle
                        time.sleep(2.0)
                        for c in ctx.cookies(["https://www.tiktok.com", "https://webcast.tiktok.com"]):
                            if c.get("name") and c.get("value") and "tiktok.com" in (c.get("domain") or ""):
                                captured[c["name"]] = c["value"]
                        break
                except Exception:
                    break
                time.sleep(1.0)

            try:
                ctx.close()
            except Exception:
                pass
    except Exception as e:
        return {"ok": False, "error": str(e)}

    if captured.get("sessionid") or captured.get("sessionid_ss"):
        save_tiktok_cookies(captured)
        return {
            "ok": True,
            "authenticated": True,
            "cookie_count": len(captured),
            "cookies_file": str(TIKTOK_COOKIES_FILE),
        }
    return {"ok": False, "authenticated": False, "error": "Login window closed before TikTok sessionid cookie was captured."}


def _load_runtime_context(context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Merges runtime HTTP context (cookies, proxy, user_agent) from lowest to highest priority:
    1. Saved TikTok cookie vault (~/.yt-dlp-smartstream/tiktok_cookies.json)
    2. User cookies.txt (~/.yt-dlp-smartstream/cookies.txt or yt-dlp.conf --cookies)
    3. Optional StreamVortex Studio config (cookies_from_browser / proxy)
    4. SMARTSTREAM_CONTEXT env var (passed by yt-dlp bridge)
    5. Explicit `context` dict
    """
    ctx: Dict[str, Any] = {"cookies": {}, "user_agent": DEFAULT_USER_AGENT, "proxy": ""}

    # 1. Saved TikTok cookie vault
    saved_tk = load_saved_tiktok_cookies()
    if saved_tk:
        ctx["cookies"].update(saved_tk)

    # 2. Local Netscape cookies.txt (~/.yt-dlp-smartstream/cookies.txt, yt-dlp roaming cookies.txt, or CWD)
    cookie_candidates = [
        Path.home() / ".yt-dlp-smartstream" / "cookies.txt",
        Path.cwd() / "cookies.txt",
        Path.cwd() / "tiktok_cookies.txt",
    ]
    appdata = os.environ.get("APPDATA")
    if appdata:
        cookie_candidates.append(Path(appdata) / "yt-dlp" / "cookies.txt")
    else:
        cookie_candidates.append(Path.home() / ".config" / "yt-dlp" / "cookies.txt")
    for cpath in cookie_candidates:
        if cpath.exists() and cpath.is_file():
            ctx["cookies"].update(parse_netscape_cookies_file(cpath))

    # 3. Optional StreamVortex config & yt-dlp.conf fallback for proxy / cookies / browser cookies
    try:
        try:
            from .config import get_config, find_ytdlp_conf
        except Exception:
            try:
                from ytdlp_smartstream.config import get_config, find_ytdlp_conf
            except Exception:
                get_config = None
                find_ytdlp_conf = None
        if find_ytdlp_conf:
            conf_path = find_ytdlp_conf()
            if conf_path and Path(conf_path).exists():
                for line in Path(conf_path).read_text(encoding="utf-8", errors="ignore").splitlines():
                    stripped = line.strip()
                    if stripped.startswith("--cookies ") and not stripped.startswith("--cookies-from-browser"):
                        cfile = stripped[len("--cookies "):].strip().strip('"').strip("'")
                        if cfile:
                            ctx["cookies"].update(parse_netscape_cookies_file(Path(cfile)))
        if get_config:
            cfg = get_config()
            if cfg.get("proxy"):
                ctx["proxy"] = str(cfg["proxy"]).strip()
            browser_name = (cfg.get("cookies_from_browser") or "").strip().lower()
            if not ctx["cookies"].get("sessionid") and browser_name and browser_name != "none":
                try:
                    from yt_dlp.cookies import extract_cookies_from_browser
                    jar = extract_cookies_from_browser(browser_name)
                    for c in jar:
                        if "tiktok.com" in (c.domain or ""):
                            ctx["cookies"][c.name] = c.value
                except Exception:
                    pass
    except Exception:
        pass

    # 4. SMARTSTREAM_CONTEXT env var
    raw_env = os.environ.get("SMARTSTREAM_CONTEXT", "").strip()
    if raw_env:
        try:
            env_ctx = json.loads(raw_env)
            if isinstance(env_ctx, dict):
                if isinstance(env_ctx.get("cookies"), dict):
                    ctx["cookies"].update(env_ctx["cookies"])
                if env_ctx.get("sessionid"):
                    ctx["cookies"]["sessionid"] = str(env_ctx["sessionid"]).strip()
                if env_ctx.get("user_agent"):
                    ctx["user_agent"] = env_ctx["user_agent"]
                if env_ctx.get("proxy"):
                    ctx["proxy"] = env_ctx["proxy"]
        except Exception:
            pass

    # 5. Explicit `context` dict
    if isinstance(context, dict):
        if isinstance(context.get("cookies"), dict):
            ctx["cookies"].update(context["cookies"])
        if context.get("sessionid"):
            ctx["cookies"]["sessionid"] = str(context["sessionid"]).strip()
        if context.get("user_agent"):
            ctx["user_agent"] = context["user_agent"]
        if context.get("proxy"):
            ctx["proxy"] = context["proxy"]

    if ctx["cookies"].get("sessionid") and not ctx["cookies"].get("sessionid_ss"):
        ctx["cookies"]["sessionid_ss"] = ctx["cookies"]["sessionid"]
    elif ctx["cookies"].get("sessionid_ss") and not ctx["cookies"].get("sessionid"):
        ctx["cookies"]["sessionid"] = ctx["cookies"]["sessionid_ss"]

    return ctx


def _http_get_response(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    cookies: Optional[Dict[str, str]] = None,
    proxy: Optional[str] = None,
    timeout: int = 8,
) -> Tuple[int, Optional[str], Dict[str, str]]:
    """
    Fetches a URL using curl_cffi Chrome TLS impersonation when available,
    falling back seamlessly to urllib. Returns (status_code, body_text, response_cookies).
    Returns HTTP 4xx bodies as well so auth/age-gate status_code JSON can be inspected.
    """
    if _ORIG_HTTP_GET_TEXT is not None and _http_get_text is not _ORIG_HTTP_GET_TEXT:
        text, resp_cookies = _http_get_text(
            url, headers=headers, cookies=cookies, proxy=proxy, timeout=timeout
        )
        return (200 if text else 404), text, resp_cookies

    req_headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept-Language": "en-US,en;q=0.9",
    }
    if headers:
        req_headers.update(headers)

    cookie_str = "; ".join(f"{k}={v}" for k, v in (cookies or {}).items() if v)
    if cookie_str and "Cookie" not in req_headers:
        req_headers["Cookie"] = cookie_str

    # 1. Preferred: curl_cffi with Chrome TLS fingerprint (bypasses Akamai/Slardar JA3 checks)
    try:
        from curl_cffi import requests as cf_requests
        proxies = {"http": proxy, "https": proxy} if proxy else None
        resp = cf_requests.get(
            url,
            headers=req_headers,
            cookies=cookies or None,
            proxies=proxies,
            impersonate="chrome",
            timeout=timeout,
            allow_redirects=True,
        )
        resp_cookies = dict(resp.cookies.items()) if hasattr(resp, "cookies") else {}
        return int(resp.status_code), (resp.text or None), resp_cookies
    except ImportError:
        pass
    except Exception as exc:
        logger.debug("curl_cffi request failed for %s: %s", url, exc)

    # 2. Fallback: standard library urllib
    try:
        req = urllib.request.Request(url, headers=req_headers)
        if proxy:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
            ctx_open = opener.open(req, timeout=timeout)
        else:
            ctx_open = urllib.request.urlopen(req, timeout=timeout)
        with ctx_open as resp:
            return int(getattr(resp, "status", 200)), resp.read().decode("utf-8", errors="ignore"), {}
    except urllib.error.HTTPError as he:
        try:
            body = he.read().decode("utf-8", errors="ignore")
        except Exception:
            body = None
        return int(getattr(he, "code", 0)), body, {}
    except Exception:
        return 0, None, {}


def _http_get_text(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    cookies: Optional[Dict[str, str]] = None,
    proxy: Optional[str] = None,
    timeout: int = 8,
) -> Tuple[Optional[str], Dict[str, str]]:
    """
    Backwards-compatible wrapper over _http_get_response returning (body_text, response_cookies)
    only for <400 responses.
    """
    status, text, resp_cookies = _http_get_response(
        url, headers=headers, cookies=cookies, proxy=proxy, timeout=timeout
    )
    if 200 <= status < 400 and text:
        return text, resp_cookies
    return None, resp_cookies


_ORIG_HTTP_GET_TEXT = _http_get_text


def _rank_formats(formats: List[StreamQuality]) -> List[StreamQuality]:
    """Deduplicates stream URLs and sorts HLS-origin first, then higher resolution/bitrate."""
    deduped: List[StreamQuality] = []
    seen = set()
    for f in formats:
        u = _clean_stream_url(f.url)
        if not u or u in seen:
            continue
        seen.add(u)
        f.url = u
        deduped.append(f)

    def _sort_key(f: StreamQuality):
        is_hls = 0 if f.protocol == "m3u8_native" else 1
        qid = (f.quality_id or "").lower()
        q_slug = qid.split("-", 1)[-1] if "-" in qid else qid
        q_rank = _QUALITY_ORDER.get(q_slug, 4)
        res_rank = -(f.height or 0)
        tbr_rank = -(f.tbr or 0)
        return (is_hls, q_rank, res_rank, tbr_rank)

    deduped.sort(key=_sort_key)
    return deduped


def _parse_stream_data_json(stream_data_str: str) -> List[StreamQuality]:
    """
    Parses TikTok's live_core_sdk_data.pull_data.stream_data JSON string
    and returns a structured list of formats for each quality.
    """
    formats: List[StreamQuality] = []
    try:
        data = json.loads(stream_data_str)
        quality_map = data.get("data", {})
        if not isinstance(quality_map, dict):
            return formats

        for q_id, q_data in quality_map.items():
            if not isinstance(q_data, dict):
                continue
            main = q_data.get("main", {})
            if not isinstance(main, dict):
                continue
            sdk_params_raw = main.get("sdk_params", "{}")
            sdk_params = {}
            if isinstance(sdk_params_raw, str):
                try:
                    sdk_params = json.loads(sdk_params_raw)
                except Exception:
                    pass
            elif isinstance(sdk_params_raw, dict):
                sdk_params = sdk_params_raw

            vcodec = sdk_params.get("vcodec") or sdk_params.get("VCodec")
            vbitrate = sdk_params.get("vbitrate")
            tbr = int(vbitrate / 1000) if isinstance(vbitrate, (int, float)) and vbitrate > 0 else None
            res_str = str(sdk_params.get("resolution", ""))
            width, height = None, None
            if "x" in res_str:
                parts = res_str.split("x", 1)
                try:
                    width, height = int(parts[0]), int(parts[1])
                except Exception:
                    pass

            hls_url = _clean_stream_url(main.get("hls") or "")
            if hls_url:
                formats.append(StreamQuality(
                    quality_id=f"hls-{q_id}",
                    url=hls_url,
                    protocol="m3u8_native",
                    ext="mp4",
                    width=width,
                    height=height,
                    vcodec=vcodec,
                    tbr=tbr,
                    format_note=f"HLS {q_id}"
                ))

            flv_url = _clean_stream_url(main.get("flv") or "")
            if flv_url:
                formats.append(StreamQuality(
                    quality_id=f"flv-{q_id}",
                    url=flv_url,
                    protocol="https",
                    ext="flv",
                    width=width,
                    height=height,
                    vcodec=vcodec,
                    tbr=tbr,
                    format_note=f"FLV {q_id}"
                ))
    except Exception:
        pass

    return formats


def _extract_formats_from_stream_obj(stream_url_obj: Dict[str, Any]) -> List[StreamQuality]:
    """Uniformly extracts HLS + FLV variants from a TikTok stream_url / streamUrl / streamData dict."""
    if not isinstance(stream_url_obj, dict):
        return []
    formats: List[StreamQuality] = []

    pull_data = (
        stream_url_obj.get("live_core_sdk_data", {}).get("pull_data", {})
        or stream_url_obj.get("pull_data", {})
    )
    stream_data_str = pull_data.get("stream_data") if isinstance(pull_data, dict) else None
    if isinstance(stream_data_str, str) and stream_data_str:
        formats.extend(_parse_stream_data_json(stream_data_str))

    hls_main = _clean_stream_url(stream_url_obj.get("hls_pull_url") or "")
    if hls_main:
        formats.append(StreamQuality(
            quality_id="hls-origin",
            url=hls_main,
            protocol="m3u8_native",
            ext="mp4",
            format_note="HLS Master"
        ))

    rtmp_main = _clean_stream_url(stream_url_obj.get("rtmp_pull_url") or "")
    if rtmp_main:
        formats.append(StreamQuality(
            quality_id="flv-origin",
            url=rtmp_main,
            protocol="https",
            ext="flv",
            format_note="FLV Origin"
        ))

    flv_pull = stream_url_obj.get("flv_pull_url", {})
    if isinstance(flv_pull, dict):
        for q, u in flv_pull.items():
            clean_u = _clean_stream_url(u or "")
            if clean_u:
                formats.append(StreamQuality(
                    quality_id=f"flv-{str(q).lower()}",
                    url=clean_u,
                    protocol="https",
                    ext="flv",
                    format_note=f"FLV {q}"
                ))

    return _rank_formats(formats)


def _find_stream_data_recursively(obj: Any) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    """Recursively searches any dictionary/list for TikTok stream data or pull URLs."""
    if isinstance(obj, dict):
        if "live_core_sdk_data" in obj and isinstance(obj["live_core_sdk_data"], dict):
            s_str = obj["live_core_sdk_data"].get("pull_data", {}).get("stream_data")
            if s_str:
                return s_str, obj
        if "stream_data" in obj and isinstance(obj["stream_data"], str):
            return obj["stream_data"], obj
        for k in ("streamUrl", "stream_url", "streamData", "stream_data"):
            if k in obj and isinstance(obj[k], dict):
                inner = obj[k]
                s_str = (
                    inner.get("live_core_sdk_data", {}).get("pull_data", {}).get("stream_data")
                    or inner.get("pull_data", {}).get("stream_data")
                )
                if s_str:
                    return s_str, inner
                if inner.get("hls_pull_url") or inner.get("flv_pull_url") or inner.get("rtmp_pull_url"):
                    return None, inner

        for v in obj.values():
            s_str, parent = _find_stream_data_recursively(v)
            if s_str or parent:
                return s_str, parent
    elif isinstance(obj, list):
        for item in obj:
            s_str, parent = _find_stream_data_recursively(item)
            if s_str or parent:
                return s_str, parent
    return None, None


def _find_room_id_in_dict(obj: Any) -> Optional[str]:
    """Recursively looks for a live roomId / room_id in parsed JSON state."""
    if isinstance(obj, dict):
        for k in ("roomId", "room_id"):
            val = obj.get(k)
            if val and str(val).isdigit() and len(str(val)) >= 8:
                return str(val)
        for v in obj.values():
            rid = _find_room_id_in_dict(v)
            if rid:
                return rid
    elif isinstance(obj, list):
        for item in obj:
            rid = _find_room_id_in_dict(item)
            if rid:
                return rid
    return None


def _extract_from_universal_data(data: Dict[str, Any], uploader: str) -> Optional[TikTokMediaResult]:
    """
    Extracts live stream formats from parsed __UNIVERSAL_DATA_FOR_REHYDRATION__ or SIGI_STATE.
    Searches SIGI LiveRoom, webapp.live-detail, webapp.user-detail, webapp.room-detail, and recursive tree.
    """
    scope = data.get("__DEFAULT_SCOPE__", {}) if isinstance(data.get("__DEFAULT_SCOPE__"), dict) else {}

    # Check SIGI_STATE LiveRoom first (primary modern structure on /@user/live)
    sigi_lr_user = data.get("LiveRoom", {}).get("liveRoomUserInfo", {}) if isinstance(data.get("LiveRoom"), dict) else {}
    live_room = sigi_lr_user.get("liveRoom") or {}
    user_obj = sigi_lr_user.get("user") or {}

    if not live_room:
        live_detail = scope.get("webapp.live-detail", {})
        live_room = live_detail.get("liveRoom") or live_detail.get("liveInfo") or {}

    if not live_room:
        user_detail = scope.get("webapp.user-detail", {})
        live_room = user_detail.get("liveInfo") or user_detail.get("liveRoom") or {}
        user_obj = user_obj or user_detail.get("userInfo", {}).get("user", {})

    if not live_room:
        room_detail = scope.get("webapp.room-detail", {})
        live_room = room_detail.get("liveRoom") or room_detail.get("roomInfo") or {}

    # status == 4 means explicitly ended/offline
    if live_room.get("status") == 4 and not live_room.get("streamData") and not live_room.get("streamUrl"):
        return None

    title = live_room.get("title") or f"TikTok Live by {uploader}"
    room_id = str(live_room.get("roomId") or live_room.get("id") or user_obj.get("roomId") or "")
    thumb = live_room.get("coverUrl") or live_room.get("squareCoverImg")
    resolved_uploader = user_obj.get("uniqueId") or uploader

    formats: List[StreamQuality] = []
    for key in ("streamData", "streamUrl", "stream_url", "stream_data"):
        candidate = live_room.get(key)
        if isinstance(candidate, dict):
            formats.extend(_extract_formats_from_stream_obj(candidate))

    if not formats:
        s_str, parent_obj = _find_stream_data_recursively(data)
        if s_str:
            formats.extend(_parse_stream_data_json(s_str))
        if parent_obj and isinstance(parent_obj, dict):
            formats.extend(_extract_formats_from_stream_obj(parent_obj))

    formats = _rank_formats(formats)
    if formats:
        return TikTokMediaResult(
            media_id=room_id or resolved_uploader,
            uploader=resolved_uploader,
            title=title,
            is_live=True,
            formats=formats,
            thumbnail=thumb,
            http_headers={
                "User-Agent": DEFAULT_USER_AGENT,
                "Referer": f"https://www.tiktok.com/@{resolved_uploader}/live"
            }
        )
    return None


def _result_from_room_dict(room_data: Dict[str, Any], uploader: str = "") -> Optional[TikTokMediaResult]:
    """Builds TikTokMediaResult from a webcast room/info or room/info_by_user payload dict."""
    if not isinstance(room_data, dict) or not room_data:
        return None
    if room_data.get("status") == 4:
        return None

    stream_url = room_data.get("stream_url") or room_data.get("streamUrl") or room_data.get("streamData") or {}
    formats = _extract_formats_from_stream_obj(stream_url)
    if not formats:
        return None

    owner = room_data.get("owner") or room_data.get("ownerInfo") or {}
    resolved_uploader = owner.get("uniqueId") or owner.get("display_id") or uploader or "creator"
    room_id = str(room_data.get("id_str") or room_data.get("id") or room_data.get("roomId") or resolved_uploader)
    title = room_data.get("title") or f"TikTok Live by {resolved_uploader}"
    cover = room_data.get("cover", {})
    thumb = (cover.get("url_list") or [None])[0] if isinstance(cover, dict) else room_data.get("coverUrl")

    return TikTokMediaResult(
        media_id=room_id,
        uploader=resolved_uploader,
        title=title,
        is_live=True,
        formats=formats,
        thumbnail=thumb,
        http_headers={
            "User-Agent": DEFAULT_USER_AGENT,
            "Referer": f"https://www.tiktok.com/@{resolved_uploader}/live"
        }
    )


def _extract_auth_gate_info(payload: Any, http_status: int = 200) -> Tuple[Optional[int], str]:
    """Detects TikTok login / 18+ / T&S restriction codes and returns (code, reason_label)."""
    if isinstance(payload, dict):
        sc = payload.get("status_code") or payload.get("statusCode")
        try:
            sc_int = int(sc) if sc is not None else 0
        except (TypeError, ValueError):
            sc_int = 0
        extra = payload.get("extra") if isinstance(payload.get("extra"), dict) else {}
        punish = extra.get("punish_info") if isinstance(extra.get("punish_info"), dict) else {}
        reason = str(punish.get("punish_perception_code") or "").strip()
        if sc_int in AUTH_GATED_STATUS_CODES:
            return sc_int, reason
        data_obj = payload.get("data")
        msg = ""
        if isinstance(data_obj, dict):
            msg = str(data_obj.get("message") or data_obj.get("prompts") or "")
        if not msg:
            msg = str(payload.get("message") or "")
        low = msg.lower()
        if any(tok in low for tok in ("login", "age", "restricted", "sign in")):
            return (sc_int or http_status or 4003110), (reason or msg.strip())
    if http_status == 403:
        return 403, ""
    return None, ""


def _extract_auth_gate_code(payload: Any, http_status: int = 200) -> Optional[int]:
    """Backwards-compatible wrapper returning only the restriction status code."""
    code, _ = _extract_auth_gate_info(payload, http_status)
    return code


def check_room_alive(room_id: str, context: Optional[Dict[str, Any]] = None) -> Optional[bool]:
    """Queries TikTok's lightweight check_alive endpoint. Returns True/False, or None if indeterminate."""
    if not room_id or not str(room_id).isdigit():
        return None
    ctx = _load_runtime_context(context)
    ep = f"https://webcast.tiktok.com/webcast/room/check_alive/?aid=1988&app_language=en-US&app_name=tiktok_web&device_platform=web&room_ids={room_id}"
    headers = {
        "User-Agent": ctx["user_agent"],
        "Referer": f"https://www.tiktok.com/",
        "Accept": "application/json",
    }
    status, text, _ = _http_get_response(ep, headers=headers, cookies=ctx["cookies"], proxy=ctx["proxy"], timeout=5)
    if status < 400 and text:
        try:
            payload = json.loads(text)
            rows = payload.get("data") or []
            if isinstance(rows, list):
                for row in rows:
                    if isinstance(row, dict) and str(row.get("room_id") or "") == str(room_id):
                        if "alive" in row:
                            return bool(row["alive"])
        except Exception:
            pass
    return None


def resolve_tiktok_live_by_room_id(
    room_id: str,
    uploader: str = "",
    context: Optional[Dict[str, Any]] = None,
    raise_on_auth: bool = False,
) -> Optional[TikTokMediaResult]:
    """Queries Webcast room/info directly by numeric room_id."""
    if not room_id or not str(room_id).isdigit():
        return None
    ctx = _load_runtime_context(context)
    referer = f"https://www.tiktok.com/@{uploader}/live" if uploader else f"https://m.tiktok.com/share/live/{room_id}"
    headers = {
        "User-Agent": ctx["user_agent"],
        "Referer": referer,
        "Accept": "application/json",
    }

    endpoints = [
        f"https://webcast.tiktok.com/webcast/room/info/?aid=1988&app_language=en-US&app_name=tiktok_web&channel=tiktok_web&device_platform=web&room_id={room_id}",
        f"https://webcast.us.tiktok.com/webcast/room/info/?aid=1988&room_id={room_id}",
    ]
    auth_code: Optional[int] = None
    auth_reason = ""
    explicitly_offline = False
    for ep in endpoints:
        http_status, text, _ = _http_get_response(ep, headers=headers, cookies=ctx["cookies"], proxy=ctx["proxy"], timeout=6)
        if not text:
            if http_status == 403 and auth_code is None:
                auth_code = 403
            continue
        try:
            payload = json.loads(text)
            room_obj = payload.get("data") or {}
            if isinstance(room_obj, dict) and room_obj.get("status") == 4:
                explicitly_offline = True
            res = _result_from_room_dict(room_obj, uploader=uploader)
            if res:
                return res
            gc, gr = _extract_auth_gate_info(payload, http_status)
            if gc is not None and auth_code is None:
                auth_code = gc
            if gr and not auth_reason:
                auth_reason = gr
        except Exception:
            continue

    if raise_on_auth and auth_code is not None and not explicitly_offline:
        if check_room_alive(str(room_id), ctx) is True:
            raise TikTokAuthRequiredError(uploader or str(room_id), str(room_id), auth_code, reason=auth_reason)
    return None


def _extract_html_live_or_room_id(html: str, uploader: str, page_url: str) -> Tuple[Optional[TikTokMediaResult], Optional[str]]:
    """Parses SIGI_STATE, __UNIVERSAL_DATA_FOR_REHYDRATION__, raw stream URLs, or roomId from HTML."""
    if not html:
        return None, None

    discovered_room_id: Optional[str] = None
    for pat in (
        r'<script[^>]+id=["\']SIGI_STATE["\'][^>]*>(.*?)</script>',
        r'<script[^>]+id=["\']__UNIVERSAL_DATA_FOR_REHYDRATION__["\'][^>]*>(.*?)</script>',
    ):
        m = re.search(pat, html, re.DOTALL | re.IGNORECASE)
        if m:
            try:
                parsed = json.loads(m.group(1))
                res = _extract_from_universal_data(parsed, uploader)
                if res and res.formats:
                    return res, res.media_id
                if not discovered_room_id:
                    discovered_room_id = _find_room_id_in_dict(parsed)
            except Exception:
                pass

    # Raw CDN stream scan in HTML
    raw_streams = M3U8_OR_FLV_REGEX.findall(html)
    valid_streams = []
    for raw_u in raw_streams:
        clean_u = _clean_stream_url(raw_u)
        low = clean_u.lower()
        if any(k in low for k in ("pull", "tiktok", "byteoversea", "ttlive")) and "apple.com" not in low:
            valid_streams.append(clean_u)

    if valid_streams:
        formats = []
        for idx, u in enumerate(dict.fromkeys(valid_streams)):
            is_m3u8 = ".m3u8" in u.lower()
            formats.append(StreamQuality(
                quality_id=f"hls-raw-{idx+1}" if is_m3u8 else f"flv-raw-{idx+1}",
                url=u,
                protocol="m3u8_native" if is_m3u8 else "https",
                ext="mp4" if is_m3u8 else "flv",
                format_note="Extracted from Live Page HTML"
            ))
        return TikTokMediaResult(
            media_id=discovered_room_id or uploader,
            uploader=uploader,
            title=f"TikTok Live by {uploader}",
            is_live=True,
            formats=_rank_formats(formats),
            http_headers={"User-Agent": DEFAULT_USER_AGENT, "Referer": page_url}
        ), discovered_room_id

    if not discovered_room_id:
        m_rid = _ROOM_ID_REGEX.search(html)
        if m_rid:
            discovered_room_id = m_rid.group(1)

    return None, discovered_room_id


def resolve_tiktok_live_fast(
    uploader: str,
    context: Optional[Dict[str, Any]] = None,
    raise_on_auth: bool = False,
) -> Optional[TikTokMediaResult]:
    """
    Fast multi-endpoint TikTok Live resolution (under 2-4s):
    1. Direct room_id lookup if uploader is numeric
    2. webcast.tiktok.com/webcast/room/info_by_user/?unique_id=...
    3. www.tiktok.com/api-live/user/room/?uniqueId=... (parses both streamData & streamUrl + roomId)
    4. TikTokLive client (if installed)
    5. TLS-impersonated HTML scrape on /@{uploader}/live and /@{uploader} profile -> room_id lookup
    """
    clean_target = uploader.strip().lstrip("@")
    ctx = _load_runtime_context(context)
    referer = f"https://www.tiktok.com/@{clean_target}/live"
    api_headers = {
        "User-Agent": ctx["user_agent"],
        "Referer": referer,
        "Accept": "application/json",
    }
    discovered_room_ids: List[str] = []
    confirmed_live = False
    auth_gate_code: Optional[int] = None

    if clean_target.isdigit():
        res = resolve_tiktok_live_by_room_id(clean_target, context=ctx, raise_on_auth=raise_on_auth)
        if res:
            return res

    # Tier A: Webcast info_by_user (snake_case `unique_id` is required by TikTok Webcast)
    for host in ("https://webcast.tiktok.com", "https://webcast.us.tiktok.com"):
        ep = f"{host}/webcast/room/info_by_user/?aid=1988&app_language=en-US&app_name=tiktok_web&channel=tiktok_web&device_platform=web&unique_id={urllib.parse.quote(clean_target)}"
        http_status, text, _ = _http_get_response(ep, headers=api_headers, cookies=ctx["cookies"], proxy=ctx["proxy"], timeout=6)
        if not text:
            if http_status == 403 and auth_gate_code is None:
                auth_gate_code = 403
            continue
        try:
            data = json.loads(text)
            room_data = data.get("data", {})
            res = _result_from_room_dict(room_data, uploader=clean_target)
            if res:
                return res
            gc = _extract_auth_gate_code(data, http_status)
            if gc is not None and auth_gate_code is None:
                auth_gate_code = gc
            if isinstance(room_data, dict):
                rid = str(room_data.get("id_str") or room_data.get("id") or "")
                if rid.isdigit() and room_data.get("status") != 4:
                    discovered_room_ids.append(rid)
                    if room_data.get("status") == 2:
                        confirmed_live = True
        except Exception:
            pass

    # Tier B: www.tiktok.com/api-live/user/room (modern TikTok stores streamData, legacy used streamUrl)
    api_url = f"https://www.tiktok.com/api-live/user/room/?aid=1988&uniqueId={urllib.parse.quote(clean_target)}&sourceType=54"
    text, resp_cookies = _http_get_text(api_url, headers=api_headers, cookies=ctx["cookies"], proxy=ctx["proxy"], timeout=6)
    if resp_cookies:
        ctx["cookies"].update(resp_cookies)
    if text:
        try:
            data = json.loads(text)
            d_obj = data.get("data", {})
            if isinstance(d_obj, dict):
                live_room = d_obj.get("liveRoom") or {}
                user_obj = d_obj.get("user") or {}
                if live_room.get("status") != 4:
                    if live_room.get("status") == 2:
                        confirmed_live = True
                    formats: List[StreamQuality] = []
                    for key in ("streamData", "streamUrl", "stream_url"):
                        if isinstance(live_room.get(key), dict):
                            formats.extend(_extract_formats_from_stream_obj(live_room[key]))
                    rid = str(live_room.get("roomId") or user_obj.get("roomId") or "")
                    if formats:
                        return TikTokMediaResult(
                            media_id=rid or clean_target,
                            uploader=user_obj.get("uniqueId") or clean_target,
                            title=live_room.get("title") or f"TikTok Live by {clean_target}",
                            is_live=True,
                            formats=_rank_formats(formats),
                            thumbnail=live_room.get("coverUrl"),
                            http_headers={"User-Agent": ctx["user_agent"], "Referer": referer}
                        )
                    if rid.isdigit():
                        discovered_room_ids.append(rid)
        except Exception:
            pass

    # Tier C: TikTokLive library client (if installed)
    try:
        import asyncio
        from TikTokLive import TikTokLiveClient

        async def _fetch():
            client = TikTokLiveClient(unique_id=clean_target)
            if ctx["cookies"]:
                try:
                    for ck, cv in ctx["cookies"].items():
                        client.web.cookies.set(ck, cv)
                except Exception:
                    pass
            try:
                room_info = await client.web.fetch_room_info(unique_id=clean_target)
                if room_info and room_info.get("stream_url"):
                    return room_info
            except Exception as exc:
                if "agerestricted" in type(exc).__name__.lower() or "age" in str(exc).lower() or "sessionid" in str(exc).lower():
                    raise RuntimeError("AUTH_GATED:4003110")
            try:
                rid = await client.web.fetch_room_id_from_api(unique_id=clean_target)
                if rid:
                    if str(rid).isdigit():
                        discovered_room_ids.append(str(rid))
                    return await client.web.fetch_room_info(room_id=int(rid))
            except Exception as exc:
                if "agerestricted" in type(exc).__name__.lower() or "age" in str(exc).lower() or "sessionid" in str(exc).lower():
                    raise RuntimeError("AUTH_GATED:4003110")
            return None

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop and loop.is_running():
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor() as pool:
                room_info = pool.submit(asyncio.run, _fetch()).result(timeout=7)
        else:
            room_info = asyncio.run(_fetch())

        if room_info:
            res = _result_from_room_dict(room_info, uploader=clean_target)
            if res:
                return res
    except ImportError:
        pass
    except Exception as e:
        if "AUTH_GATED:" in str(e) and auth_gate_code is None:
            auth_gate_code = 4003110

    # Tier D: TLS-impersonated HTML scrape (/live page, then /@user profile page)
    html_headers = {
        "User-Agent": ctx["user_agent"],
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    for page_url in (
        f"https://www.tiktok.com/@{clean_target}/live",
        f"https://www.tiktok.com/@{clean_target}",
        f"https://m.tiktok.com/@{clean_target}/live",
    ):
        html, pg_cookies = _http_get_text(page_url, headers=html_headers, cookies=ctx["cookies"], proxy=ctx["proxy"], timeout=7)
        if pg_cookies:
            ctx["cookies"].update(pg_cookies)
        if not html:
            continue
        res, rid = _extract_html_live_or_room_id(html, clean_target, page_url)
        if res and res.formats:
            return res
        if rid and rid.isdigit():
            discovered_room_ids.append(rid)

    # Tier E: Resolve any room_id harvested from API / HTML via webcast/room/info
    unique_rids = list(dict.fromkeys(discovered_room_ids))
    for rid in unique_rids:
        try:
            res = resolve_tiktok_live_by_room_id(rid, uploader=clean_target, context=ctx, raise_on_auth=raise_on_auth)
            if res:
                return res
        except TikTokAuthRequiredError:
            if raise_on_auth:
                raise

    if raise_on_auth and unique_rids:
        primary_rid = unique_rids[0]
        if not confirmed_live:
            confirmed_live = check_room_alive(primary_rid, ctx) is True
        if confirmed_live and auth_gate_code is not None:
            raise TikTokAuthRequiredError(clean_target, primary_rid, auth_gate_code)

    return None


def resolve_tiktok_live_browser(
    uploader: str,
    timeout: int = 18,
    context: Optional[Dict[str, Any]] = None,
    raise_on_auth: bool = False,
) -> Optional[TikTokMediaResult]:
    """
    Tier 7: Playwright headless browser extraction.
    Bypasses Slardar/Akamai WAF challenges, intercepts both live CDN streams (.m3u8/.flv)
    and TikTok's own authenticated XHR room JSON payloads, uses saved persistent login profile
    when available, and detects 18+/login-gated rooms cleanly.
    """
    clean_target = uploader.strip().lstrip("@")
    target_url = (
        f"https://m.tiktok.com/share/live/{clean_target}"
        if clean_target.isdigit()
        else f"https://www.tiktok.com/@{clean_target}/live"
    )
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None

    ctx_cfg = _load_runtime_context(context)
    intercepted_streams: List[StreamQuality] = []
    api_results: List[TikTokMediaResult] = []
    discovered_room_ids: List[str] = [clean_target] if clean_target.isdigit() else []
    auth_gate_codes: List[int] = []
    auth_gate_reasons: List[str] = []
    title = f"TikTok Live by {clean_target}"
    room_id = clean_target
    fresh_cookies: Dict[str, str] = dict(ctx_cfg["cookies"])

    with sync_playwright() as p:
        common_args = [
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-blink-features=AutomationControlled",
            "--mute-audio",
        ]
        has_explicit_override = bool(
            isinstance(context, dict)
            and (
                context.get("sessionid")
                or (isinstance(context.get("cookies"), dict) and context["cookies"].get("sessionid"))
            )
        )
        use_persistent = TIKTOK_BROWSER_PROFILE.exists() and not has_explicit_override
        browser = None
        if use_persistent:
            persistent_kwargs: Dict[str, Any] = {
                "user_data_dir": str(TIKTOK_BROWSER_PROFILE),
                "headless": True,
                "user_agent": ctx_cfg["user_agent"],
                "viewport": {"width": 1280, "height": 720},
                "args": common_args,
            }
            if ctx_cfg["proxy"]:
                persistent_kwargs["proxy"] = {"server": ctx_cfg["proxy"]}
            b_context = p.chromium.launch_persistent_context(**persistent_kwargs)
            page = b_context.pages[0] if b_context.pages else b_context.new_page()
        else:
            launch_kwargs: Dict[str, Any] = {
                "headless": True,
                "args": common_args,
            }
            if ctx_cfg["proxy"]:
                launch_kwargs["proxy"] = {"server": ctx_cfg["proxy"]}
            browser = p.chromium.launch(**launch_kwargs)
            context_kwargs: Dict[str, Any] = {
                "user_agent": ctx_cfg["user_agent"],
                "viewport": {"width": 1280, "height": 720},
            }
            b_context = browser.new_context(**context_kwargs)
            if ctx_cfg["cookies"]:
                pw_cookies = [
                    {"name": k, "value": v, "domain": ".tiktok.com", "path": "/"}
                    for k, v in ctx_cfg["cookies"].items() if v
                ]
                if pw_cookies:
                    try:
                        b_context.add_cookies(pw_cookies)
                    except Exception:
                        pass
            page = b_context.new_page()

        def _close_browser():
            try:
                if browser is not None:
                    browser.close()
                else:
                    b_context.close()
            except Exception:
                pass
        page.add_init_script("Object.defineProperty(navigator, 'webdriver', {get: () => undefined});")

        def _record_stream_url(r_url: str):
            low = r_url.lower()
            if "apple.com" in low or "analytics" in low:
                return
            if ".m3u8" in low or ("pull-" in low and "hls" in low):
                intercepted_streams.append(StreamQuality(
                    quality_id=f"hls-live-{len(intercepted_streams)+1}",
                    url=r_url,
                    protocol="m3u8_native",
                    ext="mp4",
                    format_note="Intercepted HLS Stream"
                ))
            elif ".flv" in low or ("pull-" in low and "flv" in low):
                intercepted_streams.append(StreamQuality(
                    quality_id=f"flv-live-{len(intercepted_streams)+1}",
                    url=r_url,
                    protocol="https",
                    ext="flv",
                    format_note="Intercepted FLV Stream"
                ))

        def on_request(req):
            try:
                _record_stream_url(req.url)
            except Exception:
                pass

        def on_response(resp):
            try:
                r_url = resp.url
                _record_stream_url(r_url)

                # Intercept TikTok's own XHR room API responses inside the browser session
                low = r_url.lower()
                if any(ep in low for ep in ("/api-live/user/room", "/webcast/room/info", "/webcast/room/enter")):
                    if resp.status == 403:
                        auth_gate_codes.append(403)
                    body_txt = resp.text()
                    if body_txt:
                        payload = json.loads(body_txt)
                        gc, gr = _extract_auth_gate_info(payload, resp.status)
                        if gc is not None:
                            auth_gate_codes.append(gc)
                        if gr:
                            auth_gate_reasons.append(gr)
                        data_obj = payload.get("data", {})
                        if isinstance(data_obj, dict):
                            res = _result_from_room_dict(data_obj, uploader=clean_target)
                            if res:
                                api_results.append(res)
                                return
                            lr = data_obj.get("liveRoom") or {}
                            if isinstance(lr, dict) and lr.get("status") != 4:
                                fmts: List[StreamQuality] = []
                                for k in ("streamData", "streamUrl", "stream_url"):
                                    if isinstance(lr.get(k), dict):
                                        fmts.extend(_extract_formats_from_stream_obj(lr[k]))
                                rid = str(lr.get("roomId") or (data_obj.get("user") or {}).get("roomId") or "")
                                if rid.isdigit():
                                    discovered_room_ids.append(rid)
                                if fmts:
                                    api_results.append(TikTokMediaResult(
                                        media_id=rid or clean_target,
                                        uploader=clean_target,
                                        title=lr.get("title") or title,
                                        is_live=True,
                                        formats=_rank_formats(fmts),
                                        http_headers={"User-Agent": ctx_cfg["user_agent"], "Referer": target_url}
                                    ))
            except Exception:
                pass

        page.on("request", on_request)
        page.on("response", on_response)
        page.route("**/*.{png,jpg,jpeg,gif,webp,svg,woff,woff2,ttf}", lambda r: r.abort())

        try:
            page.goto(target_url, timeout=timeout * 1000, wait_until="domcontentloaded")
            page.wait_for_timeout(3500)

            if api_results:
                _close_browser()
                return api_results[0]

            # Inspect both SIGI_STATE and __UNIVERSAL_DATA_FOR_REHYDRATION__ in DOM
            for sel in ("#SIGI_STATE", "#__UNIVERSAL_DATA_FOR_REHYDRATION__"):
                loc = page.locator(sel)
                if loc.count() > 0:
                    raw_text = loc.first.text_content()
                    if raw_text:
                        try:
                            dom_data = json.loads(raw_text)
                            result = _extract_from_universal_data(dom_data, clean_target)
                            if result and result.formats:
                                _close_browser()
                                return result
                            rid = _find_room_id_in_dict(dom_data)
                            if rid:
                                discovered_room_ids.append(rid)
                        except Exception:
                            pass

            # Also read window.SIGI_STATE / video element src in case script tags were cleared
            try:
                js_probe = page.evaluate("""() => {
                    const out = { sigi: null, videoSrcs: [] };
                    if (window.SIGI_STATE) out.sigi = window.SIGI_STATE;
                    document.querySelectorAll('video').forEach(v => {
                        if (v.currentSrc) out.videoSrcs.push(v.currentSrc);
                        if (v.src) out.videoSrcs.push(v.src);
                    });
                    return out;
                }""")
                if isinstance(js_probe, dict):
                    if js_probe.get("sigi"):
                        res_js = _extract_from_universal_data(js_probe["sigi"], clean_target)
                        if res_js and res_js.formats:
                            _close_browser()
                            return res_js
                    for vs in (js_probe.get("videoSrcs") or []):
                        if isinstance(vs, str) and (".m3u8" in vs or ".flv" in vs):
                            _record_stream_url(vs)
            except Exception:
                pass

            # Give live player an extra moment or click play if stream hasn't fired yet
            if not intercepted_streams and not api_results:
                for btn_sel in ('button:has-text("Watch LIVE")', '[data-e2e="live-play-btn"]', 'video'):
                    try:
                        el = page.query_selector(btn_sel)
                        if el:
                            el.click(timeout=800)
                            page.wait_for_timeout(2000)
                            break
                    except Exception:
                        pass

            # Check full rendered HTML if still empty
            if not api_results and not intercepted_streams:
                res_html, rid_html = _extract_html_live_or_room_id(page.content(), clean_target, target_url)
                if res_html and res_html.formats:
                    _close_browser()
                    return res_html
                if rid_html:
                    discovered_room_ids.append(rid_html)
        except Exception as exc:
            logger.debug("Playwright live navigation failed for %s: %s", target_url, exc)

        # Harvest WAF-cleared / refreshed session cookies before closing browser
        try:
            for c in b_context.cookies():
                if c.get("name") and c.get("value"):
                    fresh_cookies[c["name"]] = c["value"]
            if use_persistent and (fresh_cookies.get("sessionid") or fresh_cookies.get("sessionid_ss")):
                save_tiktok_cookies(fresh_cookies)
        except Exception:
            pass
        _close_browser()

    if api_results:
        return api_results[0]

    ranked = _rank_formats(intercepted_streams)
    if ranked:
        return TikTokMediaResult(
            media_id=discovered_room_ids[0] if discovered_room_ids else room_id,
            uploader=clean_target,
            title=title,
            is_live=True,
            formats=ranked,
            http_headers={"User-Agent": ctx_cfg["user_agent"], "Referer": target_url}
        )

    # Final fallback: use freshly minted browser WAF cookies to query webcast/room/info
    unique_rids = list(dict.fromkeys(discovered_room_ids))
    if unique_rids:
        fresh_ctx = {**ctx_cfg, "cookies": fresh_cookies}
        for rid in unique_rids:
            try:
                res = resolve_tiktok_live_by_room_id(rid, uploader=clean_target, context=fresh_ctx, raise_on_auth=raise_on_auth)
                if res:
                    return res
            except TikTokAuthRequiredError:
                if raise_on_auth:
                    raise

    if raise_on_auth and unique_rids and auth_gate_codes:
        if check_room_alive(unique_rids[0], {**ctx_cfg, "cookies": fresh_cookies}) is True:
            raise TikTokAuthRequiredError(
                clean_target,
                unique_rids[0],
                auth_gate_codes[0],
                reason=auth_gate_reasons[0] if auth_gate_reasons else "",
            )

    return None


def resolve_tiktok_live(
    uploader: str,
    timeout: int = 15,
    context: Optional[Dict[str, Any]] = None,
    raise_on_auth: bool = False,
) -> Optional[TikTokMediaResult]:
    """
    Master TikTok Live resolver:
    1. Fast multi-tier API + curl_cffi + HTML + room_id resolution
    2. Headless Playwright WAF + XHR + DOM resolution fallback
    """
    fast_auth_err: Optional[TikTokAuthRequiredError] = None
    try:
        res = resolve_tiktok_live_fast(uploader, context=context, raise_on_auth=raise_on_auth)
        if res and res.formats:
            return res
    except TikTokAuthRequiredError as exc:
        fast_auth_err = exc

    try:
        res_browser = resolve_tiktok_live_browser(uploader, timeout=timeout, context=context, raise_on_auth=raise_on_auth)
        if res_browser and res_browser.formats:
            return res_browser
    except TikTokAuthRequiredError:
        if raise_on_auth:
            raise

    if raise_on_auth and fast_auth_err is not None:
        raise fast_auth_err

    return None


def resolve_tiktok_video(
    video_url: str,
    timeout: int = 15,
    context: Optional[Dict[str, Any]] = None,
) -> Optional[TikTokMediaResult]:
    """
    Resolves standard TikTok VOD / Video URLs when yt-dlp gets blocked by Akamai or captcha.
    Extracts high-resolution non-watermarked and watermarked MP4 streams.
    """
    m = re.search(r'tiktok\.com/@([\w.-]+)/video/(\d+)', video_url)
    if not m:
        return None
    uploader, video_id = m.group(1), m.group(2)
    ctx_cfg = _load_runtime_context(context)

    def _parse_item_struct(item_info: Dict[str, Any]) -> Optional[TikTokMediaResult]:
        if not item_info:
            return None
        video_meta = item_info.get("video", {})
        play_addr = video_meta.get("playAddr")
        download_addr = video_meta.get("downloadAddr")
        desc = item_info.get("desc", f"TikTok Video {video_id}")
        thumb = video_meta.get("cover")
        duration = video_meta.get("duration")

        formats = []
        if play_addr:
            formats.append(StreamQuality(
                quality_id="hd-nowatermark",
                url=play_addr,
                protocol="https",
                ext="mp4",
                width=video_meta.get("width"),
                height=video_meta.get("height"),
                format_note="HD Clean"
            ))
        if download_addr and download_addr != play_addr:
            formats.append(StreamQuality(
                quality_id="download",
                url=download_addr,
                protocol="https",
                ext="mp4",
                width=video_meta.get("width"),
                height=video_meta.get("height"),
                format_note="Official Download"
            ))
        for b_info in video_meta.get("bitrateInfo", []):
            b_url = b_info.get("PlayAddr", {}).get("UrlList", [None])[0]
            if b_url and not any(f.url == b_url for f in formats):
                formats.append(StreamQuality(
                    quality_id=f"bitrate-{b_info.get('Bitrate', 'custom')}",
                    url=b_url,
                    protocol="https",
                    ext="mp4",
                    tbr=int(b_info.get("Bitrate", 0) / 1000) or None,
                    format_note=b_info.get("GearName", "Variable")
                ))
        if formats:
            return TikTokMediaResult(
                media_id=video_id,
                uploader=uploader,
                title=desc,
                is_live=False,
                formats=formats,
                thumbnail=thumb,
                duration=duration,
                http_headers={"User-Agent": ctx_cfg["user_agent"], "Referer": video_url}
            )
        return None

    # 1. Fast curl_cffi HTML rehydration before launching Chromium
    html, _ = _http_get_text(video_url, headers={"User-Agent": ctx_cfg["user_agent"]}, cookies=ctx_cfg["cookies"], proxy=ctx_cfg["proxy"], timeout=8)
    if html:
        m_rehyd = re.search(r'<script[^>]+id=["\']__UNIVERSAL_DATA_FOR_REHYDRATION__["\'][^>]*>(.*?)</script>', html, re.DOTALL)
        if m_rehyd:
            try:
                data = json.loads(m_rehyd.group(1))
                item_info = (
                    data.get("__DEFAULT_SCOPE__", {})
                    .get("webapp.video-detail", {})
                    .get("itemInfo", {})
                    .get("itemStruct", {})
                )
                fast_res = _parse_item_struct(item_info)
                if fast_res:
                    return fast_res
            except Exception:
                pass

    # 2. Headless Playwright DOM rehydration & MP4 interception fallback
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-blink-features=AutomationControlled"])
            b_context = browser.new_context(user_agent=ctx_cfg["user_agent"])
            page = b_context.new_page()
            page.route("**/*.{png,jpg,jpeg,gif,webp,svg,woff,woff2,ttf,css}", lambda r: r.abort())

            video_srcs = []

            def on_response(resp):
                c_type = resp.headers.get("content-type", "")
                if "video/mp4" in c_type or ".mp4" in resp.url:
                    video_srcs.append(resp.url)

            page.on("response", on_response)

            try:
                page.goto(video_url, timeout=timeout * 1000, wait_until="domcontentloaded")
                page.wait_for_timeout(2500)

                loc = page.locator("#__UNIVERSAL_DATA_FOR_REHYDRATION__")
                if loc.count() > 0:
                    raw_text = loc.first.text_content()
                    if raw_text:
                        data = json.loads(raw_text)
                        item_info = (
                            data.get("__DEFAULT_SCOPE__", {})
                            .get("webapp.video-detail", {})
                            .get("itemInfo", {})
                            .get("itemStruct", {})
                        )
                        res = _parse_item_struct(item_info)
                        if res:
                            browser.close()
                            return res
            except Exception:
                pass

            browser.close()

            if video_srcs:
                return TikTokMediaResult(
                    media_id=video_id,
                    uploader=uploader,
                    title=f"TikTok Video {video_id}",
                    is_live=False,
                    formats=[StreamQuality(
                        quality_id="direct-mp4",
                        url=video_srcs[0],
                        protocol="https",
                        ext="mp4",
                        format_note="Intercepted MP4"
                    )],
                    http_headers={"User-Agent": ctx_cfg["user_agent"], "Referer": video_url}
                )
    except Exception as exc:
        logger.debug("Playwright video fallback failed for %s: %s", video_url, exc)

    return None
