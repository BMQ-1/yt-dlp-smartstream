# yt-dlp-smartstream

Standalone `yt-dlp` plugin providing:

* **`tiktok:smartlive`** — Multi-tier TikTok Live extractor with API/SIGI_STATE parsing, optional `curl_cffi` TLS impersonation, optional Playwright CDP fallback, and clean auth-gate reporting.
* **`tiktok:smartvideo`** — Smart TikTok VOD extractor (`smart:https://www.tiktok.com/@user/video/<id>`).
* **`smartstream`** — Universal stream sniffer (`smart:<url>` / `sniff:<url>`) with instant bypass for direct `.m3u8`, `.mpd`, and `.flv` URLs.
* **`SmartStreamFixupPP`** — Automatic & interrupt-safe MPEG-TS / FLV container repair postprocessor (remuxes to faststart MP4 or renames to the true container extension).

## Installation

### Standard (`pip`-installed `yt-dlp`)
```bash
# Minimal (only requires yt-dlp)
pip install yt-dlp-smartstream

# With TLS impersonation and Playwright browser fallback
pip install "yt-dlp-smartstream[full]"
playwright install chromium
```

Optional extras:
* `tls` — `curl_cffi` Chrome TLS impersonation
* `browser` — `playwright` headless Chromium fallback
* `full` — both `tls` and `browser`
* `dev` — `pytest`

### Standalone `yt-dlp.exe` / binary
Standalone PyInstaller `yt-dlp` binaries do not scan Python `site-packages`. After installing via `pip`, copy the plugin into yt-dlp's user plugins directory:

```bash
yt-dlp-smartstream-install

# To remove it later
yt-dlp-smartstream-uninstall
# (or: yt-dlp-smartstream-install --uninstall)
```

## Updating

```bash
yt-dlp-smartstream-update --check   # only report whether a newer version exists (exit code 10 = update available)
yt-dlp-smartstream-update           # pip install -U, then refresh the yt-dlp user plugin folder if present
```

The update is always an explicit command; the plugin never updates itself during a download.

## Usage

Once installed, `yt-dlp` discovers the plugin automatically:

```bash
# TikTok Live
yt-dlp "https://www.tiktok.com/@username/live"

# Universal sniffer for any streaming page
yt-dlp "smart:https://example.com/live/channel"
yt-dlp "sniff:https://example.com/live/channel"

# Direct HLS/DASH/FLV bypass
yt-dlp "smart:https://cdn.example.com/master.m3u8"

# Manual container repair postprocessor on any extractor
yt-dlp --use-postprocessor "SmartStreamFixup:when=after_move;force=true" "<url>"
```

### Extractor Arguments (`--extractor-args "smartstream:..."`)
| Key | Default | Description |
| --- | --- | --- |
| `timeout` | `30` (live) / `20` (sniff) | Resolution/sniff timeout in seconds |
| `container` | `mp4` | Live HLS output container (`mp4` or `ts`) |
| `prefer` | `hls` | Rank `hls` or `flv` first for live streams |
| `fixup` | `on` | Auto-register `SmartStreamFixupPP` |
| `auth` | `fail` | Auth-gate behavior: `fail` (non-interactive), `auto` (prompt on TTY), or `interactive` (launch QR login browser) |
| `live` | `auto` | Force `yes` / `no` / `auto` live detection for `smart:` |
| `no_sandbox` | `off` | Opt in to Chromium `--no-sandbox` when sniffing (e.g. root Linux Docker) |
| `insecure` | `off` | Opt in to ignore TLS certificate errors when sniffing local/self-signed streams |

> **Cookies & Privacy:** Using `--extractor-args "smartstream:auth=interactive"` stores captured TikTok session cookies locally in plaintext JSON at `~/.yt-dlp-smartstream/tiktok_cookies.json` (owner-only `0600` permissions on Linux/macOS). Cookies are only sent to TikTok (or your configured proxy).

## License

MIT — see [LICENSE](LICENSE).
