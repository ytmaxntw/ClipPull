"""
Link-to-Video Downloader Backend (FastAPI + yt-dlp)
Supports public, non-DRM links only (Instagram, YouTube, Facebook, TikTok, Telegram, X/Twitter, Snapchat, Twitch).
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import subprocess
import urllib.error
import urllib.request
from html.parser import HTMLParser
from pathlib import Path
from typing import Iterator
from urllib.parse import quote, urlparse

import yt_dlp
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, Field

app = FastAPI(title="ClipPull API", version="1.0.0")

# Explicit local origins (never combine wildcard "*" with credentials)
ALLOWED_ORIGINS = [
    "http://localhost:8000",
    "http://127.0.0.1:8000",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "null",  # Allows opening standalone index.html directly via file:// during local use
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)

SUPPORTED_DOMAINS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Instagram", ("instagram.com",)),
    ("YouTube", ("youtube.com", "youtu.be", "music.youtube.com")),
    ("Facebook", ("facebook.com", "fb.watch", "fb.com", "m.facebook.com", "web.facebook.com")),
    ("TikTok", ("tiktok.com", "vm.tiktok.com", "vt.tiktok.com")),
    ("Telegram", ("t.me", "telegram.me", "telegram.org")),
    ("X (Twitter)", ("x.com", "twitter.com", "mobile.twitter.com")),
    ("Snapchat", ("snapchat.com", "story.snapchat.com", "t.snapchat.com")),
    ("Twitch", ("twitch.tv", "clips.twitch.tv")),
)

FORMAT_ID_PATTERN = re.compile(r"^[A-Za-z0-9_+.-]{1,64}$")
BLOCKED_HOSTNAMES = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._ -]+")
ALLOWED_COOKIE_BROWSERS = {
    "chrome",
    "firefox",
    "edge",
    "brave",
    "safari",
    "chromium",
    "opera",
    "vivaldi",
}


class InfoRequest(BaseModel):
    url: str = Field(..., min_length=8, max_length=2048)


def detect_instagram_subtype(path: str) -> str:
    lowered = (path or "").lower()
    if lowered.startswith("/stories/"):
        return "Instagram Story"
    if lowered.startswith("/reel/") or lowered.startswith("/reels/"):
        return "Instagram Reel"
    if lowered.startswith("/p/"):
        return "Instagram Post"
    if lowered.startswith("/tv/"):
        return "Instagram Video"
    return "Instagram"


def detect_facebook_subtype(path: str) -> str:
    lowered = (path or "").lower()
    if lowered.startswith("/stories/"):
        return "Facebook Story"
    if lowered.startswith("/reel/") or lowered.startswith("/reels/"):
        return "Facebook Reel"
    if lowered.startswith("/photo/") or lowered.startswith("/photo.php") or "/photos/" in lowered:
        return "Facebook Photo"
    if lowered.startswith("/posts/") or lowered.startswith("/share/p/"):
        return "Facebook Post"
    return "Facebook"


def detect_platform(hostname: str, path: str = "") -> str:
    host = hostname.lower().removeprefix("www.")
    for label, domains in SUPPORTED_DOMAINS:
        if any(host == d or host.endswith("." + d) for d in domains):
            if label == "Instagram":
                return detect_instagram_subtype(path)
            if label == "Facebook":
                return detect_facebook_subtype(path)
            return label
    return ""


def _is_private_or_reserved_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_public_video_url(raw_url: str) -> tuple[str, str]:
    """Validate URL scheme, host allowlist, and block private/loopback IP targets (SSRF guard)."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="Please paste a video link.")

    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise HTTPException(status_code=400, detail="Only http:// and https:// links are allowed.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname or hostname in BLOCKED_HOSTNAMES:
        raise HTTPException(status_code=400, detail="Invalid or unsupported URL host.")

    platform = detect_platform(hostname, parsed.path)
    if not platform:
        raise HTTPException(
            status_code=400,
            detail="Unsupported platform. Try a public link from Instagram, YouTube, Facebook, TikTok, Telegram, X (Twitter), Snapchat, or Twitch.",
        )

    # Resolve hostname and verify none of its addresses are private/loopback/link-local
    try:
        infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
        for info in infos:
            ip_addr = info[4][0]
            if _is_private_or_reserved_ip(ip_addr):
                raise HTTPException(status_code=400, detail="Target host resolves to a restricted network address.")
    except socket.gaierror as exc:
        raise HTTPException(status_code=400, detail="Could not resolve video host. Check your internet connection.") from exc

    return cleaned, platform


def format_duration(seconds: int | float | None) -> str:
    if not seconds or seconds < 0:
        return "Live / Unknown"
    total = int(seconds)
    hrs, rem = divmod(total, 3600)
    mins, secs = divmod(rem, 60)
    if hrs > 0:
        return f"{hrs}:{mins:02d}:{secs:02d}"
    return f"{mins}:{secs:02d}"


def sanitize_filename(title: str, ext: str) -> str:
    safe_title = SAFE_FILENAME_RE.sub("", (title or "video")).strip().replace("  ", " ")
    safe_title = safe_title[:90].strip(" .") or "video"
    safe_ext = re.sub(r"[^a-z0-9]", "", (ext or "mp4").lower())[:6] or "mp4"
    return f"{safe_title}.{safe_ext}"


def _get_cookie_config() -> tuple[dict, list[str]]:
    """Build optional yt-dlp cookie options from local environment variables."""
    browser = (os.getenv("YTDLP_COOKIES_FROM_BROWSER") or "").strip().lower()
    if browser in ALLOWED_COOKIE_BROWSERS:
        return {"cookiesfrombrowser": (browser,)}, ["--cookies-from-browser", browser]

    cookies_file = (os.getenv("YTDLP_COOKIES_FILE") or "").strip()
    if cookies_file:
        resolved = Path(cookies_file).expanduser()
        if resolved.is_file():
            file_str = str(resolved)
            return {"cookiefile": file_str}, ["--cookies", file_str]

    return {}, []


ALLOWED_PROXY_SCHEMES = ("http://", "https://", "socks5://", "socks5h://")


def _get_proxy_config() -> tuple[dict, list[str]]:
    """Build optional yt-dlp proxy options from local/cloud environment variables."""
    proxy = (os.getenv("YTDLP_PROXY") or "").strip()
    if proxy and proxy.startswith(ALLOWED_PROXY_SCHEMES):
        return {"proxy": proxy}, ["--proxy", proxy]
    return {}, []


def _build_ydl_opts(timeout: int = 15) -> dict:
    opts: dict = {
        "quiet": True,
        "no_warnings": True,
        "skip_download": True,
        "noplaylist": True,
        "socket_timeout": timeout,
        "extract_flat": False,
        "geo_bypass": True,
        "http_headers": {
            "User-Agent": (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
            ),
            "Accept-Language": "en-US,en;q=0.9",
        },
    }
    cookie_opts, _ = _get_cookie_config()
    proxy_opts, _ = _get_proxy_config()
    opts.update(cookie_opts)
    opts.update(proxy_opts)
    return opts


ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
LOCAL_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._-]+){2,}")


def _sanitize_error_reason(err: Exception) -> str:
    raw = ANSI_ESCAPE_RE.sub("", str(err or "")).replace("\r", " ").replace("\n", " ").strip()
    raw = re.sub(r"^ERROR:\s*", "", raw, flags=re.IGNORECASE)
    raw = LOCAL_PATH_RE.sub("[path]", raw)
    raw = re.sub(r"\s+", " ", raw).strip()
    return raw[:180]


def map_ytdlp_error(err: Exception, platform: str = "") -> HTTPException:
    msg = str(err).lower().replace("\u2019", "'")
    if "not a bot" in msg or "confirm you're not a bot" in msg:
        return HTTPException(
            status_code=403,
            detail=(
                "YouTube blocked this request with a bot check (this is not a private video). "
                "Cloud servers like Render are often flagged by YouTube. Update yt-dlp[default], "
                "set YTDLP_COOKIES_FILE=/etc/secrets/cookies.txt on Render (or YTDLP_COOKIES_FROM_BROWSER=chrome locally), "
                "or run ClipPull on your home network."
            ),
        )
    if "confirm your age" in msg or "age-restricted" in msg or "inappropriate for some users" in msg:
        return HTTPException(
            status_code=403,
            detail=(
                "This video is age-restricted and requires signed-in browser cookies. "
                "Restart the backend with YTDLP_COOKIES_FROM_BROWSER=chrome (or firefox/edge/safari)."
            ),
        )
    if "members-only" in msg or "members only" in msg or "join this channel" in msg:
        return HTTPException(
            status_code=403,
            detail="This video is restricted to channel members. Only public, non-DRM links are supported.",
        )
    if "http error 429" in msg or "too many requests" in msg or "rate limit" in msg:
        return HTTPException(
            status_code=429,
            detail=(
                "The video host temporarily rate-limited requests from your IP. "
                "Wait a minute or set YTDLP_COOKIES_FROM_BROWSER before trying again."
            ),
        )
    if (
        platform.startswith(("Instagram", "Facebook"))
        and ("login" in msg or "sign in" in msg or "cookies" in msg or "empty media response" in msg)
    ):
        provider = "Instagram" if platform.startswith("Instagram") else "Facebook"
        return HTTPException(
            status_code=403,
            detail=(
                f"This {platform} requires signed-in {provider} cookies. "
                "Set YTDLP_COOKIES_FILE=/etc/secrets/cookies.txt on Render (or YTDLP_COOKIES_FROM_BROWSER=chrome locally)."
            ),
        )
    if (
        "private video" in msg
        or "this video is private" in msg
        or "private" in msg
        or "login required" in msg
        or "please log in" in msg
        or "requires login" in msg
        or "sign in" in msg
    ):
        return HTTPException(
            status_code=403,
            detail="This video is private or requires sign-in. Only public, non-DRM links are supported.",
        )
    if "drm" in msg or "protected" in msg:
        return HTTPException(
            status_code=403,
            detail="This content is DRM-protected and cannot be downloaded.",
        )
    if "no video formats" in msg or "there is no video" in msg or "does not have a video" in msg:
        return HTTPException(
            status_code=404,
            detail="No downloadable video was found at this link (it may be text-only, expired, or require sign-in cookies).",
        )
    if "no stories" in msg or ("story" in msg and "expired" in msg):
        return HTTPException(
            status_code=404,
            detail="This story has expired, is hidden, or requires signed-in cookies.",
        )
    if "timed out" in msg or "timeout" in msg:
        return HTTPException(
            status_code=504,
            detail="The video host took too long to respond. Please try again in a moment.",
        )
    if (
        "js runtime" in msg
        or "deno" in msg
        or "n challenge" in msg
        or "signature extraction failed" in msg
        or "unable to extract" in msg
        or "cannot parse data" in msg
    ):
        return HTTPException(
            status_code=502,
            detail=(
                "yt-dlp could not parse this link. Update with `pip install -U \"yt-dlp[default]\"` "
                "and make sure Node.js or Deno is installed on the server."
            ),
        )
    if "http error 400" in msg or "http error 403" in msg or "forbidden" in msg:
        return HTTPException(
            status_code=403,
            detail=(
                "The host blocked this request (HTTP 400/403). Update yt-dlp[default] or provide cookies "
                "with YTDLP_COOKIES_FILE=/etc/secrets/cookies.txt (or YTDLP_COOKIES_FROM_BROWSER=chrome locally)."
            ),
        )
    if "not available" in msg or "removed" in msg or "404" in msg or "unavailable" in msg:
        return HTTPException(
            status_code=404,
            detail="This video is unavailable, deleted, or region-restricted.",
        )
    if "unsupported url" in msg:
        return HTTPException(
            status_code=400,
            detail="This link is not a supported public video URL.",
        )
    reason = _sanitize_error_reason(err)
    detail = "Could not extract video details from that link."
    if reason:
        detail = f"{detail} Reason: {reason}"
    return HTTPException(status_code=502, detail=detail)


def build_clean_formats(info: dict) -> list[dict]:
    """Build deduplicated HD video (MP4/WebM) and MP3 audio options."""
    raw_formats = info.get("formats") or []
    best_by_height: dict[int, dict] = {}
    has_audio = False

    for fmt in raw_formats:
        vcodec = fmt.get("vcodec") or "none"
        acodec = fmt.get("acodec") or "none"
        ext = (fmt.get("ext") or "").lower()
        height = fmt.get("height")
        format_id = fmt.get("format_id") or ""

        if acodec != "none":
            has_audio = True

        if vcodec == "none" or not height or not FORMAT_ID_PATTERN.match(format_id):
            continue
        if ext not in ("mp4", "webm"):
            continue
        if height < 240 or height > 2160:
            continue

        # Prefer mp4 container and formats with built-in audio, or larger bitrate/filesize
        is_progressive = acodec != "none"
        score = (
            1 if ext == "mp4" else 0,
            1 if is_progressive else 0,
            fmt.get("tbr") or 0,
        )

        # Round odd heights slightly only when matching standard labels
        existing = best_by_height.get(height)
        if not existing or score > existing["_score"]:
            size_bytes = fmt.get("filesize") or fmt.get("filesize_approx")
            label_suffix = "HD" if height >= 720 else ""
            best_by_height[height] = {
                "format_id": format_id if is_progressive else f"{format_id}+bestaudio",
                "label": f"{height}p {label_suffix}".strip(),
                "height": height,
                "ext": "mp4" if not is_progressive else ext,
                "type": "video",
                "needs_merge": not is_progressive,
                "filesize_mb": round(size_bytes / (1024 * 1024), 1) if size_bytes else None,
                "_score": score,
            }

    video_options = [
        {k: v for k, v in entry.items() if k != "_score"}
        for _, entry in sorted(best_by_height.items(), key=lambda item: item[0], reverse=True)
    ]

    # Always provide reliable fallback options for single-stream platforms (e.g. X, TikTok, Reels)
    if not video_options:
        video_options.append(
            {
                "format_id": "best",
                "label": "Best available HD",
                "height": 720,
                "ext": "mp4",
                "type": "video",
                "needs_merge": False,
                "filesize_mb": None,
            }
        )

    if has_audio or raw_formats:
        video_options.append(
            {
                "format_id": "bestaudio",
                "label": "Audio only (MP3)",
                "height": None,
                "ext": "mp3",
                "type": "audio",
                "needs_merge": False,
                "filesize_mb": None,
            }
        )

    return video_options


@app.get("/api/health")
def health_check() -> dict:
    cookie_opts, _ = _get_cookie_config()
    proxy_opts, _ = _get_proxy_config()
    return {
        "status": "ok",
        "yt_dlp": True,
        "ffmpeg": shutil.which("ffmpeg") is not None,
        "cookies_configured": bool(cookie_opts),
        "proxy_configured": bool(proxy_opts),
    }


def _unwrap_media_entry(info: dict) -> dict:
    """For Instagram Post carousels or Stories returning entries[], pick the first playable video entry."""
    entries = info.get("entries")
    if not isinstance(entries, list):
        return info
    valid_entries = [item for item in entries if isinstance(item, dict)]
    if not valid_entries:
        return info
    for entry in valid_entries:
        if any((fmt.get("vcodec") or "none") != "none" for fmt in (entry.get("formats") or [])):
            return entry
    return valid_entries[0]


MAX_HTML_BYTES = 512 * 1024
MAX_IMAGE_BYTES = 25 * 1024 * 1024
IMAGE_EXT_BY_CT = {
    "image/jpeg": "jpg",
    "image/jpg": "jpg",
    "image/png": "png",
    "image/webp": "webp",
    "image/gif": "gif",
}


class _OgMetaParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.meta: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "meta":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        key = (attr_map.get("property") or attr_map.get("name") or "").strip().lower()
        content = attr_map.get("content", "").strip()
        if key in ("og:image", "og:image:secure_url", "twitter:image", "og:title") and content:
            self.meta.setdefault(key, content)


def _assert_public_http_target(url: str) -> str:
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in ("http", "https"):
        raise HTTPException(status_code=400, detail="Only http:// and https:// media URLs are allowed.")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname or hostname in BLOCKED_HOSTNAMES:
        raise HTTPException(status_code=400, detail="Invalid media host.")
    try:
        infos = socket.getaddrinfo(
            hostname,
            parsed.port or (443 if parsed.scheme == "https" else 80),
            proto=socket.IPPROTO_TCP,
        )
        for info in infos:
            if _is_private_or_reserved_ip(info[4][0]):
                raise HTTPException(status_code=400, detail="Target host resolves to a restricted network address.")
    except socket.gaierror as exc:
        raise HTTPException(status_code=400, detail="Could not resolve media host.") from exc
    return url


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _assert_public_http_target(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _extract_image_post_meta(safe_url: str, platform: str) -> dict | None:
    """Safely extract public og:image metadata for Facebook/Instagram photo posts."""
    _assert_public_http_target(safe_url)
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    req = urllib.request.Request(
        safe_url,
        headers={
            "User-Agent": (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
            ),
            "Accept-Language": "en-US,en;q=0.9",
        },
    )
    try:
        with opener.open(req, timeout=12) as resp:
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if "html" not in ctype:
                return None
            raw = resp.read(MAX_HTML_BYTES).decode("utf-8", errors="ignore")
    except Exception:
        return None

    parser = _OgMetaParser()
    parser.feed(raw)
    image_url = (
        parser.meta.get("og:image:secure_url")
        or parser.meta.get("og:image")
        or parser.meta.get("twitter:image")
        or ""
    )
    if not image_url.startswith(("https://", "http://")):
        return None
    try:
        _assert_public_http_target(image_url)
    except HTTPException:
        return None

    return {
        "title": parser.meta.get("og:title") or f"{platform} image",
        "thumbnail": image_url,
        "image_url": image_url,
        "duration": None,
        "duration_formatted": "Image",
        "platform": platform,
        "uploader": platform,
        "url": safe_url,
        "formats": [
            {
                "format_id": "image_best",
                "label": "Original Image (JPG)",
                "height": None,
                "ext": "jpg",
                "type": "image",
                "needs_merge": False,
                "filesize_mb": None,
            }
        ],
        "ffmpeg_available": shutil.which("ffmpeg") is not None,
    }


def _stream_image_response(image_url: str, title: str) -> StreamingResponse:
    _assert_public_http_target(image_url)
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    req = urllib.request.Request(
        image_url,
        headers={
            "User-Agent": (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
            )
        },
    )
    try:
        resp = opener.open(req, timeout=15)
    except Exception as exc:
        raise HTTPException(status_code=502, detail="Could not download the image from the host.") from exc

    content_type = (resp.headers.get("Content-Type") or "image/jpeg").split(";")[0].strip().lower()
    if not content_type.startswith("image/"):
        resp.close()
        raise HTTPException(status_code=400, detail="Remote URL did not return a valid image.")

    ext = IMAGE_EXT_BY_CT.get(content_type, "jpg")
    filename = sanitize_filename(title, ext)
    quoted_filename = quote(filename)
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"; filename*=UTF-8\'\'{quoted_filename}',
        "X-Content-Type-Options": "nosniff",
    }

    def _iter_image() -> Iterator[bytes]:
        total = 0
        try:
            while True:
                chunk = resp.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_IMAGE_BYTES:
                    break
                yield chunk
        finally:
            resp.close()

    return StreamingResponse(_iter_image(), media_type=content_type, headers=headers)


def _should_try_image_fallback(platform: str, err: Exception) -> bool:
    if not platform.startswith(("Facebook", "Instagram")):
        return False
    msg = str(err).lower()
    return any(
        token in msg
        for token in (
            "no video formats",
            "there is no video",
            "unsupported url",
            "cannot parse data",
            "no media found",
        )
    )


def _has_video_format(entry: dict) -> bool:
    return any((fmt.get("vcodec") or "none") != "none" for fmt in (entry.get("formats") or []))


@app.post("/api/info")
def extract_video_info(payload: InfoRequest) -> dict:
    safe_url, platform = validate_public_video_url(payload.url)
    ydl_opts = _build_ydl_opts(timeout=15)

    try:
        with yt_dlp.YoutubeDL(ydl_opts) as ydl:
            info = ydl.extract_info(safe_url, download=False)
    except Exception as exc:
        if _should_try_image_fallback(platform, exc):
            img_meta = _extract_image_post_meta(safe_url, platform)
            if img_meta:
                return img_meta
        raise map_ytdlp_error(exc, platform) from exc

    if not info:
        if platform.startswith(("Facebook", "Instagram")):
            img_meta = _extract_image_post_meta(safe_url, platform)
            if img_meta:
                return img_meta
        raise HTTPException(status_code=404, detail="No media metadata found for this link.")

    target = _unwrap_media_entry(info)
    thumbnail = target.get("thumbnail") or info.get("thumbnail") or ""
    if thumbnail and not (thumbnail.startswith("https://") or thumbnail.startswith("http://")):
        thumbnail = ""

    # If yt-dlp returned an image-only post/slide (e.g. Facebook/Instagram photo post)
    if platform.startswith(("Facebook", "Instagram")) and not _has_video_format(target) and thumbnail:
        return {
            "title": target.get("title") or info.get("title") or f"{platform} image",
            "thumbnail": thumbnail,
            "duration": None,
            "duration_formatted": "Image",
            "platform": platform,
            "uploader": target.get("uploader") or target.get("channel") or info.get("uploader") or platform,
            "url": safe_url,
            "formats": [
                {
                    "format_id": "image_best",
                    "label": "Original Image (JPG)",
                    "height": None,
                    "ext": "jpg",
                    "type": "image",
                    "needs_merge": False,
                    "filesize_mb": None,
                }
            ],
            "ffmpeg_available": shutil.which("ffmpeg") is not None,
        }

    return {
        "title": target.get("title") or info.get("title") or f"{platform} media",
        "thumbnail": thumbnail,
        "duration": target.get("duration") or info.get("duration"),
        "duration_formatted": format_duration(target.get("duration") or info.get("duration")),
        "platform": platform,
        "uploader": target.get("uploader") or target.get("channel") or info.get("uploader") or platform,
        "url": safe_url,
        "formats": build_clean_formats(target),
        "ffmpeg_available": shutil.which("ffmpeg") is not None,
    }


def _stream_process(proc: subprocess.Popen[bytes], cleanup_procs: list[subprocess.Popen[bytes]]) -> Iterator[bytes]:
    try:
        if proc.stdout is None:
            return
        while True:
            chunk = proc.stdout.read(64 * 1024)
            if not chunk:
                break
            yield chunk
    finally:
        for p in cleanup_procs:
            if p.poll() is None:
                try:
                    p.terminate()
                    p.wait(timeout=2)
                except Exception:
                    p.kill()


@app.get("/api/download")
def download_video(
    url: str = Query(..., min_length=8, max_length=2048),
    format_id: str = Query("best", min_length=1, max_length=64),
) -> StreamingResponse:
    safe_url, platform = validate_public_video_url(url)

    if not FORMAT_ID_PATTERN.match(format_id):
        raise HTTPException(status_code=400, detail="Invalid format ID.")

    is_image = format_id == "image_best"
    if is_image:
        img_meta = _extract_image_post_meta(safe_url, platform)
        if not img_meta:
            try:
                with yt_dlp.YoutubeDL(_build_ydl_opts(timeout=12)) as ydl:
                    meta = ydl.extract_info(safe_url, download=False)
                    if meta:
                        target = _unwrap_media_entry(meta)
                        thumb = target.get("thumbnail") or meta.get("thumbnail") or ""
                        if thumb.startswith(("https://", "http://")):
                            img_meta = {
                                "title": target.get("title") or meta.get("title") or f"{platform} image",
                                "image_url": thumb,
                            }
            except Exception as exc:
                raise map_ytdlp_error(exc, platform) from exc
        if not img_meta:
            raise HTTPException(status_code=404, detail="Could not extract a downloadable image from this post.")
        return _stream_image_response(img_meta["image_url"], img_meta["title"])

    is_audio = format_id == "bestaudio"
    ffmpeg_path = shutil.which("ffmpeg")

    _, cookie_args = _get_cookie_config()
    _, proxy_args = _get_proxy_config()
    item_args = ["--playlist-items", "1"] if platform.startswith(("Instagram", "Facebook")) else []
    extra_args = [*item_args, *cookie_args, *proxy_args]

    # Fetch title quickly so the browser saves a clean filename
    title = "video"
    ext = "mp3" if is_audio else "mp4"
    try:
        with yt_dlp.YoutubeDL(_build_ydl_opts(timeout=12)) as ydl:
            meta = ydl.extract_info(safe_url, download=False)
            if meta:
                target = _unwrap_media_entry(meta)
                title = target.get("title") or meta.get("title") or "video"
                if not is_audio and "+" not in format_id:
                    for f in target.get("formats") or []:
                        if f.get("format_id") == format_id and f.get("ext") in ("mp4", "webm"):
                            ext = f.get("ext")
                            break
    except Exception as exc:
        raise map_ytdlp_error(exc, platform) from exc

    yt_dlp_bin = shutil.which("yt-dlp")
    if not yt_dlp_bin:
        raise HTTPException(status_code=500, detail="yt-dlp executable not found in PATH.")

    filename = sanitize_filename(title, ext)
    quoted_filename = quote(filename)
    headers = {
        "Content-Disposition": f"attachment; filename=\"{filename}\"; filename*=UTF-8''{quoted_filename}",
        "X-Content-Type-Options": "nosniff",
    }

    if is_audio:
        if not ffmpeg_path:
            raise HTTPException(
                status_code=400,
                detail="ffmpeg is required on your computer to convert streams to MP3. Install ffmpeg and try again.",
            )
        # Stream best audio from yt-dlp directly into ffmpeg -> MP3 pipe (zero temp files!)
        yt_cmd = [
            yt_dlp_bin,
            "--no-playlist",
            "--no-warnings",
            *extra_args,
            "-f",
            "bestaudio/best",
            "-o",
            "-",
            safe_url,
        ]
        ff_cmd = [
            ffmpeg_path,
            "-loglevel",
            "error",
            "-i",
            "pipe:0",
            "-vn",
            "-ab",
            "192k",
            "-f",
            "mp3",
            "pipe:1",
        ]
        yt_proc = subprocess.Popen(yt_cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, shell=False)
        ff_proc = subprocess.Popen(
            ff_cmd,
            stdin=yt_proc.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            shell=False,
        )
        if yt_proc.stdout is not None:
            yt_proc.stdout.close()
        return StreamingResponse(
            _stream_process(ff_proc, [ff_proc, yt_proc]),
            media_type="audio/mpeg",
            headers=headers,
        )

    # For video: if combined format requested (e.g. "137+bestaudio"), pick safe streamable format when stdout cannot seek
    selected_fmt = format_id
    if "+" in format_id:
        # MP4 stdout muxing isn't seekable; stream best progressive MP4 or Matroska-muxed stream safely
        selected_fmt = f"best[ext=mp4]/{format_id.split('+')[0]}"

    yt_cmd = [
        yt_dlp_bin,
        "--no-playlist",
        "--no-warnings",
        *extra_args,
        "-f",
        selected_fmt,
        "-o",
        "-",
        safe_url,
    ]
    yt_proc = subprocess.Popen(yt_cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, shell=False)
    media_type = "video/webm" if ext == "webm" else "video/mp4"
    return StreamingResponse(
        _stream_process(yt_proc, [yt_proc]),
        media_type=media_type,
        headers=headers,
    )


# Optionally serve standalone single-file frontend if placed alongside main.py
@app.get("/")
def serve_frontend():
    for candidate in (Path(__file__).parent / "index.html", Path(__file__).parent / "standalone" / "index.html"):
        if candidate.exists():
            return FileResponse(candidate)
    return {"message": "ClipPull API is running. Open index.html or call POST /api/info."}
