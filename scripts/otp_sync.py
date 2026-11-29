#!/usr/bin/env python3
"""
NayaGram Official +42777 OTP Sync & Security Monitor.

Connects to the dedicated NayaGram test Telegram account using Telethon
and listens ONLY to official Telegram service messages (user ID 777000 / +42777),
while also monitoring:
  1. Real OTP request attempt counts (15m, 1h, 24h) & login/failed-attempt alerts from 777000
  2. Active Telegram sessions (device model, platform, app, country, region, masked IP)
  3. Live portal /codes.json access telemetry (country, device/OS/browser, check count)

Zero private chats are ever read. Raw full IPs and session secrets are never published.

Modes:
  --once    Fetch recent codes & security snapshot once and write codes.json (GitHub Actions)
  --daemon  Listen 24/7 in real time + serve live /codes.json over HTTP + push to GitHub API (Render)
"""

import argparse
import asyncio
import base64
import datetime
import hashlib
import http.server
import ipaddress
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from telethon import TelegramClient, events, functions
from telethon.sessions import StringSession

TELEGRAM_SERVICE_USER_ID = 777000  # Official Telegram notifications (+42777)
PUBLIC_ACCOUNT_LABEL = "NayaGram Test Account"
DEFAULT_TTL_MINUTES = 30
MAX_CODES = 10
MAX_SECURITY_EVENTS = 20
MAX_PORTAL_ACCESS = 20
DAEMON_POLL_SECONDS = 10
AUTH_REFRESH_SECONDS = 30

OTP_PATTERNS = [
    re.compile(r"(?:Login code|Web login code|Verification code|Confirmation code)\s*[:\-]?\s*(\d{5,6})\b", re.IGNORECASE),
    re.compile(r"(?:লগইন কোড|ভেরিফিকেশন কোড)\s*[:\-]?\s*(\d{5,6})\b"),
    re.compile(r"\bcode\s*[:\-]\s*(\d{5,6})\b", re.IGNORECASE),
]
FALLBACK_DIGITS = re.compile(r"\b(\d{5,6})\b")
LOGIN_KEYWORDS = ("login", "code", "sign in", "verification", "telegram", "লগইন", "কোড")

# Regex parsers for Telegram 777000 security notifications (New login / Incomplete login)
DEVICE_LINE_RE = re.compile(r"(?:Device|App|Client)\s*[:\-]\s*([^\n\r]+)", re.IGNORECASE)
LOCATION_LINE_RE = re.compile(r"(?:Location|Place)\s*[:\-]\s*([^\n\r]+)", re.IGNORECASE)
IP_INLINE_RE = re.compile(r"\b(?:IP\s*[=:]\s*)?((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{6,})\b")

BOT_UA_MARKERS = (
    "uptimerobot",
    "cron-job",
    "render/",
    "kube-probe",
    "healthcheck",
    "pingdom",
    "statuscake",
    "betterstack",
    "go-http-client",
    "curl/",
    "python-urllib",
)


def utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def iso_utc(dt: datetime.datetime) -> str:
    if dt is None:
        dt = utc_now()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    else:
        dt = dt.astimezone(datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def clean_text_field(val: str, max_len: int = 96) -> str:
    if not val:
        return ""
    s = re.sub(r"[\r\n\t\x00-\x1f\x7f]+", " ", str(val)).strip()
    s = re.sub(r"\s{2,}", " ", s)
    return s[:max_len]


def mask_ip(raw_ip: str) -> str:
    """Privacy-safe IP masking so public GitHub Pages never leaks raw full user IPs."""
    if not raw_ip:
        return ""
    ip_str = raw_ip.strip().split(",")[0].strip()
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if isinstance(ip_obj, ipaddress.IPv4Address):
            parts = ip_str.split(".")
            return f"{parts[0]}.{parts[1]}.x.x"
        parts = ip_obj.exploded.split(":")
        return f"{parts[0]}:{parts[1]}:xxxx::"
    except Exception:
        return ""


def parse_user_agent(ua: str) -> str:
    """Extracts a clean human-readable Device / OS · Browser label from a User-Agent string."""
    if not ua:
        return "Unknown Device"
    u = ua.lower()

    # Device / OS
    if "iphone" in u:
        device = "iPhone (iOS)"
    elif "ipad" in u:
        device = "iPad (iPadOS)"
    elif "android" in u:
        m = re.search(r"android\s+[\d.]+;\s*([^;)\n]{2,36})", ua, re.IGNORECASE)
        model = clean_text_field(m.group(1), 28) if m else ""
        if model and model.lower() not in ("k", "wv", "mobile", "linux"):
            device = f"Android ({model})"
        else:
            device = "Android Device"
    elif "windows nt" in u:
        device = "Windows PC"
    elif "macintosh" in u or "mac os x" in u:
        device = "macOS"
    elif "cros" in u:
        device = "Chromebook"
    elif "linux" in u:
        device = "Linux"
    else:
        device = "Web Client"

    # Browser
    if "edg/" in u:
        browser = "Edge"
    elif "opr/" in u or "opera" in u:
        browser = "Opera"
    elif "brave" in u:
        browser = "Brave"
    elif "firefox/" in u:
        browser = "Firefox"
    elif "chrome/" in u and "safari/" in u:
        browser = "Chrome"
    elif "safari/" in u:
        browser = "Safari"
    else:
        browser = "Browser"

    return f"{device} · {browser}"


def extract_otp_code(text: str):
    if not text:
        return None
    cleaned = re.sub(r"[*_`<>]", "", text)
    for pattern in OTP_PATTERNS:
        m = pattern.search(cleaned)
        if m:
            return m.group(1)
    lower = cleaned.lower()
    if any(kw in lower for kw in LOGIN_KEYWORDS):
        for m in FALLBACK_DIGITS.finditer(cleaned):
            candidate = m.group(1)
            if candidate != "42777":
                return candidate
    return None


def parse_777000_security_event(msg_id: int, raw_text: str, msg_dt: datetime.datetime) -> dict:
    """Parses any Telegram 777000 notification into a structured security event."""
    cleaned = re.sub(r"[*_`<>]", "", raw_text or "")
    lower = cleaned.lower()
    code = extract_otp_code(cleaned)

    device = ""
    m_dev = DEVICE_LINE_RE.search(cleaned)
    if m_dev:
        device = clean_text_field(m_dev.group(1), 64)

    location = ""
    country = ""
    ip_masked = ""
    m_loc = LOCATION_LINE_RE.search(cleaned)
    if m_loc:
        loc_raw = m_loc.group(1)
        m_ip = IP_INLINE_RE.search(loc_raw)
        if m_ip:
            ip_masked = mask_ip(m_ip.group(1))
        loc_clean = re.sub(r"\(?\s*IP\s*[=:]?[^)\n]+\)?", "", loc_raw, flags=re.IGNORECASE).strip(" ,.-")
        location = clean_text_field(loc_clean, 64)
        if "," in location:
            country = clean_text_field(location.split(",")[-1], 40)
        else:
            country = location

    if not ip_masked:
        m_ip2 = IP_INLINE_RE.search(cleaned)
        if m_ip2:
            ip_masked = mask_ip(m_ip2.group(1))

    if "incomplete login" in lower or "tried to log in" in lower or "failed" in lower or "cancelled" in lower:
        event_type = "failed_attempt"
        risk = "suspicious"
    elif "new login" in lower or "detected a login" in lower or "signed in" in lower:
        event_type = "new_login"
        risk = "watch"
    elif "web login" in lower:
        event_type = "web_otp"
        risk = "watch"
    elif code:
        event_type = "otp_request"
        risk = "normal"
    else:
        event_type = "service_alert"
        risk = "normal"

    if not device:
        if "web login" in lower:
            device = "Telegram Web Browser"
        elif code:
            device = "Telegram Service (+42777)"
        else:
            device = "Telegram Service"

    return {
        "id": f"ev_{msg_id}",
        "type": event_type,
        "received_at": iso_utc(msg_dt),
        "device": device,
        "location": location or "Telegram Cloud",
        "country": country or "Unknown",
        "ip_masked": ip_masked,
        "has_code": bool(code),
        "risk": risk,
    }


def _geoip_lookup(ip_str: str) -> dict:
    """Safe, validated HTTPS GeoIP lookup for public visitor IPs (strict 3s timeout)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_multicast:
            return {"country": "Local Network", "country_code": "", "city": ""}
    except Exception:
        return {"country": "Unknown", "country_code": "", "city": ""}

    url = f"https://ipwho.is/{ip_str}"
    req = urllib.request.Request(url, headers={"User-Agent": "nayagram-otp-monitor/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if data.get("success") is not False:
                return {
                    "country": clean_text_field(data.get("country") or "Unknown", 40),
                    "country_code": clean_text_field(data.get("country_code") or "", 4).upper(),
                    "city": clean_text_field(data.get("city") or data.get("region") or "", 40),
                }
    except Exception:
        pass
    return {"country": "Unknown", "country_code": "", "city": ""}


class PortalAccessTracker:
    """Tracks real live requests to /codes.json (country, device, attempt count) in memory."""

    def __init__(self):
        self.lock = threading.Lock()
        self.geo_cache = {}
        self.records = {}

    def record_visit(self, client_ip: str, user_agent: str, cf_country: str = ""):
        ua_lower = (user_agent or "").lower()
        if not user_agent or any(marker in ua_lower for marker in BOT_UA_MARKERS):
            return

        ip_clean = (client_ip or "").split(",")[0].strip()
        device_label = parse_user_agent(user_agent)
        ip_masked = mask_ip(ip_clean)

        geo = None
        if ip_clean:
            with self.lock:
                geo = self.geo_cache.get(ip_clean)
            if geo is None:
                geo = _geoip_lookup(ip_clean)
                with self.lock:
                    if len(self.geo_cache) > 256:
                        self.geo_cache.clear()
                    self.geo_cache[ip_clean] = geo
        else:
            geo = {"country": "Unknown", "country_code": "", "city": ""}

        country = geo.get("country") or "Unknown"
        cc = geo.get("country_code") or clean_text_field(cf_country, 4).upper()
        city = geo.get("city") or ""
        if country == "Unknown" and cc:
            country = cc

        fp_src = f"{ip_masked}|{country}|{device_label}"
        fp = hashlib.sha256(fp_src.encode("utf-8")).hexdigest()[:12]
        now_iso = iso_utc(utc_now())
        now_ts = time.time()

        with self.lock:
            rec = self.records.get(fp)
            if rec is None:
                rec = {
                    "id": f"vis_{fp}",
                    "country": country,
                    "country_code": cc,
                    "city": city,
                    "device": device_label,
                    "ip_masked": ip_masked,
                    "attempts": 0,
                    "recent_hits": [],
                    "first_seen": now_iso,
                    "last_seen": now_iso,
                }
                self.records[fp] = rec

            # Count meaningful manual/session checks (deduplicate bursts within 3s)
            recent = [ts for ts in rec["recent_hits"] if now_ts - ts <= 600]
            if not recent or (now_ts - recent[-1]) >= 3.0:
                rec["attempts"] += 1
                recent.append(now_ts)
            rec["recent_hits"] = recent[-60:]
            rec["last_seen"] = now_iso

            # Trim oldest records if > 80
            if len(self.records) > 80:
                oldest = sorted(self.records.items(), key=lambda kv: kv[1]["last_seen"])[:20]
                for k, _ in oldest:
                    del self.records[k]

    def snapshot(self) -> list:
        now_ts = time.time()
        with self.lock:
            items = []
            for rec in self.records.values():
                hits_10m = len([ts for ts in rec["recent_hits"] if now_ts - ts <= 600])
                items.append({
                    "id": rec["id"],
                    "country": rec["country"],
                    "country_code": rec["country_code"],
                    "city": rec["city"],
                    "device": rec["device"],
                    "ip_masked": rec["ip_masked"],
                    "attempts": rec["attempts"],
                    "hits_10m": hits_10m,
                    "first_seen": rec["first_seen"],
                    "last_seen": rec["last_seen"],
                    "risk": "suspicious" if hits_10m >= 18 else ("watch" if hits_10m >= 8 else "normal"),
                })
            items.sort(key=lambda x: x["last_seen"], reverse=True)
            return items[:MAX_PORTAL_ACCESS]


def build_security_summary(
    events_24h: list,
    active_sessions: list,
    portal_access: list,
) -> dict:
    now = utc_now()
    cut_15m = now - datetime.timedelta(minutes=15)
    cut_1h = now - datetime.timedelta(hours=1)
    cut_24h = now - datetime.timedelta(hours=24)

    attempts_15m = 0
    attempts_1h = 0
    attempts_24h = 0
    failed_24h = 0
    new_logins_24h = 0
    filtered_events = []

    for ev in events_24h:
        try:
            dt = datetime.datetime.fromisoformat(ev["received_at"].replace("Z", "+00:00"))
        except Exception:
            continue
        if dt < cut_24h:
            continue
        filtered_events.append(ev)
        ev_type = ev.get("type", "")
        if ev_type in ("otp_request", "web_otp", "failed_attempt"):
            attempts_24h += 1
            if dt >= cut_1h:
                attempts_1h += 1
            if dt >= cut_15m:
                attempts_15m += 1
        if ev_type == "failed_attempt":
            failed_24h += 1
        elif ev_type == "new_login":
            new_logins_24h += 1

    filtered_events.sort(key=lambda x: x["received_at"], reverse=True)
    filtered_events = filtered_events[:MAX_SECURITY_EVENTS]

    # Attach latest known device/country context from non-current sessions or recent login alerts
    latest_non_current = next((s for s in active_sessions if not s.get("current")), None)
    latest_login_ev = next(
        (e for e in filtered_events if e.get("country") and e.get("country") != "Unknown"),
        None,
    )

    countries_seen = []
    for src in (active_sessions, filtered_events, portal_access):
        for item in src:
            c = item.get("country", "")
            if c and c not in ("Unknown", "Local Network") and c not in countries_seen:
                countries_seen.append(c)

    nayagram_sessions = [
        s for s in active_sessions
        if s.get("is_nayagram_app") or s.get("client_type") == "nayagram_app"
    ]
    non_sync_sessions = [s for s in active_sessions if not s.get("current")]

    if failed_24h > 0 or attempts_15m >= 4:
        status = "alert"
    elif attempts_15m >= 2 or new_logins_24h > 0 or len(non_sync_sessions) > 3:
        status = "watch"
    else:
        status = "safe"

    return {
        "status": status,
        "attempts_15m": attempts_15m,
        "attempts_1h": attempts_1h,
        "attempts_24h": attempts_24h,
        "failed_24h": failed_24h,
        "new_logins_24h": new_logins_24h,
        "active_device_count": len(active_sessions),
        "nayagram_app": {
            "logged_in": len(nayagram_sessions) > 0,
            "session_count": len(nayagram_sessions),
            "devices": [
                {
                    "device": s.get("device", "Unknown Device"),
                    "os": s.get("os", ""),
                    "app": s.get("app", ""),
                    "app_name": s.get("app_name", ""),
                    "app_version": s.get("app_version", ""),
                    "version_code": s.get("version_code", ""),
                    "country": s.get("country", "Unknown"),
                    "last_active": s.get("last_active", ""),
                    "created_at": s.get("created_at", ""),
                }
                for s in nayagram_sessions[:5]
            ],
        },
        "countries": countries_seen[:8],
        "latest_device": (latest_login_ev["device"] if latest_login_ev else (latest_non_current["device"] if latest_non_current else "")),
        "latest_country": (latest_login_ev["country"] if latest_login_ev else (latest_non_current["country"] if latest_non_current else "")),
        "events": filtered_events,
        "active_sessions": active_sessions[:12],
        "portal_access": portal_access[:MAX_PORTAL_ACCESS],
    }


def build_payload(
    codes_list: list,
    ttl_minutes: int,
    security_events: list = None,
    active_sessions: list = None,
    portal_access: list = None,
) -> dict:
    cutoff = utc_now() - datetime.timedelta(minutes=ttl_minutes)
    filtered = []
    seen_ids = set()
    for item in codes_list:
        try:
            dt = datetime.datetime.fromisoformat(item["received_at"].replace("Z", "+00:00"))
        except Exception:
            continue
        if dt < cutoff:
            continue
        if item["id"] in seen_ids:
            continue
        seen_ids.add(item["id"])
        filtered.append(item)

    filtered.sort(key=lambda x: x["received_at"], reverse=True)
    filtered = filtered[:MAX_CODES]

    security = build_security_summary(
        security_events or [],
        active_sessions or [],
        portal_access or [],
    )

    return {
        "account": PUBLIC_ACCOUNT_LABEL,
        "source": "+42777",
        "ttl_minutes": ttl_minutes,
        "updated_at": iso_utc(utc_now()),
        "codes": filtered,
        "security": security,
    }


def payload_signature(payload: dict) -> tuple:
    codes_sig = tuple((c["id"], c["code"], c["received_at"]) for c in payload.get("codes", []))
    sec = payload.get("security") or {}
    ev_sig = tuple((e["id"], e.get("type"), e.get("country")) for e in sec.get("events", [])[:10])
    sess_sig = tuple((s.get("hash_id"), s.get("device"), s.get("country")) for s in sec.get("active_sessions", [])[:8])
    ng_app = sec.get("nayagram_app") or {}
    return (
        codes_sig,
        sec.get("status"),
        sec.get("attempts_15m"),
        sec.get("attempts_24h"),
        bool(ng_app.get("logged_in", False)),
        int(ng_app.get("session_count", 0)),
        ev_sig,
        sess_sig,
    )


def write_local_json(path: Path, payload: dict) -> bool:
    if path.exists():
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
            if (
                payload_signature(existing) == payload_signature(payload)
                and existing.get("account") == payload.get("account")
            ):
                return False
        except Exception:
            pass
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return True


def push_to_github_api(
    payload: dict,
    repo: str,
    token: str,
    branch: str = "main",
    file_path: str = "codes.json",
) -> bool:
    """Push updated codes.json to GitHub via Contents API with automatic 409 SHA conflict retry."""
    api_url = f"https://api.github.com/repos/{repo}/contents/{file_path}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "nayagram-otp-sync",
        "Content-Type": "application/json",
    }

    for attempt in range(2):
        sha = None
        try:
            req = urllib.request.Request(f"{api_url}?ref={branch}", headers=headers)
            with urllib.request.urlopen(req, timeout=15) as resp:
                current = json.loads(resp.read().decode("utf-8"))
                sha = current.get("sha")
                raw_existing = base64.b64decode(current.get("content", "")).decode("utf-8", errors="ignore")
                try:
                    existing_json = json.loads(raw_existing)
                    if payload_signature(existing_json) == payload_signature(payload):
                        return False
                except Exception:
                    pass
        except urllib.error.HTTPError as e:
            if e.code != 404:
                print(f"[warn] GitHub GET failed: HTTP {e.code}", flush=True)
                return False
        except Exception as e:
            print(f"[warn] GitHub GET error: {e}", flush=True)
            return False

        encoded = base64.b64encode((json.dumps(payload, indent=2) + "\n").encode("utf-8")).decode("ascii")
        body = {
            "message": "chore: update verification codes & security log",
            "content": encoded,
            "branch": branch,
        }
        if sha:
            body["sha"] = sha

        put_req = urllib.request.Request(
            api_url,
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="PUT",
        )
        try:
            with urllib.request.urlopen(put_req, timeout=15) as resp:
                if resp.status in (200, 201):
                    print(f"[sync] Published {len(payload['codes'])} active code(s) + security telemetry to GitHub", flush=True)
                    return True
        except urllib.error.HTTPError as e:
            if e.code == 409 and attempt == 0:
                print("[info] GitHub 409 SHA conflict, retrying with fresh SHA...", flush=True)
                continue
            print(f"[warn] GitHub PUT failed: HTTP {e.code}", flush=True)
            return False
        except Exception as e:
            print(f"[warn] GitHub PUT error: {e}", flush=True)
            return False
    return False


async def fetch_777000_snapshot(client: TelegramClient, ttl_minutes: int) -> tuple:
    """Fetches both active OTP codes (within TTL) and 24h security/attempt events from 777000."""
    now = utc_now()
    code_cutoff = now - datetime.timedelta(minutes=ttl_minutes)
    event_cutoff = now - datetime.timedelta(hours=24)
    codes = []
    sec_events = []

    async for msg in client.iter_messages(TELEGRAM_SERVICE_USER_ID, limit=50):
        if msg.sender_id != TELEGRAM_SERVICE_USER_ID:
            continue
        msg_dt = msg.date
        if msg_dt.tzinfo is None:
            msg_dt = msg_dt.replace(tzinfo=datetime.timezone.utc)
        if msg_dt < event_cutoff:
            break
        raw = msg.message or ""
        ev = parse_777000_security_event(msg.id, raw, msg_dt)
        sec_events.append(ev)

        if msg_dt >= code_cutoff:
            code = extract_otp_code(raw)
            if code:
                codes.append({
                    "id": f"tg_{msg.id}",
                    "code": code,
                    "received_at": iso_utc(msg_dt),
                    "source": "+42777",
                    "device": ev.get("device") or "",
                    "country": ev.get("country") or "",
                })
    return codes, sec_events


NAYAGRAM_EXPLICIT_NAMES = ("nayagram", "alapgram")
TELEGRAM_OFFICIAL_API_IDS = {4, 5, 6, 8, 2040, 2496, 2834, 21724}
NG_VERSION_RE = re.compile(r"\bNG\b", re.IGNORECASE)
VERSION_CODE_RE = re.compile(r"\((\d{2,10})\)")


def extract_version_code(app_ver: str) -> str:
    """Extracts numeric version code in parentheses e.g. '4.26.90 NG (41122)' -> '41122'."""
    if not app_ver:
        return ""
    m = VERSION_CODE_RE.search(app_ver)
    return m.group(1) if m else ""


def classify_session_client(app_name: str, app_ver: str, api_id: int, is_current: bool) -> tuple:
    """Accurately classifies a Telegram authorization WITHOUT ever faking or renaming Telegram's real app_name/version."""
    real_app = f"{app_name} {app_ver}".strip() or "Telegram"
    if is_current:
        return ("sync_server", False, real_app)

    name_low = (app_name or "").lower()
    ver_low = (app_ver or "").lower()

    # Genuine NayaGram Android builds always include 'NayaGram'/'AlapGram' in app_name OR 'NG' suffix in app_version (e.g. '4.26.90 NG (41122)')
    is_explicit_ng = any(kw in name_low or kw in ver_low for kw in NAYAGRAM_EXPLICIT_NAMES)
    has_ng_suffix = bool(NG_VERSION_RE.search(app_ver or ""))

    env_ng_id = os.environ.get("NAYAGRAM_APP_API_ID", "").strip()
    matches_env_id = env_ng_id.isdigit() and api_id and int(env_ng_id) == int(api_id)

    if is_explicit_ng or has_ng_suffix or (matches_env_id and (has_ng_suffix or is_explicit_ng)):
        return ("nayagram_app", True, real_app)

    if "telegram" in name_low or (api_id in TELEGRAM_OFFICIAL_API_IDS):
        return ("telegram_official", False, real_app)

    return ("other_app", False, real_app)


async def fetch_active_sessions(client: TelegramClient) -> list:
    """Fetches real active Telegram sessions with exact verbatim app_name, app_version, and version_code."""
    sessions = []
    try:
        res = await client(functions.account.GetAuthorizationsRequest())
        for auth in getattr(res, "authorizations", []) or []:
            device = clean_text_field(getattr(auth, "device_model", "") or "Unknown Device", 56)
            platform = clean_text_field(getattr(auth, "platform", "") or "", 32)
            sys_ver = clean_text_field(getattr(auth, "system_version", "") or "", 32)
            app_name = clean_text_field(getattr(auth, "app_name", "") or "Telegram", 48)
            app_ver = clean_text_field(getattr(auth, "app_version", "") or "", 48)
            country = clean_text_field(getattr(auth, "country", "") or "Unknown", 48)
            region = clean_text_field(getattr(auth, "region", "") or "", 48)
            ip_masked = mask_ip(getattr(auth, "ip", "") or "")
            is_current = bool(getattr(auth, "current", False))
            created_dt = getattr(auth, "date_created", None)
            active_dt = getattr(auth, "date_active", None)
            raw_hash = str(getattr(auth, "hash", 0))
            short_hash = hashlib.sha256(raw_hash.encode("utf-8")).hexdigest()[:10]

            os_str = f"{platform} {sys_ver}".strip()
            auth_api_id = int(getattr(auth, "api_id", 0) or 0)
            client_type, is_nayagram, real_app = classify_session_client(
                app_name, app_ver, auth_api_id, is_current
            )
            ver_code = extract_version_code(app_ver)

            sessions.append({
                "hash_id": short_hash,
                "device": device,
                "os": os_str,
                "app": real_app,
                "app_name": app_name,
                "app_version": app_ver,
                "version_code": ver_code,
                "client_type": client_type,
                "is_nayagram_app": is_nayagram,
                "country": country,
                "region": region,
                "ip_masked": ip_masked,
                "current": is_current,
                "created_at": iso_utc(created_dt) if created_dt else "",
                "last_active": iso_utc(active_dt) if active_dt else "",
            })
        sessions.sort(key=lambda s: (s["is_nayagram_app"], s["current"], s["last_active"]), reverse=True)
    except Exception as e:
        print(f"[warn] GetAuthorizations failed: {e}", flush=True)
    return sessions


class LiveState:
    def __init__(self, ttl_minutes: int):
        self.lock = threading.Lock()
        self.connected = False
        self.payload = build_payload([], ttl_minutes)
        self.portal_tracker = PortalAccessTracker()

    def update(self, payload: dict):
        with self.lock:
            self.payload = payload

    def snapshot(self) -> tuple:
        with self.lock:
            snap = dict(self.payload)
            sec = dict(snap.get("security") or {})
        sec["portal_access"] = self.portal_tracker.snapshot()
        snap["security"] = sec
        return self.connected, snap


def start_http_server(port: int, live_state: LiveState):
    """Serves health pings (GET & HEAD) and live /codes.json with CORS & portal access monitoring."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def _send_cors(self):
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Cache-Control", "no-store, max-age=0")

        def do_OPTIONS(self):
            self.send_response(204)
            self._send_cors()
            self.end_headers()

        def do_HEAD(self):
            self.send_response(200)
            self._send_cors()
            self.send_header("Content-Type", "application/json")
            self.end_headers()

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path in ("/codes.json", "/api/codes"):
                xff = self.headers.get("X-Forwarded-For", "") or self.client_address[0]
                ua = self.headers.get("User-Agent", "")
                cf_cc = self.headers.get("CF-IPCountry", "")
                # Track portal visitor non-blocking in a daemon thread
                threading.Thread(
                    target=live_state.portal_tracker.record_visit,
                    args=(xff, ua, cf_cc),
                    daemon=True,
                ).start()
                _, payload = live_state.snapshot()
                body = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
            else:
                connected, payload = live_state.snapshot()
                sec = payload.get("security") or {}
                health = {
                    "status": "ok",
                    "service": "nayagram-otp-sync",
                    "connected": connected,
                    "active_codes": len(payload.get("codes", [])),
                    "security_status": sec.get("status", "safe"),
                    "attempts_24h": sec.get("attempts_24h", 0),
                    "active_devices": sec.get("active_device_count", 0),
                    "updated_at": payload.get("updated_at"),
                }
                body = (json.dumps(health) + "\n").encode("utf-8")
            self.send_response(200)
            self._send_cors()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    print(f"[http] Listening on 0.0.0.0:{port} (/health, /codes.json)", flush=True)


async def run_once(api_id: int, api_hash: str, session_str: str, ttl_minutes: int, output_path: Path):
    client = TelegramClient(StringSession(session_str), api_id, api_hash)
    await client.connect()
    try:
        if not await client.is_user_authorized():
            print("[error] TELEGRAM_SESSION is invalid or revoked. Re-run Phone Session Setup.", file=sys.stderr)
            sys.exit(1)
        recent_codes, sec_events = await fetch_777000_snapshot(client, ttl_minutes)
        sessions = await fetch_active_sessions(client)
        payload = build_payload(recent_codes, ttl_minutes, sec_events, sessions, [])
        changed = write_local_json(output_path, payload)
        print(
            f"[once] Active codes: {len(payload['codes'])}, "
            f"24h attempts: {payload['security']['attempts_24h']}, "
            f"devices: {len(sessions)}, changed: {changed}",
            flush=True,
        )
    finally:
        await client.disconnect()


async def run_daemon(
    api_id: int,
    api_hash: str,
    session_str: str,
    ttl_minutes: int,
    output_path: Path,
    gh_token: str,
    gh_repo: str,
    gh_branch: str,
):
    live_state = LiveState(ttl_minutes)
    port_env = os.environ.get("PORT", "").strip()
    if port_env.isdigit():
        start_http_server(int(port_env), live_state)

    if not gh_token:
        print("[warn] GITHUB_TOKEN is not set! Codes will be served at /codes.json, but GitHub Pages will NOT auto-update until GITHUB_TOKEN is added.", flush=True)

    last_pushed_sig = None
    publish_lock = asyncio.Lock()

    async def sync_publish(codes_list: list, sec_events: list, sessions: list, force_check: bool = False):
        nonlocal last_pushed_sig
        async with publish_lock:
            portal_snap = live_state.portal_tracker.snapshot()
            payload = build_payload(codes_list, ttl_minutes, sec_events, sessions, portal_snap)
            live_state.update(payload)
            write_local_json(output_path, payload)
            sig = payload_signature(payload)
            if gh_token and gh_repo and (force_check or sig != last_pushed_sig):
                await asyncio.to_thread(push_to_github_api, payload, gh_repo, gh_token, gh_branch)
                last_pushed_sig = sig

    while True:
        client = TelegramClient(
            StringSession(session_str),
            api_id,
            api_hash,
            auto_reconnect=True,
            connection_retries=10,
            retry_delay=3,
        )
        poll_task = None
        try:
            await client.connect()
            if not await client.is_user_authorized():
                print("[error] TELEGRAM_SESSION is invalid or revoked. Re-run Phone Session Setup.", file=sys.stderr)
                sys.exit(1)

            live_state.connected = True
            active_codes, sec_events = await fetch_777000_snapshot(client, ttl_minutes)
            active_sessions = await fetch_active_sessions(client)
            last_auth_ts = time.time()
            await sync_publish(active_codes, sec_events, active_sessions, force_check=True)

            @client.on(events.NewMessage(from_users=TELEGRAM_SERVICE_USER_ID))
            async def on_telegram_service_message(event):
                nonlocal active_sessions, last_auth_ts
                if event.sender_id != TELEGRAM_SERVICE_USER_ID:
                    return
                raw = event.raw_text or ""
                msg_dt = event.message.date or utc_now()
                ev = parse_777000_security_event(event.message.id, raw, msg_dt)
                sec_events.insert(0, ev)
                code = extract_otp_code(raw)
                if code:
                    entry = {
                        "id": f"tg_{event.message.id}",
                        "code": code,
                        "received_at": iso_utc(msg_dt),
                        "source": "+42777",
                        "device": ev.get("device") or "",
                        "country": ev.get("country") or "",
                    }
                    active_codes.insert(0, entry)
                    print(f"[live] Instant +42777 OTP received at {entry['received_at']}", flush=True)
                else:
                    print(f"[live] Security alert ({ev['type']}) from {ev['country']} / {ev['device']}", flush=True)
                    # Refresh active Telegram sessions immediately on login alerts
                    active_sessions = await fetch_active_sessions(client)
                    last_auth_ts = time.time()
                await sync_publish(active_codes, sec_events, active_sessions)

            async def safety_poll_loop():
                """Checks +42777 every 10s & active sessions every 30s so zero events are missed."""
                nonlocal active_sessions, last_auth_ts
                while True:
                    await asyncio.sleep(DAEMON_POLL_SECONDS)
                    try:
                        if not client.is_connected():
                            continue
                        fresh_codes, fresh_events = await fetch_777000_snapshot(client, ttl_minutes)
                        active_codes[:] = fresh_codes
                        sec_events[:] = fresh_events
                        if time.time() - last_auth_ts >= AUTH_REFRESH_SECONDS:
                            active_sessions = await fetch_active_sessions(client)
                            last_auth_ts = time.time()
                        await sync_publish(active_codes, sec_events, active_sessions)
                    except Exception as poll_err:
                        print(f"[warn] Safety poll error: {poll_err}", flush=True)

            poll_task = asyncio.create_task(safety_poll_loop())
            print("[daemon] Connected 24/7 — instant +42777 OTP + Security Monitor active.", flush=True)
            await client.run_until_disconnected()
        except Exception as e:
            print(f"[warn] Daemon disconnected ({e}); reconnecting in 5 seconds...", flush=True)
        finally:
            live_state.connected = False
            if poll_task:
                poll_task.cancel()
            try:
                await client.disconnect()
            except Exception:
                pass
        await asyncio.sleep(5)


def main():
    parser = argparse.ArgumentParser(description="NayaGram +42777 OTP Sync & Security Monitor")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--once", action="store_true", help="Fetch recent codes & security snapshot once")
    group.add_argument("--daemon", action="store_true", help="Listen 24/7 in real time and publish via GitHub API")
    parser.add_argument("--output", default="codes.json", help="Path to local codes.json")
    args = parser.parse_args()

    api_id_raw = os.environ.get("TELEGRAM_API_ID", "").strip()
    api_hash = os.environ.get("TELEGRAM_API_HASH", "").strip()
    session_str = os.environ.get("TELEGRAM_SESSION", "").strip()
    ttl_minutes = int(os.environ.get("OTP_TTL_MINUTES", str(DEFAULT_TTL_MINUTES)))
    gh_token = os.environ.get("GITHUB_TOKEN", "").strip()
    gh_repo = os.environ.get("GITHUB_REPOSITORY", "NayaGramPlatform/ALAPGRAM").strip()
    gh_branch = os.environ.get("GITHUB_BRANCH", "main").strip()

    if not api_id_raw or not api_hash:
        print("[error] TELEGRAM_API_ID and TELEGRAM_API_HASH must be set.", file=sys.stderr)
        sys.exit(1)

    if not session_str:
        print("[info] TELEGRAM_SESSION is not configured yet. Run Phone Session Setup first.", flush=True)
        sys.exit(0)

    api_id = int(api_id_raw)
    if args.daemon:
        asyncio.run(run_daemon(api_id, api_hash, session_str, ttl_minutes, Path(args.output), gh_token, gh_repo, gh_branch))
    else:
        asyncio.run(run_once(api_id, api_hash, session_str, ttl_minutes, Path(args.output)))


if __name__ == "__main__":
    main()
