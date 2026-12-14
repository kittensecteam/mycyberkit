#!/usr/bin/env python3
"""
mycyberkit (STRANGER)
THIS TOOL IS BUILD BY THE STRANGER FROM KITTENSECTEAM.

A local web app, cross-platform on Termux, Parrot OS, Kali Linux and Arch
Linux, with four tools:
  - CHECK LEAKED EMAIL          : checks an email against Have I Been Pwned -
                                   clearly credited as required by HIBP's own
                                   terms, using a user-supplied HIBP API key
  - CHECK USERNAME               : checks a username against a large curated
                                   list of real platforms (not a fabricated
                                   "100,000 sites" number - see the README)
  - METADATA / EXIF EXTRACTOR    : real EXIF/GPS data from photos and
                                   document info from PDFs, plus a SHA-256
                                   hash of the file
  - IP GEOLOCATION & ASN LOOKUP  : city/country/timezone/ISP/ASN for an IP
                                   or hostname, with clear invalid-IP detection

This tool only reads information that is already public. It does not
download, edit or store anyone else's data, and the email breach check
never stores or hides which service (Have I Been Pwned) it uses.
"""

import sys
import subprocess
import importlib
import importlib.util
import os
import io
import uuid
import hashlib
import threading
import traceback
import webbrowser
import socket
import ipaddress
import concurrent.futures
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Auto-install dependencies
# ---------------------------------------------------------------------------
REQUIRED = ["flask", "requests", "certifi"]
OPTIONAL = ["pillow", "pypdf"]
IMPORT_NAMES = {"pillow": "PIL", "pypdf": "pypdf"}
IS_TERMUX = os.path.exists("/data/data/com.termux")


def _pip_install(pkgs):
    try:
        subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", *pkgs], check=True)
        return True
    except subprocess.CalledProcessError:
        try:
            subprocess.run([sys.executable, "-m", "pip", "install", "--quiet",
                             "--break-system-packages", *pkgs], check=True)
            return True
        except subprocess.CalledProcessError:
            return False


def ensure_packages():
    missing = [p for p in REQUIRED if importlib.util.find_spec(IMPORT_NAMES.get(p, p)) is None]
    if missing:
        print(f"\033[1;32m[+] Installing required packages: {', '.join(missing)}\033[0m")
        if not _pip_install(missing):
            print(f"\033[1;31m[!] Could not install required packages: {', '.join(missing)}. "
                  f"The tool cannot start without these.\033[0m")
            sys.exit(1)
        print("\033[1;32m[+] Required packages installed\033[0m\n")

    missing_opt = [p for p in OPTIONAL if importlib.util.find_spec(IMPORT_NAMES.get(p, p)) is None]
    if not missing_opt:
        return

    # Pillow has no prebuilt wheel for Termux's architecture on PyPI, so
    # `pip install pillow` tries (and fails) to compile it from source.
    # Termux instead ships a ready-built package via `pkg`.
    if IS_TERMUX and "pillow" in missing_opt:
        print("\033[1;32m[+] Installing python-pillow via pkg "
              "(Termux has no PyPI wheel for Pillow)...\033[0m")
        try:
            subprocess.run(["pkg", "install", "-y", "python-pillow"], check=False,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except FileNotFoundError:
            pass
        if importlib.util.find_spec("PIL") is not None:
            missing_opt.remove("pillow")
        else:
            print("\033[1;33m[!] python-pillow via pkg failed too - "
                  "image/EXIF metadata will be unavailable.\033[0m")

    if missing_opt:
        print(f"\033[1;32m[+] Installing optional packages: {', '.join(missing_opt)}\033[0m")
        if not _pip_install(missing_opt):
            print(f"\033[1;33m[!] Could not install: {', '.join(missing_opt)}. "
                  f"That feature will be disabled, but the rest of the tool "
                  f"will still run.\033[0m")
    print()


ensure_packages()

from flask import Flask, request, jsonify, Response  # noqa: E402
import requests  # noqa: E402
import certifi  # noqa: E402

try:
    from PIL import Image, ExifTags  # noqa: E402
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False

try:
    from pypdf import PdfReader  # noqa: E402
    PYPDF_AVAILABLE = True
except ImportError:
    PYPDF_AVAILABLE = False

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 300 * 1024 * 1024

CA_BUNDLE = certifi.where()
HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
    ),
}

R = "\033[1;31m"
G = "\033[1;32m"
B = "\033[1;34m"
C = "\033[1;36m"
N = "\033[0m"

BANNER = r"""
 ____ _____ ____      _    _   _  ____ _____ ____
/ ___|_   _|  _ \    / \  | \ | |/ ___| ____|  _ \
\___ \ | | | |_) |  / _ \ |  \| | |  _|  _| | |_) |
 ___) || | |  _ <  / ___ \| |\  | |_| | |___|  _ <
|____/ |_| |_| \_\/_/   \_\_| \_|\____|_____|_| \_\
"""


def log(msg, color=G):
    print(f"{color}{msg}{N}")


def http_get(url, timeout=10, allow_redirects=True):
    return requests.get(url, timeout=timeout, headers=HEADERS, verify=CA_BUNDLE,
                         allow_redirects=allow_redirects)


# ---------------------------------------------------------------------------
# IP Geolocation & ASN Lookup (ip-api.com, free, no key required)
# ---------------------------------------------------------------------------
def ip_geolocate(target):
    target = (target or "").strip()
    if not target:
        return None, "Enter an IP address or hostname."
    try:
        ipaddress.ip_address(target)
        ip = target
    except ValueError:
        try:
            ip = socket.gethostbyname(target)
        except socket.gaierror:
            return None, "Invalid IP address or hostname."

    try:
        r = http_get(
            f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,"
            "region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,"
            "mobile,proxy,hosting,query",
            timeout=8,
        )
        data = r.json()
    except Exception as e:
        return None, f"Lookup failed: {e}"

    if data.get("status") != "success":
        return None, data.get("message") or "Invalid IP address."

    flags = []
    if data.get("proxy"):
        flags.append("Known VPN / proxy / Tor exit node")
    if data.get("hosting"):
        flags.append("Datacenter / hosting provider IP (not a residential connection)")
    if data.get("mobile"):
        flags.append("Mobile carrier network")
    data["flags"] = flags
    return data, None


# ---------------------------------------------------------------------------
# Username Check - a curated list of REAL platforms. Deliberately not a
# fabricated "100,000 sites" number: real OSINT tools (Sherlock, Maigret)
# cover a few hundred for the same reason there aren't more reliably
# checkable sites. "low" confidence sites are heavily JS-rendered and can
# occasionally be wrong - still shown, but clearly marked.
# ---------------------------------------------------------------------------
USERNAME_SITES = [
    ("GitHub", "https://github.com/{}", "status404", None, "high"),
    ("GitLab", "https://gitlab.com/{}", "status404", None, "high"),
    ("Bitbucket", "https://bitbucket.org/{}/", "status404", None, "high"),
    ("SourceForge", "https://sourceforge.net/u/{}/profile/", "status404", None, "high"),
    ("npm", "https://www.npmjs.com/~{}", "status404", None, "high"),
    ("PyPI", "https://pypi.org/user/{}/", "status404", None, "high"),
    ("Docker Hub", "https://hub.docker.com/u/{}", "status404", None, "low"),
    ("CodePen", "https://codepen.io/{}", "status404", None, "high"),
    ("Dev.to", "https://dev.to/{}", "status404", None, "high"),
    ("Keybase", "https://keybase.io/{}", "status404", None, "high"),
    ("CodeForces", "https://codeforces.com/profile/{}", "status404", None, "high"),
    ("Launchpad", "https://launchpad.net/~{}", "status404", None, "high"),
    ("Read the Docs", "https://readthedocs.org/profiles/{}/", "status404", None, "high"),
    ("Vimeo", "https://vimeo.com/{}", "status404", None, "high"),
    ("Trello", "https://trello.com/{}", "status404", None, "high"),
    ("Unsplash", "https://unsplash.com/@{}", "status404", None, "high"),
    ("Genius", "https://genius.com/{}", "status404", None, "high"),
    ("SlideShare", "https://www.slideshare.net/{}", "status404", None, "high"),
    ("Issuu", "https://issuu.com/{}", "status404", None, "high"),
    ("Letterboxd", "https://letterboxd.com/{}/", "status404", None, "high"),
    ("Last.fm", "https://www.last.fm/user/{}", "status404", None, "high"),
    ("Ko-fi", "https://ko-fi.com/{}", "status404", None, "high"),
    ("Disqus", "https://disqus.com/by/{}/", "status404", None, "high"),
    ("Wikipedia (user page)", "https://en.wikipedia.org/wiki/User:{}", "status404", None, "high"),
    ("MyAnimeList", "https://myanimelist.net/profile/{}", "status404", None, "high"),
    ("AO3 (Archive of Our Own)", "https://archiveofourown.org/users/{}", "status404", None, "high"),
    ("Etsy Shop", "https://www.etsy.com/shop/{}", "status404", None, "high"),
    ("eBay Store", "https://www.ebay.com/str/{}", "status404", None, "high"),
    ("Gravatar", "https://gravatar.com/{}", "status404", None, "high"),
    ("Imgur", "https://imgur.com/user/{}", "status404", None, "high"),
    ("Chess.com", "https://www.chess.com/member/{}", "status404", None, "high"),
    ("Lichess", "https://lichess.org/@/{}", "status404", None, "high"),
    ("Kaggle", "https://www.kaggle.com/{}", "status404", None, "low"),
    ("Replit", "https://replit.com/@{}", "status404", None, "low"),
    ("HackerRank", "https://www.hackerrank.com/{}", "status404", None, "low"),
    ("LeetCode", "https://leetcode.com/{}/", "status404", None, "low"),
    ("Flickr", "https://www.flickr.com/people/{}/", "status404", None, "high"),
    ("Giphy", "https://giphy.com/{}", "status404", None, "low"),
    ("500px", "https://500px.com/p/{}", "status404", None, "low"),
    ("Patreon", "https://www.patreon.com/{}", "status404", None, "high"),
    ("Linktree", "https://linktr.ee/{}", "status404", None, "low"),
    ("Polywork", "https://www.polywork.com/{}", "status404", None, "low"),
    ("ArtStation", "https://www.artstation.com/{}", "status404", None, "low"),
    ("SoundCloud", "https://soundcloud.com/{}", "status404", None, "low"),
    ("Pinterest", "https://www.pinterest.com/{}/", "status404", None, "low"),
    ("DeviantArt", "https://www.deviantart.com/{}", "status404", None, "low"),
    ("Quora", "https://www.quora.com/profile/{}", "status404", None, "low"),
    ("Wattpad", "https://www.wattpad.com/user/{}", "status404", None, "low"),
    ("Fiverr", "https://www.fiverr.com/{}", "status404", None, "low"),
    ("Cameo", "https://www.cameo.com/{}", "status404", None, "low"),
    ("Houzz", "https://www.houzz.com/user/{}", "status404", None, "low"),
    ("Steam (custom URL)", "https://steamcommunity.com/id/{}",
     "text", "the specified profile could not be found", "high"),
    ("Telegram", "https://t.me/{}", "text", "if you have telegram", "low"),
    ("Medium", "https://medium.com/@{}", "status404", None, "low"),
    ("Twitch", "https://www.twitch.tv/{}", "status404", None, "low"),
    ("Instagram", "https://www.instagram.com/{}/", "status404", None, "low"),
    ("TikTok", "https://www.tiktok.com/@{}", "status404", None, "low"),
    ("Threads", "https://www.threads.net/@{}", "status404", None, "low"),
    ("X (Twitter)", "https://x.com/{}", "status404", None, "low"),
    ("Reddit", "https://www.reddit.com/user/{}/about.json", "json404", None, "high"),
    ("WordPress.com", "https://{}.wordpress.com/", "status404", None, "high"),
    ("Blogspot", "https://{}.blogspot.com/", "status404", None, "high"),
    ("Substack", "https://{}.substack.com/", "status404", None, "high"),
    ("Tumblr", "https://{}.tumblr.com/", "status404", None, "high"),
    ("LiveJournal", "https://{}.livejournal.com/", "status404", None, "high"),
    ("Bandcamp", "https://{}.bandcamp.com/", "status404", None, "high"),
    ("itch.io", "https://{}.itch.io/", "status404", None, "high"),
    ("Carrd", "https://{}.carrd.co/", "status404", None, "high"),
    ("Gumroad", "https://{}.gumroad.com/", "status404", None, "high"),
    ("Mastodon (mastodon.social)", "https://mastodon.social/@{}", "status404", None, "high"),
    ("Codeberg", "https://codeberg.org/{}", "status404", None, "high"),
    ("SourceHut", "https://sr.ht/~{}", "status404", None, "high"),
    ("Observable", "https://observablehq.com/@{}", "status404", None, "high"),
    ("Glitch", "https://glitch.com/@{}", "status404", None, "high"),
    ("Sketchfab", "https://sketchfab.com/{}", "status404", None, "high"),
    ("Newgrounds", "https://{}.newgrounds.com/", "status404", None, "high"),
    ("Scratch", "https://scratch.mit.edu/users/{}/", "status404", None, "high"),
    ("Pastebin", "https://pastebin.com/u/{}", "status404", None, "high"),
    ("Trakt.tv", "https://trakt.tv/users/{}", "status404", None, "high"),
    ("Behance", "https://www.behance.net/{}", "status404", None, "low"),
    ("Dribbble", "https://dribbble.com/{}", "status404", None, "low"),
    ("ProductHunt", "https://www.producthunt.com/@{}", "status404", None, "low"),
    ("AngelList/Wellfound", "https://wellfound.com/u/{}", "status404", None, "low"),
    ("HackerOne", "https://hackerone.com/{}", "status404", None, "low"),
    ("TryHackMe", "https://tryhackme.com/p/{}", "status404", None, "low"),
    ("Codecademy", "https://www.codecademy.com/profiles/{}", "status404", None, "low"),
    ("freeCodeCamp", "https://www.freecodecamp.org/{}", "status404", None, "low"),
    ("OpenSea", "https://opensea.io/{}", "status404", None, "low"),
    ("LinkedIn", "https://www.linkedin.com/in/{}/", "status404", None, "low"),
]


def _check_one_username(site, username, timeout=6):
    name, template, check_type, extra, confidence = site
    url = template.format(username)
    try:
        r = http_get(url, timeout=timeout)
    except Exception:
        return {"site": name, "url": url, "exists": None, "confidence": confidence}

    exists = None
    try:
        if check_type == "status404":
            exists = r.status_code not in (404, 410) and r.status_code < 400
        elif check_type == "text":
            exists = extra not in r.text.lower()
        elif check_type == "json404":
            try:
                exists = "error" not in r.json()
            except Exception:
                exists = None
    except Exception:
        exists = None

    return {"site": name, "url": url, "exists": exists, "confidence": confidence}


USERNAME_JOBS = {}
USERNAME_JOBS_LOCK = threading.Lock()


def run_username_job(job_id, username):
    j = USERNAME_JOBS[job_id]
    checked = 0

    def cancel_check():
        with USERNAME_JOBS_LOCK:
            return j.get("cancel_requested", False)

    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as ex:
        futures = {ex.submit(_check_one_username, site, username): site for site in USERNAME_SITES}
        try:
            for fut in concurrent.futures.as_completed(futures):
                checked += 1
                try:
                    res = fut.result()
                except Exception:
                    res = None
                with USERNAME_JOBS_LOCK:
                    j["checked"] = checked
                    if res and res["exists"] is True:
                        j["found"].append(res)
                if res:
                    log(f"    [username] {'FOUND' if res['exists'] else '--'}  {res['site']}",
                        R if res["exists"] else G)
                if cancel_check():
                    break
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

    with USERNAME_JOBS_LOCK:
        j["done"] = True
        j["cancelled"] = j.get("cancel_requested", False)
    log(f"[+] Username check done: {j['checked']}/{j['total']} sites checked, "
        f"{len(j['found'])} match(es) for '{username}'")


# ---------------------------------------------------------------------------
# Metadata / EXIF Extractor
# ---------------------------------------------------------------------------
def _gps_to_decimal(coord, ref):
    try:
        degrees, minutes, seconds = (float(c) for c in coord)
        dec = degrees + minutes / 60 + seconds / 3600
        if ref in ("S", "W"):
            dec = -dec
        return round(dec, 6)
    except Exception:
        return None


def extract_image_metadata(data: bytes):
    img = Image.open(io.BytesIO(data))
    result = {"format": img.format, "size": f"{img.width}x{img.height}", "mode": img.mode, "exif": {}}

    exif_raw = img.getexif()
    if not exif_raw:
        return result

    for tag_id, value in exif_raw.items():
        if tag_id == 0x8825:
            continue
        tag = ExifTags.TAGS.get(tag_id, str(tag_id))
        try:
            result["exif"][tag] = str(value)
        except Exception:
            continue

    gps_ifd = exif_raw.get_ifd(0x8825)
    if gps_ifd:
        gps = {ExifTags.GPSTAGS.get(k, k): v for k, v in gps_ifd.items()}
        lat = lon = None
        if "GPSLatitude" in gps and "GPSLatitudeRef" in gps:
            lat = _gps_to_decimal(gps["GPSLatitude"], gps["GPSLatitudeRef"])
        if "GPSLongitude" in gps and "GPSLongitudeRef" in gps:
            lon = _gps_to_decimal(gps["GPSLongitude"], gps["GPSLongitudeRef"])
        if lat is not None and lon is not None:
            result["gps"] = {"lat": lat, "lon": lon,
                              "maps_url": f"https://www.google.com/maps?q={lat},{lon}"}

    return result


def extract_pdf_metadata(data: bytes):
    reader = PdfReader(io.BytesIO(data))
    meta = reader.metadata or {}
    info = {}
    for k, v in meta.items():
        try:
            info[k.lstrip("/")] = str(v)
        except Exception:
            continue
    return {"pages": len(reader.pages), "info": info}


def _flag_timestamp_tamper(exif):
    """Compares EXIF's original-capture time against the modified/software
    time, a standard forensic signal that a photo was edited after it was
    taken. This only flags a discrepancy - it doesn't prove tampering."""
    notes = []
    original = exif.get("DateTimeOriginal")
    modified = exif.get("DateTime")
    if original and modified and original != modified:
        notes.append(f"Capture time ({original}) differs from modified time "
                      f"({modified}) - the file was saved/edited after it was taken.")
    if exif.get("Software"):
        notes.append(f"Editing software recorded in EXIF: {exif['Software']}")
    return notes


def build_metadata_report(result):
    lines = [
        "=== METADATA EXTRACTION REPORT ===",
        f"Generated (UTC): {datetime.now(timezone.utc).isoformat()}",
        f"Filename: {result.get('filename')}",
        f"File type: {result.get('type')}",
        f"Size: {result.get('size_bytes')} bytes",
        f"MD5:    {result.get('md5')}",
        f"SHA-1:  {result.get('sha1')}",
        f"SHA-256:{result.get('sha256')}",
    ]
    if result.get("gps"):
        g = result["gps"]
        lines.append(f"GPS: {g['lat']}, {g['lon']} ({g['maps_url']})")
    if result.get("exif"):
        lines.append("EXIF fields:")
        for k, v in result["exif"].items():
            lines.append(f"  {k}: {v}")
    if result.get("tamper_notes"):
        lines.append("Notes:")
        for n in result["tamper_notes"]:
            lines.append(f"  - {n}")
    if result.get("info"):
        lines.append(f"PDF pages: {result.get('pages')}")
        lines.append("PDF document info:")
        for k, v in result["info"].items():
            lines.append(f"  {k}: {v}")
    lines.append("=== END REPORT ===")
    return "\n".join(lines)


def extract_file_metadata(filename: str, data: bytes):
    base = {
        "filename": filename, "size_bytes": len(data),
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    ext = (filename.rsplit(".", 1)[-1] if "." in filename else "").lower()

    if ext == "pdf" or data[:4] == b"%PDF":
        if not PYPDF_AVAILABLE:
            base["type"] = "PDF"
            base["error"] = "pypdf is not installed, so PDF metadata can't be read right now."
            return base
        base["type"] = "PDF"
        base.update(extract_pdf_metadata(data))
        base["report"] = build_metadata_report(base)
        return base

    if not PIL_AVAILABLE:
        base["type"] = "Unknown"
        base["error"] = ("Pillow is not installed, so image metadata can't be read right now. "
                          + ("Run: pkg install python-pillow" if IS_TERMUX else "Run: pip install pillow"))
        return base
    try:
        base["type"] = "Image"
        base.update(extract_image_metadata(data))
        base["tamper_notes"] = _flag_timestamp_tamper(base.get("exif", {}))
        base["report"] = build_metadata_report(base)
        return base
    except Exception as e:
        base["type"] = "Unknown"
        base["error"] = f"Could not parse this file as an image or PDF: {e}"
        return base


# ---------------------------------------------------------------------------
# Email Breach Check - Have I Been Pwned (clearly credited, per HIBP's own
# terms). Requires the user's own HIBP API key: HIBP stopped free anonymous
# lookups specifically to curb hidden, unattributed bulk querying.
# ---------------------------------------------------------------------------
def check_email_breaches(email, api_key):
    if not api_key:
        return None, "A Have I Been Pwned API key is required (get one at haveibeenpwned.com/API/Key)."
    try:
        r = requests.get(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
            headers={"hibp-api-key": api_key, "User-Agent": HEADERS["User-Agent"]},
            params={"truncateResponse": "false"},
            timeout=10, verify=CA_BUNDLE,
        )
    except requests.exceptions.RequestException as e:
        return None, f"Could not reach Have I Been Pwned: {e}"

    if r.status_code == 404:
        return {"breaches": []}, None
    if r.status_code == 401:
        return None, "Have I Been Pwned rejected the API key (invalid or expired)."
    if r.status_code == 429:
        return None, "Rate limited by Have I Been Pwned - wait a moment and try again."
    if r.status_code != 200:
        return None, f"Have I Been Pwned returned HTTP {r.status_code}."

    try:
        data = r.json()
    except Exception:
        return None, "Could not parse Have I Been Pwned's response."
    return {"breaches": data}, None


# ---------------------------------------------------------------------------
# Global error handler
# ---------------------------------------------------------------------------
@app.errorhandler(Exception)
def handle_error(e):
    traceback.print_exc()
    return jsonify({"error": f"{type(e).__name__}: {e}"}), 500


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/")
def home():
    return Response(INDEX_HTML, mimetype="text/html")


def build_ip_report(data):
    lines = [
        "=== IP GEOLOCATION REPORT ===",
        f"Generated (UTC): {datetime.now(timezone.utc).isoformat()}",
        f"IP: {data.get('query')}",
        f"Reverse DNS: {data.get('reverse') or '(none)'}",
        f"Location: {data.get('city')}, {data.get('regionName')}, {data.get('country')} ({data.get('countryCode')})",
        f"ZIP: {data.get('zip')}",
        f"Coordinates: {data.get('lat')}, {data.get('lon')}",
        f"Timezone: {data.get('timezone')}",
        f"ISP: {data.get('isp')}",
        f"Organization: {data.get('org')}",
        f"ASN: {data.get('as')} ({data.get('asname')})",
    ]
    if data.get("flags"):
        lines.append("Flags: " + "; ".join(data["flags"]))
    lines.append("=== END REPORT ===")
    return "\n".join(lines)


@app.route("/api/ip_lookup", methods=["POST"])
def ip_lookup():
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    result, error = ip_geolocate(target)
    if error:
        log(f"[!] IP lookup failed for '{target}': {error}", R)
        return jsonify({"error": error}), 400
    if result.get("flags"):
        log(f"[!] Flags for {result['query']}: {', '.join(result['flags'])}", R)
    log(f"[+] IP lookup: {result['query']} -> {result.get('city')}, {result.get('country')}")
    result["report"] = build_ip_report(result)
    return jsonify(result)


@app.route("/api/username/start", methods=["POST"])
def username_start():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    if not username:
        return jsonify({"error": "Enter a username"}), 400
    job_id = uuid.uuid4().hex
    with USERNAME_JOBS_LOCK:
        USERNAME_JOBS[job_id] = {
            "username": username, "checked": 0, "total": len(USERNAME_SITES),
            "found": [], "done": False, "cancel_requested": False, "cancelled": False,
        }
    log(f"[+] Checking username '{username}' across {len(USERNAME_SITES)} sites...")
    th = threading.Thread(target=run_username_job, args=(job_id, username), daemon=True)
    th.start()
    return jsonify({"job_id": job_id, "total": len(USERNAME_SITES)})


@app.route("/api/username/progress/<job_id>")
def username_progress(job_id):
    with USERNAME_JOBS_LOCK:
        j = USERNAME_JOBS.get(job_id)
        if not j:
            return jsonify({"error": "Unknown job id"}), 404
        return jsonify(dict(j))


@app.route("/api/username/cancel/<job_id>", methods=["POST"])
def username_cancel(job_id):
    with USERNAME_JOBS_LOCK:
        j = USERNAME_JOBS.get(job_id)
        if not j:
            return jsonify({"error": "Unknown job id"}), 404
        j["cancel_requested"] = True
    log(f"[!] Stop requested for username job {job_id}", B)
    return jsonify({"ok": True})


@app.route("/api/metadata_extract", methods=["POST"])
def metadata_extract():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
    f = request.files["file"]
    filename = f.filename or "upload"
    data = f.read()
    log(f"[+] Extracting metadata from: {filename}")
    result = extract_file_metadata(filename, data)
    if result.get("gps"):
        log(f"[!] GPS location found in {filename}: {result['gps']['lat']}, {result['gps']['lon']}", R)
    if "error" in result:
        log(f"[!] {result['error']}", R)
    else:
        log(f"[+] Metadata extracted from {filename} ({result.get('type')})")
    return jsonify(result)


def build_breach_report(email, breaches):
    lines = [
        "=== EMAIL BREACH CHECK REPORT ===",
        f"Generated (UTC): {datetime.now(timezone.utc).isoformat()}",
        f"Email: {email}",
        f"Source: Have I Been Pwned (haveibeenpwned.com)",
        f"Breaches found: {len(breaches)}",
    ]
    for b in breaches:
        lines.append(f"- {b.get('Name') or b.get('Title')} ({b.get('BreachDate', 'date unknown')})")
        if b.get("DataClasses"):
            lines.append(f"    Data exposed: {', '.join(b['DataClasses'])}")
    lines.append("=== END REPORT ===")
    return "\n".join(lines)


@app.route("/api/email_breach_check", methods=["POST"])
def email_breach_check():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip()
    api_key = (data.get("api_key") or "").strip()
    if not email:
        return jsonify({"error": "Enter an email address"}), 400
    log(f"[+] Checking breach status for {email} (via Have I Been Pwned)")
    result, error = check_email_breaches(email, api_key)
    if error:
        log(f"[!] {error}", R)
        return jsonify({"error": error}), 400
    if result["breaches"]:
        log(f"[!] {email} found in {len(result['breaches'])} breach(es)", R)
    else:
        log(f"[+] {email} not found in any known breach")
    result["report"] = build_breach_report(email, result["breaches"])
    return jsonify(result)


# ---------------------------------------------------------------------------
# Frontend (single page, no external CDN - works fully offline)
# ---------------------------------------------------------------------------
USERNAME_SITE_COUNT = len(USERNAME_SITES)

INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>STRANGER</title>
<style>
  :root{
    --bg1:#000000; --bg2:#050807; --bg3:#000000;
    --panel:rgba(10,20,14,0.5); --border:rgba(57,255,120,0.28);
    --text:#eafff0; --muted:#8fb39f;
    --accent1:#39ff6a; --accent2:#00e676;
    --bad:#ff4d4d; --good:#3ddc84;
  }
  *{box-sizing:border-box;}
  html,body{height:100%;}
  body{
    margin:0; min-height:100vh; color:var(--text);
    font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
    padding:56px 16px 60px; position:relative; overflow-x:hidden;
    background:
      radial-gradient(1000px 500px at 0% 50%, rgba(255,40,40,.10), transparent 55%),
      radial-gradient(1000px 500px at 100% 50%, rgba(255,40,40,.10), transparent 55%),
      linear-gradient(180deg, var(--bg1), var(--bg2) 45%, var(--bg3));
    background-attachment:fixed;
  }
  .sidecol{
    position:fixed; top:0; bottom:0; width:60px; z-index:0; pointer-events:none;
    font-family:'Courier New',monospace; font-size:12px; line-height:1.4;
    color:rgba(57,255,106,0.18); white-space:pre; overflow:hidden; padding-top:40px;
  }
  .sidecol.left{left:0; text-align:left; padding-left:10px;}
  .sidecol.right{right:0; text-align:right; padding-right:10px;}
  .content{position:relative; z-index:1;}

  .statusbar{
    position:fixed; top:0; left:0; right:0; z-index:2; display:flex;
    justify-content:space-between; align-items:center; padding:10px 18px;
    font-family:'Courier New',monospace; font-size:11px; letter-spacing:1px;
    color:var(--muted); background:rgba(0,0,0,.35); backdrop-filter:blur(6px);
    border-bottom:1px solid var(--border);
  }
  .statusbar .dots{color:var(--accent1); letter-spacing:2px; margin-right:4px;}

  header{text-align:center; margin-bottom:34px;}
  header h1{
    font-family:'Courier New',monospace; font-weight:700;
    letter-spacing:14px; font-size:clamp(32px,8vw,60px); margin:0 0 14px;
    color:#f2fff6; display:inline-block;
    text-shadow:
      0 0 18px rgba(57,255,106,.4),
      2px 0 0 rgba(255,60,60,.5),
      -2px 0 0 rgba(0,220,255,.4);
  }
  header p{
    color:var(--muted); font-size:12px; letter-spacing:2px;
    text-transform:uppercase; margin:0; font-family:'Courier New',monospace;
  }

  .grid{
    display:grid; gap:18px; max-width:980px; margin:0 auto 30px;
    grid-template-columns:repeat(auto-fit,minmax(280px,1fr));
  }
  .card{
    background:var(--panel); border:1px solid var(--border); border-radius:20px;
    padding:34px 24px; backdrop-filter:blur(14px); cursor:pointer; transition:.18s;
    text-align:center;
  }
  .card:hover{border-color:rgba(57,255,106,.7); transform:translateY(-3px);
    box-shadow:0 10px 30px rgba(57,255,106,.15);}
  .card svg{width:50px; height:50px; margin-bottom:18px;}
  .card h3{margin:0 0 8px; font-size:17px; letter-spacing:1px;}
  .card p{margin:0; font-size:12px; color:var(--muted); line-height:1.5;}

  .panel{
    max-width:760px; margin:20px auto; background:var(--panel); border:1px solid var(--border);
    border-radius:20px; padding:26px; display:none; backdrop-filter:blur(14px);
  }
  .panel.active{display:block;}
  .panel h2{margin-top:0; font-size:18px; letter-spacing:1px;}
  .row{display:flex; gap:10px; flex-wrap:wrap; margin:16px 0; align-items:center;}
  input[type=text], input[type=file]{
    flex:1; min-width:200px; background:rgba(255,255,255,.05); border:1px solid var(--border);
    color:var(--text); padding:12px 14px; border-radius:12px; font-size:14px;
  }
  button.action{
    background:linear-gradient(135deg,var(--accent1),var(--accent2)); color:#06130b; border:none;
    padding:12px 20px; border-radius:12px; font-weight:700; cursor:pointer; font-size:14px;
  }
  button.action:disabled{opacity:.5; cursor:default;}
  button.back{
    background:transparent; color:var(--muted); border:1px solid var(--border);
    padding:8px 14px; border-radius:10px; cursor:pointer; font-size:12px; margin-bottom:14px;
  }
  button.stop{
    background:rgba(255,77,77,.15); border:1px solid rgba(255,77,77,.4); color:var(--bad);
    padding:8px 16px; border-radius:10px; font-weight:700; cursor:pointer; font-size:12px;
  }

  .result{margin-top:14px;}
  .section-title{
    font-size:12px; letter-spacing:1px; color:var(--muted); text-transform:uppercase;
    margin:18px 0 8px;
  }
  .finding{
    background:rgba(255,255,255,.04); border:1px solid var(--border); border-radius:12px;
    padding:12px 14px; margin-bottom:9px; display:flex; justify-content:space-between;
    align-items:center; gap:10px;
  }
  .finding .f-text{font-size:13px; word-break:break-all;}
  .finding .f-type{color:var(--accent1); font-size:11px; display:block; margin-bottom:3px; letter-spacing:.5px;}
  .copy-btn, .open-btn{
    background:rgba(255,255,255,.06); color:var(--text); border:1px solid var(--border);
    border-radius:10px; padding:7px 12px; font-size:11px; cursor:pointer; white-space:nowrap;
    text-decoration:none;
  }
  .status-badge{display:inline-block; padding:5px 14px; border-radius:999px; font-size:12px; font-weight:700; letter-spacing:.5px;}
  .status-vulnerable{background:rgba(255,77,77,.15); color:var(--bad);}
  .status-secure{background:rgba(61,220,132,.15); color:var(--good);}
  table.techtable{width:100%; border-collapse:collapse; margin-top:6px;}
  table.techtable td{padding:8px 10px; border-bottom:1px solid var(--border); font-size:13px;}
  table.techtable td:first-child{color:var(--muted); width:40%;}
  .progress-track{height:8px; background:rgba(255,255,255,.08); border-radius:999px; overflow:hidden; margin-top:10px;}
  .progress-fill{height:100%; background:linear-gradient(135deg,var(--accent1),var(--accent2)); transition:width .3s; width:0%;}
  .muted{color:var(--muted); font-size:12px; margin-top:8px; line-height:1.5;}
  .loading{color:var(--muted); font-size:13px;}
  .summary{font-size:13px; color:var(--text); margin-bottom:6px;}

  .ghbtn{
    display:flex; align-items:center; justify-content:center; gap:10px;
    max-width:320px; margin:10px auto 0; background:var(--panel); border:1px solid var(--border);
    border-radius:999px; padding:13px 26px; backdrop-filter:blur(14px);
    color:var(--text); text-decoration:none; font-weight:600; font-size:14px; transition:.18s;
  }
  .ghbtn:hover{border-color:rgba(57,255,106,.7); transform:translateY(-2px);}
  .ghbtn svg{width:20px; height:20px;}
</style>
</head>
<body>
<div class="statusbar">
  <span><span class="dots">&bull;&bull;&bull;</span>SECURE &bull; ONLINE &bull; v1.0.0</span>
  <span id="statusRight">LATENCY: --ms &bull; NODE: KITSUKI-01 &bull; LOCAL-ONLY</span>
</div>
<div class="sidecol left" id="sideLeft"></div>
<div class="sidecol right" id="sideRight"></div>

<div class="content">
<header>
  <h1>STRANGER</h1>
  <p>THIS TOOL IS BUILD BY THE STRANGER FROM KITTENSECTEAM.</p>
</header>

<div class="grid" id="home">
  <div class="card" onclick="showPanel('breach')">
    <svg viewBox="0 0 24 24" fill="none" stroke="url(#g1)" stroke-width="1.6"><defs>
      <linearGradient id="g1" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#39ff6a"/><stop offset="1" stop-color="#00c853"/></linearGradient>
    </defs><path d="M12 2l8 4v6c0 5-3.4 8.4-8 10-4.6-1.6-8-5-8-10V6l8-4z" stroke-linejoin="round"/><path d="M8.5 12l2.4 2.5L15.5 9.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
    <h3>CHECK LEAKED EMAIL</h3>
    <p>Check if your email is leaked</p>
  </div>
  <div class="card" onclick="showPanel('uname')">
    <svg viewBox="0 0 24 24" fill="none" stroke="url(#g2)" stroke-width="1.6"><defs>
      <linearGradient id="g2" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#39ff6a"/><stop offset="1" stop-color="#00c853"/></linearGradient>
    </defs><circle cx="9" cy="8" r="3.2"/><path d="M3.5 19c0-3 2.5-5.5 5.5-5.5S14.5 16 14.5 19" stroke-linecap="round"/><circle cx="17" cy="7" r="1.6"/><circle cx="19.5" cy="11" r="1.2"/><path d="M14.5 10.5l2.1-1.6M17 8.6l2 1.6" stroke-linecap="round"/></svg>
    <h3>CHECK USERNAME</h3>
    <p>Check username on __USERNAME_SITE_COUNT__+ real platforms</p>
  </div>
  <div class="card" onclick="showPanel('meta')">
    <svg viewBox="0 0 24 24" fill="none" stroke="url(#g3)" stroke-width="1.6"><defs>
      <linearGradient id="g3" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#39ff6a"/><stop offset="1" stop-color="#00c853"/></linearGradient>
    </defs><path d="M7 2h7l4 4v16a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1z" stroke-linejoin="round"/><path d="M14 2v4h4M8 13h8M8 17h5" stroke-linecap="round"/></svg>
    <h3>METADATA / EXIF EXTRACTOR</h3>
    <p>Extract hidden metadata from photos / PDFs</p>
  </div>
  <div class="card" onclick="showPanel('ipgeo')">
    <svg viewBox="0 0 24 24" fill="none" stroke="url(#g4)" stroke-width="1.6"><defs>
      <linearGradient id="g4" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#39ff6a"/><stop offset="1" stop-color="#00c853"/></linearGradient>
    </defs><path d="M9 20s6-5.5 6-10a6 6 0 0 0-12 0c0 4.5 6 10 6 10z" stroke-linejoin="round"/><circle cx="16" cy="16" r="4.2"/><line x1="19" y1="19" x2="21.5" y2="21.5" stroke-linecap="round"/></svg>
    <h3>IP GEOLOCATION &amp; ASN LOOKUP</h3>
    <p>IP owner / host / location</p>
  </div>
</div>

<!-- Email Breach Check panel -->
<div class="panel" id="panel-breach">
  <button class="back" onclick="showHome()">&larr; back</button>
  <h2>CHECK LEAKED EMAIL</h2>
  <div class="muted" style="margin-top:0">Powered by <b>Have I Been Pwned</b> (haveibeenpwned.com) - credited here as their terms require. Requires your own free/paid HIBP API key from haveibeenpwned.com/API/Key; it is only used for this request, never stored.</div>
  <div class="row">
    <input type="text" id="breachEmail" placeholder="email@example.com">
  </div>
  <div class="row">
    <input type="text" id="breachKey" placeholder="Your HIBP API key">
    <button class="action" id="breachBtn" onclick="checkEmailBreach()">Check</button>
  </div>
  <div class="result" id="breachResult"></div>
</div>

<!-- Username Check panel -->
<div class="panel" id="panel-uname">
  <button class="back" onclick="showHome()">&larr; back</button>
  <h2>CHECK USERNAME</h2>
  <div class="row">
    <input type="text" id="unameInput" placeholder="username">
    <button class="action" id="unameBtn" onclick="startUsernameCheck()">Check</button>
  </div>
  <div class="muted">Checks __USERNAME_SITE_COUNT__ real platforms. Sites marked <b>low confidence</b> are heavily JavaScript-rendered and can occasionally be wrong - treat those as hints to verify manually.</div>
  <div class="result" id="unameResult"><div class="muted">No check run yet.</div></div>
</div>

<!-- Metadata/EXIF Extractor panel -->
<div class="panel" id="panel-meta">
  <button class="back" onclick="showHome()">&larr; back</button>
  <h2>METADATA / EXIF EXTRACTOR</h2>
  <div class="row">
    <input type="file" id="metaFile" accept="image/*,.pdf">
    <button class="action" id="metaBtn" onclick="extractMetadata()">Extract</button>
  </div>
  <div class="muted">Real EXIF/GPS data from photos, real document info from PDFs, plus a SHA-256 hash of the file for integrity reference.</div>
  <div class="result" id="metaResult"></div>
</div>

<!-- IP Geolocation panel -->
<div class="panel" id="panel-ipgeo">
  <button class="back" onclick="showHome()">&larr; back</button>
  <h2>IP GEOLOCATION &amp; ASN LOOKUP</h2>
  <div class="row">
    <input type="text" id="ipTarget" placeholder="8.8.8.8 or example.com">
    <button class="action" id="ipBtn" onclick="lookupIp()">Lookup</button>
  </div>
  <div class="muted">Uses the free ip-api.com service. A hostname is resolved to its IP first. An invalid IP or hostname is clearly reported as invalid.</div>
  <div class="result" id="ipResult"></div>
</div>

<a class="ghbtn" href="https://github.com/kittensecteam" target="_blank" rel="noopener noreferrer">
  <svg viewBox="0 0 16 16" fill="currentColor"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38
    0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01
    1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95
    0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82a7.6 7.6 0 0 1 4 0c1.53-1.04
    2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54
    1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z"/></svg>
  GitHub - KITTENSECTEAM
</a>

</div>

<script>
// ---- static decorative digit columns (no animation, matches reference look) ----
(function(){
  function randomCol(){
    let s = '';
    for(let i=0;i<70;i++){ s += (Math.random() > 0.5 ? '1' : '0') + '\n'; }
    return s;
  }
  document.getElementById('sideLeft').textContent = randomCol();
  document.getElementById('sideRight').textContent = randomCol();
})();

// ---- real round-trip latency to this local server, shown in the status bar ----
(function(){
  async function pingLatency(){
    const t0 = performance.now();
    try{
      await fetch('/', {method:'HEAD', cache:'no-store'});
      const ms = Math.round(performance.now() - t0);
      const el = document.getElementById('statusRight');
      if(el) el.innerHTML = `LATENCY: ${ms}ms &bull; NODE: KITSUKI-01 &bull; LOCAL-ONLY`;
    }catch(e){ /* ignore */ }
  }
  pingLatency();
  setInterval(pingLatency, 8000);
})();

function showPanel(name){
  document.getElementById('home').style.display = 'none';
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.getElementById('panel-' + name).classList.add('active');
}
function showHome(){
  document.getElementById('home').style.display = 'grid';
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
}
function copyText(txt, btn){
  navigator.clipboard.writeText(txt).then(() => {
    const old = btn.textContent;
    btn.textContent = 'Copied!';
    setTimeout(() => btn.textContent = old, 1200);
  });
}
function escapeHtml(s){
  return String(s).replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
}
function setBusy(btn, busy){ btn.disabled = busy; }

// ---------------- Email Breach Check ----------------
async function checkEmailBreach(){
  const email = document.getElementById('breachEmail').value.trim();
  const apiKey = document.getElementById('breachKey').value.trim();
  const result = document.getElementById('breachResult');
  const btn = document.getElementById('breachBtn');
  if(!email){ result.innerHTML = '<div class="muted">Enter an email first.</div>'; return; }
  result.innerHTML = '<div class="loading">Checking Have I Been Pwned...</div>';
  setBusy(btn, true);
  try{
    const res = await fetch('/api/email_breach_check', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({email, api_key: apiKey})
    });
    const data = await res.json();
    if(data.error){ result.innerHTML = `<div class="muted">${escapeHtml(data.error)}</div>`; return; }
    if(!data.breaches.length){
      result.innerHTML = '<span class="status-badge status-secure">NOT FOUND</span><div class="muted" style="margin-top:10px">No breaches found for this email on Have I Been Pwned.</div>';
      return;
    }
    let html = `<span class="status-badge status-vulnerable">FOUND IN ${data.breaches.length} BREACH(ES)</span>`;
    data.breaches.forEach(b => {
      const classes = (b.DataClasses || []).join(', ');
      html += `<div class="finding"><div class="f-text"><span class="f-type">${escapeHtml(b.BreachDate || '')}</span>${escapeHtml(b.Name || b.Title || 'Unknown breach')}${classes ? '<br><span class="muted">Exposed: '+escapeHtml(classes)+'</span>' : ''}</div></div>`;
    });
    html += '<div class="muted" style="margin-top:8px">Data from Have I Been Pwned (haveibeenpwned.com).</div>';
    if(data.report){
      html += `<button class="copy-btn" style="margin-top:8px" onclick='copyText(${JSON.stringify(data.report)}, this)'>Copy Investigation Report</button>`;
    }
    result.innerHTML = html;
  }catch(e){ result.innerHTML = `<div class="muted">Request failed: ${escapeHtml(String(e))}</div>`; }
  finally{ setBusy(btn, false); }
}

// ---------------- Username Check ----------------
let unamePoller = null;
async function startUsernameCheck(){
  const username = document.getElementById('unameInput').value.trim();
  const result = document.getElementById('unameResult');
  const btn = document.getElementById('unameBtn');
  if(!username){ result.innerHTML = '<div class="muted">Enter a username first.</div>'; return; }
  setBusy(btn, true);
  result.innerHTML = '<div class="loading">Starting...</div>';
  try{
    const res = await fetch('/api/username/start', {
      method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({username})
    });
    const data = await res.json();
    if(data.error){ result.innerHTML = `<div class="muted">${escapeHtml(data.error)}</div>`; setBusy(btn,false); return; }
    pollUsername(data.job_id, btn);
  }catch(e){ result.innerHTML = `<div class="muted">Request failed: ${escapeHtml(String(e))}</div>`; setBusy(btn,false); }
}
function renderUsernameProgress(data){
  const result = document.getElementById('unameResult');
  const pct = data.total ? Math.min(100, Math.round(data.checked/data.total*100)) : 0;
  let html = `<div class="muted">Checked ${data.checked} / ${data.total} sites (${pct}%)</div>
    <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
    <button class="stop" style="margin-top:10px" onclick="stopUsernameCheck('${data._job}')">Stop</button>
    <div class="section-title">Matches Found (${data.found.length})</div>`;
  if(!data.found.length){
    html += '<div class="muted">None yet.</div>';
  } else {
    data.found.forEach(f => {
      html += `<div class="finding">
        <div class="f-text"><span class="f-type">${f.confidence === 'low' ? 'LOW CONFIDENCE' : 'HIGH CONFIDENCE'}</span>
          <a href="${f.url}" target="_blank" rel="noopener noreferrer" style="color:inherit">${escapeHtml(f.site)}</a></div>
      </div>`;
    });
  }
  result.innerHTML = html;
}
async function stopUsernameCheck(jobId){
  try{ await fetch('/api/username/cancel/' + jobId, {method:'POST'}); }catch(e){}
}
function pollUsername(jobId, btn){
  if(unamePoller) clearInterval(unamePoller);
  unamePoller = setInterval(async () => {
    try{
      const res = await fetch('/api/username/progress/' + jobId);
      const data = await res.json();
      data._job = jobId;
      renderUsernameProgress(data);
      if(data.done){
        clearInterval(unamePoller); unamePoller = null; setBusy(btn, false);
      }
    }catch(e){
      clearInterval(unamePoller); unamePoller = null; setBusy(btn, false);
    }
  }, 1000);
}

// ---------------- Metadata / EXIF Extractor ----------------
async function extractMetadata(){
  const fileInput = document.getElementById('metaFile');
  const result = document.getElementById('metaResult');
  const btn = document.getElementById('metaBtn');
  if(!fileInput.files.length){ result.innerHTML = '<div class="muted">Choose a file first.</div>'; return; }
  result.innerHTML = '<div class="loading">Extracting...</div>';
  setBusy(btn, true);
  const fd = new FormData();
  fd.append('file', fileInput.files[0]);
  try{
    const res = await fetch('/api/metadata_extract', {method:'POST', body:fd});
    const data = await res.json();
    let html = `<div class="summary">File: ${escapeHtml(data.filename)} | Type: ${escapeHtml(data.type)} | Size: ${data.size_bytes} bytes</div>
      <table class="techtable">
        <tr><td>MD5</td><td>${data.md5}</td></tr>
        <tr><td>SHA-1</td><td>${data.sha1}</td></tr>
        <tr><td>SHA-256</td><td>${data.sha256}</td></tr>
      </table>`;
    if(data.error){ html += `<div class="muted">${escapeHtml(data.error)}</div>`; result.innerHTML = html; return; }
    if(data.gps){
      html += `<div class="section-title">GPS Location</div>
        <div class="finding"><div class="f-text">${data.gps.lat}, ${data.gps.lon}</div>
        <a class="open-btn" href="${data.gps.maps_url}" target="_blank" rel="noopener noreferrer">View on Map</a></div>`;
    }
    if(data.tamper_notes && data.tamper_notes.length){
      html += '<div class="section-title">Notes</div>';
      data.tamper_notes.forEach(n => { html += `<div class="finding"><div class="f-text">${escapeHtml(n)}</div></div>`; });
    }
    if(data.exif && Object.keys(data.exif).length){
      html += '<div class="section-title">EXIF Data</div><table class="techtable">';
      for(const [k,v] of Object.entries(data.exif)){
        html += `<tr><td>${escapeHtml(k)}</td><td>${escapeHtml(String(v))}</td></tr>`;
      }
      html += '</table>';
    }
    if(data.info && Object.keys(data.info).length){
      html += `<div class="section-title">PDF Info (${data.pages} page(s))</div><table class="techtable">`;
      for(const [k,v] of Object.entries(data.info)){
        html += `<tr><td>${escapeHtml(k)}</td><td>${escapeHtml(String(v))}</td></tr>`;
      }
      html += '</table>';
    }
    if(data.report){
      html += `<button class="copy-btn" style="margin-top:8px" onclick='copyText(${JSON.stringify(data.report)}, this)'>Copy Investigation Report</button>`;
    }
    result.innerHTML = html;
  }catch(e){ result.innerHTML = `<div class="muted">Request failed: ${escapeHtml(String(e))}</div>`; }
  finally{ setBusy(btn, false); }
}

// ---------------- IP Geolocation ----------------
async function lookupIp(){
  const target = document.getElementById('ipTarget').value.trim();
  const result = document.getElementById('ipResult');
  const btn = document.getElementById('ipBtn');
  if(!target){ result.innerHTML = '<div class="muted">Enter an IP or hostname first.</div>'; return; }
  result.innerHTML = '<div class="loading">Looking up...</div>';
  setBusy(btn, true);
  try{
    const res = await fetch('/api/ip_lookup', {
      method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({target})
    });
    const data = await res.json();
    if(data.error){ result.innerHTML = `<div class="muted">${escapeHtml(data.error)}</div>`; return; }
    let html = '';
    if(data.flags && data.flags.length){
      html += `<span class="status-badge status-vulnerable">${escapeHtml(data.flags.join(' &bull; '))}</span>`;
    }
    const rows = [
      ['IP', data.query], ['Reverse DNS', data.reverse || '(none)'],
      ['City', data.city], ['Region', data.regionName],
      ['Country', `${data.country} (${data.countryCode})`], ['ZIP', data.zip],
      ['Timezone', data.timezone], ['ISP', data.isp], ['Organization', data.org],
      ['ASN', `${data.as || ''} ${data.asname ? '('+data.asname+')' : ''}`.trim()],
      ['Coordinates', `${data.lat}, ${data.lon}`],
    ];
    html += '<table class="techtable">';
    rows.forEach(([k,v]) => { if(v) html += `<tr><td>${k}</td><td>${escapeHtml(String(v))}</td></tr>`; });
    html += '</table>';
    html += `<div class="row"><a class="open-btn" href="https://www.google.com/maps?q=${data.lat},${data.lon}" target="_blank" rel="noopener noreferrer">View on Map</a></div>`;
    if(data.report){
      html += `<button class="copy-btn" onclick='copyText(${JSON.stringify(data.report)}, this)'>Copy Investigation Report</button>`;
    }
    result.innerHTML = html;
  }catch(e){ result.innerHTML = `<div class="muted">Request failed: ${escapeHtml(String(e))}</div>`; }
  finally{ setBusy(btn, false); }
}
</script>
</body>
</html>
""".replace("__USERNAME_SITE_COUNT__", str(USERNAME_SITE_COUNT))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    os.system("clear" if os.name != "nt" else "cls")
    print(f"{R}{BANNER}{N}")
    print(f"{C}THIS TOOL IS BUILD BY THE STRANGER FROM KITTENSECTEAM.{N}\n")

    PORT = 8080
    url = f"http://127.0.0.1:{PORT}"
    log("[+] Starting local server...")
    log(f"[+] Open this link in your browser: {url}", B)
    print()

    try:
        subprocess.run(["termux-open-url", url], check=True,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    app.run(host="127.0.0.1", port=PORT, debug=False, threaded=True)
