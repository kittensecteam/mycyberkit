<p align="center">
  <img src="IMG-20261208-WA4046.jpg" width="200">
</p>

<h1 align="center">mycyberkit</h1>

<p align="center">
  <b>A POWERFUL OSINT TOOL FOR ETHICAL HACKERS.</b>
</p>

A local, cross-platform cybersecurity toolkit (Termux, Parrot OS, Kali Linux, Arch Linux) built for OSINT research, digital forensics support, and authorised investigation work. It starts a local web server and gives you a browser-based dashboard with four tools: email breach checking, username enumeration, photo/PDF metadata extraction, and IP geolocation.

![Have a look👀](Screenshot_2026-05-24-13-26-02-261_com.termux-edit.jpg)

## 📌 About The Tool

**mycyberkit** (`mycyberkit.py`) is a Python/Flask tool that runs entirely on your own device. On first run it installs everything it needs, starts a local web server, and opens a clean dashboard in your browser - no manual setup, no command-line flags to remember.

## 🎯 What's Inside

- **CHECK LEAKED EMAIL** - checks an email against Have I Been Pwned, showing every breach found and exactly what data was exposed in each (passwords, phone numbers, etc.)
- **CHECK USERNAME** - checks a username against 89 real platforms (GitHub, Reddit, Steam, Instagram, LinkedIn, and many more) - not an inflated, made-up number
- **METADATA / EXIF EXTRACTOR** - pulls real GPS coordinates, camera info, and timestamps from photos, and document info from PDFs, plus MD5/SHA-1/SHA-256 hashes and a tamper-evidence check
- **IP GEOLOCATION & ASN LOOKUP** - city, country, timezone, ISP, ASN, reverse DNS, and flags for VPN/proxy/hosting/mobile IPs

## ⚙️ How It Works

1. **Auto setup** - checks and installs required Python packages (`flask`, `requests`, `certifi`, `pillow`, `pypdf`) automatically. On Termux, Pillow is installed via `pkg` instead of `pip`, since Termux has no prebuilt PyPI wheel for it and compiling it from source fails without extra libraries.
2. **Local server** - starts a Flask server on `127.0.0.1:8080` and prints the link in the terminal.
3. **Dashboard** - open the link in any browser on the same device to use all four tools.
4. **Everything runs locally** - all processing happens on this device; nothing is sent anywhere except the specific lookup requests each tool needs to make (ip-api.com, haveibeenpwned.com, or the platform you're checking a username against).

## ✨ Features

- Copyable "Investigation Report" text on every tool, ready to paste into case notes
- Username check shows a live progress bar and can be stopped at any time
- Confidence labels (high/low) on username results, since some platforms are too JavaScript-heavy to check reliably
- Tamper-evidence note on photos: flags when the capture time and modified time in EXIF don't match, and names any editing software found
- Triple-hash (MD5 + SHA-1 + SHA-256) on every extracted file, for cross-referencing with existing case databases
- VPN/proxy/hosting/mobile detection and reverse DNS on every IP lookup
- Colour-coded terminal output for every check, alongside the browser UI
- Graceful degradation: if an optional package (Pillow or pypdf) fails to install, only that one feature is disabled - the rest of the tool keeps working

## 📥 Installation

```
pkg update && pkg upgrade
```

```
pkg install git python
```

```
git clone https://github.com/kittensecteam/mycyberkit.git
```

```
cd mycyberkit
```

```
python3 mycyberkit.py
```

> The first run takes a little longer because it installs the required packages. Open the link it prints (`http://127.0.0.1:8080`) in your browser.

## 🛠️ Usage Notes

- **Check Leaked Email** needs your own Have I Been Pwned API key (free tier available at haveibeenpwned.com/API/Key). The key is used only for that one request and is never stored. This tool credits HIBP clearly, as their terms require.
- **Check Username** results marked **low confidence** are for heavily JavaScript-rendered sites (Instagram, TikTok, LinkedIn, etc.) where a plain request can occasionally be wrong - treat those as a lead to verify manually, not certainty.
- **Metadata/EXIF Extractor** gives accurate, real data, but it is not a substitute for proper chain-of-custody handling in a formal legal investigation - use the hashes and report as supporting material, not as a replacement for your organisation's evidence-handling procedures.
- **IP Geolocation** uses the free ip-api.com service, which is rate-limited (45 requests/minute).

## ⚠️ Limitations

- Username checks depend on each platform's current behaviour - sites occasionally change how they respond, which can make a result stale over time
- GPS/EXIF data is only present if the original photo had it, and many apps and platforms strip it automatically before sharing
- IP geolocation accuracy (especially city-level) varies by provider and is not always exact, particularly for mobile and VPN connections

## 🛑 Disclaimer

This tool is made for **educational purposes and authorised investigation work only**. Only check data you own or have proper authorisation to look into. The developer is not responsible for any misuse or damage caused by this tool.

<div align="center">

![Have a look👀](Screenshot_2026-05-24-13-26-02-261_com.termux-edit.jpg)

### 🛡️ Cybersecurity Researcher • Ethical Hacker • Security Explorer • Open Source Developer

<br>

<a href="https://github.com/kittensecteam">
<img src="https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github&logoColor=white"/>
</a>

<a href="https://www.instagram.com/ceo.kittensec">
<img src="https://img.shields.io/badge/Instagram-E4405F?style=for-the-badge&logo=instagram&logoColor=white"/>
</a>

<a href="https://x.com/thebaidar">
<img src="https://img.shields.io/badge/X-000000?style=for-the-badge&logo=x&logoColor=white"/>
</a>

<a href="https://www.facebook.com/share/1JbumLyrUs/">
<img src="https://img.shields.io/badge/Facebook-1877F2?style=for-the-badge&logo=facebook&logoColor=white"/>
</a>

<a href="https://whatsapp.com/channel/0029VbBHZK35fM5TATDGil3o">
<img src="https://img.shields.io/badge/WhatsApp-25D366?style=for-the-badge&logo=whatsapp&logoColor=white"/>
</a>

<br><br>

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=24&duration=3500&pause=1200&color=808080&center=true&vCenter=true&width=900&lines=Cybersecurity+Researcher;Ethical+Hacker;Penetration+Tester;Python+Developer;Open+Source+Developer;Bug+Bounty+Learner;OSINT+Researcher;Always+Learning+New+Things..." alt="Typing SVG"/>

</div>
