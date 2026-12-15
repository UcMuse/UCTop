#!/usr/bin/env python3
"""ساخت ساب‌لینک پروتون: ورود به حساب رایگان، دانلود کانفیگ‌های رایگان
OpenVPN (اندروید، UDP و TCP) و تبدیل به قالب Proton:proto:CC:base64.

نام کاربری و رمز حساب فقط از رازهای مخزن خوانده می‌شود و هیچ‌جا چاپ
نمی‌شود. نام کاربری و رمز OpenVPN داخل کانفیگ‌ها جاسازی نمی‌شود.
اگر کمتر از ۱۰ کانفیگ ساخته شود فایل قبلی دست‌نخورده می‌ماند.
"""
import base64
import io
import os
import re
import sys
import time
import zipfile

import requests
from proton.api import Session
from proton.srp import User as SrpUser

MIN_CONFIGS = 10
FALLBACK_VERSION = "7.0.0"
OUTPUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Proton.txt")


def client_version() -> str:
    """آخرین نسخه کلاینت رسمی را می‌گیرد تا پروتون نسخه قدیمی را رد نکند."""
    try:
        res = requests.get(
            "https://raw.githubusercontent.com/ProtonVPN/"
            "python-proton-vpn-api-core/stable/versions.yml",
            timeout=20,
        )
        match = re.search(r"^version:\s*([0-9]+\.[0-9]+\.[0-9]+)", res.text, re.M)
        if match:
            return match.group(1)
    except requests.RequestException:
        pass
    return FALLBACK_VERSION


def login(username: str, password: str, version: str) -> Session:
    session = Session(
        api_url="https://account.proton.me/api/core/v4",
        appversion=f"linux-vpn-gui@{version}+x86-64",
        user_agent=f"ProtonVPN/{version} (Linux; ubuntu/26.04)",
        TLSPinning=False,
    )
    info = session.api_request("/auth/info", {"Username": username})
    modulus = session.verify_modulus(info["Modulus"])
    user = SrpUser(password, modulus)
    client_ephemeral = user.get_challenge()
    client_proof = user.process_challenge(
        base64.b64decode(info["Salt"]),
        base64.b64decode(info["ServerEphemeral"]),
        info["Version"],
    )
    if client_proof is None:
        raise RuntimeError("invalid SRP challenge")
    auth = session.api_request("/auth", {
        "Username": username,
        "ClientEphemeral": base64.b64encode(client_ephemeral).decode(),
        "ClientProof": base64.b64encode(client_proof).decode(),
        "SRPSession": info["SRPSession"],
    })
    if "ServerProof" not in auth:
        raise RuntimeError("login rejected (wrong password or human verification)")
    user.verify_session(base64.b64decode(auth["ServerProof"]))
    if not user.authenticated():
        raise RuntimeError("invalid server proof")
    session._session_data = {
        "UID": auth["UID"],
        "AccessToken": auth["AccessToken"],
        "RefreshToken": auth.get("RefreshToken", ""),
        "Scope": auth.get("Scope", []),
    }
    if not session.UID or not session.AccessToken:
        raise RuntimeError("login did not return a session")
    return session


def download_zip(session: Session, version: str, proto: str) -> bytes:
    url = (
        "https://account.protonvpn.com/api/vpn/config"
        f"?Category=Server&Tier=0&Platform=Android&Protocol={proto}"
    )
    headers = {
        "Authorization": f"Bearer {session.AccessToken}",
        "x-pm-uid": session.UID,
        "x-pm-appversion": f"linux-vpn-gui@{version}+x86-64",
        "User-Agent": f"ProtonVPN/{version} (Linux; ubuntu/26.04)",
        "Cookie": f"AUTH-{session.UID}={session.AccessToken}",
    }
    last_error = None
    for attempt in range(3):
        try:
            res = requests.get(url, headers=headers, timeout=60)
            if res.ok and res.content[:2] == b"PK":
                return res.content
            last_error = f"HTTP {res.status_code}: {res.text[:200]}"
        except requests.RequestException as exc:
            last_error = str(exc)
        time.sleep(5 * (attempt + 1))
    raise RuntimeError(f"download {proto} failed: {last_error}")


def country_and_proto(filename: str, text: str):
    name = os.path.basename(filename).lower()
    match = re.search(r"^proto\s+(udp|tcp)", text, re.M)
    proto = match.group(1) if match else ("tcp" if ".tcp." in name else "udp")
    match = re.match(r"([a-z]{2})(?:-|_|\.)", name)
    country = match.group(1).upper() if match else "XX"
    return country, proto


def clean_config(text: str) -> str:
    lines = []
    for line in text.replace("\r\n", "\n").split("\n"):
        stripped = line.strip()
        if stripped.startswith(("up ", "down ", "script-security")):
            continue
        lines.append("auth-user-pass" if stripped.startswith("auth-user-pass") else line)
    return "\n".join(lines).strip() + "\n"


def build_rows(zip_blobs):
    seen = set()
    rows = []
    for blob in zip_blobs:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            for info in archive.infolist():
                if not info.filename.lower().endswith(".ovpn"):
                    continue
                text = archive.read(info).decode("utf-8", "replace")
                if "remote " not in text:
                    continue
                country, proto = country_and_proto(info.filename, text)
                remote = re.search(r"^remote\s+(\S+)", text, re.M)
                key = (proto, remote.group(1) if remote else info.filename)
                if key in seen:
                    continue
                seen.add(key)
                encoded = base64.b64encode(clean_config(text).encode()).decode()
                rows.append((country, 0 if proto == "udp" else 1,
                             f"Proton:{proto}:{country}:{encoded}"))
    rows.sort(key=lambda row: (row[0], row[1], row[2]))
    return [row[2] for row in rows]


def main() -> int:
    username = os.environ.get("PROTON_USERNAME", "").strip()
    password = os.environ.get("PROTON_PASSWORD", "")
    if not username or not password:
        print("PROTON_USERNAME / PROTON_PASSWORD secret is missing", file=sys.stderr)
        return 2
    version = client_version()
    try:
        session = login(username, password, version)
        blobs = [download_zip(session, version, proto) for proto in ("udp", "tcp")]
    except Exception as exc:  # کپچا، رمز اشتباه یا قطع شبکه: فایل قبلی می‌ماند
        print(f"proton login/download failed: {exc}", file=sys.stderr)
        return 1
    rows = build_rows(blobs)
    if len(rows) < MIN_CONFIGS:
        print(f"only {len(rows)} configs (<{MIN_CONFIGS}); keeping previous file",
              file=sys.stderr)
        return 1
    with open(OUTPUT, "w", encoding="utf-8") as handle:
        handle.write("\n".join(rows) + "\n")
    print(f"configs={len(rows)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
