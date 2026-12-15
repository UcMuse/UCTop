#!/usr/bin/env python3
"""ساخت ساب‌لینک تونل‌بر: دانلود کانفیگ‌های رسمی OpenVPN، کامل‌کردن آن‌ها
با جاسازی گواهی داخل خود کانفیگ، ساخت هر دو حالت UDP و TCP و تبدیل هر
آی‌پی پشت هاست هر کشور به یک کانفیگ جدا با قالب Bear:proto:CC:base64.

نام کاربری و رمز داخل کانفیگ‌ها جاسازی نمی‌شود؛ کاربر ایمیل و رمز حسابش
را جدا در برنامه وارد می‌کند. اگر کمتر از ۱۰ کانفیگ ساخته شود فایل قبلی
دست‌نخورده می‌ماند.
"""
import base64
import concurrent.futures
import io
import ipaddress
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
import zipfile

MIN_CONFIGS = 10
ZIP_URL = "https://tunnelbear.s3.amazonaws.com/support/linux/openvpn.zip"
OUTPUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Bear.txt")
# هر پاسخ DNS فقط بخشی از آی‌پی‌های هاست را برمی‌گرداند (۲۰ تا) و بخش‌ها
# می‌چرخند؛ پس آن‌قدر از دو حل‌کننده می‌پرسیم تا چند پاسخ پیاپی آی‌پی
# تازه‌ای نیاورد تا همه آی‌پی‌های پشت هاست جمع شود.
STABLE_ROUNDS = 10
MAX_ROUNDS = 60
RESOLVERS = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)
COUNTRY_FIX = {"UK": "GB"}


def fetch(url: str, headers=None, timeout=30) -> bytes:
    request = urllib.request.Request(
        url, headers={"User-Agent": "Mozilla/5.0", **(headers or {})}
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def download_zip() -> bytes:
    last_error = None
    for attempt in range(3):
        try:
            blob = fetch(ZIP_URL, timeout=60)
            if blob[:2] == b"PK":
                return blob
            last_error = "پاسخ فایل زیپ نیست"
        except Exception as exc:  # قطع شبکه و مانند آن
            last_error = str(exc)
        time.sleep(5 * (attempt + 1))
    raise RuntimeError(f"download failed: {last_error}")


def doh_ips(host: str, resolver: str) -> set:
    query = urllib.parse.urlencode({"name": host, "type": "A"})
    data = json.loads(
        fetch(f"{resolver}?{query}", {"accept": "application/dns-json"}, timeout=20)
    )
    ips = set()
    for answer in data.get("Answer", []):
        if answer.get("type") == 1:
            try:
                ips.add(str(ipaddress.IPv4Address(answer["data"])))
            except (KeyError, ValueError):
                pass
    return ips


def all_ips(host: str) -> set:
    seen = set()
    stable = 0
    for round_no in range(MAX_ROUNDS):
        try:
            found = doh_ips(host, RESOLVERS[round_no % len(RESOLVERS)])
        except Exception:
            found = set()
        if found - seen:
            seen |= found
            stable = 0
        else:
            stable += 1
            if seen and stable >= STABLE_ROUNDS:
                break
    return seen


def parse_configs(blob: bytes):
    """از زیپ رسمی، برای هر هاست قالب کانفیگ کامل و کد کشور را درمی‌آورد."""
    hosts = {}
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        names = [
            name
            for name in archive.namelist()
            if not name.startswith("__MACOSX") and ".ovpn" in name
        ]
        ca = ""
        for name in archive.namelist():
            if name.endswith(".crt") and not name.startswith("__MACOSX"):
                ca = archive.read(name).decode("utf-8", "replace").strip()
        if "BEGIN CERTIFICATE" not in ca:
            raise RuntimeError("CA certificate not found in zip")
        for name in names:
            text = archive.read(name).decode("utf-8", "replace")
            match = re.search(r"^remote\s+(\S+)\s+(\d+)", text, re.M)
            if not match:
                continue
            host, port = match.group(1), match.group(2)
            # ارجاع به فایل گواهی خارجی حذف و خود گواهی داخل کانفیگ گذاشته می‌شود
            text = re.sub(r"(?m)^ca\s+.*\n?", "", text).strip()
            if not re.search(r"(?m)^auth-user-pass\s*$", text):
                text += "\nauth-user-pass"
            text += f"\n<ca>\n{ca}\n</ca>\n"
            prefix = host.split(".")[0].split("-")[0].upper()
            country = COUNTRY_FIX.get(prefix, prefix)
            hosts[host] = (country, port, text)
    return hosts


def build_rows(hosts) -> list:
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        resolved = dict(zip(hosts, pool.map(all_ips, hosts)))
    rows = {}
    for host, (country, port, template) in hosts.items():
        ips = sorted(resolved.get(host, ()), key=ipaddress.IPv4Address)
        print(f"{host} {country} ips={len(ips)}")
        for ip in ips:
            for proto in ("udp", "tcp"):
                text = re.sub(
                    r"(?m)^remote\s+\S+\s+\d+.*$",
                    f"remote {ip} {port}",
                    template,
                )
                text = re.sub(r"(?m)^proto\s+\S+.*$", f"proto {proto}", text)
                encoded = base64.b64encode(text.encode()).decode()
                rows[(country, proto, ip)] = f"Bear:{proto}:{country}:{encoded}"
    ordered = sorted(
        rows.items(),
        key=lambda item: (item[0][0], 0 if item[0][1] == "udp" else 1,
                          ipaddress.IPv4Address(item[0][2])),
    )
    return [row for _, row in ordered]


def main() -> int:
    try:
        hosts = parse_configs(download_zip())
    except Exception as exc:  # دانلود یا خواندن زیپ نشد: فایل قبلی می‌ماند
        print(f"bear download/parse failed: {exc}", file=sys.stderr)
        return 1
    if not hosts:
        print("no configs in zip; keeping previous file", file=sys.stderr)
        return 1
    rows = build_rows(hosts)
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
