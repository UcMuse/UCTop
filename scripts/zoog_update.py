#!/usr/bin/env python3
"""ساخت ساب‌لینک ZoogVPN: ورود به حساب رایگان، دانلود زیپ رسمی کانفیگ‌ها و
تبدیل به قالب Zoog:proto:CC:base64.

برای هر سرور هم کانفیگ با خود هاست گذاشته می‌شود و هم برای هر آی‌پی پشت
هاست یک کانفیگ جدا ساخته می‌شود، در هر دو حالت UDP و TCP با همان پورت
رسمی فایل. نام کاربری و رمز داخل کانفیگ‌ها جاسازی نمی‌شود؛ کاربر ایمیل و
رمز حسابش را جدا در برنامه وارد می‌کند. اگر کمتر از ۱۰ کانفیگ ساخته شود
فایل قبلی دست‌نخورده می‌ماند.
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
OUTPUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Zoog.txt")
# هر پاسخ DNS ممکن است فقط بخشی از آی‌پی‌های هاست را برگرداند؛ آن‌قدر از
# دو حل‌کننده می‌پرسیم تا چند پاسخ پیاپی آی‌پی تازه‌ای نیاورد.
STABLE_ROUNDS = 8
MAX_ROUNDS = 40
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


API_BASE = "https://api-d.zoogvpn.com/api"
# کانفیگ جایگزین سرورهایی که در طرح حساب در دسترس نیستند
PLACEHOLDER = "DQojICMj"


def api_request(path: str, token: str = "", payload=None, timeout=30):
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {
        "User-Agent": "Mozilla/5.0",
        "Origin": "https://app.zoogvpn.net",
        "Content-Type": "application/json",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        f"{API_BASE}{path}", data=data, headers=headers,
        method="POST" if payload is not None else "GET",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.headers, response.read()


def error_detail(exc: Exception) -> str:
    """متن خطای سرور را بدون هیچ اطلاعاتی از حساب برمی‌گرداند."""
    body = ""
    if hasattr(exc, "read"):
        try:
            body = exc.read().decode("utf-8", "replace")[:300]
        except Exception:
            body = ""
    code = getattr(exc, "code", "")
    return f"HTTP {code} {body}".strip()


def _swap_quarters(text: str) -> str:
    chars = list(text)
    quarter = len(chars) // 4
    for offset in range(1, quarter, 2):
        for part in (0, 1):
            first = part * quarter + offset
            second = quarter * (3 - part) + offset
            chars[first], chars[second] = chars[second], chars[first]
    return "".join(chars)


def _xor(text: str) -> str:
    key = "QK:w;_`2[u.F!*Gq"
    return "".join(
        chr(ord(char) ^ ord(key[index % len(key)]))
        for index, char in enumerate(text)
    )


def restricted_encode(payload: dict) -> str:
    """همان قالب مبهم مسیر ورود مناطق محدود در برنامه رسمی وب."""
    text = json.dumps(payload, separators=(",", ":"))
    text += "\x01" * (16 - len(text) % 16)
    text = _xor(_swap_quarters(text))
    return "".join(f"{ord(char):02x}" for char in text)


def restricted_decode(body: bytes) -> dict:
    text = bytes.fromhex(body.decode().strip()).decode("latin-1")
    text = _swap_quarters(_xor(text))
    return json.loads(text.replace("\x01", ""))


def login(email: str, password: str) -> str:
    errors = []
    # مسیر ورود مناطق محدود کپچا نمی‌خواهد؛ اول همان را امتحان می‌کنیم.
    try:
        payload = restricted_encode(
            {"email": email, "password": password, "g-recaptcha-response": ""}
        )
        request = urllib.request.Request(
            f"{API_BASE}/users/restrictedLogin",
            data=payload.encode(),
            headers={
                "User-Agent": "Mozilla/5.0",
                "Origin": "https://app.zoogvpn.net",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            data = restricted_decode(response.read())
        token = data.get("token") or data.get("user", {}).get("token")
        if token:
            return token
        errors.append("restricted login response has no token")
    except Exception as exc:
        errors.append(f"restricted: {error_detail(exc)}")
    try:
        headers, body = api_request(
            "/users/login",
            payload={"email": email, "password": password,
                     "g-recaptcha-response": ""},
        )
        auth = headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth[len("Bearer "):].strip()
        data = json.loads(body or b"{}")
        token = (
            data.get("data", {}).get("user", {}).get("token")
            or data.get("data", {}).get("token")
            or data.get("token")
        )
        if token:
            return token
        errors.append("login response has no token")
    except Exception as exc:  # کپچا، رمز اشتباه یا قطع شبکه
        errors.append(error_detail(exc))
    raise RuntimeError("login failed: " + " | ".join(errors))


def fetch_configs_from_api():
    """با حساب وارد می‌شود و کانفیگ‌های در دسترس طرح را از فهرست سرورها می‌گیرد."""
    email = os.environ.get("ZOOG_EMAIL", "").strip()
    password = os.environ.get("ZOOG_PASSWORD", "")
    if not email or not password:
        raise RuntimeError("ZOOG_EMAIL / ZOOG_PASSWORD secret is missing")
    token = login(email, password)
    _, body = api_request("/setup/servers/get?langCode=en", token=token, timeout=60)
    data = json.loads(body)
    configs = []
    for server in data.get("serverList", []):
        if server.get("isBlur"):
            continue
        location = str(server.get("locationName", ""))
        country_match = re.match(r"([A-Za-z]{2})\b", location)
        country = country_match.group(1).upper() if country_match else "XX"
        country = COUNTRY_FIX.get(country, country)
        for proto, field in (("udp", "udpOvpn"), ("tcp", "tcpOvpn")):
            encoded = server.get(field)
            if not encoded or encoded == PLACEHOLDER:
                continue
            text = base64.b64decode(encoded).decode("utf-8", "replace")
            config = make_config(country, proto, text)
            if config:
                configs.append(config)
    return configs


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


def make_config(country: str, proto: str, text: str):
    text = text.strip() + "\n"
    remote = re.search(r"(?m)^remote\s+(\S+)\s+(\d+)", text)
    proto_match = re.search(r"(?m)^proto\s+(udp|tcp)", text)
    if not remote or not proto_match or proto_match.group(1) != proto:
        return None
    if "<ca>" not in text or "<tls-auth>" not in text:
        return None
    # نام کاربری و رمز نباید داخل کانفیگ عمومی باشد.
    text = re.sub(r"(?m)^auth-user-pass\s+\S+.*$", "auth-user-pass", text)
    return {
        "country": country,
        "proto": proto,
        "host": remote.group(1),
        "port": remote.group(2),
        "text": text,
    }


def parse_configs(blob: bytes):
    """از زیپ رسمی، کانفیگ‌های هر سرور را با کد کشور و پروتکل درمی‌آورد."""
    configs = []
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        for name in archive.namelist():
            if not name.lower().endswith(".ovpn") or name.startswith("__MACOSX"):
                continue
            text = archive.read(name).decode("utf-8", "replace")
            proto_match = re.search(r"(?m)^proto\s+(udp|tcp)", text)
            if not proto_match:
                continue
            base = os.path.basename(name)
            country_match = re.match(r"([A-Za-z]{2})\b", base)
            country = country_match.group(1).upper() if country_match else "XX"
            country = COUNTRY_FIX.get(country, country)
            config = make_config(country, proto_match.group(1), text)
            if config:
                configs.append(config)
    return configs


def template_configs():
    """کانفیگ‌های رسمی استخراج‌شده در ۲۰۲۶-۱۲-۲۲.

    ورود خودکار ZoogVPN کپچا می‌خواهد و از گیت‌هاب ممکن نیست، پس قالب
    رسمی هر سرور نگه داشته می‌شود و هر اجرا فقط آی‌پی‌های پشت هاست‌ها
    را تازه می‌کند. اگر روزی ورود بدون کپچا ممکن شد، مسیر حساب در
    load_configs خودبه‌خود کانفیگ تازه می‌گیرد.
    """
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "zoog_templates.json")
    with open(path, encoding="utf-8") as handle:
        templates = json.load(handle)
    configs = []
    for country, protos in templates.items():
        for proto, encoded in protos.items():
            text = base64.b64decode(encoded).decode("utf-8", "replace")
            config = make_config(country, proto, text)
            if config:
                configs.append(config)
    return configs


def load_configs():
    # برای تست محلی می‌شود مسیر زیپ دانلودشده را داد.
    local = os.environ.get("ZOOG_ZIP_PATH", "").strip()
    if local:
        with open(local, "rb") as handle:
            return parse_configs(handle.read())
    try:
        configs = fetch_configs_from_api()
        if configs:
            return configs
        print("::warning::zoog account returned no configs; using templates")
    except Exception as exc:  # ورود کپچا می‌خواهد: قالب رسمی + آی‌پی تازه
        print(f"::warning::zoog account login unavailable ({exc}); "
              "using official templates with fresh IPs")
    return template_configs()


def build_rows(configs) -> list:
    hosts = sorted({config["host"] for config in configs})
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        resolved = dict(zip(hosts, pool.map(all_ips, hosts)))
    for host in hosts:
        print(f"{host} ips={len(resolved.get(host, ()))}")
    rows = {}
    for config in configs:
        country, proto = config["country"], config["proto"]
        # اول کانفیگ با خود هاست، همان‌طور که رسمی داده شده
        encoded = base64.b64encode(config["text"].encode()).decode()
        rows[(country, proto, config["host"])] = f"Zoog:{proto}:{country}:{encoded}"
        # بعد برای هر آی‌پی پشت هاست یک کانفیگ جدا
        ips = sorted(resolved.get(config["host"], ()), key=ipaddress.IPv4Address)
        for ip in ips:
            text = re.sub(
                r"(?m)^remote\s+\S+\s+\d+.*$",
                f"remote {ip} {config['port']}",
                config["text"],
            )
            encoded = base64.b64encode(text.encode()).decode()
            rows[(country, proto, ip)] = f"Zoog:{proto}:{country}:{encoded}"
    ordered = sorted(
        rows.items(),
        key=lambda item: (
            item[0][0],
            0 if item[0][1] == "udp" else 1,
            # هاست قبل از آی‌پی‌هایش بیاید
            0 if not re.fullmatch(r"[0-9.]+", item[0][2]) else 1,
            item[0][2],
        ),
    )
    return [row for _, row in ordered]


def main() -> int:
    try:
        configs = load_configs()
    except Exception as exc:  # ورود یا دانلود نشد: فایل قبلی می‌ماند
        # خطا به صورت annotation گیت‌هاب هم چاپ می‌شود تا بدون لاگ دیده شود
        print(f"::error::zoog download/parse failed: {exc}")
        print(f"zoog download/parse failed: {exc}", file=sys.stderr)
        return 1
    if not configs:
        print("no configs in zip; keeping previous file", file=sys.stderr)
        return 1
    rows = build_rows(configs)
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
