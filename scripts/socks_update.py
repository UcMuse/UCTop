#!/usr/bin/env python3
"""Build Socks.txt from three public SOCKS5 lists that test their proxies.

Output line format: Socks:CC:host:port
The UcSubot worker turns each line into a socks5:// link with a country
flag in the name. Sources (all publish country metadata as JSON):
  - monosans/proxy-list          (re-checked hourly, fastest first)
  - maximilianfeix/free-proxy-list (re-checked hourly, best first)
  - proxmint/free-proxy-list     (re-validated every 30 minutes)
Top 45 of each source, deduplicated, at most 12 per country.
The top 5 of each source are always included; the rest rotate, so
configs already in the previous Socks.txt are skipped while fresh
ones are available (filled back only if fewer than 60 lines result).
If fewer than 10 lines are built, the previous Socks.txt is kept.
"""
import json
import os
import sys
import urllib.request

PER_SOURCE = 45
PINNED_PER_SOURCE = 5
ROTATION_FLOOR = 60
PER_COUNTRY = 12
MIN_LINES = 10
EXCLUDE_COUNTRIES = {"RU"}  # روسیه به خواست صاحب مخزن نمی‌آید
OUT = os.path.join(os.path.dirname(__file__), "..", "Socks.txt")


def fetch_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "UcMuse-socks-update"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode("utf-8"))


def from_monosans():
    data = fetch_json("https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json")
    items = [x for x in data if x.get("protocol") == "socks5" and not x.get("username")]
    items.sort(key=lambda x: x.get("timeout", 999))
    out = []
    for x in items:
        cc = ((x.get("geolocation") or {}).get("country") or {}).get("iso_code", "")
        out.append((x["host"], int(x["port"]), (cc or "").upper()))
    return out


def from_maximilian():
    data = fetch_json("https://raw.githubusercontent.com/maximilianfeix/free-proxy-list/main/proxies.json")
    out = []
    for x in data:
        if x.get("ptype") != "socks5":
            continue
        host, _, port = x["proxy"].rpartition(":")
        out.append((host, int(port), (x.get("country") or "").upper()))
    return out


def from_proxmint():
    data = fetch_json("https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/all.json")
    items = [x for x in data.get("proxies", []) if x.get("protocol") == "socks5"]
    items.sort(key=lambda x: (-x.get("score", 0), x.get("latencyMs", 99999)))
    return [(x["ip"], int(x["port"]), (x.get("country") or "").upper()) for x in items]


def main():
    sources = []
    for name, fn in [("monosans", from_monosans), ("maximilian", from_maximilian), ("proxmint", from_proxmint)]:
        try:
            got = fn()
            print(f"{name}: {len(got)} socks5")
            sources.append([x for x in got if x[2] not in EXCLUDE_COUNTRIES][:PER_SOURCE])
        except Exception as e:  # one dead source must not kill the update
            print(f"{name}: failed: {e}", file=sys.stderr)
            sources.append([])

    previous = set()
    try:
        with open(OUT, encoding="utf-8") as f:
            previous = {line.strip() for line in f if line.strip()}
    except OSError:
        pass

    seen = set()
    per_country = {}
    lines = []

    def take(host, port, cc):
        if not host or not (1 <= port <= 65535):
            return False
        if cc in EXCLUDE_COUNTRIES:
            return False
        if len(cc) != 2 or not cc.isalpha():
            cc = "ZZ"
        key = (host, port)
        if key in seen or per_country.get(cc, 0) >= PER_COUNTRY:
            return False
        seen.add(key)
        per_country[cc] = per_country.get(cc, 0) + 1
        lines.append(f"Socks:{cc}:{host}:{port}")
        return True

    def line_of(entry):
        host, port, cc = entry
        if len(cc) != 2 or not cc.isalpha():
            cc = "ZZ"
        return f"Socks:{cc}:{host}:{port}"

    # interleave the three sources so the head of the file mixes all of them
    # pass 1: top 5 of each source, always included
    # pass 2: the rest, rotating: skip configs from the previous file
    # pass 3: only if too few fresh ones, fill back from the previous set
    for i in range(PINNED_PER_SOURCE):
        for src in sources:
            if i < len(src):
                take(*src[i])
    deferred = []
    for i in range(PINNED_PER_SOURCE, PER_SOURCE):
        for src in sources:
            if i >= len(src):
                continue
            if line_of(src[i]) in previous:
                deferred.append(src[i])
            else:
                take(*src[i])
    for entry in deferred:
        if len(lines) >= ROTATION_FLOOR:
            break
        take(*entry)

    print(f"built {len(lines)} lines, countries: {sorted(per_country)}")
    if len(lines) < MIN_LINES:
        print("too few lines; keeping previous Socks.txt", file=sys.stderr)
        return 0
    with open(OUT, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
