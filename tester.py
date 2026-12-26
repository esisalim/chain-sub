#!/usr/bin/env python3
"""Fetch ipspeed.info Reality exits, direct-test each with Xray, keep best per country.

Runs on GitHub Actions (public repo). No user secrets involved: the front
config never enters this repo; only public exit configs are tested and the
healthy ones are written to results.json for the Cloudflare Worker to chain.
"""
import html as htmlmod
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

SOURCE_URL = os.environ.get("SOURCE_URL", "https://ipspeed.info/free-vless-reality.php")
XRAY = os.environ.get("XRAY_BIN", "./xray/xray")
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
PER_COUNTRY = int(os.environ.get("PER_COUNTRY", "2"))
TIMEOUT = 10

COUNTRIES = [
    "United Arab Emirates", "United Kingdom", "United States", "South Korea",
    "Czech Republic", "Hong Kong", "Netherlands", "Singapore", "Australia",
    "Thailand", "Germany", "Finland", "France", "Canada", "Poland", "Sweden",
    "Turkey", "Japan", "India", "Mexico", "Spain", "Italy", "Brazil",
    "Russia", "Ukraine", "Romania", "Bulgaria", "Lithuania", "Latvia",
    "Estonia", "Austria", "Belgium", "Denmark", "Norway", "Ireland",
    "Portugal", "Greece", "Hungary", "Slovakia", "Croatia", "Serbia",
    "Indonesia", "Malaysia", "Vietnam", "Philippines", "Taiwan", "China",
    "Argentina", "Chile", "Colombia", "Peru", "Egypt", "Nigeria",
    "South Africa", "Israel", "Kazakhstan", "Georgia", "Armenia",
    "Azerbaijan", "Moldova", "Belarus", "Iceland", "Luxembourg",
    "Switzerland", "New Zealand",
]
COUNTRY_CODE = {
    "Australia": "AU", "Canada": "CA", "Hong Kong": "HK", "India": "IN",
    "Japan": "JP", "South Korea": "KR", "Mexico": "MX", "Singapore": "SG",
    "Thailand": "TH", "United States": "US", "United Kingdom": "GB",
    "Germany": "DE", "France": "FR", "Netherlands": "NL", "Finland": "FI",
    "Sweden": "SE", "Poland": "PL", "Turkey": "TR",
    "United Arab Emirates": "AE",
}
LINK_RE = re.compile(r"vless://[^\s\"'<>\\]+")


def fetch_page(url):
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                      "AppleWebKit/537.36 (KHTML, like Gecko) "
                      "Chrome/131.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml",
        "Accept-Language": "en-US,en;q=0.9",
    })
    last = None
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                body = r.read().decode("utf-8", "replace")
            if "Just a moment" in body or "cf_chl" in body or "challenge-platform" in body:
                raise RuntimeError("Cloudflare challenge page returned instead of the table")
            return body
        except Exception as e:  # noqa: BLE001 - report and retry
            last = e
            print(f"fetch attempt {attempt + 1} failed: {e}", flush=True)
            time.sleep(5)
    raise RuntimeError(f"could not fetch source page: {last}")


def valid_link(link):
    if "..." in link or "…" in link:
        return False
    try:
        u = urllib.parse.urlparse(link)
        q = dict(urllib.parse.parse_qsl(u.query))
    except ValueError:
        return False
    return bool(u.hostname and u.port and u.username
                and q.get("security") == "reality" and q.get("pbk"))


def find_country(text):
    for name in COUNTRIES:  # longest names first
        if re.search(r"\b" + re.escape(name) + r"\b", text):
            return name
    return None


def parse_page(page):
    """Return [{'country':..., 'link':...}] deduplicated."""
    page = htmlmod.unescape(page)
    items, seen = [], set()

    def add(country, link):
        link = link.rstrip(").,;")
        if country and link not in seen and valid_link(link):
            seen.add(link)
            items.append({"country": country, "link": link})

    # Primary: table rows, country cell precedes the link cell.
    for row in re.split(r"<tr[\s>]", page, flags=re.I)[1:]:
        text = re.sub(r"<[^>]+>", " ", row)
        country = find_country(text)
        for link in LINK_RE.findall(row):
            add(country, link)
    if len(items) >= 5:
        return items
    # Fallback: nearest preceding country name for each link in the document.
    items, seen = [], set()
    for m in LINK_RE.finditer(page):
        window = re.sub(r"<[^>]+>", " ", page[max(0, m.start() - 2000):m.start()])
        country = None
        best = -1
        for name in COUNTRIES:
            pos = window.rfind(name)
            if pos > best:
                best, country = pos, name
        add(country, m.group(0))
    return items


def outbound(url, tag):
    u = urllib.parse.urlparse(url)
    q = dict(urllib.parse.parse_qsl(u.query))
    net = q.get("type", "tcp")
    if net == "raw":
        net = "tcp"
    stream = {"network": net, "security": q.get("security", "reality")}
    if stream["security"] == "reality":
        stream["realitySettings"] = {
            "serverName": q.get("sni", ""), "fingerprint": q.get("fp", "chrome"),
            "publicKey": q.get("pbk", ""), "shortId": q.get("sid", ""),
            "spiderX": q.get("spx", "/"),
        }
    elif stream["security"] == "tls":
        stream["tlsSettings"] = {"serverName": q.get("sni", q.get("host", "")),
                                 "fingerprint": q.get("fp", "chrome")}
        if q.get("alpn"):
            stream["tlsSettings"]["alpn"] = q["alpn"].split(",")
    if net == "ws":
        stream["wsSettings"] = {"path": q.get("path", "/"),
                                "headers": {"Host": q.get("host", "")}}
    if net == "grpc":
        stream["grpcSettings"] = {"serviceName": q.get("serviceName", "")}
    return {"tag": tag, "protocol": "vless",
            "settings": {"address": u.hostname, "port": u.port, "id": u.username,
                         "encryption": q.get("encryption", "none"),
                         "flow": q.get("flow", "")},
            "streamSettings": stream}


def test_one(item, idx):
    port = 18100 + idx
    cfg = {"log": {"loglevel": "warning"},
           "inbounds": [{"port": port, "listen": "127.0.0.1", "protocol": "socks",
                         "settings": {"udp": False}}],
           "outbounds": [outbound(item["link"], "proxy")]}
    path = f"/tmp/xray-test-{port}.json"
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.Popen([XRAY, "run", "-c", path],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    res = {"country": item["country"], "link": item["link"], "ok": False}
    try:
        time.sleep(1.0)
        if p.poll() is not None:
            res["error"] = "xray_exit"
            return res
        t = time.time()
        r = subprocess.run(["curl", "-sS", "--noproxy", "*", "--max-time", str(TIMEOUT),
                            "--socks5-hostname", f"127.0.0.1:{port}", TRACE_URL],
                           capture_output=True, text=True)
        res["ms"] = round((time.time() - t) * 1000)
        if r.returncode == 0 and "ip=" in r.stdout:
            d = dict(l.split("=", 1) for l in r.stdout.strip().splitlines() if "=" in l)
            res.update(ok=True, exit_ip=d.get("ip"), loc=d.get("loc"))
            want = COUNTRY_CODE.get(item["country"])
            res["loc_match"] = (want is None or d.get("loc") == want)
        else:
            res["error"] = f"curl_rc={r.returncode}"
        return res
    finally:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()


def host_of(link):
    return urllib.parse.urlparse(link).hostname or ""


def select_best(results, per_country=PER_COUNTRY):
    """Best healthy per country: location match first, then latency, diverse hosts."""
    by_country = {}
    for r in results:
        if r["ok"]:
            by_country.setdefault(r["country"], []).append(r)
    selected = {}
    for country, lst in by_country.items():
        lst.sort(key=lambda r: (not r.get("loc_match", True), r.get("ms", 999999)))
        picks = []
        for r in lst:  # first pass: distinct hosts
            if all(host_of(r["link"]) != host_of(p["link"]) for p in picks):
                picks.append(r)
            if len(picks) >= per_country:
                break
        for r in lst:  # fill if needed
            if len(picks) >= per_country:
                break
            if r not in picks:
                picks.append(r)
        selected[country] = [
            {"link": p["link"], "ms": p.get("ms"), "exit_ip": p.get("exit_ip"),
             "loc": p.get("loc")} for p in picks]
    return selected


def main():
    page = fetch_page(SOURCE_URL)
    m = re.search(r"Updated:\s*(?:<[^>]+>)*\s*([0-9:]+)\s*(?:<[^>]+>)*\s*[–-]\s*"
                  r"(?:<[^>]+>)*\s*([0-9-]+)", page)
    source_updated = f"{m.group(2)} {m.group(1)} UTC" if m else None
    items = parse_page(page)
    print(f"source_updated={source_updated} parsed_unique={len(items)}", flush=True)
    if not items:
        print("ERROR: no valid Reality links parsed; keeping previous results.json")
        return 2
    with ThreadPoolExecutor(max_workers=10) as ex:
        results = list(ex.map(lambda a: test_one(a[1], a[0]), enumerate(items)))
    healthy = [r for r in results if r["ok"]]
    for r in sorted(results, key=lambda r: (r["country"], not r["ok"], r.get("ms", 999999))):
        print(r["country"], host_of(r["link"]), "OK" if r["ok"] else "FAIL",
              r.get("ms", ""), r.get("loc", ""),
              "" if r.get("loc_match", True) else "LOC_MISMATCH", flush=True)
    print(f"healthy {len(healthy)}/{len(results)}")
    selected = select_best(results)
    if not selected:
        print("ERROR: no healthy configs; keeping previous results.json")
        return 2
    out = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": SOURCE_URL,
        "source_updated": source_updated,
        "tested": len(results),
        "healthy": len(healthy),
        "countries": dict(sorted(selected.items())),
    }
    with open("results.json", "w") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    print("selected:", {c: len(v) for c, v in out["countries"].items()})
    return 0


if __name__ == "__main__":
    sys.exit(main())
