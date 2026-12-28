#!/usr/bin/env python3
"""Fetch per-country Reality exits, direct-test each with Xray, keep best per country.

Source: Au1rxx/free-vpn-subscriptions by-country feeds (hourly, HTTP-verified).
ipspeed.info returns 403 to GitHub Actions runners, so it is not used.
Runs on GitHub Actions (public repo). No user secrets involved: the front
config never enters this repo; only public exit configs are tested and the
healthy ones are written to results.json for the Cloudflare Worker to chain.
"""
import base64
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

FEED = ("https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions"
        "/main/output/by-country/v2ray-base64-{code}.txt")
XRAY = os.environ.get("XRAY_BIN", "./xray/xray")
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
GEMINI_URL = "https://gemini.google.com/app"
AISTUDIO_URL = "https://aistudio.google.com/"
BLOCK_MARKERS = ("isn't available", "is not available", "not available in your",
                 "unsupported region", "unusual traffic", "our systems have detected")
PER_COUNTRY = int(os.environ.get("PER_COUNTRY", "2"))
CANDIDATES = int(os.environ.get("CANDIDATES_PER_COUNTRY", "12"))
TIMEOUT = 10

COUNTRIES = {
    "US": "United States", "CA": "Canada", "GB": "United Kingdom",
    "DE": "Germany", "NL": "Netherlands", "FR": "France", "FI": "Finland",
    "SE": "Sweden", "PL": "Poland", "CH": "Switzerland", "AT": "Austria",
    "CZ": "Czech Republic", "JP": "Japan", "KR": "South Korea",
    "SG": "Singapore", "HK": "Hong Kong", "AU": "Australia",
    "TH": "Thailand", "IN": "India", "MX": "Mexico",
    "AE": "United Arab Emirates", "TR": "Turkey", "TW": "Taiwan",
    "MY": "Malaysia", "VN": "Vietnam",
}
LINK_RE = re.compile(r"vless://[^\s\"'<>\\]+")


def fetch_text(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "chain-sub-tester/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def decode_feed(text):
    """Feed is base64 of newline-separated links; tolerate plain text too."""
    text = text.strip()
    if "vless://" in text:
        return text
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4)).decode("utf-8", "replace")
    except Exception:
        return text


def valid_link(link):
    if "..." in link or "…" in link:
        return False
    try:
        u = urllib.parse.urlparse(link)
        q = dict(urllib.parse.parse_qsl(u.query))
    except ValueError:
        return False
    return bool(u.hostname and u.port and u.username
                and q.get("security") == "reality" and q.get("pbk")
                and q.get("type", "tcp") in ("tcp", "raw")
                and q.get("encryption", "none") in ("none", ""))


def candidate_score(link):
    u = urllib.parse.urlparse(link)
    q = dict(urllib.parse.parse_qsl(u.query))
    score = 0
    if u.port == 443:
        score += 3
    if q.get("flow") == "xtls-rprx-vision":
        score += 2
    if q.get("fp") == "chrome":
        score += 1
    if re.fullmatch(r"[0-9.]+", u.hostname or ""):
        score += 1  # IP form avoids DNS surprises behind the chain
    return -score


def collect():
    items = []
    for code, country in COUNTRIES.items():
        try:
            text = decode_feed(fetch_text(FEED.format(code=code)))
        except Exception as e:  # country file may not exist in this snapshot
            print(f"{code}: feed skipped ({e})", flush=True)
            continue
        links, seen_hosts = [], set()
        raw = [l.rstrip(").,;") for l in LINK_RE.findall(text)]
        raw = [l for l in dict.fromkeys(raw) if valid_link(l)]
        raw.sort(key=candidate_score)
        for link in raw:  # distinct hosts first
            host = urllib.parse.urlparse(link).hostname
            if host not in seen_hosts:
                seen_hosts.add(host)
                links.append(link)
            if len(links) >= CANDIDATES:
                break
        print(f"{code} {country}: {len(raw)} reality candidates, testing {len(links)}",
              flush=True)
        items += [{"country": country, "link": l, "source": "main"} for l in links]
    # Second source: CNT-Cafe (configs tested from inside Iran, plain links,
    # mixed protocols). Country is unknown up front; the detected exit
    # country relabels it during testing.
    try:
        text = decode_feed(fetch_text(
            "https://raw.githubusercontent.com/CNT-Cafe/Public-Configs/main/"
            "%E2%9C%A7%20Public%20Configs"))
        seen = {urllib.parse.urlparse(i["link"]).hostname for i in items}
        raw = [l.rstrip(").,;") for l in LINK_RE.findall(text)]
        raw = [l for l in dict.fromkeys(raw) if valid_link(l)]
        raw.sort(key=candidate_score)
        extra = []
        for link in raw:
            host = urllib.parse.urlparse(link).hostname
            if host not in seen:
                seen.add(host)
                extra.append(link)
            if len(extra) >= 60:
                break
        print(f"CNT-Cafe: {len(raw)} reality candidates, testing {len(extra)}",
              flush=True)
        items += [{"country": "Unknown", "link": l, "source": "cnt"} for l in extra]
    except Exception as e:
        print(f"CNT-Cafe skipped ({e})", flush=True)
    # Extra Japan candidates from other GitHub sources, so the sub carries
    # several distinct Japan exits (Muse video is region-sensitive).
    extra_sources = [
        ("morpheusadam",
         "https://raw.githubusercontent.com/morpheusadam/v2ray-config"
         "/main/subs/bundles/verified.txt", True),
        ("kamaji",
         "https://raw.githubusercontent.com/shabane/kamaji/master/hub/JP.txt",
         False),
        ("Argh73",
         "https://raw.githubusercontent.com/Argh73/VpnConfigCollector"
         "/main/Splitted-By-Country/Japan.txt", False),
    ]
    seen = {urllib.parse.urlparse(i["link"]).hostname for i in items}
    for name, url, filter_japan in extra_sources:
        try:
            text = decode_feed(fetch_text(url))
            raw = [l.rstrip(").,;") for l in LINK_RE.findall(text)]
            raw = [l for l in dict.fromkeys(raw) if valid_link(l)]
            if filter_japan:
                raw = [l for l in raw if re.search(
                    r"japan|\bJP\b|🇯🇵",
                    urllib.parse.unquote(urllib.parse.urlparse(l).fragment),
                    re.I)]
            raw.sort(key=candidate_score)
            extra = []
            for link in raw:
                host = urllib.parse.urlparse(link).hostname
                if host not in seen:
                    seen.add(host)
                    extra.append(link)
                if len(extra) >= 12:
                    break
            print(f"{name} Japan: {len(raw)} reality candidates, "
                  f"testing {len(extra)}", flush=True)
            items += [{"country": "Japan", "link": l, "source": "extra"}
                      for l in extra]
        except Exception as e:
            print(f"{name} Japan skipped ({e})", flush=True)
    return items


def outbound(url, tag):
    u = urllib.parse.urlparse(url)
    q = dict(urllib.parse.parse_qsl(u.query))
    net = q.get("type", "tcp")
    if net == "raw":
        net = "tcp"
    stream = {"network": net, "security": "reality",
              "realitySettings": {
                  "serverName": q.get("sni", ""),
                  "fingerprint": q.get("fp", "chrome"),
                  "publicKey": q.get("pbk", ""),
                  "shortId": q.get("sid", ""),
                  "spiderX": q.get("spx", "/")}}
    return {"tag": tag, "protocol": "vless",
            "settings": {"address": u.hostname, "port": u.port, "id": u.username,
                         "encryption": q.get("encryption", "none"),
                         "flow": q.get("flow", "")},
            "streamSettings": stream}


DIRECT_IP = None


def direct_ip():
    """Runner's own exit IP; a test returning it went direct, not via xray."""
    global DIRECT_IP
    if DIRECT_IP is None:
        env = {k: v for k, v in os.environ.items()
               if not k.lower().endswith("_proxy")}
        try:
            r = subprocess.run(["curl", "-sS", "--max-time", "10", TRACE_URL],
                               capture_output=True, text=True, env=env)
            d = dict(l.split("=", 1) for l in r.stdout.strip().splitlines()
                     if "=" in l)
            DIRECT_IP = d.get("ip", "")
        except Exception:
            DIRECT_IP = ""
        print(f"runner direct ip: {DIRECT_IP or 'unknown'}", flush=True)
    return DIRECT_IP


def probe_google(port, url, env):
    """True if the exit IP can open the Google service (no region/IP block page)."""
    try:
        r = subprocess.run(
            ["curl", "-sS", "-L", "--max-time", "8",
             "-A", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/131.0 Safari/537.36",
             "-w", "\n%{http_code}", "--socks5-hostname", f"127.0.0.1:{port}", url],
            capture_output=True, text=True, env=env)
    except Exception:
        return False
    if r.returncode != 0:
        return False
    body, _, code = r.stdout.rpartition("\n")
    if code.strip() not in ("200", "302", "303"):
        return False
    low = body.lower()
    return not any(m in low for m in BLOCK_MARKERS)


def probe_youtube_loc(port, env):
    """Country YouTube/Google thinks this exit IP is in (GL code)."""
    try:
        r = subprocess.run(
            ["curl", "-sS", "--max-time", "10",
             "--socks5-hostname", f"127.0.0.1:{port}",
             "https://www.youtube.com/"],
            capture_output=True, text=True, env=env)
    except Exception:
        return None
    m = re.search(r'"GL":"([A-Z]{2})"', r.stdout) or \
        re.search(r'"countryCode":"([A-Z]{2})"', r.stdout)
    return m.group(1) if m else None


def probe_binance(port, env):
    """True if Binance serves this exit, False if region-blocked."""
    try:
        r = subprocess.run(
            ["curl", "-sS", "--max-time", "10", "-w", "\n%{http_code}",
             "--socks5-hostname", f"127.0.0.1:{port}",
             "https://www.binance.com/en"],
            capture_output=True, text=True, env=env)
    except Exception:
        return None
    body, _, code = r.stdout.rpartition("\n")
    low = body.lower()
    if code.strip() == "451" or "restricted" in low and "binance" in low:
        return False
    return code.strip() in ("200", "302", "303")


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
    res = {"country": item["country"], "link": item["link"], "ok": False,
           "source": item.get("source", "main")}
    try:
        time.sleep(1.0)
        if p.poll() is not None:
            res["error"] = "xray_exit"
            return res
        t = time.time()
        # NOTE: never pass --noproxy here; "*" disables even the explicit
        # --socks5-hostname proxy and curl goes direct (false positives).
        env = {k: v for k, v in os.environ.items()
               if not k.lower().endswith("_proxy")}
        r = subprocess.run(["curl", "-sS", "--max-time", str(TIMEOUT),
                            "--socks5-hostname", f"127.0.0.1:{port}", TRACE_URL],
                           capture_output=True, text=True, env=env)
        res["ms"] = round((time.time() - t) * 1000)
        if r.returncode == 0 and "ip=" in r.stdout:
            d = dict(l.split("=", 1) for l in r.stdout.strip().splitlines() if "=" in l)
            if d.get("ip") and d.get("ip") == direct_ip():
                res["error"] = "direct_leak"
                return res
            res.update(ok=True, exit_ip=d.get("ip"), loc=d.get("loc"),
                       gemini=probe_google(port, GEMINI_URL, env),
                       aistudio=probe_google(port, AISTUDIO_URL, env),
                       yt_loc=probe_youtube_loc(port, env),
                       binance=probe_binance(port, env))
            want = {v: k for k, v in COUNTRIES.items()}.get(item["country"])
            # Second geo source: Cloudflare loc and client geo DBs disagree
            # sometimes (an "Australia" exit showed as BD in PattNG).
            geo = None
            try:
                geo = json.loads(fetch_text(
                    f"http://ip-api.com/json/{d.get('ip')}?fields=countryCode",
                    timeout=8)).get("countryCode")
            except Exception:
                pass
            res["geo"] = geo
            # Feed country labels are often wrong. Trust the detected
            # country when both sources agree, and relabel to it.
            if geo and d.get("loc") == geo and geo in COUNTRIES:
                res["country"] = COUNTRIES[geo]
                res["loc_match"] = True
            else:
                # Unknown-country candidates (second source) only pass when
                # both geo sources agreed above and relabeled them.
                res["loc_match"] = (want is not None and d.get("loc") == want
                                    and geo in (None, want))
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
    by_country = {}
    for r in results:
        if r["ok"] and r.get("loc_match", True) and r.get("source") != "cnt":
            by_country.setdefault(r["country"], []).append(r)
    selected = {}
    for country, lst in by_country.items():
        lst.sort(key=lambda r: (not r.get("gemini"), r.get("ms", 999999)))
        limit = 999 if country in ("Japan", "Australia") else per_country
        picks = []
        for r in lst:
            if all(host_of(r["link"]) != host_of(p["link"]) for p in picks):
                picks.append(r)
            if len(picks) >= limit:
                break
        for r in lst:
            if len(picks) >= limit:
                break
            if r not in picks:
                picks.append(r)
        selected[country] = [
            {"link": p["link"], "ms": p.get("ms"), "exit_ip": p.get("exit_ip"),
             "loc": p.get("loc"), "gemini": bool(p.get("gemini")),
             "aistudio": bool(p.get("aistudio")),
             "yt_loc": p.get("yt_loc"),
             "binance": p.get("binance")} for p in picks]
    return selected


def main():
    items = collect()
    print(f"total candidates to test: {len(items)}", flush=True)
    if not items:
        print("ERROR: no candidates collected; keeping previous results.json")
        return 2
    direct_ip()
    with ThreadPoolExecutor(max_workers=10) as ex:
        results = list(ex.map(lambda a: test_one(a[1], a[0]), enumerate(items)))
    healthy = [r for r in results if r["ok"]]
    for r in sorted(results, key=lambda r: (r["country"], not r["ok"], r.get("ms", 999999))):
        print(r["country"], host_of(r["link"]), "OK" if r["ok"] else "FAIL",
              r.get("ms", ""), r.get("loc", ""),
              "" if r.get("loc_match", True) else "LOC_MISMATCH",
              "GEMINI" if r.get("gemini") else "",
              "AISTUDIO" if r.get("aistudio") else "", flush=True)
    print(f"healthy {len(healthy)}/{len(results)}")
    selected = select_best(results)
    # CNT-Cafe configs are NOT chained: tested only, served plain.
    plain = [{"country": r["country"], "link": r["link"], "ms": r.get("ms"),
              "exit_ip": r.get("exit_ip"), "loc": r.get("loc"),
              "gemini": bool(r.get("gemini")), "aistudio": bool(r.get("aistudio")),
              "yt_loc": r.get("yt_loc"), "binance": r.get("binance")}
             for r in sorted((r for r in results if r["ok"]
                              and r.get("loc_match") and r.get("source") == "cnt"
                              and r.get("loc") in ("JP", "AU")),
                             key=lambda r: r.get("ms", 999999))]
    if not selected:
        print("ERROR: no healthy configs; keeping previous results.json")
        return 2
    out = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "Au1rxx/free-vpn-subscriptions by-country feeds",
        "tested": len(results),
        "healthy": len(healthy),
        "countries": dict(sorted(selected.items())),
        "plain": plain,
    }
    with open("results.json", "w") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    print("selected:", {c: len(v) for c, v in out["countries"].items()})
    return 0


if __name__ == "__main__":
    sys.exit(main())
