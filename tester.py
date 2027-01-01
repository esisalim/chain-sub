#!/usr/bin/env python3
"""Fetch per-country Reality + WS/gRPC/xHTTP+TLS exits, direct-test each with Xray.

Sources:
- Au1rxx/free-vpn-subscriptions by-country feeds (Reality + VLESS/VMess WS+TLS)
- Argh73/VpnConfigCollector by-country feeds (VLESS/VMess WS+TLS + extra Japan Reality)
- CNT-Cafe & kamaji & morpheusadam (extra Reality)

Runs on GitHub Actions (public repo). No user secrets involved: the front
config never enters this repo; only public exit configs are tested and the
healthy ones are written to results.json for the Cloudflare Worker / local PC
service to chain.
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
ARGH73_FEED = ("https://raw.githubusercontent.com/Argh73/VpnConfigCollector"
               "/main/Splitted-By-Country/{country_enc}.txt")
OPENPROXYLIST_FEED = ("https://raw.githubusercontent.com/roosterkid/openproxylist"
                      "/main/V2RAY_RAW.txt")
SHATAK_FEED = ("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray"
               "/main/configs/{code_low}/all.txt")
MATIN_SUPER_FEED = ("https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs"
                    "/main/subscriptions/v2ray/super-sub.txt")
BARRY_SS_FEED = ("https://raw.githubusercontent.com/barry-far/V2ray-Config"
                 "/main/Splitted-By-Protocol/ss.txt")
MIN_MBPS = float(os.environ.get("MIN_MBPS", "5.0"))
XRAY = os.environ.get("XRAY_BIN", "./xray/xray")
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=2000000"
CLIP_URL = "https://speed.cloudflare.com/__down?bytes=400000"
GEMINI_URL = "https://gemini.google.com/app"
AISTUDIO_URL = "https://aistudio.google.com/"
BLOCK_MARKERS = ("isn't available", "is not available", "not available in your",
                 "unsupported region", "unusual traffic", "our systems have detected")
PER_COUNTRY = int(os.environ.get("PER_COUNTRY", "2"))
CANDIDATES = int(os.environ.get("CANDIDATES_PER_COUNTRY", "12"))
WS_CANDIDATES = int(os.environ.get("WS_CANDIDATES_PER_COUNTRY", "6"))
WS_CANDIDATES_PRIORITY = int(os.environ.get("WS_CANDIDATES_PRIORITY", "25"))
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
PRIORITY_COUNTRIES = ("Japan", "Australia")
VLESS_RE = re.compile(r"vless://[^\s\"'<>\\]+")
VMESS_RE = re.compile(r"vmess://[A-Za-z0-9+/=_-]+")
SS_RE = re.compile(r"ss://[^\s\"'<>\\]+")
SS_METHODS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "chacha20-poly1305",
    "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}
CF_CDN_RE = re.compile(r"^(104\.(1[6-9]|2[0-9]|3[01])\.|172\.6[4-9]\.|172\.7[01]\.|188\.114\.)")


def fetch_text(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": "chain-sub-tester/1.1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def decode_feed(text):
    """Feed is base64 of newline-separated links; tolerate plain text too."""
    text = text.strip()
    if "vless://" in text or "vmess://" in text:
        return text
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4)).decode("utf-8", "replace")
    except Exception:
        return text


def parse_vmess(link):
    if not link.startswith("vmess://"):
        return None
    raw = link[8:].strip()
    try:
        raw = raw.replace("-", "+").replace("_", "/")
        data = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace")
        obj = json.loads(data)
        if not isinstance(obj, dict):
            return None
        return obj
    except Exception:
        return None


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


def valid_ws_link(link):
    if "..." in link or "…" in link:
        return False
    if link.startswith("vmess://"):
        obj = parse_vmess(link)
        if not obj:
            return False
        try:
            port = int(obj.get("port", 0))
        except (TypeError, ValueError):
            return False
        return bool(obj.get("add") and 1 <= port <= 65535 and obj.get("id")
                    and str(obj.get("tls", "")).lower() == "tls"
                    and str(obj.get("net", "")).lower() in ("ws", "grpc", "xhttp"))
    try:
        u = urllib.parse.urlparse(link)
        q = dict(urllib.parse.parse_qsl(u.query))
    except ValueError:
        return False
    return bool(u.hostname and u.port and u.username
                and q.get("security") == "tls"
                and q.get("type") in ("ws", "grpc", "xhttp")
                and q.get("encryption", "none") in ("none", ""))


def parse_ss(link):
    if not link.startswith("ss://") or "..." in link or "…" in link:
        return None
    try:
        u = urllib.parse.urlparse(link)
        if u.query and "plugin=" in u.query:
            return None
        if u.hostname and u.port and u.username:
            user = urllib.parse.unquote(u.username)
            if ":" not in user:
                raw = user.replace("-", "+").replace("_", "/")
                user = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace")
            if ":" not in user:
                return None
            method, password = user.split(":", 1)
            host, port = u.hostname, int(u.port)
        else:
            body = link[5:].split("#", 1)[0].split("?", 1)[0].strip()
            raw = body.replace("-", "+").replace("_", "/")
            dec = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace")
            if "@" not in dec or ":" not in dec:
                return None
            creds, hp = dec.rsplit("@", 1)
            method, password = creds.split(":", 1)
            host, port_s = hp.rsplit(":", 1)
            host = host.strip("[]")
            port = int(port_s)
        if method.lower() not in SS_METHODS or not (1 <= port <= 65535) or not host or not password:
            return None
        return {"host": host, "port": port, "method": method.lower(), "password": password}
    except Exception:
        return None


def valid_ss_link(link):
    return parse_ss(link) is not None


def host_of(link):
    if link.startswith("vmess://"):
        obj = parse_vmess(link)
        return str((obj or {}).get("add", "")).strip()
    if link.startswith("ss://"):
        obj = parse_ss(link)
        return str((obj or {}).get("host", "")).strip()
    try:
        return urllib.parse.urlparse(link).hostname or ""
    except ValueError:
        return ""


def candidate_score(link):
    score = 0
    if link.startswith("vmess://"):
        obj = parse_vmess(link) or {}
        host = str(obj.get("add", ""))
        try:
            port = int(obj.get("port", 0))
        except (TypeError, ValueError):
            port = 0
        if port == 443:
            score += 3
        if str(obj.get("net", "")).lower() == "ws":
            score += 2
        if CF_CDN_RE.match(host):
            score -= 4  # prefer real origin servers over Cloudflare CDN IPs
        return -score
    u = urllib.parse.urlparse(link)
    q = dict(urllib.parse.parse_qsl(u.query))
    host = u.hostname or ""
    if u.port == 443:
        score += 3
    if q.get("flow") == "xtls-rprx-vision":
        score += 2
    if q.get("fp") == "chrome":
        score += 1
    if q.get("security") == "tls":
        if q.get("type") == "ws":
            score += 2
        if CF_CDN_RE.match(host):
            score -= 4
    elif re.fullmatch(r"[0-9.]+", host):
        score += 1  # IP form avoids DNS surprises behind the chain
    return -score


def extract_ws_candidates(text):
    vless_raw = [l.rstrip(").,;") for l in VLESS_RE.findall(text)]
    vmess_raw = [l.rstrip(").,;") for l in VMESS_RE.findall(text)]
    combined = [l for l in dict.fromkeys(vless_raw + vmess_raw) if valid_ws_link(l)]
    combined.sort(key=candidate_score)
    return combined


def collect():
    items = []
    au1rxx_texts = {}
    for code, country in COUNTRIES.items():
        try:
            text = decode_feed(fetch_text(FEED.format(code=code)))
            au1rxx_texts[code] = text
        except Exception as e:  # country file may not exist in this snapshot
            print(f"{code}: feed skipped ({e})", flush=True)
            continue
        links, seen_hosts = [], set()
        raw = [l.rstrip(").,;") for l in VLESS_RE.findall(text)]
        raw = [l for l in dict.fromkeys(raw) if valid_link(l)]
        raw.sort(key=candidate_score)
        for link in raw:  # distinct hosts first
            host = host_of(link)
            if host not in seen_hosts:
                seen_hosts.add(host)
                links.append(link)
            if len(links) >= CANDIDATES:
                break
        print(f"{code} {country}: {len(raw)} reality candidates, testing {len(links)}",
              flush=True)
        items += [{"country": country, "link": l, "source": "main", "feed": "Au1rxx"} for l in links]

    # Second source: CNT-Cafe (configs tested from inside Iran, plain links,
    # mixed protocols). Country is unknown up front; the detected exit
    # country relabels it during testing.
    try:
        text = decode_feed(fetch_text(
            "https://raw.githubusercontent.com/CNT-Cafe/Public-Configs/main/"
            "%E2%9C%A7%20Public%20Configs"))
        seen = {host_of(i["link"]) for i in items}
        raw = [l.rstrip(").,;") for l in VLESS_RE.findall(text)]
        raw = [l for l in dict.fromkeys(raw) if valid_link(l)]
        raw.sort(key=candidate_score)
        extra = []
        for link in raw:
            host = host_of(link)
            if host not in seen:
                seen.add(host)
                extra.append(link)
            if len(extra) >= 60:
                break
        print(f"CNT-Cafe: {len(raw)} reality candidates, testing {len(extra)}",
              flush=True)
        items += [{"country": "Unknown", "link": l, "source": "cnt", "feed": "CNT-Cafe"} for l in extra]
    except Exception as e:
        print(f"CNT-Cafe skipped ({e})", flush=True)

    # Extra Japan Reality candidates from other GitHub sources
    extra_sources = [
        ("kamaji",
         "https://raw.githubusercontent.com/shabane/kamaji/master/hub/JP.txt",
         False),
        ("Argh73",
         "https://raw.githubusercontent.com/Argh73/VpnConfigCollector"
         "/main/Splitted-By-Country/Japan.txt", False),
    ]
    argh73_texts = {}
    seen = {host_of(i["link"]) for i in items}
    for name, url, filter_japan in extra_sources:
        try:
            text = decode_feed(fetch_text(url))
            if name == "Argh73":
                argh73_texts["Japan"] = text
            raw = [l.rstrip(").,;") for l in VLESS_RE.findall(text)]
            raw = [l for l in dict.fromkeys(raw) if valid_link(l)]
            if filter_japan:
                raw = [l for l in raw if re.search(
                    r"japan|\bJP\b|🇯🇵",
                    urllib.parse.unquote(urllib.parse.urlparse(l).fragment),
                    re.I)]
            raw.sort(key=candidate_score)
            extra = []
            for link in raw:
                host = host_of(link)
                if host not in seen:
                    seen.add(host)
                    extra.append(link)
                if len(extra) >= 12:
                    break
            print(f"{name} Japan: {len(raw)} reality candidates, "
                  f"testing {len(extra)}", flush=True)
            items += [{"country": "Japan", "link": l, "source": "extra", "feed": name}
                      for l in extra]
        except Exception as e:
            print(f"{name} Japan skipped ({e})", flush=True)

    # WS/gRPC/xHTTP + TLS exits (VLESS + VMess) from Au1rxx + Argh73 for ALL
    # countries, for use behind a Reality front where Reality-over-Reality fails.
    ws_seen = set()
    for code, country in COUNTRIES.items():
        au_text = au1rxx_texts.get(code, "")
        argh_text = argh73_texts.get(country)
        if argh_text is None:
            try:
                url = ARGH73_FEED.format(country_enc=urllib.parse.quote(country))
                argh_text = decode_feed(fetch_text(url, timeout=12))
                argh73_texts[country] = argh_text
            except Exception:
                argh_text = ""
        cap = WS_CANDIDATES_PRIORITY if country in PRIORITY_COUNTRIES else WS_CANDIDATES
        picked = []
        for feed_name, ftext in (("Au1rxx", au_text), ("Argh73", argh_text or "")):
            if not ftext.strip():
                continue
            for link in extract_ws_candidates(ftext):
                host = host_of(link)
                key = (host, "vmess" if link.startswith("vmess://") else "vless")
                if host and key not in ws_seen:
                    ws_seen.add(key)
                    picked.append((link, feed_name))
                if len(picked) >= cap:
                    break
            if len(picked) >= cap:
                break
        if picked:
            print(f"WS {code} {country}: testing {len(picked)}", flush=True)
            items += [{"country": country, "link": l, "source": "ws", "feed": fn}
                      for l, fn in picked]

        # Also extract ss:// from already-fetched Au1rxx + Argh73 texts (zero extra HTTP calls)
        ss_cap = 20 if country in PRIORITY_COUNTRIES else 4
        ss_picked = []
        for feed_name, ftext in (("Au1rxx", au_text), ("Argh73", argh_text or "")):
            if not ftext.strip():
                continue
            for line in ftext.splitlines():
                s = line.strip()
                if not s.startswith("ss://"):
                    continue
                link_clean = s.split("#", 1)[0].strip()
                if not valid_ss_link(link_clean):
                    continue
                host = host_of(link_clean)
                key = (host, "ss")
                if host and key not in ws_seen:
                    ws_seen.add(key)
                    ss_picked.append((link_clean, feed_name))
                if len(ss_picked) >= ss_cap:
                    break
            if len(ss_picked) >= ss_cap:
                break
        if ss_picked:
            print(f"SS(Au1rxx+Argh73) {code} {country}: testing {len(ss_picked)}", flush=True)
            items += [{"country": country, "link": l, "source": "ws", "feed": fn}
                      for l, fn in ss_picked]

    # ShatakVPN/ConfigForge-V2Ray (JP + AU: ss:// + WS+TLS)
    for code, country in (("JP", "Japan"), ("AU", "Australia")):
        try:
            stext = decode_feed(fetch_text(SHATAK_FEED.format(code_low=code.lower()), timeout=15))
            s_ss = []
            for line in stext.splitlines():
                s = line.strip()
                if not s.startswith("ss://"):
                    continue
                link_clean = s.split("#", 1)[0].strip()
                if not valid_ss_link(link_clean):
                    continue
                host = host_of(link_clean)
                key = (host, "ss")
                if host and key not in ws_seen:
                    ws_seen.add(key)
                    s_ss.append(link_clean)
                if len(s_ss) >= 25:
                    break
            if s_ss:
                print(f"ShatakVPN {code} ss://: testing {len(s_ss)}", flush=True)
                items += [{"country": country, "link": l, "source": "ws", "feed": "ShatakVPN"} for l in s_ss]
        except Exception as e:
            print(f"ShatakVPN {code} skipped ({e})", flush=True)

    # MatinGhanbari/v2ray-configs super-sub (pre-tested ss://)
    try:
        mtext = decode_feed(fetch_text(MATIN_SUPER_FEED, timeout=15))
        m_ss = []
        for line in mtext.splitlines():
            s = line.strip()
            if not s.startswith("ss://"):
                continue
            link_clean = s.split("#", 1)[0].strip()
            if not valid_ss_link(link_clean):
                continue
            host = host_of(link_clean)
            key = (host, "ss")
            if host and key not in ws_seen:
                ws_seen.add(key)
                m_ss.append(link_clean)
            if len(m_ss) >= 25:
                break
        if m_ss:
            print(f"MatinGhanbari super-sub ss://: testing {len(m_ss)}", flush=True)
            items += [{"country": "Unknown", "link": l, "source": "ws", "feed": "MatinGhanbari"} for l in m_ss]
    except Exception as e:
        print(f"MatinGhanbari skipped ({e})", flush=True)

    # barry-far/V2ray-Config ss.txt (only JP and AU tagged to keep runtime tight)
    try:
        btext = decode_feed(fetch_text(BARRY_SS_FEED, timeout=15))
        b_added = {"Japan": 0, "Australia": 0}
        for line in btext.splitlines():
            s = line.strip()
            if not s.startswith("ss://"):
                continue
            link_part, _, frag_raw = s.partition("#")
            frag = urllib.parse.unquote(frag_raw)
            cname = None
            if re.search(r"🇯🇵|(?<![A-Z])JP(?![A-Z])|japan", frag, re.I):
                cname = "Japan"
            elif re.search(r"🇦🇺|(?<![A-Z])AU(?![A-Z])|australia", frag, re.I):
                cname = "Australia"
            if not cname or b_added[cname] >= 15:
                continue
            link_clean = link_part.strip()
            if not valid_ss_link(link_clean):
                continue
            host = host_of(link_clean)
            key = (host, "ss")
            if host and key not in ws_seen:
                ws_seen.add(key)
                items.append({"country": cname, "link": link_clean, "source": "ws", "feed": "barry-far"})
                b_added[cname] += 1
        print(f"barry-far ss://: testing JP={b_added['Japan']}, AU={b_added['Australia']}", flush=True)
    except Exception as e:
        print(f"barry-far skipped ({e})", flush=True)

    # openproxylist.com (roosterkid/openproxylist): Shadowsocks (ss://) + VLESS/VMess
    # ss:// chains cleanly behind Reality fronts too, so add healthy ss:// to ws_countries.
    try:
        opl_text = decode_feed(fetch_text(OPENPROXYLIST_FEED, timeout=20))
        ss_lines = [l.strip() for l in opl_text.splitlines() if l.strip().startswith("ss://")]
        ss_by_country = {}
        seen_raw = set()
        for line in ss_lines:
            # Split off fragment (may contain spaces like "🇯🇵[openproxylist.com] ss-JP")
            link_part, _, frag_raw = line.partition("#")
            link_clean = link_part.strip()
            if not link_clean or link_clean in seen_raw or not valid_ss_link(link_clean):
                continue
            seen_raw.add(link_clean)
            frag = urllib.parse.unquote(frag_raw)
            matched = "Unknown"
            for code, cname in COUNTRIES.items():
                if re.search(rf"(?<![A-Z]){code}(?![A-Z])|{re.escape(cname)}", frag, re.I):
                    matched = cname
                    break
            if matched == "Unknown":
                if "🇯🇵" in frag:
                    matched = "Japan"
                elif "🇦🇺" in frag:
                    matched = "Australia"
            ss_by_country.setdefault(matched, []).append(link_clean)
        opl_added = 0
        for cname, links in ss_by_country.items():
            cap = 25 if cname == "Japan" else (10 if cname == "Australia" else 3)
            picked = []
            for link in links:
                host = host_of(link)
                key = (host, "ss")
                if host and key not in ws_seen:
                    ws_seen.add(key)
                    picked.append(link)
                if len(picked) >= cap:
                    break
            if picked:
                items += [{"country": cname, "link": l, "source": "ws", "feed": "openproxylist"} for l in picked]
                opl_added += len(picked)
        print(f"openproxylist ss://: {len(seen_raw)} valid, testing {opl_added} "
              f"(JP={len(ss_by_country.get('Japan', []))}, AU={len(ss_by_country.get('Australia', []))})",
              flush=True)
    except Exception as e:
        print(f"openproxylist skipped ({e})", flush=True)
    return items


def build_tls_stream(net, sni, fp, alpn_str, host, path, service_name, mode):
    tls_settings = {
        "serverName": sni,
        "fingerprint": fp or "chrome",
    }
    if alpn_str:
        alpn_list = [a.strip() for a in str(alpn_str).split(",") if a.strip()]
        if alpn_list:
            tls_settings["alpn"] = alpn_list
    stream = {"network": net, "security": "tls", "tlsSettings": tls_settings}
    if net == "ws":
        ws_obj = {"path": path or "/"}
        if host:
            ws_obj["host"] = host
        stream["wsSettings"] = ws_obj
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": service_name or ""}
    elif net == "xhttp":
        xhttp_obj = {"path": path or "/"}
        if host:
            xhttp_obj["host"] = host
        if mode:
            xhttp_obj["mode"] = mode
        stream["xhttpSettings"] = xhttp_obj
    return stream


def outbound(url, tag):
    if url.startswith("ss://"):
        obj = parse_ss(url)
        if not obj:
            raise ValueError("invalid ss link")
        return {
            "tag": tag,
            "protocol": "shadowsocks",
            "settings": {
                "address": obj["host"],
                "port": obj["port"],
                "method": obj["method"],
                "password": obj["password"],
            },
            "streamSettings": {"network": "tcp", "security": "none"},
        }
    if url.startswith("vmess://"):
        obj = parse_vmess(url)
        if not obj:
            raise ValueError("invalid vmess link")
        net = str(obj.get("net", "ws")).lower()
        host = str(obj.get("host", "") or "")
        sni = str(obj.get("sni", "") or host or obj.get("add", ""))
        path = str(obj.get("path", "") or "/")
        stream = build_tls_stream(
            net=net,
            sni=sni,
            fp=str(obj.get("fp", "") or "chrome"),
            alpn_str=obj.get("alpn", ""),
            host=host,
            path=path,
            service_name=path if net == "grpc" else "",
            mode=str(obj.get("mode", "") or ""),
        )
        return {
            "tag": tag,
            "protocol": "vmess",
            "settings": {
                "vnext": [{
                    "address": str(obj["add"]),
                    "port": int(obj["port"]),
                    "users": [{
                        "id": str(obj["id"]),
                        "alterId": int(obj.get("aid", 0) or 0),
                        "security": str(obj.get("scy", "") or "auto"),
                    }],
                }]
            },
            "streamSettings": stream,
        }

    u = urllib.parse.urlparse(url)
    q = dict(urllib.parse.parse_qsl(u.query))
    net = q.get("type", "tcp")
    if net == "raw":
        net = "tcp"
    if q.get("security") == "tls":
        stream = build_tls_stream(
            net=net,
            sni=q.get("sni") or q.get("host") or u.hostname,
            fp=q.get("fp", "chrome"),
            alpn_str=q.get("alpn", ""),
            host=q.get("host", ""),
            path=q.get("path", "/"),
            service_name=q.get("serviceName", ""),
            mode=q.get("mode", ""),
        )
    else:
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


def probe_antigravity(port, env):
    """True if Google CloudCode (Antigravity) API edge is NOT geo-blocked (404, not 403)
    and generativelanguage.googleapis.com returns JSON instead of HTML 403."""
    try:
        r1 = subprocess.run(
            ["curl", "-sS", "-o", "/dev/null", "--max-time", "6", "-w", "%{http_code}",
             "--socks5-hostname", f"127.0.0.1:{port}",
             "https://daily-cloudcode-pa.googleapis.com/"],
            capture_output=True, text=True, env=env)
        if r1.returncode != 0 or r1.stdout.strip() != "404":
            return False
        r2 = subprocess.run(
            ["curl", "-sS", "--max-time", "6",
             "--socks5-hostname", f"127.0.0.1:{port}",
             "https://generativelanguage.googleapis.com/v1beta/models"],
            capture_output=True, text=True, env=env)
        return r2.returncode == 0 and (r2.stdout or "").lstrip().startswith("{")
    except Exception:
        return False


def probe_speed_mbps(port, env):
    """Measure download throughput (Mbps) on a 3MB Cloudflare speed test payload."""
    try:
        r = subprocess.run(
            ["curl", "-sS", "-o", "/dev/null", "--max-time", "6",
             "-w", "%{speed_download}",
             "--socks5-hostname", f"127.0.0.1:{port}", SPEED_URL],
            capture_output=True, text=True, env=env)
        bps = float((r.stdout or "0").strip() or "0")
        if bps > 0:
            return round((bps * 8.0) / 1_000_000.0, 1)
    except Exception:
        pass
    return None


def probe_stability(port, env, clips=6):
    """Simulate 6 back-to-back 500KB video clips on fresh connections; return count passed (0..6)."""
    ok = 0
    for i in range(clips):
        try:
            r = subprocess.run(
                ["curl", "-sS", "-o", "/dev/null", "--max-time", "4",
                 "--no-keepalive", "-w", "%{size_download}",
                 "--socks5-hostname", f"127.0.0.1:{port}",
                 f"{CLIP_URL}&clip={i}"],
                capture_output=True, text=True, env=env)
            sz = int(float((r.stdout or "0").strip() or "0"))
            if r.returncode == 0 and sz >= 350000:
                ok += 1
        except Exception:
            pass
        if i + 1 < clips:
            time.sleep(0.25)
    return ok


def test_one(item, idx):
    port = 18100 + idx
    res = {"country": item["country"], "link": item["link"], "ok": False,
           "source": item.get("source", "main"), "feed": item.get("feed", "Au1rxx")}
    try:
        out_cfg = outbound(item["link"], "proxy")
    except Exception as e:
        res["error"] = f"parse:{e}"
        return res
    cfg = {"log": {"loglevel": "warning"},
           "inbounds": [{"port": port, "listen": "127.0.0.1", "protocol": "socks",
                         "settings": {"udp": False}}],
           "outbounds": [out_cfg]}
    path = f"/tmp/xray-test-{port}.json"
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.Popen([XRAY, "run", "-c", path],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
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
            yt_loc = probe_youtube_loc(port, env)
            an_blocked = {"RU", "BY", "CN", "HK", "IR", "KP", "SY", "CU"}
            res.update(ok=True, exit_ip=d.get("ip"), loc=d.get("loc"),
                       gemini=probe_google(port, GEMINI_URL, env),
                       aistudio=probe_google(port, AISTUDIO_URL, env),
                       antigravity=(probe_antigravity(port, env) and (yt_loc not in an_blocked) and (d.get("loc") not in an_blocked)),
                       yt_loc=yt_loc,
                       binance=probe_binance(port, env))
            want = {v: k for k, v in COUNTRIES.items()}.get(item["country"])
            # Second geo source + hosting/proxy check (same free ip-api call)
            geo = None
            clean_ip = False
            try:
                ip_info = json.loads(fetch_text(
                    f"http://ip-api.com/json/{d.get('ip')}?fields=countryCode,hosting,proxy",
                    timeout=8))
                geo = ip_info.get("countryCode")
                clean_ip = (ip_info.get("hosting") is False
                            and ip_info.get("proxy") is False)
            except Exception:
                pass
            res["geo"] = geo
            res["clean_ip"] = clean_ip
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
            if res.get("loc_match"):
                res["mbps"] = probe_speed_mbps(port, env)
                if (res.get("mbps") or 0) >= MIN_MBPS:
                    res["clips_ok"] = probe_stability(port, env, clips=6)
                # Clean IP (🏠): ip-api hosting=false & proxy=false AND YouTube country matches
                res["clean_ip"] = bool(res.get("clean_ip") and res.get("yt_loc") == d.get("loc"))
        else:
            res["error"] = f"curl_rc={r.returncode}"
        return res
    finally:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()


def select_best(results, per_country=PER_COUNTRY, source_filter="reality"):
    by_country = {}
    for r in results:
        if not (r["ok"] and r.get("loc_match", True)):
            continue
        if source_filter == "ws":
            if r.get("source") != "ws":
                continue
        else:
            if r.get("source") in ("cnt", "ws"):
                continue
        by_country.setdefault(r["country"], []).append(r)
    selected = {}
    for country, lst in by_country.items():
        # Strictly keep only exits with download speed >= MIN_MBPS (default 5.0 Mbps)
        lst = [r for r in lst if (r.get("mbps") or 0) >= MIN_MBPS]
        if not lst:
            continue
        stable = [r for r in lst if (r.get("clips_ok") or 0) >= 5]
        if stable:
            lst = stable
        lst.sort(key=lambda r: (-(r.get("clips_ok") or 0), not r.get("clean_ip"), not r.get("gemini"), -(r.get("mbps") or 0), r.get("ms", 999999)))
        limit = 999 if country in PRIORITY_COUNTRIES else per_country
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
            {"link": p["link"], "ms": p.get("ms"), "mbps": p.get("mbps"),
             "clips_ok": p.get("clips_ok"),
             "feed": p.get("feed", "Au1rxx"),
             "exit_ip": p.get("exit_ip"),
             "loc": p.get("loc"), "gemini": bool(p.get("gemini")),
             "aistudio": bool(p.get("aistudio")),
             "antigravity": bool(p.get("antigravity")),
             "yt_loc": p.get("yt_loc"),
             "binance": p.get("binance"), "clean_ip": bool(p.get("clean_ip"))} for p in picks]
    return selected


def main():
    items = collect()
    print(f"total candidates to test: {len(items)}", flush=True)
    if not items:
        print("ERROR: no candidates collected; keeping previous results.json")
        return 2
    direct_ip()
    with ThreadPoolExecutor(max_workers=14) as ex:
        results = list(ex.map(lambda a: test_one(a[1], a[0]), enumerate(items)))
    healthy = [r for r in results if r["ok"]]
    for r in sorted(results, key=lambda r: (r.get("source", ""), r["country"], not r["ok"], r.get("ms", 999999))):
        print(r.get("source", ""), r["country"], host_of(r["link"]),
              "OK" if r["ok"] else "FAIL",
              r.get("ms", ""), f"{r['mbps']}Mbps" if r.get("mbps") else "",
              r.get("loc", ""),
              "" if r.get("loc_match", True) else "LOC_MISMATCH",
              "GEMINI" if r.get("gemini") else "",
              "AISTUDIO" if r.get("aistudio") else "",
              "CLEAN_IP" if r.get("clean_ip") else "", flush=True)
    print(f"healthy {len(healthy)}/{len(results)}")
    selected = select_best(results, source_filter="reality")
    ws_selected = select_best(results, source_filter="ws")
    plain = [{"country": r["country"], "link": r["link"], "ms": r.get("ms"),
              "mbps": r.get("mbps"), "clips_ok": r.get("clips_ok"),
              "feed": r.get("feed", "CNT-Cafe"),
              "exit_ip": r.get("exit_ip"), "loc": r.get("loc"),
              "gemini": bool(r.get("gemini")), "aistudio": bool(r.get("aistudio")),
              "yt_loc": r.get("yt_loc"), "binance": r.get("binance"),
              "clean_ip": bool(r.get("clean_ip"))}
             for r in sorted((r for r in results if r["ok"]
                              and r.get("loc_match") and r.get("source") == "cnt"
                              and (r.get("mbps") or 0) >= MIN_MBPS
                              and r.get("loc") in ("JP", "AU")),
                             key=lambda r: -(r.get("mbps") or 0))]
    if not selected and not ws_selected:
        print("ERROR: no healthy configs; keeping previous results.json")
        return 2
    out = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "Au1rxx + Argh73 by-country feeds",
        "tested": len(results),
        "healthy": len(healthy),
        "countries": dict(sorted(selected.items())),
        "ws_countries": dict(sorted(ws_selected.items())),
        "plain": plain,
    }
    with open("results.json", "w") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    print("selected reality:", {c: len(v) for c, v in out["countries"].items()})
    print("selected ws:", {c: len(v) for c, v in out["ws_countries"].items()})
    return 0


if __name__ == "__main__":
    sys.exit(main())
