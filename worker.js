// Chain subscription Worker for v2rayN (Xray JSON subscription).
//
// Reads healthy exits from results.json (produced by GitHub Actions tester),
// chains each exit through the user's front config, and serves one Xray
// config per country entry. Independent of Muse; runs entirely on Cloudflare.
//
// Required bindings:
//   secret FRONT_LINK   - the user's healthy vless:// front config
//   secret SUB_TOKEN    - long random token; subscription URL carries it
//   var    RESULTS_URL  - raw URL of results.json in the GitHub repo
// Optional:
//   var    PER_COUNTRY  - entries per country (default 2)

const FLAGS = {
  Australia: "🇦🇺", Canada: "🇨🇦", "Hong Kong": "🇭🇰", India: "🇮🇳",
  Japan: "🇯🇵", "South Korea": "🇰🇷", Mexico: "🇲🇽", Singapore: "🇸🇬",
  Thailand: "🇹🇭", "United States": "🇺🇸", "United Kingdom": "🇬🇧",
  Germany: "🇩🇪", France: "🇫🇷", Netherlands: "🇳🇱", Finland: "🇫🇮",
  Sweden: "🇸🇪", Poland: "🇵🇱", Turkey: "🇹🇷", "United Arab Emirates": "🇦🇪",
};

export function vlessToOutbound(link, tag, dialerProxy) {
  const u = new URL(link);
  const q = u.searchParams;
  // PattN manual chain uses "raw" for Reality exits; feed links say
  // "tcp". Mirror PattN exactly.
  let net = q.get("type") || "tcp";
  if (net === "tcp" && (q.get("security") || "") === "reality") net = "raw";
  const security = q.get("security") || "none";
  const stream = { network: net, security };
  if (security === "reality") {
    stream.realitySettings = {
      serverName: q.get("sni") || "",
      // Manual chain uses chrome; feed links sometimes say "random",
      // which made the front dial fail intermittently. Force chrome.
      fingerprint: "chrome",
      publicKey: q.get("pbk") || "",
      shortId: q.get("sid") || "",
      spiderX: q.get("spx") || "",
      mldsa65Verify: "",
      show: false,
    };
  } else if (security === "tls") {
    stream.tlsSettings = {
      // Preserve SNI case exactly as in the link (PattN does; DPI may care).
      serverName: q.get("sni") || q.get("host") || u.hostname,
      fingerprint: q.get("fp") || "chrome",
    };
    if (q.get("alpn")) stream.tlsSettings.alpn = q.get("alpn").split(",");
  }
  if (net === "ws") {
    const host = (q.get("host") || "").toLowerCase();
    stream.wsSettings = { path: q.get("path") || "/", host };
  }
  if (net === "grpc") {
    stream.grpcSettings = { serviceName: q.get("serviceName") || "" };
  }
  const sockopt = {};
  if (dialerProxy) sockopt.dialerProxy = dialerProxy;
  // PattNG/PattN dialMode (e.g. Decoy222...) lives in sockopt; dropping it
  // breaks the front config in Iran.
  if (q.get("dialMode")) sockopt.dialMode = q.get("dialMode");
  if (Object.keys(sockopt).length) stream.sockopt = sockopt;
  const settings = {
    address: u.hostname,
    port: Number(u.port),
    email: "t@t.tt",
    id: decodeURIComponent(u.username),
    encryption: q.get("encryption") || "none",
  };
  if (q.get("flow")) settings.flow = q.get("flow");
  // Exit outbound: AsIs so domains resolve abroad, not via poisoned
  // local DNS (phone has no YogaDNS). Front keeps UseIPv4 like PattN.
  const targetStrategy = tag === "proxy" ? "AsIs" : "UseIPv4";
  return { tag, protocol: "vless", targetStrategy, settings, streamSettings: stream };
}

export function buildSubscription(results, frontLink, perCountry = 2, geminiOnly = false, port = 10808) {
  const configs = [];
  for (const [country, entries] of Object.entries(results.countries || {})) {
    const pool = geminiOnly ? entries.filter((e) => e.gemini || e.aistudio) : entries;
    pool.slice(0, perCountry).forEach((e, i) => {
      const ms = e.ms ? ` ${e.ms}ms` : "";
      const tag = e.gemini || e.aistudio ? "✨Gemini " : "";
      configs.push({
        remarks: `${tag}${FLAGS[country] || "🌐"} ${country}-${i + 1}${ms}`,
        log: { loglevel: "warning" },
        // DNS/routing/policy mirror the user's working PattN config.
        // PattNG/v2rayNG only parse a JSON subscription entry when it
        // contains inbounds + outbounds + routing keys.
        dns: {
          servers: [
            // Mirror manual PattN chain: 8.8.8.8 only for private domains,
            // everything else via DoH through the proxy. "localhost"
            // the domains filter all DNS went direct and uploads stalled.
            { address: "8.8.8.8", domains: ["geosite:private"],
              skipFallback: true, finalQuery: true, tag: "direct-dns" },
            "https://1.1.1.1/dns-query",
          ],
          serveStale: true, enableParallelQuery: true,
          disableFallbackIfMatch: true, queryStrategy: "UseIPv4", tag: "dns-module",
        },
        inbounds: [{
          // PattNG expects 10808; Windows PattN expects its own mixed
          // port (10807) — pass &port=10807 in the Windows sub link.
          tag: "socks", listen: "127.0.0.1", port, protocol: "mixed",
          settings: { auth: "noauth", udp: true, allowTransparent: false },
          sniffing: { enabled: true, destOverride: ["http", "tls", "quic"], routeOnly: false },
        }],
        outbounds: [
          vlessToOutbound(e.link, "proxy", "front"),
          vlessToOutbound(frontLink, "front"),
          { tag: "direct", protocol: "freedom",
            streamSettings: { sockopt: { happyEyeballs: {
              tryDelayMs: 300, prioritizeIPv6: false, interleave: 2, maxConcurrentTry: 20 } } } },
          { tag: "block", protocol: "blackhole" },
        ],
        routing: {
          domainStrategy: "AsIs",
          rules: [
            { inboundTag: ["direct-dns"], outboundTag: "direct" },
            { inboundTag: ["dns-module"], outboundTag: "proxy" },
            { port: "443", network: "udp", outboundTag: "block" },
            { outboundTag: "direct", ip: ["geoip:private"] },
            { outboundTag: "direct", domain: ["geosite:private"] },
          ],
        },
        // stats so PattNG notification can show live speed.
        stats: {},
        policy: {
          levels: {
            "0": { uplinkOnly: 0, downlinkOnly: 0 },
            "12": { connIdle: 12, uplinkOnly: 0, downlinkOnly: 0 },
          },
          system: {
            // Outbound only: inbound stats made PattNG show
            // upload/download swapped.
            statsOutboundUplink: true, statsOutboundDownlink: true,
          },
        },
      });
    });
  }
  // Second-source (CNT-Cafe) configs: direct Reality is blocked from
  // Iran, so chain them behind the front like the main source.
  const plainPool = (results.plain || [])
    .filter((e) => !geminiOnly || e.gemini || e.aistudio);
  if (plainPool.length && configs.length) {
    const template = JSON.parse(JSON.stringify(configs[0]));
    plainPool.forEach((e, i) => {
      const ms = e.ms ? ` ${e.ms}ms` : "";
      const tag = e.gemini || e.aistudio ? "✨Gemini " : "";
      const cfg = JSON.parse(JSON.stringify(template));
      cfg.remarks = `${tag}${FLAGS[e.country] || "🌐"} ${e.country}-CNT${ms}`;
      cfg.outbounds = [
        vlessToOutbound(e.link, "proxy", "front"),
        template.outbounds[1],
        template.outbounds[2],
        template.outbounds[3],
      ];
      configs.push(cfg);
    });
  }
  return configs;
}

function tokenOk(url, env) {
  const t = url.searchParams.get("token") || "";
  return env.SUB_TOKEN && t.length === env.SUB_TOKEN.length && t === env.SUB_TOKEN;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!["/sub", "/sub.json", "/health"].includes(url.pathname)) {
      return new Response("not found", { status: 404 });
    }
    if (!tokenOk(url, env)) return new Response("forbidden", { status: 403 });
    if (!env.RESULTS_URL || !env.FRONT_LINK) {
      return new Response("missing RESULTS_URL or FRONT_LINK binding", { status: 500 });
    }
    const res = await fetch(env.RESULTS_URL, { cf: { cacheTtl: 300 } });
    if (!res.ok) return new Response(`results fetch failed: ${res.status}`, { status: 502 });
    const results = await res.json();
    if (url.pathname === "/health") {
      return Response.json({
        generated_at: results.generated_at,
        source_updated: results.source_updated,
        tested: results.tested,
        healthy: results.healthy,
        countries: Object.fromEntries(
          Object.entries(results.countries || {}).map(([c, v]) => [c, v.length])),
      });
    }
    const per = Math.min(5, Math.max(1, Number(env.PER_COUNTRY || 2)));
    const geminiOnly = url.searchParams.get("gemini") === "1";
    const portRaw = parseInt(url.searchParams.get("port") || "10808", 10);
    const port = portRaw >= 1024 && portRaw <= 65535 ? portRaw : 10808;
    const configs = buildSubscription(results, env.FRONT_LINK, per, geminiOnly, port);
    // PattNG decides the format by the .json URL suffix and text/plain body,
    // like the Serverless-for-Iran subscription it can parse.
    return new Response(JSON.stringify(configs, null, 2), {
      headers: {
        "content-type": "text/plain; charset=utf-8",
        "cache-control": "no-store",
        "profile-update-interval": "1",
      },
    });
  },
};
