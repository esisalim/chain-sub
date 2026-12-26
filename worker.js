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
  let net = q.get("type") || "tcp";
  if (net === "raw") net = "tcp";
  const security = q.get("security") || "none";
  const stream = { network: net, security };
  if (security === "reality") {
    stream.realitySettings = {
      serverName: q.get("sni") || "",
      fingerprint: q.get("fp") || "chrome",
      publicKey: q.get("pbk") || "",
      shortId: q.get("sid") || "",
      spiderX: q.get("spx") || "/",
    };
  } else if (security === "tls") {
    stream.tlsSettings = {
      serverName: (q.get("sni") || q.get("host") || u.hostname).toLowerCase(),
      fingerprint: q.get("fp") || "chrome",
    };
    if (q.get("alpn")) stream.tlsSettings.alpn = q.get("alpn").split(",");
  }
  if (net === "ws") {
    stream.wsSettings = {
      path: q.get("path") || "/",
      headers: { Host: (q.get("host") || "").toLowerCase() },
    };
  }
  if (net === "grpc") {
    stream.grpcSettings = { serviceName: q.get("serviceName") || "" };
  }
  if (dialerProxy) stream.sockopt = { dialerProxy };
  const settings = {
    address: u.hostname,
    port: Number(u.port),
    id: decodeURIComponent(u.username),
    encryption: q.get("encryption") || "none",
  };
  if (q.get("flow")) settings.flow = q.get("flow");
  return { tag, protocol: "vless", settings, streamSettings: stream };
}

export function buildSubscription(results, frontLink, perCountry = 2, geminiOnly = false) {
  const configs = [];
  for (const [country, entries] of Object.entries(results.countries || {})) {
    const pool = geminiOnly ? entries.filter((e) => e.gemini || e.aistudio) : entries;
    pool.slice(0, perCountry).forEach((e, i) => {
      const ms = e.ms ? ` ${e.ms}ms` : "";
      const tag = e.gemini || e.aistudio ? "✨Gemini " : "";
      configs.push({
        remarks: `${tag}${FLAGS[country] || "🌐"} ${country}-${i + 1}${ms}`,
        log: { loglevel: "warning" },
        // PattNG/v2rayNG only parse a JSON subscription entry when it
        // contains inbounds + outbounds + routing keys.
        routing: { domainStrategy: "AsIs", rules: [] },
        inbounds: [{
          tag: "socks", listen: "127.0.0.1", port: 10808, protocol: "socks",
          settings: { auth: "noauth", udp: true },
          sniffing: { enabled: true, destOverride: ["http", "tls", "quic"] },
        }],
        outbounds: [
          vlessToOutbound(e.link, "proxy", "front"),
          vlessToOutbound(frontLink, "front"),
          { tag: "direct", protocol: "freedom" },
        ],
      });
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
    const configs = buildSubscription(results, env.FRONT_LINK, per, geminiOnly);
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
