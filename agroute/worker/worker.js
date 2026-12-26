// Ретранслятор и тестер маршрутов для agroute (локальный эксперимент).
//
// 1. GET /trace — отдаёт реальный внешний GeoIP (ipinfo.io / api.country.is),
//    чтобы видеть страну исходящего запроса, а не client_loc.
// 2. GET /apiws?host=<hostname>&port=443 (Upgrade: websocket) — TCP-ретранслятор
//    поверх WebSocket (на базе cloudflare:sockets, как в net_surgeon/cloudflare/worker.js).
//
// Безопасность:
//   - /apiws работает ТОЛЬКО если задан секрет `npx wrangler secret put RELAY_TOKEN`
//     (без него отвечает 403, чтобы случайно не оставить открытый прокси).
//   - Соединяется ТОЛЬКО с узким белым списком хостов (ALLOWED_SUFFIXES) на порту 443.

import { DurableObject } from "cloudflare:workers";
import { connect } from "cloudflare:sockets";

const ALLOWED_EXACT = new Set([
  "ipinfo.io",
  "api.country.is",
  "www.cloudflare.com",
  "googleapis.com",
  "google.com",
  "gstatic.com",
  "googleusercontent.com",
]);

const ALLOWED_SUFFIXES = [
  ".googleapis.com",
  ".google.com",
  ".gstatic.com",
  ".googleusercontent.com",
];

const CONNECT_TIMEOUT_MS = 10_000;
const MAX_PENDING_BYTES = 16 * 1024 * 1024;

function isAllowedHost(host) {
  const h = host.trim().toLowerCase().replace(/\.$/, "");
  if (!h || h.length > 253) return false;
  // Запрещаем сырые IP, localhost и любые спецсимволы.
  if (!/^[a-z0-9.-]+$/.test(h)) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return false;
  if (ALLOWED_EXACT.has(h)) return true;
  return ALLOWED_SUFFIXES.some((suffix) => h.endsWith(suffix));
}

function tokenMatches(given, expected) {
  const a = new TextEncoder().encode(given);
  const b = new TextEncoder().encode(expected);
  if (a.byteLength !== b.byteLength) return false;
  return crypto.subtle.timingSafeEqual(a, b);
}

function parseTrace(text) {
  const out = {};
  for (const line of text.split("\n")) {
    const idx = line.indexOf("=");
    if (idx > 0) {
      out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    }
  }
  return out;
}

async function toBytes(data) {
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  if (typeof data === "string") return new TextEncoder().encode(data);
  if (data && typeof data.arrayBuffer === "function") {
    return new Uint8Array(await data.arrayBuffer());
  }
  throw new TypeError("unsupported message type");
}

function timeout(ms) {
  return new Promise((_, reject) => setTimeout(() => reject(new Error("timeout")), ms));
}

async function handleTrace(request, env) {
  if (env.RELAY_TOKEN) {
    const given = request.headers.get("X-Relay-Token") || "";
    if (!tokenMatches(given, env.RELAY_TOKEN)) {
      return new Response("Not Found\n", { status: 404 });
    }
  }

  const cf = request.cf || {};
  let egress = {};
  try {
    const resp = await fetch("https://www.cloudflare.com/cdn-cgi/trace");
    egress = parseTrace(await resp.text());
  } catch {
    egress = {};
  }

  let extIp = "";
  let extCountry = "";
  let extSource = "";
  try {
    const r = await fetch("https://ipinfo.io/json", {
      headers: { accept: "application/json" },
    });
    if (r.ok) {
      const data = await r.json();
      extIp = data.ip || "";
      extCountry = data.country || "";
      extSource = "ipinfo.io";
    }
  } catch {}
  if (!extCountry) {
    try {
      const r = await fetch("https://api.country.is/", {
        headers: { accept: "application/json" },
      });
      if (r.ok) {
        const data = await r.json();
        extIp = data.ip || "";
        extCountry = data.country || "";
        extSource = "api.country.is";
      }
    } catch {}
  }

  const body = [
    `ip=${extIp || egress.ip || ""}`,
    `loc=${extCountry || egress.loc || cf.country || ""}`,
    `colo=${cf.colo || egress.colo || ""}`,
    `ext_ip=${extIp}`,
    `ext_loc=${extCountry}`,
    `ext_source=${extSource}`,
    `cf_trace_loc=${egress.loc || ""}`,
    `client_loc=${cf.country || ""}`,
    `worker_colo=${cf.colo || ""}`,
    `warp=${egress.warp || "off"}`,
    "",
  ].join("\n");

  return new Response(body, {
    status: 200,
    headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
  });
}

async function handleApiWs(request, env, url) {
  if (!env.RELAY_TOKEN) {
    return new Response("RELAY_TOKEN is required for /apiws\n", { status: 403 });
  }
  const given = request.headers.get("X-Relay-Token") || "";
  if (!tokenMatches(given, env.RELAY_TOKEN)) {
    return new Response("Not Found\n", { status: 404 });
  }
  if ((request.headers.get("Upgrade") || "").toLowerCase() !== "websocket") {
    return new Response("Expected websocket\n", { status: 426 });
  }

  const host = (url.searchParams.get("host") || "").trim().toLowerCase();
  const port = url.searchParams.get("port") || "443";
  if (port !== "443" || !isAllowedHost(host)) {
    return new Response("Host or port not allowed\n", { status: 403 });
  }

  const socket = connect({ hostname: host, port: 443 });
  const ignore = () => {};
  socket.closed.catch(ignore);

  try {
    await Promise.race([socket.opened, timeout(CONNECT_TIMEOUT_MS)]);
  } catch {
    try { socket.close().catch(ignore); } catch {}
    return new Response("Upstream unreachable\n", { status: 502 });
  }

  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();
  writer.closed.catch(ignore);
  reader.closed.catch(ignore);

  const pair = new WebSocketPair();
  const [client, server] = [pair[0], pair[1]];
  server.accept();

  let closed = false;
  const closeAll = (code, reason) => {
    if (closed) return;
    closed = true;
    try { server.close(code, reason); } catch {}
    try { socket.close().catch(ignore); } catch {}
  };

  let queue = Promise.resolve();
  let pending = 0;
  server.addEventListener("message", (event) => {
    if (closed) return;
    const size = typeof event.data === "string" ? event.data.length : event.data.byteLength || 0;
    pending += size;
    if (pending > MAX_PENDING_BYTES) {
      closeAll(1011, "client faster than upstream");
      return;
    }
    queue = queue.then(async () => {
      if (closed) return;
      try {
        await writer.write(await toBytes(event.data));
      } catch (e) {
        closeAll(e instanceof TypeError ? 1003 : 1011, "tcp write failed");
      } finally {
        pending -= size;
      }
    });
  });

  server.addEventListener("close", () => {
    queue.finally(() => closeAll(1000, "client closed"));
  });
  server.addEventListener("error", () => closeAll(1011, "client error"));

  (async () => {
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value) server.send(value);
      }
      closeAll(1000, "upstream closed");
    } catch {
      closeAll(1011, "upstream failed");
    }
  })();

  const offered = (request.headers.get("Sec-WebSocket-Protocol") || "")
    .split(",")
    .map((p) => p.trim());
  const headers = offered.includes("binary") ? { "Sec-WebSocket-Protocol": "binary" } : {};
  return new Response(null, { status: 101, webSocket: client, headers });
}

export class RegionDO extends DurableObject {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/apiws") {
      return handleApiWs(request, this.env, url);
    }
    const cf = request.cf || {};
    let extIp = "";
    let extCountry = "";
    try {
      const r = await fetch("https://ipinfo.io/json", {
        headers: { accept: "application/json" },
      });
      if (r.ok) {
        const data = await r.json();
        extIp = data.ip || "";
        extCountry = data.country || "";
      }
    } catch {}

    let cfColo = "";
    let cfLoc = "";
    try {
      const r = await fetch("https://www.cloudflare.com/cdn-cgi/trace");
      const parsed = parseTrace(await r.text());
      cfColo = parsed.colo || "";
      cfLoc = parsed.loc || "";
    } catch {}

    const body = [
      `ext_ip=${extIp}`,
      `ext_loc=${extCountry}`,
      `do_colo=${cfColo}`,
      `do_cf_loc=${cfLoc}`,
      `client_loc=${cf.country || ""}`,
      `edge_colo=${cf.colo || ""}`,
      "",
    ].join("\n");
    return new Response(body, {
      status: 200,
      headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
    });
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/trace") {
      return handleTrace(request, env);
    }
    if (url.pathname === "/do-trace") {
      if (env.RELAY_TOKEN) {
        const given = request.headers.get("X-Relay-Token") || "";
        if (!tokenMatches(given, env.RELAY_TOKEN)) {
          return new Response("Not Found\n", { status: 404 });
        }
      }
      const hint = url.searchParams.get("hint") || "enam";
      const id = env.REGION_DO.idFromName(`probe-${hint}`);
      const stub = env.REGION_DO.get(id, { locationHint: hint });
      return stub.fetch(request);
    }
    if (url.pathname === "/apiws") {
      const hint = url.searchParams.get("hint") || "enam";
      if (!env.RELAY_TOKEN) {
        return new Response("RELAY_TOKEN is required for /apiws\n", { status: 403 });
      }
      const given = request.headers.get("X-Relay-Token") || "";
      if (!tokenMatches(given, env.RELAY_TOKEN)) {
        return new Response("Not Found\n", { status: 404 });
      }
      // Новое соединение — свой лёгкий DO в нужном регионе, чтобы не делить
      // один isolate и его лимиты между всеми параллельными потоками agy.
      const id = env.REGION_DO.newUniqueId({ locationHint: hint });
      const stub = env.REGION_DO.get(id, { locationHint: hint });
      return stub.fetch(request);
    }
    return new Response("Not Found\n", { status: 404 });
  },
};
