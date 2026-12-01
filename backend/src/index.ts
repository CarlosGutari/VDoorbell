import { DurableObject } from "cloudflare:workers";
import * as webpush from "web-push";

type AppEnv = Env & {
  ADMIN_API_KEY?: string;
  TEST_ACCESS_KEY?: string;
  SESSION_SECRET?: string;
  VAPID_PUBLIC_KEY?: string;
  VAPID_PRIVATE_KEY?: string;
  VAPID_SUBJECT?: string;
  ASSETS: { fetch(request: Request): Promise<Response> };
};

type ChatMessage = { id: string; text: string; createdAt: string; from: "visitor" | "admin" };
type ChatData = { createdAt: string; messages: ChatMessage[] };
type SessionRole = "tester" | "admin";
type SocketRole = "visitor" | "admin" | "registry";
type PushSubscriptionData = {
  endpoint: string;
  expirationTime?: number | null;
  keys: { p256dh: string; auth: string };
};
function isPushSubscription(x: unknown): x is PushSubscriptionData {
  if (!x || typeof x !== "object") return false;
  const s = x as Partial<PushSubscriptionData>;
  if (typeof s.endpoint !== "string" || s.endpoint.length > 2000) return false;
  try { if (new URL(s.endpoint).protocol !== "https:") return false; } catch { return false; }
  return !!s.keys && typeof s.keys.p256dh === "string" && typeof s.keys.auth === "string" &&
    s.keys.p256dh.length < 512 && s.keys.auth.length < 512;
}
async function sendPushToAdmins(env: AppEnv, registry: DurableObjectStub<MyDurableObject>, event: { title: string; body: string; url: string; tag: string }): Promise<{ sent: number; failed: number }> {
  if (!env.VAPID_PUBLIC_KEY || !env.VAPID_PRIVATE_KEY || !env.VAPID_SUBJECT) return { sent: 0, failed: 0 };
  const subscriptions = await registry.listPushSubscriptions();
  if (!subscriptions.length) return { sent: 0, failed: 0 };
  webpush.setVapidDetails(env.VAPID_SUBJECT, env.VAPID_PUBLIC_KEY, env.VAPID_PRIVATE_KEY);
  let sent = 0, failed = 0;
  await Promise.all(subscriptions.map(async sub => {
    try {
      await webpush.sendNotification(sub, JSON.stringify(event), { TTL: 300, urgency: "high" });
      sent++;
    } catch (error) {
      failed++;
      const status = (error as { statusCode?: number }).statusCode;
      if (status === 404 || status === 410) await registry.removePushSubscription(sub.endpoint);
      console.warn("Push delivery failed", status ?? "unknown");
    }
  }));
  return { sent, failed };
}
const HOUR = 3600;

function json(value: unknown, status = 200): Response {
  return Response.json(value, { status, headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } });
}
function reject(status: number, error: string) { return json({ error }, status); }
function getCookie(req: Request, name: string): string {
  const pair = req.headers.get("Cookie")?.split(";").map(x => x.trim()).find(x => x.startsWith(name + "="));
  return pair ? pair.slice(name.length + 1) : "";
}
function b64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function fromB64url(s: string): Uint8Array {
  const data = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - s.length % 4) % 4));
  return Uint8Array.from(data, c => c.charCodeAt(0));
}
async function sha256(s: string): Promise<string> {
  return b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))));
}
function equal(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
async function matches(candidate: string, secret: string): Promise<boolean> {
  if (!secret || !candidate || candidate.length > 512) return false;
  return equal(await sha256(candidate), await sha256(secret));
}
async function sign(payload: string, secret: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload))));
}
async function session(role: SessionRole, secret: string): Promise<string> {
  const raw = b64url(new TextEncoder().encode(JSON.stringify({ r: role, exp: Math.floor(Date.now() / 1000) + 12 * HOUR })));
  return `${raw}.${await sign(raw, secret)}`;
}
async function hasSession(request: Request, role: SessionRole, secret: string): Promise<boolean> {
  const token = getCookie(request, role === "admin" ? "tv_admin" : "tv_gate");
  const parts = token.split(".");
  if (parts.length !== 2 || parts[0].length > 512 || !/^[A-Za-z0-9_-]+$/.test(parts[0])) return false;
  try {
    if (!equal(parts[1], await sign(parts[0], secret))) return false;
    const data = JSON.parse(new TextDecoder().decode(fromB64url(parts[0])));
    return data.r === role && Number.isInteger(data.exp) && data.exp > Date.now() / 1000;
  } catch { return false; }
}
function setSessionCookie(url: URL, name: string, value: string): string {
  const secure = url.protocol === "https:" ? "; Secure" : "";
  return `${name}=${value}; Path=/; Max-Age=${12 * HOUR}; HttpOnly; SameSite=Strict${secure}`;
}
function expiredCookie(url: URL, name: string): string {
  return `${name}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict${url.protocol === "https:" ? "; Secure" : ""}`;
}
async function bodyValue(request: Request, field: string, max = 2200): Promise<string | null> {
  if (!request.headers.get("Content-Type")?.toLowerCase().startsWith("application/json")) return null;
  if (Number(request.headers.get("Content-Length") || 0) > 4096) return null;
  try {
    const obj = await request.json() as Record<string, unknown>;
    const v = obj && typeof obj[field] === "string" ? obj[field].trim() : "";
    return v.length > 0 && v.length <= max ? v : null;
  } catch { return null; }
}

export class MyDurableObject extends DurableObject<Env> {
  // Hibernatable connections survive DO eviction without keeping CPU running.
  async fetch(request: Request): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return reject(426, "WebSocket upgrade required");
    }
    const role = request.headers.get("X-Internal-Socket-Role") as SocketRole | null;
    if (role !== "visitor" && role !== "admin" && role !== "registry") {
      return reject(403, "Forbidden");
    }
    if (role === "registry") {
      // Only the dedicated registry object can serve this internal route.
      if (request.url !== "https://internal.invalid/registry-socket") return reject(404, "Not found");
    } else if (!await this.ctx.storage.get<ChatData>("chat")) {
      return reject(404, "Chat closed");
    }
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({ role });
    return new Response(null, { status: 101, webSocket: client });
  }

  // Messages continue to be sent over the authenticated HTTP API.
  // Ignore unsolicited socket frames; only the server publishes updates.
  async webSocketMessage(_ws: WebSocket, _message: string | ArrayBuffer): Promise<void> {}

  async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    try { ws.close(code, reason); } catch { try { ws.close(); } catch {} }
  }

  private broadcast(event: unknown): void {
    const payload = JSON.stringify(event);
    for (const ws of this.ctx.getWebSockets()) {
      try { ws.send(payload); } catch { try { ws.close(); } catch {} }
    }
  }

  async notifyChanged(): Promise<void> { this.broadcast({ type: "changed" }); }

  // One-use websocket ticket: no visitor chat secret is placed in the URL.
  async issueTicket(token: string): Promise<string | null> {
    if (!await this.authorized(token)) return null;
    const ticket = crypto.randomUUID() + crypto.randomUUID();
    const now = Date.now();
    const tickets = await this.ctx.storage.get<Record<string, number>>("socketTickets") ?? {};
    for (const [k, exp] of Object.entries(tickets)) if (exp < now) delete tickets[k];
    tickets[await sha256(ticket)] = now + 30_000;
    await this.ctx.storage.put("socketTickets", tickets);
    return ticket;
  }
  async consumeTicket(ticket: string): Promise<boolean> {
    if (!/^[0-9a-f-]{72}$/.test(ticket)) return false;
    const hash = await sha256(ticket);
    const tickets = await this.ctx.storage.get<Record<string, number>>("socketTickets") ?? {};
    const exp = tickets[hash];
    delete tickets[hash];
    await this.ctx.storage.put("socketTickets", tickets);
    return typeof exp === "number" && exp >= Date.now() && !!await this.ctx.storage.get("chat");
  }
  // Admin push subscriptions are persisted in the registry Durable Object.
  async savePushSubscription(sub: PushSubscriptionData): Promise<void> {
    const list = await this.listPushSubscriptions();
    const kept = list.filter(x => x.endpoint !== sub.endpoint);
    kept.push(sub);
    await this.ctx.storage.put("adminPushSubscriptions", kept.slice(-5));
  }
  async listPushSubscriptions(): Promise<PushSubscriptionData[]> {
    return await this.ctx.storage.get<PushSubscriptionData[]>("adminPushSubscriptions") ?? [];
  }
  async removePushSubscription(endpoint: string): Promise<void> {
    const list = await this.listPushSubscriptions();
    await this.ctx.storage.put("adminPushSubscriptions", list.filter(x => x.endpoint !== endpoint));
  }
  // Central registry and throttling, stored in the object named __registry__.
  async throttle(key: string, limit: number, windowSeconds: number): Promise<boolean> {
    const slot = `lim:${key}`;
    const prev = await this.ctx.storage.get<{ n: number; end: number }>(slot);
    const now = Date.now();
    const next = !prev || prev.end < now ? { n: 1, end: now + windowSeconds * 1000 } : { n: prev.n + 1, end: prev.end };
    await this.ctx.storage.put(slot, next);
    return next.n <= limit;
  }
  async registerChat(id: string): Promise<void> {
    const ids = await this.ctx.storage.get<string[]>("chatIds") ?? [];
    if (!ids.includes(id)) { ids.push(id); await this.ctx.storage.put("chatIds", ids); this.broadcast({ type: "changed" }); }
  }
  async listChatIds(): Promise<string[]> { return await this.ctx.storage.get<string[]>("chatIds") ?? []; }
  async unregisterChat(id: string): Promise<void> {
    await this.ctx.storage.put("chatIds", (await this.listChatIds()).filter(x => x !== id));
    this.broadcast({ type: "changed" });
  }
  async initialize(token: string): Promise<void> {
    if (await this.ctx.storage.get("chat")) throw new Error("Already initialized");
    await this.ctx.storage.put({ tokenHash: await sha256(token), chat: { createdAt: new Date().toISOString(), messages: [] } satisfies ChatData });
  }
  private async authorized(token: string): Promise<boolean> {
    const stored = await this.ctx.storage.get<string>("tokenHash");
    return !!stored && !!token && equal(stored, await sha256(token));
  }
  async getMessages(token: string): Promise<ChatData | null> {
    if (!(await this.authorized(token))) return null;
    return await this.ctx.storage.get<ChatData>("chat") ?? null;
  }
  async adminGet(): Promise<ChatData | null> { return await this.ctx.storage.get<ChatData>("chat") ?? null; }
  async sendMessage(token: string | null, text: string, from: "visitor" | "admin"): Promise<ChatMessage | null> {
    if (from === "visitor" && !(await this.authorized(token ?? ""))) return null;
    const chat = await this.ctx.storage.get<ChatData>("chat");
    if (!chat) return null;
    if (chat.messages.length >= 100) throw new Error("Message limit reached");
    const message: ChatMessage = { id: crypto.randomUUID(), text, from, createdAt: new Date().toISOString() };
    chat.messages.push(message);
    await this.ctx.storage.put("chat", chat);
    this.broadcast({ type: "message", message });
    return message;
  }
  async adminDelete(): Promise<void> {
    this.broadcast({ type: "closed" });
    for (const ws of this.ctx.getWebSockets()) { try { ws.close(4000, "Chat closed"); } catch {} }
    await this.ctx.storage.deleteAll();
  }
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const e = env as AppEnv;
    const url = new URL(request.url);
    const path = url.pathname;
    if (!e.ADMIN_API_KEY || !e.TEST_ACCESS_KEY || !e.SESSION_SECRET || e.SESSION_SECRET.length < 32)
      return reject(503, "Server secrets not configured");
    if (request.method !== "GET" && request.method !== "HEAD") {
      const origin = request.headers.get("Origin");
      if (origin && origin !== url.origin) return reject(403, "Origin not allowed");
    }
    const registry = env.MY_DURABLE_OBJECT.getByName("__registry__");
    const ip = request.headers.get("CF-Connecting-IP") ?? "local";
    // Hash for short-term quotas; avoid storing raw IP addresses.
    const ipKey = (await sha256(ip + e.SESSION_SECRET)).slice(0, 24);
    if (path === "/sw.js" && request.method === "GET") {
      const asset = await e.ASSETS.fetch(request);
      const headers = new Headers(asset.headers);
      headers.set("Cache-Control", "no-cache");
      return new Response(asset.body, { status: asset.status, headers });
    }
    const gate = await hasSession(request, "tester", e.SESSION_SECRET);
    const admin = gate && await hasSession(request, "admin", e.SESSION_SECRET);

    if (path === "/api/test/login" && request.method === "POST") {
      if (!await registry.throttle(`gate:${ipKey}`, 12, HOUR)) return reject(429, "Too many attempts");
      const code = await bodyValue(request, "code", 512);
      if (!code || !await matches(code, e.TEST_ACCESS_KEY)) return reject(401, "Invalid test code");
      const response = json({ ok: true });
      response.headers.append("Set-Cookie", setSessionCookie(url, "tv_gate", await session("tester", e.SESSION_SECRET)));
      return response;
    }
    if (path === "/api/test/status") return json({ authenticated: gate });
    if (!gate) {
      if (path === "/login.html" || path === "/") {
        return e.ASSETS.fetch(new Request(new URL("/login.html", url), request));
      }
      if (path.startsWith("/api/")) return reject(401, "Test access required");
      return Response.redirect(`${url.origin}/login.html`, 302);
    }
    if (path === "/login.html" || path === "/") return Response.redirect(`${url.origin}/index.html`, 302);

    if (path === "/api/admin/login" && request.method === "POST") {
      if (!await registry.throttle(`admin:${ipKey}`, 8, HOUR)) return reject(429, "Too many attempts");
      const key = await bodyValue(request, "key", 512);
      if (!key || !await matches(key, e.ADMIN_API_KEY)) return reject(401, "Invalid admin key");
      const response = json({ ok: true });
      response.headers.append("Set-Cookie", setSessionCookie(url, "tv_admin", await session("admin", e.SESSION_SECRET)));
      return response;
    }
    if (path === "/api/admin/status") return json({ authenticated: admin });
    if (path === "/api/admin/logout" && request.method === "POST") {
      const response = json({ ok: true });
      response.headers.append("Set-Cookie", expiredCookie(url, "tv_admin"));
      return response;
    }

    if (path.startsWith("/api/admin/")) {
      if (!admin) return reject(401, "Admin login required");
      if (path === "/api/admin/events" && request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
        return registry.fetch(new Request("https://internal.invalid/registry-socket", {
          headers: { Upgrade: "websocket", "X-Internal-Socket-Role": "registry" },
        }));
      }
      const adminSocketMatch = path.match(/^\/api\/admin\/chats\/([0-9a-f-]{36})\/ws$/);
      if (adminSocketMatch && request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
        return env.MY_DURABLE_OBJECT.getByName(adminSocketMatch[1]).fetch(
          new Request("https://internal.invalid/chat-socket", {
            headers: { Upgrade: "websocket", "X-Internal-Socket-Role": "admin" },
          })
        );
      }
      if (path === "/api/admin/push/config" && request.method === "GET") {
        return json({ publicKey: e.VAPID_PUBLIC_KEY ?? "" });
      }
      if (path === "/api/admin/push/subscribe" && request.method === "POST") {
        let subscription: unknown;
        try { subscription = await request.json(); } catch { return reject(400, "Invalid subscription"); }
        if (!isPushSubscription(subscription)) return reject(400, "Invalid subscription");
        await registry.savePushSubscription(subscription);
        return json({ ok: true });
      }
      if (path === "/api/admin/push/test" && request.method === "POST") {
        const result = await sendPushToAdmins(e, registry, {
          title: "Prueba del timbre virtual",
          body: "Notificación enviada desde tu panel de administración.",
          url: "/admin.html", tag: "timbre-test-" + crypto.randomUUID(),
        });
        return json(result);
      }
      if (path === "/api/admin/chats" && request.method === "GET") {
        const ids = await registry.listChatIds();
        const chats = await Promise.all(ids.map(async id => {
          const d = await env.MY_DURABLE_OBJECT.getByName(id).adminGet();
          return d ? { id, createdAt: d.createdAt, messageCount: d.messages.length, lastMessage: d.messages.at(-1) ?? null } : null;
        }));
        return json({ chats: chats.filter(Boolean) });
      }
      const match = path.match(/^\/api\/admin\/chats\/([0-9a-f-]{36})(\/messages)?$/);
      if (!match) return reject(404, "Not found");
      const id = match[1];
      const stub = env.MY_DURABLE_OBJECT.getByName(id);
      if (request.method === "GET" && !match[2]) {
        const chat = await stub.adminGet();
        return chat ? json(chat) : reject(404, "Not found");
      }
      if (request.method === "POST" && match[2]) {
        const text = await bodyValue(request, "text", 2000);
        if (!text) return reject(400, "Invalid message");
        try {
          const msg = await stub.sendMessage(null, text, "admin");
          if (msg) { try { await registry.notifyChanged(); } catch { /* message persisted; live list can recover */ } }
          return msg ? json(msg, 201) : reject(404, "Not found");
        } catch { return reject(400, "Message limit reached"); }
      }
      if (request.method === "DELETE" && !match[2]) {
        if (!await stub.adminGet()) return reject(404, "Not found");
        await stub.adminDelete();
        await registry.unregisterChat(id);
        return json({ deleted: true });
      }
      return reject(405, "Method not allowed");
    }

    if (path === "/api/chats" && request.method === "POST") {
      if (!await registry.throttle(`new:${ipKey}`, 12, HOUR)) return reject(429, "Too many chats; try later");
      const chatId = crypto.randomUUID();
      const token = crypto.randomUUID() + crypto.randomUUID();
      await env.MY_DURABLE_OBJECT.getByName(chatId).initialize(token);
      await registry.registerChat(chatId);
      // Do not delay the visitor's confirmation while contacting push services.
      ctx.waitUntil(sendPushToAdmins(e, registry, {
        title: "🔔 Timbre virtual",
        body: "Hay una nueva conversación pendiente de atención.",
        url: "/admin.html", tag: "new-chat-" + chatId,
      }).catch(err => console.warn("Push processing failed", String(err))));
      return json({ chatId, token }, 201);
    }
    // Visitors authenticate once over HTTP, then use a 30-second single-use ticket.
    const ticketMatch = path.match(/^\/api\/chats\/([0-9a-f-]{36})\/ws-ticket$/);
    if (ticketMatch && request.method === "POST") {
      const token = request.headers.get("Authorization")?.match(/^Bearer\s+(\S+)$/i)?.[1] ?? "";
      if (!token) return reject(401, "Unauthorized");
      const ticket = await env.MY_DURABLE_OBJECT.getByName(ticketMatch[1]).issueTicket(token);
      return ticket ? json({ ticket }) : reject(401, "Unauthorized");
    }
    const visitorSocketMatch = path.match(/^\/api\/chats\/([0-9a-f-]{36})\/ws$/);
    if (visitorSocketMatch && request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
      const ticket = url.searchParams.get("ticket") ?? "";
      if (!ticket) return reject(401, "Missing ticket");
      const stub = env.MY_DURABLE_OBJECT.getByName(visitorSocketMatch[1]);
      if (!await stub.consumeTicket(ticket)) return reject(401, "Invalid or expired ticket");
      return stub.fetch(new Request("https://internal.invalid/chat-socket", {
        headers: { Upgrade: "websocket", "X-Internal-Socket-Role": "visitor" },
      }));
    }
    const match = path.match(/^\/api\/chats\/([0-9a-f-]{36})\/messages$/);
    if (match) {
      const token = request.headers.get("Authorization")?.match(/^Bearer\s+(\S+)$/i)?.[1] ?? "";
      if (!token) return reject(401, "Unauthorized");
      const stub = env.MY_DURABLE_OBJECT.getByName(match[1]);
      if (request.method === "GET") {
        const d = await stub.getMessages(token);
        return d ? json(d) : reject(401, "Unauthorized");
      }
      if (request.method === "POST") {
        const text = await bodyValue(request, "text", 2000);
        if (!text) return reject(400, "Invalid message");
        try {
          const msg = await stub.sendMessage(token, text, "visitor");
          if (msg) { try { await registry.notifyChanged(); } catch { /* message persisted; live list can recover */ } }
          return msg ? json(msg, 201) : reject(401, "Unauthorized");
        } catch { return reject(400, "Message limit reached"); }
      }
      return reject(405, "Method not allowed");
    }
    if (path.startsWith("/api/")) return reject(404, "Not found");
    // Assets remain on the same origin as the API.
    return e.ASSETS.fetch(request);
  },
} satisfies ExportedHandler<Env>;
