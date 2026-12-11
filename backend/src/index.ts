import { DurableObject } from "cloudflare:workers";
import * as webpush from "web-push";

type AppEnv = Env & {
  ADMIN_API_KEY?: string;
  NFC_ACCESS_TOKEN?: string;
  QR_ACCESS_TOKEN?: string;
  VISITOR_WEB_KEY?: string;
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
  SESSION_SECRET?: string;
  VAPID_PUBLIC_KEY?: string;
  VAPID_PRIVATE_KEY?: string;
  VAPID_SUBJECT?: string;
  ASSETS: { fetch(request: Request): Promise<Response> };
};

type ChatMessage = { id: string; text: string; createdAt: string; from: "visitor" | "admin" };
type ContactMode = "push" | "phone" | "email";
type DeferredContact = { mode: ContactMode; value?: string; createdAt: string };
type DeferredContacts = Partial<Record<ContactMode, DeferredContact>>;
type ChatData = {
  createdAt: string;
  messages: ChatMessage[];
  deferredContacts?: DeferredContacts;
  // Compatibility with a previous experimental contact version.
  deferredContact?: DeferredContact;
};
// Tiempo de espera desde la creación del chat; cambiar aquí si se revisa el diseño.
const CONTACT_WAIT_SECONDS = 120;
function contactsOf(chat: ChatData): DeferredContacts {
  const all: DeferredContacts = { ...(chat.deferredContacts ?? {}) };
  if (chat.deferredContact && !all[chat.deferredContact.mode])
    all[chat.deferredContact.mode] = chat.deferredContact;
  return all;
}
type SessionRole = "admin" | "visitor";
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
async function sendPushToAdmins(env: AppEnv, registry: DurableObjectStub<MyDurableObject>, event: { title: string; body: string; url: string; tag: string; source?: "test" | "chat" }): Promise<{ sent: number; failed: number }> {
  if (!env.VAPID_PUBLIC_KEY || !env.VAPID_PRIVATE_KEY || !env.VAPID_SUBJECT) return { sent: 0, failed: 0 };
  const subscriptions = await registry.listPushSubscriptions();
  if (!subscriptions.length) return { sent: 0, failed: 0 };
  webpush.setVapidDetails(env.VAPID_SUBJECT, env.VAPID_PUBLIC_KEY, env.VAPID_PRIVATE_KEY);
  let sent = 0, failed = 0;
  await Promise.all(subscriptions.map(async sub => {
    try {
      const sentAt = Date.now(); // Marca de tiempo de este intento de envio.
      await webpush.sendNotification(sub, JSON.stringify({ ...event, sentAt }), { TTL: 300, urgency: "high" });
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
// Se avisa una sola vez cuando el administrador responde a un visitante que solicitó Push.
async function sendPushToVisitor(env: AppEnv, chat: DurableObjectStub<MyDurableObject>, chatId: string): Promise<void> {
  if (!env.VAPID_PUBLIC_KEY || !env.VAPID_PRIVATE_KEY || !env.VAPID_SUBJECT) return;
  const subscriptions = await chat.getVisitorPushSubscriptions();
  if (!subscriptions.length) return;
  webpush.setVapidDetails(env.VAPID_SUBJECT, env.VAPID_PUBLIC_KEY, env.VAPID_PRIVATE_KEY);
  await Promise.all(subscriptions.map(async sub => {
    try {
      await webpush.sendNotification(sub, JSON.stringify({
        title: "🔔 Te han respondido",
        body: "Tienes una respuesta en el timbre virtual.",
        url: "/index.html?chat=" + encodeURIComponent(chatId),
        tag: "visitor-reply-" + chatId,
        source: "visitor",
        sentAt: Date.now(),
      }), { TTL: 3600, urgency: "high" });
    } catch (error) {
      const status = (error as { statusCode?: number }).statusCode;
      if (status === 404 || status === 410) await chat.removeVisitorPushSubscription(sub.endpoint);
      console.warn("Visitor push failed", status ?? "unknown");
    }
  }));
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
  // El acceso visitante dura 30 días para recuperar un chat tras recibir Web Push.
  const ttl = role === "visitor" ? 30 * 24 * HOUR : 12 * HOUR;
  const raw = b64url(new TextEncoder().encode(JSON.stringify({ r: role, exp: Math.floor(Date.now() / 1000) + ttl })));
  return `${raw}.${await sign(raw, secret)}`;
}
async function hasSession(request: Request, role: SessionRole, secret: string): Promise<boolean> {
  const token = getCookie(request, role === "admin" ? "tv_admin" : "tv_visitor");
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
  const ttl = name === "tv_visitor" ? 30 * 24 * HOUR : 12 * HOUR;
  // Lax permite acceder tras escanear un QR/NFC desde otra aplicación.
  const sameSite = name === "tv_visitor" ? "Lax" : "Strict";
  return `${name}=${value}; Path=/; Max-Age=${ttl}; HttpOnly; SameSite=${sameSite}${secure}`;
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

// Turnstile se verifica siempre en servidor, nunca se confía en el widget del cliente.
// Las claves de prueba oficiales solo se admiten en localhost para evitar un bypass en producción.
async function verifyTurnstile(token: string, env: AppEnv, url: URL, ip: string, expectedAction: "create_chat" | "admin_login" = "create_chat"): Promise<boolean> {
  if (!env.TURNSTILE_SECRET_KEY || !token || token.length > 2048) return false;
  const isLocal = url.hostname === "localhost" || url.hostname === "127.0.0.1";
  const isTestSecret = env.TURNSTILE_SECRET_KEY === "1x0000000000000000000000000000000AA";
  if (isTestSecret && !isLocal) return false;
  try {
    const form = new URLSearchParams({ secret: env.TURNSTILE_SECRET_KEY, response: token });
    if (ip !== "local") form.set("remoteip", ip);
    const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      body: form,
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return false;
    const check = await res.json() as { success?: boolean; hostname?: string; action?: string };
    if (!check.success) return false;
    if (isTestSecret && isLocal) return true;
    return check.hostname === url.hostname && check.action === expectedAction;
  } catch (error) {
    console.warn("Turnstile Siteverify error", String(error));
    return false;
  }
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
  // Suscripciones push de visitantes, aisladas por conversación.
  async saveVisitorPushSubscription(token: string, sub: PushSubscriptionData): Promise<boolean> {
    if (!await this.authorized(token) || !await this.ctx.storage.get("chat")) return false;
    const list = await this.getVisitorPushSubscriptions();
    await this.ctx.storage.put("visitorPushSubscriptions", [...list.filter(x => x.endpoint !== sub.endpoint), sub].slice(-3));
    return true;
  }
  async getVisitorPushSubscriptions(): Promise<PushSubscriptionData[]> {
    return await this.ctx.storage.get<PushSubscriptionData[]>("visitorPushSubscriptions") ?? [];
  }
  async removeVisitorPushSubscription(endpoint: string): Promise<void> {
    const list = await this.getVisitorPushSubscriptions();
    await this.ctx.storage.put("visitorPushSubscriptions", list.filter(x => x.endpoint !== endpoint));
  }
  async setDeferredContact(token: string, mode: ContactMode, value?: string): Promise<string> {
    if (!await this.authorized(token)) return "Unauthorized";
    const chat = await this.ctx.storage.get<ChatData>("chat");
    if (!chat) return "Closed";
    if (Date.now() - new Date(chat.createdAt).getTime() < CONTACT_WAIT_SECONDS * 1000) return "Not yet available";
    if (chat.messages.some(x => x.from === "admin")) return "Administrator already replied";
    if (mode === "push" && !(await this.getVisitorPushSubscriptions()).length) return "Push subscription required";
    if (mode === "phone" && (!value || !/^\+?[0-9][0-9 ()-]{5,23}$/.test(value))) return "Invalid phone number";
    if (mode === "email" && (!value || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value) || value.length > 200)) return "Invalid email";
    const all = contactsOf(chat);
    // Se puede registrar una alternativa distinta o actualizar teléfono/correo.
    all[mode] = { mode, ...(value ? { value } : {}), createdAt: new Date().toISOString() };
    chat.deferredContacts = all;
    delete chat.deferredContact;
    await this.ctx.storage.put("chat", chat);
    this.broadcast({ type: "changed" });
    return "ok";
  }
  // Algunos despliegues anteriores programaban un borrado a las 24 horas.
  // Si queda una alarma antigua, se consume SIN borrar la conversación.
  async alarm(): Promise<void> {
    await this.ctx.storage.deleteAlarm();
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
    const chat = await this.ctx.storage.get<ChatData>("chat") ?? null;
    return chat ? { ...chat, deferredContacts: contactsOf(chat) } : null;
  }
  async adminGet(): Promise<ChatData | null> {
    const chat = await this.ctx.storage.get<ChatData>("chat") ?? null;
    return chat ? { ...chat, deferredContacts: contactsOf(chat) } : null;
  }
  async isFirstAdminReplyToWaitingVisitor(): Promise<boolean> {
    const chat = await this.ctx.storage.get<ChatData>("chat");
    return !!chat && !!contactsOf(chat).push && !chat.messages.some(m => m.from === "admin");
  }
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
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
  }
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const e = env as AppEnv;
    const url = new URL(request.url);
    const path = url.pathname;
    if (!e.ADMIN_API_KEY || !e.SESSION_SECRET || e.SESSION_SECRET.length < 32)
      return reject(503, "Server secrets not configured");
    // Mismo origen para cambios de estado y WebSockets. Las conexiones WebSocket
    // también usan GET, por lo que su Origin se comprueba por separado.
    const origin = request.headers.get("Origin");
    if (origin && origin !== url.origin) return reject(403, "Origin not allowed");
    if (request.headers.get("Upgrade")?.toLowerCase() === "websocket" && origin !== url.origin)
      return reject(403, "WebSocket origin required");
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
    // PWA administrador: estos archivos son metadatos e iconos públicos,
    // NO son API ni contienen datos de usuarios. Deben servirse incluso
    // cuando el navegador solo tiene sesión administrativa o ninguna sesión.
    // Si llegan a la comprobación de visitorAllowed, Chrome recibe acceso.html
    // en lugar del JSON y rechaza el manifiesto con "Syntax error".
    if (request.method === "GET" || request.method === "HEAD") {
      const pwaManifest = path === "/manifest-admin.webmanifest";
      const pwaIcon = /^\/icons\/timbre-admin-(?:192|512|maskable-512)\.png$/.test(path);
      if (pwaManifest || pwaIcon) {
        const asset = await e.ASSETS.fetch(request);
        if (!pwaManifest || !asset.ok) return asset;
        const headers = new Headers(asset.headers);
        headers.set("Content-Type", "application/manifest+json; charset=utf-8");
        headers.set("Cache-Control", "no-cache");
        return new Response(request.method === "HEAD" ? null : asset.body, { status: asset.status, headers });
      }
    }
    const visitorAllowed = await hasSession(request, "visitor", e.SESSION_SECRET);
    const admin = await hasSession(request, "admin", e.SESSION_SECRET);
    // La vieja cookie tv_gate deja de conceder acceso sin requerir cambios
    // ni rotaciones de SESSION_SECRET (no se pierden las sesiones QR/NFC).

    // La ruta NFC/QR contiene un secreto compartido. Tras validarlo se elimina
    // inmediatamente de la barra de direcciones mediante redirección.
    const entry = path.match(/^\/entrada\/(nfc|qr)\/([0-9a-f]{48})$/);
    if (entry && request.method === "GET") {
      const validSecret = entry[1] === "nfc" ? e.NFC_ACCESS_TOKEN : e.QR_ACCESS_TOKEN;
      if (!validSecret || !await matches(entry[2], validSecret)) return reject(404, "Acceso no disponible");
      return new Response(null, { status: 303, headers: {
        Location: `${url.origin}/index.html`,
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "Set-Cookie": setSessionCookie(url, "tv_visitor", await session("visitor", e.SESSION_SECRET)),
      } });
    }

    // Acceso remoto del visitante, separado de las claves de prueba y de administración.
    if (path === "/api/visitor/login" && request.method === "POST") {
      if (!e.VISITOR_WEB_KEY) return reject(503, "Clave web no configurada");
      if (!await registry.throttle(`visitor-login:${ipKey}`, 8, HOUR)) return reject(429, "Demasiados intentos");
      const key = await bodyValue(request, "key", 512);
      if (!key || !await matches(key, e.VISITOR_WEB_KEY)) return reject(401, "Clave de visitante incorrecta");
      const response = json({ ok: true });
      response.headers.append("Set-Cookie", setSessionCookie(url, "tv_visitor", await session("visitor", e.SESSION_SECRET)));
      return response;
    }
    if (path === "/api/visitor/access/status" && request.method === "GET") {
      return json({ authenticated: visitorAllowed });
    }
    if (path === "/acceso.html" && request.method === "GET") {
      return visitorAllowed ? Response.redirect(`${url.origin}/index.html`, 302) : e.ASSETS.fetch(request);
    }

    // La antigua /login.html se conserva como redirección de marcadores.
    // Ya no existen /api/test/login ni /api/test/status.
    if (path === "/login.html" && (request.method === "GET" || request.method === "HEAD"))
      return Response.redirect(`${url.origin}/admin.html`, 302);
    // El formulario de admin.html es público; las API y WS de admin requieren
    // la cookie tv_admin válida. El HTML no contiene secretos.
    if (path === "/admin.html" && request.method === "GET") {
      const asset = await e.ASSETS.fetch(request);
      const headers = new Headers(asset.headers);
      headers.set("Cache-Control", "no-store");
      headers.set("Referrer-Policy", "no-referrer");
      return new Response(asset.body, { status: asset.status, headers });
    }
    if (path === "/push-debug.html" && !admin) return reject(403, "Admin login required");
    if (path === "/" && request.method === "GET") {
      return Response.redirect(`${url.origin}/${visitorAllowed ? "index.html" : "acceso.html"}`, 302);
    }
    if (path === "/index.html" && !visitorAllowed) return Response.redirect(`${url.origin}/acceso.html`, 302);

    // El widget Turnstile de login es público, pero el token se valida
    // obligatoriamente en el Worker antes de comprobar ADMIN_API_KEY.
    if (path === "/api/admin/turnstile-config" && request.method === "GET") {
      if (!e.TURNSTILE_SITE_KEY || !e.TURNSTILE_SECRET_KEY)
        return reject(503, "Turnstile no está configurado");
      return json({ sitekey: e.TURNSTILE_SITE_KEY });
    }
    if (path === "/api/admin/login" && request.method === "POST") {
      if (!await registry.throttle(`admin:${ipKey}`, 8, HOUR)) return reject(429, "Demasiados intentos de acceso");
      if (request.headers.get("Content-Type")?.toLowerCase().split(";")[0] !== "application/json")
        return reject(400, "Se requiere JSON");
      if (Number(request.headers.get("Content-Length") || 0) > 4096)
        return reject(413, "Petición demasiado grande");
      let body: Record<string, unknown>;
      try { body = await request.json() as Record<string, unknown>; }
      catch { return reject(400, "Petición no válida"); }
      if (!body || typeof body !== "object") return reject(400, "Petición no válida");
      const key = typeof body.key === "string" ? body.key.trim() : "";
      const turnstileToken = typeof body.turnstileToken === "string" ? body.turnstileToken : "";
      if (key.length === 0 || key.length > 512 || turnstileToken.length === 0 || turnstileToken.length > 2048)
        return reject(400, "Credenciales o verificación no válidas");
      if (!await verifyTurnstile(turnstileToken, e, url, ip, "admin_login"))
        return reject(403, "No se superó la verificación antibots");
      if (!await matches(key, e.ADMIN_API_KEY)) return reject(401, "Contraseña de administrador incorrecta");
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
        // Ni siquiera una sesión de administrador puede disparar avisos ilimitados.
        if (!await registry.throttle("admin-push-test-global", 6, 60))
          return reject(429, "Demasiadas notificaciones de prueba");
        if (!await registry.throttle("admin-push-test-hour", 40, HOUR))
          return reject(429, "Límite horario de pruebas alcanzado");
        const startedAt = Date.now();
        const result = await sendPushToAdmins(e, registry, {
          title: "Prueba del timbre virtual",
          body: "Notificación enviada desde tu panel de administración.",
          url: "/admin.html", tag: "timbre-test-" + crypto.randomUUID(), source: "test",
        });
        const elapsedMs = Date.now() - startedAt;
        // TEMP DEBUG (retirar en la versión final): duraciones y resultado agregado.
        console.log("[TV_PUSH_TEST]", JSON.stringify({ pushMs: elapsedMs, ...result }));
        const response = json({ ...result, elapsedMs });
        // TEMP DEBUG: borrar cabeceras X-TV-* antes de la versión pública final.
        response.headers.set("X-TV-Diagnostic", "parallel-await-stable");
        response.headers.set("X-TV-Push-Ms", String(elapsedMs));
        return response;
      }
      if (path === "/api/admin/chats" && request.method === "GET") {
        const ids = await registry.listChatIds();
        const chats = await Promise.all(ids.map(async id => {
          const d = await env.MY_DURABLE_OBJECT.getByName(id).adminGet();
          return d ? {
            id, createdAt: d.createdAt, messageCount: d.messages.length,
            deferredContactModes: Object.keys(d.deferredContacts ?? {}),
            lastMessage: d.messages.at(-1) ?? null,
          } : null;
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
          const shouldNotify = await stub.isFirstAdminReplyToWaitingVisitor();
          const msg = await stub.sendMessage(null, text, "admin");
          if (msg) {
            try { await registry.notifyChanged(); } catch { /* message persisted; live list can recover */ }
            if (shouldNotify) ctx.waitUntil(sendPushToVisitor(e, stub, id).catch(err => console.warn("Visitor push error", String(err))));
          }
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

    // A partir de aquí, todo endpoint del visitante exige sesión de entrada.
    if (!visitorAllowed) {
      if (path.startsWith("/api/")) return reject(401, "Acceso de visitante requerido");
      return Response.redirect(`${url.origin}/acceso.html`, 302);
    }
    if (path === "/api/visitor/turnstile-config" && request.method === "GET") {
      if (!e.TURNSTILE_SITE_KEY || !e.TURNSTILE_SECRET_KEY)
        return reject(503, "Turnstile no está configurado");
      return json({ sitekey: e.TURNSTILE_SITE_KEY });
    }
    if (path === "/api/chats" && request.method === "POST") {
      // Proteger incluso llamadas directas a la API, no solo el botón HTML.
      if (!await registry.throttle(`new:${ipKey}`, 12, HOUR)) return reject(429, "Demasiadas conversaciones; inténtalo más tarde");
      if (!await registry.throttle(`new-short:${ipKey}`, 6, 10 * 60)) return reject(429, "Demasiadas conversaciones seguidas");
      const challengeToken = await bodyValue(request, "turnstileToken", 2048);
      if (!challengeToken || !await verifyTurnstile(challengeToken, e, url, ip))
        return reject(403, "Verificación antibots no superada. Reintenta");
      // Cuota global adicional: impide que una red de bots distribuida por
      // diferentes IPs genere avisos ilimitados aun pasando Turnstile.
      if (!await registry.throttle("chat-global-short", 15, 60))
        return reject(429, "Timbre temporalmente ocupado. Inténtalo más tarde");
      if (!await registry.throttle("chat-global-hour", 80, HOUR))
        return reject(429, "Límite de conversaciones alcanzado. Inténtalo más tarde");
      const chatId = crypto.randomUUID();
      const token = crypto.randomUUID() + crypto.randomUUID();

      // El envío push empieza en paralelo con la inicialización y registro del chat.
      // Se espera a ambas tareas antes del HTTP 201 (variante estable probada).
      const pushStartedAt = Date.now();
      const pushTask = sendPushToAdmins(e, registry, {
        title: "🔔 Timbre virtual",
        body: "Hay una nueva conversación pendiente de atención.",
        url: "/admin.html", tag: "new-chat-" + chatId, source: "chat",
      }).then(
        result => ({ ok: true as const, result, elapsedMs: Date.now() - pushStartedAt }),
        error => ({ ok: false as const, error: String(error), elapsedMs: Date.now() - pushStartedAt }),
      );

      const chatInitStartedAt = Date.now();
      await env.MY_DURABLE_OBJECT.getByName(chatId).initialize(token);
      const chatInitMs = Date.now() - chatInitStartedAt;
      const registerStartedAt = Date.now();
      await registry.registerChat(chatId);
      const registerMs = Date.now() - registerStartedAt;
      const pushReport = await pushTask;
      // TEMP DEBUG (retirar en la versión final): no incluye tokens, cookies ni endpoints.
      console.log("[TV_PUSH_CHAT]", JSON.stringify({
        variant: "parallel-await", chatId, pushMs: pushReport.elapsedMs,
        chatInitMs, registerMs, push: pushReport.ok ? pushReport.result : pushReport.error,
      }));
      const response = json({ chatId, token }, 201);
      response.headers.set("X-TV-Diagnostic", "parallel-await-stable");
      response.headers.set("X-TV-Push-Ms", String(pushReport.elapsedMs));
      response.headers.set("X-TV-Chat-Init-Ms", String(chatInitMs));
      response.headers.set("X-TV-Chat-Register-Ms", String(registerMs));
      response.headers.set("X-TV-Push-Status", pushReport.ok ? "ok" : "error");
      response.headers.set("X-TV-Push-Sent", String(pushReport.ok ? pushReport.result.sent : 0));
      response.headers.set("X-TV-Push-Failed", String(pushReport.ok ? pushReport.result.failed : -1));
      return response;
    }
    // Contacto diferido para visitantes: requieren el token exclusivo del chat.
    if (path === "/api/visitor/push/config" && request.method === "GET") {
      return json({ publicKey: e.VAPID_PUBLIC_KEY ?? "", waitSeconds: CONTACT_WAIT_SECONDS });
    }
    const contactMatch = path.match(/^\/api\/chats\/([0-9a-f-]{36})\/(contact|push-subscribe)$/);
    if (contactMatch && request.method === "POST") {
      if (!await registry.throttle(`contact:${contactMatch[1]}`, 12, HOUR)) return reject(429, "Demasiadas actualizaciones de contacto");
      const token = request.headers.get("Authorization")?.match(/^Bearer\s+(\S+)$/i)?.[1] ?? "";
      if (!token) return reject(401, "Unauthorized");
      const stub = env.MY_DURABLE_OBJECT.getByName(contactMatch[1]);
      if (contactMatch[2] === "push-subscribe") {
        let subscription: unknown;
        try { subscription = await request.json(); } catch { return reject(400, "Invalid subscription"); }
        if (!isPushSubscription(subscription)) return reject(400, "Invalid subscription");
        return await stub.saveVisitorPushSubscription(token, subscription) ? json({ ok: true }) : reject(401, "Unauthorized");
      }
      let data: { mode?: unknown; value?: unknown };
      try { data = await request.json() as { mode?: unknown; value?: unknown }; }
      catch { return reject(400, "Invalid contact option"); }
      if (data.mode !== "push" && data.mode !== "phone" && data.mode !== "email") return reject(400, "Invalid contact option");
      const value = typeof data.value === "string" ? data.value.trim() : undefined;
      const result = await stub.setDeferredContact(token, data.mode, value);
      if (result !== "ok") return reject(result === "Unauthorized" ? 401 : 400, result);
      try { await registry.notifyChanged(); } catch { /* guardado; lista recupera al refrescar */ }
      return json({ ok: true });
    }
    // Visitors authenticate once over HTTP, then use a 30-second single-use ticket.
    const ticketMatch = path.match(/^\/api\/chats\/([0-9a-f-]{36})\/ws-ticket$/);
    if (ticketMatch && request.method === "POST") {
      if (!await registry.throttle(`ws:${ticketMatch[1]}`, 60, 60)) return reject(429, "Demasiadas reconexiones");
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
        return d ? json({ ...d, waitSeconds: CONTACT_WAIT_SECONDS, serverNow: new Date().toISOString() }) : reject(401, "Unauthorized");
      }
      if (request.method === "POST") {
        const text = await bodyValue(request, "text", 2000);
        if (!text) return reject(400, "Invalid message");
        if (!await registry.throttle(`msg:${match[1]}`, 20, 60)) return reject(429, "Demasiados mensajes en un minuto");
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
