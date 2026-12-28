// Perantara ke GitHub. Token disimpan sebagai secret di Cloudflare, tidak pernah sampai ke browser.
const REPO = "mrinsmnrs-ship-it/templates";
// login dengan kata sandi (secret PASSWORD), tanpa Cloudflare Access
async function session(env) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(env.PASSWORD), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode("session"));
  return [...new Uint8Array(sig)].map(x => x.toString(16).padStart(2, "0")).join("");
}

const form = msg => new Response(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Masuk</title>
<body style="margin:0;min-height:100vh;display:grid;place-items:center;background:#09090b;color:#f5f5f5;font:16px system-ui">
<form method="post" action="/login" style="display:grid;gap:10px;width:min(280px,90vw)"><b>${msg}</b>
<input type="password" name="password" placeholder="Kata sandi" required style="padding:12px;font:inherit;border-radius:8px;border:1px solid #3f3f46;background:#18181b;color:#fff">
<button style="padding:12px;font:inherit;border:0;border-radius:8px">Masuk</button></form>`, { status: 401, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (!env.PASSWORD) return new Response("PASSWORD belum diisi", { status: 500 });
    const token = await session(env);

    if (url.pathname === "/login" && req.method === "POST") {
      if ((await req.formData()).get("password") !== env.PASSWORD) {
        await new Promise(r => setTimeout(r, 1500));
        return form("Kata sandi salah");
      }
      return new Response(null, { status: 303, headers: { Location: "/", "Set-Cookie": `s=${token}; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax` } });
    }
    if (!(req.headers.get("cookie") || "").split("; ").includes("s=" + token)) return form("Templates");
    if (!url.pathname.startsWith("/api/gh")) return env.ASSETS.fetch(req);
    const path = url.pathname.slice("/api/gh".length);
    const ok = (path === "" && req.method === "GET") ||
      (/^\/contents\/(data\.json|web\/[a-z0-9-]+\.html)$/i.test(path) && ["GET", "PUT", "DELETE"].includes(req.method));
    if (!ok) return new Response("Forbidden", { status: 403 });
    return fetch("https://api.github.com/repos/" + REPO + path + url.search, {
      method: req.method,
      body: req.method === "GET" ? undefined : await req.text(),
      headers: {
        Authorization: "Bearer " + env.GH_TOKEN,
        Accept: req.headers.get("accept") || "application/vnd.github+json",
        "User-Agent": "templates-worker"
      }
    });
  }
};
