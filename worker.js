// Perantara ke GitHub. Token disimpan sebagai secret di Cloudflare, tidak pernah sampai ke browser.
const REPO = "mrinsmnrs-ship-it/templates";
const b64 = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
const json = s => JSON.parse(new TextDecoder().decode(b64(s)));

// pastikan permintaan sudah lolos Cloudflare Access
async function allowed(req, env) {
  try {
    const [h, p, sig] = req.headers.get("cf-access-jwt-assertion").split(".");
    const team = env.TEAM_DOMAIN.replace(/\/+$/, "");
    const head = json(h), body = json(p);
    if (!env.POLICY_AUD || head.alg !== "RS256") return false;
    if (body.iss !== team || ![].concat(body.aud).includes(env.POLICY_AUD) || !(body.exp > Date.now() / 1000)) return false;
    const { keys } = await (await fetch(team + "/cdn-cgi/access/certs")).json();
    const jwk = keys.find(k => k.kid === head.kid);
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    return await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64(sig), new TextEncoder().encode(h + "." + p));
  } catch {
    return false;
  }
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith("/api/gh")) return new Response("Not found", { status: 404 });
    if (!await allowed(req, env)) return new Response("Forbidden", { status: 403 });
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
