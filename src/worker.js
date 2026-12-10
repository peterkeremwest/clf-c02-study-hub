// CLF-C02 Study Hub: Cloudflare Worker
// Serves the app's static files (public/) and a tiny sync API backed by Cloudflare D1.
//   GET  /api/progress  -> this user's saved progress
//   PUT  /api/progress  -> save this user's progress
// Every API call must carry a Cognito ID token ("Authorization: Bearer <token>").
// The Worker checks the token's signature against the user pool's public keys (JWKS),
// so only the signed-in user can read or write their own row.

const MAX_BODY = 512 * 1024; // 512 KB is far more than a full study history needs

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/api/progress") return handleProgress(request, env);
    if (url.pathname.startsWith("/api/")) return json({ error: "not found" }, 404);
    return env.ASSETS.fetch(request); // everything else: the app's static files
  },
};

async function handleProgress(request, env) {
  let user;
  try {
    user = await verifyIdToken(request.headers.get("Authorization"), env);
  } catch (e) {
    return json({ error: "unauthorized" }, 401);
  }

  if (request.method === "GET") {
    const row = await env.DB.prepare("SELECT data, updated_at FROM progress WHERE user_id = ?").bind(user).first();
    return json(row ? { data: JSON.parse(row.data), updated_at: row.updated_at } : { data: null });
  }

  if (request.method === "PUT") {
    const text = await request.text();
    if (text.length > MAX_BODY) return json({ error: "too large" }, 413);
    let body;
    try { body = JSON.parse(text); } catch { return json({ error: "bad json" }, 400); }
    if (!body || typeof body.data !== "object" || body.data === null || body.data.v !== 1) return json({ error: "bad data" }, 400);
    const now = Date.now();
    await env.DB.prepare(
      "INSERT INTO progress (user_id, data, updated_at) VALUES (?, ?, ?) " +
      "ON CONFLICT(user_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at"
    ).bind(user, JSON.stringify(body.data), now).run();
    return json({ ok: true, updated_at: now });
  }

  return json({ error: "method not allowed" }, 405);
}

// ---------- Cognito ID token verification (RS256 via Web Crypto, no libraries) ----------
let jwks = null, jwksAt = 0;

async function signingKey(env, kid) {
  if (!jwks || !jwks[kid] || Date.now() - jwksAt > 3600_000) {
    const res = await fetch(`https://cognito-idp.${env.COGNITO_REGION}.amazonaws.com/${env.COGNITO_POOL_ID}/.well-known/jwks.json`);
    if (!res.ok) throw new Error("jwks fetch failed");
    const { keys } = await res.json();
    jwks = Object.fromEntries(keys.map(k => [k.kid, k]));
    jwksAt = Date.now();
  }
  const k = jwks[kid];
  if (!k) throw new Error("unknown key");
  return crypto.subtle.importKey("jwk", { kty: k.kty, n: k.n, e: k.e }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
}

const b64url = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=")), c => c.charCodeAt(0));
const decodeJson = s => JSON.parse(new TextDecoder().decode(b64url(s)));

async function verifyIdToken(header, env) {
  if (!header || !header.startsWith("Bearer ")) throw new Error("missing token");
  const [h, p, sig] = header.slice(7).split(".");
  if (!h || !p || !sig) throw new Error("malformed");
  const head = decodeJson(h);
  if (head.alg !== "RS256") throw new Error("bad alg");
  const key = await signingKey(env, head.kid);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64url(sig), new TextEncoder().encode(`${h}.${p}`));
  if (!ok) throw new Error("bad signature");
  // Read only the claims we need; extra claims (e.g. acr, amr) are ignored on purpose.
  const c = decodeJson(p);
  const issuer = `https://cognito-idp.${env.COGNITO_REGION}.amazonaws.com/${env.COGNITO_POOL_ID}`;
  const allowed = String(env.COGNITO_CLIENT_IDS || "").split(",").map(s => s.trim()).filter(Boolean);
  if (c.iss !== issuer) throw new Error("bad issuer");
  if (c.token_use !== "id") throw new Error("not an id token");
  if (!allowed.includes(c.aud)) throw new Error("bad audience");
  if (typeof c.exp !== "number" || c.exp * 1000 < Date.now()) throw new Error("expired");
  if (!c.sub) throw new Error("no subject");
  return c.sub; // Cognito's permanent, unique user ID
}

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
}
