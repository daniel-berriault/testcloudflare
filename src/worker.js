// Comments + accounts API for the site.
// Static pages in ./public are served automatically; only requests that don't match
// a file (like /api/...) reach this code.
//
//   POST /api/register   { username, password }  -> create account and log in
//   POST /api/login      { username, password }  -> log in
//   POST /api/logout                             -> log out
//   GET  /api/me                                 -> { user } or { user: null }
//   GET  /api/comments?page=index2               -> comments for that page, newest first
//   POST /api/comments   { page, message }       -> add a comment (must be logged in)

const MAX_MESSAGE = 2000;
const MAX_LIST = 200;
const USERNAME_RE = /^[a-zA-Z0-9_.-]{3,32}$/;
const MIN_PASSWORD = 8;
const MAX_PASSWORD = 200;
const SESSION_DAYS = 30;
const COOKIE = "__Host-sid";
// Cloudflare Workers allow at most 100,000 PBKDF2 iterations.
const PBKDF2_ITERATIONS = 100_000;

// ---------- database setup ----------

let schemaReady = false;

async function ensureSchema(db) {
  if (schemaReady) return;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS comments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      page TEXT NOT NULL,
      name TEXT NOT NULL,
      message TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
    )`),
    db.prepare("CREATE INDEX IF NOT EXISTS comments_page_created ON comments (page, created_at DESC)"),
  ]);
  // Older databases were created before accounts existed: add the user link if missing.
  const cols = await db.prepare("PRAGMA table_info(comments)").all();
  if (!cols.results.some((c) => c.name === "user_id")) {
    await db.prepare("ALTER TABLE comments ADD COLUMN user_id INTEGER REFERENCES users(id)").run();
  }
  schemaReady = true;
}

// ---------- helpers ----------

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
  });
}

const enc = new TextEncoder();
const toHex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (hex) => new Uint8Array(hex.match(/../g).map((h) => parseInt(h, 16)));

async function sha256Hex(text) {
  return toHex(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}

async function pbkdf2(password, salt, iterations) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(
    await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256)
  );
}

// Stored format: pbkdf2$<iterations>$<salt hex>$<hash hex>
async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(password, salt, PBKDF2_ITERATIONS);
  return `pbkdf2$${PBKDF2_ITERATIONS}$${toHex(salt)}$${toHex(hash)}`;
}

async function verifyPassword(password, stored) {
  const [scheme, iter, saltHex, hashHex] = stored.split("$");
  if (scheme !== "pbkdf2") return false;
  const actual = await pbkdf2(password, fromHex(saltHex), Number(iter));
  const expected = fromHex(hashHex);
  return actual.length === expected.length && crypto.subtle.timingSafeEqual(actual, expected);
}

// Used when the username doesn't exist, so a wrong username takes as long as a wrong password.
const DUMMY_HASH = `pbkdf2$${PBKDF2_ITERATIONS}$${"00".repeat(16)}$${"00".repeat(32)}`;

function getCookie(request, name) {
  const header = request.headers.get("cookie") || "";
  for (const part of header.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}

function sessionCookie(token, maxAgeSeconds) {
  return `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSeconds}`;
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

// Block form posts from other websites (cross-site request forgery).
function sameOrigin(request, url) {
  const origin = request.headers.get("origin");
  return !origin || origin === url.origin;
}

// ---------- sessions ----------

async function createSession(env, userId) {
  const token = toHex(crypto.getRandomValues(new Uint8Array(32)));
  const expires = Date.now() + SESSION_DAYS * 24 * 3600 * 1000;
  await env.DB.batch([
    env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(Date.now()),
    env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
      .bind(await sha256Hex(token), userId, expires),
  ]);
  return sessionCookie(token, SESSION_DAYS * 24 * 3600);
}

async function currentUser(request, env) {
  const token = getCookie(request, COOKIE);
  if (!token || !/^[0-9a-f]{64}$/.test(token)) return null;
  return env.DB
    .prepare(
      `SELECT u.id, u.username FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ? AND s.expires_at > ?`
    )
    .bind(await sha256Hex(token), Date.now())
    .first();
}

// ---------- handlers ----------

async function register(request, env) {
  const body = await readJson(request);
  if (!body) return json({ error: "Requête invalide." }, 400);
  const username = String(body.username ?? "").trim();
  const password = String(body.password ?? "");

  if (!USERNAME_RE.test(username)) {
    return json({ error: "Nom d'utilisateur : 3 à 32 caractères (lettres, chiffres, . _ -)." }, 400);
  }
  if (password.length < MIN_PASSWORD || password.length > MAX_PASSWORD) {
    return json({ error: `Le mot de passe doit contenir au moins ${MIN_PASSWORD} caractères.` }, 400);
  }

  const existing = await env.DB.prepare("SELECT 1 FROM users WHERE username = ?").bind(username).first();
  if (existing) return json({ error: "Ce nom d'utilisateur est déjà pris." }, 409);

  let user;
  try {
    user = await env.DB
      .prepare("INSERT INTO users (username, password_hash) VALUES (?, ?) RETURNING id, username")
      .bind(username, await hashPassword(password))
      .first();
  } catch (err) {
    if (String(err).includes("UNIQUE")) return json({ error: "Ce nom d'utilisateur est déjà pris." }, 409);
    throw err;
  }
  const cookie = await createSession(env, user.id);
  return json({ user }, 201, { "set-cookie": cookie });
}

async function login(request, env) {
  const body = await readJson(request);
  if (!body) return json({ error: "Requête invalide." }, 400);
  const username = String(body.username ?? "").trim();
  const password = String(body.password ?? "").slice(0, MAX_PASSWORD);

  const row = USERNAME_RE.test(username)
    ? await env.DB.prepare("SELECT id, username, password_hash FROM users WHERE username = ?").bind(username).first()
    : null;
  const ok = await verifyPassword(password, row ? row.password_hash : DUMMY_HASH);
  if (!row || !ok) return json({ error: "Nom d'utilisateur ou mot de passe incorrect." }, 401);

  const cookie = await createSession(env, row.id);
  return json({ user: { id: row.id, username: row.username } }, 200, { "set-cookie": cookie });
}

async function logout(request, env) {
  const token = getCookie(request, COOKIE);
  if (token) {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256Hex(token)).run();
  }
  return json({ ok: true }, 200, { "set-cookie": sessionCookie("", 0) });
}

function cleanPage(value) {
  const page = String(value ?? "").trim();
  return /^[a-z0-9_-]{1,64}$/i.test(page) ? page : null;
}

async function listComments(url, env) {
  const page = cleanPage(url.searchParams.get("page"));
  if (!page) return json({ error: "Paramètre « page » invalide." }, 400);

  const { results } = await env.DB
    .prepare(
      `SELECT c.id, COALESCE(u.username, c.name) AS name, c.message, c.created_at
       FROM comments c LEFT JOIN users u ON u.id = c.user_id
       WHERE c.page = ? ORDER BY c.created_at DESC, c.id DESC LIMIT ?`
    )
    .bind(page, MAX_LIST)
    .all();
  return json({ comments: results });
}

async function addComment(request, env) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: "Connectez-vous pour commenter." }, 401);

  const body = await readJson(request);
  if (!body) return json({ error: "Requête invalide." }, 400);
  const page = cleanPage(body.page);
  const message = String(body.message ?? "").trim();

  if (!page) return json({ error: "Page invalide." }, 400);
  if (!message || message.length > MAX_MESSAGE) {
    return json({ error: `Le commentaire est requis (${MAX_MESSAGE} caractères max).` }, 400);
  }

  const comment = await env.DB
    .prepare(
      `INSERT INTO comments (page, name, message, user_id) VALUES (?, ?, ?, ?)
       RETURNING id, name, message, created_at`
    )
    .bind(page, user.username, message, user.id)
    .first();
  return json({ comment }, 201);
}

// ---------- router ----------

const routes = {
  "GET /api/me": async (req, env) => json({ user: await currentUser(req, env) }),
  "POST /api/register": register,
  "POST /api/login": login,
  "POST /api/logout": logout,
  "GET /api/comments": (req, env, url) => listComments(url, env),
  "POST /api/comments": addComment,
};

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) return new Response("Not found", { status: 404 });

    const handler = routes[`${request.method} ${url.pathname}`];
    if (!handler) return json({ error: "Introuvable." }, 404);
    if (request.method === "POST" && !sameOrigin(request, url)) {
      return json({ error: "Origine non autorisée." }, 403);
    }

    try {
      await ensureSchema(env.DB);
      return await handler(request, env, url);
    } catch (err) {
      console.error(err);
      return json({ error: "Erreur du serveur. Réessayez plus tard." }, 500);
    }
  },
};
