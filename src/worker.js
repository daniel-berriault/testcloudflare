// Comments API for the site.
// Static pages in ./public are served automatically; only requests that don't match
// a file (like /api/comments) reach this code.
//
//   GET  /api/comments?page=index2   -> list of comments for that page, newest first
//   POST /api/comments               -> add a comment: { page, name, message }

const MAX_NAME = 80;
const MAX_MESSAGE = 2000;
const MAX_LIST = 200;

let tableReady = false;

async function ensureTable(db) {
  if (tableReady) return;
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS comments (
         id INTEGER PRIMARY KEY AUTOINCREMENT,
         page TEXT NOT NULL,
         name TEXT NOT NULL,
         message TEXT NOT NULL,
         created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
       )`
    )
    .run();
  await db
    .prepare("CREATE INDEX IF NOT EXISTS comments_page_created ON comments (page, created_at DESC)")
    .run();
  tableReady = true;
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

function cleanPage(value) {
  const page = String(value ?? "").trim();
  return /^[a-z0-9_-]{1,64}$/i.test(page) ? page : null;
}

async function listComments(url, env) {
  const page = cleanPage(url.searchParams.get("page"));
  if (!page) return json({ error: "Paramètre « page » invalide." }, 400);

  const { results } = await env.DB
    .prepare("SELECT id, name, message, created_at FROM comments WHERE page = ? ORDER BY created_at DESC, id DESC LIMIT ?")
    .bind(page, MAX_LIST)
    .all();
  return json({ comments: results });
}

async function addComment(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ error: "Requête invalide." }, 400);
  }

  // Honeypot: a hidden field real visitors leave empty. Bots that fill it are ignored.
  if (body.website) return json({ ok: true }, 201);

  const page = cleanPage(body.page);
  const name = String(body.name ?? "").trim();
  const message = String(body.message ?? "").trim();

  if (!page) return json({ error: "Page invalide." }, 400);
  if (!name || name.length > MAX_NAME) return json({ error: `Le nom est requis (${MAX_NAME} caractères max).` }, 400);
  if (!message || message.length > MAX_MESSAGE) return json({ error: `Le commentaire est requis (${MAX_MESSAGE} caractères max).` }, 400);

  const comment = await env.DB
    .prepare("INSERT INTO comments (page, name, message) VALUES (?, ?, ?) RETURNING id, name, message, created_at")
    .bind(page, name, message)
    .first();
  return json({ comment }, 201);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/comments") {
      try {
        await ensureTable(env.DB);
        if (request.method === "GET") return await listComments(url, env);
        if (request.method === "POST") return await addComment(request, env);
        return json({ error: "Méthode non permise." }, 405);
      } catch (err) {
        console.error(err);
        return json({ error: "Erreur du serveur. Réessayez plus tard." }, 500);
      }
    }

    return new Response("Not found", { status: 404 });
  },
};
