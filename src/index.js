
const ITERATIONS = 310000;
const SESSION_DAYS = 7;
const MODULES = [
  "bank",
  "purchase",
  "sales",
  "expenses",
  "gst2b",
  "gstRecon"
];

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...headers
    }
  });

function randomBytes(length) {
  return crypto.getRandomValues(new Uint8Array(length));
}

function toBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function fromBase64(value) {
  return Uint8Array.from(atob(value), c => c.charCodeAt(0));
}

async function sha256(value) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );
  return toBase64(new Uint8Array(digest));
}

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: fromBase64(salt),
      iterations: ITERATIONS,
      hash: "SHA-256"
    },
    key,
    256
  );

  return toBase64(new Uint8Array(bits));
}

async function makePasswordHash(password) {
  const salt = toBase64(randomBytes(16));
  const hash = await hashPassword(password, salt);
  return { salt, password_hash: hash };
}

async function verifyPassword(password, user) {
  const actual = await hashPassword(password, user.salt);
  const a = fromBase64(actual);
  const b = fromBase64(user.password_hash);

  if (a.length !== b.length) return false;

  let difference = 0;
  for (let i = 0; i < a.length; i++) {
    difference |= a[i] ^ b[i];
  }
  return difference === 0;
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const item = cookie.split(";").map(x => x.trim())
    .find(x => x.startsWith(name + "="));
  return item ? item.slice(name.length + 1) : null;
}

function sessionCookie(token) {
  return `__Host-at_session=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_DAYS * 86400}`;
}

function clearSessionCookie() {
  return "__Host-at_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";
}

async function readBody(request) {
  if (Number(request.headers.get("Content-Length") || 0) > 10000) {
    throw new Error("Request too large");
  }
  return await request.json();
}

function validId(id) {
  return typeof id === "string" &&
    /^[a-zA-Z0-9._-]{3,40}$/.test(id);
}

function validPassword(password) {
  return typeof password === "string" &&
    password.length >= 12 &&
    password.length <= 128;
}

function safeUser(user) {
  return {
    id: user.id,
    role: user.role,
    modules: JSON.parse(user.modules_json || "[]"),
    active: Boolean(user.active),
    created_at: user.created_at
  };
}

async function currentUser(request, env) {
  const token = getCookie(request, "__Host-at_session");
  if (!token) return null;

  const tokenHash = await sha256(token);
  const now = Math.floor(Date.now() / 1000);

  const result = await env.DB.prepare(`
    SELECT users.id, users.role, users.modules_json,
           users.active, users.created_at
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ?
      AND sessions.expires_at > ?
      AND users.active = 1
  `).bind(tokenHash, now).first();

  return result || null;
}

function checkSameOrigin(request, url) {
  const origin = request.headers.get("Origin");
  return origin === url.origin;
}

async function requireAdmin(request, env) {
  const user = await currentUser(request, env);
  if (!user || user.role !== "admin") return null;
  return user;
}

async function handleApi(request, env, url) {
  const path = url.pathname;
  const method = request.method;

  if (!env.DB) return json({ error: "Database binding DB is missing" }, 500);

  if (method !== "GET" && !checkSameOrigin(request, url)) {
    return json({ error: "Invalid request origin" }, 403);
  }

  if (path === "/api/health" && method === "GET") {
    return json({ ok: true, service: "Accounts to Tally API" });
  }

  // One-time administrator setup. Requires BOOTSTRAP_SECRET.
  if (path === "/api/setup-admin" && method === "POST") {
    if (!env.BOOTSTRAP_SECRET) {
      return json({ error: "Administrator setup is not configured" }, 503);
    }

    const body = await readBody(request);
    if (typeof body.secret !== "string" ||
        body.secret.length < 32 ||
        body.secret !== env.BOOTSTRAP_SECRET) {
      return json({ error: "Invalid setup secret" }, 403);
    }

    if (!validId(body.id) || !validPassword(body.password)) {
      return json({
        error: "User ID must be 3–40 characters. Password must be at least 12 characters."
      }, 400);
    }

    const count = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM users"
    ).first();

    if (count.total !== 0) {
      return json({ error: "Administrator has already been created" }, 409);
    }

    const { salt, password_hash } = await makePasswordHash(body.password);

    await env.DB.prepare(`
      INSERT INTO users
        (id, password_hash, salt, role, modules_json, active, created_at)
      VALUES (?, ?, ?, 'admin', ?, 1, ?)
    `).bind(
      body.id,
      password_hash,
      salt,
      JSON.stringify(MODULES),
      new Date().toISOString()
    ).run();

    return json({ ok: true, message: "Administrator created. You can now log in." }, 201);
  }

  if (path === "/api/login" && method === "POST") {
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const since = Math.floor(Date.now() / 1000) - 900;

    const attempts = await env.DB.prepare(`
      SELECT COUNT(*) AS total FROM login_attempts
      WHERE ip = ? AND attempted_at > ?
    `).bind(ip, since).first();

    if (attempts.total >= 10) {
      return json({ error: "Too many login attempts. Try again in 15 minutes." }, 429);
    }

    const body = await readBody(request);
    const id = typeof body.id === "string" ? body.id.trim() : "";
    const password = typeof body.password === "string" ? body.password : "";

    const user = await env.DB.prepare(
      "SELECT * FROM users WHERE id = ? AND active = 1"
    ).bind(id).first();

    const valid = user && password.length <= 128 &&
      await verifyPassword(password, user);

    if (!valid) {
      await env.DB.prepare(
        "INSERT INTO login_attempts (ip, attempted_at) VALUES (?, ?)"
      ).bind(ip, Math.floor(Date.now() / 1000)).run();

      return json({ error: "Invalid user ID or password" }, 401);
    }

    await env.DB.prepare(
      "DELETE FROM sessions WHERE user_id = ?"
    ).bind(user.id).run();

    const token = toBase64(randomBytes(32))
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");

    const tokenHash = await sha256(token);
    const expires = Math.floor(Date.now() / 1000) +
      SESSION_DAYS * 86400;

    await env.DB.prepare(`
      INSERT INTO sessions (token_hash, user_id, expires_at)
      VALUES (?, ?, ?)
    `).bind(tokenHash, user.id, expires).run();

    return json({
      ok: true,
      user: safeUser(user)
    }, 200, {
      "Set-Cookie": sessionCookie(token)
    });
  }

  if (path === "/api/me" && method === "GET") {
    const user = await currentUser(request, env);
    if (!user) return json({ authenticated: false }, 401);
    return json({ authenticated: true, user: safeUser(user) });
  }

  if (path === "/api/logout" && method === "POST") {
    const token = getCookie(request, "__Host-at_session");
    if (token) {
      await env.DB.prepare(
        "DELETE FROM sessions WHERE token_hash = ?"
      ).bind(await sha256(token)).run();
    }
    return json({ ok: true }, 200, {
      "Set-Cookie": clearSessionCookie()
    });
  }

  if (path === "/api/admin/users" && method === "GET") {
    const admin = await requireAdmin(request, env);
    if (!admin) return json({ error: "Administrator access required" }, 403);

    const result = await env.DB.prepare(`
      SELECT id, role, modules_json, active, created_at
      FROM users ORDER BY id
    `).all();

    return json({ users: result.results.map(safeUser) });
  }

  if (path === "/api/admin/users" && method === "POST") {
    const admin = await requireAdmin(request, env);
    if (!admin) return json({ error: "Administrator access required" }, 403);

    const body = await readBody(request);
    if (!validId(body.id) || !validPassword(body.password)) {
      return json({
        error: "User ID must be 3–40 characters. Password must be at least 12 characters."
      }, 400);
    }

    if (!["admin", "user"].includes(body.role)) {
      return json({ error: "Invalid role" }, 400);
    }

    const modules = Array.isArray(body.modules)
      ? [...new Set(body.modules)]
      : [];

    if (modules.some(m => !MODULES.includes(m))) {
      return json({ error: "Invalid module permission" }, 400);
    }

    const { salt, password_hash } = await makePasswordHash(body.password);

    try {
      await env.DB.prepare(`
        INSERT INTO users
          (id, password_hash, salt, role, modules_json, active, created_at)
        VALUES (?, ?, ?, ?, ?, 1, ?)
      `).bind(
        body.id,
        password_hash,
        salt,
        body.role,
        JSON.stringify(modules),
        new Date().toISOString()
      ).run();
    } catch {
      return json({ error: "User ID already exists or could not be created" }, 409);
    }

    return json({ ok: true, message: "User created" }, 201);
  }

  return json({ error: "API endpoint not found" }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    try {
      if (url.pathname.startsWith("/api/")) {
        return await handleApi(request, env, url);
      }

      if (!env.ASSETS) {
        return new Response("Static asset binding ASSETS is missing", { status: 500 });
      }

      return await env.ASSETS.fetch(request);
    } catch (error) {
      console.error("Accounts to Tally Worker error:", error);
      return json({ error: "Internal server error" }, 500);
    }
  }
};
