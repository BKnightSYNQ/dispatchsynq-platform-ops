const encoder = new TextEncoder();
const cookieName = "__Host-platform-session";
const cookieFlags = "Path=/; Secure; HttpOnly; SameSite=Strict";
const sessionSeconds = 8 * 60 * 60;

function page(content, status = 200, headers = {}) {
  return new Response(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Platform Operations</title>
  <style>
    :root { color-scheme: light; font: 16px/1.55 system-ui, sans-serif; color: #152b43; background: #edf4fa; }
    * { box-sizing: border-box; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px; }
    main { width: min(100%, 850px); }
    .shell { display: grid; grid-template-columns: minmax(0, .95fr) minmax(0, 1.05fr); border: 1px solid #c9dbe9; border-radius: 22px; overflow: hidden; background: white; box-shadow: 0 20px 55px #122e4818; }
    .identity { padding: clamp(26px, 5vw, 52px); background: #122e48; color: #fff; }
    .brand { display: flex; align-items: center; gap: .65rem; font-weight: 720; }
    .mark { display: grid; place-items: center; width: 2.15rem; height: 2.15rem; border-radius: 8px; background: #bdeaff; color: #122e48; }
    h1 { margin: 2.3rem 0 .65rem; font-size: clamp(2.1rem, 5vw, 3.3rem); line-height: 1.01; letter-spacing: -.055em; }
    h2 { margin: 0 0 .7rem; line-height: 1.15; letter-spacing: -.025em; }
    .environment { margin: 0; color: #bbd9ef; }
    .panel { padding: clamp(25px, 5vw, 49px); align-self: center; min-width: 0; }
    .panel > p { color: #4a6279; }
    label { display: block; margin: 1rem 0 .3rem; font-weight: 620; }
    input, button { font: inherit; border-radius: 8px; padding: .62rem .75rem; }
    input { width: 100%; border: 1px solid #9db7ca; color: #152b43; background: white; }
    button { margin-top: 1.2rem; border: 1px solid #075e82; background: #075e82; color: white; font-weight: 680; cursor: pointer; }
    button:hover { background: #064b67; }
    :focus-visible { outline: 3px solid #0d80b3; outline-offset: 3px; }
    .alert { background: #fff0ee; color: #852f22; padding: .6rem .7rem; border-radius: 8px; }
    dl { margin: 1.25rem 0; }
    dt { font-weight: 670; }
    dd { margin: .12rem 0 .8rem; color: #4a6279; }
    @media (max-width: 600px) {
      body { padding: 14px; }
      .shell { grid-template-columns: 1fr; border-radius: 15px; }
      h1 { margin-top: 1.1rem; }
    }
  </style>
</head>
<body><main>${content}</main></body>
</html>`, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
      "X-Content-Type-Options": "nosniff",
      ...headers,
    },
  });
}

const environmentNames = { foundation: "Foundation", development: "Development", staging: "Staging", live: "Live" };
const companyLabels = {
  healthy: "Healthy",
  unavailable: "Unavailable",
  unverified: "Health check needs verification",
  unconfigured: "Bridge not configured",
};
const storageLabels = { ready: "Ready", unavailable: "Unavailable", unconfigured: "Database not configured" };

function shell(env, content) {
  const environment = environmentNames[env.OPERATOR_ENV] || "Operator workspace";
  return `<div class="shell">
    <header class="identity">
      <div class="brand"><span class="mark" aria-hidden="true">S</span>DispatchSYNQ</div>
      <h1>Platform Operations</h1>
      <p class="environment">${environment}</p>
    </header>
    <section class="panel">${content}</section>
  </div>`;
}

async function companyHealth(env) {
  if (!env.COMPANY_HEALTH) return "unconfigured";
  let timeout;
  try {
    const { state } = await Promise.race([
      env.COMPANY_HEALTH.health(),
      new Promise(resolve => {
        timeout = setTimeout(() => resolve({ state: "unavailable" }), 3500);
      }),
    ]);
    return state === "healthy" || state === "unavailable" ? state : "unverified";
  } catch {
    return "unavailable";
  } finally {
    clearTimeout(timeout);
  }
}

async function operatorStorage(env) {
  if (!env.OPERATOR_DB) return "unconfigured";
  try {
    await env.OPERATOR_DB.prepare("SELECT event FROM operator_events LIMIT 1").first();
    return "ready";
  } catch {
    return "unavailable";
  }
}

async function recordSignIn(env) {
  if (!env.OPERATOR_DB) return;
  try {
    await env.OPERATOR_DB.batch([
      env.OPERATOR_DB.prepare("CREATE TABLE IF NOT EXISTS operator_events (id INTEGER PRIMARY KEY, event TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"),
      env.OPERATOR_DB.prepare("INSERT INTO operator_events (event) VALUES ('sign-in')"),
    ]);
  } catch {
    // Owner sign-in remains available if the independent operator database is unavailable.
  }
}

function signIn(env, message = "", status = 200, headers = {}) {
  return page(shell(env, `<h2>Owner sign-in</h2>
    ${message ? `<p class="alert" role="alert">${message}</p>` : ""}
    <form method="post" action="/signin">
      <label for="email">Owner email</label>
      <input id="email" name="email" type="email" autocomplete="username" required>
      <label for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required>
      <button type="submit">Sign in</button>
    </form>`), status, headers);
}

function redirect(cookie) {
  return new Response(null, {
    status: 303,
    headers: { Location: "/", "Set-Cookie": cookie, "Cache-Control": "no-store" },
  });
}

async function credentialsMatch(email, password, env) {
  const supplied = JSON.stringify([email, password]);
  const expected = JSON.stringify([env.OWNER_EMAIL.trim().toLowerCase(), env.OWNER_PASSWORD]);
  const [suppliedDigest, expectedDigest] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(supplied)),
    crypto.subtle.digest("SHA-256", encoder.encode(expected)),
  ]);
  return crypto.subtle.timingSafeEqual(suppliedDigest, expectedDigest);
}

async function sessionSignature(env, origin, expiry, nonce) {
  const key = await crypto.subtle.importKey(
    "raw", encoder.encode(env.SESSION_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const data = JSON.stringify([origin, expiry, nonce, env.OWNER_EMAIL, env.OWNER_PASSWORD]);
  return crypto.subtle.sign("HMAC", key, encoder.encode(data));
}

async function signedIn(request, env, origin) {
  const cookies = (request.headers.get("Cookie") || "").split(/;\s*/);
  const token = cookies.find(cookie => cookie.startsWith(`${cookieName}=`))?.slice(cookieName.length + 1);
  const match = /^(\d{1,12})\.([\da-f-]{36})\.([A-Za-z0-9+/]{43}=)$/.exec(token || "");
  if (!match) return false;

  const [, expiry, nonce, signature] = match;
  if (Number(expiry) <= Math.floor(Date.now() / 1000)) return false;
  const actual = Uint8Array.from(atob(signature), character => character.charCodeAt(0));
  const expected = await sessionSignature(env, origin, expiry, nonce);
  return crypto.subtle.timingSafeEqual(actual, expected);
}

export default {
  async fetch(request, env) {
    const { origin, pathname } = new URL(request.url);
    if (!env.OWNER_EMAIL?.trim() || !env.OWNER_PASSWORD || !env.SESSION_SECRET) {
      return page(shell(env, "<h2>Owner sign-in is awaiting setup</h2>"), 503);
    }

    if (request.method === "GET" && pathname === "/") {
      if (!(await signedIn(request, env, origin))) return signIn(env);
      const [company, storage] = await Promise.all([companyHealth(env), operatorStorage(env)]);
      return page(shell(env, `<h2>Workspace status</h2>
        <dl>
          <dt>Company connection</dt><dd>${companyLabels[company]}</dd>
          <dt>Operator storage</dt><dd>${storageLabels[storage]}</dd>
        </dl>
        <form method="post" action="/signout"><button type="submit">Sign out</button></form>`));
    }

    if (request.method !== "POST" || !["/signin", "/signout"].includes(pathname)) {
      return page("<h1>Page unavailable</h1>", 404);
    }
    if (request.headers.get("Origin") !== origin) return page("<h1>Request blocked</h1>", 403);
    if (pathname === "/signout") return redirect(`${cookieName}=; ${cookieFlags}; Max-Age=0`);

    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const { success } = await env.LOGIN_LIMIT.limit({ key: `platform-owner:${ip}` });
    if (!success) return signIn(env, "Too many attempts. Try again in a minute.", 429, { "Retry-After": "60" });

    const contentType = request.headers.get("Content-Type")?.split(";")[0];
    if (contentType !== "application/x-www-form-urlencoded") return signIn(env, "Use the sign-in form.", 415);

    const reader = request.body?.getReader();
    if (!reader) return signIn(env, "Enter your email and password.", 400);
    const decoder = new TextDecoder();
    let body = "";
    let bytes = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > 4096) {
        await reader.cancel();
        return signIn(env, "The sign-in submission is too long.", 413);
      }
      body += decoder.decode(value, { stream: true });
    }
    const form = new URLSearchParams(body + decoder.decode());
    const email = (form.get("email") || "").trim().toLowerCase();
    const password = form.get("password") || "";
    if (!(await credentialsMatch(email, password, env))) {
      return signIn(env, "Email or password is incorrect.", 401);
    }

    const expiry = String(Math.floor(Date.now() / 1000) + sessionSeconds);
    const nonce = crypto.randomUUID();
    const signature = await sessionSignature(env, origin, expiry, nonce);
    const token = `${expiry}.${nonce}.${btoa(String.fromCharCode(...new Uint8Array(signature)))}`;
    await recordSignIn(env);
    return redirect(`${cookieName}=${token}; ${cookieFlags}; Max-Age=${sessionSeconds}`);
  },
};