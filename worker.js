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
    body { font: 1rem system-ui, sans-serif; margin: 3rem auto; max-width: 26rem; padding: 0 1rem; }
    label { display: block; margin-top: 1rem; }
    input, button { font: inherit; padding: .5rem; }
    input { box-sizing: border-box; width: 100%; }
    button { margin-top: 1rem; }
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

function signIn(message = "", status = 200, headers = {}) {
  return page(`<h1>Platform Operations</h1>
    ${message ? `<p role="alert">${message}</p>` : ""}
    <form method="post" action="/signin">
      <label for="email">Owner email</label>
      <input id="email" name="email" type="email" autocomplete="username" required>
      <label for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required>
      <button type="submit">Sign in</button>
    </form>`, status, headers);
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
      return page("<h1>Platform Operations</h1><p>Owner sign-in is awaiting setup.</p>", 503);
    }

    if (request.method === "GET" && pathname === "/") {
      if (!(await signedIn(request, env, origin))) return signIn();
      return page(`<h1>Platform Operations</h1>
        <form method="post" action="/signout"><button type="submit">Sign out</button></form>`);
    }

    if (request.method !== "POST" || !["/signin", "/signout"].includes(pathname)) {
      return page("<h1>Page unavailable</h1>", 404);
    }
    if (request.headers.get("Origin") !== origin) return page("<h1>Request blocked</h1>", 403);
    if (pathname === "/signout") return redirect(`${cookieName}=; ${cookieFlags}; Max-Age=0`);

    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const { success } = await env.LOGIN_LIMIT.limit({ key: `platform-owner:${ip}` });
    if (!success) return signIn("Too many attempts. Try again in a minute.", 429, { "Retry-After": "60" });

    const contentType = request.headers.get("Content-Type")?.split(";")[0];
    if (contentType !== "application/x-www-form-urlencoded") return signIn("Use the sign-in form.", 415);

    const reader = request.body?.getReader();
    if (!reader) return signIn("Enter your email and password.", 400);
    const decoder = new TextDecoder();
    let body = "";
    let bytes = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > 4096) {
        await reader.cancel();
        return signIn("The sign-in submission is too long.", 413);
      }
      body += decoder.decode(value, { stream: true });
    }
    const form = new URLSearchParams(body + decoder.decode());
    const email = (form.get("email") || "").trim().toLowerCase();
    const password = form.get("password") || "";
    if (!(await credentialsMatch(email, password, env))) {
      return signIn("Email or password is incorrect.", 401);
    }

    const expiry = String(Math.floor(Date.now() / 1000) + sessionSeconds);
    const nonce = crypto.randomUUID();
    const signature = await sessionSignature(env, origin, expiry, nonce);
    const token = `${expiry}.${nonce}.${btoa(String.fromCharCode(...new Uint8Array(signature)))}`;
    return redirect(`${cookieName}=${token}; ${cookieFlags}; Max-Age=${sessionSeconds}`);
  },
};
