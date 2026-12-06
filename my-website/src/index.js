import { timingSafeEqual } from "node:crypto";
import landingPage from "../protected/landing.html";
import aiPage from "../protected/ai.html";
import bitcoinIncomePage from "../protected/bitcoin-income.html";
import chatsPage from "../protected/chats.html";
import cryptoPaymentPage from "../protected/crypto_payment_confirmation.html";
import historyPage from "../protected/history.html";
import paymentFormPage from "../protected/payment_form_spinner_fixed.html";
import rafflePage from "../protected/raffle.html";
import referralPage from "../protected/reffral.html";
import userAccountPage from "../protected/user-account.html";
import signupLoginPage from "../protected/signup-login.html";

const PROTECTED_PAGES = {
   "landing.html": landingPage,
  "ai.html": aiPage,
  "bitcoin-income.html": bitcoinIncomePage,
  "chats.html": chatsPage,
  "crypto_payment_confirmation.html": cryptoPaymentPage,
  "history.html": historyPage,
  "payment_form_spinner_fixed.html": paymentFormPage,
  "raffle.html": rafflePage,
  "reffral.html": referralPage,
  "user-account.html": userAccountPage,
  "signup-login.html": signupLoginPage,
};

const SESSION_COOKIE = "site.sid";
const SESSION_MAX_AGE = 24 * 60 * 60; // seconds
const BODY_LIMIT = 20 * 1024;

const enc = new TextEncoder();
const dec = new TextDecoder();

// ---------- Response helpers ----------

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers },
  });
}

function html(body) {
  return new Response(body, {
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
  });
}

// ---------- Encoding and hashing ----------

function b64urlEncode(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(str) {
  let b64 = str.replace(/-/g, "+").replace(/_/g, "/");
  b64 += "=".repeat((4 - (b64.length % 4)) % 4);
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

// Same SHA-256 hex format the existing accounts were created with.
async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function safeHexEqual(a, b) {
  const hex = /^[a-f0-9]{64}$/i;
  if (!hex.test(a) || !hex.test(b)) return false;
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

function getUserDocumentId(phone) {
  return encodeURIComponent(phone.trim());
}

// ---------- Signed session cookie ----------

async function hmacKey(secret) {
  return crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function createSessionValue(env, userId, phone) {
  const payload = {
    userId,
    phone,
    exp: Math.floor(Date.now() / 1000) + SESSION_MAX_AGE,
  };
  const body = b64urlEncode(enc.encode(JSON.stringify(payload)));
  const key = await hmacKey(env.SESSION_SECRET);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(body)));
  return `${body}.${b64urlEncode(sig)}`;
}

function sessionCookie(value, maxAge) {
  return `${SESSION_COOKIE}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
}

async function readSession(request, env) {
  try {
    const cookieHeader = request.headers.get("Cookie") || "";
    const part = cookieHeader
      .split(";")
      .map((c) => c.trim())
      .find((c) => c.startsWith(`${SESSION_COOKIE}=`));
    if (!part) return null;

    const value = part.slice(SESSION_COOKIE.length + 1);
    const [body, sigPart] = value.split(".");
    if (!body || !sigPart) return null;

    const key = await hmacKey(env.SESSION_SECRET);
    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      b64urlDecode(sigPart),
      enc.encode(body)
    );
    if (!valid) return null;

    const payload = JSON.parse(dec.decode(b64urlDecode(body)));
    if (!payload.exp || payload.exp < Date.now() / 1000) return null;

    return payload;
  } catch {
    return null;
  }
}

// ---------- Firestore REST (replaces firebase-admin) ----------

let tokenCache = { token: null, exp: 0 };

function pemToDer(pem) {
  const b64 = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

async function getGoogleAccessToken(sa) {
  const now = Math.floor(Date.now() / 1000);
  if (tokenCache.token && tokenCache.exp - 60 > now) return tokenCache.token;

  const header = b64urlEncode(enc.encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const claims = b64urlEncode(
    enc.encode(
      JSON.stringify({
        iss: sa.client_email,
        scope: "https://www.googleapis.com/auth/datastore",
        aud: "https://oauth2.googleapis.com/token",
        iat: now,
        exp: now + 3600,
      })
    )
  );
  const unsigned = `${header}.${claims}`;

  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToDer(sa.private_key),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(unsigned))
  );
  const assertion = `${unsigned}.${b64urlEncode(sig)}`;

  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    }),
  });
  if (!res.ok) throw new Error(`Google token exchange failed: ${res.status}`);

  const data = await res.json();
  tokenCache = { token: data.access_token, exp: now + data.expires_in };
  return data.access_token;
}

async function firestoreFetch(env, path, options = {}) {
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
  const token = await getGoogleAccessToken(sa);
  const base = `https://firestore.googleapis.com/v1/projects/${sa.project_id}/databases/(default)/documents`;

  return fetch(`${base}/${path}`, {
    ...options,
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
  });
}

async function getUserDoc(env, userId) {
  const res = await firestoreFetch(env, `users/${encodeURIComponent(userId)}`, { method: "GET" });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`Firestore read failed: ${res.status}`);

  const doc = await res.json();
  return {
    phone: doc.fields?.phone?.stringValue ?? "",
    passwordHash: doc.fields?.passwordHash?.stringValue ?? "",
  };
}

// Atomic create: Firestore returns 409 if the document already exists.
async function createUserDoc(env, userId, phone, passwordHash) {
  const fields = {
    phone: { stringValue: phone },
    passwordHash: { stringValue: passwordHash },
    createdAt: { timestampValue: new Date().toISOString() },
  };
  return firestoreFetch(env, `users?documentId=${encodeURIComponent(userId)}`, {
    method: "POST",
    body: JSON.stringify({ fields }),
  });
}

// ---------- Request body parsing ----------

async function readBody(request) {
  const text = await request.text();
  if (text.length > BODY_LIMIT) return null;

  const type = request.headers.get("Content-Type") || "";
  if (type.includes("application/json")) {
    try {
      return JSON.parse(text || "{}");
    } catch {
      return {};
    }
  }
  if (type.includes("application/x-www-form-urlencoded")) {
    return Object.fromEntries(new URLSearchParams(text));
  }
  return {};
}

// ---------- Route handlers ----------

async function handleMe(request, env) {
  const session = await readSession(request, env);
  if (!session) {
    return json({ authenticated: false }, 401);
  }
  return json({ authenticated: true, userId: session.userId, phone: session.phone });
}

async function handleUserReference(request, env) {
  const session = await readSession(request, env);
  if (!session) return Response.redirect(new URL("/", request.url), 302);

  return json({
    userId: session.userId,
    firestorePath: `users/${session.userId}`,
  });
}

async function handleSignup(request, env) {
  const body = await readBody(request);
  if (body === null) return json({ error: "Request body is too large." }, 413);

  const phone = String(body.phone || "").trim();
  const password = String(body.password || "");

  if (!phone || !password) {
    return json({ error: "Phone number and password are required." }, 400);
  }
  if (phone.length > 30 || password.length > 128) {
    return json({ error: "The submitted details are invalid." }, 400);
  }
  if (password.length < 8) {
    return json({ error: "Password must contain at least 8 characters." }, 400);
  }

  const userId = getUserDocumentId(phone);
  const res = await createUserDoc(env, userId, phone, await sha256Hex(password));

  if (res.status === 409) {
    return json({ error: "An account with this phone number already exists." }, 409);
  }
  if (!res.ok) throw new Error(`Firestore create failed: ${res.status}`);

  return json({ success: true, message: "Account created successfully." }, 201);
}

async function handleLogin(request, env) {
  const body = await readBody(request);
  if (body === null) return json({ error: "Request body is too large." }, 413);

  const phone = String(body.phone || "").trim();
  const password = String(body.password || "");

  if (!phone || !password) {
    return json({ error: "Phone number and password are required." }, 400);
  }

  const userId = getUserDocumentId(phone);
  const userDoc = await getUserDoc(env, userId);

  const invalid = () =>
    json({ error: "Incorrect phone number or password." }, 401);

  if (!userDoc) return invalid();

  const submittedHash = await sha256Hex(password);
  if (!safeHexEqual(submittedHash, userDoc.passwordHash)) return invalid();

  // A brand-new session value is issued on every login, replacing any old cookie.
  const value = await createSessionValue(env, userId, userDoc.phone);

  return json(
    { success: true, message: "Login successful." },
    200,
    { "Set-Cookie": sessionCookie(value, SESSION_MAX_AGE) }
  );
}

function handleLogout() {
  return json(
    { success: true },
    200,
    { "Set-Cookie": sessionCookie("", 0) }
  );
}

// ---------- Main entry point ----------
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;
    const method = request.method;

    try {
      // API routes
      if (pathname === "/api/me" && method === "GET") return handleMe(request, env);
      if (pathname === "/api/signup" && method === "POST") return handleSignup(request, env);
      if (pathname === "/api/login" && method === "POST") return handleLogin(request, env);
      if (pathname === "/api/logout" && method === "POST") return handleLogout();
      if (pathname === "/api/user-reference" && method === "GET") return handleUserReference(request, env);

      // Dashboard: redirect to the real protected path so relative links resolve correctly
      if (pathname === "/dashboard" && method === "GET") {
        return Response.redirect(new URL("/protected/landing.html", request.url), 302);
      }

      // Everything under /protected/
      if (pathname.startsWith("/protected/") && method === "GET") {
        const rest = pathname.slice("/protected/".length); // e.g. "ai.html" or "AIMODELS/ai.css"

        if (rest.endsWith(".html")) {
          const session = await readSession(request, env);
          if (!session) return Response.redirect(new URL("/", request.url), 302);

          const page = PROTECTED_PAGES[rest];
          if (!page) return new Response("Page not found", { status: 404 });
          return html(page);
        }

        // CSS, JS, images, fonts: serve from public/protected-assets/
        if (!/\.(?:css|js|map|png|jpe?g|gif|svg|webp|woff2?|ttf|ico)$/i.test(rest)) {
          return new Response("Not found", { status: 404 });
        }
        const assetUrl = new URL(request.url);
        assetUrl.pathname = "/protected-assets/" + rest;
        return env.ASSETS.fetch(new Request(assetUrl, request));
      }

      // Direct requests to /protected-assets/ go to public/protected-assets/
      if (pathname.startsWith("/protected-assets/")) {
        if (!/\.(?:css|js|map|png|jpe?g|gif|svg|webp|woff2?|ttf|ico)$/i.test(pathname)) {
          return new Response("Not found", { status: 404 });
        }
        return env.ASSETS.fetch(request);
      }

      // Everything else: public files from public/
      return env.ASSETS.fetch(request);
    } catch (error) {
      console.error("Unhandled error:", error);
      return json({ error: "Server error." }, 500);
    }
  },
};
