const GITHUB_OWNER = "yellowmoss";
const GITHUB_REPO = "minimal-worker-log";
const GITHUB_BRANCH = "main";
const LOG_PATH = "inbox.log";
const COOKIE_NAME = "mw_session";
const SESSION_MAX_AGE = 60 * 60 * 24 * 30; // 30 days

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const session = await readSession(request, env);

    if (url.pathname === "/logout" && (request.method === "GET" || request.method === "POST")) {
      return new Response(null, {
        status: 303,
        headers: {
          Location: "/",
          "Set-Cookie": clearSessionCookie(request),
        },
      });
    }

    if (url.pathname === "/login") {
      if (request.method !== "POST") {
        return new Response("Method not allowed", { status: 405 });
      }

      const form = await request.formData();
      const role = String(form.get("role") || "").trim();
      const password = String(form.get("password") || "");

      if (role !== "user" && role !== "admin") {
        return renderPage(request, env, session, "Invalid role.", 400);
      }

      const ok = await verifyRolePassword(role, password, env);
      if (!ok) {
        return renderPage(request, env, null, "Invalid credentials.", 401, { clearCookie: true });
      }

      const exp = Math.floor(Date.now() / 1000) + SESSION_MAX_AGE;
      const cookieValue = await signSession(role, exp, env);
      const nextSession = { role, exp };

      return new Response(null, {
        status: 303,
        headers: {
          Location: "/",
          "Set-Cookie": buildSessionCookie(request, cookieValue),
        },
      });
    }

    if (url.pathname !== "/") {
      return new Response("Not found", { status: 404 });
    }

    if (request.method === "GET") {
      return renderPage(request, env, session);
    }

    if (request.method !== "POST") {
      return new Response("Method not allowed", { status: 405 });
    }

    if (!session) {
      return renderPage(request, env, null, "Please log in first.", 401);
    }

    const form = await request.formData();
    const message = String(form.get("message") || "").trim();
    if (!message) {
      return renderPage(request, env, session, "Message is required.", 400);
    }

    const ghHeaders = {
      Authorization: `Bearer ${env.GITHUB_PAT}`,
      Accept: "application/vnd.github+json",
      "User-Agent": "cf-worker-role-gate",
      "X-GitHub-Api-Version": "2022-11-28",
    };

    const apiUrl = `https://api.github.com/repos/${GITHUB_OWNER}/${GITHUB_REPO}/contents/${encodePath(LOG_PATH)}`;
    const line = `[${new Date().toISOString()}] (${session.role}) ${message}\n`;

    let lastErr = "";
    for (let attempt = 0; attempt < 2; attempt++) {
      const getRes = await fetch(`${apiUrl}?ref=${encodeURIComponent(GITHUB_BRANCH)}`, {
        headers: ghHeaders,
      });

      let current = "";
      let sha;
      if (getRes.ok) {
        const data = await getRes.json();
        sha = data.sha;
        current = decodeBase64Utf8(data.content);
      } else if (getRes.status !== 404) {
        return renderPage(
          request,
          env,
          session,
          `GitHub read error (${getRes.status}): ${await getRes.text()}`,
          500
        );
      }

      const b64 = encodeBase64Utf8(current + line);
      const putRes = await fetch(apiUrl, {
        method: "PUT",
        headers: { ...ghHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({
          message: `Append ${session.role} note`,
          content: b64,
          branch: GITHUB_BRANCH,
          ...(sha ? { sha } : {}),
        }),
      });

      if (putRes.ok) {
        return renderPage(request, env, session, "Appended & pushed.", 200);
      }

      lastErr = `GitHub write error (${putRes.status}): ${await putRes.text()}`;
      if (putRes.status !== 409 && putRes.status !== 422) {
        break;
      }
    }

    return renderPage(request, env, session, lastErr, 500);
  },
};

function encodePath(path) {
  return path.split("/").filter(Boolean).map(encodeURIComponent).join("/");
}

function decodeBase64Utf8(b64) {
  const bin = atob((b64 || "").replace(/\n/g, ""));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

function encodeBase64Utf8(text) {
  const bytes = new TextEncoder().encode(text);
  const chunkSize = 0x8000;
  let bin = "";
  for (let i = 0; i < bytes.length; i += chunkSize) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
  }
  return btoa(bin);
}

function render(html, vars) {
  return html.replace(/\{\{(\w+)\}\}/g, (_, key) =>
    Object.prototype.hasOwnProperty.call(vars, key) ? String(vars[key]) : ""
  );
}

function escapeHtml(str) {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function renderPage(request, env, session, status = "", httpStatus = 200, opts = {}) {
  const assetRes = await env.ASSETS.fetch(new Request(new URL("/index.html", request.url)));
  const template = await assetRes.text();

  const authBar = session
    ? `Logged in as <strong>${escapeHtml(session.role)}</strong> — <a href="/logout">Log out</a>`
    : "Not logged in.";

  const html = render(template, {
    STATUS: status ? escapeHtml(status) : "",
    AUTH_BAR: authBar,
    LOG_PATH: escapeHtml(LOG_PATH),
  });

  const headers = { "Content-Type": "text/html; charset=utf-8" };
  if (opts.clearCookie) {
    headers["Set-Cookie"] = clearSessionCookie(request);
  }

  return new Response(html, { status: httpStatus, headers });
}

function parseCookies(request) {
  const header = request.headers.get("Cookie") || "";
  const out = {};
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

function isHttps(request) {
  return new URL(request.url).protocol === "https:";
}

function buildSessionCookie(request, value) {
  const parts = [
    `${COOKIE_NAME}=${value}`,
    "Path=/",
    `Max-Age=${SESSION_MAX_AGE}`,
    "HttpOnly",
    "SameSite=Lax",
  ];
  if (isHttps(request)) parts.push("Secure");
  return parts.join("; ");
}

function clearSessionCookie(request) {
  const parts = [
    `${COOKIE_NAME}=`,
    "Path=/",
    "Max-Age=0",
    "HttpOnly",
    "SameSite=Lax",
  ];
  if (isHttps(request)) parts.push("Secure");
  return parts.join("; ");
}

async function getSigningKey(env) {
  const material =
    env.COOKIE_SECRET || `${env.ADMIN_PASSWORD || ""}\0${env.USER_PASSWORD || ""}`;
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(material),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

function toBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  const pad = str.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(pad + "=".repeat((4 - (pad.length % 4)) % 4));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function signSession(role, exp, env) {
  const payload = toBase64Url(new TextEncoder().encode(JSON.stringify({ role, exp })));
  const key = await getSigningKey(env);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload)));
  return `${payload}.${toBase64Url(sig)}`;
}

async function readSession(request, env) {
  const raw = parseCookies(request)[COOKIE_NAME];
  if (!raw || !raw.includes(".")) return null;
  const [payload, sigB64] = raw.split(".", 2);
  if (!payload || !sigB64) return null;

  try {
    const key = await getSigningKey(env);
    const ok = await crypto.subtle.verify(
      "HMAC",
      key,
      fromBase64Url(sigB64),
      new TextEncoder().encode(payload)
    );
    if (!ok) return null;

    const data = JSON.parse(new TextDecoder().decode(fromBase64Url(payload)));
    if (data.role !== "user" && data.role !== "admin") return null;
    if (typeof data.exp !== "number" || data.exp <= Math.floor(Date.now() / 1000)) return null;
    return { role: data.role, exp: data.exp };
  } catch {
    return null;
  }
}

async function sha256(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return new Uint8Array(buf);
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function verifyRolePassword(role, input, env) {
  if (!input) return false;
  const secret = role === "admin" ? env.ADMIN_PASSWORD : env.USER_PASSWORD;
  if (!secret) return false;
  return timingSafeEqual(await sha256(input), await sha256(secret));
}
