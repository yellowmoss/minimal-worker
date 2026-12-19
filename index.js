const DEFAULT_OWNER = "yellowmoss";
const DEFAULT_REPO = "minimal-worker-log";
const DEFAULT_BRANCH = "main";
const DEFAULT_LOG_PATH = "inbox.log";

export default {
  async fetch(request, env) {
    if (request.method === "GET") {
      return renderPage(request, env);
    }

    if (request.method !== "POST") {
      return new Response("Method not allowed", { status: 405 });
    }

    const form = await request.formData();
    const password = String(form.get("password") || "");
    const message = String(form.get("message") || "").trim();
    const logPath = env.LOG_PATH || DEFAULT_LOG_PATH;

    if (!message) {
      return renderPage(request, env, "Message is required.", 400);
    }

    // 1. Derive role strictly from runtime secrets (never trust client input)
    const role = await resolveRole(password, env);
    if (!role) {
      return renderPage(request, env, "Invalid credentials.", 401);
    }

    const owner = env.GITHUB_OWNER || DEFAULT_OWNER;
    const repo = env.GITHUB_REPO || DEFAULT_REPO;
    const branch = env.GITHUB_BRANCH || DEFAULT_BRANCH;

    const ghHeaders = {
      Authorization: `Bearer ${env.GITHUB_PAT}`,
      Accept: "application/vnd.github+json",
      "User-Agent": "cf-worker-role-gate",
      "X-GitHub-Api-Version": "2022-11-28",
    };

    // 2. Append to the private repo's log file (retry once on SHA conflict)
    const url = `https://api.github.com/repos/${owner}/${repo}/contents/${encodePath(logPath)}`;
    const line = `[${new Date().toISOString()}] (${role}) ${message}\n`;

    let lastErr = "";
    for (let attempt = 0; attempt < 2; attempt++) {
      const getRes = await fetch(`${url}?ref=${encodeURIComponent(branch)}`, {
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
          `GitHub read error (${getRes.status}): ${await getRes.text()}`,
          500
        );
      }

      const b64 = encodeBase64Utf8(current + line);
      const putRes = await fetch(url, {
        method: "PUT",
        headers: { ...ghHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({
          message: `Append ${role} note`,
          content: b64,
          branch,
          ...(sha ? { sha } : {}),
        }),
      });

      if (putRes.ok) {
        return renderPage(request, env, "Appended & pushed.", 200);
      }

      lastErr = `GitHub write error (${putRes.status}): ${await putRes.text()}`;
      if (putRes.status !== 409 && putRes.status !== 422) {
        break;
      }
    }

    return renderPage(request, env, lastErr, 500);
  },
};

function encodePath(path) {
  return path
    .split("/")
    .filter(Boolean)
    .map(encodeURIComponent)
    .join("/");
}

function decodeBase64Utf8(b64) {
  const clean = (b64 || "").replace(/\n/g, "");
  const bin = atob(clean);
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

async function renderPage(request, env, status = "", httpStatus = 200) {
  const assetUrl = new URL("/index.html", request.url);
  const assetRes = await env.ASSETS.fetch(new Request(assetUrl));
  const template = await assetRes.text();

  const html = render(template, {
    STATUS: status ? escapeHtml(status) : "",
    LOG_PATH: escapeHtml(env.LOG_PATH || DEFAULT_LOG_PATH),
  });

  return new Response(html, {
    status: httpStatus,
    headers: { "Content-Type": "text/html; charset=utf-8" },
  });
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

async function resolveRole(input, env) {
  if (!input) return null;
  const inputHash = await sha256(input);
  if (env.ADMIN_PASSWORD && timingSafeEqual(inputHash, await sha256(env.ADMIN_PASSWORD))) {
    return "admin";
  }
  if (env.USER_PASSWORD && timingSafeEqual(inputHash, await sha256(env.USER_PASSWORD))) {
    return "user";
  }
  return null;
}
