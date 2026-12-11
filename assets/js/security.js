async function sha256Hex(buffer) {
  const hashBuffer = await crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, "0")).join("");
}

function generateNonce(length = 16) {
  const arr = new Uint8Array(length);
  crypto.getRandomValues(arr);
  return Array.from(arr).map(b => b.toString(16).padStart(2, "0")).join("");
}

async function secureFetch(url, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const token = localStorage.getItem("master_token") || "";
  const headers = Object.assign({}, options.headers || {});
  if (token) headers["Authorization"] = `Bearer ${token}`;

  let rawBody = "";
  if (options.body !== undefined) {
    rawBody = typeof options.body === "string" ? options.body : JSON.stringify(options.body);
    headers["Content-Type"] = "application/json";
  }

  if (method !== "GET" && method !== "HEAD") {
    const ts = Math.floor(Date.now() / 1000).toString();
    const nonce = generateNonce(12);
    const enc = new TextEncoder();
    const prefix = enc.encode(`${ts}.${nonce}.`);
    const bodyBytes = enc.encode(rawBody);
    const combined = new Uint8Array(prefix.length + bodyBytes.length);
    combined.set(prefix);
    combined.set(bodyBytes, prefix.length);
    const sig = await sha256Hex(combined);

    headers["X-Timestamp"] = ts;
    headers["X-Nonce"] = nonce;
    headers["X-Signature"] = sig;
  }

  const res = await fetch(url, {
    method,
    headers,
    body: method === "GET" || method === "HEAD" ? undefined : rawBody
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `HTTP_${res.status}`);
  }
  return data;
}

function showToast(msg) {
  const el = document.getElementById("toast");
  if (!el) return;
  el.innerHTML = `${SVG_ICONS.shield} <span>${msg}</span>`;
  el.style.display = "flex";
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => { el.style.display = "none"; }, 3500);
}
