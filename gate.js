(function () {
  "use strict";

  const SESSION_KEY = "fm_vault_k";
  const form = document.getElementById("gateForm");
  const input = document.getElementById("gatePass");
  const btn = document.getElementById("gateBtn");
  const errEl = document.getElementById("gateErr");
  const gateWrap = document.getElementById("gateWrap");
  const appRoot = document.getElementById("appRoot");

  let cachedVaultBuf = null;

  async function fetchVault() {
    if (cachedVaultBuf) return cachedVaultBuf;
    const resp = await fetch("./vault.enc?v=4", { cache: "no-store" });
    if (!resp.ok) throw new Error("Could not load encrypted vault (HTTP " + resp.status + ")");
    cachedVaultBuf = await resp.arrayBuffer();
    return cachedVaultBuf;
  }

  async function gunzipBytes(u8) {
    if (typeof DecompressionStream === "undefined") {
      throw new Error("Your browser does not support DecompressionStream (please use a recent Chrome, Safari, Firefox or Edge).");
    }
    const ds = new DecompressionStream("gzip");
    const stream = new Blob([u8]).stream().pipeThrough(ds);
    return await new Response(stream).text();
  }

  async function decryptVault(password) {
    const ab = await fetchVault();
    const bytes = new Uint8Array(ab);
    const magic = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]);
    if (magic !== "FMV1") throw new Error("Corrupted vault header");
    const dv = new DataView(ab);
    const iterations = dv.getUint32(4, false);
    const salt = bytes.slice(8, 24);
    const iv = bytes.slice(24, 36);
    const ciphertext = bytes.slice(36);

    const enc = new TextEncoder();
    const baseKey = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
    const aesKey = await crypto.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
    const plainGz = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, ciphertext);
    const jsonText = await gunzipBytes(new Uint8Array(plainGz));
    return JSON.parse(jsonText);
  }

  function mountApp(payload) {
    window.FM_DATA = payload.data;
    window.__FM_MCP_HTML__ = payload.mcp_html;
    gateWrap.style.display = "none";
    appRoot.innerHTML = payload.app_html;
    appRoot.style.display = "block";
    // Execute decrypted dashboard script cleanly
    const run = new Function(payload.app_js);
    run();
  }

  async function attemptUnlock(password, silent) {
    errEl.textContent = "";
    btn.disabled = true;
    btn.textContent = "Decrypting vault…";
    try {
      const payload = await decryptVault(password);
      try { sessionStorage.setItem(SESSION_KEY, password); } catch {}
      mountApp(payload);
    } catch (e) {
      try { sessionStorage.removeItem(SESSION_KEY); } catch {}
      btn.disabled = false;
      btn.textContent = "Unlock Observatory →";
      if (!silent) {
        errEl.textContent = (e && e.name === "OperationError")
          ? "Invalid password. Please try again."
          : ("Unlock failed: " + (e && e.message ? e.message : "check password"));
        input.focus();
        input.select();
      }
    }
  }

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const pw = input.value.trim();
    if (!pw) { errEl.textContent = "Please enter the access password."; return; }
    attemptUnlock(pw, false);
  });

  // Auto-unlock within the same tab session if already unlocked
  let saved = null;
  try { saved = sessionStorage.getItem(SESSION_KEY); } catch {}
  if (saved) {
    attemptUnlock(saved, true);
  } else {
    // Warm up vault download in background so unlock feels instant
    fetchVault().catch(() => {});
    input.focus();
  }
})();
