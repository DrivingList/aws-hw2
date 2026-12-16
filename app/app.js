(() => {
  "use strict";

  const cfg = window.APP_CONFIG;
  const S3_BASE = `https://${cfg.bucket}.s3.${cfg.region}.amazonaws.com`;
  const TOKEN_KEY = "s3drive_id_token";

  const $ = (id) => document.getElementById(id);

  // =====================================================================
  // Authentication: Cognito Hosted UI, Authorization Code flow + PKCE
  // =====================================================================

  function base64UrlEncode(bytes) {
    let str = "";
    bytes.forEach((b) => (str += String.fromCharCode(b)));
    return btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function randomString(numBytes) {
    const bytes = new Uint8Array(numBytes);
    crypto.getRandomValues(bytes);
    return base64UrlEncode(bytes);
  }

  async function sha256(text) {
    const data = new TextEncoder().encode(text);
    return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  }

  // Reads the claims (email, sub, exp) from the JWT payload.
  // NOTE: the signature is not verified here - the browser just trusts the token.
  function decodeJwt(token) {
    const b64 = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    return JSON.parse(new TextDecoder().decode(bytes));
  }

  // Login button -> redirect to the Cognito Hosted UI.
  async function login() {
    const verifier = randomString(64);
    const state = randomString(16);
    sessionStorage.setItem("pkce_verifier", verifier);
    sessionStorage.setItem("oauth_state", state);

    const challenge = base64UrlEncode(await sha256(verifier));
    const params = new URLSearchParams({
      response_type: "code",
      client_id: cfg.clientId,
      redirect_uri: cfg.redirectUri,
      scope: "openid email",
      state,
      code_challenge: challenge,
      code_challenge_method: "S256",
    });
    window.location.assign(`${cfg.cognitoDomain}/oauth2/authorize?${params}`);
  }

  // After login Cognito redirects back with ?code=...  -> exchange it for tokens.
  async function handleRedirect() {
    const params = new URLSearchParams(window.location.search);
    const code = params.get("code");
    const error = params.get("error");
    if (!code && !error) return;

    // Remove ?code=... from the address bar
    window.history.replaceState({}, document.title, window.location.pathname);

    if (error) {
      throw new Error(`Login failed: ${params.get("error_description") || error}`);
    }

    const expectedState = sessionStorage.getItem("oauth_state");
    const verifier = sessionStorage.getItem("pkce_verifier");
    sessionStorage.removeItem("oauth_state");
    sessionStorage.removeItem("pkce_verifier");
    if (!verifier || params.get("state") !== expectedState) {
      throw new Error("Login failed: invalid state. Please try again.");
    }

    const res = await fetch(`${cfg.cognitoDomain}/oauth2/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: cfg.clientId,
        code,
        redirect_uri: cfg.redirectUri,
        code_verifier: verifier,
      }),
    });
    if (!res.ok) {
      throw new Error(`Login failed (token endpoint returned HTTP ${res.status}).`);
    }
    const tokens = await res.json();
    localStorage.setItem(TOKEN_KEY, tokens.id_token);
  }

  // Returns {email, sub} of the logged-in user, or null.
  function currentUser() {
    const token = localStorage.getItem(TOKEN_KEY);
    if (!token) return null;
    try {
      const claims = decodeJwt(token);
      if (claims.exp * 1000 <= Date.now()) {
        localStorage.removeItem(TOKEN_KEY);
        return null;
      }
      return { email: claims.email, sub: claims.sub };
    } catch {
      localStorage.removeItem(TOKEN_KEY);
      return null;
    }
  }

  // Logout: clear the local token and end the Cognito session.
  function logout() {
    localStorage.removeItem(TOKEN_KEY);
    const params = new URLSearchParams({
      client_id: cfg.clientId,
      logout_uri: cfg.redirectUri,
    });
    window.location.assign(`${cfg.cognitoDomain}/logout?${params}`);
  }

  // =====================================================================
  // S3 access: plain (unsigned) REST calls straight from the browser.
  // Allowed only because the bucket policy grants these actions publicly.
  // =====================================================================

  function objectUrl(key) {
    return `${S3_BASE}/${key.split("/").map(encodeURIComponent).join("/")}`;
  }

  // ListObjectsV2 with delimiter "/" -> direct sub-folders + files of a prefix.
  async function listFolder(prefix) {
    const folders = [];
    const files = [];
    let continuationToken = null;

    do {
      const params = new URLSearchParams({ "list-type": "2", prefix, delimiter: "/" });
      if (continuationToken) params.set("continuation-token", continuationToken);

      const res = await fetch(`${S3_BASE}/?${params}`, { cache: "no-store" });
      if (!res.ok) throw new Error(`Listing failed (HTTP ${res.status}).`);
      const xml = new DOMParser().parseFromString(await res.text(), "application/xml");

      for (const cp of xml.getElementsByTagName("CommonPrefixes")) {
        folders.push(cp.getElementsByTagName("Prefix")[0].textContent);
      }
      for (const c of xml.getElementsByTagName("Contents")) {
        const key = c.getElementsByTagName("Key")[0].textContent;
        if (key === prefix) continue; // the folder's own marker object
        files.push({ key, size: Number(c.getElementsByTagName("Size")[0].textContent) });
      }

      const truncated = xml.getElementsByTagName("IsTruncated")[0]?.textContent === "true";
      continuationToken = truncated
        ? xml.getElementsByTagName("NextContinuationToken")[0].textContent
        : null;
    } while (continuationToken);

    return { folders, files };
  }

  async function putObject(key, body, contentType) {
    const res = await fetch(objectUrl(key), {
      method: "PUT",
      headers: contentType ? { "Content-Type": contentType } : {},
      body,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
  }

  async function deleteObject(key) {
    const res = await fetch(objectUrl(key), { method: "DELETE" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
  }

  // All keys under a prefix, including everything in nested sub-folders (no delimiter).
  async function listAllKeys(prefix) {
    const keys = [];
    let continuationToken = null;
    do {
      const params = new URLSearchParams({ "list-type": "2", prefix });
      if (continuationToken) params.set("continuation-token", continuationToken);
      const res = await fetch(`${S3_BASE}/?${params}`, { cache: "no-store" });
      if (!res.ok) throw new Error(`Listing failed (HTTP ${res.status}).`);
      const xml = new DOMParser().parseFromString(await res.text(), "application/xml");
      for (const c of xml.getElementsByTagName("Contents")) {
        keys.push(c.getElementsByTagName("Key")[0].textContent);
      }
      const truncated = xml.getElementsByTagName("IsTruncated")[0]?.textContent === "true";
      continuationToken = truncated
        ? xml.getElementsByTagName("NextContinuationToken")[0].textContent
        : null;
    } while (continuationToken);
    return keys;
  }

  async function downloadObject(key) {
    const res = await fetch(objectUrl(key), { cache: "no-store" });
    if (!res.ok) throw new Error(`Download failed (HTTP ${res.status}).`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = key.split("/").pop();
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // =====================================================================
  // UI
  // =====================================================================

  let rootPrefix = "";    // users/<cognito-sub>/
  let currentPrefix = ""; // users/<cognito-sub>/some/folder/

  function showStatus(message, isError = false) {
    const el = $("status");
    el.textContent = message;
    el.className = isError ? "err" : "ok";
  }

  function formatSize(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    const units = ["KB", "MB", "GB", "TB"];
    let value = bytes / 1024;
    let i = 0;
    while (value >= 1024 && i < units.length - 1) {
      value /= 1024;
      i++;
    }
    return `${value.toFixed(1)} ${units[i]}`;
  }

  function makeRow(nameCell, sizeText, actionCell) {
    const tr = document.createElement("tr");
    const tdName = document.createElement("td");
    tdName.appendChild(nameCell);
    const tdSize = document.createElement("td");
    tdSize.className = "size";
    tdSize.textContent = sizeText;
    const tdAct = document.createElement("td");
    tdAct.className = "actions";
    if (actionCell) tdAct.appendChild(actionCell);
    tr.append(tdName, tdSize, tdAct);
    return tr;
  }

  async function refresh() {
    $("current-path").textContent = "/" + currentPrefix.slice(rootPrefix.length);
    $("up-btn").disabled = currentPrefix === rootPrefix;

    const tbody = $("file-list");
    tbody.innerHTML = '<tr><td colspan="3">Loading...</td></tr>';

    try {
      const { folders, files } = await listFolder(currentPrefix);
      tbody.innerHTML = "";

      if (folders.length === 0 && files.length === 0) {
        tbody.innerHTML = '<tr><td colspan="3">This folder is empty.</td></tr>';
        return;
      }

      for (const folderPrefix of folders) {
        const name = folderPrefix.slice(currentPrefix.length, -1);
        const btn = document.createElement("button");
        btn.className = "link";
        btn.textContent = "\u{1F4C1} " + name;
        btn.onclick = () => {
          currentPrefix = folderPrefix;
          refresh();
        };
        const del = makeDeleteButton(() => deleteFolder(folderPrefix, name));
        tbody.appendChild(makeRow(btn, "-", del));
      }

      for (const file of files) {
        const name = file.key.slice(currentPrefix.length);
        const span = document.createElement("span");
        span.textContent = "\u{1F4C4} " + name;
        const dl = document.createElement("button");
        dl.textContent = "Download";
        dl.onclick = async () => {
          try {
            await downloadObject(file.key);
          } catch (e) {
            showStatus(e.message, true);
          }
        };
        const del = makeDeleteButton(() => deleteFile(file.key, name));
        const actions = document.createElement("span");
        actions.className = "action-group";
        actions.append(dl, del);
        tbody.appendChild(makeRow(span, formatSize(file.size), actions));
      }
    } catch (e) {
      tbody.innerHTML = "";
      showStatus(e.message, true);
    }
  }

  function makeDeleteButton(onClick) {
    const btn = document.createElement("button");
    btn.className = "danger";
    btn.textContent = "Delete";
    btn.onclick = onClick;
    return btn;
  }

  async function deleteFile(key, name) {
    if (!confirm(`Delete "${name}"?`)) return;
    try {
      await deleteObject(key);
      showStatus(`Deleted "${name}".`);
    } catch (e) {
      showStatus(`Could not delete "${name}": ${e.message}`, true);
    }
    refresh();
  }

  // S3 has no real folders, so deleting a folder = deleting every object under its prefix.
  async function deleteFolder(folderPrefix, name) {
    if (!confirm(`Delete folder "${name}" and everything inside it?`)) return;
    try {
      const keys = await listAllKeys(folderPrefix);
      // A folder that exists only as a prefix may have no marker object of its own.
      if (!keys.includes(folderPrefix)) keys.push(folderPrefix);
      showStatus(`Deleting ${keys.length} object(s)...`);
      let failed = 0;
      for (const key of keys) {
        try {
          await deleteObject(key);
        } catch {
          failed++;
        }
      }
      if (failed) {
        showStatus(`Folder "${name}": ${failed} of ${keys.length} object(s) could not be deleted.`, true);
      } else {
        showStatus(`Deleted folder "${name}".`);
      }
    } catch (e) {
      showStatus(`Could not delete folder "${name}": ${e.message}`, true);
    }
    refresh();
  }

  function goUp() {
    if (currentPrefix === rootPrefix) return;
    const withoutSlash = currentPrefix.slice(0, -1);
    currentPrefix = withoutSlash.slice(0, withoutSlash.lastIndexOf("/") + 1);
    refresh();
  }

  async function uploadFiles() {
    const input = $("file-input");
    const files = [...input.files];
    if (files.length === 0) {
      showStatus("Choose a file to upload first.", true);
      return;
    }

    showStatus(`Uploading ${files.length} file(s)...`);
    let ok = 0;
    const failed = [];
    for (const f of files) {
      try {
        await putObject(currentPrefix + f.name, f, f.type || "application/octet-stream");
        ok++;
      } catch (e) {
        failed.push(`${f.name} (${e.message})`);
      }
    }
    input.value = "";

    if (failed.length) {
      showStatus(`Uploaded ${ok} file(s). Failed: ${failed.join(", ")}`, true);
    } else {
      showStatus(`Uploaded ${ok} file(s) successfully.`);
    }
    refresh();
  }

  async function createFolder() {
    const input = $("folder-name");
    const name = input.value.trim();
    if (!name || name.includes("/") || name === "." || name === "..") {
      showStatus("Enter a valid folder name (no '/').", true);
      return;
    }
    try {
      // S3 has no real folders: an empty object whose key ends with "/" acts as one.
      await putObject(currentPrefix + name + "/", "", null);
      input.value = "";
      showStatus(`Folder "${name}" created.`);
      refresh();
    } catch (e) {
      showStatus(`Could not create folder: ${e.message}`, true);
    }
  }

  async function init() {
    $("login-btn").onclick = login;
    $("logout-btn").onclick = logout;
    $("refresh-btn").onclick = refresh;
    $("up-btn").onclick = goUp;
    $("upload-btn").onclick = uploadFiles;
    $("mkdir-btn").onclick = createFolder;
    $("folder-name").addEventListener("keydown", (e) => {
      if (e.key === "Enter") createFolder();
    });

    if (cfg.bucket.startsWith("YOUR-") || cfg.clientId.startsWith("YOUR-")) {
      showStatus("config.js is not filled in yet.", true);
    }

    try {
      await handleRedirect();
    } catch (e) {
      showStatus(e.message, true);
    }

    const user = currentUser();
    if (!user) {
      $("login-btn").hidden = false;
      $("logout-btn").hidden = true;
      $("logged-out").hidden = false;
      $("drive").hidden = true;
      return;
    }

    $("user-email").textContent = user.email;
    $("login-btn").hidden = true;
    $("logout-btn").hidden = false;
    $("logged-out").hidden = true;
    $("drive").hidden = false;

    // Each user's personal area in the bucket is keyed by their Cognito user ID (sub).
    rootPrefix = `users/${user.sub}/`;
    currentPrefix = rootPrefix;
    refresh();
  }

  init();
})();
