/**
 * TrustVault API client with memory-only JWT storage, HttpOnly refresh cookie
 * rotation, double-submit CSRF headers, and single-flight 401 retry.
 */

const API_BASE = (import.meta.env?.VITE_API_BASE_URL || "").replace(/\/$/, "");

let accessToken = null;
let refreshPromise = null;
let sessionExpiredHandler = null;

export function setAccessToken(token) {
  accessToken = token || null;
}

export function getAccessToken() {
  return accessToken;
}

export function setSessionExpiredHandler(handler) {
  sessionExpiredHandler = handler;
}

export function getCookie(name) {
  const prefix = `${encodeURIComponent(name)}=`;
  const parts = document.cookie ? document.cookie.split("; ") : [];
  for (const part of parts) {
    if (part.startsWith(prefix)) {
      return decodeURIComponent(part.slice(prefix.length));
    }
  }
  return null;
}

export function hasCsrfCookie() {
  return Boolean(getCookie("csrf_token"));
}

async function parseErrorDetail(response) {
  try {
    const data = await response.json();
    if (typeof data?.detail === "string") {
      return data.detail;
    }
    if (Array.isArray(data?.detail)) {
      return data.detail
        .map((err) => err?.msg || "Validation error")
        .join("; ");
    }
    return `Request failed with status ${response.status}`;
  } catch {
    return `Request failed with status ${response.status}`;
  }
}

export async function refreshSession() {
  if (refreshPromise) {
    return refreshPromise;
  }

  refreshPromise = (async () => {
    const csrfToken = getCookie("csrf_token");
    if (!csrfToken) {
      setAccessToken(null);
      return false;
    }

    try {
      const response = await fetch(`${API_BASE}/auth/refresh`, {
        method: "POST",
        credentials: "include",
        headers: {
          "X-CSRF-Token": csrfToken,
        },
      });

      if (!response.ok) {
        setAccessToken(null);
        return false;
      }

      const data = await response.json();
      setAccessToken(data.access_token);
      return true;
    } catch {
      setAccessToken(null);
      return false;
    }
  })();

  try {
    return await refreshPromise;
  } finally {
    refreshPromise = null;
  }
}

export async function apiRequest(path, options = {}) {
  const {
    method = "GET",
    body,
    headers = {},
    skipAuth = false,
    csrf = false,
    _retried = false,
  } = options;

  const finalHeaders = { ...headers };
  if (body !== undefined && !(body instanceof FormData) && !finalHeaders["Content-Type"]) {
    finalHeaders["Content-Type"] = "application/json";
  }

  if (!skipAuth && accessToken) {
    finalHeaders.Authorization = `Bearer ${accessToken}`;
  }

  if (csrf) {
    const csrfToken = getCookie("csrf_token");
    if (csrfToken) {
      finalHeaders["X-CSRF-Token"] = csrfToken;
    }
  }

  const response = await fetch(`${API_BASE}${path}`, {
    method,
    credentials: "include",
    cache: "no-store",
    headers: finalHeaders,
    body:
      body !== undefined && !(body instanceof FormData) && typeof body !== "string"
        ? JSON.stringify(body)
        : body,
  });

  if (response.status === 401 && !skipAuth && !_retried) {
    const refreshed = await refreshSession();
    if (refreshed) {
      return apiRequest(path, { ...options, _retried: true });
    }
    if (sessionExpiredHandler) {
      sessionExpiredHandler();
    }
  }

  if (!response.ok) {
    const message = await parseErrorDetail(response);
    const error = new Error(message);
    error.status = response.status;
    throw error;
  }

  if (response.status === 204) {
    return null;
  }

  return response.json();
}

export async function uploadWithProgress(
  path,
  file,
  onProgress,
  method = "POST",
  _retried = false
) {
  const sendXhr = () =>
    new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open(method, `${API_BASE}${path}`);
      xhr.withCredentials = true;

      if (accessToken) {
        xhr.setRequestHeader("Authorization", `Bearer ${accessToken}`);
      }

      xhr.upload.onprogress = (event) => {
        if (event.lengthComputable && typeof onProgress === "function") {
          onProgress(Math.round((event.loaded / event.total) * 100));
        }
      };

      xhr.onload = () => {
        resolve({ status: xhr.status, responseText: xhr.responseText });
      };

      xhr.onerror = () => {
        reject(new Error("Network error occurred while uploading the file."));
      };

      const formData = new FormData();
      formData.append("file", file);
      xhr.send(formData);
    });

  const result = await sendXhr();

  if (result.status === 401 && !_retried) {
    const refreshed = await refreshSession();
    if (refreshed) {
      return uploadWithProgress(path, file, onProgress, method, true);
    }
    if (sessionExpiredHandler) {
      sessionExpiredHandler();
    }
  }

  let parsed = null;
  try {
    parsed = result.responseText ? JSON.parse(result.responseText) : null;
  } catch {
    parsed = null;
  }

  if (result.status < 200 || result.status >= 300) {
    const detail =
      typeof parsed?.detail === "string"
        ? parsed.detail
        : `Upload failed with status ${result.status}`;
    const error = new Error(detail);
    error.status = result.status;
    throw error;
  }

  return parsed;
}

export async function downloadDocumentBlob(documentId, fallbackFilename, _retried = false) {
  const headers = {};
  if (accessToken) {
    headers.Authorization = `Bearer ${accessToken}`;
  }

  const response = await fetch(`${API_BASE}/documents/${documentId}/download`, {
    method: "GET",
    credentials: "include",
    cache: "no-store",
    headers,
  });

  if (response.status === 401 && !_retried) {
    const refreshed = await refreshSession();
    if (refreshed) {
      return downloadDocumentBlob(documentId, fallbackFilename, true);
    }
    if (sessionExpiredHandler) {
      sessionExpiredHandler();
    }
  }

  if (!response.ok) {
    const message = await parseErrorDetail(response);
    throw new Error(message);
  }

  const blob = await response.blob();
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = fallbackFilename || "document";
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(objectUrl);
}

export async function computeFileSha256(file) {
  if (!file || !globalThis.crypto?.subtle || typeof file.arrayBuffer !== "function") {
    return null;
  }
  const buffer = await file.arrayBuffer();
  const digest = await globalThis.crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

export async function checkDuplicateDocument(file) {
  if (!file || !file.size) {
    return null;
  }
  const fileHash = await computeFileSha256(file);
  if (!fileHash) {
    return null;
  }
  return apiRequest("/documents/duplicate-check", {
    method: "POST",
    body: {
      file_hash: fileHash,
      file_size: file.size,
    },
  });
}
