import assert from "node:assert/strict";
import test from "node:test";

// Set up minimal browser-like document.cookie before importing client.js.
globalThis.document = { cookie: "" };

const {
  apiRequest,
  checkDuplicateDocument,
  computeFileSha256,
  getAccessToken,
  refreshSession,
  setAccessToken,
  setSessionExpiredHandler,
} = await import("../src/api/client.js");
const { default: viteConfig } = await import("../vite.config.js");

function makeJsonResponse(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    async json() {
      return body;
    },
  };
}

test("apiRequest automatically refreshes an expired access token on 401 and retries", async () => {
  globalThis.document.cookie = "csrf_token=csrf-abc-123";
  setAccessToken("expired-jwt");
  setSessionExpiredHandler(null);

  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init });
    if (url === "/documents" && init.headers.Authorization === "Bearer expired-jwt") {
      return makeJsonResponse(401, { detail: "Invalid or expired access token." });
    }
    if (url === "/auth/refresh") {
      assert.equal(init.method, "POST");
      assert.equal(init.credentials, "include");
      assert.equal(init.headers["X-CSRF-Token"], "csrf-abc-123");
      return makeJsonResponse(200, {
        access_token: "fresh-jwt",
        token_type: "bearer",
        expires_in: 900,
      });
    }
    if (url === "/documents" && init.headers.Authorization === "Bearer fresh-jwt") {
      return makeJsonResponse(200, { items: [], total: 0 });
    }
    throw new Error(`Unexpected fetch call: ${url}`);
  };

  const result = await apiRequest("/documents");
  assert.deepEqual(result, { items: [], total: 0 });
  assert.equal(getAccessToken(), "fresh-jwt");
  assert.equal(calls.length, 3);
});

test("concurrent 401 responses trigger only one /auth/refresh request", async () => {
  globalThis.document.cookie = "csrf_token=csrf-single-flight";
  setAccessToken("stale-jwt");
  setSessionExpiredHandler(null);

  let refreshCount = 0;
  globalThis.fetch = async (url, init) => {
    if (url === "/auth/refresh") {
      refreshCount += 1;
      await new Promise((resolve) => setTimeout(resolve, 20));
      return makeJsonResponse(200, {
        access_token: "rotated-jwt",
        token_type: "bearer",
        expires_in: 900,
      });
    }
    if (init.headers.Authorization === "Bearer stale-jwt") {
      return makeJsonResponse(401, { detail: "Expired" });
    }
    if (init.headers.Authorization === "Bearer rotated-jwt") {
      return makeJsonResponse(200, { ok: true, path: url });
    }
    throw new Error(`Unexpected fetch call: ${url}`);
  };

  const [r1, r2] = await Promise.all([
    apiRequest("/documents"),
    apiRequest("/auth/me"),
  ]);
  assert.equal(refreshCount, 1);
  assert.equal(r1.path, "/documents");
  assert.equal(r2.path, "/auth/me");
  assert.equal(getAccessToken(), "rotated-jwt");
});

test("failed refresh clears in-memory access token and calls sessionExpiredHandler", async () => {
  globalThis.document.cookie = "csrf_token=csrf-expired";
  setAccessToken("old-jwt");

  let expiredCalled = false;
  setSessionExpiredHandler(() => {
    expiredCalled = true;
  });

  globalThis.fetch = async (url) => {
    if (url === "/auth/me") {
      return makeJsonResponse(401, { detail: "Expired" });
    }
    if (url === "/auth/refresh") {
      return makeJsonResponse(401, { detail: "Refresh token revoked" });
    }
    throw new Error(`Unexpected fetch call: ${url}`);
  };

  await assert.rejects(() => apiRequest("/auth/me"), /Expired/);
  assert.equal(expiredCalled, true);
  assert.equal(getAccessToken(), null);
});

test("refreshSession skips network call and returns false when csrf_token cookie is absent", async () => {
  globalThis.document.cookie = "";
  setAccessToken("some-jwt");

  let called = false;
  globalThis.fetch = async () => {
    called = true;
    return makeJsonResponse(200, {});
  };

  const ok = await refreshSession();
  assert.equal(ok, false);
  assert.equal(called, false);
  assert.equal(getAccessToken(), null);
});

test("logout request sends X-CSRF-Token from cookie and credentials include", async () => {
  globalThis.document.cookie = "csrf_token=logout-csrf-999";
  setAccessToken("active-jwt");

  let captured = null;
  globalThis.fetch = async (url, init) => {
    captured = { url, init };
    return makeJsonResponse(200, { message: "Successfully logged out." });
  };

  const res = await apiRequest("/auth/logout", {
    method: "POST",
    csrf: true,
    skipAuth: true,
  });

  assert.equal(res.message, "Successfully logged out.");
  assert.equal(captured.url, "/auth/logout");
  assert.equal(captured.init.method, "POST");
  assert.equal(captured.init.credentials, "include");
  assert.equal(captured.init.headers["X-CSRF-Token"], "logout-csrf-999");
  assert.equal(captured.init.headers.Authorization, undefined);
});

test("audit-logs query retries cleanly after automatic 401 token refresh", async () => {
  globalThis.document.cookie = "csrf_token=csrf-audit-1";
  setAccessToken("expired-audit-jwt");
  setSessionExpiredHandler(null);

  globalThis.fetch = async (url, init) => {
    if (
      url === "/audit-logs?page=1&action=refresh_token_reuse_detected" &&
      init.headers.Authorization === "Bearer expired-audit-jwt"
    ) {
      return makeJsonResponse(401, { detail: "Expired" });
    }
    if (url === "/auth/refresh") {
      return makeJsonResponse(200, {
        access_token: "fresh-audit-jwt",
        token_type: "bearer",
        expires_in: 900,
      });
    }
    if (
      url === "/audit-logs?page=1&action=refresh_token_reuse_detected" &&
      init.headers.Authorization === "Bearer fresh-audit-jwt"
    ) {
      return makeJsonResponse(200, { items: [], total: 0, page: 1, total_pages: 1 });
    }
    throw new Error(`Unexpected fetch call: ${url}`);
  };

  const res = await apiRequest(
    "/audit-logs?page=1&action=refresh_token_reuse_detected"
  );
  assert.equal(res.total, 0);
  assert.equal(getAccessToken(), "fresh-audit-jwt");
});

test("Vite proxy forwards /audit-logs and core backend paths to 127.0.0.1:8000", () => {
  const proxy = viteConfig.server?.proxy || {};
  for (const prefix of ["/auth", "/documents", "/audit-logs", "/health"]) {
    assert.equal(proxy[prefix]?.target, "http://127.0.0.1:8000");
    assert.equal(proxy[prefix]?.changeOrigin, true);
  }
});

test("ActivityHistory audit-logs request targets /audit-logs?page=1&page_size=12 with Bearer auth", async () => {
  setAccessToken("valid-jwt");
  let captured = null;
  globalThis.fetch = async (url, init) => {
    captured = { url, init };
    return makeJsonResponse(200, {
      items: [],
      total: 0,
      page: 1,
      page_size: 12,
      total_pages: 1,
    });
  };

  const res = await apiRequest("/audit-logs?page=1&page_size=12");
  assert.equal(res.page, 1);
  assert.equal(res.page_size, 12);
  assert.equal(captured.url, "/audit-logs?page=1&page_size=12");
  assert.equal(captured.init.credentials, "include");
  assert.equal(captured.init.cache, "no-store");
  assert.equal(captured.init.headers.Authorization, "Bearer valid-jwt");
});

test("checkDuplicateDocument computes SHA-256 and calls /documents/duplicate-check", async () => {
  setAccessToken("valid-jwt");
  const bytes = new TextEncoder().encode("duplicate-check-payload");
  const fakeFile = {
    size: bytes.byteLength,
    async arrayBuffer() {
      return bytes.buffer;
    },
  };

  const expectedHash = await computeFileSha256(fakeFile);
  assert.equal(expectedHash.length, 64);

  let captured = null;
  globalThis.fetch = async (url, init) => {
    captured = { url, init };
    return makeJsonResponse(200, {
      is_duplicate: true,
      duplicates: [
        {
          id: "doc-1",
          original_filename: "existing.txt",
          content_type: "text/plain",
          file_size: bytes.byteLength,
          created_at: "2026-12-11T00:00:00Z",
        },
      ],
    });
  };

  const res = await checkDuplicateDocument(fakeFile);
  assert.equal(res.is_duplicate, true);
  assert.equal(captured.url, "/documents/duplicate-check");
  assert.equal(captured.init.method, "POST");
  assert.equal(captured.init.headers.Authorization, "Bearer valid-jwt");
  assert.deepEqual(JSON.parse(captured.init.body), {
    file_hash: expectedHash,
    file_size: bytes.byteLength,
  });
});
