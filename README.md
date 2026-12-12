# TrustVault

TrustVault is a security-first document storage and sharing platform built with FastAPI, PostgreSQL, SQLAlchemy 2.0, Alembic, and a React + Vite + Tailwind CSS frontend.

---

## Overview & Architecture

TrustVault separates security enforcement, persistence, and presentation into modular layers:

- **Backend (`backend/app/`):**
  - `security/` — Argon2id password hashing + 12-char strong-password enforcement, 15-minute `HS256` JWT access tokens (`tv` token versioning), opaque refresh-token SHA-256 hashing, double-submit CSRF verification, trusted-proxy client IP extraction, and optional Redis shared rate limiting.
  - `models/` — SQLAlchemy 2.0 ORM models (`User`, `Document`, `DocumentPermission`, `RefreshToken`, `PasswordResetToken`, `AuditLog`).
  - `services/` — Business logic and authorization guards (`auth_service`, `document_service`, `storage_service`, `audit_service`).
  - `routes/` — Version-clean REST API routers (`/health`, `/auth/*`, `/documents/*`, `/audit-logs`).
- **Private Storage (`PRIVATE_STORAGE_DIR`):**
  - Uploaded files are stored outside `frontend/` with server-generated UUID filenames; filesystem paths are never exposed in API responses.
- **Frontend (`frontend/src/`):**
  - React 19 SPA with memory-only JWT access tokens, `HttpOnly` refresh cookies (`credentials: "include"`), automatic single-flight token renewal on `401`, double-submit `X-CSRF-Token` headers, and `cache: "no-store"` API reads.

---

## Technology Stack

- **Backend:** Python 3.12, FastAPI, SQLAlchemy 2.0, PostgreSQL (`pg8000`), Alembic, Argon2id (`argon2-cffi`), PyJWT, Pydantic Settings, Pytest
- **Frontend:** React 19, React Router 7, Vite 6, Tailwind CSS v4, Lucide Icons, Node Test Runner (`node --test`)

---

## Main Features

- **User Authentication, Password Policy & Session Security:** Registration with strict strong-password enforcement (12+ chars, upper/lower/digit/special, common/personal-info checks), Argon2id hashing, case-insensitive duplicate prevention, email/password login, forgot-password & single-use 15-minute SHA-256 email reset flow with rate limiting and session revocation, 15-minute `HS256` JWT access tokens kept in memory, rotating `HttpOnly`/`Secure`/`SameSite=Lax` refresh cookies, reuse/replay detection revoking all active sessions, CSRF protection on `/auth/refresh` and `/auth/logout`, and server-side logout revocation.
- **Secure Document Management:** Streaming uploads with extension allowlist, MIME check, magic-byte/UTF-8 signature validation, 10 MB size limit, path-traversal prevention, paginated listing with search & MIME filtering, and attachment downloads (`X-Content-Type-Options: nosniff`).
- **Owner-Scoped Duplicate Detection:** SHA-256 content hashing (paired with byte-size pre-filtering) scoped strictly to the current owner, warning users before duplicating identical content with explicit **Cancel upload** or **Upload another copy** choices.
- **Document Sharing & Permissions:** Owner-only sharing by email or username with `view` or `edit` permissions, live permission upgrades/downgrades, instant revocation, and automatic UI re-sync on tab focus.
- **Append-Only Security Audit Logging:** Records login successes/failures, logout, JWT failures, CSRF failures, refresh failures & reuse detection, and all document/permission lifecycle events (including unauthorized access attempts). Enforced at the API (read-only `GET /audit-logs`), ORM (`before_update`/`before_delete`), and PostgreSQL trigger (`trg_audit_logs_append_only`) layers.

---

## Project Structure

```text
TrustVault/
├── backend/
│   ├── alembic/             # Incremental PostgreSQL migrations
│   ├── app/
│   │   ├── main.py          # FastAPI entry point, CORS, routers
│   │   ├── config.py        # Pydantic Settings (no hardcoded secrets)
│   │   ├── database.py      # SQLAlchemy engine & get_db session
│   │   ├── models/          # User, Document, DocumentPermission, RefreshToken, AuditLog
│   │   ├── schemas/         # Health, auth, document, and audit schemas
│   │   ├── routes/          # /health, /auth/*, /documents/*, /audit-logs
│   │   ├── services/        # auth_service, document_service, storage_service, audit_service
│   │   └── security/        # Argon2id passwords, JWT/refresh tokens, CSRF & Bearer deps
│   ├── tests/               # Isolated SQLite + tmp_path pytest suite
│   ├── alembic.ini
│   ├── pytest.ini
│   ├── requirements.txt
│   └── .env.example
├── frontend/
│   ├── src/
│   │   ├── api/             # Memory JWT client, CSRF, single-flight refresh, SHA-256 precheck
│   │   ├── components/      # Layout sidebar, ProtectedRoute, DocumentListView
│   │   ├── context/         # AuthContext
│   │   ├── pages/           # Login, Register, ForgotPassword, ResetPassword, Dashboard, My Documents, Upload, Shared, Details, Activity History, Profile, Logout
│   │   └── utils/           # Formatting helpers
│   ├── tests/               # Node unit tests for API client & Vite proxy config
│   ├── vite.config.js       # Tailwind v4 + Vite proxy (/auth, /documents, /audit-logs, /health)
│   ├── .env.example
│   └── package.json
├── docs/
│   └── python-venv-setup.md
├── THREATS.md
├── PROMPTS.md
└── README.md
```

---

## Installation & Setup

### 1. Backend Virtual Environment

See [docs/python-venv-setup.md](docs/python-venv-setup.md) or run:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

### 2. Environment Configuration

Copy [backend/.env.example](file:///c:/Users/Lenovo/OneDrive/Desktop/TrustVault/backend/.env.example) to `backend/.env` and never commit `.env`:

```powershell
Copy-Item backend\.env.example backend\.env
```

Generate a 32+ character `JWT_SECRET_KEY`:

```powershell
cd backend
.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
```

Configure safe local values in `backend/.env`:

```ini
APP_NAME=TrustVault
APP_ENV=development
DEBUG=false
DATABASE_URL=postgresql+pg8000://<db_user>:<db_password>@localhost:5432/trustvault
JWT_SECRET_KEY=<paste-generated-random-secret>
JWT_ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=15
REFRESH_TOKEN_EXPIRE_DAYS=7
COOKIE_SECURE=false
COOKIE_SAMESITE=lax
CORS_ORIGINS=["http://localhost:5173","http://127.0.0.1:5173"]
PRIVATE_STORAGE_DIR=../private_storage
MAX_UPLOAD_SIZE_BYTES=10485760

# Password Reset, Shared Rate Limiting & SMTP Email Delivery
FRONTEND_BASE_URL=http://localhost:5173
PASSWORD_RESET_TOKEN_EXPIRE_MINUTES=15
LOGIN_RATE_LIMIT_MAX_REQUESTS=10
LOGIN_RATE_LIMIT_WINDOW_SECONDS=300
REGISTER_RATE_LIMIT_MAX_REQUESTS=5
REGISTER_RATE_LIMIT_WINDOW_SECONDS=900
PASSWORD_RESET_RATE_LIMIT_MAX_REQUESTS=5
PASSWORD_RESET_RATE_LIMIT_WINDOW_SECONDS=900
REDIS_URL=
TRUSTED_PROXY_IPS=[]
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_USERNAME=<smtp_user_or_apikey>
SMTP_PASSWORD=<smtp_password_or_app_password>
SMTP_FROM_EMAIL=no-reply@example.com
SMTP_USE_TLS=true
SMTP_USE_SSL=false
```

> **HTTPS, Rate Limiting & SMTP Notes:**
> - Keep `COOKIE_SECURE=true` in production HTTPS environments. Set `COOKIE_SECURE=false` only when testing locally over plain HTTP.
> - `TRUSTED_PROXY_IPS` must remain `[]` unless running behind trusted reverse proxies; `X-Forwarded-For` is ignored for untrusted peer IPs.
> - Configure `REDIS_URL` (`redis://...` or `rediss://...`, with `redis` Python package installed) in multi-worker production environments so rate limits are shared across workers; TrustVault falls back safely to in-memory sliding windows locally.
> - `FRONTEND_BASE_URL` is used to build reset links (`{FRONTEND_BASE_URL}/reset-password?token=...`) so untrusted `Host` headers are never trusted.
> - `SMTP_USE_TLS` and `SMTP_USE_SSL` are mutually exclusive and validated at startup.
> - Both STARTTLS (`SMTP_USE_TLS=true`) and implicit SSL (`SMTP_USE_SSL=true`) enforce strict TLS certificate and hostname verification (`ssl.create_default_context()`).
> - **Brevo SMTP Setup:** Set `SMTP_HOST=smtp-relay.brevo.com`, `SMTP_PORT=587` (`SMTP_USE_TLS=true`, `SMTP_USE_SSL=false`) or port `465` (`SMTP_USE_TLS=false`, `SMTP_USE_SSL=true`), `SMTP_USERNAME=<brevo-smtp-login>`, `SMTP_PASSWORD=<brevo-smtp-key>`, and `SMTP_FROM_EMAIL=<verified-sender-address>`.
> - If `SMTP_HOST` or `SMTP_FROM_EMAIL` is not configured, forgot-password requests still return a generic confirmation message and log a safe failure audit event without exposing reset tokens in API responses, logs, or stdout.

Optional frontend environment file (`frontend/.env` from `frontend/.env.example`):
- Leave `VITE_API_BASE_URL=` empty during local development to use the Vite proxy in `frontend/vite.config.js` (and in production when frontend and backend share one HTTPS reverse proxy).

### 3. Database Migrations (Alembic)

Existing incremental migration chain:
1. `27266939234f` — `create initial database tables` (`users`, `documents`, `refresh_tokens`, `document_permissions`)
2. `452d777a5ce6` — `add audit logs table` (`audit_logs` with `ON DELETE SET NULL` FKs)
3. `dd17e3653867` — `enforce audit logs append only trigger` (PostgreSQL `trg_audit_logs_append_only` row-level `UPDATE`/`DELETE` trigger)
4. `20c169702f48` — `add password reset tokens table` (`password_reset_tokens` storing SHA-256 token hashes)
5. `9b40ea8efff6` — `add token_version file_sha256 and audit truncate trigger` (`users.token_version`, indexed `documents.file_sha256`, and statement-level `trg_audit_logs_prevent_truncate` `BEFORE TRUNCATE` trigger on `audit_logs`)

Apply migrations to PostgreSQL:

```powershell
cd backend
.\.venv\Scripts\python.exe -m alembic upgrade head
```

Check current revision:

```powershell
.\.venv\Scripts\python.exe -m alembic current
```

---

## Running Backend & Frontend

### Start Backend (Terminal 1)

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload
```

- Health check: `http://127.0.0.1:8000/health`
- Swagger UI (non-production only): `http://127.0.0.1:8000/docs`

### Start Frontend (Terminal 2)

```powershell
cd frontend
npm install
npm run dev
```

- Open `http://localhost:5173` (Vite proxies `/auth`, `/documents`, `/audit-logs`, and `/health` to `http://127.0.0.1:8000`).

---

## API Endpoints

### Health & Authentication
- `GET /health` — Service liveness and safe database connectivity status.
- `POST /auth/register` — Register a new user (`username`, `email`, `password`, optional `confirm_password`; enforces strong password policy).
- `POST /auth/login` — Authenticate with email + password; returns 15m JWT and sets `HttpOnly` `refresh_token` + `csrf_token` cookies.
- `POST /auth/forgot-password` — Accepts `{ email }`; rate-limited (`429`), always returns generic confirmation, generates a 15-minute single-use token (stored only as SHA-256 hash), and delivers via configured SMTP.
- `POST /auth/reset-password` — Validates `{ token, new_password, confirm_password }` against strong password policy, atomically consumes single-use token, updates Argon2id hash, and revokes all active refresh sessions.
- `POST /auth/refresh` — Validates `csrf_token` + `X-CSRF-Token`, rotates refresh token atomically, returns new JWT.
- `POST /auth/logout` — Validates CSRF, revokes refresh token in DB, clears cookies.
- `GET /auth/me` — Protected profile endpoint.

---

## Strong Password Policy & Recovery Workflow

### Password Policy (Enforced on Backend & Frontend)
- Minimum **12 characters** (maximum 128).
- At least one uppercase letter (`A-Z`), one lowercase letter (`a-z`), one digit (`0-9`), and one special character.
- Rejects common/easily guessed passwords and passwords containing the user's username or email local-part tokens.
- Frontend forms (`RegisterPage`, `ResetPasswordPage`) include show/hide toggles, confirm-password matching (with `Copy`/`Cut`/`Paste` disabled on Confirm Password inputs only), and a **Weak / Medium / Strong** meter.

### Authentication & Token Lifecycle
1. `POST /auth/register` and `POST /auth/login` enforce sliding-window rate limits per client IP (and per email on login), logging `register_rate_limited` / `login_rate_limited` on HTTP `429`.
2. Successful login returns a 15-minute `HS256` JWT (kept strictly in React memory with `tv: user.token_version`) and sets an `HttpOnly` `refresh_token` (`Path=/auth`, `SameSite=Lax`) plus readable `csrf_token` cookie.
3. `POST /auth/refresh` requires double-submit CSRF (`csrf_token` + `X-CSRF-Token`), locks the token row (`SELECT ... FOR UPDATE`), rotates the refresh token, and revokes all user sessions upon revoked-token replay (`refresh_token_reuse_detected`).
4. `POST /auth/logout` validates CSRF, revokes the presented refresh token, and clears cookies.

### Password Recovery Workflow
1. User clicks **Forgot Password?** on `/login` and submits their email on `/forgot-password`.
2. Backend checks per-IP and per-email sliding-window rate limits, always returning a generic confirmation message to prevent email enumeration.
3. If the account exists and is active, a `secrets.token_urlsafe(48)` token is generated; only its SHA-256 digest is saved in `password_reset_tokens` with a 15-minute expiry (`used=false`), invalidating prior unused reset tokens for that user.
4. When SMTP is configured, the backend commits the token and queues `send_password_reset_email` via FastAPI `BackgroundTasks` so remote SMTP latency never blocks workers or leaks account existence via response timing.
5. On `/reset-password`, the backend locks the row (`SELECT ... FOR UPDATE`), validates the new password strength, re-hashes with Argon2id, increments `user.token_version` (immediately invalidating all previously issued JWT access tokens), marks the token `used=true`, revokes all active `refresh_tokens`, and logs `password_reset_completed`.

### Document Sharing, Duplicate Detection & Audit Immutability
- **Permission Model:** Owners have full control (`owner`: view, download, rename, replace, share, manage permissions, delete). Shared users hold `view` (read/download) or `edit` (read/download/rename/replace content without deleting or managing sharing). Every query enforces `owner_id == user.id` or an explicit `DocumentPermission` row.
- **Duplicate Detection:** `documents.file_sha256` stores content digests on upload and replacement (with streaming fallback for pre-migration rows). Checks on `POST /documents/duplicate-check`, `POST /documents?allow_duplicate=false`, and `PUT /documents/{id}/content?allow_duplicate=false` are strictly owner-scoped and serialize concurrent duplicate-checked writes per owner with row locking (`SELECT ... FROM users ... FOR UPDATE`).
- **Audit Log Immutability:** `audit_logs` has only `GET /audit-logs` (scoped to `actor_user_id == current_user.id` or `document_owner_id == current_user.id` with privacy redaction), SQLAlchemy `before_update`/`before_delete` guards, row-level PostgreSQL `BEFORE UPDATE OR DELETE` trigger (`trg_audit_logs_append_only`, preserving `ON DELETE SET NULL`), and statement-level `BEFORE TRUNCATE` trigger (`trg_audit_logs_prevent_truncate`).

### Document Management & Audit Logs
- `POST /documents/duplicate-check` — Owner-scoped SHA-256 duplicate content check (`file_hash`, `file_size`).
- `POST /documents` — Upload validated file (`?allow_duplicate=true|false`).
- `GET /documents` — Paginated owned documents (`page`, `page_size`, `search`, `content_type`).
- `GET /documents/shared` — Paginated documents shared with current user.
- `GET /documents/{id}` — Retrieve safe metadata (`owner`, `edit`, or `view`).
- `GET /documents/{id}/download` — Download attachment (`X-Content-Type-Options: nosniff`).
- `PATCH /documents/{id}` — Rename document (`owner` or `edit`).
- `PUT /documents/{id}/content` — Replace stored file (`owner` or `edit`, `?allow_duplicate=true|false`).
- `DELETE /documents/{id}` — Delete document and private file (`owner` only).
- `GET /documents/{id}/permissions` — List shared users (`owner` only).
- `POST /documents/{id}/permissions` — Share with another user (`owner` only).
- `PATCH /documents/{id}/permissions/{user_id}` — Update `view` / `edit` permission (`owner` only).
- `DELETE /documents/{id}/permissions/{user_id}` — Revoke shared access (`owner` only).
- `GET /audit-logs` — Read-only paginated audit trail scoped to `actor_user_id` or `document_owner_id`.

---

## Production Deployment Requirements & Least-Privilege Roles

### Recommended Same-Origin HTTPS Architecture
Serve the built React bundle (`frontend/dist/`) and reverse-proxy `/auth`, `/documents`, `/audit-logs`, and `/health` to FastAPI under **one HTTPS origin** (e.g., `https://vault.example.com`). Keeping frontend and API on the same origin ensures `COOKIE_SECURE=true` and `COOKIE_SAMESITE=lax` protect `refresh_token` and `csrf_token` cookies without cross-site cookie issues.

### Least-Privilege PostgreSQL Roles
Separate migration/DDL ownership from the runtime application role so the runtime app cannot `ALTER`, `DROP`, `TRUNCATE`, or disable audit triggers:

```sql
-- Run as PostgreSQL administrator during initial provisioning:
CREATE ROLE trustvault_migrator WITH LOGIN PASSWORD '<migrator-password>';
CREATE ROLE trustvault_app WITH LOGIN PASSWORD '<runtime-app-password>' NOSUPERUSER NOCREATEDB NOCREATEROLE;

-- Migrator runs `alembic upgrade head` and owns schema objects.
-- Runtime app role receives minimal privileges:
GRANT USAGE ON SCHEMA public TO trustvault_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON users, documents, document_permissions, refresh_tokens, password_reset_tokens TO trustvault_app;
GRANT SELECT, INSERT ON audit_logs TO trustvault_app;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM trustvault_app;
```

> **Note on `ON DELETE SET NULL`:** Foreign keys from `audit_logs` to `users` and `documents` use `ON DELETE SET NULL`. PostgreSQL executes referential `SET NULL` updates under the `audit_logs` table owner rather than caller DML privileges, and `trg_audit_logs_append_only` explicitly permits `SET NULL` transitions while blocking all other updates, deletes, and truncates.

### PostgreSQL Trigger Verification Query
Run against a PostgreSQL connection (never commit/run destructive SQL against production rows without wrapping in a rolled-back transaction):

```sql
SELECT tgname, tgenabled
FROM pg_trigger t
JOIN pg_class c ON c.oid = t.tgrelid
WHERE c.relname = 'audit_logs' AND NOT t.tgisinternal
ORDER BY tgname;
```

### Production Deployment Checklist
- [ ] Set `APP_ENV=production` and `DEBUG=false` (disables `/docs`, `/redoc`, `/openapi.json` and enables HSTS header).
- [ ] Set a freshly generated 32+ character `JWT_SECRET_KEY`.
- [ ] Enforce HTTPS everywhere with `COOKIE_SECURE=true` and `COOKIE_SAMESITE=lax` behind a single-origin TLS reverse proxy (Nginx/Caddy/ALB).
- [ ] Configure exact HTTPS origins in `CORS_ORIGINS` and `FRONTEND_BASE_URL`.
- [ ] Provision persistent `PRIVATE_STORAGE_DIR` outside web/frontend roots (`chmod 700`).
- [ ] Run migrations with `trustvault_migrator` (`alembic upgrade head`) and run the API with least-privilege `trustvault_app` in `DATABASE_URL`.
- [ ] Configure `REDIS_URL` (and install `redis`) plus `TRUSTED_PROXY_IPS` if deploying behind load balancers/multiple workers.
- [ ] Set reverse-proxy body limits (e.g., `client_max_body_size 11m;`), TLS/HSTS, and security headers.
- [ ] Configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM_EMAIL`, and either `SMTP_USE_TLS` or `SMTP_USE_SSL`, then verify real email delivery in staging.

### Known Limitations
- **Live SMTP Delivery Untested:** Password-reset SMTP integration has been unit-tested with mocked/unavailable SMTP handlers only; end-to-end delivery through an external mail provider has not been tested live.
- **Stateless Access Token Window on Normal Logout:** Issuing `token_version` immediately invalidates existing JWT access tokens upon password reset (and `get_current_user` rejects inactive users), whereas on an ordinary `/auth/logout` only the `refresh_token` is revoked immediately while any still-unexpired access token (max 15 minutes) expires naturally unless rejected via an external `jti` blocklist.
- **Automated Test Environment Scope:** `pytest` runs against isolated SQLite + `tmp_path` storage; PostgreSQL trigger behavior (`trg_audit_logs_append_only` and `trg_audit_logs_prevent_truncate`) is verified directly against PostgreSQL.

---

## Testing & Production Build Commands

### Backend Tests (Isolated SQLite + Temp Storage)

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

### Frontend Unit Tests & Production Build

```powershell
cd frontend
npm test
npm run build
```
