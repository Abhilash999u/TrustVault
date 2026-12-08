# Threat Model (TrustVault)

> **Status:** Initial foundation only. Authentication, session management, and document-sharing controls are not yet implemented.

This document will track threats, trust boundaries, security assumptions, and mitigations incrementally as each module is built.

## Current Foundation Boundaries & Guardrails

| Area | Current State | Security Invariant |
| --- | --- | --- |
| Configuration & Secrets | Loaded via environment variables (`app/config.py`) | Never commit `.env` files or hardcode database credentials. |
| Database Connection | Optional SQLAlchemy PostgreSQL engine (`app/database.py`) | Connection strings use `SecretStr` and are never exposed in logs or `/health` responses. |
| Document Storage | Not implemented yet | Uploaded files must never be placed in a publicly served directory. |
| Security Package | `app/security/` is an empty placeholder | No authentication, authorization, or session protection exists yet. |
