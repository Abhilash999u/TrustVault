# Engineering Prompts Log

This file records major architectural and implementation prompts used while building TrustVault incrementally.

## Phase 1: Initial Project Structure & Backend Foundation

- Establish modular project layout (`backend/`, `frontend/`, `docs/`, `THREATS.md`, `PROMPTS.md`, `README.md`, `.gitignore`).
- Create minimal FastAPI backend with environment-based configuration, credential-free PostgreSQL connection setup, `GET /health` endpoint, and initial `pytest` test.
