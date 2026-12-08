# TrustVault

TrustVault is a secure document-sharing application being built incrementally with a security-first architecture.

> **Current Milestone:** Initial project structure and backend foundation (`GET /health` + environment/PostgreSQL configuration). Authentication, sessions, and document sharing are not implemented yet.

## Tech Stack

- **Backend:** Python 3.12, FastAPI, SQLAlchemy 2.0, PostgreSQL (`psycopg`), Alembic, Argon2 (`argon2-cffi`), Pytest
- **Frontend (planned):** React, Vite, JavaScript, Tailwind CSS

## Project Structure

```text
TrustVault/
├── backend/
│   ├── app/
│   │   ├── main.py          # FastAPI application entry point
│   │   ├── config.py        # Environment-variable settings (pydantic-settings)
│   │   ├── database.py      # SQLAlchemy engine & session setup (no hardcoded credentials)
│   │   ├── models/          # ORM models (placeholder)
│   │   ├── schemas/         # Pydantic response/request schemas
│   │   ├── routes/          # API route handlers (health endpoint)
│   │   ├── services/        # Business logic (placeholder)
│   │   └── security/        # Security utilities (placeholder; no protection yet)
│   ├── tests/
│   │   └── test_health.py   # Pytest test for GET /health
│   ├── pytest.ini
│   ├── requirements.txt
│   └── .env.example
├── frontend/                # Frontend placeholder
├── docs/
│   └── python-venv-setup.md # Virtual environment setup guide
├── THREATS.md
├── PROMPTS.md
├── README.md
└── .gitignore
```

## Running the Backend

### 1. Set Up a Virtual Environment and Install Dependencies

Follow [docs/python-venv-setup.md](docs/python-venv-setup.md), or from `backend/`:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Configure Environment Variables

Copy `.env.example` to `.env` inside `backend/`:

```powershell
Copy-Item .env.example .env
```

Edit `backend/.env` and set `DATABASE_URL` to your local PostgreSQL instance if you have one ready:

```ini
DATABASE_URL=postgresql+psycopg://<db_user>:<db_password>@localhost:5432/trustvault
```

> **Note:** Never commit `.env`. The backend can also start without `DATABASE_URL` configured, in which case `GET /health` reports `"database": "not_configured"`.

### 3. Start the FastAPI Server

From the `backend/` directory (with your virtual environment activated):

```bash
python -m uvicorn app.main:app --reload
```

Check the health endpoint at:

- `http://127.0.0.1:8000/health`

### 4. Run Tests

From the `backend/` directory:

```bash
python -m pytest
```
