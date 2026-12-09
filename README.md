# ZeroKey

ZeroKey is a self-hosted password manager with a React frontend and a FastAPI backend. Vault contents are encrypted in the browser before they are sent to the API. The backend stores the encrypted vault envelope and account metadata in SQLite.

## Requirements

- Node.js 20.19+ or 22.12+ and npm
- Python 3.11+

## Start the app

In one terminal, start the API:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python -m uvicorn app.main:app --reload
```

In another terminal, start the frontend:

```powershell
cd frontend
npm install
npm run dev
```

Open the Vite URL printed in the terminal (normally `http://localhost:5173`). The API listens on `http://127.0.0.1:8000`; interactive API docs are at `/docs`.

Set `VITE_API_URL` in `frontend/.env.local` if the API is hosted elsewhere. Set `ZEROKEY_SESSION_SECRET` to a randomly generated secret in `backend/.env` before deployment. `ZEROKEY_DATABASE_URL` defaults to `sqlite:///./zerokey.db`; the file is created in the backend working directory.

## Build and checks

```powershell
cd frontend
npm run build
cd ..\backend
python -m pytest -q
```

## Project layout

```text
frontend/  React, TypeScript, Vite, Tailwind theme tokens, browser-side vault crypto
backend/   FastAPI, SQLAlchemy, SQLite, account and session APIs, tests
```

The account password is verified by the API using Argon2. The master password and decrypted vault items remain in the browser; the API accepts only the encrypted vault envelope. Account settings, active sessions, MFA enrollment, and recent account activity are stored server-side.

This is an early self-hosted product foundation. Before exposing it publicly, configure HTTPS, a strong session secret, secure backups, and review the authentication and cryptographic design with a security professional. Password reset email and external breach checks require services that are not configured in this repository.
