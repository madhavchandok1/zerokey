# ZeroKey

ZeroKey is a self-hosted password manager with a React frontend and a FastAPI backend. Vault contents are encrypted in the browser before they are sent to the API. The backend stores the encrypted vault envelope and account metadata in SQLite.

## Requirements

- Node.js 20.19+ or 22.12+ and npm
- Python 3.11+

## Start the app

On Windows, run the single launcher from the project folder:

```powershell
 powershell -ExecutionPolicy Bypass -File .\start.ps1
```

The launcher prepares missing local dependencies and opens the API and frontend in separate terminal windows. The frontend is at `http://localhost:5173`; the API docs are at `http://127.0.0.1:8000/docs`.

You can also start the services manually:

```powershell
cd backend
python -m venv .venv
\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload
```

In a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open the Vite URL printed in the terminal (normally `http://localhost:5173`). The API listens on `http://127.0.0.1:8000`; interactive API docs are at `/docs`.

Set `VITE_API_URL` in `frontend/.env.local` if the API is hosted elsewhere. Set `ZEROKEY_SESSION_SECRET` to a randomly generated secret in `backend/.env` before deployment. `ZEROKEY_DATABASE_URL` defaults to `sqlite:///./zerokey.db`; the file is created in the backend working directory.

Account-password reset codes are delivered through a webhook. Configure `ZEROKEY_PASSWORD_RESET_WEBHOOK_URL` in `backend/.env` when the delivery endpoint is ready. The API sends a JSON payload with `event`, `email`, `code`, and `expires_in_minutes` (10); if configured, `ZEROKEY_PASSWORD_RESET_WEBHOOK_SECRET` is sent in the `X-ZeroKey-Webhook-Secret` header. Until a webhook URL is configured, reset requests are unavailable and the UI explains that delivery is not configured. Use a trusted HTTPS endpoint.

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
