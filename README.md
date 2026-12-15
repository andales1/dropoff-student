# DropOff

DropOff is a lab submission drop for one section. Students can sign in, upload a file of up to 16 MiB, and download their own submissions using the original display filename.

FastAPI handles requests, Jinja renders pages, SQLite stores account and file metadata, and uploaded content lives under `data/uploads/` with server-generated filenames. The application also provides a health check at `/health`.

## Run locally

Use Python 3.11 or later. Create and activate a virtual environment, then install and configure the app.

```sh
python -m venv .venv
# Bash: source .venv/bin/activate
# PowerShell: .\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py maya "Maya Chen"
```

The account command prompts for a password and can also reset an existing account. Use it for each student. For local HTTP development, configure the signing key and cookie settings in the shell you use to start the server.

```sh
# Bash
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export COOKIE_SECURE=0
python -m uvicorn app:app --host 127.0.0.1 --port 3000
```

```powershell
# PowerShell
$env:SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(48))"
$env:COOKIE_SECURE = '0'
python -m uvicorn app:app --host 127.0.0.1 --port 3000
```

Open http://localhost:3000. The database and upload directory are created during setup or server startup.

## Run with Docker

Provide a randomly generated `SECRET_KEY` of at least 32 characters through the shell environment or a private `.env` file. Keep the same key across restarts. `COOKIE_SECURE` defaults to 1 for deployments served over HTTPS. Set `COOKIE_SECURE=0` for local HTTP testing only.

```sh
docker compose build
docker compose run --rm web python app.py maya "Maya Chen"
docker compose up -d
```

Compose publishes port 3000 on loopback. For a hosted deployment, serve DropOff through your HTTPS reverse proxy. Store `/app/data` on a volume owned by UID 10001. If you upgrade a volume created by the old image, transfer ownership of its files to UID 10001 before starting the new container.

## Upgrading an existing installation

Existing user IDs, file metadata, and uploads are preserved. The shared demo accounts and other accounts with legacy SHA-256 password hashes require a password reset through the account command before they can sign in. Resetting an account invalidates its existing sessions. Keep database files, uploads, and any private local data out of Git and Docker build contexts.

## Assignment notes

Host this somewhere your classmates and instructor can reach. Walk the running app until you can explain how uploads and downloads are stored and how each student's file list is scoped. Submit the hosted URL, a short architecture sketch, your security writeup, and the patched repo.
