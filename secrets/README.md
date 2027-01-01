# Local deployment secrets

Docker Compose expects a local `api_key.txt` file in this directory. Generate a high-entropy key:

```bash
mkdir -p secrets
python -c "import secrets; print(secrets.token_urlsafe(48))" > secrets/api_key.txt
```

Use the same value as `API_KEY` in `backend/.env` only when running the backend outside this Compose profile. Compose mounts the file as a read-only Docker secret into both containers:
- The backend entrypoint loads it into the FastAPI process.
- Nginx uses it server-side for requests proxied to `/api/` and `/health/db`.

The key is not passed to the Vite build, frontend JavaScript, or browser storage. Do not commit `api_key.txt`, print it in logs, or reuse a development key in production.

The directory is ignored by Git except for this README.
