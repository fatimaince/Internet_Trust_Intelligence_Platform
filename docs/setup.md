# Kurulum (Windows / VS Code)

## Backend
```powershell
cd backend
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
copy .env.example .env      # sonra .env içini doldurun
pytest
uvicorn app.main:app --reload --port 8000
```
macOS/Linux: `python3 -m venv .venv && source .venv/bin/activate`, `cp .env.example .env`.
Swagger: http://localhost:8000/docs

## Frontend
```powershell
cd frontend
npm install
npm run dev        # http://localhost:5173
npm test
```
