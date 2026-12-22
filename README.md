# ThreatLens
Evidence-driven security investigation MVP. **This is a working starter, not a production SOC or a completed AI agent.**

## Start backend
```bash
cd backend
python -m venv .venv
source .venv/bin/activate # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```
API docs: http://localhost:8000/docs

## Start frontend
```bash
cd frontend
npm install
npm run dev
```
UI: http://localhost:5173

## Try it
Upload `samples/auth.json` on the Logs screen. It contains synthetic data. Explore the incident and evidence screens. Run `cd backend && pytest`.

## Scope and security
- Implemented: JSON/CSV ingestion, strict validation, SHA-256 upload hash, deterministic brute-force pattern, event-linked findings, basic claim audit, replay steps, dashboard, theme, JSON export, tests.
- Not implemented: external LLM tool calling, multi-agent reasoning, PostgreSQL, authentication/RBAC, immutable external audit checkpoints, PDF export, MITRE mapping, threat intelligence, case assignments, 100-scenario evaluation, production-grade privacy controls.
- No external AI requests are made. Do not upload real confidential logs to this development server. Local SQLite is used for the MVP; do not expose the server to the public internet.
- File hash verifies uploaded bytes at ingestion, not provenance. Local append-only-by-application audit history is not tamper-proof against database administrators.
- Inferences are not proof of malicious activity. Current outcome is always `inconclusive` for pattern-based detections.
