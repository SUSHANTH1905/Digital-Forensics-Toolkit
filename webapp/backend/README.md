# Digital Forensics Toolkit - Advanced Web App

FastAPI backend + single-page case workspace (`../frontend/index.html`, no build step).
It wraps the original, tested collectors and adds auth, tamper-evident custody,
a MITRE ATT&CK detection engine and a full analyst UI.

## Run

```bash
cd webapp/backend
pip install -r requirements-backend.txt
uvicorn app:app --port 8000
```
Open http://localhost:8000. On first start an `admin` user is created and its
password is printed in the console (or set `DFT_ADMIN_PASSWORD`). Click
**Load demo case** to explore a complete synthetic investigation on any OS.
API docs: http://localhost:8000/docs

Optional env vars: `DFT_SECRET` (token signing key), `DFT_DB` (database path),
`GEMINI_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `OLLAMA_HOST` (AI-assisted summary & interactive Case Copilot; falls back to built-in Offline Forensic ML + Kill-Chain AI automatically).

## What's new vs. the first prototype

| Area | Upgrade |
|---|---|
| Security | PBKDF2 passwords, signed expiring tokens, roles (admin/analyst/viewer), login throttling, CSP + security headers |
| Integrity | Hash-chained custody ledger (editing any past row breaks every later link), immutable evidence versions, one-click **Verify integrity** that re-hashes all evidence |
| Detection | `intel.py`: ~25 rules mapped to MITRE ATT&CK (encoded PowerShell, masquerading, DGA domains, persistence, log clearing, bulk deletion, offensive tools, C2 ports...), multi-stage exfiltration chain rule, explainable evidence per finding |
| Scoring | 0-100 risk score with diminishing returns + reconstructed attack path |
| Threat intel | Case IOCs (ip/domain/filename/hash/string) matched across all artifacts |
| Workflow | Background collection jobs with live progress, evidence upload (hashed on arrival, `.evtx` parsed), diff between collections, annotations, case status/priority/tags |
| Output | PDF report, timeline CSV, case bundle JSON with hash manifest |
| UI | Risk dial, ATT&CK matrix, density timeline with click-to-zoom, evidence browser with search, custody ledger view |

## Tests
`python -m pytest tests -v` (40 tests: original toolkit + auth/RBAC, tamper detection,
detections, IOCs, diff, jobs, exports, report).

## Still out of scope
HTTPS/reverse proxy (run behind one before exposing beyond localhost), PostgreSQL,
multi-host collection agents, and a build-tooled React frontend.
