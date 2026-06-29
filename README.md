# ⟨ FORENSIGHT AI ⟩
**Digital Forensic Investigation Platform**

A full-stack digital forensic platform with a 5-agent analysis pipeline, PDF report generation, chain of custody logging, and cross-case correlation.

---

## Quick Start

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Start the server
```bash
bash start.sh
# or directly:
uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload
```

### 3. Open the UI
Navigate to **http://localhost:8000**

---

## Architecture

```
forensight/
├── backend/
│   ├── main.py        # FastAPI app + all REST endpoints
│   ├── models.py      # SQLAlchemy ORM (SQLite)
│   ├── agents.py      # 5-agent analysis pipeline
│   └── pdf_gen.py     # ReportLab PDF generation
├── frontend/
│   └── index.html     # Single-file vanilla JS UI
├── reports/           # Generated PDF reports (auto-created)
├── requirements.txt
└── start.sh
```

---

## The 5-Agent Pipeline

| Agent | Function |
|-------|----------|
| **Investigation Agent** | Keyword-based threat classification across 6 categories |
| **Timeline Agent** | Regex timestamp extraction + chronological sorting |
| **IOC Agent** | Extracts IPs, emails, URLs, domains, filenames, hashes, usernames, USB events |
| **Risk Scoring Agent** | 17-keyword weighted scoring → LOW/MEDIUM/HIGH/CRITICAL |
| **Correlation Agent** | Set intersection across all prior investigations |

---

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| POST | `/cases` | Create a case |
| GET | `/cases` | List all cases |
| POST | `/evidence` | Submit evidence text |
| GET | `/evidence` | List evidence (filter by `?case_id=`) |
| POST | `/investigate/{ev_id}` | Run full 5-agent pipeline |
| GET | `/investigation/{ev_id}` | Get investigation results |
| GET | `/investigations` | List all investigations |
| GET | `/custody` | Full chain of custody log |
| GET | `/custody/{ev_id}` | Custody log for one evidence item |
| GET | `/reports/{filename}` | Download PDF report |

Interactive docs: **http://localhost:8000/docs**

---

## UI Views

- **Dashboard** — Stats, recent investigations, custody feed
- **Cases** — Create and manage investigation cases
- **Evidence Vault** — Submit and browse evidence items
- **Investigation Pipeline** — Run the 5-agent analysis with live status
- **Results** — Full findings, IOCs, timeline, correlation, risk breakdown
- **Chain of Custody** — Immutable audit log

---

## Notes

- Evidence must be **text-based** (logs, emails, access records, etc.)
- Database is SQLite — suitable for single/small-team use
- All agent outputs are traceable to specific keyword matches or regex patterns
- PDF reports are saved to `reports/` and downloadable via the UI
