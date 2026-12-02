# MediTap PHRS — Patient Health Record Management System

A role-based Patient Health Record Management System featuring front-desk check-in, clinical triage alerts, allergy-to-prescription conflict detection, immutable record version history, printable prescription slips, and a SHA-256 hash-chained audit log.

## Live Browser Version (`index.html`)

Open `index.html` directly in any browser (or host via **GitHub Pages** from `main` / root). Data persists in browser `localStorage` with one-click **Backup JSON** and **Restore JSON**.

### Demo Accounts

| Role | Username | Password | Capabilities |
|---|---|---|---|
| **Doctor** | `drrao` | `doctor123` | Triage alerts, check-in consults, clinical notes, vitals charts, allergy warnings, Rx slips, JSON backup |
| **Receptionist** | `reception` | `reception123` | Patient registration, directory search, front-desk check-in queue, follow-up dates (clinical records & triage hidden) |
| **System Admin** | `admin` | `admin123` | Full clinical access + staff management + SHA-256 Audit Log verification & CSV export |

## Optional Flask + SQLite Backend (`server/`)

```bash
cd server
pip install -r requirements.txt
python app.py
```

Open `http://localhost:5000` in your browser.
