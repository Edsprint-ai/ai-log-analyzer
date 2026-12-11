
# AI Log Analyzer

**AI Build Sprint — Cohort 5**

Helps a security analyst examine a website access log and answer:

> "Which activity looks suspicious, and which log lines support that?"

## Project Status

The core MVP is implemented and working in local development.

### Implemented Features

- Upload Apache access logs (`.log` or `.txt`, maximum 1 MB).
- Parse log entries and preserve original evidence.
- Detect suspicious activity using four rules:
  - **R6:** SQL Injection — HIGH
  - **R7:** Path Traversal — HIGH
  - **R8:** Repeated Failed Logins — MEDIUM
  - **R9:** Scanner Detection — LOW
- Group related alerts into security findings.
- Expand findings to inspect original log lines and timestamps.
- View suspicious activity in a chronological investigation timeline.
- Store uploads, findings, and evidence in PostgreSQL.
- Retrieve and reopen previously saved investigations.

**Pending:** Optional Claude AI explanations, additional validation, and production hardening.

---

## Local Development Setup

### Prerequisites

- Node.js 22+
- pnpm
- Docker Desktop
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/Edsprint-ai/ai-log-analyzer.git
cd ai-log-analyzer
git checkout saba/project-skeleton
```

The working MVP is currently on the
`saba/project-skeleton` branch.

### 2. Install Dependencies

From the repository root:

```bash
pnpm install
```

This installs dependencies for both the frontend and backend.

### 3. Start PostgreSQL

Make sure Docker Desktop is running.

```bash
docker compose up -d db
```

PostgreSQL runs locally on port `5433`.

### 4. Initialize the Database

For a new local database, run:

```bash
docker compose exec -T db psql -U loganalyzer -d loganalyzer < backend/sql/001_initial_schema.sql
```

This creates three tables:

- `uploads`
- `findings`
- `evidence`

This initialization is only needed for a new database.

### 5. Start the Backend

Open a terminal in the repository root:

```bash
pnpm dev:backend
```

Express runs at:

http://localhost:4000

Verify the health endpoint:

http://localhost:4000/health

Expected response:

```text
backend:ok
```

### 6. Start the Frontend

Open a second terminal in the repository root:

```bash
pnpm dev:frontend
```

Open the application:

http://localhost:3000

Keep both development servers running.

---

## How to Test the MVP

### Test 1 — Analyze a Log File

1. Open http://localhost:3000.
2. Click **Choose Log File**.
3. Select a valid `.log` or `.txt` file.
4. Click **Analyze Log**.
5. Review the grouped security findings.
6. Expand a finding to inspect its original evidence.
7. Review the Investigation Timeline.

### Test 2 — Retrieve a Saved Investigation

1. Scroll to **Saved Investigations**.
2. Click **Load Saved**.
3. Click **Open** beside a saved upload.
4. Review its findings and investigation timeline.

You can refresh the browser and reopen an investigation without uploading the file again.

### Example Test Results

The application has been tested locally with two different sample datasets:

| Metric | Sample 1 | Sample 2 |
|---|---:|---:|
| Parsed log lines | 10 | 13 |
| Grouped findings | 4 | 5 |
| Evidence records | 8 | 10 |

These are example results from our local tests, not fixed output for every log file.

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Check backend status |
| POST | `/uploads` | Upload, analyze, and save a log |
| GET | `/uploads` | List saved investigations |
| GET | `/uploads/:id` | Retrieve a saved investigation with findings and evidence |

---

## Verification Commands

From the repository root:

```bash
pnpm typecheck:backend
pnpm build:frontend
```

## Technology Stack

- **Frontend:** Next.js, React, TypeScript, Tailwind CSS
- **Backend:** Node.js, Express, TypeScript
- **Database:** PostgreSQL 17
- **Infrastructure:** Docker Compose
- **Package Manager:** pnpm

## Development Notes

- PostgreSQL uses a persistent Docker volume.
- Each developer has their own local database.
- Saved investigations are not automatically shared between machines.
- The current database configuration is intended for local development.
- Authentication and production-grade security controls are not yet implemented.
- Claude AI explanation integration is optional and currently pending.

## Project Review

**GitHub Repository:**  
https://github.com/Edsprint-ai/ai-log-analyzer

**MVP Development Branch:**  
`saba/project-skeleton`

**Pull Request:**  
https://github.com/Edsprint-ai/ai-log-analyzer/pull/1
