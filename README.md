# AI Log Analysis Agent

This file explains what the project does, what every file is used for, and how to run it in Antigravity without Docker.

## What this project does

This is a full-stack log-analysis application. A user can upload a dataset or paste one log into a browser dashboard. The Python backend:

1. Classifies the record as a `system`, `application`, or `security` log.
2. Predicts whether the record represents a possible incident.
3. Assigns confidence, severity, and a human-readable explanation.
4. Stores the log and result in PostgreSQL.
5. Lets an analyst mark the real answer as incident or benign.
6. Calculates true positives, true negatives, false positives, and false negatives.
7. Trains a supervised incident model and displays held-out accuracy, precision, recall, and F1 score.

The type and incident decisions are separate. An application log can contain a security incident.

TP, TN, FP, and FN only become available after the uploaded dataset supplies a ground-truth label or an analyst reviews the prediction.

## Frameworks used

- Frontend: plain HTML, CSS, and JavaScript. No React, Vue, Angular, Node.js, or frontend build step is required.
- Backend: FastAPI.
- Database: PostgreSQL through SQLAlchemy and Psycopg.
- Machine learning: scikit-learn.

## Simple folder structure

```text
Autonomous AI Log Analysis Agent/
├── app/
│   ├── static/
│   │   ├── index.html
│   │   ├── model.html
│   │   ├── upload.html
│   │   ├── analyze.html
│   │   ├── results.html
│   │   ├── styles.css
│   │   └── app.js
│   ├── __init__.py
│   ├── analyzer.py
│   ├── config.py
│   ├── database.py
│   ├── main.py
│   ├── models.py
│   ├── parsers.py
│   └── schemas.py
├── tests/
│   └── test_analyzer.py
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

## What every file does

### Backend

- `app/main.py`: Starts FastAPI, serves the dashboard, and contains API routes for uploads, analysis, reviews, metrics, and deletion.
- `app/analyzer.py`: Trains the text classifier, classifies log type, detects incident indicators, and assigns TP/TN/FP/FN status.
- `app/parsers.py`: Reads `.log`, `.txt`, `.csv`, `.json`, `.jsonl`, `.ndjson`, and `.zip` uploads.
- `app/database.py`: Creates the PostgreSQL connection and supplies database sessions to API routes.
- `app/models.py`: Defines the single `log_records` PostgreSQL table.
- `app/schemas.py`: Validates API request and response data.
- `app/config.py`: Reads `DATABASE_URL` and upload limits from `.env`.
- `app/__init__.py`: Marks `app` as a Python package.

### Frontend

- `app/static/index.html`: Dashboard page with totals and links to the other pages.
- `app/static/model.html`: Model accuracy, precision, recall, F1, and retraining page.
- `app/static/upload.html`: Dataset upload page.
- `app/static/analyze.html`: Single-log testing page.
- `app/static/results.html`: Results, filters, and analyst verification page.
- `app/static/styles.css`: Shared colors, navigation, layouts, forms, tables, badges, and mobile responsiveness.
- `app/static/app.js`: Shared JavaScript that calls the backend API and activates only the features used by the current page.

### Project files

- `requirements.txt`: Lists all Python packages to install.
- `.env.example`: Shows the PostgreSQL environment settings.
- `.gitignore`: Prevents secrets and local generated files from being committed.
- `tests/test_analyzer.py`: Tests classification, incident prediction, label parsing, and TP/TN/FP/FN logic.
- `README.md`: Explains the project and run process.

Every file also contains a short explanation at its top.

## PostgreSQL setup without Docker

You need a PostgreSQL database. You can use:

- PostgreSQL installed in the Antigravity environment, or
- A hosted PostgreSQL service that gives you a connection URL.

Create a database named `log_analysis`.

Example local connection:

```text
postgresql+psycopg://postgres:your_password@localhost:5432/log_analysis
```

For a hosted database, copy the provided URL into `.env`. If it starts with `postgresql://`, change it to `postgresql+psycopg://`.

## Run in Antigravity

Open the project folder in Antigravity and run:

```bash
python -m venv .venv
```

Activate the environment:

macOS/Linux:

```bash
source .venv/bin/activate
```

Windows:

```powershell
.venv\Scripts\activate
```

Install packages:

```bash
python -m pip install -r requirements.txt
```

Create your environment file:

macOS/Linux:

```bash
cp .env.example .env
```

Windows:

```powershell
copy .env.example .env
```

Open `.env` and replace `your_password` with your PostgreSQL password or paste your hosted PostgreSQL URL.

Run the full-stack application:

```bash
uvicorn app.main:app --reload
```

Open:

```text
http://127.0.0.1:8000
```

API documentation is available at:

```text
http://127.0.0.1:8000/docs
```

## Run tests

```bash
pytest
```

## Supported dataset formats

- Plain `.log` or `.txt`: one log per line
- `.csv`: uses `raw_log`, `log`, `message`, `event`, `description`, or `content`
- `.json`: a JSON object or array
- `.jsonl` / `.ndjson`: one JSON object per line
- `.zip`: processes supported files inside the archive without extracting them to disk

Recognized ground-truth columns:

```text
ground_truth
is_incident
incident
actual
label
```

Recognized positive labels include `true`, `1`, `incident`, `attack`, and `malicious`. Recognized negative labels include `false`, `0`, `normal`, and `benign`.

## Current AI approach

The project uses TF-IDF text features and logistic regression for both log-type classification and supervised incident prediction. Recognizable security indicators are displayed as explanations, but they do not independently determine the incident result.

The dashboard reports metrics from a separate fixed test set that the model does not see during training. Click **Retrain with reviewed logs** to add analyst-reviewed PostgreSQL records to the training set and update stored predictions.

The included examples provide a demonstration baseline. Production accuracy must be measured with a much larger independent labeled dataset collected from the environment where the model will operate.
