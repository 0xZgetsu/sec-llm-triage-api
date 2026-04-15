# sec-llm-triage-api

Production-style FastAPI scaffold for ingesting security alerts and returning mock LLM-assisted triage results.

## Endpoints

- `GET /health`
- `POST /alerts/ingest`
- `POST /triage`

## Local setup

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Run locally

```bash
uvicorn app.main:app --reload
```

## Docs

- Swagger UI: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

