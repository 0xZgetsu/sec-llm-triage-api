from app.schemas.alert import AlertPayload


def generate_triage_draft(payload: AlertPayload) -> dict[str, str]:
    """Placeholder LLM hook for future summarization and reasoning."""
    return {"status": "not_implemented", "title": payload.title}

