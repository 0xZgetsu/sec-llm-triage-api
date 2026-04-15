from uuid import uuid4

from app.schemas.alert import AlertIngestResponse, AlertPayload


def ingest_alert(payload: AlertPayload) -> AlertIngestResponse:
    return AlertIngestResponse(
        message="Alert ingested successfully.",
        alert_id=str(uuid4()),
        source=payload.source,
        title=payload.title,
        severity=payload.severity,
    )

