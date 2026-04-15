from fastapi import APIRouter

from app.schemas.alert import AlertIngestResponse, AlertPayload
from app.services.ingest import ingest_alert


router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.post("/ingest", response_model=AlertIngestResponse)
def ingest_alert_route(payload: AlertPayload) -> AlertIngestResponse:
    return ingest_alert(payload)

