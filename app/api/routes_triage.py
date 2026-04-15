from fastapi import APIRouter

from app.schemas.alert import AlertPayload
from app.schemas.triage import TriageResponse
from app.services.triage_service import triage_alert


router = APIRouter(tags=["triage"])


@router.post("/triage", response_model=TriageResponse)
def triage_route(payload: AlertPayload) -> TriageResponse:
    return triage_alert(payload)

