from fastapi import FastAPI

from app.api.routes_alerts import router as alerts_router
from app.api.routes_health import router as health_router
from app.api.routes_triage import router as triage_router
from app.config import get_settings


settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    debug=settings.debug,
)

app.include_router(health_router)
app.include_router(alerts_router)
app.include_router(triage_router)

