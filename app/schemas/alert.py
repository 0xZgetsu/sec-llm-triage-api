from pydantic import BaseModel, Field


class AlertPayload(BaseModel):
    source: str
    title: str
    severity: str
    hostname: str | None = None
    username: str | None = None
    process_name: str | None = None
    parent_process: str | None = None
    command_line: str | None = None
    log_excerpt: str | None = None
    indicators: list[str] = Field(default_factory=list)


class AlertIngestResponse(BaseModel):
    message: str
    alert_id: str
    source: str
    title: str
    severity: str

