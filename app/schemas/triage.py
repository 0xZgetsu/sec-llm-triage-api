from pydantic import BaseModel, Field


class Citation(BaseModel):
    source: str
    chunk_id: str
    excerpt: str


class TriageResponse(BaseModel):
    summary: str
    final_severity: str
    confidence: float
    likely_category: str
    attack_techniques: list[str] = Field(default_factory=list)
    reasoning: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    false_positive_signals: list[str] = Field(default_factory=list)
    citations: list[Citation] = Field(default_factory=list)

