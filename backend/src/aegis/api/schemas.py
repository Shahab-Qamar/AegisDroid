"""Public boundary schemas. Legacy detail fields remain extensible."""
from pydantic import BaseModel, ConfigDict


class HealthResponse(BaseModel):
    status: str
    tool: str
    version: str
    db: bool
    tools: dict[str, bool]


class ScanHistoryItem(BaseModel):
    model_config = ConfigDict(extra="allow")
    scan_id: str
    app_name: str | None = None
    package: str | None = None
    filename: str | None = None
    grade: str | None = None
    score: int | None = None
    status: str | None = None
    icon_data: str | None = None
    created_at: str | None = None
    completed_at: str | None = None
    scan_time: str | None = None
    trust_score: int | None = None
    findings_count: int | None = None
    s_critical: int | None = None
    s_high: int | None = None
    s_medium: int | None = None
    s_low: int | None = None
    source_available: bool = False


class ScanHistoryResponse(BaseModel):
    items: list[ScanHistoryItem]
    total: int
    db_available: bool
    limit: int | None = None
    offset: int | None = None
