from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


class PortFinding(BaseModel):
    port: int
    protocol: str
    state: str
    service: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    extrainfo: Optional[str] = None
    cpe: Optional[str] = None


class VulnerabilityFinding(BaseModel):
    cve: str
    severity: str
    summary: str
    source: str


class HostFinding(BaseModel):
    ip: str
    status: str
    open_ports: List[PortFinding] = Field(default_factory=list)
    services: List[str] = Field(default_factory=list)
    vulnerabilities: List[VulnerabilityFinding] = Field(default_factory=list)


class ScanRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=256)
    ports: Optional[str] = Field(default=None, max_length=64)

    @field_validator("target")
    @classmethod
    def validate_target(cls, value: str) -> str:
        candidate = value.strip()
        if not candidate:
            raise ValueError("O alvo não pode ficar vazio")
        blocked = {";", "&", "|", "`", "$", "<", ">", "\n", "\r"}
        if any(char in candidate for char in blocked):
            raise ValueError("O alvo contém caracteres inválidos")
        return candidate


class ScanSummary(BaseModel):
    hosts_scanned: int
    open_ports_count: int
    service_count: int
    vulnerability_count: int


class ScanResponse(BaseModel):
    scan_id: str
    target: str
    status: str
    hosts: List[HostFinding] = Field(default_factory=list)
    summary: ScanSummary
    generated_at: str
    report_url: Optional[str] = None


class ScanHistoryItem(BaseModel):
    scan_id: str
    target: str
    status: str
    generated_at: str
    open_ports_count: int
    vulnerability_count: int
