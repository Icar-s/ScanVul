import asyncio
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates

from app.models.schemas import ScanRequest, ScanResponse, ScanSummary
from app.scanner.nmap_scanner import scan_target
from app.services.report_generator import generate_pdf

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


def _history(request: Request) -> List[Dict[str, Any]]:
    history = getattr(request.app.state, "scan_history", None)
    if history is None:
        history = []
        request.app.state.scan_history = history
    return history


async def _run_scan(target: str, ports: str | None) -> ScanResponse:
    result = await asyncio.to_thread(scan_target, target, ports)
    scan_id = str(uuid.uuid4())[:8]
    result["scan_id"] = scan_id
    result["report_url"] = f"/api/report/{scan_id}"
    return ScanResponse(**result)


@router.get("/", response_class=HTMLResponse)
async def dashboard(request: Request) -> HTMLResponse:
    history = _history(request)
    latest_scan = history[-1] if history else None
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={"request": request, "latest_scan": latest_scan, "history": history},
    )


@router.post("/scan", response_class=HTMLResponse)
async def submit_scan(request: Request, target: str = Form(...), ports: str | None = Form(None)) -> HTMLResponse:
    response = await _run_scan(target, ports)
    history = _history(request)
    entry = response.model_dump()
    entry["open_ports_count"] = response.summary.open_ports_count
    entry["vulnerability_count"] = response.summary.vulnerability_count
    history.append(entry)
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "request": request,
            "latest_scan": response.model_dump(),
            "history": history,
        },
    )


@router.post("/api/scan", response_model=ScanResponse)
async def api_scan(payload: ScanRequest, request: Request) -> ScanResponse:
    response = await _run_scan(payload.target, payload.ports)
    entry = response.model_dump()
    entry["open_ports_count"] = response.summary.open_ports_count
    entry["vulnerability_count"] = response.summary.vulnerability_count
    _history(request).append(entry)
    return response


@router.get("/api/report/{scan_id}")
async def export_report(request: Request, scan_id: str) -> Response:
    history = _history(request)
    response = None
    for item in history:
        if item.get("scan_id") == scan_id:
            response = item
            break
    if response is None:
        return Response(status_code=404, content="Relatório não encontrado")
    pdf_bytes = generate_pdf(response)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=vulnscanner-{scan_id}.pdf"},
    )
