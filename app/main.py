from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.api.routes import router

app = FastAPI(
    title="VulnScanner",
    version="1.0.0",
    description="Dashboard simples para varreduras de rede com Nmap e análise de vulnerabilidades.",
)

app.state.scan_history = []
app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")
app.include_router(router)
