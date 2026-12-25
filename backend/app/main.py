"""FastAPI entry point for the AGENT ZERO runtime security gateway."""

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse

from app.api.routes import router

app = FastAPI(
    title="AGENT ZERO",
    description=(
        "A deterministic runtime security gateway for tool-using AI agents. "
        "All demo tools are simulated and do not access real resources."
    ),
    version="0.1.0",
)

app.include_router(router)


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    """Serve the interactive judge/demo dashboard."""
    return FileResponse(Path(__file__).with_name("dashboard.html"))


@app.get("/health", tags=["system"])
def health() -> dict[str, str]:
    """Return service health and version."""
    return {"status": "ok", "service": "agent-zero", "version": "0.1.0"}
