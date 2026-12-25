"""API routes for policy inspection, tool calls, simulation, and audit."""

from fastapi import APIRouter, HTTPException, Query

from app.api.schemas import SimulationRequest, ToolCallRequest
from app.gateway.interceptor import SecurityGateway
from app.security.policy_engine import DEFAULT_POLICY
from app.simulator.scenarios import SCENARIOS, run_scenarios

router = APIRouter(prefix="/api/v1")
gateway = SecurityGateway()


@router.get("/policies", tags=["security"])
def get_policies() -> dict:
    """Return the active deterministic policy configuration."""
    return DEFAULT_POLICY.model_dump()


@router.post("/tool-calls", tags=["gateway"])
def submit_tool_call(request: ToolCallRequest) -> dict:
    """Inspect a proposed tool call and execute it only if explicitly allowed."""
    return gateway.handle(
        tool=request.tool,
        arguments=request.arguments,
        context=request.context,
        actor=request.actor,
    )


@router.post("/simulate", tags=["simulation"])
def simulate(request: SimulationRequest | None = None) -> dict:
    """Run safe, predefined scenarios against mock tools."""
    selected = request.scenario_ids if request else None
    try:
        results = run_scenarios(gateway, selected)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"count": len(results), "results": results}


@router.get("/audit", tags=["audit"])
def get_audit(limit: int = Query(default=50, ge=1, le=200)) -> dict:
    """Return the most recent in-memory audit events."""
    events = gateway.audit_events[-limit:]
    return {"count": len(events), "events": [event.model_dump(mode="json") for event in events]}


@router.get("/scenarios", tags=["simulation"])
def list_scenarios() -> dict:
    """List available safe simulation scenarios."""
    return {"scenarios": SCENARIOS}
