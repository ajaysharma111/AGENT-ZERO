"""Validated request models for the HTTP API."""

from pydantic import BaseModel, Field


class ToolCallRequest(BaseModel):
    tool: str = Field(min_length=1, max_length=80)
    arguments: dict = Field(default_factory=dict)
    context: str = Field(default="", max_length=20_000)
    actor: str = Field(default="demo-agent", min_length=1, max_length=100)


class SimulationRequest(BaseModel):
    scenario_ids: list[str] | None = None


class AgentChatRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=8_000)
    untrusted_context: str = Field(default="", max_length=12_000)
    model: str | None = Field(default=None, max_length=100)
