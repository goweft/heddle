"""Pydantic v2 models for Heddle agent YAML configuration.

Every agent in Heddle is defined by a YAML config file validated against
these models.  The schema is designed to be AI-generatable -- an LLM can
produce a valid config from a natural-language description.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ModelProvider(str, Enum):
    ollama = "ollama"
    nexus = "nexus"
    anthropic = "anthropic"
    openai = "openai"
    none = "none"

class SandboxType(str, Enum):
    docker = "docker"
    gvisor = "gvisor"
    none = "none"

class TrustTier(int, Enum):
    observer = 1
    worker = 2
    operator = 3
    privileged = 4

class AccessMode(str, Enum):
    read = "read"
    write = "write"

class TriggerType(str, Enum):
    cron = "cron"
    on_demand = "on_demand"
    webhook = "webhook"


class _StrictBase(BaseModel):
    """Shared base: unknown keys are a validation error, not a silent no-op.

    A misspelled key such as ``escalation_rule:`` or ``trust_teir:`` must fail
    at load time. Otherwise the config author believes a control is configured
    when the runtime has quietly discarded it.
    """

    model_config = ConfigDict(extra="forbid")


class ModelConfig(_StrictBase):
    provider: ModelProvider = ModelProvider.none
    model: str = ""
    temperature: float = Field(default=0.3, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, gt=0)
    system_prompt: str = ""
    model_config = ConfigDict(use_enum_values=True)


class ParameterDef(_StrictBase):
    type: str = "string"
    description: str = ""
    required: bool = True
    default: Any = None
    enum: list[str] | None = None
    max_length: int | None = Field(
        default=None, ge=1, le=50_000,
        description="Per-parameter string length cap; overrides the 10,000 default, hard ceiling 50,000",
    )


class ReturnDef(_StrictBase):
    type: str = "string"
    description: str = ""
    items: dict[str, str] | None = None


class ConsumedTool(_StrictBase):
    uri: str = Field(..., description="MCP server URI")
    tools: list[str] = Field(default_factory=list)


class ExposedTool(_StrictBase):
    name: str = Field(..., min_length=1, max_length=64)
    description: str = ""
    access: AccessMode = Field(default=AccessMode.read, description="read = safe to call anytime, write = modifies state")
    parameters: dict[str, ParameterDef] = Field(default_factory=dict)
    returns: ReturnDef = Field(default_factory=ReturnDef)
    model_config = ConfigDict(use_enum_values=True)

    @field_validator("name")
    @classmethod
    def validate_tool_name(cls, v: str) -> str:
        if not v.replace("_", "").replace("-", "").isalnum():
            raise ValueError(f"Tool name must be alphanumeric with _ or -: {v!r}")
        return v


class HttpEndpoint(_StrictBase):
    tool_name: str = Field(..., description="Which exposed tool this endpoint backs")
    method: Literal["GET", "POST", "PUT", "DELETE", "PATCH"] = "GET"
    url: str = Field(..., description="Full URL template")
    headers: dict[str, str] = Field(default_factory=dict)
    body_template: dict[str, Any] | None = None
    query_params: dict[str, str] = Field(default_factory=dict)
    response_path: str | None = None


class McpUpstream(_StrictBase):
    """An upstream MCP server Heddle starts as a child process (stdio).

    The child opens no port, so its tools are reachable only through the
    agent's policy pipeline. ``command`` and ``args`` are an argument
    vector, never a shell string. Heddle passes the child PATH, HOME and
    the variables named below; the MCP client library adds a fixed baseline
    of session variables (USER, LOGNAME, SHELL and similar). Nothing else
    from Heddle's environment reaches the child.
    """
    command: str = Field(..., min_length=1, description="Program to run, resolved on PATH")
    args: list[str] = Field(default_factory=list, description="Arguments, one per item (no shell)")
    env_passthrough: list[str] = Field(
        default_factory=list,
        description="Environment variables copied to the child when set")
    required_env: list[str] = Field(
        default_factory=list,
        description="Environment variables that must be set; the agent refuses to start "
                    "without them. Also copied to the child.")


class McpEndpoint(_StrictBase):
    """Backs an exposed tool with a tool on an upstream MCP server.

    Exactly one of ``uri`` (a server already listening) or ``upstream``
    (a child process declared in ``mcp_upstreams``) must be set.
    """
    tool_name: str = Field(..., description="Which exposed tool this endpoint backs")
    uri: str | None = Field(default=None, description="Upstream MCP server URI (streamable HTTP)")
    upstream: str | None = Field(
        default=None, description="Name of an mcp_upstreams entry (child process over stdio)")
    remote_tool: str | None = Field(
        default=None, description="Tool name on the upstream; defaults to tool_name")
    url_params: list[str] = Field(
        default_factory=list,
        description="Parameters holding URLs; each must be http(s) to a public address")
    fixed_args: dict[str, Any] = Field(
        default_factory=dict,
        description="Arguments always sent to the upstream; callers cannot set or override them")
    max_response_chars: int = Field(
        default=50_000, ge=1, le=500_000,
        description="Cap on text returned from the upstream per call")


class TriggerConfig(_StrictBase):
    type: TriggerType
    schedule: str | None = None
    webhook_path: str | None = None
    model_config = ConfigDict(use_enum_values=True)



class EscalationRuleConfig(_StrictBase):
    """Declarative escalation rule — holds tool calls for review when conditions match."""
    name: str = Field(..., description="Rule identifier")
    reason: str = Field(default="", description="Why this rule exists")
    tool: str | None = Field(default=None, description="Glob pattern for tool names (e.g. 'delete_*')")
    param_gt: dict[str, float] = Field(default_factory=dict, description="Parameter > threshold triggers hold")
    param_eq: dict[str, str] = Field(default_factory=dict, description="Parameter == value triggers hold")
    param_contains: dict[str, str] = Field(default_factory=dict, description="Parameter contains substring triggers hold")
    access: str | None = Field(default=None, description="Match tools with this access mode ('write')")


class RuntimeConfig(_StrictBase):
    sandbox: SandboxType = SandboxType.none
    trust_tier: TrustTier = TrustTier.worker
    max_execution_time: str = "30s"
    isolated: bool = Field(
        default=False,
        description="Never loaded into the unified mesh; served only when named with heddle-mesh --only")
    env: dict[str, str] = Field(default_factory=dict)
    model_config = ConfigDict(use_enum_values=True)


class AgentSpec(_StrictBase):
    name: str = Field(..., min_length=1, max_length=64)
    version: str = "1.0.0"
    description: str = ""
    model: ModelConfig = Field(default_factory=ModelConfig)
    consumes: list[ConsumedTool] = Field(default_factory=list)
    exposes: list[ExposedTool] = Field(default_factory=list)
    http_bridge: list[HttpEndpoint] = Field(default_factory=list)
    mcp_bridge: list[McpEndpoint] = Field(default_factory=list)
    mcp_upstreams: dict[str, McpUpstream] = Field(default_factory=dict)
    runtime: RuntimeConfig = Field(default_factory=RuntimeConfig)
    triggers: list[TriggerConfig] = Field(default_factory=list)
    escalation_rules: list[EscalationRuleConfig] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def validate_agent_name(cls, v: str) -> str:
        if not v.replace("_", "").replace("-", "").isalnum():
            raise ValueError(f"Agent name must be alphanumeric with _ or -: {v!r}")
        return v


class AgentConfig(_StrictBase):
    agent: AgentSpec
