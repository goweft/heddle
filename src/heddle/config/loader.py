"""Load and validate Heddle agent YAML configs."""

from __future__ import annotations

from pathlib import Path
from typing import Union

import yaml
from pydantic import ValidationError

from heddle.config.schema import AgentConfig


class ConfigError(Exception):
    """Raised when an agent config is invalid."""


def load_agent_config(path: Union[str, Path]) -> AgentConfig:
    """Load an agent YAML config and return a validated AgentConfig."""
    path = Path(path)
    if not path.exists():
        raise ConfigError(f"Config file not found: {path}")
    if not path.suffix in (".yaml", ".yml"):
        raise ConfigError(f"Config must be .yaml or .yml: {path}")

    try:
        raw = yaml.safe_load(path.read_text())
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ConfigError(f"Config must be a YAML mapping, got {type(raw).__name__}")

    return validate_config(raw, source=str(path))


def validate_config(data: dict, source: str = "<unknown>") -> AgentConfig:
    """Validate a parsed dict against the AgentConfig schema."""
    try:
        config = AgentConfig.model_validate(data)
    except ValidationError as exc:
        lines = [f"Config validation failed ({source}):"]
        for err in exc.errors():
            loc = " -> ".join(str(p) for p in err["loc"])
            lines.append(f"  * {loc}: {err['msg']}")
        raise ConfigError("\n".join(lines)) from exc

    exposed_names = {t.name for t in config.agent.exposes}
    for ep in config.agent.http_bridge:
        if ep.tool_name not in exposed_names:
            raise ConfigError(
                f"http_bridge references tool '{ep.tool_name}' "
                f"which is not in exposes. Available: {exposed_names}"
            )

    exposed = {t.name: t for t in config.agent.exposes}
    http_backed = {ep.tool_name for ep in config.agent.http_bridge}
    seen_mcp: set[str] = set()
    for mep in config.agent.mcp_bridge:
        if mep.tool_name not in exposed:
            raise ConfigError(
                f"mcp_bridge references tool '{mep.tool_name}' "
                f"which is not in exposes. Available: {exposed_names}"
            )
        if mep.tool_name in http_backed or mep.tool_name in seen_mcp:
            raise ConfigError(
                f"Tool '{mep.tool_name}' has more than one bridge; "
                f"a tool is backed by exactly one http_bridge or mcp_bridge entry."
            )
        seen_mcp.add(mep.tool_name)
        if bool(mep.uri) == bool(mep.upstream):
            raise ConfigError(
                f"mcp_bridge '{mep.tool_name}': set exactly one of 'uri' or 'upstream'."
            )
        if mep.upstream and mep.upstream not in config.agent.mcp_upstreams:
            raise ConfigError(
                f"mcp_bridge '{mep.tool_name}': upstream '{mep.upstream}' is not "
                f"declared in mcp_upstreams. Available: {sorted(config.agent.mcp_upstreams)}"
            )
        declared = set(exposed[mep.tool_name].parameters)
        unknown = [p for p in mep.url_params if p not in declared]
        if unknown:
            raise ConfigError(
                f"mcp_bridge '{mep.tool_name}': url_params {unknown} are not "
                f"declared parameters of the tool."
            )
        overlap = sorted(declared & set(mep.fixed_args))
        if overlap:
            raise ConfigError(
                f"mcp_bridge '{mep.tool_name}': fixed_args {overlap} are also "
                f"declared parameters; a fixed argument cannot be caller-settable."
            )

    # A generated config must not be able to start a local program.
    if source == "<generated>" and config.agent.mcp_upstreams:
        raise ConfigError(
            "Generated configs may not declare mcp_upstreams: they start local "
            "programs. Add one by hand after review."
        )

    # Access mode vs trust tier validation
    for tool in config.agent.exposes:
        if tool.access == "write" and config.agent.runtime.trust_tier == 1:
            raise ConfigError(
                f"Tool '{tool.name}' is declared as 'write' but agent "
                f"'{config.agent.name}' is T1 (observer/read-only). "
                f"Either change the tool to access: read or upgrade the trust tier."
            )

    # T4 (privileged) cannot opt out of sandboxing.
    # MILESTONE-v0.2.md Pillar 1 DoD; ADR-004 §5.
    if (
        config.agent.runtime.trust_tier == 4
        and config.agent.runtime.sandbox == "none"
    ):
        raise ConfigError(
            f"Agent '{config.agent.name}' has trust_tier: 4 (privileged) but "
            f"runtime.sandbox is 'none'. Privileged tier cannot opt out of "
            f"sandboxing; set runtime.sandbox: docker."
        )

    return config


def discover_configs(directory: Union[str, Path]) -> list[Path]:
    """Find all .yaml/.yml agent configs in a directory."""
    d = Path(directory)
    if not d.is_dir():
        return []
    configs = []
    for ext in ("*.yaml", "*.yml"):
        configs.extend(d.glob(ext))
    return sorted(configs)
