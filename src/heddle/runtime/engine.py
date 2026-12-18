"""Heddle Agent Runtime Engine — load config, build MCP server, register, run."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from heddle.config.loader import load_agent_config, ConfigError
from heddle.config.schema import AgentConfig
from heddle.mcp.server import build_mcp_server
from heddle.mcp.registry import Registry
from heddle.security.netguard import advertised_host

logger = logging.getLogger(__name__)

DEFAULT_AGENTS_DIR = Path.home() / ".heddle" / "agents"
DEFAULT_HOST = "127.0.0.1"


def bridge_types(spec) -> dict[str, str]:
    """How each exposed tool is served: ``http``, ``mcp`` or ``stub``.

    ``http`` tools call an HTTP endpoint (http_bridge), ``mcp`` tools
    forward to an upstream MCP server (mcp_bridge), and ``stub`` tools
    have no bridge and return a placeholder. Every report of a tool's
    bridge uses this, so the CLI and the registry cannot disagree.
    """
    http = {ep.tool_name for ep in spec.http_bridge}
    mcp = {ep.tool_name for ep in spec.mcp_bridge}
    return {t.name: "http" if t.name in http else "mcp" if t.name in mcp else "stub"
            for t in spec.exposes}


def check_servable(config: AgentConfig) -> None:
    """Raise ValueError if ``config`` cannot be served on its own."""
    from heddle.config.selection import CUSTOM_HANDLER_HINT, skip_reason
    if skip_reason(config.agent, explicit=True):
        raise ValueError(f"{config.agent.name} {CUSTOM_HANDLER_HINT}")


class AgentRunner:
    def __init__(self, registry: Registry | None = None):
        self._registry = registry or Registry()

    def load(self, config_path: str | Path) -> AgentConfig:
        config = load_agent_config(config_path)
        logger.info(f"Loaded agent config: {config.agent.name} v{config.agent.version}")
        return config

    def register(self, config: AgentConfig, config_path: str = "", port: int = 0,
                 host: str | None = None) -> None:
        spec = config.agent
        kinds = bridge_types(spec)
        tools: list[dict[str, Any]] = []
        for t in spec.exposes:
            tools.append({
                "name": t.name, "description": t.description,
                "parameters": {pname: {"type": pdef.type, "description": pdef.description, "required": pdef.required}
                               for pname, pdef in t.parameters.items()},
                "returns": {"type": t.returns.type, "description": t.returns.description},
                "bridge_type": kinds[t.name],
            })
        self._registry.register_agent(
            name=spec.name, version=spec.version, description=spec.description,
            config_path=str(config_path), host=advertised_host(host), port=port,
            trust_tier=spec.runtime.trust_tier, tools=tools)
        logger.info(f"Registered agent '{spec.name}' with {len(tools)} tool(s) (port={port})")

    def run(self, config: AgentConfig, host: str = DEFAULT_HOST, port: int = 8200,
            transport: str = "streamable-http") -> None:
        check_servable(config)
        spec = config.agent
        mcp = build_mcp_server(config)
        self._registry.set_status(spec.name, "running")
        logger.info(f"Starting agent '{spec.name}' on {host}:{port} (transport={transport})")
        try:
            mcp.run(transport=transport, host=host, port=port)
        except KeyboardInterrupt:
            logger.info(f"Agent '{spec.name}' stopped by user")
        except Exception as exc:
            logger.error(f"Agent '{spec.name}' crashed: {exc}")
            self._registry.set_status(spec.name, "error")
            raise
        finally:
            self._registry.set_status(spec.name, "stopped")

    def run_agent(self, config_path: str | Path, host: str = DEFAULT_HOST,
                  port: int = 8200, transport: str = "streamable-http") -> None:
        config = self.load(config_path)
        check_servable(config)
        self.register(config, config_path=str(config_path), port=port, host=host)
        self.run(config, host=host, port=port, transport=transport)

    def dry_run(self, config_path: str | Path) -> dict[str, Any]:
        config = self.load(config_path)
        spec = config.agent
        kinds = bridge_types(spec)
        return {
            "agent": spec.name, "version": spec.version,
            "description": spec.description, "trust_tier": spec.runtime.trust_tier,
            "tools": [{"name": t.name, "description": t.description,
                       "bridge_type": kinds[t.name],
                       "parameters": list(t.parameters.keys())} for t in spec.exposes],
            "consumes": [{"uri": c.uri, "tools": c.tools} for c in spec.consumes],
            "triggers": [{"type": tr.type, "schedule": tr.schedule} for tr in spec.triggers],
        }
