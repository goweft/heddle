"""Which agents each launcher serves.

One rule shared by every launcher -- heddle-mesh (stdio), heddle mesh
(HTTP, one server per agent) and heddle run (one agent) -- so they cannot
drift apart.
"""

# Configs kept in agents/ but not served by default.
DISABLED_AGENTS = frozenset({
    "uptime-kuma-bridge",   # WebSocket API, not REST
    "gitea-bridge",         # Wrong URLs, superseded by gitea-api-bridge
})

# Agents whose tools are Python handlers registered by the unified stdio
# mesh. Their YAML carries policy only; served alone they would be stubs.
CUSTOM_HANDLER_AGENTS = frozenset({
    "daily-ops",
    "vram-orchestrator",
})

CUSTOM_HANDLER_HINT = "uses custom handlers and is served only by the unified heddle-mesh (stdio)"


def skip_reason(spec, *, explicit: bool) -> str | None:
    """Why a launcher should not serve ``spec`` as a config-driven server, or None.

    ``explicit=True``: the operator named this agent (heddle run,
    heddle-mesh --only, MultiAgentRunner.add). Isolated and disabled
    agents are allowed -- naming them is how they are meant to be served --
    but custom handler agents are refused, because only the unified stdio
    mesh registers their real handlers.

    ``explicit=False``: a launcher is loading a whole directory. Isolated,
    disabled and custom handler agents are all skipped.
    """
    if not explicit:
        if spec.runtime.isolated:
            return "isolated"
        if spec.name in DISABLED_AGENTS:
            return "disabled"
    if spec.name in CUSTOM_HANDLER_AGENTS:
        return "custom handlers"
    return None
