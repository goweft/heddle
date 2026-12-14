"""Which shipped agents each launcher serves by default.

Shared by the stdio mesh (heddle-mesh) and the HTTP multi-agent runner
(heddle mesh) so the two launchers cannot drift apart.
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
