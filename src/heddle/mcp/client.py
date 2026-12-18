"""Heddle MCP client -- for agents that consume tools on other MCP servers.

Two layers:

* :class:`RemoteMCPSession` -- one long-lived MCP session to an upstream
  server. Stateful upstreams (a browser) keep their state per session, so
  the session must outlive a single call: opening a new connection per
  call would hand ``navigate`` and ``snapshot`` two different browsers.
* :class:`HeddleMCPClient` / :class:`AgentMesh` -- audited convenience
  wrappers used by agents that declare ``consumes``.

Policy enforcement for bridged tools lives in ``mcp/remote_bridge.py``;
this module only moves calls.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from typing import Any, Callable

from heddle.security.audit import get_audit_logger

logger = logging.getLogger(__name__)


class MCPClientError(Exception):
    """Error communicating with a remote MCP server."""


def _default_client_factory(uri: str) -> Any:
    from fastmcp import Client
    return Client(uri)


class RemoteMCPSession:
    """A persistent, serialized session to one upstream MCP server.

    * Connects lazily on first use and stays connected across calls.
    * Calls are serialized: a stateful upstream sees one call at a time.
    * A call that fails for any reason other than the upstream tool
      reporting an error drops the session. The failed call is NOT
      retried -- it may already have taken effect, and the upstream's
      state (the open page) is gone with the old session. The error says
      so, and the next call connects fresh.
    """

    def __init__(self, uri: str, client_factory: Callable[[str], Any] | None = None):
        self.uri = uri
        self._factory = client_factory or _default_client_factory
        self._client: Any = None
        self._lock: asyncio.Lock | None = None

    def _get_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    @property
    def connected(self) -> bool:
        return self._client is not None

    async def _ensure(self) -> Any:
        if self._client is None:
            client = self._factory(self.uri)
            try:
                await client.__aenter__()
            except Exception as exc:
                raise MCPClientError(f"Cannot connect to {self.uri}: {exc}") from exc
            self._client = client
            logger.info("MCP session opened: %s", self.uri)
        return self._client

    async def _drop(self) -> None:
        client, self._client = self._client, None
        if client is not None:
            try:
                await client.__aexit__(None, None, None)
            except Exception:  # already broken; nothing useful to do
                pass

    async def list_tools(self) -> list[Any]:
        async with self._get_lock():
            client = await self._ensure()
            try:
                return list(await client.list_tools())
            except Exception as exc:
                await self._drop()
                raise MCPClientError(f"Cannot list tools on {self.uri}: {exc}") from exc

    async def call(self, tool_name: str, arguments: dict[str, Any] | None = None) -> list[Any]:
        """Call a remote tool; return its content blocks (text, image, ...)."""
        from fastmcp.exceptions import ToolError

        async with self._get_lock():
            client = await self._ensure()
            try:
                result = await client.call_tool(tool_name, arguments or {})
            except ToolError as exc:
                # The upstream ran the tool and reported failure; session is fine.
                raise MCPClientError(f"{tool_name} failed on {self.uri}: {exc}") from exc
            except Exception as exc:
                await self._drop()
                raise MCPClientError(
                    f"Session to {self.uri} was lost during {tool_name} ({exc}). "
                    "Not retried; upstream state was reset and the next call "
                    "starts a fresh session."
                ) from exc
            content = getattr(result, "content", None)
            if content is None:
                return []
            return list(content) if isinstance(content, (list, tuple)) else [content]

    async def close(self) -> None:
        async with self._get_lock():
            await self._drop()


_sessions: dict[tuple[str, str], RemoteMCPSession] = {}


def get_session(agent_name: str, uri: str) -> RemoteMCPSession:
    """Return the shared session for (agent, upstream), creating it once.

    Keyed by agent so two agents bridging the same upstream never share
    upstream state such as a browser page.
    """
    key = (agent_name, uri)
    if key not in _sessions:
        _sessions[key] = RemoteMCPSession(uri)
    return _sessions[key]


# Heddle always passes these when set; everything else must be named.
_BASE_CHILD_ENV = ("PATH", "HOME")


def upstream_env(upstream: Any) -> dict[str, str]:
    """The environment Heddle hands to an ``mcp_upstreams`` child process.

    PATH, HOME, and the variables the config names. The MCP client library
    adds its own fixed baseline of session variables on top (USER, LOGNAME,
    SHELL and similar), and a runtime may set a few of its own (TERM,
    LC_CTYPE). Nothing else from Heddle's environment reaches the child;
    tests check the child's effective environment, not just this dict.

    Raises ConfigError if a ``required_env`` variable is unset or empty,
    so an upstream never starts without a setting its operator declared
    essential.
    """
    from heddle.config.loader import ConfigError
    missing = [name for name in upstream.required_env if not os.environ.get(name)]
    if missing:
        raise ConfigError(
            f"mcp_upstreams: required environment variable(s) {missing} not set; "
            f"refusing to start '{upstream.command}'")
    names = [*_BASE_CHILD_ENV, *upstream.env_passthrough, *upstream.required_env]
    return {name: os.environ[name] for name in names if name in os.environ}


def _stdio_client_factory(upstream: Any) -> Callable[[str], Any]:
    def factory(_label: str) -> Any:
        from fastmcp import Client
        from fastmcp.client.transports import StdioTransport
        return Client(StdioTransport(
            command=upstream.command, args=list(upstream.args),
            env=upstream_env(upstream), keep_alive=False))
    return factory


def get_upstream_session(agent_name: str, name: str, upstream: Any) -> RemoteMCPSession:
    """Return the shared stdio session for (agent, upstream name), creating it once.

    The child process is started on first use and lives as long as the
    session. It listens on no port: this session is the only way in.
    Required environment is checked here, when the agent is built, not
    on the first call.
    """
    upstream_env(upstream)  # every build, cached session or not
    label = f"stdio:{name}"
    key = (agent_name, label)
    fingerprint = _fingerprint(upstream)
    session = _sessions.get(key)
    if session is not None and getattr(session, "fingerprint", None) != fingerprint:
        logger.info("Upstream %s for %s changed; replacing its session", name, agent_name)
        _retire(agent_name, session)
        session = None
    if session is None:
        session = RemoteMCPSession(label, client_factory=_stdio_client_factory(upstream))
        session.fingerprint = fingerprint
        _sessions[key] = session
    return session


def _fingerprint(upstream: Any) -> tuple:
    """Everything that decides which process an upstream session talks to."""
    return (upstream.command, tuple(upstream.args),
            tuple(upstream.env_passthrough), tuple(upstream.required_env))


# Sessions replaced while connected and not yet closed: (agent name, session).
_retired: list[tuple[str, RemoteMCPSession]] = []
_closing: set[Any] = set()


def _retire(agent_name: str, session: RemoteMCPSession) -> None:
    """Close a replaced session now if a loop is running, else at shutdown."""
    if not session.connected:
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        _retired.append((agent_name, session))
        return
    task = loop.create_task(session.close())
    _closing.add(task)
    task.add_done_callback(_closing.discard)


async def close_sessions(agent_names: set[str] | None = None) -> None:
    """Close upstream sessions (and so stop stdio children) for these agents.

    ``None`` closes every session in the process. Sessions stay registered
    and reconnect on the next call, so this is safe to call more than once.
    """
    targets = [s for (agent, _), s in list(_sessions.items())
               if agent_names is None or agent in agent_names]
    keep: list[tuple[str, RemoteMCPSession]] = []
    for agent, session in _retired:
        if agent_names is None or agent in agent_names:
            targets.append(session)
        else:
            keep.append((agent, session))
    _retired[:] = keep
    for session in targets:
        try:
            await session.close()
        except Exception as exc:  # shutdown must not stop at the first failure
            logger.warning("Error closing MCP session %s: %s", session.uri, exc)


def upstream_lifespan(agent_names: set[str] | None = None) -> Callable[[Any], Any]:
    """A server lifespan that closes these agents' upstream sessions on shutdown.

    Passed to FastMCP so a graceful stop ends stdio children explicitly.
    An abrupt stop (SIGKILL) cannot run this; then the child's stdin
    closes and it is expected to exit on end-of-input.
    """
    @contextlib.asynccontextmanager
    async def lifespan(_server: Any = None):
        try:
            yield {}
        finally:
            await close_sessions(agent_names)
    return lifespan


class HeddleMCPClient:
    """Audited client for calling tools on another Heddle agent or MCP server."""

    def __init__(self, agent_name: str, target_uri: str):
        """Initialize client.

        Args:
            agent_name: Name of the calling agent (for audit).
            target_uri: MCP server URI (e.g. http://localhost:8200/mcp).
        """
        self.agent_name = agent_name
        self.target_uri = target_uri
        self._audit = get_audit_logger()
        self._session = RemoteMCPSession(target_uri)
        self._tools_cache: list[dict] | None = None

    async def list_tools(self) -> list[dict[str, Any]]:
        """List available tools on the remote MCP server."""
        if self._tools_cache is None:
            tools = await self._session.list_tools()
            self._tools_cache = [
                {"name": t.name, "description": t.description} for t in tools
            ]
        return self._tools_cache

    async def call_tool(self, tool_name: str, arguments: dict[str, Any] | None = None) -> str:
        """Call a tool on the remote MCP server; return its text content."""
        import time
        start = time.monotonic()
        arguments = arguments or {}
        try:
            blocks = await self._session.call(tool_name, arguments)
        except MCPClientError as exc:
            self._audit.log_tool_call(
                self.agent_name, f"remote:{tool_name}",
                parameters=arguments, result_status="error",
                error=str(exc), duration_ms=(time.monotonic() - start) * 1000,
            )
            raise
        self._audit.log_tool_call(
            self.agent_name, f"remote:{tool_name}",
            parameters=arguments, result_status="success",
            duration_ms=(time.monotonic() - start) * 1000,
        )
        return "\n".join(
            b.text for b in blocks if isinstance(getattr(b, "text", None), str)
        )

    async def close(self) -> None:
        await self._session.close()


class AgentMesh:
    """Manages connections to multiple Heddle agents.

    Created from an agent's 'consumes' list. Provides a unified
    interface for calling any tool on any connected agent.
    """

    def __init__(self, agent_name: str):
        self.agent_name = agent_name
        self._clients: dict[str, HeddleMCPClient] = {}

    def connect(self, uri: str, tool_filter: list[str] | None = None) -> None:
        """Register a connection to a remote MCP server."""
        self._clients[uri] = HeddleMCPClient(self.agent_name, uri)
        logger.info("Agent %s connected to %s", self.agent_name, uri)

    async def list_all_tools(self) -> dict[str, list[dict]]:
        """List tools across all connected servers."""
        result = {}
        for uri, client in self._clients.items():
            try:
                tools = await client.list_tools()
                result[uri] = tools
            except MCPClientError as exc:
                result[uri] = [{"error": str(exc)}]
        return result

    async def call(self, uri: str, tool_name: str, arguments: dict | None = None) -> str:
        """Call a tool on a specific connected server."""
        if uri not in self._clients:
            raise MCPClientError(f"Not connected to {uri}")
        return await self._clients[uri].call_tool(tool_name, arguments)

    async def find_and_call(self, tool_name: str, arguments: dict | None = None) -> str:
        """Find a tool by name across all connections and call it.

        Searches all connected servers for the tool. Useful when the
        caller doesn't know which server hosts the tool.
        """
        for uri, client in self._clients.items():
            tools = await client.list_tools()
            if any(t["name"] == tool_name for t in tools):
                return await client.call_tool(tool_name, arguments)
        raise MCPClientError(f"Tool '{tool_name}' not found on any connected server")

    @property
    def connections(self) -> list[str]:
        return list(self._clients.keys())
