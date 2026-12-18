"""MCP bridge -- expose tools from an upstream MCP server through ToolPolicy.

The counterpart of the HTTP bridge for upstreams that already speak MCP
(e.g. a Playwright MCP server). An agent config lists each tool in
``exposes`` and maps it to a remote tool in ``mcp_bridge``. Consequences
of that shape:

* Only tools written into the config are reachable. Whatever else the
  upstream offers (code-execution tools, for instance) does not exist as
  far as callers of this agent are concerned.
* Only declared parameters are forwarded. The validator drops the rest,
  so an upstream parameter such as ``filename`` cannot be reached unless
  the config names it.
* Every call runs the same pipeline as every other Heddle tool: rate
  limit -> access mode -> escalation -> validation -> execute -> audit.

An endpoint reaches its upstream one of two ways. ``uri`` connects to a
server that is already listening; anything else that can reach that
address gets the upstream's full tool set, so the filter above holds
only for calls made through Heddle. ``upstream`` names an
``mcp_upstreams`` entry that Heddle starts as a child process over
stdio; it opens no port, so this agent is the only way to its tools.
"""

from __future__ import annotations

import inspect
import logging
from typing import Any

from heddle.config.schema import ExposedTool, McpEndpoint
from heddle.mcp.client import RemoteMCPSession, get_session, get_upstream_session
from heddle.mcp.pipeline import ToolPolicy, schema_for
from heddle.security.netguard import UrlNotAllowed, check_public_url
from heddle.security.validation import ValidationError

logger = logging.getLogger(__name__)

_PY_TYPES = {
    "string": str, "str": str,
    "integer": int, "int": int,
    "number": float, "float": float,
    "boolean": bool, "bool": bool,
    "array": list, "object": dict,
}

_TRUNCATION_NOTE = "\n\n[heddle: response truncated at {limit} characters]"


def _shape_result(blocks: list[Any], limit: int) -> Any:
    """Turn upstream content blocks into a handler return value.

    Text blocks are joined and capped at ``limit`` characters. Non-text
    blocks (screenshots) are passed through unchanged after the text.
    Returns a plain string when there is only text.
    """
    texts: list[str] = []
    others: list[Any] = []
    for block in blocks:
        text = getattr(block, "text", None)
        if isinstance(text, str):
            texts.append(text)
        else:
            others.append(block)
    joined = "\n".join(texts)
    if len(joined) > limit:
        joined = joined[:limit] + _TRUNCATION_NOTE.format(limit=limit)
    if not others:
        return joined
    from mcp.types import TextContent
    head = [TextContent(type="text", text=joined)] if joined else []
    return head + others


def build_mcp_handler(
    tool: ExposedTool, endpoint: McpEndpoint, agent_name: str,
    trust=None, audit=None, validator=None, rate_limiter=None, escalation=None,
    session: RemoteMCPSession | None = None,
    upstreams: dict[str, Any] | None = None,
) -> Any:
    """Build the async handler for one MCP-bridged tool."""
    remote_tool = endpoint.remote_tool or tool.name
    if session is not None:
        _session = session
    elif endpoint.upstream:
        _session = get_upstream_session(
            agent_name, endpoint.upstream, (upstreams or {})[endpoint.upstream])
    else:
        _session = get_session(agent_name, endpoint.uri)

    policy = ToolPolicy(
        agent_name=agent_name, tool_name=tool.name,
        access=getattr(tool, "access", "read"),
        trust=trust, audit=audit, validator=validator,
        rate_limiter=rate_limiter, escalation=escalation,
        tool_schema=schema_for(tool) if tool.parameters else None,
    )

    async def _executor(params: dict[str, Any]) -> Any:
        args = {k: v for k, v in params.items() if v is not None}
        for pname in endpoint.url_params:
            if pname in args:
                try:
                    check_public_url(args[pname])
                except UrlNotAllowed as exc:
                    raise ValidationError(agent_name, tool.name, pname, str(exc)) from exc
        args.update(endpoint.fixed_args)
        blocks = await _session.call(remote_tool, args)
        return _shape_result(blocks, endpoint.max_response_chars)

    sig_params: list[inspect.Parameter] = []
    annotations: dict[str, Any] = {}
    for pname, pdef in tool.parameters.items():
        py_type = _PY_TYPES.get(pdef.type, str)
        if not pdef.required or pdef.default is not None:
            anno: Any = py_type | None
            sig_params.append(inspect.Parameter(
                pname, inspect.Parameter.KEYWORD_ONLY,
                default=pdef.default, annotation=anno))
        else:
            anno = py_type
            sig_params.append(inspect.Parameter(
                pname, inspect.Parameter.KEYWORD_ONLY, annotation=anno))
        annotations[pname] = anno
    # No return annotation: results may be text or text plus image blocks.
    _sig = inspect.Signature(sig_params)

    async def handler(**kwargs: Any) -> Any:
        bound = _sig.bind(**kwargs)
        bound.apply_defaults()
        return await policy.dispatch(dict(bound.arguments), _executor)

    handler.__name__ = tool.name
    handler.__qualname__ = tool.name
    handler.__doc__ = (
        tool.description.strip() if tool.description else f"Heddle tool: {tool.name}"
    )
    handler.__signature__ = _sig
    handler.__annotations__ = annotations
    return handler


def register_mcp_tool(mcp, tool, endpoint, agent_name, trust, audit,
                      validator=None, rate_limiter=None, escalation=None,
                      upstreams=None) -> None:
    handler = build_mcp_handler(tool, endpoint, agent_name, trust, audit,
                                validator, rate_limiter, escalation,
                                upstreams=upstreams)
    mcp.add_tool(handler)
    logger.info("Registered MCP-bridged tool: %s -> %s on %s",
                tool.name, endpoint.remote_tool or tool.name,
                endpoint.uri or f"stdio:{endpoint.upstream}")
