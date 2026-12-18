"""Tests for the MCP bridge: schema, persistent session, policy routing, URL guard."""
from types import SimpleNamespace

import pytest

from heddle.config.loader import ConfigError, validate_config
from heddle.mcp.client import MCPClientError, RemoteMCPSession, get_session
from heddle.mcp.remote_bridge import build_mcp_handler
from heddle.security.netguard import UrlNotAllowed, check_public_url
from heddle.security.trust import TrustEnforcer, TrustViolation
from heddle.security.validation import InputValidator, ValidationError

# Built at runtime so the tree holds no literal private-range address.
PRIVATE_V4 = ".".join(["10", "0", "0", "5"])
LAN_V4 = ".".join(["192", "168", "7", "20"])

BROWSER_YAML = """
agent:
  name: pw
  description: "test browser agent"
  exposes:
    - name: browser_navigate
      access: read
      parameters:
        url: {type: string, required: true, max_length: 2048}
    - name: browser_snapshot
      access: read
  mcp_bridge:
    - tool_name: browser_navigate
      uri: "http://127.0.0.1:8931/mcp"
      url_params: [url]
    - tool_name: browser_snapshot
      uri: "http://127.0.0.1:8931/mcp"
  runtime:
    trust_tier: 1
    isolated: true
"""


def _cfg(**agent_overrides):
    agent = {
        "name": "pw",
        "exposes": [
            {"name": "nav", "parameters": {"url": {"type": "string"}}},
        ],
        "mcp_bridge": [{"tool_name": "nav", "uri": "http://127.0.0.1:8931/mcp"}],
    }
    agent.update(agent_overrides)
    return {"agent": agent}


# ── Schema / loader ──────────────────────────────────────────────────

def test_schema_accepts_mcp_bridge():
    spec = validate_config(_cfg()).agent
    assert spec.mcp_bridge[0].remote_tool is None
    assert spec.mcp_bridge[0].max_response_chars == 50_000
    assert spec.runtime.isolated is False


def test_schema_rejects_unknown_mcp_bridge_key():
    bad = _cfg(mcp_bridge=[{"tool_name": "nav", "uri": "http://x/mcp", "urlparams": ["url"]}])
    with pytest.raises(ConfigError):
        validate_config(bad)


def test_loader_rejects_unexposed_tool():
    bad = _cfg(mcp_bridge=[{"tool_name": "browser_evaluate", "uri": "http://x/mcp"}])
    with pytest.raises(ConfigError, match="not in exposes"):
        validate_config(bad)


def test_loader_rejects_double_bridge():
    bad = _cfg(http_bridge=[{"tool_name": "nav", "url": "https://example.com"}])
    with pytest.raises(ConfigError, match="more than one bridge"):
        validate_config(bad)


def test_loader_rejects_undeclared_url_param():
    bad = _cfg(mcp_bridge=[{"tool_name": "nav", "uri": "http://x/mcp", "url_params": ["href"]}])
    with pytest.raises(ConfigError, match="url_params"):
        validate_config(bad)


def test_loader_rejects_fixed_arg_that_is_caller_settable():
    bad = _cfg(mcp_bridge=[{"tool_name": "nav", "uri": "http://x/mcp",
                            "fixed_args": {"url": "https://example.com"}}])
    with pytest.raises(ConfigError, match="fixed_args"):
        validate_config(bad)


# ── URL guard ────────────────────────────────────────────────────────

@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8931/mcp",
    "http://localhost:8080/",
    "http://gitea.localhost/",
    "http://169.254.169.254/latest/meta-data/",
    f"http://{PRIVATE_V4}/",
    f"http://{LAN_V4}:8080/admin",
    "http://[::1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://0.0.0.0/",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "chrome://settings",
    "example.com",
    "https://user:pw@example.com/",
    "",
])
def test_guard_blocks(url):
    with pytest.raises(UrlNotAllowed):
        check_public_url(url, resolver=lambda h: ["93.184.216.34"])


def test_guard_allows_public_literal_and_hostname():
    check_public_url("https://93.184.216.34/")
    check_public_url("https://example.com/a?b=c", resolver=lambda h: ["93.184.216.34"])


def test_guard_blocks_hostname_resolving_to_internal():
    with pytest.raises(UrlNotAllowed, match="non-public"):
        check_public_url("https://evil.example/", resolver=lambda h: ["93.184.216.34", LAN_V4])


def test_guard_fails_closed_on_resolution_error():
    def boom(host):
        raise OSError("no dns")
    with pytest.raises(UrlNotAllowed, match="could not be resolved"):
        check_public_url("https://nope.example/", resolver=boom)


# ── Persistent session ───────────────────────────────────────────────

class FakeClient:
    instances: list["FakeClient"] = []

    def __init__(self, uri):
        self.uri = uri
        self.entered = 0
        self.exited = 0
        self.calls = []
        self.fail_next: Exception | None = None
        FakeClient.instances.append(self)

    async def __aenter__(self):
        self.entered += 1
        return self

    async def __aexit__(self, *exc):
        self.exited += 1

    async def call_tool(self, name, args):
        if self.fail_next is not None:
            err, self.fail_next = self.fail_next, None
            raise err
        self.calls.append((name, args))
        return SimpleNamespace(content=[SimpleNamespace(text=f"{name} ok")])


@pytest.fixture(autouse=True)
def _reset_fakes():
    FakeClient.instances.clear()


async def test_session_is_reused_across_calls():
    s = RemoteMCPSession("http://up/mcp", client_factory=FakeClient)
    await s.call("browser_navigate", {"url": "https://example.com"})
    await s.call("browser_snapshot", {})
    assert len(FakeClient.instances) == 1, "navigate and snapshot must share one upstream session"
    assert FakeClient.instances[0].entered == 1
    assert [c[0] for c in FakeClient.instances[0].calls] == ["browser_navigate", "browser_snapshot"]


async def test_tool_error_keeps_session():
    from fastmcp.exceptions import ToolError
    s = RemoteMCPSession("http://up/mcp", client_factory=FakeClient)
    await s.call("a", {})
    FakeClient.instances[0].fail_next = ToolError("page crashed")
    with pytest.raises(MCPClientError, match="page crashed"):
        await s.call("b", {})
    assert s.connected
    await s.call("c", {})
    assert len(FakeClient.instances) == 1


async def test_lost_session_is_dropped_not_retried():
    s = RemoteMCPSession("http://up/mcp", client_factory=FakeClient)
    await s.call("a", {})
    first = FakeClient.instances[0]
    first.fail_next = ConnectionError("gone")
    with pytest.raises(MCPClientError, match="Not retried"):
        await s.call("b", {})
    assert not s.connected and first.exited == 1
    assert [c[0] for c in first.calls] == ["a"], "the failed call must not be replayed"
    await s.call("c", {})
    assert len(FakeClient.instances) == 2


def test_sessions_are_per_agent():
    a = get_session("agent-a", "http://up/mcp")
    assert get_session("agent-a", "http://up/mcp") is a
    assert get_session("agent-b", "http://up/mcp") is not a


# ── Policy routing ───────────────────────────────────────────────────

class FakeSession:
    def __init__(self, blocks=None):
        self.calls = []
        self.blocks = blocks or [SimpleNamespace(text="page text")]

    async def call(self, tool, args):
        self.calls.append((tool, args))
        return self.blocks


def _handler(tool_name="browser_navigate", session=None, tier=1, access=None, **ep):
    spec = validate_config({"agent": {
        "name": "pw",
        "exposes": [{
            "name": tool_name, "access": access or "read",
            "parameters": {"url": {"type": "string", "required": True, "max_length": 2048}},
        }],
        "mcp_bridge": [{"tool_name": tool_name, "uri": "http://127.0.0.1:8931/mcp",
                        "url_params": ["url"], **ep}],
        "runtime": {"trust_tier": 2},
    }}).agent
    session = session or FakeSession()
    h = build_mcp_handler(
        spec.exposes[0], spec.mcp_bridge[0], "pw",
        trust=TrustEnforcer("pw", tier), validator=InputValidator("pw"),
        session=session,
    )
    return h, session


async def test_bridge_forwards_declared_params_only():
    h, s = _handler(fixed_args={"type": "png"})
    out = await h(url="https://93.184.216.34/")
    assert out == "page text"
    assert s.calls == [("browser_navigate", {"url": "https://93.184.216.34/", "type": "png"})]


async def test_bridge_blocks_internal_url_before_upstream_call():
    h, s = _handler()
    with pytest.raises(ValidationError):
        await h(url="http://127.0.0.1:8931/mcp")
    with pytest.raises(ValidationError):
        await h(url=f"http://{LAN_V4}/")
    assert s.calls == [], "a blocked URL must never reach the upstream"


async def test_bridge_enforces_length_limit():
    h, s = _handler()
    with pytest.raises(ValidationError):
        await h(url="https://93.184.216.34/" + "a" * 3000)
    assert s.calls == []


async def test_bridge_enforces_trust_tier_on_write_tools():
    h, s = _handler(tool_name="browser_click", tier=1, access="write")
    with pytest.raises(TrustViolation):
        await h(url="https://93.184.216.34/")
    assert s.calls == []


async def test_bridge_uses_remote_tool_name_and_truncates():
    s = FakeSession(blocks=[SimpleNamespace(text="x" * 500)])
    h, _ = _handler(tool_name="open_page", session=s,
                    remote_tool="browser_navigate", max_response_chars=100)
    out = await h(url="https://93.184.216.34/")
    assert s.calls[0][0] == "browser_navigate"
    assert out.startswith("x" * 100) and "truncated at 100" in out and len(out) < 200


async def test_bridge_passes_image_blocks_through():
    img = SimpleNamespace(type="image", data="AAAA", mimeType="image/png")
    s = FakeSession(blocks=[SimpleNamespace(text="shot"), img])
    h, _ = _handler(session=s)
    out = await h(url="https://93.184.216.34/")
    assert isinstance(out, list) and out[0].text == "shot" and out[1] is img


# ── Mesh isolation ───────────────────────────────────────────────────

async def test_isolated_agent_is_absent_from_unified_mesh(tmp_path):
    from heddle.stdio_mesh import build_mesh
    (tmp_path / "pw.yaml").write_text(BROWSER_YAML)
    unified = build_mesh(agents_dir=tmp_path)
    names = {t.name for t in await unified.list_tools()}
    assert "browser_navigate" not in names and "browser_snapshot" not in names


async def test_only_serves_just_the_named_agent(tmp_path):
    from heddle.stdio_mesh import build_mesh
    (tmp_path / "pw.yaml").write_text(BROWSER_YAML)
    solo = build_mesh(agents_dir=tmp_path, only={"pw"})
    names = {t.name for t in await solo.list_tools()}
    assert names == {"browser_navigate", "browser_snapshot"}


def test_only_fails_loudly_for_unknown_agent(tmp_path):
    from heddle.stdio_mesh import build_mesh
    (tmp_path / "pw.yaml").write_text(BROWSER_YAML)
    with pytest.raises(SystemExit):
        build_mesh(agents_dir=tmp_path, only={"nope"})


def test_shipped_browser_config_is_read_only_and_isolated():
    """The deployed config must never expose the upstream's code-execution tools."""
    from pathlib import Path
    from heddle.config.loader import load_agent_config
    path = Path(__file__).resolve().parent.parent / "agents" / "playwright-browser.yaml"
    spec = load_agent_config(path).agent
    assert spec.runtime.isolated is True
    assert spec.runtime.trust_tier == 1
    assert all(t.access == "read" for t in spec.exposes)
    remote = {ep.remote_tool or ep.tool_name for ep in spec.mcp_bridge}
    assert remote == {"browser_navigate", "browser_snapshot", "browser_take_screenshot",
                      "browser_console_messages", "browser_close"}
    assert not remote & {"browser_evaluate", "browser_run_code_unsafe"}
    nav = next(ep for ep in spec.mcp_bridge if ep.tool_name == "browser_navigate")
    assert nav.url_params == ["url"]


# ── Launcher consistency ─────────────────────────────────────────────

OPEN_YAML = """
agent:
  name: open
  description: "test non-isolated agent"
  exposes:
    - name: ping
      access: read
"""


def _runner(tmp_path):
    from heddle.mcp.registry import Registry
    from heddle.runtime.multi import MultiAgentRunner
    reg = Registry(db_path=tmp_path / "reg.db")
    return MultiAgentRunner(registry=reg), reg


def test_http_mesh_skips_isolated_agents_and_keeps_ports(tmp_path):
    agents = tmp_path / "agents"
    agents.mkdir()
    (agents / "a-pw.yaml").write_text(BROWSER_YAML)
    (agents / "b-open.yaml").write_text(OPEN_YAML)
    runner, reg = _runner(tmp_path)
    assert runner.add_directory(agents, base_port=9500) == 1
    assert [(e["name"], e["port"]) for e in runner._agents] == [("open", 9501)]
    reg.close()


def test_http_mesh_can_still_add_isolated_agent_explicitly(tmp_path):
    (tmp_path / "pw.yaml").write_text(BROWSER_YAML)
    runner, reg = _runner(tmp_path)
    assert runner.add(tmp_path / "pw.yaml", port=9600)["name"] == "pw"
    reg.close()


def test_http_mesh_skips_isolated_and_disabled_shipped_agents(tmp_path):
    from pathlib import Path
    from heddle.config.selection import DISABLED_AGENTS
    shipped = Path(__file__).resolve().parent.parent / "agents"
    runner, reg = _runner(tmp_path)
    runner.add_directory(shipped)
    names = {e["name"] for e in runner._agents}
    assert names and "playwright-browser" not in names
    assert not names & DISABLED_AGENTS
    reg.close()


def test_only_rejects_custom_handler_agent(tmp_path):
    """--only on a custom handler agent must fail, not serve audit-only stubs."""
    from heddle.stdio_mesh import build_mesh
    (tmp_path / "daily-ops.yaml").write_text(OPEN_YAML.replace("name: open", "name: daily-ops"))
    with pytest.raises(SystemExit, match="custom handlers"):
        build_mesh(agents_dir=tmp_path, only={"daily-ops"})


def test_http_mesh_default_port_never_collides_after_directory_gaps(tmp_path):
    """add() after add_directory() must not reuse a port left queued past a gap."""
    from pathlib import Path
    shipped = Path(__file__).resolve().parent.parent / "agents"
    runner, reg = _runner(tmp_path)
    runner.add_directory(shipped)
    highest = max(e["port"] for e in runner._agents)
    entry = runner.add(shipped / "playwright-browser.yaml")
    ports = [e["port"] for e in runner._agents]
    assert entry["port"] == highest + 1
    assert len(ports) == len(set(ports))
    reg.close()


def test_http_mesh_default_ports_start_at_base_and_increment(tmp_path):
    from heddle.runtime.multi import DEFAULT_BASE_PORT
    (tmp_path / "open.yaml").write_text(OPEN_YAML)
    (tmp_path / "pw.yaml").write_text(BROWSER_YAML)
    runner, reg = _runner(tmp_path)
    first = runner.add(tmp_path / "open.yaml")
    second = runner.add(tmp_path / "pw.yaml")
    assert (first["port"], second["port"]) == (DEFAULT_BASE_PORT, DEFAULT_BASE_PORT + 1)
    reg.close()


def test_http_mesh_binds_loopback_by_default():
    import inspect
    from heddle.cli import cli
    from heddle.runtime.multi import MultiAgentRunner
    host_opt = next(p for p in cli.commands["mesh"].params if p.name == "host")
    assert host_opt.default == "127.0.0.1"
    assert inspect.signature(MultiAgentRunner.run_all).parameters["host"].default == "127.0.0.1"


@pytest.mark.parametrize("host,expected", [
    ("127.0.0.1", True), ("localhost", True), ("::1", True), ("[::1]", True),
    ("0.0.0.0", False), ("::", False), ("192.0.2.10", False), ("example.com", False),
])
def test_is_loopback(host, expected):
    from heddle.runtime.multi import is_loopback
    assert is_loopback(host) is expected


def test_http_mesh_skips_custom_handler_agents_and_records_why(tmp_path):
    agents = tmp_path / "agents"
    agents.mkdir()
    (agents / "a-daily.yaml").write_text(OPEN_YAML.replace("name: open", "name: daily-ops"))
    (agents / "b-open.yaml").write_text(OPEN_YAML)
    (agents / "c-pw.yaml").write_text(BROWSER_YAML)
    runner, reg = _runner(tmp_path)
    assert runner.add_directory(agents, base_port=9700) == 1
    assert [(e["name"], e["port"]) for e in runner._agents] == [("open", 9701)]
    assert runner.skipped == [("daily-ops", "custom handlers"), ("pw", "isolated")]
    reg.close()


def test_http_mesh_refuses_explicit_custom_handler_agent(tmp_path):
    (tmp_path / "vram.yaml").write_text(OPEN_YAML.replace("name: open", "name: vram-orchestrator"))
    runner, reg = _runner(tmp_path)
    with pytest.raises(ValueError, match="custom handlers"):
        runner.add(tmp_path / "vram.yaml")
    assert runner._agents == []
    reg.close()


def test_http_mesh_shipped_agents_exclude_custom_handlers(tmp_path):
    from pathlib import Path
    from heddle.config.selection import CUSTOM_HANDLER_AGENTS
    shipped = Path(__file__).resolve().parent.parent / "agents"
    runner, reg = _runner(tmp_path)
    runner.add_directory(shipped)
    names = {e["name"] for e in runner._agents}
    assert names and not names & CUSTOM_HANDLER_AGENTS
    assert CUSTOM_HANDLER_AGENTS <= {n for n, r in runner.skipped if r == "custom handlers"}
    reg.close()


def test_mesh_command_names_unserved_custom_handler_agents(tmp_path, monkeypatch):
    from click.testing import CliRunner
    from heddle.cli import cli
    from heddle.runtime import multi

    async def _no_run(self, host="127.0.0.1", transport="streamable-http"):
        return None

    monkeypatch.setattr(multi.MultiAgentRunner, "run_all", _no_run)
    _Reg = multi.Registry
    monkeypatch.setattr(multi, "Registry", lambda: _Reg(db_path=tmp_path / "reg.db"))
    agents = tmp_path / "agents"
    agents.mkdir()
    (agents / "a-daily.yaml").write_text(OPEN_YAML.replace("name: open", "name: daily-ops"))
    (agents / "b-open.yaml").write_text(OPEN_YAML)
    result = CliRunner().invoke(cli, ["mesh", str(agents)])
    assert result.exit_code == 0, result.output
    assert "Starting 1 agents" in result.output
    assert "Not served over HTTP" in result.output and "daily-ops" in result.output


# ── One eligibility rule, every launcher ─────────────────────────────

def _spec(tmp_path, yaml_text, fname):
    from heddle.config.loader import load_agent_config
    path = tmp_path / fname
    path.write_text(yaml_text)
    return load_agent_config(path).agent


@pytest.mark.parametrize("yaml_name,fname,explicit,expected", [
    ("open", "o.yaml", True, None),
    ("open", "o.yaml", False, None),
    ("pw", "p.yaml", True, None),
    ("pw", "p.yaml", False, "isolated"),
    ("daily-ops", "d.yaml", True, "custom handlers"),
    ("daily-ops", "d.yaml", False, "custom handlers"),
    ("gitea-bridge", "g.yaml", True, None),
    ("gitea-bridge", "g.yaml", False, "disabled"),
])
def test_skip_reason_rule(tmp_path, yaml_name, fname, explicit, expected):
    from heddle.config.selection import skip_reason
    text = BROWSER_YAML if yaml_name == "pw" else OPEN_YAML.replace("name: open", f"name: {yaml_name}")
    assert skip_reason(_spec(tmp_path, text, fname), explicit=explicit) == expected


def _tmp_engine_registry(monkeypatch, tmp_path):
    from heddle.runtime import engine
    _Reg = engine.Registry
    monkeypatch.setattr(engine, "Registry", lambda: _Reg(db_path=tmp_path / "run-reg.db"))
    return engine


def test_run_binds_loopback_by_default():
    import inspect
    from heddle.cli import cli
    from heddle.runtime.engine import AgentRunner
    host_opt = next(p for p in cli.commands["run"].params if p.name == "host")
    assert host_opt.default == "127.0.0.1"
    for fn in (AgentRunner.run, AgentRunner.run_agent):
        assert inspect.signature(fn).parameters["host"].default == "127.0.0.1"


def test_run_cli_refuses_custom_handler_agent(tmp_path, monkeypatch):
    from click.testing import CliRunner
    from heddle.cli import cli
    engine = _tmp_engine_registry(monkeypatch, tmp_path)
    monkeypatch.setattr(engine.AgentRunner, "run",
                        lambda *a, **k: pytest.fail("custom handler agent was served"))
    cfg = tmp_path / "daily.yaml"
    cfg.write_text(OPEN_YAML.replace("name: open", "name: daily-ops"))
    result = CliRunner().invoke(cli, ["run", str(cfg)])
    assert result.exit_code == 1
    assert "custom handlers" in result.output


def test_runner_refuses_custom_handler_agent_programmatically(tmp_path):
    from heddle.mcp.registry import Registry
    from heddle.runtime.engine import AgentRunner
    cfg = tmp_path / "vram.yaml"
    cfg.write_text(OPEN_YAML.replace("name: open", "name: vram-orchestrator"))
    reg = Registry(db_path=tmp_path / "r.db")
    runner = AgentRunner(registry=reg)
    with pytest.raises(ValueError, match="custom handlers"):
        runner.run_agent(cfg)
    assert reg.get_agent("vram-orchestrator") is None
    reg.close()


def test_run_cli_warns_when_exposed_and_records_bind_host(tmp_path, monkeypatch):
    from click.testing import CliRunner
    from heddle.cli import cli
    engine = _tmp_engine_registry(monkeypatch, tmp_path)
    monkeypatch.setattr(engine.AgentRunner, "run", lambda *a, **k: None)
    cfg = tmp_path / "open.yaml"
    cfg.write_text(OPEN_YAML)

    quiet = CliRunner().invoke(cli, ["run", str(cfg)])
    assert quiet.exit_code == 0, quiet.output
    assert "Warning" not in quiet.output

    loud = CliRunner().invoke(cli, ["run", str(cfg), "--host", "192.0.2.10"])
    assert loud.exit_code == 0, loud.output
    assert "Warning" in loud.output

    from heddle.mcp.registry import Registry
    reg = Registry(db_path=tmp_path / "run-reg.db")
    assert reg.get_agent("open")["host"] == "192.0.2.10"
    reg.close()


@pytest.mark.parametrize("bind,recorded", [
    ("127.0.0.1", "127.0.0.1"), ("192.0.2.10", "192.0.2.10"),
    ("0.0.0.0", "localhost"), ("::", "localhost"),
])
def test_http_mesh_registry_records_bind_host(tmp_path, bind, recorded):
    (tmp_path / "open.yaml").write_text(OPEN_YAML)
    runner, reg = _runner(tmp_path)
    runner.add(tmp_path / "open.yaml", port=9800)
    runner.register_all(host=bind)
    assert reg.get_agent("open")["host"] == recorded
    reg.close()


def test_mesh_empty_after_skips_explains_why(tmp_path, monkeypatch):
    from click.testing import CliRunner
    from heddle.cli import cli
    from heddle.runtime import multi
    _Reg = multi.Registry
    monkeypatch.setattr(multi, "Registry", lambda: _Reg(db_path=tmp_path / "reg.db"))
    agents = tmp_path / "agents"
    agents.mkdir()
    (agents / "daily-ops.yaml").write_text(OPEN_YAML.replace("name: open", "name: daily-ops"))
    result = CliRunner().invoke(cli, ["mesh", str(agents)])
    assert result.exit_code == 1
    assert "No eligible agents" in result.output
    assert "daily-ops (custom handlers)" in result.output
    assert "No agent configs found" not in result.output


# ── Bridge-type reporting ────────────────────────────────────────────

def _shipped(name):
    from pathlib import Path
    return Path(__file__).resolve().parent.parent / "agents" / f"{name}.yaml"


@pytest.mark.parametrize("agent,expected", [
    ("playwright-browser", "mcp"),
    ("prometheus-bridge", "http"),
])
def test_dry_run_and_registry_agree_on_bridge_type(tmp_path, agent, expected):
    from heddle.mcp.registry import Registry
    from heddle.runtime.engine import AgentRunner
    reg = Registry(db_path=tmp_path / "r.db")
    runner = AgentRunner(registry=reg)
    path = _shipped(agent)
    dry = {t["name"]: t["bridge_type"] for t in runner.dry_run(path)["tools"]}
    assert dry and set(dry.values()) == {expected}

    config = runner.load(path)
    runner.register(config, config_path=str(path), port=9900)
    stored = {t["name"]: t["bridge_type"] for t in reg.get_agent(config.agent.name)["tools"]}
    assert stored == dry
    reg.close()


def test_tool_without_bridge_is_reported_as_stub_everywhere(tmp_path):
    from heddle.mcp.registry import Registry
    from heddle.runtime.engine import AgentRunner
    cfg = tmp_path / "open.yaml"
    cfg.write_text(OPEN_YAML)
    reg = Registry(db_path=tmp_path / "r.db")
    runner = AgentRunner(registry=reg)
    assert [t["bridge_type"] for t in runner.dry_run(cfg)["tools"]] == ["stub"]
    runner.register(runner.load(cfg), config_path=str(cfg), port=9901)
    assert [t["bridge_type"] for t in reg.get_agent("open")["tools"]] == ["stub"]
    reg.close()


# ── mcp_upstreams: child-process upstreams over stdio ────────────────

def _up_cfg(bridge=None, upstreams=None):
    return _cfg(
        mcp_bridge=[bridge or {"tool_name": "nav", "upstream": "fake"}],
        mcp_upstreams=upstreams if upstreams is not None else {"fake": {"command": "fake-mcp"}},
    )


def test_schema_accepts_stdio_upstream():
    spec = validate_config(_up_cfg()).agent
    assert spec.mcp_bridge[0].uri is None and spec.mcp_bridge[0].upstream == "fake"
    assert spec.mcp_upstreams["fake"].args == []


@pytest.mark.parametrize("bridge,match", [
    ({"tool_name": "nav", "upstream": "fake", "uri": "http://x/mcp"}, "exactly one"),
    ({"tool_name": "nav"}, "exactly one"),
    ({"tool_name": "nav", "upstream": "other"}, "not declared in mcp_upstreams"),
])
def test_loader_rejects_bad_upstream_reference(bridge, match):
    with pytest.raises(ConfigError, match=match):
        validate_config(_up_cfg(bridge=bridge))


def test_schema_rejects_shell_string_shaped_upstream():
    with pytest.raises(ConfigError):
        validate_config(_up_cfg(upstreams={"fake": {"command": "fake-mcp", "shell": True}}))
    with pytest.raises(ConfigError):
        validate_config(_up_cfg(upstreams={"fake": {"command": "fake-mcp", "args": "--a --b"}}))


def test_generated_config_may_not_declare_upstreams():
    validate_config(_up_cfg())  # fine when written by hand
    with pytest.raises(ConfigError, match="Generated configs may not declare mcp_upstreams"):
        validate_config(_up_cfg(), source="<generated>")


def test_upstream_env_is_minimal_and_enforces_required(monkeypatch):
    from heddle.mcp.client import upstream_env
    monkeypatch.setenv("HEDDLE_TEST_SECRET", "s3cret")
    monkeypatch.setenv("PASS_ME", "1")
    monkeypatch.setenv("NEEDED", "yes")
    up = validate_config(_up_cfg(upstreams={"fake": {
        "command": "fake-mcp", "env_passthrough": ["PASS_ME", "NOT_SET"],
        "required_env": ["NEEDED"]}})).agent.mcp_upstreams["fake"]
    env = upstream_env(up)
    assert set(env) <= {"PATH", "HOME", "PASS_ME", "NEEDED"}
    assert env["PASS_ME"] == "1" and env["NEEDED"] == "yes"
    monkeypatch.setenv("NEEDED", "")
    with pytest.raises(ConfigError, match="NEEDED"):
        upstream_env(up)


FAKE_UPSTREAM = """
import json, os
from fastmcp import FastMCP

mcp = FastMCP("fake-upstream")
state = {"n": 0}

@mcp.tool()
def bump() -> str:
    state["n"] += 1
    return json.dumps({"n": state["n"], "pid": os.getpid(), "env": sorted(os.environ)})

mcp.run()
"""


async def test_stdio_upstream_runs_as_child_keeps_state_and_exits(tmp_path, monkeypatch):
    import asyncio, json, os, sys
    from heddle.mcp import client as mcp_client
    monkeypatch.setattr(mcp_client, "_sessions", {})
    monkeypatch.setenv("HEDDLE_TEST_SECRET", "s3cret")
    monkeypatch.setenv("PASS_ME", "1")
    script = tmp_path / "fake_upstream.py"
    script.write_text(FAKE_UPSTREAM)
    up = validate_config(_up_cfg(upstreams={"fake": {
        "command": sys.executable, "args": [str(script)],
        "env_passthrough": ["PASS_ME"]}})).agent.mcp_upstreams["fake"]

    session = mcp_client.get_upstream_session("pw", "fake", up)
    assert mcp_client.get_upstream_session("pw", "fake", up) is session
    assert not session.connected  # lazy: no child until the first call

    first = json.loads((await session.call("bump"))[0].text)
    second = json.loads((await session.call("bump"))[0].text)
    assert (first["n"], second["n"]) == (1, 2)          # one process, state kept
    assert first["pid"] == second["pid"] != os.getpid()
    assert "PASS_ME" in first["env"]
    assert "HEDDLE_TEST_SECRET" not in first["env"]     # Heddle's env is not inherited

    await session.close()
    for _ in range(50):
        try:
            os.kill(first["pid"], 0)
        except ProcessLookupError:
            break
        await asyncio.sleep(0.1)
    else:
        pytest.fail("upstream child still running after the session closed")


def test_shipped_browser_config_uses_a_portless_upstream():
    text = _shipped("playwright-browser").read_text()
    assert "8931" not in text and "uri:" not in text
    from heddle.config.loader import load_agent_config
    spec = load_agent_config(_shipped("playwright-browser")).agent
    assert all(ep.upstream == "playwright" and ep.uri is None for ep in spec.mcp_bridge)
    up = spec.mcp_upstreams["playwright"]
    assert "--port" not in up.args and "--host" not in up.args
    assert "--isolated" in up.args
    assert up.required_env == ["PLAYWRIGHT_MCP_BLOCKED_ORIGINS"]


def test_browser_agent_refuses_to_build_without_block_list(monkeypatch):
    from heddle.config.loader import load_agent_config
    from heddle.mcp import client as mcp_client
    from heddle.mcp.server import build_mcp_server
    monkeypatch.setattr(mcp_client, "_sessions", {})
    config = load_agent_config(_shipped("playwright-browser"))
    monkeypatch.delenv("PLAYWRIGHT_MCP_BLOCKED_ORIGINS", raising=False)
    with pytest.raises(ConfigError, match="PLAYWRIGHT_MCP_BLOCKED_ORIGINS"):
        build_mcp_server(config)
    monkeypatch.setenv("PLAYWRIGHT_MCP_BLOCKED_ORIGINS", "http://localhost:*")
    build_mcp_server(config)  # builds; the child is not started until a call
    assert not mcp_client._sessions[("playwright-browser", "stdio:playwright")].connected


# ── Upstream sessions: cache, effective environment, lifecycle ───────

@pytest.fixture
def fresh_sessions(monkeypatch):
    from heddle.mcp import client as mcp_client
    monkeypatch.setattr(mcp_client, "_sessions", {})
    monkeypatch.setattr(mcp_client, "_retired", [])
    return mcp_client


def _upstream(**fields):
    return validate_config(_up_cfg(upstreams={"fake": fields})).agent.mcp_upstreams["fake"]


async def _gone(pid, seconds=5.0):
    import asyncio, os
    for _ in range(int(seconds * 10)):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        await asyncio.sleep(0.1)
    return False


def _fake_child(tmp_path, **extra):
    import sys
    script = tmp_path / "fake_upstream.py"
    script.write_text(FAKE_UPSTREAM)
    return _upstream(command=sys.executable, args=[str(script)], **extra)


def test_required_env_is_rechecked_when_the_session_is_cached(fresh_sessions, monkeypatch):
    monkeypatch.setenv("NEEDED", "yes")
    up = _upstream(command="fake-mcp", required_env=["NEEDED"])
    first = fresh_sessions.get_upstream_session("pw", "fake", up)
    assert fresh_sessions.get_upstream_session("pw", "fake", up) is first
    monkeypatch.delenv("NEEDED")
    with pytest.raises(ConfigError, match="NEEDED"):
        fresh_sessions.get_upstream_session("pw", "fake", up)


def test_changed_upstream_config_is_not_served_from_cache(fresh_sessions, monkeypatch):
    old = fresh_sessions.get_upstream_session("pw", "fake", _upstream(command="fake-mcp"))
    changed = _upstream(command="other-mcp", required_env=["NEW_NEEDED"])
    monkeypatch.delenv("NEW_NEEDED", raising=False)
    with pytest.raises(ConfigError, match="NEW_NEEDED"):
        fresh_sessions.get_upstream_session("pw", "fake", changed)
    monkeypatch.setenv("NEW_NEEDED", "1")
    new = fresh_sessions.get_upstream_session("pw", "fake", changed)
    assert new is not old
    assert fresh_sessions.get_upstream_session("pw", "fake", changed) is new
    for field in ({"args": ["--x"]}, {"env_passthrough": ["A"]}):
        variant = _upstream(command="other-mcp", required_env=["NEW_NEEDED"], **field)
        replaced = fresh_sessions.get_upstream_session("pw", "fake", variant)
        assert replaced is not new
        new = replaced


async def test_replacing_a_running_upstream_stops_the_old_child(fresh_sessions, tmp_path):
    import json
    up = _fake_child(tmp_path)
    old = fresh_sessions.get_upstream_session("pw", "fake", up)
    old_pid = json.loads((await old.call("bump"))[0].text)["pid"]
    changed = up.model_copy(update={"args": [*up.args, "--changed"]})
    new = fresh_sessions.get_upstream_session("pw", "fake", changed)
    assert new is not old
    assert await _gone(old_pid), "replaced upstream child is still running"
    new_pid = json.loads((await new.call("bump"))[0].text)["pid"]
    assert new_pid != old_pid
    await fresh_sessions.close_sessions()
    assert await _gone(new_pid)


async def test_effective_child_environment_matches_the_documented_set(
        fresh_sessions, tmp_path, monkeypatch):
    import json
    from mcp.client.stdio import get_default_environment
    monkeypatch.setenv("HEDDLE_TEST_SECRET", "s3cret")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "nope")
    monkeypatch.setenv("PASS_ME", "1")
    up = _fake_child(tmp_path, env_passthrough=["PASS_ME"])
    session = fresh_sessions.get_upstream_session("pw", "fake", up)
    seen = set(json.loads((await session.call("bump"))[0].text)["env"])
    await fresh_sessions.close_sessions()
    declared = {"PATH", "HOME", "PASS_ME"}
    library_baseline = set(get_default_environment())
    runtime_set = {"TERM", "LC_CTYPE"}          # set by the terminal layer / Python itself
    assert declared <= seen
    assert seen <= declared | library_baseline | runtime_set, sorted(
        seen - declared - library_baseline - runtime_set)


async def test_lifespan_closes_only_its_own_agents_upstreams(fresh_sessions, tmp_path):
    import json
    up = _fake_child(tmp_path)
    mine = fresh_sessions.get_upstream_session("pw", "fake", up)
    other = fresh_sessions.get_upstream_session("other-agent", "fake", up)
    async with fresh_sessions.upstream_lifespan({"pw"})(None):
        mine_pid = json.loads((await mine.call("bump"))[0].text)["pid"]
        other_pid = json.loads((await other.call("bump"))[0].text)["pid"]
    assert await _gone(mine_pid), "lifespan exit left its upstream child running"
    assert other.connected and not await _gone(other_pid, seconds=0.5)
    await fresh_sessions.close_sessions()
    assert await _gone(other_pid)


async def test_server_shutdown_stops_the_upstream_child(fresh_sessions, tmp_path, monkeypatch):
    import json, sys
    from fastmcp import Client
    from heddle.mcp.server import build_mcp_server
    from heddle.security.audit import AuditLogger
    # keep this test's tool call out of the real audit log
    monkeypatch.setattr("heddle.mcp.server.get_audit_logger",
                        lambda: AuditLogger(tmp_path / "audit"))
    script = tmp_path / "fake_upstream.py"
    script.write_text(FAKE_UPSTREAM)
    config = validate_config({"agent": {
        "name": "lifecycle-agent",
        "exposes": [{"name": "bump", "access": "read"}],
        "mcp_upstreams": {"fake": {"command": sys.executable, "args": [str(script)]}},
        "mcp_bridge": [{"tool_name": "bump", "upstream": "fake"}],
        "runtime": {"trust_tier": 1},
    }})
    server = build_mcp_server(config)
    async with Client(server) as c:
        result = await c.call_tool("bump", {})
        pid = json.loads(result.content[0].text)["pid"]
    assert await _gone(pid), "server shutdown left the upstream child running"


PARENT = """
import asyncio, json, sys
from heddle.config.schema import McpUpstream
from heddle.mcp import client

async def main():
    up = McpUpstream(command=sys.executable, args=[sys.argv[1]])
    session = client.get_upstream_session("pw", "fake", up)
    print(json.loads((await session.call("bump"))[0].text)["pid"], flush=True)
    await asyncio.sleep(120)

asyncio.run(main())
"""


async def test_upstream_child_exits_when_heddle_is_killed(tmp_path):
    import signal, subprocess, sys
    child_script = tmp_path / "fake_upstream.py"
    child_script.write_text(FAKE_UPSTREAM)
    parent_script = tmp_path / "parent.py"
    parent_script.write_text(PARENT)
    parent = subprocess.Popen([sys.executable, str(parent_script), str(child_script)],
                              stdout=subprocess.PIPE, text=True)
    try:
        child_pid = int(parent.stdout.readline().strip())
        parent.send_signal(signal.SIGKILL)
        parent.wait(timeout=5)
        assert await _gone(child_pid), "upstream child outlived a killed Heddle process"
    finally:
        if parent.poll() is None:
            parent.kill()
