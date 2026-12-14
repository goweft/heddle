"""Dashboard entry point: bind address and CORS."""
import pytest


@pytest.fixture
def captured(monkeypatch):
    import heddle.dashboard as dash
    calls = {}
    monkeypatch.setattr(dash, "create_app", lambda: "app")
    monkeypatch.setattr(dash.uvicorn, "run",
                        lambda app, host, port, log_level: calls.update(host=host, port=port))
    return dash, calls


def test_dashboard_binds_loopback_by_default(captured, capsys):
    dash, calls = captured
    dash.main([])
    assert calls == {"host": "127.0.0.1", "port": 8300}
    assert "Warning" not in capsys.readouterr().err


def test_dashboard_positional_port_still_works(captured):
    dash, calls = captured
    dash.main(["8301"])
    assert calls == {"host": "127.0.0.1", "port": 8301}


def test_dashboard_warns_when_exposed(captured, capsys):
    dash, calls = captured
    dash.main(["8300", "--host", "100.64.0.1"])
    assert calls == {"host": "100.64.0.1", "port": 8300}
    assert "no authentication" in capsys.readouterr().err


def test_dashboard_sends_no_cors_headers():
    from fastapi.testclient import TestClient
    from heddle.web.api import create_app
    client = TestClient(create_app())
    r = client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in {k.lower() for k in r.headers}
