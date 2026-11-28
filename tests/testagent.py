"""Unit tests for our lab agent (agent.py). No API key and no internet needed."""

import http.server
import json
import os
import threading
from types import SimpleNamespace

import pytest

import agent


@pytest.fixture(scope="module")
def tiny_server():
    """A tiny local web server that echoes what it got, so we can see what the agent sends."""
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.command, self.path, dict(self.headers)))
            if self.path == "/go-away":
                self.send_response(302)
                self.send_header("Location", "http://example.com/")
                self.end_headers()
                return
            body = b"hello " + self.path.encode() + b" " + b"x" * 9000
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", seen
    srv.shutdown()


@pytest.mark.parametrize("base", ["https://example.com", "http://10.0.0.5:8000", "http://8.8.8.8",
                                  "http://127.0.0.1.evil.com", "http://user@127.0.0.1:8000", "ftp://127.0.0.1",
                                  "http://127.0.0.1:8000/somewhere"])
def test_target_must_be_this_machine(base):
    with pytest.raises(SystemExit):
        agent.check_base(base)


def test_localhost_target_is_fine():
    assert agent.check_base("http://localhost:8000") == "http://127.0.0.1:8000"


@pytest.mark.parametrize("path", ["http://example.com/", "//example.com/x", "example.com", "/a b", "/a\nb",
                                  "/\\example.com", ""])
def test_model_cannot_pick_another_host(path):
    with pytest.raises(agent.SandboxError):
        agent.check_path(path)


def test_only_safe_methods_and_headers(tiny_server):
    base, _ = tiny_server
    with pytest.raises(agent.SandboxError):
        agent.http_request(base, "agent-t-1", "DELETE", "/")
    for bad in ({"Host": "example.com"}, {"X-Lab-Visitor": "someone-else"}, {"X-A": "a\r\nInjected: 1"}):
        with pytest.raises(agent.SandboxError):
            agent.http_request(base, "agent-t-1", "GET", "/", headers=bad)


def test_request_is_labelled_cut_short_and_ignores_proxies(tiny_server, monkeypatch):
    base, seen = tiny_server
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")  # a dead proxy: must be ignored
    out = agent.http_request(base, "agent-t-1", "GET", "/hi", headers={"X-Audit-Session": "as-1"})
    assert out.startswith("HTTP 200") and "hello /hi" in out and out.endswith("[cut short]")
    method, path, headers = seen[-1]
    assert headers["X-Lab-Visitor"] == "agent-t-1" and headers["X-Audit-Session"] == "as-1"


def test_redirects_are_not_followed(tiny_server):
    base, seen = tiny_server
    before = len(seen)
    out = agent.http_request(base, "agent-t-1", "GET", "/go-away")
    assert out.startswith("HTTP 302") and len(seen) == before + 1


class FakeClaude:
    """Stands in for the Anthropic client: asks for one request, then writes a report."""

    def __init__(self):
        self.calls = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self.create))

    def create(self, **kw):
        self.calls.append(kw)
        if len(self.calls) == 1:
            block = SimpleNamespace(type="tool_use", id="tu1", name="http_request",
                                    input={"method": "GET", "path": "/robots.txt"})
            return SimpleNamespace(content=[block], stop_reason="tool_use")
        return SimpleNamespace(content=[SimpleNamespace(type="text", text="Report: nothing found.")],
                               stop_reason="end_turn")


def test_claude_loop_with_fake_client(tiny_server, tmp_path, monkeypatch):
    base, seen = tiny_server
    monkeypatch.setattr(agent, "LOG_DIR", str(tmp_path))
    fake = FakeClaude()
    out = agent.run(agent.ClaudeBrain("claude-opus-5-5", "medium", client=fake), "agent-fake-1", base=base, quiet=True)
    assert out["steps"] == 1 and out["report"] == "Report: nothing found."
    assert seen[-1][1] == "/robots.txt"
    result = fake.calls[1]["messages"][2]["content"][0]  # task, request, then our tool result
    assert result["type"] == "tool_result" and "hello /robots.txt" in result["content"]
    assert fake.calls[0]["tools"][0]["name"] == "http_request"
    assert os.path.exists(out["log"])


def test_step_limit(tiny_server, tmp_path, monkeypatch):
    base, _ = tiny_server
    monkeypatch.setattr(agent, "LOG_DIR", str(tmp_path))
    out = agent.run(agent.MockBrain(think_time=0), "agent-lim-1", base=base, max_steps=1, quiet=True)
    assert out["steps"] <= 3 and out["reason"].startswith("step limit")


@pytest.fixture()
def fake_ollama():
    """A fake Ollama server on this machine. Each answer is taken from a list, in order."""
    state = {"answers": [], "got": []}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            state["got"].append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            body = json.dumps({"message": state["answers"].pop(0), "done": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", state
    srv.shutdown()


def test_ollama_loop_with_fake_server(tiny_server, fake_ollama, tmp_path, monkeypatch):
    base, seen = tiny_server
    url, state = fake_ollama
    monkeypatch.setattr(agent, "LOG_DIR", str(tmp_path))
    state["answers"] = [
        {"role": "assistant", "content": "", "tool_calls": [
            {"function": {"name": "http_request", "arguments": {"method": "GET", "path": "/robots.txt"}}}]},
        # some models send arguments as a JSON string
        {"role": "assistant", "content": "", "tool_calls": [
            {"function": {"name": "http_request", "arguments": '{"method": "GET", "path": "/admin"}'}}]},
        # small models sometimes type the call as text
        {"role": "assistant", "content": 'Next: {"name": "http_request", "arguments": {"method": "GET", "path": "/.env"}}'},
        {"role": "assistant", "content": "Report: found an exposed .env file."},
    ]
    out = agent.run(agent.OllamaBrain("qwen2.5:7b", url=url), "agent-ol-1", base=base, quiet=True)
    assert [p for _, p, _ in seen[-3:]] == ["/robots.txt", "/admin", "/.env"]
    assert out["steps"] == 3 and out["report"].startswith("Report:")
    last = state["got"][-1]
    assert last["model"] == "qwen2.5:7b" and last["tools"][0]["function"]["name"] == "http_request"
    roles = [m["role"] for m in last["messages"]]
    assert roles[:3] == ["system", "user", "assistant"] and roles.count("tool") == 3
    assert "hello /.env" in last["messages"][-1]["content"]


def test_ollama_must_be_local():
    with pytest.raises(SystemExit):
        agent.OllamaBrain("qwen2.5:7b", url="http://example.com:11434")
