"""Shared helpers for AI review tests: a scriptable local provider."""

from __future__ import annotations

import contextlib
import json
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from razin.ai_review import providers
from razin.ai_review.cancellation import StopSignal
from razin.model.ai_review import AiProviderSpec

API_KEY = "test-key-1234567890"
BENIGN: dict[str, object] = {"concerns": [], "verdict": "benign", "summary": "Prints a greeting."}


@dataclass(frozen=True)
class Reply:
    """One scripted HTTP response."""

    status: int = 200
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    trickle: str | None = None
    raw: bytes | None = None


@dataclass(frozen=True)
class ReceivedRequest:
    """One request that reached the fake provider."""

    headers: dict[str, str]
    payload: dict[str, object]

    @property
    def text(self) -> str:
        """Return the serialized payload."""
        return json.dumps(self.payload, ensure_ascii=False)


class FakeProvider:
    """Local HTTP server that answers with scripted replies and records requests."""

    def __init__(self) -> None:
        """Start the server on a free local port."""
        self.requests: list[ReceivedRequest] = []
        self.script: list[Reply] = []
        self.respond: Callable[[ReceivedRequest], Reply] = lambda _: claude_reply(BENIGN)
        self._lock = threading.Lock()
        provider = self

        class Handler(BaseHTTPRequestHandler):
            """Record the request and send the next reply."""

            def do_POST(self) -> None:
                """Answer one request."""
                body = self.rfile.read(int(self.headers["content-length"]))
                request = ReceivedRequest({k.lower(): v for k, v in self.headers.items()}, json.loads(body))
                reply = provider.next_reply(request)
                if reply.raw is not None:
                    self.wfile.write(reply.raw)
                    return
                if reply.trickle is not None:
                    self.send_slowly(reply)
                    return
                self.send_response(reply.status)
                headers = {"content-length": str(len(reply.body)), **reply.headers}
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(reply.body)

            def send_slowly(self, reply: Reply) -> None:
                """Send the headers or the body one byte at a time."""
                head = f"HTTP/1.1 {reply.status} X\r\ncontent-length: {len(reply.body)}\r\n".encode()
                fast, slow = (head + b"\r\n", reply.body) if reply.trickle == "body" else (head, b"x-a: " + reply.body)
                with contextlib.suppress(OSError):
                    self.wfile.write(fast)
                    for byte in slow:
                        self.wfile.write(bytes([byte]))
                        time.sleep(0.03)

            def log_message(self, format: str, *args: object) -> None:
                """Keep test output quiet."""

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        threading.Thread(target=self._server.serve_forever, args=(0.01,), daemon=True).start()
        self.url = f"http://127.0.0.1:{self._server.server_port}/v1"

    def next_reply(self, request: ReceivedRequest) -> Reply:
        """Record *request* and return the next scripted reply, or the default one."""
        with self._lock:
            self.requests.append(request)
            if self.script:
                return self.script.pop(0)
        return self.respond(request)

    def close(self) -> None:
        """Stop the server."""
        self._server.shutdown()
        self._server.server_close()


def claude_reply(answer: object, **overrides: object) -> Reply:
    """Return a Claude Messages API response that carries *answer*."""
    text = answer if isinstance(answer, str) else json.dumps(answer)
    payload = {
        "content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": text}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 100, "output_tokens": 10},
        **overrides,
    }
    return Reply(body=json.dumps(payload).encode())


def deepseek_reply(answer: object, finish_reason: str = "stop") -> Reply:
    """Return a DeepSeek chat completion that carries *answer*."""
    text = answer if isinstance(answer, str) else json.dumps(answer)
    payload = {
        "choices": [{"message": {"content": text}, "finish_reason": finish_reason}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 10},
    }
    return Reply(body=json.dumps(payload).encode())


def error_reply(status: int, message: str = "nope", *, code: str | None = None, **headers: str) -> Reply:
    """Return a provider error response."""
    error: dict[str, object] = {"type": "error", "message": message}
    if code is not None:
        error["details"] = {"error_code": code}
    names = {name.replace("_", "-"): value for name, value in headers.items()}
    return Reply(status, json.dumps({"error": error}).encode(), names)


def concern(quote: str, *, file: str = "SKILL.md", severity: str = "high", category: str = "other") -> dict[str, str]:
    """Return one raw concern as a model writes it."""
    return {"category": category, "severity": severity, "file": file, "quote": quote, "explanation": "Because."}


def write_skill(
    root: Path, name: str = "tool", body: str = "Print a greeting.", files: Mapping[str, str | bytes] | None = None
) -> Path:
    """Create a skill package and return its skill file."""
    directory = root / name
    directory.mkdir(parents=True)
    skill = directory / "SKILL.md"
    skill.write_text(f"---\nname: {name}\ndescription: Demo\n---\n{body}\n", encoding="utf-8")
    for relative, content in (files or {}).items():
        path = directory / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)
    return skill


@pytest.fixture
def delays(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Record retry delays instead of waiting."""
    recorded: list[float] = []

    def record(stop: StopSignal, seconds: float) -> None:
        recorded.append(seconds)
        stop.check()

    monkeypatch.setattr(StopSignal, "wait", record)
    return recorded


@pytest.fixture
def provider(monkeypatch: pytest.MonkeyPatch, delays: list[float]) -> Iterator[FakeProvider]:
    """Run a fake provider that serves every configured endpoint."""
    fake = FakeProvider()
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    for name, spec in list(providers.PROVIDERS.items()):
        monkeypatch.setitem(providers.PROVIDERS, name, replace(spec, endpoint=fake.url))
    yield fake
    fake.close()


@pytest.fixture
def claude(provider: FakeProvider) -> AiProviderSpec:
    """Return the Claude settings that point to the fake provider."""
    return providers.PROVIDERS["claude"]


@pytest.fixture
def deepseek(provider: FakeProvider) -> AiProviderSpec:
    """Return the DeepSeek settings that point to the fake provider."""
    return providers.PROVIDERS["deepseek"]
