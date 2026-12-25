"""Tests for provider requests against a local server."""

from __future__ import annotations

import socket

import pytest

from razin.ai_review import transport
from razin.ai_review.transport import post_json
from razin.constants.ai_review import AI_MAX_REQUEST_ATTEMPTS, AI_MAX_RESPONSE_BYTES
from razin.exceptions import AiProviderError, AiResponseError, AiReviewError

from .conftest import API_KEY, FakeProvider, Reply, error_reply


def _post(url: str) -> dict[str, object]:
    """Send a small request."""
    return post_json(url, headers={"x-api-key": API_KEY}, payload={"q": "é"}, api_key=API_KEY, timeout=5)


@pytest.mark.parametrize("status", [408, 409, 429, 500, 503, 529])
def test_temporary_errors_are_retried(provider: FakeProvider, delays: list[float], status: int) -> None:
    """A short outage does not fail the review."""
    provider.script = [error_reply(status), error_reply(status), Reply(body=b'{"ok": true}')]

    assert _post(provider.url) == {"ok": True}
    assert len(delays) == 2


@pytest.mark.parametrize(
    ("reply", "fatal"),
    [
        pytest.param(error_reply(400), False, id="bad-request"),
        pytest.param(error_reply(401), True, id="rejected-key"),
        pytest.param(error_reply(402), True, id="no-balance"),
        pytest.param(error_reply(404), True, id="unknown-model"),
        pytest.param(error_reply(413), False, id="too-large"),
        pytest.param(error_reply(422), False, id="invalid-parameters"),
        pytest.param(error_reply(429, code="enforced_spend_limit_reached"), True, id="spend-limit"),
        pytest.param(error_reply(500, x_should_retry="false"), False, id="server-says-no-retry"),
    ],
)
def test_permanent_errors_are_not_retried(provider: FakeProvider, reply: Reply, fatal: bool) -> None:
    """Requests that cannot succeed are sent once."""
    provider.script = [reply]

    with pytest.raises(AiProviderError, match=f"HTTP {reply.status}: ") as caught:
        _post(provider.url)

    assert caught.value.fatal is fatal
    assert len(provider.requests) == 1


def test_retries_are_bounded(provider: FakeProvider, delays: list[float]) -> None:
    """A provider that stays down fails after a fixed number of attempts."""
    provider.respond = lambda _: error_reply(503)

    with pytest.raises(AiProviderError, match="HTTP 503"):
        _post(provider.url)

    assert len(provider.requests) == AI_MAX_REQUEST_ATTEMPTS
    assert len(delays) == AI_MAX_REQUEST_ATTEMPTS - 1


@pytest.mark.parametrize(
    ("header", "low", "high"),
    [
        pytest.param("7", 7, 7, id="seconds"),
        pytest.param("99999", 60, 60, id="capped"),
        pytest.param("nan", 0, 1, id="not-a-number"),
        pytest.param("-5", 0, 1, id="negative"),
        pytest.param("Wed, 21 Oct 2026 07:28:00 GMT", 0, 1, id="date"),
    ],
)
def test_retry_after_is_followed_within_a_limit(
    provider: FakeProvider, delays: list[float], header: str, low: float, high: float
) -> None:
    """The server cannot make a scan hang."""
    provider.script = [error_reply(429, retry_after=header), Reply(body=b"{}")]

    _post(provider.url)

    assert low <= delays[0] <= high


def test_redirects_do_not_forward_the_key(provider: FakeProvider) -> None:
    """A redirect is an error, so the key only goes to the provider."""
    provider.script = [Reply(307, headers={"location": provider.url + "/elsewhere"})]

    with pytest.raises(AiProviderError, match="HTTP 307"):
        _post(provider.url)

    assert len(provider.requests) == 1


@pytest.mark.parametrize(
    ("status", "echo"),
    [
        pytest.param(400, API_KEY, id="full-key"),
        pytest.param(401, f"****{API_KEY[-4:]}", id="end-of-rejected-key"),
    ],
)
def test_errors_never_contain_the_key(provider: FakeProvider, status: int, echo: str) -> None:
    """A provider that echoes the key does not leak it into logs."""
    provider.script = [error_reply(status, f"bad key {echo}\x1b[31m")]

    with pytest.raises(AiProviderError) as caught:
        _post(provider.url)

    assert API_KEY[-4:] not in str(caught.value)
    assert str(caught.value).isprintable()


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(b"", id="empty"),
        pytest.param(b"<html>", id="html"),
        pytest.param(b"[]", id="array"),
        pytest.param(b"\xff\xfe", id="not-utf8"),
        pytest.param(b"[" * 100_000, id="deep-nesting"),
        pytest.param(b" " * (AI_MAX_RESPONSE_BYTES + 1), id="too-large"),
    ],
)
def test_broken_success_responses_are_errors(provider: FakeProvider, body: bytes) -> None:
    """A proxy page or an endless body is not a review."""
    provider.script = [Reply(body=body)]

    with pytest.raises(AiResponseError):
        _post(provider.url)


@pytest.mark.parametrize("body", [pytest.param(b"<html>", id="html"), pytest.param(b'{"error": 3}', id="odd-json")])
def test_unreadable_error_bodies_are_tolerated(provider: FakeProvider, body: bytes) -> None:
    """The status is reported when the error body is not understood."""
    provider.script = [Reply(400, body)]

    with pytest.raises(AiProviderError, match="^HTTP 400$"):
        _post(provider.url)


def test_cut_off_response_is_retried(provider: FakeProvider) -> None:
    """A connection that drops early is a connection error."""
    provider.script = [Reply(body=b"{", headers={"content-length": "50"}), Reply(body=b"{}")]

    assert _post(provider.url) == {}


def test_refused_connection_is_reported(delays: list[float], monkeypatch: pytest.MonkeyPatch) -> None:
    """An unreachable provider gives a short reason."""
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        port = unused.getsockname()[1]

    with pytest.raises(AiProviderError, match="connection failed"):
        _post(f"http://127.0.0.1:{port}")


def test_slow_response_hits_the_deadline(provider: FakeProvider, monkeypatch: pytest.MonkeyPatch) -> None:
    """A body that trickles in cannot outlast the request timeout."""
    clock = iter(range(0, 100_000, 10))
    monkeypatch.setattr(transport.time, "monotonic", lambda: float(next(clock)))
    provider.respond = lambda _: Reply(body=b"{}")

    with pytest.raises(AiReviewError, match="timed out"):
        _post(provider.url)
