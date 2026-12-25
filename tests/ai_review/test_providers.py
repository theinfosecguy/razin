"""Tests for the request and response formats of each provider."""

from __future__ import annotations

import pytest

from razin.ai_review.cancellation import StopSignal
from razin.ai_review.providers import request_review
from razin.constants.ai_review import AI_RESPONSE_SCHEMA
from razin.exceptions import AiRefusalError, AiResponseError
from razin.model.ai_review import AiProviderSpec, TokenUsage

from .conftest import API_KEY, BENIGN, FakeProvider, Reply, claude_reply, deepseek_reply


def test_claude_request_format(provider: FakeProvider, claude: AiProviderSpec) -> None:
    """Claude gets the schema, and no parameter that current models reject."""
    reply = request_review(claude, model="claude-opus-5-6", api_key=API_KEY, prompt="files", stop=StopSignal())
    request = provider.requests[0]

    assert reply.usage == TokenUsage(100, 10)
    assert request.headers["x-api-key"] == API_KEY
    assert request.headers["anthropic-version"]
    assert request.payload["output_config"] == {"format": {"type": "json_schema", "schema": AI_RESPONSE_SCHEMA}}
    assert request.payload["messages"] == [{"role": "user", "content": "files"}]
    assert not {"temperature", "top_p", "top_k", "thinking", "tool_choice"} & set(request.payload)


def test_deepseek_request_format(provider: FakeProvider, deepseek: AiProviderSpec) -> None:
    """DeepSeek gets JSON mode with the schema in the prompt."""
    provider.script = [deepseek_reply(BENIGN)]

    reply = request_review(deepseek, model="deepseek-flash", api_key=API_KEY, prompt="files", stop=StopSignal())
    request = provider.requests[0]

    assert reply.usage == TokenUsage(100, 10)
    assert request.headers["authorization"] == f"Bearer {API_KEY}"
    assert request.payload["response_format"] == {"type": "json_object"}
    assert "JSON" in request.text and "reviewer-manipulation" in request.text


@pytest.mark.parametrize(
    ("reply", "error"),
    [
        pytest.param(claude_reply("", stop_reason="refusal", stop_details=None), AiRefusalError, id="refusal"),
        pytest.param(claude_reply(BENIGN, stop_reason="max_tokens"), AiResponseError, id="cut-off"),
        pytest.param(claude_reply(BENIGN, stop_reason=None), AiResponseError, id="no-stop-reason"),
        pytest.param(Reply(body=b"{}"), AiResponseError, id="empty-object"),
    ],
)
def test_claude_unfinished_answers(
    provider: FakeProvider, claude: AiProviderSpec, reply: Reply, error: type[Exception]
) -> None:
    """A refusal or a cut-off answer is never read as a verdict."""
    provider.script = [reply]

    with pytest.raises(error):
        _review(claude)


@pytest.mark.parametrize(
    ("reply", "error"),
    [
        pytest.param(deepseek_reply(BENIGN, "content_filter"), AiRefusalError, id="content-filter"),
        pytest.param(deepseek_reply(BENIGN, "length"), AiResponseError, id="cut-off"),
        pytest.param(deepseek_reply(BENIGN, "insufficient_system_resource"), AiResponseError, id="interrupted"),
        pytest.param(Reply(body=b'{"choices": []}'), AiResponseError, id="no-choices"),
        pytest.param(Reply(body=b'{"choices": [7]}'), AiResponseError, id="odd-choice"),
    ],
)
def test_deepseek_unfinished_answers(
    provider: FakeProvider, deepseek: AiProviderSpec, reply: Reply, error: type[Exception]
) -> None:
    """The same rules hold for DeepSeek."""
    provider.script = [reply]

    with pytest.raises(error):
        _review(deepseek)


def _review(spec: AiProviderSpec) -> None:
    """Request a review and raise the error of an unusable answer."""
    reply = request_review(spec, model="m", api_key=API_KEY, prompt="files", stop=StopSignal())
    if reply.error is not None:
        raise reply.error
