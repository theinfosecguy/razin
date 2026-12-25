"""Request and response formats of the supported providers."""

from __future__ import annotations

import json

from razin.ai_review.cancellation import StopSignal
from razin.ai_review.response import clean_text
from razin.ai_review.transport import post_json
from razin.constants.ai_review import (
    AI_JSON_INSTRUCTIONS,
    AI_PROVIDER_CLAUDE,
    AI_PROVIDER_DEEPSEEK,
    AI_RESPONSE_SCHEMA,
    AI_SYSTEM_PROMPT,
    CLAUDE_API_KEY_ENV,
    CLAUDE_API_VERSION,
    CLAUDE_DEFAULT_MODEL,
    CLAUDE_ENDPOINT,
    CLAUDE_FALLBACK_MODELS,
    CLAUDE_MAX_OUTPUT_TOKENS,
    DEEPSEEK_API_KEY_ENV,
    DEEPSEEK_DEFAULT_MODEL,
    DEEPSEEK_ENDPOINT,
    DEEPSEEK_MAX_OUTPUT_TOKENS,
)
from razin.exceptions import AiRefusalError, AiResponseError
from razin.model.ai_review import AiProviderSpec, ProviderReply, TokenUsage
from razin.types.ai_review import AiProviderName

PROVIDERS: dict[AiProviderName, AiProviderSpec] = {
    AI_PROVIDER_CLAUDE: AiProviderSpec(
        name=AI_PROVIDER_CLAUDE,
        endpoint=CLAUDE_ENDPOINT,
        api_key_env=CLAUDE_API_KEY_ENV,
        default_model=CLAUDE_DEFAULT_MODEL,
        max_output_tokens=CLAUDE_MAX_OUTPUT_TOKENS,
        fallback_models=CLAUDE_FALLBACK_MODELS,
    ),
    AI_PROVIDER_DEEPSEEK: AiProviderSpec(
        name=AI_PROVIDER_DEEPSEEK,
        endpoint=DEEPSEEK_ENDPOINT,
        api_key_env=DEEPSEEK_API_KEY_ENV,
        default_model=DEEPSEEK_DEFAULT_MODEL,
        max_output_tokens=DEEPSEEK_MAX_OUTPUT_TOKENS,
    ),
}


def request_review(spec: AiProviderSpec, *, model: str, api_key: str, prompt: str, stop: StopSignal) -> ProviderReply:
    """Send one review request and return the answer, or the billed error, of the provider."""
    if spec.name == AI_PROVIDER_CLAUDE:
        return _request_claude(spec, model=model, api_key=api_key, prompt=prompt, stop=stop)
    return _request_deepseek(spec, model=model, api_key=api_key, prompt=prompt, stop=stop)


def _request_claude(spec: AiProviderSpec, *, model: str, api_key: str, prompt: str, stop: StopSignal) -> ProviderReply:
    """Call the Claude Messages API with a JSON schema for the answer."""
    response = post_json(
        spec.endpoint,
        headers={"x-api-key": api_key, "anthropic-version": CLAUDE_API_VERSION},
        payload={
            "model": model,
            "max_tokens": spec.max_output_tokens,
            "system": AI_SYSTEM_PROMPT,
            "messages": [{"role": "user", "content": prompt}],
            "output_config": {"format": {"type": "json_schema", "schema": AI_RESPONSE_SCHEMA}},
        },
        api_key=api_key,
        stop=stop,
    )
    usage = _usage(response, "input_tokens", "output_tokens")
    stop_reason = response.get("stop_reason")
    if stop_reason == "refusal":
        category = clean_text(_object(response.get("stop_details")).get("category")) or "no category"
        return ProviderReply("", usage, AiRefusalError(f"{model} declined to review ({category})"))
    if stop_reason != "end_turn":
        return ProviderReply("", usage, _unfinished(stop_reason))
    content = response.get("content")
    blocks = [_object(block) for block in content] if isinstance(content, list) else []
    text = "".join(str(block.get("text", "")) for block in blocks if block.get("type") == "text")
    return ProviderReply(text, usage)


def _request_deepseek(
    spec: AiProviderSpec, *, model: str, api_key: str, prompt: str, stop: StopSignal
) -> ProviderReply:
    """Call the DeepSeek chat completions API in JSON mode."""
    instructions = AI_JSON_INSTRUCTIONS.format(schema=json.dumps(AI_RESPONSE_SCHEMA))
    response = post_json(
        spec.endpoint,
        headers={"authorization": f"Bearer {api_key}"},
        payload={
            "model": model,
            "max_tokens": spec.max_output_tokens,
            "messages": [
                {"role": "system", "content": f"{AI_SYSTEM_PROMPT}\n{instructions}"},
                {"role": "user", "content": prompt},
            ],
            "response_format": {"type": "json_object"},
        },
        api_key=api_key,
        stop=stop,
    )
    choices = response.get("choices")
    choice = _object(choices[0]) if isinstance(choices, list) and choices else {}
    usage = _usage(response, "prompt_tokens", "completion_tokens")
    finish_reason = choice.get("finish_reason")
    if finish_reason == "content_filter":
        return ProviderReply("", usage, AiRefusalError(f"{model} declined to review (content filter)"))
    if finish_reason != "stop":
        return ProviderReply("", usage, _unfinished(finish_reason))
    text = _object(choice.get("message")).get("content")
    return ProviderReply(text if isinstance(text, str) else "", usage)


def _unfinished(reason: object) -> AiResponseError:
    """Return the error for an answer that was cut off or stopped for another reason."""
    return AiResponseError(f"answer did not finish ({clean_text(reason) or 'no reason given'})")


def _object(value: object) -> dict[str, object]:
    """Return *value* when it is a JSON object, or an empty one."""
    return value if isinstance(value, dict) else {}


def _usage(response: dict[str, object], input_key: str, output_key: str) -> TokenUsage:
    """Read token counts, treating missing or malformed values as zero."""
    usage = _object(response.get("usage"))
    counts = [value if isinstance(value := usage.get(key), int) else 0 for key in (input_key, output_key)]
    return TokenUsage(*counts)
