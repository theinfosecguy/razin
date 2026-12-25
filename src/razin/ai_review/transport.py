"""Send JSON requests to a provider with bounded retries."""

from __future__ import annotations

import http.client
import json
import random
import time
from collections.abc import Mapping
from email.message import Message
from typing import IO
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from razin.ai_review.response import clean_text
from razin.constants.ai_review import (
    AI_ERROR_DETAIL_MAX_LENGTH,
    AI_FATAL_STATUSES,
    AI_MAX_REQUEST_ATTEMPTS,
    AI_MAX_RESPONSE_BYTES,
    AI_REJECTED_KEY_DETAIL,
    AI_REJECTED_KEY_STATUS,
    AI_REQUEST_TIMEOUT_SECONDS,
    AI_RESPONSE_CHUNK_BYTES,
    AI_RETRY_BASE_SECONDS,
    AI_RETRY_MAX_SECONDS,
    AI_RETRYABLE_STATUSES,
    AI_SPEND_LIMIT_ERROR_CODE,
)
from razin.exceptions import AiProviderError, AiResponseError


class _NoRedirectHandler(HTTPRedirectHandler):
    """Refuse redirects, which would forward the API key to another address."""

    def redirect_request(
        self, req: Request, fp: IO[bytes], code: int, msg: str, headers: Message, newurl: str
    ) -> Request | None:
        """Return None so that the redirect surfaces as an HTTP error."""
        return None


def post_json(
    url: str,
    *,
    headers: Mapping[str, str],
    payload: Mapping[str, object],
    api_key: str,
    timeout: float = AI_REQUEST_TIMEOUT_SECONDS,
) -> dict[str, object]:
    """Post *payload* and return the JSON object in the response.

    Connection errors, rate limits and server errors are retried with backoff.
    *api_key* is removed from every error message.
    """
    request = Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"content-type": "application/json", **headers},
        method="POST",
    )
    opener = build_opener(_NoRedirectHandler)
    for attempt in range(1, AI_MAX_REQUEST_ATTEMPTS + 1):
        last_attempt = attempt == AI_MAX_REQUEST_ATTEMPTS
        try:
            deadline = time.monotonic() + timeout
            with opener.open(request, timeout=timeout) as response:
                return _parse_object(_read_bounded(response, deadline))
        except HTTPError as exc:
            with exc:
                error = _describe_http_error(exc, api_key)
                if last_attempt or not _should_retry(exc, error):
                    raise error from None
                delay = _retry_delay(attempt, exc.headers.get("retry-after"))
        except (URLError, OSError, http.client.HTTPException) as exc:
            if last_attempt:
                reason = clean_text(str(getattr(exc, "reason", exc)), AI_ERROR_DETAIL_MAX_LENGTH)
                raise AiProviderError(f"connection failed: {reason or type(exc).__name__}") from None
            delay = _retry_delay(attempt, None)
        time.sleep(delay)
    raise AssertionError("unreachable")


def _read_bounded(response: http.client.HTTPResponse, deadline: float) -> bytes:
    """Read a response body within the size limit and the deadline."""
    chunks: list[bytes] = []
    size = 0
    while chunk := response.read1(AI_RESPONSE_CHUNK_BYTES):
        size += len(chunk)
        if size > AI_MAX_RESPONSE_BYTES:
            raise AiResponseError("response exceeds the size limit")
        if time.monotonic() > deadline:
            raise TimeoutError("timed out")
        chunks.append(chunk)
    if response.length:
        raise http.client.IncompleteRead(b"", response.length)
    return b"".join(chunks)


def _parse_object(body: bytes) -> dict[str, object]:
    """Parse the JSON object in a successful response."""
    try:
        payload = json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise AiResponseError("response is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise AiResponseError("response is not a JSON object")
    return payload


def _describe_http_error(error: HTTPError, api_key: str) -> AiProviderError:
    """Return a safe error with the status and the message of the provider."""
    detail, code = "", None
    try:
        payload = json.loads(error.read(AI_RESPONSE_CHUNK_BYTES))
        body = payload["error"]
        detail = clean_text(str(body["message"]).replace(api_key, "***"), AI_ERROR_DETAIL_MAX_LENGTH)
        code = (body.get("details") or {}).get("error_code")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, http.client.HTTPException):
        pass
    if error.code == AI_REJECTED_KEY_STATUS:
        # Providers can repeat part of the key in this message.
        detail = AI_REJECTED_KEY_DETAIL
    message = f"HTTP {error.code}" + (f": {detail}" if detail else "")
    return AiProviderError(message, fatal=error.code in AI_FATAL_STATUSES or code == AI_SPEND_LIMIT_ERROR_CODE)


def _should_retry(response: HTTPError, error: AiProviderError) -> bool:
    """Return True when another attempt can succeed."""
    if error.fatal:
        return False
    advice = response.headers.get("x-should-retry")
    if advice in {"true", "false"}:
        return advice == "true"
    return response.code in AI_RETRYABLE_STATUSES or response.code >= 500


def _retry_delay(attempt: int, retry_after: str | None) -> float:
    """Return the wait before the next attempt, following the server's advice within a limit."""
    try:
        advised = float(retry_after) if retry_after is not None else -1.0
    except ValueError:
        advised = -1.0
    if advised >= 0:
        return min(advised, AI_RETRY_MAX_SECONDS)
    backoff = AI_RETRY_BASE_SECONDS * 2.0 ** (attempt - 1)
    return min(backoff, AI_RETRY_MAX_SECONDS) * random.uniform(0.5, 1.0)
