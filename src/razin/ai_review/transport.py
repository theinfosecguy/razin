"""Send JSON requests to a provider with bounded retries."""

from __future__ import annotations

import http.client
import json
import random
import threading
from collections.abc import Mapping
from concurrent.futures import Future
from dataclasses import dataclass
from email.message import Message
from urllib.error import HTTPError, URLError
from urllib.request import Request
from urllib.response import addinfourl

from razin.ai_review.cancellation import StopSignal
from razin.ai_review.connection import ConnectionGuard, build_guarded_opener
from razin.ai_review.response import clean_text
from razin.constants.ai_review import (
    AI_ERROR_DETAIL_MAX_LENGTH,
    AI_FATAL_STATUSES,
    AI_HIDDEN_KEY,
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


@dataclass(frozen=True)
class _Response:
    """Status, headers and body of one answered request."""

    status: int
    headers: Message
    body: bytes


def post_json(
    url: str,
    *,
    headers: Mapping[str, str],
    payload: Mapping[str, object],
    api_key: str,
    timeout: float = AI_REQUEST_TIMEOUT_SECONDS,
    stop: StopSignal | None = None,
) -> dict[str, object]:
    """Post *payload* and return the JSON object in the response.

    Connection errors, rate limits and server errors are retried with backoff.
    *timeout* covers one whole attempt. Nothing is sent once *stop* is set.
    *api_key* is removed from every error message and from the response.
    """
    stop = stop or StopSignal()
    request = Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"content-type": "application/json", **headers},
        method="POST",
    )
    for attempt in range(1, AI_MAX_REQUEST_ATTEMPTS + 1):
        last_attempt = attempt == AI_MAX_REQUEST_ATTEMPTS
        try:
            response = _send(request, timeout, stop)
        except (URLError, OSError, ValueError, http.client.HTTPException) as exc:
            if last_attempt:
                reason = _describe_text(str(getattr(exc, "reason", exc)), api_key)
                raise AiProviderError(f"connection failed: {reason or type(exc).__name__}") from None
            delay = _retry_delay(attempt, None)
        else:
            if response.status < 300:
                # Parts of the answer are shown to the user, so it must not contain the key either.
                return _parse_object(response.body.replace(api_key.encode(), AI_HIDDEN_KEY.encode()))
            error = _describe_http_error(response, api_key)
            if last_attempt or not _should_retry(response, error):
                raise error
            delay = _retry_delay(attempt, response.headers.get("retry-after"))
        stop.wait(delay)
    raise AssertionError("unreachable")


def _send(request: Request, timeout: float, stop: StopSignal) -> _Response:
    """Make one attempt that ends at the deadline or when *stop* aborts it.

    The request runs in its own thread, because some steps, such as the name
    lookup, cannot be interrupted. The guard keeps an abandoned thread from
    sending anything later.
    """
    guard = ConnectionGuard()
    exchange: Future[_Response] = Future()
    ended = threading.Event()

    def run() -> None:
        try:
            exchange.set_result(_exchange(request, timeout, guard))
        except BaseException as exc:
            exchange.set_exception(exc)
        finally:
            ended.set()

    def abort() -> None:
        guard.cut()
        ended.set()

    with stop.abortable(abort):
        threading.Thread(target=run, daemon=True).start()
        ended.wait(timeout)
        is_finished = exchange.done()
        guard.cut()
    if is_finished and exchange.exception() is None:
        return exchange.result()
    # Cutting a connection surfaces as one of several errors, depending on what was being done.
    stop.check()
    error = exchange.exception() if is_finished else None
    if error is None or isinstance(getattr(error, "reason", error), TimeoutError):
        # The provider may have done, and billed, the work: do not repeat it.
        raise AiProviderError(f"no answer within {timeout:g} seconds")
    raise error


def _exchange(request: Request, timeout: float, guard: ConnectionGuard) -> _Response:
    """Send the request and read the whole response, whatever its status."""
    try:
        with build_guarded_opener(guard).open(request, timeout=timeout) as reply:
            return _Response(reply.status, reply.headers, _read_bounded(reply, guard))
    except HTTPError as error:
        with error:
            return _Response(error.code, error.headers, _read_bounded(error, guard))


def _read_bounded(reply: http.client.HTTPResponse | addinfourl, guard: ConnectionGuard) -> bytes:
    """Read a body within the size limit, and reject bodies that were cut short."""
    chunks: list[bytes] = []
    size = 0
    while chunk := reply.read1(AI_RESPONSE_CHUNK_BYTES):  # type: ignore[union-attr]
        size += len(chunk)
        if size > AI_MAX_RESPONSE_BYTES:
            raise AiResponseError("response exceeds the size limit")
        chunks.append(chunk)
    missing = reply.length  # type: ignore[union-attr]
    if missing or guard.is_cut:
        raise http.client.IncompleteRead(b"", missing or None)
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


def _describe_http_error(response: _Response, api_key: str) -> AiProviderError:
    """Return a safe error with the status and the message of the provider."""
    detail, code = "", None
    try:
        body = json.loads(response.body)["error"]
        detail = _describe_text(str(body["message"]), api_key)
        code = (body.get("details") or {}).get("error_code")
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        pass
    if response.status == AI_REJECTED_KEY_STATUS:
        # Providers can repeat part of the key in this message.
        detail = AI_REJECTED_KEY_DETAIL
    message = f"HTTP {response.status}" + (f": {detail}" if detail else "")
    return AiProviderError(message, fatal=response.status in AI_FATAL_STATUSES or code == AI_SPEND_LIMIT_ERROR_CODE)


def _describe_text(text: str, api_key: str) -> str:
    """Return untrusted error text for display. The key is removed first, because a cut could split it."""
    return clean_text(text.replace(api_key, AI_HIDDEN_KEY), AI_ERROR_DETAIL_MAX_LENGTH)


def _should_retry(response: _Response, error: AiProviderError) -> bool:
    """Return True when another attempt can succeed."""
    if error.fatal:
        return False
    advice = response.headers.get("x-should-retry")
    if advice in {"true", "false"}:
        return advice == "true"
    return response.status in AI_RETRYABLE_STATUSES or response.status >= 500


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
