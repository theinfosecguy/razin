"""Exceptions raised by the optional AI review."""

from __future__ import annotations

from razin.exceptions.base import RazinError


class AiReviewError(RazinError):
    """Base class for AI review failures that affect one skill."""


class AiResponseError(AiReviewError):
    """Raised when a provider answer cannot be used as a review."""


class AiRefusalError(AiReviewError):
    """Raised when a model declines to review a skill."""


class AiReviewStoppedError(AiReviewError):
    """Raised instead of sending a request after the run was stopped."""


class AiProviderError(AiReviewError):
    """Raised when a provider request fails.

    *fatal* marks failures, such as a rejected key, that every later request
    in the same run would repeat.
    """

    def __init__(self, message: str, *, fatal: bool = False) -> None:
        """Store the message and whether the whole run should stop."""
        super().__init__(message)
        self.fatal = fatal
