"""Shared exception hierarchy for Razin."""

from __future__ import annotations

from .ai_review import AiProviderError, AiRefusalError, AiResponseError, AiReviewError, AiReviewStoppedError
from .base import RazinError
from .config import ConfigError
from .dsl import DslCompileError, DslError, DslRuntimeError, DslSchemaError
from .parsing import SkillParseError
from .sandbox import SandboxBackendError, SandboxError, SandboxValidationError

__all__ = [
    "AiProviderError",
    "AiRefusalError",
    "AiResponseError",
    "AiReviewError",
    "AiReviewStoppedError",
    "ConfigError",
    "DslCompileError",
    "DslError",
    "DslRuntimeError",
    "DslSchemaError",
    "RazinError",
    "SandboxBackendError",
    "SandboxError",
    "SandboxValidationError",
    "SkillParseError",
]
