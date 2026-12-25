"""Type aliases for the optional AI review."""

from __future__ import annotations

from typing import Literal

type AiProviderName = Literal["claude", "deepseek"]
type AiVerdict = Literal["benign", "suspicious", "malicious"]
type AiGateLevel = Literal["suspicious", "malicious"]
type AiReviewStatus = Literal["complete", "partial", "failed", "not-reviewed"]
