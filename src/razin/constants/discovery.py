"""Constants for filesystem discovery and skill-name derivation."""

from __future__ import annotations

SKILL_MARKDOWN_FILENAME: str = "SKILL.md"
GLOB_ANY_ENTRY: str = "*"
GLOB_ANY_DEPTH: str = "**"
AUTO_TYPOSQUAT_BASELINE_MAX_SKILLS: int = 1_000
SKILL_NAME_FALLBACK: str = "unnamed-skill"
SKILL_NAME_DISAMBIGUATION_HASH_LENGTH: int = 8
