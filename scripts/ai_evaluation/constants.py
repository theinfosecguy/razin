"""Constants for the AI evaluation."""

from __future__ import annotations

AI_EVALUATION_SCHEMA_VERSION: str = "1.0"
DEFAULT_RUNS: int = 3
DEFAULT_SEED: int = 0

FLAGGING_VERDICTS: frozenset[str] = frozenset({"suspicious", "malicious"})
STATIC_SYSTEM: str = "static"
COMBINED_SYSTEM_FORMAT: str = "static + {provider}"

PROVENANCE_KEYS: tuple[str, ...] = (
    "corpus_sha256",
    "trusted_config_sha256",
    "scanner_version",
    "scanner_source_sha256",
    "python",
    "platform",
)
REPORT_TEMP_PREFIX: str = ".ai_evaluation_tmp_"
REPORT_TEMP_SUFFIX: str = ".json"

STAGED_CORPUS_DIRECTORY: str = "corpus"
STAGED_MANIFEST_FILENAME: str = "manifest.json"
STAGED_CONFIG_FILENAME: str = "razin.yaml"
STAGING_PREFIX: str = "razin-ai-evaluation-"

NO_ANSWERS_ERROR: str = "stopped after run {number}: the provider answered no review ({reason})"
