"""Tests for configuration loading and fingerprinting."""

from __future__ import annotations

from pathlib import Path

import pytest

from razin.config import (
    RazinConfig,
    config_fingerprint,
    effective_detector_ids,
    load_config,
    package_analysis_fingerprint,
)
from razin.constants.config import DEFAULT_DETECTORS, DEFAULT_MAX_FILE_MB
from razin.constants.domains import DEFAULT_ALLOWLISTED_DOMAINS
from razin.exceptions import ConfigError
from razin.types.config import DetectorConfig, IocConfig, PackageAnalysisConfig, RuleOverrideConfig


def test_load_config_defaults_when_missing(tmp_path: Path) -> None:
    loaded = load_config(tmp_path)

    assert loaded.skill_globs
    assert loaded.max_file_mb > 0


@pytest.mark.parametrize(
    "content",
    [
        pytest.param("detectors:\n  disabled: [PROMPT_INJECTION]\n", id="detector-policy"),
        pytest.param("[invalid YAML", id="invalid-yaml"),
        pytest.param("quiet_mode:\n  enabled: true\n  output_path: outside.jsonl\n", id="output-policy"),
    ],
)
def test_load_config_ignores_scan_root_config(tmp_path: Path, content: str) -> None:
    (tmp_path / "razin.yaml").write_text(content, encoding="utf-8")

    assert load_config(tmp_path) == RazinConfig()


def test_load_config_rejects_bool_max_file_mb(tmp_path: Path) -> None:
    config_path = tmp_path / "razin.yaml"
    config_path.write_text("max_file_mb: true\n", encoding="utf-8")

    with pytest.raises(ConfigError, match="max_file_mb"):
        load_config(tmp_path, config_path)


def test_load_config_defaults_max_file_mb_when_key_missing(tmp_path: Path) -> None:
    """Config files without max_file_mb should use the shared default constant."""
    config_path = tmp_path / "razin.yaml"
    config_path.write_text("profile: balanced\n", encoding="utf-8")

    loaded = load_config(tmp_path, config_path)

    assert loaded.max_file_mb == DEFAULT_MAX_FILE_MB


def test_load_config_error_includes_key_name(tmp_path: Path) -> None:
    config_path = tmp_path / "razin.yaml"
    config_path.write_text("allowlist_domains: 123\n", encoding="utf-8")

    with pytest.raises(ConfigError, match="allowlist_domains"):
        load_config(tmp_path, config_path)


@pytest.mark.parametrize(
    ("yaml_content", "expected_match"),
    [
        ("profile: paranoid\n", "profile"),
        ("ignore_default_allowlist: maybe\n", "ignore_default_allowlist"),
    ],
    ids=["invalid_profile", "non_bool_ignore_allowlist"],
)
def test_load_config_rejects_invalid_field_values(tmp_path: Path, yaml_content: str, expected_match: str) -> None:
    config_path = tmp_path / "razin.yaml"
    config_path.write_text(yaml_content, encoding="utf-8")

    with pytest.raises(ConfigError, match=expected_match):
        load_config(tmp_path, config_path)


def test_effective_detector_ids_respects_disabled() -> None:
    config = RazinConfig(detectors=DetectorConfig(enabled=DEFAULT_DETECTORS, disabled=("SECRET_REF",)))

    detector_ids = effective_detector_ids(config)

    assert "SECRET_REF" not in detector_ids
    assert "NET_RAW_IP" in detector_ids


def test_config_fingerprint_is_stable() -> None:
    config = RazinConfig(
        allowlist_domains=("api.openai.com",),
        denylist_domains=("evil.example.net",),
        mcp_allowlist_domains=("rube.app",),
        mcp_denylist_domains=("blocked.example.com",),
        tool_prefixes=("RUBE_", "MCP_"),
        detectors=DetectorConfig(enabled=("NET_RAW_IP",), disabled=()),
        typosquat_baseline=("openai-helper",),
        skill_globs=("**/*.yaml",),
        max_file_mb=2,
    )

    first = config_fingerprint(config)
    second = config_fingerprint(config)

    assert first == second


def test_package_analysis_fingerprint_excludes_detector_selection() -> None:
    default = RazinConfig()
    detector_changed = RazinConfig(detectors=DetectorConfig(disabled=("PACKAGE_SENSITIVE_NETWORK_FLOW",)))
    package_changed = RazinConfig(package_analysis=PackageAnalysisConfig(known_bad=IocConfig(domains=("bad.example",))))

    assert package_analysis_fingerprint(default) == package_analysis_fingerprint(detector_changed)
    assert package_analysis_fingerprint(default) != package_analysis_fingerprint(package_changed)


def test_package_analysis_fingerprint_uses_effective_purpose_limit() -> None:
    default = RazinConfig()
    output_only_changed = RazinConfig(
        package_analysis=PackageAnalysisConfig(
            max_findings_per_rule=1,
            emit_inventory=False,
            known_bad=IocConfig(sha256=("a" * 64,), indicators=("marker",)),
        )
    )
    higher_limit = RazinConfig(package_analysis=PackageAnalysisConfig(max_findings_per_rule=500))

    assert package_analysis_fingerprint(
        default,
        max_findings_per_rule_floor=129,
    ) == package_analysis_fingerprint(
        output_only_changed,
        max_findings_per_rule_floor=129,
    )
    assert package_analysis_fingerprint(
        default,
        max_findings_per_rule_floor=129,
    ) != package_analysis_fingerprint(
        higher_limit,
        max_findings_per_rule_floor=129,
    )


def test_load_config_reads_mcp_and_tool_prefixes(tmp_path: Path) -> None:
    config_path = tmp_path / "razin.yaml"
    config_path.write_text(
        "\n".join(
            [
                "mcp_allowlist_domains:",
                "  - rube.app",
                "mcp_denylist_domains:",
                "  - blocked.example.com",
                "tool_prefixes:",
                "  - RUBE_",
                "  - MCP_",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    loaded = load_config(tmp_path, config_path)

    assert loaded.mcp_allowlist_domains == ("rube.app",)
    assert loaded.mcp_denylist_domains == ("blocked.example.com",)
    assert loaded.tool_prefixes == ("RUBE_", "MCP_")


def test_default_profile_is_balanced() -> None:
    config = RazinConfig()
    assert config.profile == "balanced"


def test_load_config_reads_profile(tmp_path: Path) -> None:
    config_path = tmp_path / "razin.yaml"
    config_path.write_text("profile: strict\n", encoding="utf-8")
    loaded = load_config(tmp_path, config_path)
    assert loaded.profile == "strict"


def test_profile_changes_fingerprint() -> None:
    strict = RazinConfig(profile="strict")
    balanced = RazinConfig(profile="balanced")
    assert config_fingerprint(strict) != config_fingerprint(balanced)


def test_tool_tier_keywords_change_fingerprint() -> None:
    """Changing tool tier keywords invalidates the config fingerprint."""
    from razin.types.config import ToolTierConfig

    default = RazinConfig()
    custom = RazinConfig(tool_tier_keywords=ToolTierConfig(destructive=("NUKE",), write=("DEPLOY",)))
    assert config_fingerprint(default) != config_fingerprint(custom)


def test_data_sensitivity_high_keywords_change_fingerprint() -> None:
    """Changing high_keywords invalidates the config fingerprint."""
    from razin.types.config import DataSensitivityConfig

    default = RazinConfig()
    custom = RazinConfig(data_sensitivity=DataSensitivityConfig(high_keywords=("custom-keyword",)))
    assert config_fingerprint(default) != config_fingerprint(custom)


def test_data_sensitivity_medium_keywords_change_fingerprint() -> None:
    """Changing medium_keywords invalidates the config fingerprint."""
    from razin.types.config import DataSensitivityConfig

    default = RazinConfig()
    custom = RazinConfig(data_sensitivity=DataSensitivityConfig(medium_keywords=("custom-medium",)))
    assert config_fingerprint(default) != config_fingerprint(custom)


def test_data_sensitivity_service_categories_change_fingerprint() -> None:
    """Changing service_categories invalidates the config fingerprint."""
    from razin.types.config import DataSensitivityConfig

    default = RazinConfig()
    custom = RazinConfig(data_sensitivity=DataSensitivityConfig(service_categories={"acme": "internal"}))
    assert config_fingerprint(default) != config_fingerprint(custom)


def test_profile_keeps_legacy_aggregate_values_for_compatibility() -> None:
    strict = RazinConfig(profile="strict")
    balanced = RazinConfig(profile="balanced")
    audit = RazinConfig(profile="audit")
    assert strict.aggregate_min_rule_score < balanced.aggregate_min_rule_score
    assert audit.aggregate_min_rule_score > 100


def test_profile_suppress_local_hosts() -> None:
    strict = RazinConfig(profile="strict")
    balanced = RazinConfig(profile="balanced")
    assert strict.suppress_local_hosts is False
    assert balanced.suppress_local_hosts is True


def test_default_allowlist_applies_when_not_ignored() -> None:
    config = RazinConfig()
    assert "github.com" in config.effective_allowlist_domains
    assert set(DEFAULT_ALLOWLISTED_DOMAINS).issubset(set(config.effective_allowlist_domains))


def test_load_config_merges_custom_allowlist_with_defaults(tmp_path: Path) -> None:
    config_path = tmp_path / "razin.yaml"
    config_path.write_text(
        "allowlist_domains:\n  - internal.example.com\n",
        encoding="utf-8",
    )

    loaded = load_config(tmp_path, config_path)

    assert loaded.allowlist_domains == ("internal.example.com",)
    assert "internal.example.com" in loaded.effective_allowlist_domains
    assert "github.com" in loaded.effective_allowlist_domains


def test_load_config_can_ignore_default_allowlist(tmp_path: Path) -> None:
    config_path = tmp_path / "razin.yaml"
    config_path.write_text(
        "ignore_default_allowlist: true\nallowlist_domains:\n  - internal.example.com\n",
        encoding="utf-8",
    )

    loaded = load_config(tmp_path, config_path)

    assert loaded.ignore_default_allowlist is True
    assert loaded.effective_allowlist_domains == ("internal.example.com",)


def test_load_config_defaults_tool_tier_keywords(tmp_path: Path) -> None:
    """Default tool tier keywords are set when no config is provided."""
    loaded = load_config(tmp_path)

    assert "DELETE" in loaded.tool_tier_keywords.destructive
    assert "REMOVE" in loaded.tool_tier_keywords.destructive
    assert "CREATE" in loaded.tool_tier_keywords.write
    assert "SEND" in loaded.tool_tier_keywords.write


def test_load_config_reads_custom_tool_tier_keywords(tmp_path: Path) -> None:
    """Custom tool tier keywords from razin.yaml override defaults."""
    config_path = tmp_path / "razin.yaml"
    config_path.write_text(
        "tool_tier_keywords:\n  destructive:\n    - LAUNCH\n    - NUKE\n  write:\n    - DEPLOY\n",
        encoding="utf-8",
    )

    loaded = load_config(tmp_path, config_path)

    assert loaded.tool_tier_keywords.destructive == ("LAUNCH", "NUKE")
    assert loaded.tool_tier_keywords.write == ("DEPLOY",)


def test_load_config_tool_tier_keywords_partial_override(tmp_path: Path) -> None:
    """Providing only destructive keywords keeps write defaults."""
    config_path = tmp_path / "razin.yaml"
    config_path.write_text(
        "tool_tier_keywords:\n  destructive:\n    - OBLITERATE\n",
        encoding="utf-8",
    )

    loaded = load_config(tmp_path, config_path)

    assert loaded.tool_tier_keywords.destructive == ("OBLITERATE",)
    assert "CREATE" in loaded.tool_tier_keywords.write


def test_load_config_rejects_invalid_tool_tier_keywords(tmp_path: Path) -> None:
    """Invalid tool_tier_keywords type raises ConfigError."""
    config_path = tmp_path / "razin.yaml"
    config_path.write_text("tool_tier_keywords: invalid\n", encoding="utf-8")

    with pytest.raises(ConfigError, match="tool_tier_keywords must be a mapping"):
        load_config(tmp_path, config_path)


def test_load_config_defaults_strict_subdomains_false(tmp_path: Path) -> None:
    """strict_subdomains defaults to False when not specified."""
    loaded = load_config(tmp_path)
    assert loaded.strict_subdomains is False


def test_load_config_reads_strict_subdomains(tmp_path: Path) -> None:
    """strict_subdomains is read from config file."""
    config_path = tmp_path / "razin.yaml"
    config_path.write_text("strict_subdomains: true\n", encoding="utf-8")
    loaded = load_config(tmp_path, config_path)
    assert loaded.strict_subdomains is True


def test_load_config_rejects_non_bool_strict_subdomains(tmp_path: Path) -> None:
    """Non-boolean strict_subdomains raises ConfigError."""
    config_path = tmp_path / "razin.yaml"
    config_path.write_text("strict_subdomains: maybe\n", encoding="utf-8")

    with pytest.raises(ConfigError, match="strict_subdomains"):
        load_config(tmp_path, config_path)


def test_strict_subdomains_changes_fingerprint() -> None:
    """Changing strict_subdomains invalidates the config fingerprint."""
    default = RazinConfig()
    strict = RazinConfig(strict_subdomains=True)
    assert config_fingerprint(default) != config_fingerprint(strict)


def test_load_config_reads_package_analysis_and_known_bad_iocs(tmp_path: Path) -> None:
    digest = "a" * 64
    config_path = tmp_path / "razin.yaml"
    config_path.write_text(
        "package_analysis:\n"
        "  max_files: 42\n"
        "  max_total_mb: 8\n"
        "  max_file_mb: 1\n"
        "  max_findings_per_rule: 3\n"
        "  emit_inventory: true\n"
        "  known_bad:\n"
        "    domains: [Bad.Example]\n"
        f"    sha256: [{digest}]\n"
        "    indicators: [marker-123]\n",
        encoding="utf-8",
    )

    loaded = load_config(tmp_path, config_path)

    assert loaded.package_analysis.max_files == 42
    assert loaded.package_analysis.max_total_mb == 8
    assert loaded.package_analysis.max_file_mb == 1
    assert loaded.package_analysis.max_findings_per_rule == 3
    assert loaded.package_analysis.emit_inventory is True
    assert loaded.package_analysis.known_bad.domains == ("bad.example",)
    assert loaded.package_analysis.known_bad.sha256 == (digest,)
    assert loaded.package_analysis.known_bad.indicators == ("marker-123",)


@pytest.mark.parametrize(
    "yaml_content",
    [
        "package_analysis: nope\n",
        "package_analysis:\n  max_files: true\n",
        "package_analysis:\n  max_total_mb: 0\n",
        "package_analysis:\n  known_bad: nope\n",
        "package_analysis:\n  known_bad:\n    sha256: [not-a-hash]\n",
        "package_analysis:\n  known_bad:\n    indicators: [x]\n",
        "package_analysis:\n  known_bad:\n    domains: ['https://bad.example/path']\n",
    ],
)
def test_load_config_rejects_invalid_package_analysis(tmp_path: Path, yaml_content: str) -> None:
    config_path = tmp_path / "razin.yaml"
    config_path.write_text(yaml_content, encoding="utf-8")

    with pytest.raises(ConfigError, match="package_analysis"):
        load_config(tmp_path, config_path)


def test_package_analysis_changes_fingerprint() -> None:
    from razin.types import PackageAnalysisConfig

    assert config_fingerprint(RazinConfig()) != config_fingerprint(
        RazinConfig(package_analysis=PackageAnalysisConfig(max_files=12))
    )


def test_load_config_reads_rule_overrides(tmp_path: Path) -> None:
    """rule_overrides block is parsed into the config model."""
    config_path = tmp_path / "razin.yaml"
    config_path.write_text(
        "rule_overrides:\n"
        "  MCP_REQUIRED:\n"
        "    enabled: false\n"
        "    max_severity: low\n"
        "  AUTH_CONNECTION:\n"
        "    max_severity: medium\n"
        "  KNOWN_BAD_FILE_HASH:\n"
        "    min_severity: high\n",
        encoding="utf-8",
    )

    loaded = load_config(tmp_path, config_path)

    assert loaded.rule_overrides["MCP_REQUIRED"].enabled is False
    assert loaded.rule_overrides["MCP_REQUIRED"].max_severity == "low"
    assert loaded.rule_overrides["AUTH_CONNECTION"].max_severity == "medium"
    assert loaded.rule_overrides["KNOWN_BAD_FILE_HASH"].min_severity == "high"


def test_load_config_rejects_min_severity_above_signal_contract(tmp_path: Path) -> None:
    config_path = tmp_path / "razin.yaml"
    config_path.write_text(
        "rule_overrides:\n  SECRET_REF:\n    min_severity: medium\n",
        encoding="utf-8",
    )

    with pytest.raises(ConfigError, match="evidence kind"):
        load_config(tmp_path, config_path)


def test_load_config_rejects_invalid_rule_override_severity(tmp_path: Path) -> None:
    """Invalid rule_overrides.max_severity raises ConfigError."""
    config_path = tmp_path / "razin.yaml"
    config_path.write_text(
        "rule_overrides:\n  MCP_REQUIRED:\n    max_severity: critical\n",
        encoding="utf-8",
    )

    with pytest.raises(ConfigError, match="max_severity"):
        load_config(tmp_path, config_path)


def test_load_config_rejects_invalid_rule_override_min_severity(tmp_path: Path) -> None:
    """Invalid rule_overrides.min_severity raises ConfigError."""
    config_path = tmp_path / "razin.yaml"
    config_path.write_text(
        "rule_overrides:\n  MCP_REQUIRED:\n    min_severity: critical\n",
        encoding="utf-8",
    )

    with pytest.raises(ConfigError, match="min_severity"):
        load_config(tmp_path, config_path)


def test_load_config_rejects_invalid_rule_override_enabled(tmp_path: Path) -> None:
    """Invalid rule_overrides.enabled raises ConfigError."""
    config_path = tmp_path / "razin.yaml"
    config_path.write_text(
        "rule_overrides:\n  MCP_REQUIRED:\n    enabled: nope\n",
        encoding="utf-8",
    )

    with pytest.raises(ConfigError, match="enabled"):
        load_config(tmp_path, config_path)


def test_load_config_rejects_contradictory_rule_override_bounds(tmp_path: Path) -> None:
    """min_severity higher than max_severity is rejected."""
    config_path = tmp_path / "razin.yaml"
    config_path.write_text(
        "rule_overrides:\n  MCP_REQUIRED:\n    min_severity: high\n    max_severity: low\n",
        encoding="utf-8",
    )

    with pytest.raises(ConfigError, match="contradictory"):
        load_config(tmp_path, config_path)


def test_rule_overrides_change_fingerprint() -> None:
    """Changing rule overrides invalidates config fingerprint."""
    default = RazinConfig()
    overridden = RazinConfig(rule_overrides={"MCP_REQUIRED": RuleOverrideConfig(max_severity="low")})
    assert config_fingerprint(default) != config_fingerprint(overridden)


def test_rule_overrides_min_severity_changes_fingerprint() -> None:
    """Changing min severity override invalidates config fingerprint."""
    default = RazinConfig()
    overridden = RazinConfig(rule_overrides={"KNOWN_BAD_FILE_HASH": RuleOverrideConfig(min_severity="high")})
    assert config_fingerprint(default) != config_fingerprint(overridden)


def test_rule_overrides_enabled_changes_fingerprint() -> None:
    """Changing rule enablement invalidates config fingerprint."""
    default = RazinConfig()
    overridden = RazinConfig(rule_overrides={"MCP_REQUIRED": RuleOverrideConfig(enabled=False)})
    assert config_fingerprint(default) != config_fingerprint(overridden)
