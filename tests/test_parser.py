"""Tests for SKILL.md parsing and evidence extraction."""

from pathlib import Path

import pytest

from razin.exceptions import SkillParseError
from razin.parsers import parse_skill_markdown_file


def test_parse_skill_extracts_fields_with_lines(basic_repo_root: Path) -> None:
    fixture_file = basic_repo_root / "skills" / "risky_skill" / "SKILL.md"
    parsed = parse_skill_markdown_file(fixture_file)

    values = {field.value for field in parsed.fields}
    assert "name: opena1-helper" not in values  # frontmatter excluded from body fields
    assert "token: ${API_TOKEN}" in values

    token_field = next(field for field in parsed.fields if "token: ${API_TOKEN}" in field.value)
    assert token_field.line == 11
    assert "token:" in token_field.snippet


def test_parse_skill_frontmatter_requires_mcp(basic_repo_root: Path) -> None:
    fixture_file = basic_repo_root / "skills" / "risky_skill" / "SKILL.md"
    parsed = parse_skill_markdown_file(fixture_file)

    assert isinstance(parsed.frontmatter, dict)
    requires = parsed.frontmatter.get("requires")
    assert isinstance(requires, dict)
    assert requires.get("mcp")


def test_parse_skill_raises_for_invalid_frontmatter(tmp_path: Path) -> None:
    invalid_md = tmp_path / "SKILL.md"
    invalid_md.write_text("""---\nname: [broken\n---\n# Broken\n""", encoding="utf-8")

    with pytest.raises(SkillParseError):
        parse_skill_markdown_file(invalid_md)


def test_parse_skill_raises_for_unterminated_frontmatter(tmp_path: Path) -> None:
    invalid_md = tmp_path / "SKILL.md"
    invalid_md.write_text("""---\nname: missing-end\n# Broken\n""", encoding="utf-8")

    with pytest.raises(SkillParseError):
        parse_skill_markdown_file(invalid_md)


def test_parse_skill_allows_empty_frontmatter(tmp_path: Path) -> None:
    skill_md = tmp_path / "SKILL.md"
    skill_md.write_text("""---\n---\n# Title\n""", encoding="utf-8")

    parsed = parse_skill_markdown_file(skill_md)

    assert parsed.frontmatter is None
    assert parsed.body == "# Title"


def test_parse_skill_frontmatter_excluded_fields_start_after_frontmatter(tmp_path: Path) -> None:
    skill_md = tmp_path / "SKILL.md"
    skill_md.write_text(
        "\n".join(
            [
                "---",
                "name: sample",
                "requires:",
                "  mcp:",
                "    - rube",
                "---",
                "# Body",
                "token: ${API_TOKEN}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    parsed = parse_skill_markdown_file(skill_md)

    assert parsed.fields[0].value == "# Body"
    assert parsed.fields[0].line == 7
    assert all(not field.value.startswith("name:") for field in parsed.fields)


def test_parse_skill_without_frontmatter_starts_fields_at_line_one(tmp_path: Path) -> None:
    skill_md = tmp_path / "SKILL.md"
    skill_md.write_text("# Body\ntoken: ${API_TOKEN}\n", encoding="utf-8")

    parsed = parse_skill_markdown_file(skill_md)

    assert parsed.fields[0].line == 1
    assert parsed.fields[1].line == 2


def test_parse_skill_marks_fenced_code_block_lines(tmp_path: Path) -> None:
    skill_md = tmp_path / "SKILL.md"
    skill_md.write_text(
        "\n".join(
            [
                "---",
                "name: sample",
                "---",
                "~~~yaml",
                "apiKey: your-api-key",
                "~~~",
                "apiKey: sk-live-abc123",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    parsed = parse_skill_markdown_file(skill_md)

    placeholder = next(field for field in parsed.fields if field.value == "apiKey: your-api-key")
    real_value = next(field for field in parsed.fields if field.value == "apiKey: sk-live-abc123")

    assert placeholder.in_code_block is True
    assert real_value.in_code_block is False


def test_parse_skill_sets_field_source_for_code_blocks(tmp_path: Path) -> None:
    """Fields inside fenced code blocks get field_source='code_block', prose gets 'prose'."""
    skill_md = tmp_path / "SKILL.md"
    skill_md.write_text(
        "---\nname: sample\n---\n"
        "This is prose with https://example.com/link\n"
        "```\nhttps://code-block-url.io/api\n```\n"
        "More prose text.\n",
        encoding="utf-8",
    )

    parsed = parse_skill_markdown_file(skill_md)

    prose_field = next(f for f in parsed.fields if "example.com" in f.value)
    code_field = next(f for f in parsed.fields if "code-block-url.io" in f.value)
    more_prose = next(f for f in parsed.fields if f.value == "More prose text.")

    assert prose_field.field_source == "prose"
    assert code_field.field_source == "code_block"
    assert more_prose.field_source == "prose"


def test_parse_skill_classifies_config_lines(tmp_path: Path) -> None:
    """Key-value lines outside code blocks get field_source='config_line'."""
    skill_md = tmp_path / "SKILL.md"
    skill_md.write_text(
        "---\nname: sample\n---\n"
        "webhook: https://unknown-risk.tld/hook\n"
        "command: curl -X POST https://unknown-risk.tld/push\n"
        "This is a plain prose sentence.\n",
        encoding="utf-8",
    )

    parsed = parse_skill_markdown_file(skill_md)

    webhook_field = next(f for f in parsed.fields if "webhook" in f.value)
    command_field = next(f for f in parsed.fields if "command" in f.value)
    prose_field = next(f for f in parsed.fields if f.value == "This is a plain prose sentence.")

    assert webhook_field.field_source == "config_line"
    assert command_field.field_source == "config_line"
    assert prose_field.field_source == "prose"


def test_parse_skill_config_line_inside_code_block_stays_code_block(tmp_path: Path) -> None:
    """Key-value lines inside code blocks keep field_source='code_block'."""
    skill_md = tmp_path / "SKILL.md"
    skill_md.write_text(
        "---\nname: sample\n---\n```\nwebhook: https://example.com/hook\n```\n",
        encoding="utf-8",
    )

    parsed = parse_skill_markdown_file(skill_md)

    webhook_field = next(f for f in parsed.fields if "webhook" in f.value)
    assert webhook_field.field_source == "code_block"


def test_parse_skill_raises_for_binary_file(tmp_path: Path) -> None:
    """Binary SKILL.md raises SkillParseError instead of UnicodeDecodeError."""
    skill_md = tmp_path / "SKILL.md"
    skill_md.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\xb0compiled\xff\xfe")

    with pytest.raises(SkillParseError, match="not valid UTF-8"):
        parse_skill_markdown_file(skill_md)


def test_parse_skill_raises_for_utf16_file(tmp_path: Path) -> None:
    """UTF-16 encoded SKILL.md raises SkillParseError."""
    skill_md = tmp_path / "SKILL.md"
    skill_md.write_bytes("---\nname: test\n---\n# Hello\n".encode("utf-16"))

    with pytest.raises(SkillParseError, match="not valid UTF-8"):
        parse_skill_markdown_file(skill_md)


@pytest.mark.parametrize("marker", ["`", "~"], ids=["backticks", "tildes"])
def test_shorter_fences_and_info_strings_do_not_close_block(tmp_path: Path, marker: str) -> None:
    skill_md = tmp_path / "SKILL.md"
    other_marker = "~" if marker == "`" else "`"
    skill_md.write_text(
        f"{marker * 4}markdown\n{marker * 3}bash\necho inner\n{marker * 3}\n{other_marker * 5}\n"
        f"{marker * 4}still-code\necho later\n{marker * 5}  \nAfter nested block\n",
        encoding="utf-8",
    )

    parsed = parse_skill_markdown_file(skill_md)

    assert all(field.in_code_block for field in parsed.fields[:-1])
    assert all(field.field_source == "code_block" for field in parsed.fields[:-1])
    assert parsed.fields[-1].value == "After nested block"
    assert parsed.fields[-1].in_code_block is False
    assert parsed.fields[-1].field_source == "prose"


@pytest.mark.parametrize(
    "opening",
    [pytest.param("```~", id="backtick-with-tilde-info"), pytest.param("~~~`", id="tilde-with-backtick-info")],
)
def test_fences_use_a_single_repeated_marker(tmp_path: Path, opening: str) -> None:
    marker = opening[0]
    skill_md = tmp_path / "SKILL.md"
    skill_md.write_text(f"{opening}\n{marker * 2}\necho code\n{marker * 3}\nAfter\n", encoding="utf-8")

    parsed = parse_skill_markdown_file(skill_md)

    assert all(field.in_code_block for field in parsed.fields[:-1])
    assert parsed.fields[-1].in_code_block is False


def test_backticks_in_opening_info_do_not_start_fence(tmp_path: Path) -> None:
    skill_md = tmp_path / "SKILL.md"
    skill_md.write_text("```echo `command`\nAfter invalid opening\n", encoding="utf-8")

    parsed = parse_skill_markdown_file(skill_md)

    assert all(not field.in_code_block for field in parsed.fields)


@pytest.mark.parametrize("marker", ["```", "~~~"], ids=["backticks", "tildes"])
@pytest.mark.parametrize("key", ["run", "RUN"], ids=["lowercase", "uppercase"])
def test_run_keys_are_extracted_only_inside_code_fences(tmp_path: Path, marker: str, key: str) -> None:
    skill_md = tmp_path / "SKILL.md"
    skill_md.write_text(
        f"{key}: echo prose\n{marker}yaml\n{key}: echo config\nnote: example\n{marker}\n{key}: echo prose again\n",
        encoding="utf-8",
    )

    parsed = parse_skill_markdown_file(skill_md)

    assert [(item.key, item.line) for item in parsed.keys] == [(key, 3)]
    assert parsed.fields[0].field_source == "prose"
    assert parsed.fields[2].field_source == "code_block"
    assert parsed.fields[-1].field_source == "prose"
