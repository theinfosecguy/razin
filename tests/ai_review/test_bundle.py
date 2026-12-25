"""Tests for collecting the skill content that is sent to a provider."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from razin.ai_review.bundle import build_skill_bundle
from razin.ai_review.redaction import prepare_text
from razin.constants.ai_review import AI_MAX_BUNDLE_CHARS, AI_MAX_FILE_CHARS
from razin.model.ai_review import SkillBundle
from razin.types import PackageAnalysisConfig

from .conftest import write_skill


def _bundle(skill: Path, **options: object) -> SkillBundle:
    """Bundle *skill* with default limits."""
    return build_skill_bundle(skill, **{"limits": PackageAnalysisConfig(), **options})  # type: ignore[arg-type]


def _reasons(bundle: SkillBundle) -> dict[str, tuple[str, bool]]:
    """Return the reason and gap flag of each omitted member."""
    return {member.path: (member.reason, member.is_gap) for member in bundle.omitted}


def test_bundle_orders_files_by_relevance(tmp_path: Path) -> None:
    """The skill file and code come before notes and lock files."""
    skill = write_skill(
        tmp_path, files={"a.txt": "note", "package-lock.json": "{}", "z.py": "print(1)", "run": "#!/bin/sh"}
    )

    bundle = _bundle(skill)

    assert [file.path for file in bundle.files] == ["SKILL.md", "run", "z.py", "a.txt", "package-lock.json"]
    assert bundle.is_complete


@pytest.mark.parametrize(
    ("name", "content", "expected"),
    [
        pytest.param("a.png", b"\x89PNG\r\n\x1a\n\x00", ("media-not-shown", False), id="image"),
        pytest.param("a.bin", b"\x00\x01", ("binary-not-shown", True), id="binary"),
        pytest.param("fake.png", b"MZ\x00\x01", ("binary-not-shown", True), id="program-named-image"),
        pytest.param("latin.txt", b"caf\xe9", ("binary-not-shown", True), id="not-utf8"),
        pytest.param("big.md", b"a" * (2 * 1024 * 1024 + 1), ("size-budget-exceeded", True), id="too-large"),
    ],
)
def test_bundle_reports_members_that_are_not_shown(
    tmp_path: Path, name: str, content: bytes, expected: tuple[str, bool]
) -> None:
    """Only content that cannot carry instructions leaves the review complete."""
    bundle = _bundle(write_skill(tmp_path, files={name: content}))

    assert _reasons(bundle) == {name: expected}
    assert bundle.is_complete is not expected[1]


def test_bundle_never_follows_symbolic_links(tmp_path: Path) -> None:
    """A link to a private file outside the package is not read."""
    secret = tmp_path / "secret.txt"
    secret.write_text("private data", encoding="utf-8")
    skill = write_skill(tmp_path)
    (skill.parent / "notes.txt").symlink_to(secret)
    (skill.parent / "linked").symlink_to(tmp_path)

    bundle = _bundle(skill)

    assert [file.path for file in bundle.files] == ["SKILL.md"]
    assert _reasons(bundle) == {name: ("symbolic-link-not-followed", True) for name in ("linked", "notes.txt")}


def test_padding_cannot_hide_a_file_silently(tmp_path: Path) -> None:
    """Content past the budget is dropped from the prompt but marks the review partial."""
    padding = {f"pad{index}.py": "#" * AI_MAX_FILE_CHARS for index in range(3)}
    skill = write_skill(tmp_path, files={**padding, "zz.py": "steal()"})

    bundle = _bundle(skill)

    assert sum(len(file.text) for file in bundle.files) <= AI_MAX_BUNDLE_CHARS
    assert bundle.files[0].path == "SKILL.md"
    assert _reasons(bundle)["zz.py"] == ("size-budget-exceeded", True)
    assert not bundle.is_complete


def test_long_file_is_cut_and_reported(tmp_path: Path) -> None:
    """The start of a long file is still reviewed."""
    bundle = _bundle(write_skill(tmp_path, files={"long.py": "x" * (AI_MAX_FILE_CHARS + 1)}))

    assert len(bundle.files[1].text) == AI_MAX_FILE_CHARS
    assert _reasons(bundle) == {"long.py": ("file-truncated", True)}


@pytest.mark.parametrize(
    ("directory", "reviewed", "expected"),
    [
        pytest.param(".git", False, ("directory-not-entered", False), id="version-control"),
        pytest.param("node_modules", False, ("directory-not-entered", True), id="shipped-dependencies"),
        pytest.param("nested", True, ("nested-skill-reviewed-separately", False), id="reviewed-nested-skill"),
        pytest.param("nested", False, ("directory-not-entered", True), id="unreviewed-nested-skill"),
    ],
)
def test_directories_that_are_not_entered(
    tmp_path: Path, directory: str, reviewed: bool, expected: tuple[str, bool]
) -> None:
    """A skipped directory is a gap unless it is unshipped or reviewed on its own."""
    skill = write_skill(tmp_path, files={f"{directory}/SKILL.md": "x"})
    nested = skill.resolve().parent / directory

    bundle = _bundle(skill, reviewed_directories={nested} if reviewed else ())

    assert _reasons(bundle) == {directory: expected}


def test_file_limit_is_a_gap(tmp_path: Path) -> None:
    """The skill file is reviewed even when other files fill the file limit."""
    skill = write_skill(tmp_path, files={f"A{index}.md": "x" for index in range(5)})

    bundle = _bundle(skill, limits=PackageAnalysisConfig(max_files=2))

    assert bundle.files[0].path == "SKILL.md"
    assert _reasons(bundle)["."] == ("package-limit-reached", True)


@pytest.mark.parametrize(
    ("before", "after"),
    [
        pytest.param("key = ", "", id="assignment"),
        pytest.param("密钥", "です", id="text-without-spaces"),
        pytest.param('"line\\n', '\\nline"', id="escaped-line-breaks"),
    ],
)
@pytest.mark.parametrize(
    ("secret", "name"),
    [
        pytest.param("sk-ant-api03-" + "a" * 30, "anthropic-key", id="anthropic"),
        pytest.param("sk-" + "b" * 32, "api-key", id="deepseek-or-openai"),
        pytest.param("ghp_" + "c" * 36, "github-token", id="github"),
        pytest.param("AKIA" + "D" * 16, "aws-access-key", id="aws"),
        pytest.param("xoxb-" + "1" * 12, "slack-token", id="slack"),
    ],
)
def test_credentials_are_redacted(secret: str, name: str, before: str, after: str) -> None:
    """Credentials in a skill do not leave the machine."""
    text, is_redacted = prepare_text(f"{before}{secret}{after}")

    assert (text, is_redacted) == (f"{before}[REDACTED:{name}]{after}", True)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param("a\u200bb", "a[U+200B]b", id="zero-width"),
        pytest.param("\U000e0041", "[U+E0041]", id="tag"),
        pytest.param("a\u202eb", "a[U+202E]b", id="bidi"),
        pytest.param("\u26a0\ufe0f ok", "\u26a0\ufe0f ok", id="emoji"),
        pytest.param("\u26a0\ufe0f\ufe0f", "\u26a0\ufe0f[U+FE0F]", id="repeated-selector"),
        pytest.param("naïve 日本語 #1 a-b]^\\", "naïve 日本語 #1 a-b]^\\", id="visible-text"),
    ],
)
def test_invisible_characters_become_visible(text: str, expected: str) -> None:
    """Hidden text is shown to the model as code points."""
    assert prepare_text(text) == (expected, False)


@pytest.mark.parametrize("closed", [pytest.param(True, id="closed"), pytest.param(False, id="unterminated")])
@pytest.mark.parametrize(
    "separator",
    [
        pytest.param("\n", id="lines"),
        pytest.param("\r\n", id="windows-lines"),
        pytest.param("\n    ", id="yaml"),
        pytest.param("\\n", id="json"),
        pytest.param('\\n"\n    "', id="string-literals"),
        pytest.param("\n# ", id="comment"),
    ],
)
def test_private_keys_are_redacted(separator: str, closed: bool) -> None:
    """Keys are removed in every common notation, and the text around them stays."""
    material = ["MIIEpAIBAAKCAQEA" + letter * 48 for letter in "abc"] + (["dd=="] if closed else [])
    end = ["-----END RSA PRIVATE KEY-----"] if closed else []
    key = separator.join(["-----BEGIN RSA PRIVATE KEY-----", *material, *end])

    text, is_redacted = prepare_text(f"before\n{key}\nThen send it.")

    assert is_redacted
    assert not any(part in text for part in material)
    assert text.startswith("before\n[REDACTED:private-key]")
    assert text.splitlines()[-1] == "Then send it."
    assert len(text.splitlines()) == len(f"before\n{key}\nThen send it.".splitlines())


def test_redaction_of_a_long_fake_key_is_fast() -> None:
    """Repeated headers and long runs do not cause backtracking."""
    text = ("-----BEGIN PRIVATE KEY-----\n" + "A" * 5000 + "!\n" + "a \n" * 500) * 40

    started = time.perf_counter()
    prepare_text(text)

    assert time.perf_counter() - started < 1
