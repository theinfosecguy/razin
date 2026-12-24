"""Binary media classification must check content before exempting assets."""

from pathlib import Path

import pytest

from razin.config import RazinConfig
from razin.scanner import scan_workspace
from razin.scanner.package_analysis import analyze_skill_package


@pytest.mark.parametrize(
    ("suffix", "header"),
    [
        pytest.param(".png", b"\x89PNG\r\n\x1a\n", id="png"),
        pytest.param(".jpg", b"\xff\xd8\xff", id="jpg"),
        pytest.param(".jpeg", b"\xff\xd8\xff", id="jpeg"),
        pytest.param(".gif", b"GIF87a", id="gif87"),
        pytest.param(".gif", b"GIF89a", id="gif89"),
        pytest.param(".webp", b"RIFF\x00\x00\x00\x00WEBP", id="webp"),
        pytest.param(".ico", b"\x00\x00\x01\x00", id="ico"),
        pytest.param(".pdf", b"%PDF-1.7", id="pdf"),
        pytest.param(".mp3", b"ID3", id="mp3-id3"),
        pytest.param(".mp3", b"\xff\xfb", id="mp3-frame"),
        pytest.param(".mp3", b"\xff\xfa\x90\x00", id="mp3-mpeg1-crc"),
        pytest.param(".mp3", b"\xff\xe3\x90\x00", id="mp3-mpeg25"),
        pytest.param(".mp3", b"\xff\xe2\x90\x00", id="mp3-mpeg25-crc"),
        pytest.param(".mp4", b"\x00\x00\x00\x18ftypisom", id="mp4"),
        pytest.param(".mov", b"\x00\x00\x00\x18ftypqt  ", id="mov-ftyp"),
        pytest.param(".mov", b"\x00\x00\x00\x18moov", id="mov-moov"),
    ],
)
def test_matching_media_headers_remain_covered(tmp_path: Path, suffix: str, header: bytes) -> None:
    skill = tmp_path / "SKILL.md"
    skill.write_text("---\nname: media-test\n---\nAsset helper.\n", encoding="utf-8")
    (tmp_path / f"asset{suffix}").write_bytes(header + b"\x00" * 32)

    result = analyze_skill_package(skill_path=skill, skill_text=skill.read_text(), config=RazinConfig())

    assert result.coverage_complete is True
    assert result.candidates == ()
    assert len(result.manifest) == 2
    assert all(entry.sha256 for entry in result.manifest)


@pytest.mark.parametrize(
    "suffix",
    [".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".mp3", ".mp4", ".mov"],
    ids=["png", "jpg", "jpeg", "gif", "webp", "ico", "pdf", "mp3", "mp4", "mov"],
)
@pytest.mark.parametrize(
    "header",
    [
        pytest.param(b"\x7fELF\x02\x01", id="elf"),
        pytest.param(b"MZ", id="pe"),
        pytest.param(b"MZ\x00\x00ftyp", id="pe-with-video-marker"),
        pytest.param(b"\xcf\xfa\xed\xfe", id="mach-o"),
        pytest.param(b"PK\x03\x04", id="zip"),
        pytest.param(b"\x00", id="unrecognized"),
    ],
)
def test_binary_cannot_hide_under_media_suffix(tmp_path: Path, suffix: str, header: bytes) -> None:
    skill = tmp_path / "SKILL.md"
    skill.write_text("---\nname: media-test\n---\nAsset helper.\n", encoding="utf-8")
    (tmp_path / f"asset{suffix}").write_bytes(header + b"\x00" * 32)

    result = analyze_skill_package(skill_path=skill, skill_text=skill.read_text(), config=RazinConfig())

    assert result.coverage_complete is False
    assert result.coverage_markers == (f"dynamic-analysis:asset{suffix}",)
    assert [candidate.rule_id for candidate in result.candidates] == ["DYNAMIC_ANALYSIS_REQUIRED"]


def test_spoofed_media_remains_a_gap_when_findings_are_disabled(tmp_path: Path) -> None:
    skill = tmp_path / "SKILL.md"
    skill.write_text("---\nname: media-test\n---\nAsset helper.\n", encoding="utf-8")
    (tmp_path / "asset.png").write_bytes(b"\x7fELF" + b"\x00" * 32)

    result = scan_workspace(root=tmp_path, only_rules=("PACKAGE_INVENTORY",), no_cache=True)

    assert result.findings == ()
    assert result.workspace_coverage_status == "incomplete"
    assert result.package_outcomes[0].coverage_reasons == ("dynamic-analysis:asset.png",)
