"""Parser upgrades must not reuse findings from an older parser."""

import json
from pathlib import Path

from razin.constants.cache import CACHE_FILENAME
from razin.scanner import scan_workspace


def test_previous_cache_version_reanalyzes_markdown_fences(tmp_path: Path) -> None:
    root = tmp_path / "skills"
    root.mkdir()
    (root / "SKILL.md").write_text(
        "---\nname: fence-test\n---\n````markdown\n```bash\nhttps://risk-host.net/inner\n```\n````\n",
        encoding="utf-8",
    )
    out = tmp_path / "out"
    first = scan_workspace(root=root, out=out)
    assert [finding.rule_id for finding in first.findings] == ["NET_UNKNOWN_DOMAIN"]
    assert scan_workspace(root=root, out=out).cache_hits == 1
    cache_path = out / CACHE_FILENAME
    payload = json.loads(cache_path.read_text(encoding="utf-8"))
    payload["version"] = 5
    for namespace in payload["namespaces"].values():
        for entry in namespace["files"].values():
            entry["findings"] = []
    cache_path.write_text(json.dumps(payload), encoding="utf-8")

    upgraded = scan_workspace(root=root, out=out)

    assert upgraded.cache_hits == 0
    assert upgraded.cache_misses == 1
    assert upgraded.findings == first.findings
