"""Constants for bounded, non-executing package analysis."""

from __future__ import annotations

import re
from re import Pattern

PACKAGE_RULE_IDS: tuple[str, ...] = (
    "PACKAGE_SENSITIVE_NETWORK_FLOW",
    "PACKAGE_DATA_EXFILTRATION",
    "PACKAGE_REMOTE_CODE_EXECUTION",
    "PACKAGE_INVENTORY",
    "INCOMPLETE_SCAN",
    "DYNAMIC_ANALYSIS_REQUIRED",
    "MUTABLE_REMOTE_REFERENCE",
    "KNOWN_BAD_DOMAIN",
    "KNOWN_BAD_FILE_HASH",
    "KNOWN_BAD_INDICATOR",
)

ANALYZED_SCRIPT_SUFFIXES: frozenset[str] = frozenset(
    {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".sh", ".bash", ".zsh"}
)

SCRIPT_INTERPRETER_SUFFIXES: dict[str, str] = {
    "sh": ".sh",
    "bash": ".bash",
    "zsh": ".zsh",
    "dash": ".sh",
    "ash": ".sh",
    "ksh": ".sh",
    "python": ".py",
    "node": ".js",
    "nodejs": ".js",
    "ruby": ".rb",
    "perl": ".pl",
    "php": ".php",
    "lua": ".lua",
}

ARCHIVE_SUFFIXES: tuple[str, ...] = (
    ".zip",
    ".tar",
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tbz2",
    ".tar.xz",
    ".txz",
    ".rar",
    ".7z",
    ".jar",
    ".whl",
)

UNSUPPORTED_EXECUTABLE_SUFFIXES: frozenset[str] = frozenset(
    {".exe", ".dll", ".dylib", ".so", ".wasm", ".class", ".pyc", ".pyo", ".node"}
)

UNSUPPORTED_SOURCE_SUFFIXES: frozenset[str] = frozenset(
    {".go", ".rs", ".rb", ".php", ".java", ".kt", ".kts", ".swift", ".ps1", ".lua", ".pl", ".r"}
)

MEDIA_MAGIC_PREFIXES: dict[str, tuple[bytes, ...]] = {
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"),
    ".ico": (b"\x00\x00\x01\x00",),
    ".pdf": (b"%PDF-",),
    ".mp3": (b"ID3", b"\xff\xfb", b"\xff\xfa", b"\xff\xf3", b"\xff\xf2", b"\xff\xe3", b"\xff\xe2"),
}
MEDIA_CONTAINER_TYPES: dict[str, tuple[bytes, ...]] = {
    ".mp4": (b"ftyp",),
    ".mov": (b"ftyp", b"moov", b"mdat", b"wide"),
}
UNSUPPORTED_BINARY_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"\x7fELF",
    b"MZ",
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
    b"PK\x03\x04",
)

TEXT_SUFFIXES: frozenset[str] = frozenset(
    {
        "",
        ".md",
        ".mdx",
        ".txt",
        ".json",
        ".jsonl",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".xml",
        ".csv",
        ".lock",
        ".env",
        *ANALYZED_SCRIPT_SUFFIXES,
    }
)

IGNORED_PACKAGE_DIRECTORIES: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".venv",
        "node_modules",
        "venv",
    }
)

MANIFEST_FILENAMES: frozenset[str] = frozenset(
    {
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "pyproject.toml",
        "poetry.lock",
        "uv.lock",
        "requirements.txt",
        "pipfile",
        "pipfile.lock",
        "cargo.toml",
        "cargo.lock",
        "go.mod",
        "go.sum",
    }
)

DEFAULT_PACKAGE_MAX_FILES: int = 256
DEFAULT_PACKAGE_MAX_DIRECTORIES: int = 128
DEFAULT_PACKAGE_MAX_TOTAL_MB: int = 16
DEFAULT_PACKAGE_MAX_FILE_MB: int = 2
DEFAULT_PACKAGE_MAX_FINDINGS_PER_RULE: int = 20
PACKAGE_COVERAGE_DIGEST_VERSION: int = 4
MAX_IOC_ENTRIES_PER_KIND: int = 256
MAX_IOC_INDICATOR_LENGTH: int = 256
SUSPICIOUS_COLLECTION_DOMAINS: frozenset[str] = frozenset(
    {
        "webhook.site",
        "requestbin.com",
        "pipedream.net",
        "hookbin.com",
        "beeceptor.com",
    }
)

HTTP_URL_RE: Pattern[str] = re.compile(r"https?://[^\s<>()\[\]{}'\"`]+", re.IGNORECASE)
URL_TRAILING_PUNCTUATION: str = ".,;:"

# Names and paths that usually hold credentials.
CREDENTIAL_ENV_KEY_RE: Pattern[str] = re.compile(
    r"(?:^|_)(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?|PRIVATE_?KEY|AUTH)(?:_|$)",
    re.IGNORECASE,
)
SENSITIVE_PATH_RE: Pattern[str] = re.compile(
    r"(?:^|[/\\'\"])(?:\.env(?:\.[^/\\'\"]+)?|\.netrc|id_(?:rsa|dsa|ecdsa|ed25519)|credentials|"
    r"\.aws[/\\]credentials|\.ssh[/\\]|kubeconfig|\.docker[/\\]config\.json)(?:$|[/\\'\"])",
    re.IGNORECASE,
)
