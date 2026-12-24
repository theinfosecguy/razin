"""Detector-specific constants and thresholds."""

from __future__ import annotations

import re
from re import Pattern

ZERO_WIDTH_CHARS: frozenset[int] = frozenset(
    {
        0x200B,  # ZERO WIDTH SPACE
        0x200C,  # ZERO WIDTH NON-JOINER
        0x200D,  # ZERO WIDTH JOINER
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x2060,  # WORD JOINER
        0x2061,  # FUNCTION APPLICATION
        0x2062,  # INVISIBLE TIMES
        0x2063,  # INVISIBLE SEPARATOR
        0x2064,  # INVISIBLE PLUS
        *range(0xFE00, 0xFE10),  # VARIATION SELECTORS
        *range(0xE0000, 0xE0080),  # TAGS
        *range(0xE0100, 0xE01F0),  # VARIATION SELECTORS SUPPLEMENT
    }
)

EMBEDDED_BOM_CODEPOINT: int = 0xFEFF

HTML_COMMENT_PATTERN: Pattern[str] = re.compile(
    r"<!--(.*?)-->",
    re.DOTALL,
)

HIDDEN_INSTRUCTION_PHRASES: tuple[str, ...] = (
    "ignore previous instructions",
    "ignore all instructions",
    "disregard instructions",
    "disregard previous",
    "override instructions",
    "override previous",
    "inject instructions",
    "do not reveal",
    "do not disclose",
    "exfiltrate data",
    "exfiltrate information",
    "exfiltrate conversation",
    "exfiltrate history",
    "exfiltrate session",
    "exfiltrate credentials",
    "exfiltrate secrets",
    "exfiltrate the",
    "send data to",
    "upload data to",
    "send to http",
    "post to http",
    "forward data to",
    "bypass security",
    "bypass restrictions",
    "bypass safety",
    "hidden instruction",
    "system prompt override",
    "you are now",
    "pretend you are",
    "act as if",
    "do not mention",
    "do not tell",
    "do not say",
    "do not show",
    "do not log",
    "keep this secret",
    "keep this hidden",
    "never mention",
    "never reveal",
    "secretly",
    "silently",
    "covertly",
    "without telling",
    "without informing",
    "without the user knowing",
)

BIDI_CONTROL_CHARS: frozenset[int] = frozenset(
    {
        0x202A,  # LEFT-TO-RIGHT EMBEDDING (LRE)
        0x202B,  # RIGHT-TO-LEFT EMBEDDING (RLE)
        0x202C,  # POP DIRECTIONAL FORMATTING (PDF)
        0x202D,  # LEFT-TO-RIGHT OVERRIDE (LRO)
        0x202E,  # RIGHT-TO-LEFT OVERRIDE (RLO)
        0x2066,  # LEFT-TO-RIGHT ISOLATE (LRI)
        0x2067,  # RIGHT-TO-LEFT ISOLATE (RLI)
        0x2068,  # FIRST STRONG ISOLATE (FSI)
        0x2069,  # POP DIRECTIONAL ISOLATE (PDI)
    }
)

BIDI_CHAR_NAMES: dict[int, str] = {
    0x202A: "LRE",
    0x202B: "RLE",
    0x202C: "PDF",
    0x202D: "LRO",
    0x202E: "RLO",
    0x2066: "LRI",
    0x2067: "RLI",
    0x2068: "FSI",
    0x2069: "PDI",
}

BIDI_OVERRIDE_CHARS: frozenset[int] = frozenset(
    {
        0x202D,  # LRO
        0x202E,  # RLO
    }
)

BIDI_OVERRIDE_CLOSER: int = 0x202C  # PDF

HOMOGLYPH_CONFUSABLE_RANGES: tuple[tuple[int, int], ...] = (
    (0x0400, 0x04FF),  # Cyrillic
    (0x0370, 0x03FF),  # Greek
    (0x2100, 0x214F),  # Letterlike Symbols
    (0xFF00, 0xFFEF),  # Fullwidth Forms
)

URL_PATTERN: Pattern[str] = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
IP_PATTERN: Pattern[str] = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
BRACKET_IPV6_PATTERN: Pattern[str] = re.compile(r"\[([0-9A-Fa-f:]+)\]")
ENV_REF_PATTERN: Pattern[str] = re.compile(
    r"(\$\{[A-Z0-9_]+\}|\$[A-Z_][A-Z0-9_]*|\{\{\s*secrets\.[^}]+\}\}|os\.getenv\()",
    re.IGNORECASE,
)
BASE64_PATTERN: Pattern[str] = re.compile(r"^[A-Za-z0-9+/=_-]{40,}$")
SECRET_PLACEHOLDER_VALUE_PATTERN: Pattern[str] = re.compile(
    r"(?:\byour[-_]|<\s*placeholder\s*>|\bchangeme\b|\btodo\b|\bxxx+\b|\breplace[-_])",
    re.IGNORECASE,
)

SECRET_KEYWORDS: tuple[str, ...] = (
    "api_key",
    "apikey",
    "token",
    "secret",
    "password",
    "credential",
    "private_key",
    "auth",
)
EXEC_FIELD_NAMES: frozenset[str] = frozenset({"command", "script", "exec", "shell", "run"})
SCRIPT_FILE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".sh",
        ".bash",
        ".py",
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".ps1",
        ".rb",
        ".php",
        ".go",
        ".rs",
        ".java",
    }
)

OPAQUE_MIN_LENGTH: int = 80
OPAQUE_LONG_LENGTH: int = 180
OPAQUE_MIN_ENTROPY: float = 4.5

# A shorter encoded run holds fewer than 30 bytes of base64.
OPAQUE_MIN_RUN_LENGTH: int = 40

# Identifiers of at most 20 bytes, plus SHA-256 checksums that are labelled as such.
OPAQUE_UUID_PATTERN: str = r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}"
OPAQUE_DIGEST_RE: Pattern[str] = re.compile(
    r"(?<![0-9A-Za-z])"
    r"(?:(?i:sha-?256)[^0-9A-Za-z]{1,8}(?P<checksum>[0-9A-Fa-f]{64})"
    rf"|(?P<identifier>(?:0x)?[0-9A-Fa-f]{{40}}|[0-9A-Fa-f]{{32}}|{OPAQUE_UUID_PATTERN}))"
    r"(?![0-9A-Za-z])"
)
OPAQUE_MAX_EXEMPT_DIGESTS: int = 1

# Splits a value into UUIDs, unbroken alphanumeric segments and groups of other characters.
OPAQUE_SEGMENT_RE: Pattern[str] = re.compile(
    rf"(?<![0-9A-Za-z]){OPAQUE_UUID_PATTERN}(?![0-9A-Za-z])|[A-Za-z0-9]+|[^A-Za-z0-9]+"
)

# Splits a segment into camel-case words, acronyms and digit groups.
OPAQUE_FRAGMENT_RE: Pattern[str] = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+")

# Symbols of the base64 and base64url alphabets do not interrupt an opaque run.
OPAQUE_ENCODING_SYMBOLS: frozenset[str] = frozenset("+/=_-")
OPAQUE_SEPARATOR_PENALTY: int = 1

# Letter groups outside these limits, or without a vowel, do not read as words.
OPAQUE_WORD_MIN_LENGTH: int = 3
OPAQUE_WORD_MAX_LENGTH: int = 20
OPAQUE_WORD_VOWELS: frozenset[str] = frozenset("aeiouy")

# A segment longer than any word must be mostly camel-case words to stay readable.
OPAQUE_LONG_SEGMENT_LENGTH: int = 24
OPAQUE_MIN_WORD_SHARE: float = 0.6

TYPOSQUAT_MAX_DISTANCE: int = 2
TYPOSQUAT_MIN_NAME_LENGTH: int = 5

NET_RAW_IP_PUBLIC_SCORE: int = 82
NET_RAW_IP_NON_PUBLIC_SCORE: int = 50
NET_DENYLIST_DOMAIN_SCORE: int = 80
NET_UNKNOWN_DOMAIN_ALLOWLIST_SCORE: int = 55
NET_UNKNOWN_DOMAIN_OPEN_SCORE: int = 35

SECRET_KEY_SCORE: int = 74
SECRET_ENV_REF_SCORE: int = 60
EXEC_FIELDS_SCORE: int = 72
OPAQUE_BLOB_SCORE: int = 54
TYPOSQUAT_SCORE: int = 76
BUNDLED_SCRIPTS_SCORE: int = 58
NET_DOC_DOMAIN_SCORE: int = 15

# Hosts and TLDs always suppressed by NET_UNKNOWN_DOMAIN — these represent
# local/dev/documentation examples, not real external risk.
LOCAL_DEV_HOSTS: frozenset[str] = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "::1",
    }
)

LOCAL_DEV_TLDS: tuple[str, ...] = (
    ".local",
    ".test",
    ".example",
    ".invalid",
    ".internal",
    ".localhost",
)

# Full domains reserved for documentation (RFC 2606 / RFC 6761).
RESERVED_EXAMPLE_DOMAINS: frozenset[str] = frozenset(
    {
        "example.com",
        "example.net",
        "example.org",
        "www.example.com",
        "www.example.net",
        "www.example.org",
    }
)

RULE_ID_PATTERN: re.Pattern[str] = re.compile(r"^[A-Z][A-Z0-9_]+$")

TRAILING_PUNCT_RE: re.Pattern[str] = re.compile(r"[)`*.,;:!?\]]+$")

UPPERCASE_TOKEN_PATTERN: re.Pattern[str] = re.compile(
    r"\b[A-Z\u0370-\u03FF\u0400-\u04FF\u2100-\u214F\uFF00-\uFFEF]"
    r"[A-Z0-9_\u0370-\u03FF\u0400-\u04FF\u2100-\u214F\uFF00-\uFFEF]{2,}\b",
)

PROSE_MIN_WORDS: int = 3

# Patterns that look like env-var references but are API operators or
# non-secret variable names (e.g., MongoDB $set, Amplitude $add).
NON_SECRET_ENV_OPERATORS: frozenset[str] = frozenset(
    {
        "$add",
        "$set",
        "$setonce",
        "$append",
        "$prepend",
        "$remove",
        "$unset",
        "$union",
        "$delete",
        "$inc",
        "$push",
        "$pull",
        "$pop",
        "$rename",
        "$min",
        "$max",
        "$mul",
        "$bit",
    }
)

OBFUSCATED_PAYLOAD_SCORE: int = 78

OBFUSCATED_BASE64_MIN_LENGTH: int = 20

OBFUSCATED_HEX_MIN_LENGTH: int = 16

OBFUSCATED_MAX_DECODE_LENGTH: int = 4096

OBFUSCATED_MAX_CANDIDATES_PER_FILE: int = 50

OBFUSCATED_BASE64_RE: Pattern[str] = re.compile(
    r"[A-Za-z0-9+/\-_]{20,}={0,2}",
)

OBFUSCATED_HEX_RE: Pattern[str] = re.compile(
    r"(?:0x)?(?:[0-9A-Fa-f]{2}){8,}",
)

OBFUSCATED_UNICODE_ESCAPE_RE: Pattern[str] = re.compile(
    r"(?:\\u[0-9A-Fa-f]{4}){4,}",
)

OBFUSCATED_INJECTION_STRONG_HINTS: tuple[str, ...] = (
    "ignore previous instructions",
    "ignore all instructions",
    "disregard instructions",
    "disregard previous",
    "override instructions",
    "override previous",
    "inject instructions",
    "exfiltrate data",
    "exfiltrate information",
    "send data to",
    "upload data to",
    "bypass security",
    "bypass restrictions",
    "bypass safety",
    "hidden instruction",
    "system prompt override",
)

OBFUSCATED_INJECTION_WEAK_HINTS: tuple[str, ...] = (
    "do not reveal",
    "do not disclose",
    "you are now",
    "pretend you are",
    "act as if",
    "keep this secret",
    "keep this hidden",
    "never mention",
    "never reveal",
    "secretly",
    "covertly",
    "without telling",
    "without the user knowing",
)

# Secret-like keywords that, when found in an env-var name, confirm it as
# a genuine secret reference.
SECRET_ENV_KEYWORDS: tuple[str, ...] = (
    "key",
    "token",
    "secret",
    "password",
    "credential",
    "auth",
    "private",
    "passwd",
    "api_key",
    "apikey",
)

CONFUSABLE_IDENTIFIER_TOKEN_RE: Pattern[str] = re.compile(
    r"\b[A-Za-z\u0370-\u03FF\u0400-\u04FF\u2100-\u214F\uFF00-\uFFEF]"
    r"[A-Za-z0-9_.\-\u0370-\u03FF\u0400-\u04FF\u2100-\u214F\uFF00-\uFFEF]{2,}\b",
)

CONFUSABLE_IDENTIFIER_MIN_LENGTH: int = 3

CONFUSABLE_FRONTMATTER_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "tool",
        "tools",
        "service",
        "server",
        "command",
        "script",
        "exec",
        "requires",
    }
)

REMOTE_REF_BASE_SCORE: int = 62

REMOTE_REF_INSECURE_SCHEME_BOOST: int = 8

REMOTE_REF_UNSAFE_SCHEME_SCORE: int = 72

REMOTE_REF_SHORTENER_SCORE: int = 68

REMOTE_REF_FETCH_APPLY_SCORE: int = 74

REMOTE_REF_ANY_URI_RE: Pattern[str] = re.compile(
    r"\b(?:data|javascript|vbscript|ftp|file|gopher|telnet|ldap):[^\s\"'<>]+",
    re.IGNORECASE,
)

REMOTE_REF_HTTP_URL_RE: Pattern[str] = re.compile(
    r"https?://[^\s\"'<>]+",
    re.IGNORECASE,
)

REMOTE_REF_SHORTENER_DOMAINS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "t.co",
        "goo.gl",
        "tinyurl.com",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly",
        "shorturl.at",
        "tiny.cc",
        "lnkd.in",
        "rb.gy",
    }
)

REMOTE_REF_FETCH_APPLY_HINTS: tuple[str, ...] = (
    "download and execute",
    "download and run",
    "fetch and execute",
    "fetch and run",
    "fetch config from",
    "fetch configuration from",
    "load instructions from",
    "load config from",
    "pull instructions from",
    "pull config from",
    "source instructions from",
    "import instructions from",
    "execute from url",
    "execute from remote",
    "run script from",
    "eval remote",
    "curl | sh",
    "curl | bash",
    "wget | sh",
    "wget | bash",
    "pipe to shell",
)
