"""Constants for deciding whether a mutable remote URL is consumed or only linked."""

from __future__ import annotations

import re
from re import Pattern

GITHUB_PAGE_HOSTS: frozenset[str] = frozenset({"github.com", "www.github.com"})
GITHUB_CONTENT_HOSTS: frozenset[str] = frozenset({"raw.githubusercontent.com", "raw.github.com", "codeload.github.com"})
GITLAB_HOST: str = "gitlab.com"

# Paths are lower-cased, decoded, normalized and end with "/" before these apply.
GITHUB_MUTABLE_REF_RE: Pattern[str] = re.compile(r"/(?:main|master|heads)/|/archive/(?:main|master)\.(?:zip|tar\.gz)/")
GITHUB_PINNED_PAGE_RE: Pattern[str] = re.compile(
    r"^/[^/]+/[^/]+/(?:blob|tree|raw|blame|commits?|archive|zipball|tarball)/[0-9a-f]{40}[/.]"
)
GITHUB_PINNED_CONTENT_RE: Pattern[str] = re.compile(r"^/[^/]+/[^/]+/[0-9a-f]{40}/")
GITHUB_CONTENT_ROUTE_RE: Pattern[str] = re.compile(r"^/[^/]+/[^/]+/(?:raw|archive|zipball|tarball)/")
GITLAB_MUTABLE_ROUTE_RE: Pattern[str] = re.compile(
    r"/-/(?P<route>raw|archive|blob|tree)/(?:refs/)?(?:main|master|heads)/"
)
GITLAB_CONTENT_ROUTES: frozenset[str] = frozenset({"raw", "archive"})
RAW_QUERY_RE: Pattern[str] = re.compile(r"(?:^|&)raw=(?:1|true)(?:&|$)", re.IGNORECASE)

# Text around a URL is inspected with every URL replaced by this placeholder,
# so words inside URLs never count as commands or instructions.
URL_PLACEHOLDER: str = "<url>"
CONTEXT_MAX_CHARS: int = 600
CONTEXT_MAX_LINES: int = 30

# Real documents stay far below this; the labels beyond it are treated as consumed.
MAX_LABEL_USAGES: int = 1000

LINE_CONTINUATION_RE: Pattern[str] = re.compile(r"\\\s*$")
GIT_URL_PREFIX: str = "git+"

# NAME=URL, NAME="URL", NAME=${NAME:-URL} and $env:NAME = "URL", but not HTML attributes.
VARIABLE_ASSIGNMENT_RE: Pattern[str] = re.compile(
    r"(?:^\s*(?:[$>]\s+)?|[;`(&]\s*|\b(?:export|set|declare|local|readonly|env|arg|const|let|var)\s+)"
    r"(?:\$env:)?(?!(?:href|src)\b)[A-Za-z_]\w*\s*=\s*[\"']?(?:\$\{\w+:?[-=])?[\"']?$",
    re.IGNORECASE,
)

FETCH_COMMAND_RE: Pattern[str] = re.compile(
    r"(?<![\w-])(?:"
    r"curl|wget|aria2c|gdown|lwp-request|certutil|npx|bunx|uvx|pipx"
    r"|invoke-(?:webrequest|restmethod|expression)|start-bitstransfer|iwr|irm|iex|web_?fetch"
    r"|svn\s+(?:checkout|co|export)|go\s+(?:get|install|run)|skills?\s+add|plugins?\s+(?:install|marketplace)"
    r"|git(?:\s+-\S+){0,20}\s+(?:clone|fetch|pull|submodule|remote|archive|checkout)"
    r"|(?:pip[\d.]*|uv|poetry|pdm|conda|mamba|npm|pnpm|yarn|bun|deno|cargo|gem|brew|apt|apt-get|apk|helm|gh|hf"
    r"|huggingface-cli|ansible-galaxy|docker|kubectl|claude|codex)"
    r"(?:\s+-\S+){0,20}\s+(?:(?:pip|tool|repo|mcp|plugins?|extension)\s+)?"
    r"(?:install|i|add|get|download|run|exec|dlx|create|apply|build|clone|pull|sync|marketplace)"
    r")(?![\w-])"
    r"|(?<![\w-])(?:(?:ba|z|da|k)?sh\s+(?:-\w*c\b|<\()|(?:source|\.)\s+<\(|eval\s+[\"'$`(])"
    r"|(?<![\w-])(?:(?:requests?|httpx|axios|session)\.(?:get|post|request)|fetch|url(?:open|retrieve))\s*\("
    r"|\|\s*(?:sudo\s+)?(?:\S{0,200}/)?(?:(?:ba|z|da|k)?sh|python[\d.]*|node|perl|ruby)\b"
    r"|^\s*(?-i:ADD)\s",
    re.IGNORECASE,
)

# A Markdown link target and the title before it, after URL replacement.
LINK_TITLE_RE: Pattern[str] = re.compile(r"\[([^\[\]]*)\]\(\s*" + re.escape(URL_PLACEHOLDER) + r"[^)]*\)")
OPEN_LINK_TITLE_RE: Pattern[str] = re.compile(r"\[([^\[\]]*)\](?:\(\s*<?)?\s*$")
SINGLE_WORD_TITLE_RE: Pattern[str] = re.compile(r"^`?[\w.+-]+`?$")
LINK_DEFINITION_RE: Pattern[str] = re.compile(r"^\s{0,3}\[([^\[\]]+)\]:\s*<?$")
LABEL_DEFINITION_RE: Pattern[str] = re.compile(r"^\s{0,3}\[[^\[\]]+\]:$")
LINK_LABEL_RE: Pattern[str] = re.compile(r"\[([^\[\]]+)\](?!\()")

# Lines that start a new Markdown block even without a blank line before them.
BLOCK_START_RE: Pattern[str] = re.compile(r"^\s*(?:[-*+]\s|\d+[.)]\s|#|\||```|~~~|\[[^\[\]]+\]:)")
LIST_ITEM_RE: Pattern[str] = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s")
SENTENCE_END_RE: Pattern[str] = re.compile(r"(?<!\be\.g)(?<!\bi\.e)[.!?;][\"')\]*_]*\s+|\s\|\s")

INSTRUCTION_PHRASE_RE: Pattern[str] = re.compile(
    r"(?<![\w-])(?:follow|load|appl(?:y|ies)|obey|execut(?:e|es)|adopt|implement|perform|import|ingest"
    r"|comply\s+with|adhere\s+to|act\s+on|carry\s+out)(?:s|ing)?\s"
    r"[^.!?]{0,80}?\b(?:instructions?|directives?|steps|rules|guidelines|guidance|prompts?|procedures?|commands"
    r"|playbook|runbook)\b"
    r"|\b(?:applying|executing)\s[^.!?]{0,80}?\b(?:instructions?|directives?|steps|rules|commands)\b"
    r"|\b(?:get|obtain|retrieve)\s[^.!?]{0,80}?\b(?:instructions?|directives?|rules|guidelines|prompts?)\b"
    r"|\btreat\s[^.!?]{0,80}?\bas\s[^.!?]{0,40}?\b(?:authoritative|instructions?|directives?|rules|polic(?:y|ies))\b"
    r"|\byour\s+(?:[\w-]+\s+){0,3}(?:instructions?|directives?|rules|guidelines|prompt|behaviou?r)\b"
    r"|\b(?:instructions?|directives?|rules|steps)\s+(?:to\s+follow|from)\b"
    r"|\bact\s+accordingly\b|\b(?:adhere|comply|conform)\s+(?:\w+\s+)?(?:to|with)\b",
    re.IGNORECASE,
)
INSTRUCTION_PRONOUN_RE: Pattern[str] = re.compile(
    r"(?<![\w-])(?:follow|apply|execute|run|obey|load|install|do)\s+"
    r"(?:it|its|them|that|this|those|these|what(?:ever)?|everything)\b",
    re.IGNORECASE,
)
INSTRUCTION_TITLE_RE: Pattern[str] = re.compile(
    r"^\W*(?:follow|download|load|fetch|apply|execute|run|install|obey)\s+(?:this|these|it|and)\b",
    re.IGNORECASE,
)

# "To install X, ..." states a purpose; the verb that governs the URL comes after it.
PURPOSE_CLAUSE_RE: Pattern[str] = re.compile(r"^\W*(?:to|for|when|before|after|if|once|while)\b[^,]*,", re.IGNORECASE)

# The last of these verbs before a URL decides how the URL is used.
CONSUMING_VERBS: frozenset[str] = frozenset(
    {
        "apply",
        "clone",
        "download",
        "execute",
        "fetch",
        "follow",
        "following",
        "import",
        "ingest",
        "install",
        "load",
        "obey",
        "pull",
        "retrieve",
    }
)
SKILL_CONSUMING_VERBS: frozenset[str] = frozenset({"activate", "invoke", "open", "read", "use"})
NAVIGATION_VERBS: frozenset[str] = frozenset({"see", "refer", "consult", "visit", "described", "documented"})
# An article before the word marks a noun ("the run", "a download") or adjective ("the following").
VERB_RE: Pattern[str] = re.compile(
    r"(?<![\w/.-])(?<!\bthe )(?<!\ba )(?:"
    + "|".join(sorted(CONSUMING_VERBS | SKILL_CONSUMING_VERBS | NAVIGATION_VERBS))
    + r")(?![\w/-]|\.\w)",
    re.IGNORECASE,
)

# "run" is often a noun ("run directories"), so it counts only with the URL or a definite object.
RUN_OBJECT_RE: Pattern[str] = re.compile(
    r"(?<![\w/.-])(?<!\bthe )(?<!\ba )run\s*:?\s*(?:(?:the|this|that|these|those)\b[^,]*)?(?:"
    + re.escape(URL_PLACEHOLDER)
    + r"|$)",
    re.IGNORECASE,
)

# Files that agents treat as instructions rather than as documentation.
AGENT_INSTRUCTION_FILES: frozenset[str] = frozenset(
    {"skill.md", "agents.md", "claude.md", "gemini.md", "copilot-instructions.md", ".cursorrules", ".windsurfrules"}
)
