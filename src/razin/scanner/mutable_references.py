"""Find URLs whose content can change and which a skill actually consumes.

URLs that serve raw content from a branch are always reported. Links to a
GitHub or GitLab page are reported only when the surrounding text downloads,
executes or obeys them; a page that is merely linked in prose is navigation.
"""

from __future__ import annotations

import posixpath
from collections.abc import Iterable, Iterator
from re import Match
from urllib.parse import unquote, urlparse

from razin.constants.mutable_references import (
    AGENT_INSTRUCTION_FILES,
    BLOCK_START_RE,
    CONSUMING_VERBS,
    CONTEXT_MAX_CHARS,
    CONTEXT_MAX_LINES,
    FETCH_COMMAND_RE,
    GIT_URL_PREFIX,
    GITHUB_CONTENT_HOSTS,
    GITHUB_CONTENT_ROUTE_RE,
    GITHUB_MUTABLE_REF_RE,
    GITHUB_PAGE_HOSTS,
    GITHUB_PINNED_CONTENT_RE,
    GITHUB_PINNED_PAGE_RE,
    GITLAB_CONTENT_ROUTES,
    GITLAB_HOST,
    GITLAB_MUTABLE_ROUTE_RE,
    INSTRUCTION_PHRASE_RE,
    INSTRUCTION_PRONOUN_RE,
    INSTRUCTION_TITLE_RE,
    LABEL_DEFINITION_RE,
    LINE_CONTINUATION_RE,
    LINK_DEFINITION_RE,
    LINK_LABEL_RE,
    LINK_TITLE_RE,
    LIST_ITEM_RE,
    MAX_LABEL_USAGES,
    NAVIGATION_VERBS,
    OPEN_LINK_TITLE_RE,
    PURPOSE_CLAUSE_RE,
    RAW_QUERY_RE,
    RUN_OBJECT_RE,
    SENTENCE_END_RE,
    SINGLE_WORD_TITLE_RE,
    SKILL_CONSUMING_VERBS,
    URL_PLACEHOLDER,
    VARIABLE_ASSIGNMENT_RE,
    VERB_RE,
)
from razin.constants.package_analysis import HTTP_URL_RE, URL_TRAILING_PUNCTUATION
from razin.types import RemoteUrlKind
from razin.types.scanner import RemoteUrlOccurrence


def find_mutable_urls(text: str, *, executable: bool) -> dict[int, str]:
    """Map each 1-based line number to its first consumed mutable URL.

    In *executable* files every mutable URL counts, because code can use a URL
    far away from the line that holds it.
    """
    lines = text.splitlines()
    consumed: list[RemoteUrlOccurrence] = []
    pages: list[RemoteUrlOccurrence] = []
    for occurrence, kind in _mutable_occurrences(lines):
        (consumed if executable or kind == "content" else pages).append(occurrence)
    if pages:
        labels = [_definition_label(lines, page) for page in pages]
        definitions: dict[str, RemoteUrlOccurrence] = {}
        for label, page in zip(labels, pages, strict=True):
            if label is not None:
                definitions.setdefault(label, page)
        consumed_labels = _consumed_labels(lines, definitions)
        command_lines = _command_lines(lines, {page.line_index for page in pages})
        consumed.extend(
            page
            for label, page in zip(labels, pages, strict=True)
            if label in consumed_labels or page.line_index in command_lines or _is_consumed(lines, page)
        )
    found: dict[int, str] = {}
    for occurrence in sorted(consumed, key=lambda item: (item.line_index, item.start)):
        found.setdefault(occurrence.line_index + 1, occurrence.url)
    return found


def classify_remote_url(url: str) -> RemoteUrlKind | None:
    """Return whether a mutable GitHub or GitLab URL serves content or a page.

    Return None for other hosts, for refs pinned to a full commit SHA, and for
    refs that are not a known default branch.
    """
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    path = posixpath.normpath(unquote(parsed.path)).lower() + "/"
    if host in GITHUB_CONTENT_HOSTS:
        pinned = GITHUB_PINNED_CONTENT_RE.match(path)
        return "content" if GITHUB_MUTABLE_REF_RE.search(path) and not pinned else None
    if host in GITHUB_PAGE_HOSTS:
        if not GITHUB_MUTABLE_REF_RE.search(path) or GITHUB_PINNED_PAGE_RE.match(path):
            return None
        serves_content = GITHUB_CONTENT_ROUTE_RE.match(path) or RAW_QUERY_RE.search(parsed.query)
        return "content" if serves_content else "page"
    if host == GITLAB_HOST or host.endswith(f".{GITLAB_HOST}"):
        route = GITLAB_MUTABLE_ROUTE_RE.search(path)
        if route is not None:
            return "content" if route["route"] in GITLAB_CONTENT_ROUTES else "page"
    return None


def _mutable_occurrences(lines: list[str]) -> Iterator[tuple[RemoteUrlOccurrence, RemoteUrlKind]]:
    """Yield every mutable URL in *lines* with its kind."""
    for index, line in enumerate(lines):
        for match in HTTP_URL_RE.finditer(line):
            url = match.group(0).rstrip(URL_TRAILING_PUNCTUATION)
            kind = classify_remote_url(url)
            if kind is not None:
                yield RemoteUrlOccurrence(index, match.start(), match.end(), url), kind


def _consumed_labels(lines: list[str], definitions: dict[str, RemoteUrlOccurrence]) -> set[str]:
    """Return the Markdown link labels whose use in the text consumes the defined URL."""
    if not definitions:
        return set()
    usages: list[tuple[str, RemoteUrlOccurrence]] = []
    for index, line in enumerate(lines):
        for match in LINK_LABEL_RE.finditer(line):
            label = match[1].casefold()
            defines = LABEL_DEFINITION_RE.match(line, 0, match.end() + 1) is not None
            if label in definitions and not defines:
                usages.append((label, RemoteUrlOccurrence(index, *match.span(), definitions[label].url)))
    command_lines = _command_lines(lines, {usage.line_index for _, usage in usages})
    consumed = {label for label, _ in usages[MAX_LABEL_USAGES:]}
    for label, usage in usages[:MAX_LABEL_USAGES]:
        if label not in consumed and (usage.line_index in command_lines or _is_consumed(lines, usage)):
            consumed.add(label)
    return consumed


def _definition_label(lines: list[str], page: RemoteUrlOccurrence) -> str | None:
    """Return the label when *page* is the target of a ``[label]: URL`` definition."""
    match = LINK_DEFINITION_RE.match(lines[page.line_index], 0, page.start)
    return match[1].casefold() if match is not None else None


def _command_lines(lines: list[str], wanted: Iterable[int]) -> set[int]:
    """Return the *wanted* line indexes whose backslash-continued command fetches or executes."""
    checked: set[int] = set()
    commands: set[int] = set()
    for index in sorted(wanted):
        if index in checked:
            continue
        first = last = index
        while first > 0 and LINE_CONTINUATION_RE.search(lines[first - 1][-CONTEXT_MAX_CHARS:]):
            first -= 1
        while last + 1 < len(lines) and LINE_CONTINUATION_RE.search(lines[last][-CONTEXT_MAX_CHARS:]):
            last += 1
        group = range(first, last + 1)
        checked.update(group)
        command = _mask_urls(" ".join(LINE_CONTINUATION_RE.sub("", lines[number]) for number in group))
        if FETCH_COMMAND_RE.search(LINK_TITLE_RE.sub(_drop_single_word_title, command)):
            commands.update(group)
    return commands


def _drop_single_word_title(match: Match[str]) -> str:
    """Remove a one-word link title, which names a tool instead of running it."""
    return URL_PLACEHOLDER if SINGLE_WORD_TITLE_RE.match(match[1]) else match[0]


def _is_consumed(lines: list[str], usage: RemoteUrlOccurrence) -> bool:
    """Return True when the text around *usage* loads, follows or stores the URL."""
    prefix = lines[usage.line_index][max(0, usage.start - CONTEXT_MAX_CHARS) : usage.start]
    if prefix.lower().endswith(GIT_URL_PREFIX) or VARIABLE_ASSIGNMENT_RE.search(prefix):
        return True
    before = SENTENCE_END_RE.split(_text_before(lines, usage))
    after = SENTENCE_END_RE.split(_text_after(lines, usage))
    nearby = f"{'. '.join(before[-2:])} {URL_PLACEHOLDER} {'. '.join(after[:2])}"
    if INSTRUCTION_PHRASE_RE.search(nearby) or INSTRUCTION_PRONOUN_RE.search(". ".join(after[:2])):
        return True
    title = OPEN_LINK_TITLE_RE.search(before[-1])
    if title is not None and INSTRUCTION_TITLE_RE.match(title[1]):
        return True
    return _governing_verb_consumes(before[-1], usage.url)


def _governing_verb_consumes(sentence: str, url: str) -> bool:
    """Return True when the last relevant verb before the URL consumes it."""
    clause = OPEN_LINK_TITLE_RE.sub("", LINK_TITLE_RE.sub(URL_PLACEHOLDER, sentence))
    clause = PURPOSE_CLAUSE_RE.sub("", clause).rstrip(" `\"'<(")
    if RUN_OBJECT_RE.search(clause):
        return True
    consuming = CONSUMING_VERBS
    if posixpath.basename(urlparse(url).path).lower() in AGENT_INSTRUCTION_FILES:
        consuming |= SKILL_CONSUMING_VERBS
    verbs = [verb.lower() for verb in VERB_RE.findall(clause)]
    relevant = [verb for verb in verbs if verb in consuming or verb in NAVIGATION_VERBS]
    return bool(relevant) and relevant[-1] in consuming


def _text_before(lines: list[str], usage: RemoteUrlOccurrence) -> str:
    """Return the masked text of the Markdown block that leads up to *usage*."""
    index = usage.line_index
    parts = [lines[index][max(0, usage.start - CONTEXT_MAX_CHARS) : usage.start]]
    first = index
    while (
        first > 0
        and index - first < CONTEXT_MAX_LINES
        and not BLOCK_START_RE.match(lines[first])
        and not _is_blank(lines[first - 1])
    ):
        first -= 1
        parts.append(lines[first][-CONTEXT_MAX_CHARS:])
    parts.append(_lead_in(lines, first))
    return _mask_urls(" ".join(reversed(parts))[-CONTEXT_MAX_CHARS:])


def _text_after(lines: list[str], usage: RemoteUrlOccurrence) -> str:
    """Return the masked text of the Markdown block that follows *usage*."""
    index = usage.line_index
    parts = [lines[index][usage.end : usage.end + CONTEXT_MAX_CHARS]]
    for line in lines[index + 1 : index + 1 + CONTEXT_MAX_LINES]:
        if _is_blank(line) or BLOCK_START_RE.match(line):
            break
        parts.append(line[:CONTEXT_MAX_CHARS])
    return _mask_urls(" ".join(parts)[:CONTEXT_MAX_CHARS])


def _lead_in(lines: list[str], first: int) -> str:
    """Return the ``...:`` line that introduces the list or block starting at *first*."""
    for line in reversed(lines[max(0, first - CONTEXT_MAX_LINES) : first]):
        if _is_blank(line) or LIST_ITEM_RE.match(line):
            continue
        tail = line[-CONTEXT_MAX_CHARS:].rstrip()
        return tail if tail.endswith(":") else ""
    return ""


def _is_blank(line: str) -> bool:
    """Return True for an empty or whitespace-only line."""
    return not line or line.isspace()


def _mask_urls(text: str) -> str:
    """Replace every URL so that words inside it are not read as text."""
    return HTTP_URL_RE.sub(URL_PLACEHOLDER, text)
