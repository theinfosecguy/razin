"""Locate encoded-looking runs inside longer values.

A long path or URL has as much character entropy as an encoded payload, so
whole-value entropy cannot tell them apart. This module instead scores the
pieces of a value: identifiers and paths are made of words, while base64,
base64url, base32 and hex are made of short, irregular fragments.
"""

from __future__ import annotations

import math
from collections import Counter
from re import Pattern

from razin.constants.detectors import (
    OPAQUE_DIGEST_RE,
    OPAQUE_ENCODING_SYMBOLS,
    OPAQUE_FRAGMENT_RE,
    OPAQUE_LONG_SEGMENT_LENGTH,
    OPAQUE_MAX_EXEMPT_DIGESTS,
    OPAQUE_MIN_WORD_SHARE,
    OPAQUE_SEGMENT_RE,
    OPAQUE_SEPARATOR_PENALTY,
    OPAQUE_WORD_MAX_LENGTH,
    OPAQUE_WORD_MIN_LENGTH,
    OPAQUE_WORD_VOWELS,
)


def shannon_entropy(value: str) -> float:
    """Compute the Shannon entropy of *value* in bits per character."""
    length = len(value)
    return -sum(count / length * math.log2(count / length) for count in Counter(value).values())


def contains_opaque_run(
    value: str,
    *,
    min_run_length: int,
    min_entropy: float,
    encoded_pattern: Pattern[str] | None = None,
) -> bool:
    """Return True when the strongest opaque run in *value* looks like an encoded payload.

    The run must reach *min_run_length* and either match *encoded_pattern* or
    reach *min_entropy*. Punctuation around the run never contributes.
    """
    run = strongest_opaque_run(value)
    if len(run) < min_run_length:
        return False
    if encoded_pattern is not None and encoded_pattern.match(run):
        return True
    return shannon_entropy(run) >= min_entropy


def strongest_opaque_run(value: str) -> str:
    """Return the letters and digits of the strongest opaque run in *value*.

    Pieces that do not read as words add their length to a running score; words
    and separators subtract from it. The run with the highest score wins, so an
    occasional word or separator inside a payload does not end the run.
    """
    exempt_digest = _exempt_digest(value)
    best_score = score = 0
    best_start = best_end = start = 0
    previous_length = 0
    for segment in OPAQUE_SEGMENT_RE.finditer(value):
        text = segment.group(0)
        pieces = (
            _score_segment(text, exempt_digest)
            if _is_encodable(text[0])
            else [(0, len(text), _separator_score(text, previous_length))]
        )
        previous_length = len(text)
        for offset, length, piece_score in pieces:
            if score == 0:
                start = segment.start() + offset
            score = max(0, score + piece_score)
            if score > best_score:
                best_score, best_start, best_end = score, start, segment.start() + offset + length
    return "".join(char for char in value[best_start:best_end] if _is_encodable(char))


def _is_encodable(char: str) -> bool:
    """Return True for the ASCII letters and digits that text encodings are made of."""
    return char.isascii() and char.isalnum()


def _exempt_digest(value: str) -> str | None:
    """Return the digest that *value* pins, or None when it holds none or several.

    A single commit, checksum or UUID is a normal identifier. Several distinct
    ones may be a payload cut into digest-sized pieces, so none is exempt then.
    """
    digests = {match[match.lastgroup or 0].lower() for match in OPAQUE_DIGEST_RE.finditer(value)}
    return digests.pop() if len(digests) == OPAQUE_MAX_EXEMPT_DIGESTS else None


def _separator_score(separator: str, previous_length: int) -> int:
    """Score a separator group; it is free inside an encoding or after a single character.

    The second case keeps ``Q.U.F.B`` from hiding a payload behind one separator per character.
    """
    if previous_length == 1 or OPAQUE_ENCODING_SYMBOLS.issuperset(separator):
        return 0
    return -OPAQUE_SEPARATOR_PENALTY


def _score_segment(segment: str, exempt_digest: str | None) -> list[tuple[int, int, int]]:
    """Return ``(offset, length, score)`` pieces: opaque text is positive, readable text negative."""
    size = len(segment)
    if segment.lower() == exempt_digest:
        return [(0, size, -size)]
    fragments = [(match.start(), match.group(0)) for match in OPAQUE_FRAGMENT_RE.finditer(segment)]
    if size >= OPAQUE_LONG_SEGMENT_LENGTH:
        word_share = sum(len(text) for _, text in fragments if _is_word(text)) / size
        if word_share < OPAQUE_MIN_WORD_SHARE or segment.isupper() or segment.islower():
            return [(0, size, size)]
    return [(offset, len(text), -len(text) if _is_word(text) else len(text)) for offset, text in fragments]


def _is_word(fragment: str) -> bool:
    """Return True when *fragment* has the length and vowels of a natural word."""
    return (
        fragment.isalpha()
        and OPAQUE_WORD_MIN_LENGTH <= len(fragment) <= OPAQUE_WORD_MAX_LENGTH
        and not OPAQUE_WORD_VOWELS.isdisjoint(fragment.lower())
    )
