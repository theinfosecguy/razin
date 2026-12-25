"""Build the review prompt for one skill."""

from __future__ import annotations

import json
import secrets

from razin.constants.ai_review import AI_FILE_BLOCK, AI_MAX_LISTED_OMISSIONS, AI_USER_PROMPT
from razin.model.ai_review import SkillBundle


def build_user_prompt(bundle: SkillBundle, *, nonce: str | None = None) -> str:
    """Return the user message with every file between unguessable markers.

    The random token keeps a skill from closing its own marker and writing
    text that looks like it comes from Razin. Paths are JSON strings, because
    file names are untrusted and may contain line breaks. Only paths without
    credentials are used.
    """
    nonce = nonce or secrets.token_hex(16)
    files = "\n\n".join(
        AI_FILE_BLOCK.format(nonce=nonce, path=json.dumps(file.shown_path), text=file.text) for file in bundle.files
    )
    listed = [
        {"path": member.shown_path, "reason": member.reason} for member in bundle.omitted[:AI_MAX_LISTED_OMISSIONS]
    ]
    return AI_USER_PROMPT.format(nonce=nonce, files=files, omitted=json.dumps(listed))
