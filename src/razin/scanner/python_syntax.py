"""Small helpers for reading the Python syntax tree of a package file."""

from __future__ import annotations

import ast
import warnings
from collections.abc import Mapping

from razin.constants.package_analysis import CREDENTIAL_ENV_KEY_RE, SENSITIVE_PATH_RE


def parse_python(text: str) -> ast.Module:
    """Parse source without printing the syntax warnings of untrusted code."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        return ast.parse(text)


def python_aliases(tree: ast.Module) -> dict[str, str]:
    """Return the full name behind every name that a module imports."""
    aliases: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for name in node.names:
                aliases[name.asname or name.name.split(".")[0]] = name.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for name in node.names:
                aliases[name.asname or name.name] = f"{node.module}.{name.name}"
    return aliases


def canonical_name(node: ast.expr, aliases: Mapping[str, str]) -> str:
    """Return the dotted name of an expression with import aliases resolved."""
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = canonical_name(node.value, aliases)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def literal_string(node: ast.AST | None) -> str | None:
    """Return the value of a string literal, or None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def is_sensitive_source(node: ast.AST, aliases: dict[str, str]) -> bool:
    """Return True when any part of *node* reads a credential."""
    for child in ast.walk(node):
        if isinstance(child, ast.Subscript) and canonical_name(child.value, aliases) == "os.environ":
            key = literal_string(child.slice)
            if key and CREDENTIAL_ENV_KEY_RE.search(key):
                return True
        if not isinstance(child, ast.Call):
            continue
        canonical = canonical_name(child.func, aliases)
        if canonical in {"os.getenv", "os.environ.get"}:
            key = literal_string(child.args[0]) if child.args else None
            if key and CREDENTIAL_ENV_KEY_RE.search(key):
                return True
        if canonical == "open" or canonical.endswith((".read_text", ".read_bytes", ".open")):
            rendered = ast.unparse(child)
            if SENSITIVE_PATH_RE.search(rendered):
                return True
    return False


def network_payloads(call: ast.Call, canonical: str) -> tuple[list[ast.expr], str | None]:
    """Return the data that a request sends, and its destination when that is a literal."""
    request_calls = {
        "requests.post",
        "requests.put",
        "requests.patch",
        "requests.request",
        "httpx.post",
        "httpx.put",
        "httpx.patch",
        "httpx.request",
    }
    if canonical not in request_calls:
        return [], None
    url_index = 1 if canonical.endswith(".request") else 0
    destination = literal_string(call.args[url_index]) if len(call.args) > url_index else None
    payloads = [
        keyword.value
        for keyword in call.keywords
        if keyword.arg in {"data", "json", "body", "content", "files", "payload"}
    ]
    positional_index = url_index + 1
    if len(call.args) > positional_index:
        payloads.append(call.args[positional_index])
    return payloads, destination


def names_in(node: ast.AST | None) -> set[str]:
    """Return every variable name in an expression."""
    if node is None:
        return set()
    return {child.id for child in ast.walk(node) if isinstance(child, ast.Name)}
