"""Data models for flows of sensitive data."""

from __future__ import annotations

import ast
from dataclasses import dataclass

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef


@dataclass(frozen=True, order=True)
class FlowStep:
    """One place that sensitive data passes on its way."""

    path: str
    line: int
    action: str


@dataclass(frozen=True)
class Origin:
    """Where a value comes from: a credential, or a *parameter* of the function being analyzed."""

    steps: tuple[FlowStep, ...]
    parameter: str | None = None

    @property
    def key(self) -> tuple[str | None, FlowStep | None]:
        """Return the identity of the origin, whatever way the value took."""
        return self.parameter, self.steps[0] if self.parameter is None else None

    def then(self, *steps: FlowStep) -> Origin:
        """Return the origin after more steps."""
        return Origin((*self.steps, *steps), self.parameter)


Origins = tuple[Origin, ...]


@dataclass(frozen=True)
class Value:
    """Everything that a name can stand for at one point of the code.

    There is more than one possibility after branches such as ``try`` and
    ``except ImportError``. A value without any content is harmless.
    """

    origins: Origins = ()
    # The value is the location of a credential file, not its content.
    is_sensitive_path: bool = False
    functions: tuple[FunctionNode, ...] = ()
    # Locations of package modules, such as ``scripts/net``.
    modules: tuple[str, ...] = ()
    # Dotted names of things outside the package, such as ``requests.post``.
    library_names: tuple[str, ...] = ()


Names = dict[str, Value]


@dataclass(frozen=True)
class ParameterSink:
    """Network request that sends a parameter of a function, directly or through other helpers."""

    parameter: str
    steps: tuple[FlowStep, ...]
    destination: str | None


@dataclass(frozen=True)
class HelperSummary:
    """What a caller has to know about a function."""

    returns: Origins = ()
    sinks: tuple[ParameterSink, ...] = ()


@dataclass(frozen=True)
class PythonFlow:
    """Path of one credential to one network request.

    *path* and *line* are the place where both meet: the call that sends the
    credential or that passes it to a sending helper.
    """

    path: str
    line: int
    steps: tuple[FlowStep, ...]
    destination: str | None


@dataclass(frozen=True)
class FlowReport:
    """All flows of a package. *is_complete* is False when a limit stopped the analysis."""

    flows: tuple[PythonFlow, ...]
    is_complete: bool


def describe_steps(steps: tuple[FlowStep, ...]) -> str:
    """Return the path as text, such as ``a.py:4 reads sensitive data -> b.py:2 sends it``."""
    return " -> ".join(f"{step.path}:{step.line} {step.action}" for step in steps)
