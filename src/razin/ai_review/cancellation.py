"""Stop signal shared by all requests of one review run."""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager

from razin.exceptions import AiReviewStoppedError


class StopSignal:
    """Tell workers to send nothing more, and optionally abort running requests."""

    def __init__(self) -> None:
        """Create a signal that is not set."""
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._aborts: set[Callable[[], None]] = set()
        self._reason = ""

    def stop(self, reason: str, *, abort_running: bool = False) -> None:
        """Set the signal. Only the first reason is kept."""
        with self._lock:
            if not self._event.is_set():
                self._reason = reason
                self._event.set()
            aborts = tuple(self._aborts) if abort_running else ()
        for abort in aborts:
            abort()

    def check(self) -> None:
        """Raise when the signal is set."""
        if self._event.is_set():
            raise AiReviewStoppedError(self._reason)

    def wait(self, seconds: float) -> None:
        """Wait before a retry, and raise as soon as the signal is set."""
        self._event.wait(seconds)
        self.check()

    @contextmanager
    def abortable(self, abort: Callable[[], None]) -> Iterator[None]:
        """Call *abort* when running requests are aborted inside this block."""
        with self._lock:
            self.check()
            self._aborts.add(abort)
        try:
            yield
        finally:
            with self._lock:
                self._aborts.discard(abort)
