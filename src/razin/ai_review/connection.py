"""HTTP opener whose connections can be cut from another thread."""

from __future__ import annotations

import http.client
import socket
import threading
from contextlib import suppress
from email.message import Message
from typing import IO, Any
from urllib.request import (
    HTTPHandler,
    HTTPRedirectHandler,
    HTTPSHandler,
    OpenerDirector,
    Request,
    build_opener,
)


class ConnectionGuard:
    """Open the connections of one request, and cut them from another thread.

    Connections are tracked before proxy negotiation and the TLS handshake.
    The guard keeps its own handle, because TLS takes over the original one.
    """

    def __init__(self) -> None:
        """Create a guard without connections."""
        self._lock = threading.Lock()
        self._handles: list[socket.socket] = []
        self.is_cut = False

    def connect(
        self, address: tuple[str, int], timeout: float | None = None, source_address: tuple[str, int] | None = None
    ) -> socket.socket:
        """Open and track a connection. Raise when the request already ended."""
        connection = socket.create_connection(address, timeout, source_address)
        with self._lock:
            if self.is_cut:
                connection.close()
                raise ConnectionAbortedError("request ended while connecting")
            self._handles.append(connection.dup())
        return connection

    def cut(self) -> None:
        """End every connection and refuse new ones."""
        with self._lock:
            self.is_cut = True
            for handle in self._handles:
                with suppress(OSError):
                    handle.shutdown(socket.SHUT_RDWR)
                handle.close()
            self._handles.clear()


def build_guarded_opener(guard: ConnectionGuard) -> OpenerDirector:
    """Return an opener that refuses redirects and opens its connections through *guard*."""

    class GuardedHTTPConnection(http.client.HTTPConnection):
        """Plain connection."""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            """Replace the function that opens the socket."""
            super().__init__(*args, **kwargs)
            self._create_connection = guard.connect

    class GuardedHTTPSConnection(http.client.HTTPSConnection):
        """TLS connection, directly or through a proxy."""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            """Replace the function that opens the socket."""
            super().__init__(*args, **kwargs)
            self._create_connection = guard.connect

    class GuardedHTTPHandler(HTTPHandler):
        """Open plain connections through the guard."""

        def http_open(self, req: Request) -> http.client.HTTPResponse:
            """Open *req* with a guarded connection."""
            return self.do_open(GuardedHTTPConnection, req)

    class GuardedHTTPSHandler(HTTPSHandler):
        """Open TLS connections through the guard."""

        def https_open(self, req: Request) -> http.client.HTTPResponse:
            """Open *req* with a guarded connection and default certificate checks."""
            return self.do_open(GuardedHTTPSConnection, req)

    return build_opener(_NoRedirectHandler, GuardedHTTPHandler, GuardedHTTPSHandler)


class _NoRedirectHandler(HTTPRedirectHandler):
    """Refuse redirects, which would forward the API key to another address."""

    def redirect_request(
        self, req: Request, fp: IO[bytes], code: int, msg: str, headers: Message, newurl: str
    ) -> Request | None:
        """Return None so that the redirect surfaces as an HTTP error."""
        return None
