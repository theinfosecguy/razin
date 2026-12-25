"""HTTP opener whose connections can be cut from another thread."""

from __future__ import annotations

import http.client
import socket
import threading
from collections.abc import Callable
from contextlib import suppress
from email.message import Message
from typing import IO
from urllib.request import (
    HTTPHandler,
    HTTPRedirectHandler,
    HTTPSHandler,
    OpenerDirector,
    Request,
    build_opener,
)


class ConnectionGuard:
    """Cut the connections of one request.

    Socket timeouts restart with every received byte, so they cannot bound a
    whole response. Shutting the socket down ends any read that is in progress.
    """

    def __init__(self) -> None:
        """Create a guard without connections."""
        self._lock = threading.Lock()
        self._sockets: list[socket.socket] = []
        self.is_cut = False

    def add(self, connection: socket.socket) -> None:
        """Track a new connection, or cut it when the request already ended."""
        with self._lock:
            self._sockets.append(connection)
            if self.is_cut:
                _shut_down(connection)

    def cut(self) -> None:
        """End every connection of the request."""
        with self._lock:
            self.is_cut = True
            for connection in self._sockets:
                _shut_down(connection)


def build_guarded_opener(guard: ConnectionGuard) -> OpenerDirector:
    """Return an opener that refuses redirects and reports its connections to *guard*."""

    class GuardedHTTPConnection(http.client.HTTPConnection):
        """Plain connection, used for tests and by HTTP proxies."""

        def connect(self) -> None:
            """Connect and register the socket."""
            super().connect()
            guard.add(self.sock)

    class GuardedHTTPSConnection(http.client.HTTPSConnection):
        """TLS connection."""

        def connect(self) -> None:
            """Connect and register the socket."""
            super().connect()
            guard.add(self.sock)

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


def _shut_down(connection: socket.socket) -> None:
    """Shut down the transport below any TLS layer, which another thread may be using."""
    shutdown: Callable[[socket.socket, int], None] = socket.socket.shutdown
    with suppress(OSError):
        shutdown(connection, socket.SHUT_RDWR)
