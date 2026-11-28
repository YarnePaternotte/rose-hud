"""Rose HUD service (1.18.0): the full-screen HUD for any browser, run on the NAS (Dockge stack `hud`).

Standalone (stdlib only, not part of the linuxflow package), like camera_control.py.

    laptop daemon  --(one WebSocket, /link, Bearer password)-->  this service  --(/ws)-->  browsers

- The laptop's LinuxFlow daemon connects out to ``/link`` and sends its events (state, mic level,
  transcript, reply, tool, progress, context, done, ...). Only one laptop link at a time; a new one
  replaces the old one (a restarted daemon).
- Browsers (laptop screen, tablet, phone) open ``/`` and log in once with the HUD password. The
  cookie is signed with a key derived from that password, so it lasts ``HUD_SESSION_DAYS`` (30) on
  that device and changing the password logs every device out. No files are written.
- A new page first gets ``hello``: the laptop's last snapshot, whether the laptop is linked, and the
  last few events, then every event live. Commands from a page (H2 buttons) go to the laptop.

Safety: one password (HUD_PASSWORD in the stack's .env), compared in constant time; logins are
throttled per address; the page WebSocket needs the cookie and an Origin of this same host (no
cross-site use, no DNS rebinding, since the cookie belongs to the real address); only named files
from the hud folder are served; strict Content-Security-Policy, no-store, no referrer. Like the
laptop's 0600 control socket, the stream carries transcripts and answers: it is kept in memory only
and never logged. Plain HTTP on the home network; over Tailscale the traffic is encrypted.
"""

from __future__ import annotations

import asyncio
import base64
import collections
import contextlib
import hashlib
import hmac
import json
import logging
import os
import re
import struct
import time
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

VERSION = "1.18.0"
log = logging.getLogger("hud")

COOKIE = "rose_hud"
_HEADER_LIMIT = 16 * 1024
_READ_TIMEOUT = 10.0
_WRITE_TIMEOUT = 5.0
_PAGE_MESSAGE_MAX = 64 * 1024  # a page only sends small commands
_LINK_MESSAGE_MAX = 8 * 1024 * 1024  # the laptop: events, later (H2) camera pictures
_FORM_MAX = 4096
_MAX_PAGES = 8
_PAGE_QUEUE = 256
_RECENT = 40  # events a new page gets for its log column
_LOGIN_TRIES = 5  # failed logins per address ...
_LOGIN_WINDOW = 60.0  # ... per minute
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_FILE_RE = re.compile(r"^(?:fonts/)?[a-z0-9][a-z0-9_-]*\.(html|css|js|svg|png|woff2)$")
_PUBLIC = {"login.html", "hud.css"}  # what the login page needs
_TYPES = {
    "html": "text/html; charset=utf-8",
    "css": "text/css; charset=utf-8",
    "js": "text/javascript; charset=utf-8",
    "svg": "image/svg+xml",
    "png": "image/png",
    "woff2": "font/woff2",
}
_SNAPSHOT_KEYS = {"state": ("state", "mode"), "context": None, "language": ("language",)}
_UNRECENT = {"level", "hello"}

# opcodes
_TEXT, _BINARY, _CLOSE, _PING, _PONG = 0x1, 0x2, 0x8, 0x9, 0xA

Event = Mapping[str, Any]


@dataclass(frozen=True)
class Settings:
    password: str
    port: int = 8774
    static_dir: Path = Path("/app/hud")
    session_days: float = 30.0

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Settings:
        password = env.get("HUD_PASSWORD", "")
        if len(password) < 8:
            raise SystemExit("HUD_PASSWORD must be set (at least 8 characters) in the stack's .env")
        return cls(
            password=password,
            port=int(env.get("HUD_PORT", "8774")),
            static_dir=Path(env.get("HUD_STATIC", "/app/hud")),
            session_days=float(env.get("HUD_SESSION_DAYS", "30")),
        )


class ProtocolError(Exception):
    """The other side sent something that is not WebSocket as we speak it."""


# ---------------------------------------------------------------------- WebSocket frames


def accept_key(key: str) -> str:
    digest = hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()  # noqa: S324 - RFC 6455 says SHA-1
    return base64.b64encode(digest).decode("ascii")


def encode_frame(opcode: int, payload: bytes) -> bytes:
    """One unmasked, unfragmented frame (server to client)."""
    head = bytes([0x80 | opcode])
    size = len(payload)
    if size < 126:
        head += bytes([size])
    elif size < 1 << 16:
        head += bytes([126]) + struct.pack("!H", size)
    else:
        head += bytes([127]) + struct.pack("!Q", size)
    return head + payload


def unmask(payload: bytes, mask: bytes) -> bytes:
    if not payload:
        return payload
    size = len(payload)
    key = (mask * (size // 4 + 1))[:size]
    return (int.from_bytes(payload, "big") ^ int.from_bytes(key, "big")).to_bytes(size, "big")


async def read_frame(reader: asyncio.StreamReader, limit: int) -> tuple[int, bytes]:
    """One frame from a client. Clients always mask; no fragments, nothing above ``limit``."""
    first, second = await reader.readexactly(2)
    opcode = first & 0x0F
    if not first & 0x80 or opcode == 0:
        raise ProtocolError("fragmented messages are not supported")
    if not second & 0x80:
        raise ProtocolError("client frames must be masked")
    size = second & 0x7F
    if size == 126:
        (size,) = struct.unpack("!H", await reader.readexactly(2))
    elif size == 127:
        (size,) = struct.unpack("!Q", await reader.readexactly(8))
    if size > limit:
        raise ProtocolError("message too big")
    mask = await reader.readexactly(4)
    return opcode, unmask(await reader.readexactly(size), mask)


# ---------------------------------------------------------------------- sessions


class Sessions:
    """Stateless signed cookies: ``<expiry>.<signature>``; the key comes from the password."""

    def __init__(self, password: str, days: float, clock: Callable[[], float] = time.time) -> None:
        self._key = hashlib.sha256(b"rose-hud-session\0" + password.encode("utf-8")).digest()
        self._password = password.encode("utf-8")
        self._seconds = int(days * 86400)
        self._clock = clock

    @property
    def max_age(self) -> int:
        return self._seconds

    def password_ok(self, given: str) -> bool:
        return hmac.compare_digest(given.encode("utf-8"), self._password)

    def _sign(self, expiry: str) -> str:
        return hmac.new(self._key, expiry.encode("ascii"), hashlib.sha256).hexdigest()

    def issue(self) -> str:
        expiry = str(int(self._clock()) + self._seconds)
        return f"{expiry}.{self._sign(expiry)}"

    def valid(self, cookie: str) -> bool:
        expiry, _, signature = cookie.partition(".")
        if not expiry.isdigit() or not hmac.compare_digest(signature.encode(), self._sign(expiry).encode()):
            return False
        return int(expiry) > self._clock()


class Throttle:
    """At most ``_LOGIN_TRIES`` failed logins per address per ``_LOGIN_WINDOW`` seconds."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._fails: dict[str, collections.deque[float]] = {}

    def blocked(self, address: str) -> bool:
        fails = self._fails.get(address)
        if not fails:
            return False
        while fails and self._clock() - fails[0] > _LOGIN_WINDOW:
            fails.popleft()
        return len(fails) >= _LOGIN_TRIES

    def failed(self, address: str) -> None:
        if len(self._fails) > 1000:
            self._fails.clear()  # never grows without a limit
        self._fails.setdefault(address, collections.deque()).append(self._clock())


def cookie_value(header: str, name: str = COOKIE) -> str:
    for part in header.split(";"):
        key, _, value = part.strip().partition("=")
        if key == name:
            return value
    return ""


# ---------------------------------------------------------------------- HTTP helpers


@dataclass
class Request:
    method: str
    path: str
    query: str
    headers: dict[str, str]
    peer: str


def response(status: str, body: bytes = b"", content_type: str = "text/plain; charset=utf-8",
             extra: Mapping[str, str] | None = None) -> bytes:
    headers = {
        "Content-Type": content_type,
        "Content-Length": str(len(body)),
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "X-Frame-Options": "DENY",
        "Server": f"rose-hud/{VERSION}",
        "Connection": "close",
        **(extra or {}),
    }
    head = f"HTTP/1.1 {status}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
    return head.encode("latin-1") + body


CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data: blob:; "
    "connect-src 'self' ws: wss:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


async def read_request(reader: asyncio.StreamReader, peer: str) -> Request | None:
    try:
        async with asyncio.timeout(_READ_TIMEOUT):
            raw = await reader.readuntil(b"\r\n\r\n")
    except (TimeoutError, asyncio.LimitOverrunError, asyncio.IncompleteReadError):
        return None
    lines = raw.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
        return None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    path, _, query = parts[1].partition("?")
    return Request(parts[0], path, query, headers, peer)


def same_origin(request: Request) -> bool:
    """The Origin header (sent by browsers for WebSockets and POSTs) names this very host."""
    host = request.headers.get("host", "")
    origin = request.headers.get("origin")
    return bool(host) and origin in (f"http://{host}", f"https://{host}")


def upgrade_ok(request: Request) -> bool:
    headers = request.headers
    try:
        key_ok = len(base64.b64decode(headers.get("sec-websocket-key", ""), validate=True)) == 16
    except ValueError:
        key_ok = False
    return (
        request.method == "GET"
        and headers.get("upgrade", "").lower() == "websocket"
        and "upgrade" in headers.get("connection", "").lower()
        and headers.get("sec-websocket-version") == "13"
        and key_ok
    )


# ---------------------------------------------------------------------- the service


class Page:
    """One open browser page: a queue the fan-out fills, level events dropped first when it lags."""

    def __init__(self) -> None:
        self.queue: asyncio.Queue[Event] = asyncio.Queue(_PAGE_QUEUE)

    def put(self, event: Event) -> None:
        if self.queue.full():
            if event.get("event") == "level":
                return
            self.queue.get_nowait()
        self.queue.put_nowait(event)


class HudService:
    def __init__(self, settings: Settings, *, clock: Callable[[], float] = time.time,
                 monotonic: Callable[[], float] = time.monotonic) -> None:
        self.settings = settings
        self.sessions = Sessions(settings.password, settings.session_days, clock)
        self.throttle = Throttle(monotonic)
        self.snapshot: dict[str, Any] = {}
        self.recent: collections.deque[Event] = collections.deque(maxlen=_RECENT)
        self.pages: set[Page] = set()
        self.linked_since: float | None = None
        self._link_writer: asyncio.StreamWriter | None = None
        self._link_task: asyncio.Task[None] | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self._server: asyncio.Server | None = None
        self._clock = clock

    @property
    def port(self) -> int:
        return self.settings.port

    @property
    def linked(self) -> bool:
        return self._link_writer is not None

    async def start(self, host: str = "0.0.0.0") -> None:  # noqa: S104 - it is a LAN service
        self._server = await asyncio.start_server(self._on_client, host, self.settings.port, limit=_HEADER_LIMIT)
        port = self._server.sockets[0].getsockname()[1]
        self.settings = Settings(self.settings.password, port, self.settings.static_dir, self.settings.session_days)
        log.info("rose hud %s listening on port %d", VERSION, port)

    async def close(self) -> None:
        for task in list(self._tasks):
            task.cancel()
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(2):
                    await self._server.wait_closed()
            self._server = None

    # -------------------------------------------------------------- fan-out

    def publish(self, event: Event) -> None:
        """An event from the laptop: remember what a new page needs, then send it to every page."""
        kind = event.get("event")
        if kind == "hello":
            self.snapshot = {k: v for k, v in event.items() if k != "event"}
            self.recent.clear()
        elif kind in _SNAPSHOT_KEYS:
            keys = _SNAPSHOT_KEYS[kind]
            if keys is None:
                self.snapshot[str(kind)] = {k: v for k, v in event.items() if k != "event"}
            else:
                self.snapshot.update({k: event[k] for k in keys if k in event})
        if kind not in _UNRECENT:
            self.recent.append(event)
        out: Event = {**event, "event": "laptop"} if kind == "hello" else event
        for page in self.pages:
            page.put(out)

    def hello(self) -> dict[str, Any]:
        return {
            "event": "hello",
            "service": VERSION,
            "linked": self.linked,
            **self.snapshot,
            "recent": list(self.recent),
        }

    def _link_changed(self) -> None:
        for page in self.pages:
            page.put({"event": "link", "linked": self.linked})

    # -------------------------------------------------------------- HTTP

    async def _on_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        peer = writer.get_extra_info("peername")
        address = str(peer[0]) if isinstance(peer, tuple) else "?"
        try:
            request = await read_request(reader, address)
            if request is None:
                writer.write(response("400 Bad Request", b"bad request\n"))
            else:
                await self._route(request, reader, writer)
        except asyncio.CancelledError:
            pass  # shutdown
        except (OSError, TimeoutError, asyncio.IncompleteReadError) as exc:
            log.debug("client went away: %s", exc)
        finally:
            if task is not None:
                self._tasks.discard(task)
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    def _logged_in(self, request: Request) -> bool:
        return self.sessions.valid(cookie_value(request.headers.get("cookie", "")))

    async def _route(self, request: Request, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        path, method = request.path, request.method
        if path == "/health" and method == "GET":
            body = {"ok": True, "version": VERSION, "linked": self.linked, "pages": len(self.pages)}
            writer.write(response("200 OK", json.dumps(body).encode(), "application/json"))
        elif path == "/link":
            await self._link(request, reader, writer)
        elif path == "/ws":
            await self._page_socket(request, reader, writer)
        elif path == "/login" and method == "POST":
            await self._login(request, reader, writer)
        elif path == "/logout" and method == "POST":
            if not same_origin(request):
                writer.write(response("403 Forbidden", b"forbidden\n"))
                return
            writer.write(response("303 See Other", extra={
                "Location": "/", "Set-Cookie": f"{COOKIE}=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict"}))
        elif method not in ("GET", "HEAD"):
            writer.write(response("405 Method Not Allowed", b"method not allowed\n", extra={"Allow": "GET, POST"}))
        else:
            name = path.lstrip("/") or "index.html"
            if name == "index.html" and not self._logged_in(request):
                name = "login.html"
            elif name not in _PUBLIC and not self._logged_in(request):
                writer.write(response("403 Forbidden", b"log in first\n"))
                return
            await self._file(writer, name, head=method == "HEAD", error="wrong=1" in request.query)

    async def _file(self, writer: asyncio.StreamWriter, name: str, *, head: bool, error: bool = False) -> None:
        match = _FILE_RE.match(name)
        path = self.settings.static_dir / name
        if match is None or not path.is_file():
            writer.write(response("404 Not Found", b"not found\n"))
            return
        try:
            body = await asyncio.to_thread(path.read_bytes)
        except OSError:
            writer.write(response("404 Not Found", b"not found\n"))
            return
        if name == "login.html":
            note = "Wrong password, or too many tries: wait a minute." if error else ""
            body = body.replace(b"{{error}}", note.encode())
        out = response("200 OK", body, _TYPES[match.group(1)], {"Content-Security-Policy": CSP})
        writer.write(out[: len(out) - len(body)] if head else out)
        async with asyncio.timeout(_WRITE_TIMEOUT):
            await writer.drain()

    async def _login(self, request: Request, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if request.headers.get("origin") is not None and not same_origin(request):
            writer.write(response("403 Forbidden", b"forbidden\n"))
            return
        try:
            size = int(request.headers.get("content-length", ""))
        except ValueError:
            size = -1
        if not 0 <= size <= _FORM_MAX:
            writer.write(response("413 Content Too Large", b"too big\n"))
            return
        async with asyncio.timeout(_READ_TIMEOUT):
            body = await reader.readexactly(size)
        form = urllib.parse.parse_qs(body.decode("utf-8", "replace"))
        given = (form.get("password") or [""])[0]
        if self.throttle.blocked(request.peer) or not self.sessions.password_ok(given):
            self.throttle.failed(request.peer)
            log.warning("failed HUD login from %s", request.peer)
            writer.write(response("303 See Other", extra={"Location": "/?wrong=1"}))
            return
        cookie = (f"{COOKIE}={self.sessions.issue()}; Max-Age={self.sessions.max_age}; Path=/; "
                  "HttpOnly; SameSite=Strict")
        if request.headers.get("x-forwarded-proto") == "https":
            cookie += "; Secure"
        log.info("HUD login from %s", request.peer)
        writer.write(response("303 See Other", extra={"Location": "/", "Set-Cookie": cookie}))

    # -------------------------------------------------------------- WebSockets

    @staticmethod
    def _switch(writer: asyncio.StreamWriter, request: Request) -> None:
        key = request.headers["sec-websocket-key"]
        writer.write(
            (
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept_key(key)}\r\n\r\n"
            ).encode("ascii")
        )

    @staticmethod
    async def _send(writer: asyncio.StreamWriter, event: Event) -> None:
        writer.write(encode_frame(_TEXT, json.dumps(event, ensure_ascii=False).encode("utf-8")))
        async with asyncio.timeout(_WRITE_TIMEOUT):  # a reader that stopped reading is dropped
            await writer.drain()

    async def _page_socket(self, request: Request, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if not upgrade_ok(request):
            writer.write(response("400 Bad Request", b"websocket upgrade expected\n"))
            return
        if not same_origin(request) or not self._logged_in(request):
            writer.write(response("403 Forbidden", b"log in first\n"))
            return
        if len(self.pages) >= _MAX_PAGES:
            writer.write(response("503 Service Unavailable", b"too many HUD pages open\n"))
            return
        self._switch(writer, request)
        page = Page()
        self.pages.add(page)
        try:
            await self._send(writer, self.hello())
            await self._pump(reader, writer, page.queue, _PAGE_MESSAGE_MAX, self._from_page)
        finally:
            self.pages.discard(page)

    async def _link(self, request: Request, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if not upgrade_ok(request):
            writer.write(response("400 Bad Request", b"websocket upgrade expected\n"))
            return
        scheme, _, given = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or self.throttle.blocked(request.peer) or not self.sessions.password_ok(given):
            self.throttle.failed(request.peer)
            log.warning("refused a laptop link from %s (wrong password)", request.peer)
            writer.write(response("401 Unauthorized", b"wrong password\n"))
            return
        if self._link_task is not None and not self._link_task.done():
            self._link_task.cancel()  # a restarted daemon replaces the old link
        self._link_task = asyncio.current_task()
        self._switch(writer, request)
        self._link_writer = writer
        self.linked_since = self._clock()
        log.info("laptop linked from %s", request.peer)
        self._link_changed()
        try:
            await self._pump(reader, writer, None, _LINK_MESSAGE_MAX, self.publish)
        finally:
            if self._link_writer is writer:
                self._link_writer = None
                self.linked_since = None
                log.info("laptop link closed")
                self._link_changed()

    def _from_page(self, message: Event) -> None:
        """A page's command (H2 buttons) goes to the laptop, which decides what to do with it."""
        if not isinstance(message.get("cmd"), str):
            return
        writer = self._link_writer
        if writer is None:
            return
        data = json.dumps({"event": "command", "cmd": message["cmd"], "args": message.get("args") or {}})
        writer.write(encode_frame(_TEXT, data.encode("utf-8")))

    async def _pump(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                    queue: asyncio.Queue[Event] | None, limit: int,
                    on_message: Callable[[Event], None]) -> None:
        """Send what the queue gets; hand each JSON object that arrives to ``on_message``."""
        incoming: asyncio.Future[tuple[int, bytes]] = asyncio.ensure_future(read_frame(reader, limit))
        outgoing: asyncio.Future[Event] | None = asyncio.ensure_future(queue.get()) if queue else None
        try:
            while True:
                waiting: set[asyncio.Future[Any]] = {incoming}
                if outgoing is not None:
                    waiting.add(outgoing)
                done, _ = await asyncio.wait(waiting, return_when=asyncio.FIRST_COMPLETED)
                if outgoing is not None and outgoing in done:
                    await self._send(writer, outgoing.result())
                    outgoing = asyncio.ensure_future(queue.get()) if queue else None
                if incoming in done:
                    try:
                        opcode, payload = incoming.result()
                    except ProtocolError as exc:
                        log.debug("bad frame: %s", exc)
                        writer.write(encode_frame(_CLOSE, struct.pack("!H", 1002)))
                        return
                    if opcode == _CLOSE:
                        writer.write(encode_frame(_CLOSE, payload[:2]))
                        return
                    if opcode == _PING:
                        writer.write(encode_frame(_PONG, payload))
                    elif opcode == _TEXT:
                        try:
                            message = json.loads(payload)
                        except ValueError:
                            message = None
                        if isinstance(message, dict) and isinstance(message.get("event", message.get("cmd")), str):
                            on_message(message)
                    incoming = asyncio.ensure_future(read_frame(reader, limit))
        finally:
            incoming.cancel()
            if outgoing is not None:
                outgoing.cancel()
            with contextlib.suppress(OSError, TimeoutError):
                async with asyncio.timeout(1):
                    await writer.drain()


async def main() -> None:
    logging.basicConfig(level=os.environ.get("HUD_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    service = HudService(Settings.from_env(os.environ))
    await service.start()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    import signal

    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, stop.set)
    await stop.wait()
    await service.close()


if __name__ == "__main__":
    asyncio.run(main())
