import time
from collections import Counter, deque
from dataclasses import dataclass, field

import httpx
from starlette.requests import Request

from .config import ADMIN_SESSION_COOKIE, RESERVED_NAMESPACES

HOP_BY_HOP = {
    b"host", b"connection", b"content-length", b"transfer-encoding", b"keep-alive",
    b"upgrade", b"te", b"trailer",
}
SENSITIVE = {b"authorization", b"cookie", b"set-cookie", b"x-api-key"}


def resolve_public_path(path: str, secret_path: str) -> str | None:
    path = path.removeprefix("/")
    prefix = secret_path.strip("/")
    if path.split("/", 1)[0] in RESERVED_NAMESPACES:
        return None
    if prefix and path != prefix and not path.startswith(prefix + "/"):
        return None
    return "/" + (path.removeprefix(prefix).removeprefix("/") if prefix else path)


def filter_headers(headers, *, remove=()):
    excluded = HOP_BY_HOP.union(remove)
    for name, value in headers:
        if name.lower() == b"connection":
            excluded.update(token.strip().lower() for token in value.split(b","))
    return [
        (name.lower(), value) for name, value in headers
        if name.lower() not in excluded and not name.lower().startswith(b"proxy-")
    ]


def headers_for_history(headers):
    return [
        [name.lower().decode("latin-1"), "[REDACTED]" if name.lower() in SENSITIVE
         or name.lower().startswith(b"proxy-") else value.decode("latin-1")]
        for name, value in headers
    ]


def upstream_url(target: str, query: bytes) -> httpx.URL:
    url = httpx.URL(target)
    if not query:
        return url
    combined = b"&".join(part for part in (url.query, query) if part)
    return url.copy_with(query=combined)


@dataclass
class Preview:
    limit: int
    data: bytearray = field(default_factory=bytearray)
    truncated: bool = False

    def append(self, chunk: bytes) -> None:
        remaining = self.limit - len(self.data)
        self.data.extend(chunk[:remaining])
        self.truncated |= len(chunk) > remaining


class RateLimiter:
    def __init__(self, limit: int):
        self.limit = limit
        self.events = deque()
        self.counts = Counter()

    def retry_after(self, ip: str) -> int | None:
        if not self.limit:
            return None
        now = time.monotonic()
        while self.events and self.events[0][0] <= now - 60:
            _, expired_ip = self.events.popleft()
            self.counts[expired_ip] -= 1
            if not self.counts[expired_ip]:
                del self.counts[expired_ip]
        if self.counts[ip] >= self.limit:
            return 60
        self.events.append((now, ip))
        self.counts[ip] += 1
        return None


async def build_upstream_request(
    request: Request, url: httpx.URL, preview: Preview, *, strip_api_key: bool,
) -> httpx.Request:
    remove = {b"x-forwarded-for"}
    if strip_api_key:
        remove.add(b"x-api-key")
    headers = []
    for name, value in filter_headers(request.scope["headers"], remove=remove):
        if name == b"cookie":
            parts = value.split(b";")
            public = [part for part in parts if part.partition(b"=")[0].strip() != ADMIN_SESSION_COOKIE.encode()]
            if len(public) != len(parts):
                value = b";".join(public).strip()
            if not value:
                continue
        headers.append((name, value))
    if request.client:
        headers.append((b"x-forwarded-for", request.client.host.encode("ascii")))

    incoming = request.stream()
    first = await anext(incoming, b"")
    async def content():
        preview.append(first)
        yield first
        async for chunk in incoming:
            if chunk:
                preview.append(chunk)
                yield chunk

    outbound = httpx.Request(request.method, url, headers=headers, content=content() if first else None)
    # HTTP methods are case-sensitive, but the HTTPX constructor uppercases them.
    outbound.method = request.method
    return outbound
