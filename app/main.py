import hmac
import json
import logging
import sqlite3
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path

import anyio
import httpx
import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect
from starlette.routing import Route

from .admin import make_session_signer, router as admin_router
from .config import RESERVED_NAMESPACES, Settings, get_settings
from .db import Database
from .proxy import Preview, RateLimiter, build_upstream_request, filter_headers, headers_for_history, upstream_url

log = logging.getLogger("uvicorn.error")


async def record(request, outbound, response, target, request_preview, response_preview, status, error, timestamp, started):
    duration_ms = round((time.perf_counter() - started) * 1000, 3)
    path = (request.scope.get("raw_path") or request.scope["path"].encode()).decode("ascii", errors="backslashreplace")
    item_id = None
    try:
        item_id = await run_in_threadpool(lambda: request.app.state.db.add(
            timestamp=timestamp, method=request.method, path=path,
            query=request.scope["query_string"].decode("latin-1"),
            request_headers=json.dumps(headers_for_history(request.scope["headers"])),
            forwarded_headers=json.dumps(headers_for_history(outbound.headers.raw)) if outbound is not None else None,
            request_body=bytes(request_preview.data), request_truncated=int(request_preview.truncated),
            response_status=status,
            response_headers=json.dumps(headers_for_history(response.headers.raw if response is not None else ())),
            response_body=bytes(response_preview.data), response_truncated=int(response_preview.truncated),
            duration_ms=duration_ms, target_url=target, error=error,
        ))
    except sqlite3.Error:
        pass
    hidden_path = "/[secret]" if request.app.state.settings.secret_path.get_secret_value().strip("/") else path
    log.log(logging.INFO if item_id is not None else logging.ERROR, "%s", json.dumps({
        "method": request.method, "path": hidden_path, "status": status,
        "duration_ms": duration_ms, "id": item_id,
    }))


class ProxyEndpoint:
    async def __call__(self, scope, receive, send):
        request = Request(scope, receive, send)
        settings = request.app.state.settings
        path = request.path_params["path"]
        prefix = settings.secret_path.get_secret_value().strip("/")
        api_key = settings.api_key.get_secret_value()
        client_ip = request.client.host if request.client else "unknown"

        if path.split("/", 1)[0] in RESERVED_NAMESPACES:
            return await Response(status_code=404)(scope, receive, send)
        if prefix and path != prefix and not path.startswith(prefix + "/"):
            return await Response(status_code=404)(scope, receive, send)
        keys = request.headers.getlist("x-api-key")
        if api_key and (len(keys) != 1 or not hmac.compare_digest(keys[0].encode("latin-1"), api_key.encode())):
            return await Response(status_code=401)(scope, receive, send)
        if request.method == "CONNECT":
            return await Response(status_code=405)(scope, receive, send)
        if retry := request.app.state.limiter.retry_after(client_ip):
            return await Response(status_code=429, headers={"Retry-After": str(retry)})(scope, receive, send)

        route_path = "/" + (path.removeprefix(prefix).removeprefix("/") if prefix else path)
        await self.forward(request, route_path, settings, scope, receive, send)

    async def forward(self, request, route_path, settings, scope, receive, send):
        timestamp, started = time.time(), time.perf_counter()
        request_preview = Preview(settings.max_body_store_bytes)
        response_preview = Preview(settings.max_body_store_bytes)
        target = settings.target_url
        client = outbound = upstream = None
        status, error = 500, None
        headers_sent = False
        complete_response = False
        should_record = True
        cancelled = anyio.get_cancelled_exc_class()

        try:
            target = await run_in_threadpool(request.app.state.db.resolve_target, route_path, target)
            if target is None:
                should_record = False
                return await Response(status_code=404)(scope, receive, send)
            url = upstream_url(target, scope["query_string"])
            target = str(url)
            outbound = await build_upstream_request(
                request, url, request_preview, strip_api_key=bool(settings.api_key.get_secret_value()),
            )
            client = httpx.AsyncClient(
                timeout=settings.timeout_seconds, follow_redirects=False, trust_env=False,
                transport=request.app.state.upstream_transport,
            )
            upstream = await client.send(outbound, stream=True)
            if upstream.status_code < 200:
                raise httpx.RemoteProtocolError("unexpected informational response")
            status = upstream.status_code

            async def stream():
                if request.method == "HEAD" or status in {204, 304}:
                    return
                async for chunk in upstream.aiter_raw():
                    response_preview.append(chunk)
                    yield chunk

            async def start_aware_send(message):
                nonlocal headers_sent, complete_response
                if message["type"] == "http.response.start":
                    headers_sent = True
                await send(message)
                if message["type"] == "http.response.body" and not message.get("more_body", False):
                    complete_response = True

            response = StreamingResponse(stream(), status_code=status)
            response.raw_headers = filter_headers(upstream.headers.raw)
            await response(scope, receive, start_aware_send)
            if not complete_response:
                error = "client_disconnected"
        except cancelled:
            if not headers_sent:
                status = 499
            error = "client_disconnected"
            raise
        except (ClientDisconnect, OSError):
            if not headers_sent:
                status = 499
            error = "client_disconnected"
        except sqlite3.Error:
            status, error = 503, "database_unavailable"
            await Response(status_code=status)(scope, receive, send)
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            code, error = (504, "upstream_timeout") if isinstance(exc, httpx.TimeoutException) else (502, "upstream_error")
            if headers_sent:
                raise RuntimeError(error) from None
            status = code
            await Response(status_code=status)(scope, receive, send)
        except Exception:
            error = "response_interrupted" if headers_sent else "internal_error"
            if headers_sent:
                raise RuntimeError(error) from None
            await Response(status_code=status)(scope, receive, send)
        finally:
            with anyio.CancelScope(shield=True):
                try:
                    if upstream is not None:
                        await upstream.aclose()
                finally:
                    try:
                        if client is not None:
                            await client.aclose()
                    finally:
                        if should_record:
                            await record(request, outbound, upstream, target, request_preview, response_preview,
                                         status, error, timestamp, started)


def create_app(settings: Settings | None = None, upstream_transport: httpx.AsyncBaseTransport | None = None):
    @asynccontextmanager
    async def lifespan(app):
        config = settings or get_settings()
        app.state.settings = config
        app.state.db = await run_in_threadpool(Database, config.db_path, config.max_history)
        app.state.limiter = RateLimiter(config.rate_limit_per_minute)
        app.state.login_limiter = RateLimiter(12)
        app.state.session_signer = make_session_signer()
        app.state.upstream_transport = upstream_transport
        yield

    app = FastAPI(title="Webhook Proxy", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None,
                  redirect_slashes=False)
    app.include_router(admin_router)
    app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")

    @app.api_route("/healthz", methods=["GET", "HEAD"])
    def health():
        return {"status": "ok"}

    app.router.routes.append(Route("/{path:path}", endpoint=ProxyEndpoint()))
    return app


app = create_app()


if __name__ == "__main__":
    config = get_settings()
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    uvicorn.run(app, host=config.listen_host, port=config.listen_port,
                access_log=False, proxy_headers=bool(config.trusted_proxy_ips),
                forwarded_allow_ips=config.trusted_proxy_ips, log_config=None)
