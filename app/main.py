import hmac
import json
import logging
import sqlite3
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import unquote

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
from .config import Settings, get_settings
from .db import Database
from .proxy import (
    Preview, RateLimiter, build_upstream_request, filter_headers, headers_for_history, resolve_public_path, upstream_url,
)

log = logging.getLogger("uvicorn.error")


async def record(request, outbound, response, target, request_preview, response_preview,
                 status, error, timestamp, started, *, is_test):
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
            duration_ms=duration_ms, target_url=target, error=error, is_test=int(is_test),
        ))
    except sqlite3.Error:
        pass
    hidden_path = "/[secret]" if request.app.state.settings.secret_path.get_secret_value().strip("/") else path
    log.log(logging.INFO if item_id is not None else logging.ERROR, "%s", json.dumps({
        "method": request.method, "path": hidden_path, "status": status,
        "duration_ms": duration_ms, "id": item_id,
    }))
    return item_id


class ProxyEndpoint:
    async def __call__(self, scope, receive, send):
        request = Request(scope, receive, send)
        settings = request.app.state.settings
        public_path = "/" + request.path_params["path"]
        route_path = resolve_public_path(public_path, settings.secret_path.get_secret_value())
        api_key = settings.api_key.get_secret_value()
        client_ip = request.client.host if request.client else "unknown"

        if route_path is None:
            return await Response(status_code=404)(scope, receive, send)
        keys = request.headers.getlist("x-api-key")
        if api_key and (len(keys) != 1 or not hmac.compare_digest(keys[0].encode("latin-1"), api_key.encode())):
            return await Response(status_code=401)(scope, receive, send)
        if request.method == "CONNECT":
            return await Response(status_code=405)(scope, receive, send)
        if retry := request.app.state.limiter.retry_after(client_ip):
            return await Response(status_code=429, headers={"Retry-After": str(retry)})(scope, receive, send)

        await self.forward(request, route_path, settings, scope, receive, send)

    async def test_route(self, app, public_path, target, payload, *, query=b""):
        scope = {
            "type": "http",
            "asgi": {"spec_version": "2.4"},
            "app": app,
            "method": payload.method,
            "path": unquote(public_path),
            "raw_path": public_path.encode("utf-8"),
            "query_string": query,
            "headers": payload.headers,
            "client": None,
        }

        async def receive():
            return {"type": "http.request", "body": payload.body, "more_body": False}

        async def send(_message):
            pass

        request = Request(scope, receive, send)
        return await self.forward(request, None, app.state.settings, scope, receive, send, test_target=target)

    async def forward(self, request, route_path, settings, scope, receive, send, *, test_target=None):
        timestamp, started = time.time(), time.perf_counter()
        request_preview = Preview(settings.max_body_store_bytes)
        response_preview = Preview(settings.max_body_store_bytes)
        is_test = test_target is not None
        target = test_target if is_test else settings.target_url
        item_id = None
        client = outbound = upstream = None
        status, error = 500, None
        headers_sent = False
        complete_response = False
        should_record = True
        cancelled = anyio.get_cancelled_exc_class()

        try:
            if not is_test:
                target = await run_in_threadpool(request.app.state.db.resolve_target, route_path, target)
                if target is None:
                    should_record = False
                    return await Response(status_code=404)(scope, receive, send)
            with anyio.fail_after(settings.timeout_seconds if is_test else None):
                url = upstream_url(target, scope["query_string"])
                target = str(url)
                outbound = await build_upstream_request(
                    request, url, request_preview,
                    strip_api_key=not is_test and bool(settings.api_key.get_secret_value()),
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
                        if is_test and response_preview.truncated:
                            break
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
        except sqlite3.Error:
            status, error = 503, "database_unavailable"
            await Response(status_code=status)(scope, receive, send)
        except (httpx.HTTPError, httpx.InvalidURL, TimeoutError) as exc:
            timed_out = isinstance(exc, (httpx.TimeoutException, TimeoutError))
            code, error = (504, "upstream_timeout") if timed_out else (502, "upstream_error")
            if headers_sent and not is_test:
                raise RuntimeError(error) from None
            if not headers_sent:
                status = code
                await Response(status_code=status)(scope, receive, send)
        except (ClientDisconnect, OSError):
            if not headers_sent:
                status = 499
            error = "client_disconnected"
        except Exception:
            error = "response_interrupted" if headers_sent else "internal_error"
            if headers_sent and not is_test:
                raise RuntimeError(error) from None
            if not headers_sent:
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
                            item_id = await record(request, outbound, upstream, target, request_preview,
                                                   response_preview, status, error, timestamp, started,
                                                   is_test=is_test)
        return item_id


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

    app.state.proxy_endpoint = ProxyEndpoint()
    app.router.routes.append(Route("/{path:path}", endpoint=app.state.proxy_endpoint))
    return app


app = create_app()


if __name__ == "__main__":
    config = get_settings()
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    uvicorn.run(app, host=config.listen_host, port=config.listen_port,
                access_log=False, proxy_headers=bool(config.trusted_proxy_ips),
                forwarded_allow_ips=config.trusted_proxy_ips, log_config=None)
