import gzip
import hashlib
import hmac
import json
import re
import sqlite3
from contextlib import asynccontextmanager

import httpx
import pytest
from itsdangerous import TimestampSigner

from app.config import ADMIN_SESSION_COOKIE, Settings
from app.main import create_app

pytestmark = pytest.mark.anyio
PASSWORD = "test-password"
PAYLOAD = bytes(range(256)) + b"\x00\xff"
RAW_QUERY = b"q=%2f&q=a+b&blank=&bare&x=%FF&encoded=%252F"


@pytest.fixture
def anyio_backend():
    return "asyncio"


class Chunks(httpx.AsyncByteStream):
    def __init__(self, *chunks):
        self.chunks = chunks

    async def __aiter__(self):
        for chunk in self.chunks:
            if isinstance(chunk, Exception):
                raise chunk
            yield chunk


def response(status=200, *chunks, headers=None):
    return httpx.Response(status, headers=headers, stream=Chunks(*chunks))


@asynccontextmanager
async def service(tmp_path, handler, **overrides):
    options = {
        "db_path": str(tmp_path / "history.db"),
        "target_url": "https://upstream.test/receiver?fixed=1",
        "admin_password": PASSWORD,
        "secret_path": "",
        "api_key": "",
        "trusted_proxy_ips": "",
        "timeout_seconds": 30,
        "max_history": 1000,
        "max_body_store_bytes": 102400,
        "rate_limit_per_minute": 120,
    }
    app = create_app(Settings(_env_file=None, **(options | overrides)), httpx.MockTransport(handler))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("192.0.2.25", 50100))
        async with httpx.AsyncClient(transport=transport, base_url="https://proxy.test") as client:
            yield client, app.state.db


def form_token(page):
    return re.search(r'name="csrf_token" value="([^"]+)"', page.text)[1]


async def get_token(client, url):
    page = await client.get(url)
    assert page.status_code == 200
    return form_token(page)


async def sign_in(client, password=PASSWORD):
    token = await get_token(client, "/admin/login")
    return await client.post("/admin/login", data={"password": password, "csrf_token": token})


async def test_forward_preserves_query_method_hmac_headers_and_encoded_response(tmp_path):
    signature = hmac.new(b"webhook-key", PAYLOAD, hashlib.sha256).hexdigest()
    wire = gzip.compress(b"webhook response", mtime=0)
    upstream = response(307, wire[:10], wire[10:], headers=[
        ("content-encoding", "gzip"), ("content-length", str(len(wire))),
        ("location", "/still-a-redirect"), ("connection", "x-hop, keep-alive"),
        ("x-hop", "drop"), ("x-upstream", "first"), ("x-upstream", "second"),
        ("set-cookie", "a=1"), ("set-cookie", "b=2"),
    ])

    async def handler(request):
        assert request.method == "PROPFIND"
        assert request.url.raw_path == b"/receiver?fixed=1&" + RAW_QUERY
        assert request.content == PAYLOAD
        assert hmac.compare_digest(
            hmac.new(b"webhook-key", request.content, hashlib.sha256).hexdigest(),
            request.headers["x-signature"],
        )
        assert request.headers.get_list("x-repeat") == ["one", "two"]
        assert request.headers["host"] == "upstream.test"
        assert request.headers["x-forwarded-for"] == "192.0.2.25"
        assert request.headers["authorization"] == "Bearer sender"
        assert request.headers["cookie"] == "sender=1"
        assert not request.headers.keys() & {"connection", "x-hop", "proxy-other", "keep-alive", "te", "upgrade", "content-length"}
        return upstream

    async def incoming():
        yield PAYLOAD[:7]
        yield PAYLOAD[7:]

    async with service(tmp_path, handler) as (client, db):
        async with client.stream(
            "PROPFIND", "/different/path?" + RAW_QUERY.decode(), content=incoming(), headers=[
                ("connection", "X-Hop, upgrade"), ("connection", "TE"),
                ("x-hop", "discard"), ("proxy-other", "discard"), ("upgrade", "discard"),
                ("keep-alive", "discard"), ("te", "discard"), ("host", "caller.invalid"),
                ("x-forwarded-for", "spoofed"), ("x-repeat", "one"), ("x-repeat", "two"),
                ("authorization", "Bearer sender"), ("cookie", "sender=1"),
                ("x-signature", signature),
            ],
        ) as result:
            assert result.status_code == 307
            assert result.headers["content-encoding"] == "gzip"
            assert result.headers["location"] == "/still-a-redirect"
            assert result.headers.get_list("set-cookie") == ["a=1", "b=2"]
            assert result.headers.get_list("x-upstream") == ["first", "second"]
            assert not result.headers.keys() & {"connection", "x-hop", "content-length"}
            assert b"".join([chunk async for chunk in result.aiter_raw()]) == wire
        row = db.get(1)
        assert upstream.is_closed
        assert row["method"] == "PROPFIND"
        assert row["path"] == "/different/path"
        assert row["query"] == RAW_QUERY.decode()
        assert row["target_url"] == "https://upstream.test/receiver?fixed=1&" + RAW_QUERY.decode()
        assert row["request_body"] == PAYLOAD
        assert row["response_body"] == wire
        assert row["response_status"] == 307
        assert row["timestamp"] > 0 and row["duration_ms"] >= 0
        assert ["authorization", "[REDACTED]"] in json.loads(row["request_headers"])
        assert ["cookie", "[REDACTED]"] in json.loads(row["request_headers"])
        forwarded = json.loads(row["forwarded_headers"])
        assert ["host", "upstream.test"] in forwarded
        assert ["authorization", "[REDACTED]"] in forwarded
        assert all(name != "x-hop" for name, _ in forwarded)
        assert ["set-cookie", "[REDACTED]"] in json.loads(row["response_headers"])
        assert row["error"] is None


@pytest.mark.parametrize(("exception", "code", "reason"), [
    (httpx.ReadTimeout, 504, "upstream_timeout"),
    (httpx.ConnectError, 502, "upstream_error"),
])
async def test_upstream_errors_are_recorded(tmp_path, exception, code, reason):
    async def handler(request):
        raise exception("private information")
    async with service(tmp_path, handler) as (client, db):
        assert (await client.post("/error", content=b"sent")).status_code == code
        assert db.get(1)["error"] == reason
        assert db.get(1)["request_body"] == b"sent"


async def test_late_timeout_aborts_stream_and_records_partial_response(tmp_path):
    upstream = response(200, b"partial", httpx.ReadTimeout("private information"))
    async with service(tmp_path, lambda request: upstream) as (client, db):
        with pytest.raises(RuntimeError, match="^upstream_timeout$"):
            await client.get("/stream")
        row = db.get(1)
        assert row["response_status"] == 200
        assert row["response_body"] == b"partial"
        assert row["error"] == "upstream_timeout"
        assert upstream.is_closed


async def test_access_controls_rate_limiting_and_cookie_isolation(tmp_path):
    def handler(request):
        assert "x-api-key" not in request.headers
        assert request.headers["authorization"] == "Bearer sender"
        assert request.headers["cookie"] == "sender=one; more=two"
        return response(200, b"ok")
    async with service(tmp_path, handler, secret_path="secret/path", api_key="key",
                       rate_limit_per_minute=1) as (client, db):
        for path in ("/", "/secret/pathology", "/admin/private"):
            assert (await client.get(path)).status_code == 404
        assert (await client.get("/healthz")).json() == {"status": "ok"}
        assert (await client.get("/secret/path")).status_code == 401
        assert (await client.get("/secret/path", headers=[("x-api-key", "key"), ("x-api-key", "key")])).status_code == 401
        assert (await client.get("/secret/path/one", headers={
            "x-api-key": "key", "authorization": "Bearer sender",
            "cookie": f"sender=one; {ADMIN_SESSION_COOKIE}=token; more=two",
        })).status_code == 200
        limited = await client.get("/secret/path/two", headers={"x-api-key": "key", "x-forwarded-for": "other"})
        assert limited.status_code == 429
        assert limited.headers["retry-after"] == "60"
        assert len(db.list()) == 1
        assert ["x-api-key", "[REDACTED]"] in json.loads(db.get(1)["request_headers"])


async def test_admin_auth_csrf_target_rotation_and_persistence(tmp_path):
    def handler(request):
        return response(200, str(request.url).encode())

    async with service(tmp_path, handler) as (client, db):
        unauthenticated = await client.get("/admin")
        assert unauthenticated.status_code == 401
        assert "www-authenticate" not in unauthenticated.headers
        assert 'type="password"' in unauthenticated.text
        assert (await client.post("/admin/login", data={"password": PASSWORD})).status_code == 403
        assert (await sign_in(client, "incorrect")).status_code == 401
        login = await sign_in(client)
        assert login.status_code == 303 and login.headers["location"] == "/admin"
        cookie = next(value for value in login.headers.get_list("set-cookie") if value.startswith(ADMIN_SESSION_COOKIE + "="))
        assert {"HttpOnly", "Secure", "SameSite=strict", "Path=/admin", "Max-Age=28800"} <= set(cookie.split("; ")[1:])
        assert PASSWORD not in cookie
        assert (await client.get("/admin")).status_code == 200
        assert (await client.get("/test")).text == "https://upstream.test/receiver?fixed=1"
        form = {"target_url": "https://new.test/hook"}
        assert (await client.post("/admin/settings", data=form)).status_code == 403
        form["csrf_token"] = await get_token(client, "/admin/settings")
        for invalid in ("ftp://invalid.test", "https://", "https://invalid.test:garbage", "https://invalid.test:65536", "https://user:pass@example.org/h", "https://example.org/h#fragment"):
            assert (await client.post("/admin/settings", data=form | {"target_url": invalid})).status_code == 400
        assert (await client.post("/admin/settings", data=form)).status_code == 303
        assert (await client.get("/test?k=one&k=two")).text == "https://new.test/hook?k=one&k=two"
        assert db.get(2)["target_url"] == "https://new.test/hook?k=one&k=two"

    async with service(tmp_path, handler) as (client, _):
        assert (await client.get("/test")).text == "https://new.test/hook"


async def test_previews_retention_filters_details_and_clear(tmp_path):
    def handler(request):
        return response(202, b"\x00\x01", b"\xff\xfe")
    async with service(tmp_path, handler, max_history=2, max_body_store_bytes=3) as (client, db):
        await client.post("/old")
        await client.post("/chosen", content=b"abcd", headers={"content-type": "text/plain"})
        await client.put("/other", content=b"abc")
        assert [row["id"] for row in db.list()] == [3, 2]
        row = db.get(2)
        assert row["request_body"] == b"abc" and row["request_truncated"]
        assert row["response_body"] == b"\x00\x01\xff" and row["response_truncated"]
        assert not db.get(3)["request_truncated"]
        assert (await sign_in(client)).status_code == 303
        history = await client.get("/admin?method=POST&status=202&path=chosen")
        assert history.status_code == 200
        assert "/chosen" in history.text and "/other" not in history.text
        assert '/admin/history/2?method=POST&amp;status=202&amp;path=chosen' in history.text
        detail = await client.get("/admin/history/2?method=POST&status=202&path=chosen")
        assert detail.status_code == 200 and "00 01 ff" in detail.text and "abc" in detail.text
        assert 'href="/admin?method=POST&amp;status=202&amp;path=chosen"' in detail.text
        assert "Превью ограничено" in detail.text
        assert (await client.post("/admin/clear", data={"csrf_token": "invalid"})).status_code == 403
        token = await get_token(client, "/admin")
        assert (await client.post("/admin/clear", data={"csrf_token": token})).status_code == 303
        assert (await client.get("/admin/history/2")).status_code == 404
        assert not db.list()


async def test_head_and_no_content_never_forward_body(tmp_path):
    def handler(request):
        return response(200 if request.method == "HEAD" else 204, b"ignored", headers={"x-upstream": "yes"})
    async with service(tmp_path, handler) as (client, db):
        head = await client.head("/")
        no_content = await client.get("/")
        assert head.status_code == 200 and head.headers["x-upstream"] == "yes" and not head.content
        assert no_content.status_code == 204 and not no_content.content
        assert db.get(2)["response_body"] == b""


async def test_json_log_omits_secrets(tmp_path, caplog):
    with caplog.at_level("INFO", logger="uvicorn.error"):
        async with service(tmp_path, lambda request: response(200, b"upstream-secret"), secret_path="private-path") as (client, _):
            await client.post("/private-path?secret=hidden", content=b"secret-body")
    assert len(caplog.records) == 1
    entry = json.loads(caplog.records[0].getMessage())
    assert set(entry) == {"method", "path", "status", "duration_ms", "id"}
    assert entry["path"] == "/[secret]" and entry["id"] == 1

async def test_existing_database_without_forwarded_headers_is_migrated(tmp_path):
    async with service(tmp_path, lambda request: response(200, b"old")) as (client, _):
        assert (await client.get("/before")).status_code == 200
    with sqlite3.connect(tmp_path / "history.db") as connection:
        connection.execute("ALTER TABLE history DROP COLUMN forwarded_headers")
    async with service(tmp_path, lambda request: response(200, b"new")) as (client, db):
        assert db.get(1)["forwarded_headers"] is None
        assert (await sign_in(client)).status_code == 303
        assert (await client.get("/admin/history/1")).status_code == 200
        assert (await client.get("/after")).status_code == 200
        assert ["host", "upstream.test"] in json.loads(db.get(2)["forwarded_headers"])

async def test_session_signature_expiry_logout_and_csrf_scope(tmp_path, monkeypatch):
    stamp = 1_800_000_000
    monkeypatch.setattr(TimestampSigner, "get_timestamp", lambda self: stamp)
    async with service(tmp_path, lambda request: response()) as (client, _):
        assert (await sign_in(client)).status_code == 303
        signed = client.cookies.get(ADMIN_SESSION_COOKIE)
        csrf = await get_token(client, "/admin")
        assert (await client.get("/admin", headers={"cookie": f"{ADMIN_SESSION_COOKIE}={signed}invalid"})).status_code == 401
        assert (await client.post("/admin/logout", data={"csrf_token": "invalid"})).status_code == 403
        assert (await client.post("/admin/logout", data={"csrf_token": csrf})).status_code == 303
        assert client.cookies.get(ADMIN_SESSION_COOKIE) is None
        assert (await client.get("/admin")).status_code == 401
        assert (await sign_in(client)).status_code == 303
        assert (await client.post("/admin/clear", data={"csrf_token": csrf})).status_code == 403
        stamp += 8 * 60 * 60 + 1
        assert (await client.get("/admin")).status_code == 401


async def test_session_expires_after_restart_and_login_attempts_are_limited(tmp_path):
    async with service(tmp_path, lambda request: response()) as (client, _):
        assert (await sign_in(client)).status_code == 303
        signed = client.cookies.get(ADMIN_SESSION_COOKIE)
    async with service(tmp_path, lambda request: response()) as (client, _):
        assert (await client.get("/admin", headers={"cookie": f"{ADMIN_SESSION_COOKIE}={signed}"})).status_code == 401
        assert (await client.get("/admin", auth=("admin", PASSWORD))).status_code == 401
        for _ in range(12):
            assert (await sign_in(client, "incorrect")).status_code == 401
        limited = await sign_in(client)
        assert limited.status_code == 429
        assert limited.headers["retry-after"] == "60"


async def test_multiple_public_paths_route_independently_and_persist(tmp_path):
    async def handler(request):
        return response(201, str(request.url).encode())

    async with service(tmp_path, handler, secret_path="outer/key") as (client, db):
        assert (await sign_in(client)).status_code == 303
        assert (await client.get("/admin/settings/routes/new")).status_code == 200
        token = await get_token(client, "/admin/settings/routes/new")
        base = {"csrf_token": token, "enabled": "1"}
        pay = {"path": "/payments", "target_url": "https://pay.test/inbox?source=relay"}
        order = {"path": "/hooks/orders", "target_url": "https://orders.test/update"}
        for route in (pay, order):
            result = await client.post("/admin/settings/routes/new", data=base | route)
            assert result.status_code == 303
        assert (await client.post("/admin/settings/routes/new", data=base | pay)).status_code == 409
        listing = await client.get("/admin/settings")
        assert "/outer/key/payments" in listing.text
        assert "/outer/key/hooks/orders" in listing.text
        assert "https://orders.test/update" in listing.text
        assert (await client.get("/payments")).status_code == 404

        paid = await client.post("/outer/key/payments?param=%2f&param=a+b")
        orders = await client.patch("/outer/key/hooks/orders")
        legacy = await client.get("/outer/key/legacy")
        assert paid.status_code == orders.status_code == legacy.status_code == 201
        assert paid.text == "https://pay.test/inbox?source=relay&param=%2f&param=a+b"
        assert orders.text == "https://orders.test/update"
        assert legacy.text == "https://upstream.test/receiver?fixed=1"
        assert db.get(1)["target_url"] == paid.text and db.get(2)["target_url"] == orders.text

        order_id = next(r["id"] for r in db.routing_config("")["routes"] if r["path"] == "/hooks/orders")
        edit_url = f"/admin/settings/routes/{order_id}"
        assert (await client.get(edit_url)).status_code == 200
        revised = base | order | {"target_url": "https://orders-new.test/update"}
        assert (await client.post(edit_url, data=revised)).status_code == 303
        assert (await client.get("/outer/key/hooks/orders")).text == "https://orders-new.test/update"
        assert (await client.post(edit_url, data=revised | {"enabled": "0"})).status_code == 303
        assert (await client.get("/outer/key/hooks/orders")).status_code == 404
        assert (await client.get("/outer/key/legacy")).status_code == 201
        assert (await client.post("/admin/settings", data={
            "csrf_token": token, "target_url": "https://legacy.test/receive", "fallback_mode": "off",
        })).status_code == 303
        assert (await client.get("/outer/key/legacy")).status_code == 404
        assert (await client.get("/outer/key/payments/")).status_code == 404

    async with service(tmp_path, handler, secret_path="outer/key") as (client, db):
        assert (await client.get("/outer/key/legacy")).status_code == 404
        assert (await client.get("/outer/key/hooks/orders")).status_code == 404
        assert (await client.get("/outer/key/payments")).text == "https://pay.test/inbox?source=relay"
        assert (await sign_in(client)).status_code == 303
        token = await get_token(client, "/admin/settings")
        assert (await client.post(edit_url + "/delete", data={"csrf_token": "bad"})).status_code == 403
        assert (await client.post(edit_url + "/delete", data={"csrf_token": token})).status_code == 303
        assert (await client.get(edit_url)).status_code == 404
        assert (await client.get("/outer/key/hooks/orders")).status_code == 404
        assert (await client.post("/admin/settings", data={
            "csrf_token": token, "target_url": "https://legacy.test/receive", "fallback_mode": "on",
        })).status_code == 303
        assert (await client.get("/outer/key/hooks/orders")).text == "https://legacy.test/receive"
        assert db.get(2)["target_url"] == "https://orders.test/update"


async def test_route_forms_validate_paths_targets_auth_and_unique_updates(tmp_path):
    async with service(tmp_path, lambda request: response()) as (client, db):
        endpoint = "/admin/settings/routes/new"
        assert (await client.get(endpoint)).status_code == 401
        assert (await client.post(endpoint, data={"csrf_token": "bogus"})).status_code == 401
        assert (await sign_in(client)).status_code == 303
        token = await get_token(client, endpoint)
        base = {"csrf_token": token, "target_url": "https://one.test/a", "enabled": "1"}
        for path in ("", "word", "//absolute.test", "/admin/private", "/healthz", "/static/", "/x?y=1", "/x#anchor", "/../x", "/x/%61"):
            assert (await client.post(endpoint, data=base | {"path": path})).status_code == 400
        invalid_target = await client.post(endpoint, data=base | {"path": "/foo", "target_url": "ftp://external.test/a"})
        assert invalid_target.status_code == 400
        assert 'aria-invalid="true" aria-describedby="target-error"' in invalid_target.text
        assert (await client.post(endpoint, data=base | {"path": "/foo", "csrf_token": "bad"})).status_code == 403
        for path in ("/", "/foo", "/second"):
            assert (await client.post(endpoint, data=base | {"path": path})).status_code == 303
        second = next(r for r in db.routing_config("")["routes"] if r["path"] == "/second")
        assert (await client.post(f"/admin/settings/routes/{second['id']}", data=base | {"path": "/foo"})).status_code == 409
        assert db.route(second["id"])["path"] == "/second"
        assert (await client.get("/")).status_code == 200


async def test_existing_database_without_route_table_keeps_default_target(tmp_path):
    async with service(tmp_path, lambda request: response(200, str(request.url).encode())) as (client, db):
        db.set_target("https://old.test/hook")
        assert (await client.get("/any")).text == "https://old.test/hook"
    with sqlite3.connect(tmp_path / "history.db") as connection:
        connection.execute("DROP TABLE webhook_routes")
    async with service(tmp_path, lambda request: response(200, str(request.url).encode())) as (client, db):
        assert db.routing_config("")["routes"] == []
        assert db.routing_config("")["fallback_enabled"]
        assert (await client.get("/any")).text == "https://old.test/hook"
        assert db.get(1)["target_url"] == "https://old.test/hook"
