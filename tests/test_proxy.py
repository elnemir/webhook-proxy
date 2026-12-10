import base64
import gzip
import hashlib
import hmac
from html import unescape
import json
import re
import sqlite3
from contextlib import asynccontextmanager

import anyio
import httpx
import pytest
from itsdangerous import TimestampSigner

from app import admin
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

async def test_existing_database_history_is_migrated(tmp_path):
    async with service(tmp_path, lambda request: response(200, b"old")) as (client, _):
        assert (await client.get("/before")).status_code == 200
    with sqlite3.connect(tmp_path / "history.db") as connection:
        connection.execute("ALTER TABLE history DROP COLUMN forwarded_headers")
        connection.execute("ALTER TABLE history DROP COLUMN is_test")
    async with service(tmp_path, lambda request: response(200, b"new")) as (client, db):
        assert db.get(1)["forwarded_headers"] is None
        assert db.get(1)["is_test"] == 0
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
        for path in ("word", "//absolute.test", "/admin/private", "/healthz", "/static/", "/x?y=1", "/x#anchor", "/../x", "/x/%61"):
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
        connection.execute("DROP TABLE route_test_templates")
        connection.execute("DROP TABLE webhook_routes")
    async with service(tmp_path, lambda request: response(200, str(request.url).encode())) as (client, db):
        assert db.routing_config("")["routes"] == []
        assert db.routing_config("")["fallback_enabled"]
        assert (await client.get("/any")).text == "https://old.test/hook"
        assert db.get(1)["target_url"] == "https://old.test/hook"
        db.create_route("/orders", "https://receiver.test/orders", True)
        route_id = db.routing_config("")["routes"][0]["id"]
        fields = {"method": "POST", "headers": "", "body_mode": "text", "body": "sample"}
        assert db.save_test_template(route_id, fields)
        assert db.test_template(route_id) == fields


async def test_generated_path_round_trip_and_rotation(tmp_path):
    async with service(tmp_path, lambda request: response(200, str(request.url).encode()),
                       secret_path="prefix") as (client, db):
        endpoint = "/admin/settings/routes/new"
        assert (await sign_in(client)).status_code == 303
        token = await get_token(client, endpoint)
        form = {"path": "/manual", "target_url": "https://events.test/receive", "enabled": "0", "csrf_token": token}
        preview = await client.post(endpoint, data=form | {"action": "generate"})
        assert preview.status_code == 200
        generated = re.search(r'name="path" value="(/hook/[A-Za-z0-9_-]{24})"', preview.text)[1]
        assert 'value="https://events.test/receive"' in preview.text
        assert 'value="0" selected' in preview.text
        assert db.routing_config("")["routes"] == []

        assert (await client.post(endpoint, data=form | {"path": generated, "enabled": "1"})).status_code == 303
        assert (await client.get("/prefix" + generated)).text == "https://events.test/receive"
        existing = db.routing_config("")["routes"][0]
        edit = f"/admin/settings/routes/{existing['id']}"
        assert (await client.post(edit, data=form | {"action": "generate", "csrf_token": "bad"})).status_code == 403
        draft = await client.post(edit, data=form | {"action": "generate", "enabled": "1"})
        rotated = re.search(r'name="path" value="(/hook/[A-Za-z0-9_-]{24})"', draft.text)[1]
        assert rotated != generated
        assert db.route(existing["id"])["path"] == generated
        assert (await client.post(edit, data=form | {"path": "", "enabled": "1"})).status_code == 400
        assert (await client.post(edit, data=form | {"path": rotated, "enabled": "1"})).status_code == 303
        assert (await client.get("/prefix" + rotated)).text == "https://events.test/receive"
        assert (await client.get("/prefix" + generated)).text == "https://upstream.test/receiver?fixed=1"


async def test_empty_new_path_retries_if_generated_path_is_taken(tmp_path, monkeypatch):
    async with service(tmp_path, lambda request: response(200, str(request.url).encode())) as (client, db):
        endpoint = "/admin/settings/routes/new"
        assert (await sign_in(client)).status_code == 303
        token = await get_token(client, endpoint)
        form = {"csrf_token": token, "target_url": "https://events.test/receive", "enabled": "1"}
        assert (await client.post(endpoint, data=form | {"path": "/hook/taken"})).status_code == 303
        paths = iter(("/hook/taken", "/hook/available"))
        monkeypatch.setattr(admin, "generate_public_path", lambda: next(paths))
        assert (await client.post(endpoint, data=form | {"path": ""})).status_code == 303
        assert [route["path"] for route in db.routing_config("")["routes"]] == ["/hook/available", "/hook/taken"]
        assert (await client.get("/hook/available")).text == "https://events.test/receive"
        monkeypatch.setattr(admin, "generate_public_path", lambda: "/hook/taken")
        conflict = await client.post(endpoint, data=form)
        assert conflict.status_code == 409
        assert "Не удалось подобрать свободный путь" in conflict.text


@pytest.mark.parametrize(("public_base", "secret_path", "root_url", "route_url"), [
    ("", "", "https://proxy.test/", "https://proxy.test/orders/"),
    ("https://hooks.example.test:8443/", "/edge part/token/",
     "https://hooks.example.test:8443/edge%20part/token",
     "https://hooks.example.test:8443/edge%20part/token/orders/"),
])
async def test_public_url_for_saved_and_generated_routes(tmp_path, public_base, secret_path, root_url, route_url):
    async with service(tmp_path, lambda request: response(), public_base_url=public_base,
                       secret_path=secret_path) as (client, db):
        assert (await sign_in(client)).status_code == 303
        endpoint = "/admin/settings/routes/new"
        token = await get_token(client, endpoint)
        form = {"target_url": "https://receiver.test/private", "enabled": "1", "csrf_token": token}
        preview = await client.post(endpoint, data=form | {"action": "generate"})
        assert preview.status_code == 200
        generated = re.search(r'name="path" value="(/hook/[A-Za-z0-9_-]{24})"', preview.text)[1]
        assert f'value="{root_url.rstrip("/")}{generated}"' in preview.text
        assert 'id="public_url"' in preview.text
        assert db.routing_config("")["routes"] == []

        for path in ("/", "/orders/"):
            assert (await client.post(endpoint, data=form | {"path": path})).status_code == 303
        listing = (await client.get("/admin/settings")).text
        assert f'readonly data-url value="{root_url}"' in listing
        assert f'readonly data-url value="{route_url}"' in listing
        assert 'readonly data-url value="https://receiver.test/private"' not in listing


@pytest.mark.parametrize("public_base", [
    "https://hooks.example.test/path", "https://hooks.example.test/?flag",
    "https://user:password@hooks.example.test", "ftp://hooks.example.test",
])
def test_configured_public_base_requires_http_origin(public_base):
    with pytest.raises(ValueError, match="public_base_url"):
        Settings(_env_file=None, admin_password="test-password", public_base_url=public_base)



async def test_admin_test_webhook_is_protected_and_records_result(tmp_path):
    seen = []

    async def handler(request):
        seen.append(request)
        return response(422, b'{"detail":"webhook rejected the test"}',
                        headers={"content-type": "application/json", "x-result": "confirmed",
                                 "set-cookie": "private=value"})

    async with service(tmp_path, handler, secret_path="edge/token", api_key="private-key") as (client, db):
        db.create_route("/orders", "https://receiver.test/events?env=check", True)
        db.create_route("/paused", "https://receiver.test/paused", False)
        endpoint = "/admin/settings/routes/1/test"
        assert (await client.post(endpoint, data={"csrf_token": "unknown"})).status_code == 401
        assert (await sign_in(client)).status_code == 303
        listing = await client.get("/admin/settings")
        assert 'href="/admin/settings/routes/1/test"' in listing.text
        assert "Тестовый запрос /edge/token/orders" in listing.text
        token = form_token(listing)
        assert (await client.post(endpoint, data={"csrf_token": "invalid"})).status_code == 403
        assert (await client.post("/admin/settings/routes/404/test", data={"csrf_token": token})).status_code == 404
        assert (await client.post("/admin/settings/routes/2/test", data={"csrf_token": token})).status_code == 409
        assert seen == []
        query = {"csrf_token": token, "target_url": "https://ignored.test/override"}
        launched = await client.post(endpoint, data=query, headers={"x-api-key": "private-key",
                                                                   "authorization": "Bearer operator"})
        assert launched.status_code == 303
        result_url = launched.headers["location"]
        assert result_url == "/admin/history/1"
        for _ in range(2):
            result = await client.get(result_url)
            assert result.status_code == 200 and "Результат тестового запроса" in result.text
            assert "422" in result.text and "webhook rejected the test" in result.text
            assert "x-result: confirmed" in result.text and "private=value" not in result.text
        assert len(seen) == 1
        outgoing = seen[0]
        assert outgoing.method == "POST"
        assert str(outgoing.url) == "https://receiver.test/events?env=check"
        assert json.loads(outgoing.content) == {"test": True}
        assert outgoing.headers["x-relay-test"] == "1"
        assert "cookie" not in outgoing.headers and "authorization" not in outgoing.headers
        assert "x-api-key" not in outgoing.headers and "x-forwarded-for" not in outgoing.headers
        assert db.get(1)["path"] == "/edge/token/orders" and db.get(1)["is_test"] == 1
        assert "Тест" in (await client.get("/admin")).text
        public = await client.post("/edge/token/orders", headers={"x-api-key": "private-key", "x-relay-test": "1"})
        assert public.status_code == 422 and db.get(2)["is_test"] == 0


@pytest.mark.parametrize(("scenario", "expected_status", "expected_error", "truncated"), [
    ("connect_error", 502, "upstream_error", False),
    ("deadline", 504, "upstream_timeout", False),
    ("late_failure", 201, "upstream_timeout", False),
    ("preview_limit", 201, None, True),
])
async def test_admin_webhook_test_records_errors_and_limits_preview(
    tmp_path, scenario, expected_status, expected_error, truncated,
):
    async def handler(request):
        if scenario == "connect_error":
            raise httpx.ConnectError("private receiver details")
        if scenario == "deadline":
            await anyio.sleep_forever()
        if scenario == "late_failure":
            return response(201, b"part", httpx.ReadTimeout("private receiver details"),
                            headers={"content-type": "text/plain"})
        return response(201, b"oversized", httpx.ReadTimeout("must not read this chunk"),
                        headers={"content-type": "text/plain"})

    async with service(tmp_path, handler, max_body_store_bytes=4, timeout_seconds=0.1) as (client, db):
        db.create_route("/orders", "https://receiver.test/events", True)
        assert (await sign_in(client)).status_code == 303
        token = await get_token(client, "/admin/settings")
        launched = await client.post("/admin/settings/routes/1/test", data={"csrf_token": token})
        assert launched.status_code == 303
        row = db.get(1)
        assert row["response_status"] == expected_status
        assert row["error"] == expected_error
        assert row["response_truncated"] == truncated and len(row["response_body"]) <= 4
        result = await client.get(launched.headers["location"])
        assert result.status_code == 200 and "Результат тестового запроса" in result.text
        assert "private receiver details" not in result.text


@pytest.mark.parametrize(("mode", "form_body", "expected_body"), [
    ("text", '\r\n{ "name": "пример" }\r\n', '\n{ "name": "пример" }\n'.encode()),
    ("base64", base64.b64encode(b"\x00\xff\r\nabc\r").decode(), b"\x00\xff\r\nabc\r"),
    ("text", "", b""),
])
async def test_custom_webhook_delivery_preserves_method_headers_and_payload(tmp_path, mode, form_body, expected_body):
    seen = []

    async def handler(request):
        seen.append(request)
        return response(201, b"acknowledged", headers={"content-type": "text/plain"})

    signature = hmac.new(b"fixture-key", expected_body, hashlib.sha256).hexdigest()
    async with service(tmp_path, handler, api_key="ingress-key") as (client, db):
        db.create_route("/orders", "https://receiver.test/events", True)
        assert (await sign_in(client)).status_code == 303
        endpoint = "/admin/settings/routes/1/test"
        page = await client.get(endpoint)
        assert page.status_code == 200 and "HTTP-метод" in page.text and "Формат тела" in page.text
        assert seen == []
        form = {
            "csrf_token": form_token(page), "method": "PATCH", "body_mode": mode, "body": form_body,
            "headers": f"Content-Type: application/octet-stream\r\nX-Signature: {signature}\r\n"
                       "X-Repeat: one\r\nx-repeat: two\r\nX-API-Key: outbound-key\r\nAuthorization: Bearer custom",
        }
        launched = await client.post(endpoint, data=form)
        assert launched.status_code == 303
        assert len(seen) == 1
        outgoing = seen[0]
        assert outgoing.method == "PATCH" and outgoing.content == expected_body
        assert outgoing.headers.get_list("x-repeat") == ["one", "two"]
        assert outgoing.headers["x-signature"] == signature
        assert outgoing.headers["x-api-key"] == "outbound-key"
        assert outgoing.headers["authorization"] == "Bearer custom"
        assert "x-relay-test" not in outgoing.headers
        detail = await client.get(launched.headers["location"])
        assert "acknowledged" in detail.text and "outbound-key" not in detail.text and "Bearer custom" not in detail.text
        assert db.get(1)["request_body"] == expected_body


@pytest.mark.parametrize(("changes", "field"), [
    ({"method": "CONNECT"}, "method"),
    ({"method": "GET /"}, "method"),
    ({"headers": "No delimiter"}, "headers"),
    ({"headers": "Content-Length: 1"}, "headers"),
    ({"headers": "X-Forwarded-For: 192.0.2.1"}, "headers"),
    ({"headers": "X-Test: bad\x00value"}, "headers"),
    ({"body_mode": "base64", "body": "???not base64"}, "body"),
    ({"body": "x" * (256 * 1024 + 1)}, "body"),
])
async def test_invalid_custom_webhook_draft_does_not_send(tmp_path, changes, field):
    def handler(request):
        pytest.fail("Invalid draft sent an upstream request")

    async with service(tmp_path, handler) as (client, db):
        db.create_route("/orders", "https://receiver.test/events", True)
        endpoint = "/admin/settings/routes/1/test"
        assert (await client.get(endpoint)).status_code == 401
        assert (await sign_in(client)).status_code == 303
        token = await get_token(client, endpoint)
        form = {"csrf_token": token, "method": "POST", "headers": "", "body_mode": "text", "body": "keep this"}
        result = await client.post(endpoint, data=form | changes)
        assert result.status_code == 400
        assert f'id="{field}-error"' in result.text
        assert not db.list()


async def test_history_replay_prefills_original_request_and_sends_edited_data(tmp_path):
    seen = []

    async def handler(request):
        seen.append(request)
        return response(201, b"acknowledged", headers={"content-type": "text/plain"})

    wire = b"\x00\xff\r\ninitial"
    async with service(tmp_path, handler, secret_path="edge/part", api_key="ingress-key") as (client, db):
        db.create_route("/orders", "https://receiver.test/events?fixed=1", True)
        initial = await client.patch("/edge/part/orders?raw=%2f&raw=+", content=wire, headers=[
            ("content-type", "application/octet-stream"), ("x-repeat", "one"), ("x-repeat", "two"),
            ("authorization", "Bearer original"), ("x-api-key", "ingress-key"),
            ("connection", "x-hop"), ("x-hop", "local"),
        ])
        assert initial.status_code == 201
        replay_url = "/admin/history/1/replay"
        assert (await client.get(replay_url)).status_code == 401
        assert (await sign_in(client)).status_code == 303
        assert f'href="{replay_url}">Повторить запрос' in (await client.get("/admin/history/1")).text

        draft = await client.get(replay_url)
        assert draft.status_code == 200 and len(seen) == 1
        assert 'name="method" list="test-methods" value="PATCH"' in draft.text
        assert '<option value="base64" selected>' in draft.text
        assert base64.b64encode(wire).decode() in draft.text
        source_headers = unescape(re.search(r'<textarea[^>]*name="headers"[^>]*>(.*?)</textarea>', draft.text, re.S)[1])
        assert "x-repeat: one\nx-repeat: two" in source_headers
        assert "authorization" not in source_headers and "x-hop" not in source_headers and "content-length" not in source_headers
        assert "authorization, x-api-key" in draft.text
        assert "Bearer original" not in draft.text and "ingress-key" not in draft.text

        form = {
            "csrf_token": form_token(draft), "method": "PUT", "headers": "X-Edited: yes",
            "body_mode": "text", "body": "edited\r\nbody",
            "target_version": re.search(r'name="target_version" value="([^"]+)"', draft.text)[1],
        }
        assert (await client.post(replay_url, data=form | {"csrf_token": "bad"})).status_code == 403
        assert len(seen) == 1
        submit = await client.post(replay_url, data=form)
        assert submit.status_code == 303 and len(seen) == 2
        outgoing = seen[1]
        assert outgoing.method == "PUT" and outgoing.headers["x-edited"] == "yes"
        assert outgoing.content == b"edited\nbody"
        assert outgoing.url.raw_path == b"/events?fixed=1&raw=%2f&raw=+"
        assert db.get(1)["request_body"] == wire and db.get(2)["is_test"] == 1


async def test_history_replay_requires_confirmation_for_truncated_body_and_uses_current_target(tmp_path):
    seen = []

    async def handler(request):
        seen.append(request)
        return response(202, b"ok")

    async with service(tmp_path, handler, max_body_store_bytes=3) as (client, db):
        assert (await client.post("/fallback?a=1", content=b"original")).status_code == 202
        assert db.get(1)["request_truncated"] == 1
        db.set_target("https://current.test/path?base=1")
        assert (await sign_in(client)).status_code == 303
        replay_url = "/admin/history/1/replay"
        draft = await client.get(replay_url)
        assert draft.status_code == 200
        assert "В истории сохранено неполное тело" in draft.text
        assert "Текущий адрес отличается от адреса в истории" in draft.text
        assert "https://current.test/path?base=1&amp;a=1" in draft.text
        assert "https://upstream.test/receiver?fixed=1&amp;a=1" in draft.text
        form = {"csrf_token": form_token(draft), "method": "POST", "headers": "", "body_mode": "text",
                "body": "replacement", "target_version": re.search(r'name="target_version" value="([^"]+)"', draft.text)[1]}
        assert (await client.post(replay_url, data=form)).status_code == 400
        assert len(seen) == 1
        db.set_target("https://changed.test/path?base=1")
        confirmed = form | {"confirm_partial": "1"}
        stale = await client.post(replay_url, data=confirmed)
        assert stale.status_code == 409 and "Целевой адрес изменился" in stale.text
        assert len(seen) == 1
        confirmed["target_version"] = re.search(r'name="target_version" value="([^"]+)"', stale.text)[1]
        assert (await client.post(replay_url, data=confirmed)).status_code == 303
        assert str(seen[1].url) == "https://changed.test/path?base=1&a=1"
        assert seen[1].content == b"replacement"

        db.create_route("/fallback", "https://disabled.test/", False)
        assert (await client.get(replay_url)).status_code == 409
        assert (await client.post(replay_url, data=form | {"confirm_partial": "1"})).status_code == 409
        assert len(seen) == 2
        assert (await client.get("/admin/history/999/replay")).status_code == 404


async def test_route_test_template_persists_per_route_and_never_sends_on_save(tmp_path):
    sent = []

    async def handler(request):
        sent.append(request)
        return response(201, b"acknowledged")

    binary = b"\x00\xff\r\n"
    configured = {
        "method": "PUT", "headers": "Content-Type: application/octet-stream\nX-Repeat: A\nX-Repeat: B",
        "body_mode": "base64", "body": base64.b64encode(binary).decode(),
    }

    async with service(tmp_path, handler) as (client, db):
        db.create_route("/orders", "https://receiver.test/orders", True)
        db.create_route("/payments", "https://receiver.test/payments", True)
        endpoint = "/admin/settings/routes/1/test"
        assert (await client.post(endpoint, data={"action": "save_template"})).status_code == 401
        assert (await sign_in(client)).status_code == 303
        token = await get_token(client, endpoint)
        form = configured | {"action": "save_template", "csrf_token": token}
        assert (await client.post(endpoint, data=form | {"csrf_token": "bad"})).status_code == 403
        result = await client.post(endpoint, data=form)
        assert result.status_code == 303 and result.headers["location"] == endpoint + "?template_saved=1"
        assert sent == [] and db.list() == []
        assert db.test_template(1) == configured and db.test_template(2) is None
        loaded = await client.get(result.headers["location"])
        assert "Шаблон сохранён" in loaded.text and 'value="PUT"' in loaded.text
        other = await client.get("/admin/settings/routes/2/test")
        assert 'value="POST"' in other.text and configured["body"] not in other.text

        invalid = await client.post(endpoint, data=form | {"body": "???invalid"})
        assert invalid.status_code == 400
        assert db.test_template(1) == configured and sent == []

    async with service(tmp_path, handler) as (client, db):
        assert (await sign_in(client)).status_code == 303
        reopened = await client.get(endpoint)
        assert configured["body"] in reopened.text
        assert "X-Repeat: A" in reopened.text and "X-Repeat: B" in reopened.text
        token = form_token(reopened)
        result = await client.post(endpoint, data={"csrf_token": token})
        assert result.status_code == 303
        assert sent[0].method == "PUT" and sent[0].content == binary
        assert sent[0].headers.get_list("x-repeat") == ["A", "B"]

        updated = {"method": "HEAD", "headers": "", "body_mode": "text", "body": ""}
        assert (await client.post(endpoint, data=updated | {"csrf_token": token, "action": "save_template"})).status_code == 303
        assert db.test_template(1) == updated and len(sent) == 1
        db.update_route(1, "/renamed", "https://receiver.test/renamed", True)
        assert db.test_template(1) == updated
        db.delete_route(1)
        assert db.test_template(1) is None and db.get(1)["request_body"] == binary


async def test_replay_can_save_to_matching_route_without_sending_or_storing_query(tmp_path):
    seen = []

    async def handler(request):
        seen.append(request)
        return response(202, b"ok")

    async with service(tmp_path, handler) as (client, db):
        db.create_route("/orders", "https://receiver.test/orders", True)
        assert (await client.post("/orders?event=one", content=b"original")).status_code == 202
        assert (await client.post("/fallback", content=b"fallback")).status_code == 202
        assert (await sign_in(client)).status_code == 303

        endpoint = "/admin/history/1/replay"
        draft = await client.get(endpoint)
        assert "Сохранить как шаблон" in draft.text
        form = {
            "csrf_token": form_token(draft), "target_version": re.search(r'name="target_version" value="([^"]+)"', draft.text)[1],
            "method": "PATCH", "headers": "Content-Type: text/plain", "body_mode": "text", "body": "from history",
        }
        saved = await client.post(endpoint, data=form | {"action": "save_template"})
        assert saved.status_code == 200 and "Шаблон сохранён" in saved.text
        assert len(seen) == 2 and "event=one" in saved.text
        assert db.test_template(1) == {"method": "PATCH", "headers": "Content-Type: text/plain",
                                       "body_mode": "text", "body": "from history"}

        endpoint = "/admin/settings/routes/1/test"
        assert (await client.post(endpoint, data={"csrf_token": form["csrf_token"]})).status_code == 303
        assert str(seen[2].url) == "https://receiver.test/orders" and seen[2].content == b"from history"
        fallback = await client.get("/admin/history/2/replay")
        assert "Сохранить как шаблон" not in fallback.text
        fallback_form = {
            "csrf_token": form_token(fallback),
            "target_version": re.search(r'name="target_version" value="([^"]+)"', fallback.text)[1],
            "action": "save_template",
        }
        assert (await client.post("/admin/history/2/replay", data=fallback_form)).status_code == 409
        assert len(seen) == 3
