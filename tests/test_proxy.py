import base64
import gzip
import hashlib
import hmac
from html import unescape
import json
import re
import sqlite3
from contextlib import asynccontextmanager
from urllib.parse import urlencode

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
        template_id = db.save_test_template(route_id, "Пример", fields)
        assert db.test_template_selection(route_id, template_id)[1] == fields | {"id": template_id, "name": "Пример"}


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
        public_preview = re.search(r'<textarea\b[^>]*\bid="public_url"[^>]*>([^<]*)</textarea>', preview.text)
        assert public_preview and unescape(public_preview[1]) == root_url.rstrip("/") + generated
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
        form = configured | {"action": "save_template", "csrf_token": token, "template_name": "Двоичный"}
        assert (await client.post(endpoint, data=form | {"csrf_token": "bad"})).status_code == 403
        result = await client.post(endpoint, data=form)
        assert result.status_code == 303 and result.headers["location"] == endpoint + "?template_id=1&template_saved=1"
        assert sent == [] and db.list() == []
        original = configured | {"id": 1, "name": "Двоичный"}
        assert db.test_template_selection(1, 1)[1] == original
        assert db.test_template_selection(2, 1) == ([], None)
        loaded = await client.get(result.headers["location"])
        assert "Шаблон «Двоичный» сохранён" in loaded.text and 'value="PUT"' in loaded.text
        other = await client.get("/admin/settings/routes/2/test")
        assert 'value="POST"' in other.text and configured["body"] not in other.text
        assert (await client.get("/admin/settings/routes/2/test?template_id=1")).status_code == 404
        assert (await client.post("/admin/settings/routes/2/test", data=form | {
            "action": "update_template", "template_id": "1",
        })).status_code == 404

        invalid = await client.post(endpoint, data=form | {"body": "???invalid"})
        assert invalid.status_code == 400
        assert (await client.post(endpoint, data=form | {"template_name": "  "})).status_code == 400
        assert (await client.post(endpoint, data=form | {"template_name": "Двоичный "})).status_code == 409
        assert db.test_template_selection(1, 1)[1] == original and sent == []

        updated = {"method": "HEAD", "headers": "", "body_mode": "text", "body": ""}
        second = await client.post(endpoint, data=form | updated | {"template_name": "Проверка", "template_id": "1"})
        assert second.status_code == 303
        choice = await client.get(second.headers["location"])
        assert 'value="2" selected' in choice.text and 'value="HEAD"' in choice.text
        assert "Двоичный" in choice.text and "Шаблон «Проверка» сохранён." in choice.text
        assert 'value="POST"' in (await client.get(endpoint + "?template_id=0")).text
        assert sent == [] and db.list() == []

    async with service(tmp_path, handler) as (client, db):
        assert (await sign_in(client)).status_code == 303
        reopened = await client.get(endpoint + "?template_id=1")
        assert configured["body"] in reopened.text
        assert "X-Repeat: A" in reopened.text and "X-Repeat: B" in reopened.text
        token = form_token(reopened)
        result = await client.post(endpoint, data={"csrf_token": token, "template_id": "1"})
        assert result.status_code == 303
        assert sent[0].method == "PUT" and sent[0].content == binary
        assert sent[0].headers.get_list("x-repeat") == ["A", "B"]

        edit_form = updated | {"csrf_token": token, "action": "update_template", "template_id": "1"}
        assert (await client.post(endpoint, data=edit_form | {"template_name": "Проверка"})).status_code == 409
        assert db.test_template_selection(1, 1)[1] == original
        assert (await client.post(endpoint, data=edit_form | {"template_name": "Переименован"})).status_code == 303
        assert db.test_template_selection(1, 1)[1] == updated | {"id": 1, "name": "Переименован"}
        assert db.test_template_selection(1, 2)[1] == updated | {"id": 2, "name": "Проверка"}
        assert len(sent) == 1
        db.update_route(1, "/renamed", "https://receiver.test/renamed", True)
        assert len(db.test_template_selection(1, 0)[0]) == 2
        db.delete_route(1)
        assert db.test_template_selection(1, 1) == ([], None) and db.get(1)["request_body"] == binary


async def test_delete_selected_template_requires_auth_and_preserves_other_templates(tmp_path):
    seen = []

    def handler(request):
        seen.append(request)
        return response(200, b"ack")

    async with service(tmp_path, handler) as (client, db):
        db.create_route("/orders", "https://receiver.test/orders", True)
        db.create_route("/payments", "https://receiver.test/payments", True)
        fields = {"method": "PUT", "headers": "", "body_mode": "text", "body": "sample"}
        first = db.save_test_template(1, "Первый", fields)
        second = db.save_test_template(1, "Выбранный", fields)
        other = db.save_test_template(2, "Другой маршрут", fields)
        url = "/admin/settings/routes/1/test"
        form = {"template_id": str(second), "action": "delete_template"}
        assert (await client.post(url, data=form)).status_code == 401
        assert (await sign_in(client)).status_code == 303
        selected = await client.get(f"{url}?template_id={second}")
        assert "Удалить шаблон «Выбранный»?" in selected.text
        assert "Подтвердить удаление" in selected.text
        assert (await client.post(url, data=form | {"csrf_token": "bad"})).status_code == 403
        confirmed = form | {"csrf_token": form_token(selected)}
        assert (await client.post(url, data={
            "action": "delete_template", "csrf_token": confirmed["csrf_token"],
        })).status_code == 400
        assert (await client.post(url, data=confirmed | {"template_id": "0"})).status_code == 400
        assert (await client.post(url, data=confirmed | {"template_id": str(other)})).status_code == 404
        assert db.test_template_selection(1, second)[1]["name"] == "Выбранный"

        deleted = await client.post(url, data=confirmed)
        assert deleted.status_code == 303 and deleted.headers["location"] == url + "?template_id=0&template_deleted=1"
        page = await client.get(deleted.headers["location"])
        assert "Шаблон удалён." in page.text and "Подтвердить удаление" not in page.text
        assert 'value="0" selected>Без шаблона' in page.text and 'value="POST"' in page.text
        assert db.test_template_selection(1, second) == ([{"id": first, "name": "Первый", "is_default": 0}], None)
        assert db.test_template_selection(2, other)[1]["name"] == "Другой маршрут"
        assert (await client.post(url, data=confirmed)).status_code == 404
        assert seen == [] and db.list() == []


async def test_bulk_delete_shows_exact_selection_before_deleting_and_preserves_history(tmp_path):
    seen = []

    def handler(request):
        seen.append(request)
        return response(201)

    async with service(tmp_path, handler) as (client, db):
        db.create_route("/orders", "https://receiver.test/orders", True)
        db.create_route("/payments", "https://receiver.test/payments", True)
        fields = {"method": "POST", "headers": "", "body_mode": "text", "body": "sample"}
        first = db.save_test_template(1, "Первый <тест>", fields)
        second = db.save_test_template(1, "Второй", fields)
        keep = db.save_test_template(1, "Оставить", fields)
        foreign = db.save_test_template(2, "Другой маршрут", fields)
        assert db.set_default_test_template(1, first, enabled=True)
        assert (await client.post("/orders", content=b"history")).status_code == 201
        url = "/admin/settings/routes/1/templates/delete"
        assert (await client.get(url)).status_code == 401
        assert (await client.post(url + "/confirm", data={"confirmation": "invalid"})).status_code == 401
        assert (await sign_in(client)).status_code == 303
        selection = await client.get(url + f"?template_id={first}")
        assert f'name="template_ids" value="{first}" checked' in selection.text
        test = await client.get("/admin/settings/routes/1/test")
        assert f'href="{url}?template_id={first}">Удалить шаблоны' in test.text
        token = form_token(selection)

        async def review(*ids):
            values = [("csrf_token", token)] + [("template_ids", str(item)) for item in ids]
            return await client.post(url, content=urlencode(values),
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})

        assert (await review()).status_code == 400
        assert (await review(first, foreign)).status_code == 409
        assert (await client.post(url + "/confirm", data={"csrf_token": token})).status_code == 400
        preview = await review(second, first, first)
        assert preview.status_code == 200 and '<form class="form-actions" method="post" action="' + url + '/confirm"' in preview.text
        assert "<li>Первый &lt;тест&gt; · по умолчанию</li>" in preview.text
        assert "<li>Второй</li>" in preview.text
        assert "Оставить" not in preview.text and "Другой маршрут" not in preview.text
        assert len(db.test_template_selection(1, 0)[0]) == 3
        confirmation = re.search(r'name="confirmation" value="([^"]+)"', preview.text)[1]
        confirmed = {"csrf_token": token, "confirmation": confirmation}
        assert (await client.post(url + "/confirm", data=confirmed | {"csrf_token": "bad"})).status_code == 403
        assert (await client.post(url + "/confirm", data=confirmed | {"confirmation": confirmation + "x"})).status_code == 400
        assert (await client.post("/admin/settings/routes/2/templates/delete/confirm", data=confirmed)).status_code == 400
        result = await client.post(url + "/confirm", data=confirmed)
        assert result.status_code == 303 and result.headers["location"].endswith("?template_id=0&templates_deleted=2")
        landing = await client.get(result.headers["location"])
        assert "Шаблонов удалено: 2." in landing.text and 'value="0" selected>Без шаблона' in landing.text
        assert db.test_template_selection(1, None) == ([{"id": keep, "name": "Оставить", "is_default": 0}], None)
        assert db.test_template_selection(2, foreign)[1]["name"] == "Другой маршрут"
        assert (await client.post(url + "/confirm", data=confirmed)).status_code == 409
        assert len(seen) == 1 and db.get(1)["request_body"] == b"history"


async def test_bulk_delete_rechecks_confirmation_after_rename_or_session_change(tmp_path, monkeypatch):
    async with service(tmp_path, lambda request: response(201)) as (client, db):
        db.create_route("/paused", "https://receiver.test/paused", False)
        fields = {"method": "GET", "headers": "", "body_mode": "text", "body": ""}
        first = db.save_test_template(1, "Первый", fields)
        second = db.save_test_template(1, "Второй", fields)
        url = "/admin/settings/routes/1/templates/delete"
        assert (await sign_in(client)).status_code == 303

        async def review(token):
            values = [("csrf_token", token), ("template_ids", str(first)), ("template_ids", str(second))]
            result = await client.post(url, content=urlencode(values),
                                       headers={"Content-Type": "application/x-www-form-urlencoded"})
            return {"csrf_token": token, "confirmation": re.search(r'name="confirmation" value="([^"]+)"', result.text)[1]}

        form = await review(await get_token(client, url))
        db.save_test_template(1, "Переименован", fields, template_id=first)
        result = await client.post(url + "/confirm", data=form)
        assert result.status_code == 409 and "Переименован" in result.text
        assert len(db.test_template_selection(1, 0)[0]) == 2
        form = await review(form["csrf_token"])
        with monkeypatch.context() as patch:
            patch.setattr(admin, "TEMPLATE_DELETE_CONFIRM_AGE", -1)
            assert (await client.post(url + "/confirm", data=form)).status_code == 400
        assert (await sign_in(client)).status_code == 303
        token = await get_token(client, url)
        assert (await client.post(url + "/confirm", data=form | {"csrf_token": token})).status_code == 400
        assert len(db.test_template_selection(1, 0)[0]) == 2
        result = await client.post(url + "/confirm", data=await review(token))
        assert result.status_code == 303 and result.headers["location"] == "/admin/settings/routes/1?templates_deleted=2"
        assert "Шаблонов удалено: 2." in (await client.get(result.headers["location"])).text


async def test_default_template_can_be_switched_cleared_and_deleted_per_route(tmp_path):
    seen = []

    def handler(request):
        seen.append(request)
        return response(200, b"ack")

    async with service(tmp_path, handler) as (client, db):
        db.create_route("/orders", "https://receiver.test/orders", True)
        db.create_route("/payments", "https://receiver.test/payments", True)
        fields = {"method": "PUT", "headers": "X-Case: order", "body_mode": "base64", "body": "AA=="}
        first = db.save_test_template(1, "Первый", fields)
        second = db.save_test_template(1, "Повторный", fields | {"method": "PATCH", "body": "/w=="})
        other = db.save_test_template(2, "Оплата", fields | {"method": "DELETE"})
        endpoint = "/admin/settings/routes/1/test"
        requested = {"template_id": str(second), "action": "set_default_template"}
        assert (await client.post(endpoint, data=requested)).status_code == 401
        assert (await sign_in(client)).status_code == 303
        blank = await client.get(endpoint)
        assert 'value="0" selected>Без шаблона' in blank.text
        assert (await client.post(endpoint, data=requested | {"csrf_token": "bad"})).status_code == 403
        form = requested | {"csrf_token": form_token(blank)}
        assert (await client.post(endpoint, data=form | {"template_id": "0"})).status_code == 400
        saved = await client.post(endpoint, data=form)
        assert saved.status_code == 303
        assert "Шаблон «Повторный» назначен по умолчанию" in (await client.get(saved.headers["location"])).text
        loaded = await client.get(endpoint)
        assert 'value="2" selected>Повторный · по умолчанию' in loaded.text
        assert 'value="PATCH"' in loaded.text and "X-Case: order" in loaded.text and "/w==" in loaded.text
        assert 'value="base64" selected' in loaded.text
        assert 'value="1" selected>Первый' in (await client.get(f"{endpoint}?template_id={first}")).text
        assert 'value="0" selected>Без шаблона' in (await client.get(endpoint + "?template_id=0")).text
        assert (await client.post(endpoint, data=form | {"template_id": str(other)})).status_code == 404
        assert db.test_template_selection(1, None)[1]["id"] == second

        other_endpoint = "/admin/settings/routes/2/test"
        assert (await client.post(other_endpoint, data=form | {"template_id": str(other)})).status_code == 303
        assert (await client.post(endpoint, data=form | {"template_id": str(first)})).status_code == 303
        assert [row["is_default"] for row in db.test_template_selection(1, 0)[0]] == [1, 0]
        assert 'value="DELETE"' in (await client.get(other_endpoint)).text
        assert seen == [] and db.list() == []

    async with service(tmp_path, handler) as (client, db):
        assert (await sign_in(client)).status_code == 303
        loaded = await client.get(endpoint)
        assert 'value="1" selected>Первый · по умолчанию' in loaded.text
        clear_form = {"template_id": str(first), "action": "clear_default_template", "csrf_token": form_token(loaded)}
        cleared = await client.post(endpoint, data=clear_form)
        assert cleared.status_code == 303
        assert "Шаблон больше не используется по умолчанию" in (await client.get(cleared.headers["location"])).text
        assert 'value="0" selected>Без шаблона' in (await client.get(endpoint)).text
        assert (await client.post(endpoint, data=clear_form | {"action": "set_default_template"})).status_code == 303
        assert (await client.post(endpoint, data=clear_form | {"action": "delete_template"})).status_code == 303
        assert db.test_template_selection(1, None) == ([{"id": second, "name": "Повторный", "is_default": 0}], None)
        assert db.test_template_selection(2, None)[1]["id"] == other
        assert seen == [] and db.list() == []


async def test_template_json_round_trip_between_routes_preserves_payload_and_destination_default(tmp_path):
    seen = []

    def handler(request):
        seen.append(request)
        return response(201, b"ack")

    async with service(tmp_path, handler) as (client, db):
        for path in ("/source", "/destination", "/empty"):
            db.create_route(path, f"https://receiver.test{path}", True)
        binary = {"method": "PATCH", "headers": "X-Repeat: A\nX-Repeat: B\nAuthorization: Bearer synthetic",
                  "body_mode": "base64", "body": "AP8NCg=="}
        text = {"method": "POST", "headers": "Content-Type: application/json", "body_mode": "text",
                "body": '{"событие":"Оплата"}\n'}
        source_id = db.save_test_template(1, "Оплата", binary)
        db.save_test_template(1, "Уведомление", text)
        assert db.set_default_test_template(1, source_id, enabled=True)
        destination_id = db.save_test_template(2, "Оплата", text)
        db.save_test_template(2, "Оплата (2)", text)
        assert db.set_default_test_template(2, destination_id, enabled=True)

        export = "/admin/settings/routes/1/templates/export"
        destination = "/admin/settings/routes/2/templates/import"
        assert (await client.get(export)).status_code == 401
        assert (await client.post(destination, files={"file": ("sample.json", b"{}")})).status_code == 401
        assert (await sign_in(client)).status_code == 303
        downloaded = await client.get(export)
        assert downloaded.status_code == 200 and downloaded.headers["content-type"] == "application/json"
        assert downloaded.headers["cache-control"] == "no-store"
        assert downloaded.headers["content-disposition"] == 'attachment; filename="relay-templates-1.json"'
        expected = [{"name": "Оплата", **binary, "is_default": True},
                    {"name": "Уведомление", **text, "is_default": False}]
        assert downloaded.json() == {"version": 1, "templates": expected}
        single = await client.get(export + f"?template_id={source_id}")
        assert single.json() == {"version": 1, "templates": expected[:1]}
        assert (await client.get(export + f"?template_id={destination_id}")).status_code == 404

        token = await get_token(client, destination)
        files = {"file": ("relay-templates.json", downloaded.content, "application/json")}
        assert (await client.post(destination, data={"csrf_token": "bad"}, files=files)).status_code == 403
        imported = await client.post(destination, data={"csrf_token": token}, files=files)
        assert imported.status_code == 303 and imported.headers["location"].endswith("?imported=2&renamed=1")
        status = await client.get(imported.headers["location"])
        assert "Импортировано шаблонов: 2." in status.text and "Переименовано: 1." in status.text
        assert db.test_template_selection(2, None)[1]["id"] == destination_id
        copied = (await client.get("/admin/settings/routes/2/templates/export")).json()["templates"]
        assert copied == [{"name": "Оплата", **text, "is_default": True},
                          {"name": "Оплата (2)", **text, "is_default": False},
                          {"name": "Оплата (3)", **binary, "is_default": False}, expected[1]]
        blank_import = "/admin/settings/routes/3/templates/import"
        assert (await client.post(blank_import, data={"csrf_token": token}, files=files)).status_code == 303
        assert (await client.get("/admin/settings/routes/3/templates/export")).json()["templates"] == expected
        assert seen == [] and db.list() == []

        template = next(row for row in db.test_template_selection(2, 0)[0] if row["name"] == "Оплата (3)")
        tested = await client.post("/admin/settings/routes/2/test",
                                   data={"csrf_token": token, "template_id": str(template["id"])})
        assert tested.status_code == 303
        assert seen[0].url.path == "/destination" and seen[0].content == b"\x00\xff\r\n"
        assert seen[0].headers.get_list("x-repeat") == ["A", "B"]
        assert seen[0].headers["authorization"] == "Bearer synthetic"


async def test_copy_selected_template_between_routes_without_export_or_sending(tmp_path):
    seen = []

    def handler(request):
        seen.append(request)
        return response(201, b"ack")

    async with service(tmp_path, handler) as (client, db):
        db.create_route("/orders", "https://receiver.test/orders", True)
        db.create_route("/payments", "https://receiver.test/payments", True)
        db.create_route("/paused", "https://receiver.test/paused", False)
        fields = {"method": "PUT", "headers": "X-Repeat: A\nX-Repeat: B\nAuthorization: Bearer synthetic",
                  "body_mode": "base64", "body": "AP8NCg=="}
        source_id = db.save_test_template(1, "Оплата", fields)
        db.save_test_template(1, "Другой шаблон", fields)
        assert db.set_default_test_template(1, source_id, enabled=True)
        dest_id = db.save_test_template(2, "Оплата", fields | {"body": "AA=="})
        db.save_test_template(2, "Оплата (2)", fields)
        assert db.set_default_test_template(2, dest_id, enabled=True)
        url = f"/admin/settings/routes/1/templates/{source_id}/copy"

        assert (await client.get(url)).status_code == 401
        assert (await client.post(url, data={"destination_id": "2"})).status_code == 401
        assert (await sign_in(client)).status_code == 303
        test = await client.get("/admin/settings/routes/1/test")
        assert f'href="{url}">Скопировать в другой маршрут' in test.text
        page = await client.get(url)
        assert page.status_code == 200 and f'name="template_ids" value="{source_id}" checked' in page.text
        assert "<span>Оплата · по умолчанию</span>" in page.text
        assert 'value="1">/orders' not in page.text
        assert 'value="2">/payments' in page.text and 'value="3">/paused · выключен' in page.text
        assert fields["body"] not in page.text and fields["headers"] not in page.text
        form = {"csrf_token": form_token(page), "destination_id": "2"}
        assert (await client.post(url, data=form | {"csrf_token": "bad"})).status_code == 403
        assert (await client.post(url, data=form | {"destination_id": "1"})).status_code == 400
        assert (await client.post(url, data=form | {"destination_id": "9223372036854775808"})).status_code == 400
        assert (await client.post(url, data=form | {"destination_id": "999"})).status_code == 404
        wrong_source = f"/admin/settings/routes/1/templates/{dest_id}/copy"
        assert (await client.get(wrong_source)).status_code == 404
        assert (await client.post(wrong_source, data=form)).status_code == 404
        assert seen == [] and len(db.test_template_selection(2, 0)[0]) == 2

        result = await client.post(url, data=form)
        assert result.status_code == 303 and result.headers["location"].startswith("/admin/settings/routes/2/test?")
        loaded = await client.get(result.headers["location"])
        assert "Шаблон «Оплата (3)» скопирован в этот маршрут." in loaded.text
        copied = db.test_template_selection(2, 0)[0][-1]
        assert copied["name"] == "Оплата (3)" and not copied["is_default"]
        assert db.test_template_selection(2, copied["id"])[1] == fields | {"id": copied["id"], "name": copied["name"]}
        assert db.test_template_selection(1, None)[1] == fields | {"id": source_id, "name": "Оплата"}
        assert db.test_template_selection(2, None)[1]["id"] == dest_id
        assert len(db.test_template_selection(1, 0)[0]) == 2

        result = await client.post(url, data=form | {"destination_id": "3"})
        assert result.status_code == 303 and result.headers["location"] == "/admin/settings/routes/3?template_copied=1"
        assert "Шаблон скопирован в этот маршрут." in (await client.get(result.headers["location"])).text
        choices, selected = db.test_template_selection(3, None)
        assert choices[0]["name"] == "Оплата" and selected is None
        assert seen == [] and db.list() == []

        sent = await client.post("/admin/settings/routes/2/test",
                                 data={"csrf_token": form["csrf_token"], "template_id": str(copied["id"])})
        assert sent.status_code == 303
        assert seen[0].url.path == "/payments" and seen[0].content == b"\x00\xff\r\n"
        assert seen[0].headers.get_list("x-repeat") == ["A", "B"]
        assert seen[0].headers["authorization"] == "Bearer synthetic"


async def test_bulk_copy_selected_and_all_templates_is_atomic(tmp_path):
    seen = []

    def handler(request):
        seen.append(request)
        return response(201)

    async with service(tmp_path, handler) as (client, db):
        for path, enabled in (("/source", True), ("/selected", True), ("/all", False)):
            db.create_route(path, f"https://receiver.test{path}", enabled)
        binary = {"method": "PUT", "headers": "X-Dup: one\nX-Dup: two", "body_mode": "base64", "body": "AP8NCg=="}
        text = {"method": "PATCH", "headers": "Content-Type: text/plain", "body_mode": "text", "body": "строка"}
        first = db.save_test_template(1, "Оплата", binary)
        second = db.save_test_template(1, "Оплата (2)", text)
        third = db.save_test_template(1, "Уведомление", text)
        foreign = db.save_test_template(2, "Оплата", text)
        assert db.set_default_test_template(2, foreign, enabled=True)
        assert db.set_default_test_template(1, first, enabled=True)
        assert (await sign_in(client)).status_code == 303
        url = "/admin/settings/routes/1/templates/copy"
        token = await get_token(client, url)
        source_form = await client.get("/admin/settings/routes/1/test?template_id=0")
        assert f'href="{url}">Скопировать в другой маршрут' in source_form.text

        def submission(scope, destination, selection=(), **override):
            fields = {"csrf_token": token, "destination_id": str(destination), "scope": scope, **override}
            values = list(fields.items()) + [("template_ids", str(item)) for item in selection]
            return urlencode(values)

        async def submit(body):
            return await client.post(url, content=body,
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})

        assert (await submit(submission("selected", 2))).status_code == 400
        assert (await submit(submission("all", 2, csrf_token="bad"))).status_code == 403
        assert (await submit(submission("selected", 2, [first, foreign]))).status_code == 404
        assert (await submit(submission("selected", 2, [first, 999]))).status_code == 404
        assert db.test_template_selection(2, 0)[0] == [{"id": foreign, "name": "Оплата", "is_default": 1}]

        selected = await submit(submission("selected", 2, [second, first, first]))
        assert selected.status_code == 303
        landing = await client.get(selected.headers["location"])
        assert "Шаблонов скопировано: 2." in landing.text and 'value="PUT"' in landing.text
        choices = db.test_template_selection(2, 0)[0]
        assert [row["name"] for row in choices] == ["Оплата", "Оплата (3)", "Оплата (2)"]
        assert db.test_template_selection(2, choices[1]["id"])[1] == binary | {"id": choices[1]["id"], "name": "Оплата (3)"}
        assert db.test_template_selection(2, choices[2]["id"])[1] == text | {"id": choices[2]["id"], "name": "Оплата (2)"}
        assert db.test_template_selection(2, None)[1]["id"] == foreign

        everything = await submit(submission("all", 3, [first]))
        assert everything.status_code == 303
        assert everything.headers["location"] == "/admin/settings/routes/3?templates_copied=3"
        assert "Шаблонов скопировано: 3." in (await client.get(everything.headers["location"])).text
        assert [item["name"] for item in db.test_template_selection(3, 0)[0]] == ["Оплата", "Оплата (2)", "Уведомление"]
        assert db.test_template_selection(3, None)[1] is None
        assert db.test_template_selection(1, None)[1]["id"] == first
        assert db.test_template_selection(1, third)[1]["body"] == text["body"]
        assert seen == [] and db.list() == []


async def test_invalid_template_import_is_atomic_and_upload_size_is_bounded(tmp_path):
    async with service(tmp_path, lambda request: response(200)) as (client, db):
        db.create_route("/orders", "https://receiver.test/orders", False)
        endpoint = "/admin/settings/routes/1/templates/import"
        assert (await sign_in(client)).status_code == 303
        token = await get_token(client, endpoint)

        async def upload(content):
            return await client.post(endpoint, data={"csrf_token": token}, files={"file": ("file.json", content)})

        valid = {"name": "Пример", "method": "POST", "headers": "", "body_mode": "text", "body": "test"}
        invalid = valid | {"name": "Второй", "body_mode": "base64", "body": "???"}
        result = await upload(json.dumps({"version": 1, "templates": [valid, invalid]}).encode())
        assert result.status_code == 400 and "Шаблон №2" in result.text
        assert db.test_template_selection(1, 0) == ([], None)
        assert (await upload(b'{"version":2,"templates":[]}')).status_code == 400
        assert (await upload(b'{"version":1,"version":1,"templates":[]}')).status_code == 400
        assert (await upload(b"[" * 1500)).status_code == 400
        assert (await upload(b"x" * (admin.MAX_TEMPLATE_FILE_BYTES + 1))).status_code == 413
        assert (await upload(b"x" * (admin.MAX_TEMPLATE_FILE_BYTES + 2 * admin.MAX_FORM_BYTES))).status_code == 413
        assert db.test_template_selection(1, 0) == ([], None)
        assert (await upload(json.dumps({"version": 1, "templates": [valid]}).encode())).status_code == 303
        assert db.test_template_selection(1, 0)[0][0]["name"] == "Пример"


async def test_migrate_named_test_templates_keeps_previous_automatic_selection(tmp_path):
    async with service(tmp_path, lambda request: response(200)) as (_, db):
        db.create_route("/orders", "https://receiver.test/orders", True)
        db.create_route("/payments", "https://receiver.test/payments", True)
        fields = {"method": "GET", "headers": "", "body_mode": "text", "body": ""}
        first = db.save_test_template(1, "Первый", fields)
        db.save_test_template(1, "Второй", fields)
        other = db.save_test_template(2, "Оплата", fields)
    with sqlite3.connect(tmp_path / "history.db") as connection:
        connection.execute("DROP INDEX idx_route_test_templates_default")
        connection.execute("ALTER TABLE route_test_templates DROP COLUMN is_default")

    async with service(tmp_path, lambda request: response(200)) as (_, db):
        assert db.test_template_selection(1, None)[1] == fields | {"id": first, "name": "Первый"}
        assert db.test_template_selection(2, None)[1]["id"] == other
        assert db.set_default_test_template(1, first, enabled=False)
    async with service(tmp_path, lambda request: response(200)) as (_, db):
        assert db.test_template_selection(1, None)[1] is None
        assert db.test_template_selection(2, None)[1]["id"] == other


async def test_migrate_single_test_template_without_losing_saved_request(tmp_path):
    async with service(tmp_path, lambda request: response(200)) as (_, db):
        db.create_route("/orders", "https://receiver.test/orders", True)
    with sqlite3.connect(tmp_path / "history.db") as connection:
        connection.execute("DROP TABLE route_test_templates")
        connection.execute(
            """CREATE TABLE route_test_templates (
            route_id INTEGER PRIMARY KEY REFERENCES webhook_routes(id) ON DELETE CASCADE,
            method TEXT, headers TEXT, body_mode TEXT, body TEXT)"""
        )
        connection.execute(
            "INSERT INTO route_test_templates VALUES (1, 'PATCH', 'X-Action: save', 'base64', 'AA==')"
        )

    for _ in range(2):
        async with service(tmp_path, lambda request: response(200)) as (client, db):
            assert db.test_template_selection(1, None) == ([{"id": 1, "name": "Основной", "is_default": 1}], {
                "id": 1, "name": "Основной", "method": "PATCH", "headers": "X-Action: save",
                "body_mode": "base64", "body": "AA==",
            })
            assert (await sign_in(client)).status_code == 303
            page = await client.get("/admin/settings/routes/1/test")
            assert 'value="1" selected>Основной · по умолчанию' in page.text and "AA==" in page.text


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
        assert "Сохранить новый шаблон" in draft.text
        form = {
            "csrf_token": form_token(draft), "target_version": re.search(r'name="target_version" value="([^"]+)"', draft.text)[1],
            "method": "PATCH", "headers": "Content-Type: text/plain", "body_mode": "text", "body": "from history",
        }
        saved = await client.post(endpoint, data=form | {"action": "save_template", "template_name": "Из истории"})
        assert saved.status_code == 303
        selected = await client.get(saved.headers["location"])
        assert "Шаблон «Из истории» сохранён" in selected.text
        assert len(seen) == 2 and "event=one" in selected.text
        assert "original" in (await client.get(endpoint + "?template_id=0")).text
        assert db.test_template_selection(1, 1)[1] == {
            "id": 1, "name": "Из истории", "method": "PATCH", "headers": "Content-Type: text/plain",
            "body_mode": "text", "body": "from history",
        }

        endpoint = "/admin/settings/routes/1/test"
        assert db.set_default_test_template(1, 1, enabled=True)
        historical = await client.get("/admin/history/1/replay")
        assert 'value="0" selected>Данные из истории' in historical.text and "original" in historical.text
        assert "Сделать шаблоном по умолчанию" not in selected.text
        assert (await client.post(endpoint, data={"csrf_token": form["csrf_token"], "template_id": "1"})).status_code == 303
        assert str(seen[2].url) == "https://receiver.test/orders" and seen[2].content == b"from history"
        fallback = await client.get("/admin/history/2/replay")
        assert "Сохранить новый шаблон" not in fallback.text
        fallback_form = {
            "csrf_token": form_token(fallback),
            "target_version": re.search(r'name="target_version" value="([^"]+)"', fallback.text)[1],
            "action": "save_template",
        }
        assert (await client.post("/admin/history/2/replay", data=fallback_form)).status_code == 409
        assert len(seen) == 3
        replay_url = "/admin/history/1/replay"
        replay_delete = {
            "csrf_token": form_token(selected), "target_version": form["target_version"],
            "action": "delete_template", "template_id": "1",
        }
        assert (await client.post(replay_url, data=replay_delete | {"target_version": "stale"})).status_code == 409
        result = await client.post(replay_url, data=replay_delete)
        assert result.status_code == 303
        returned = await client.get(result.headers["location"])
        assert "Шаблон удалён." in returned.text and "original" in returned.text and "event=one" in returned.text
        assert db.test_template_selection(1, 0) == ([], None)
        assert len(seen) == 3 and db.get(1)["request_body"] == b"original"
