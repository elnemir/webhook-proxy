import hashlib
import hmac
import json
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from http import HTTPStatus
from itertools import chain
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote, urlencode

import httpx
from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from itsdangerous import BadData, URLSafeTimedSerializer
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException
from starlette.formparsers import MultiPartException, MultiPartParser

from .config import ADMIN_SESSION_COOKIE, PUBLIC_PATH, RESERVED_NAMESPACES, validate_public_path, validate_target
from .delivery_form import (
    DEFAULT_TEST_FIELDS, MAX_TEST_FORM_BYTES, InvalidDeliveryField, delivery_fields_from_history, parse_delivery_payload,
)
from .proxy import resolve_public_path, upstream_url
from .template_transfer import (
    MAX_TEMPLATE_FILE_BYTES, TemplateFileTooLarge, decode_template_file, encode_template_file, template_name,
    template_selection_digest,
)

router = APIRouter()
templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
PRIVATE_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                   "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"}


LOGIN_COOKIE = "relay_admin_login"
SESSION_AGE = 8 * 60 * 60
LOGIN_CHALLENGE_AGE = 10 * 60
MAX_FORM_BYTES = 16 * 1024
MAX_TEMPLATE_SELECTION_FIELDS = 4096
TEMPLATE_DELETE_CONFIRM_AGE = 10 * 60
TEMPLATE_DELETE_SALT = "relay-template-delete-v1"


def make_session_signer():
    return URLSafeTimedSerializer(
        secrets.token_urlsafe(32), salt="relay-admin-session-v1",
        signer_kwargs={"digest_method": hashlib.sha256},
    )


def page(request, template, *, status_code=200, headers=None, **context):
    session = getattr(request.state, "session_nonce", None)
    if session:
        context.setdefault("csrf_token", session)
    return templates.TemplateResponse(
        request=request, name=template, context=context, status_code=status_code,
        headers={**PRIVATE_HEADERS, **(headers or {})},
    )


def cookie_options(request, path):
    return {"path": path, "httponly": True, "samesite": "strict",
            "secure": request.app.state.settings.admin_cookie_secure}


def login_page(request, *, status_code=200, error=None, headers=None):
    challenge = secrets.token_urlsafe(32)
    result = page(request, "login.html", status_code=status_code, headers=headers,
                  login_challenge=challenge, error=error)
    result.set_cookie(LOGIN_COOKIE, challenge, max_age=LOGIN_CHALLENGE_AGE,
                      **cookie_options(request, "/admin/login"))
    return result


def guard(request):
    signed_session = request.cookies.get(ADMIN_SESSION_COOKIE, "")
    if signed_session:
        try:
            nonce = request.app.state.session_signer.loads(signed_session, max_age=SESSION_AGE)
        except BadData:
            pass
        else:
            if isinstance(nonce, str):
                request.state.session_nonce = nonce
                return None
    return login_page(request, status_code=401)


def tokens_match(submitted, expected):
    return bool(submitted and expected and hmac.compare_digest(submitted.encode(), expected.encode()))


async def limited_form_stream(request, max_bytes):
    remaining = max_bytes
    async for chunk in request.stream():
        remaining -= len(chunk)
        if remaining < 0:
            raise HTTPException(413, "Форма слишком большая", headers=PRIVATE_HEADERS)
        yield chunk


async def read_form(request, *, max_bytes=MAX_FORM_BYTES, max_fields=5, repeated=None):
    media_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if media_type != "application/x-www-form-urlencoded":
        raise HTTPException(415, "Ожидается HTML-форма", headers=PRIVATE_HEADERS)
    body = bytearray()
    async for chunk in limited_form_stream(request, max_bytes):
        body.extend(chunk)
    try:
        pairs = parse_qsl(body.decode("utf-8"), max_num_fields=max_fields, keep_blank_values=True, errors="strict")
    except (UnicodeError, ValueError):
        raise HTTPException(400, "Некорректная форма", headers=PRIVATE_HEADERS) from None
    if repeated:
        values = [value for key, value in pairs if key == repeated]
        pairs = [(key, value) for key, value in pairs if key != repeated]
    if len(pairs) != len(dict(pairs)):
        raise HTTPException(400, "Некорректная форма", headers=PRIVATE_HEADERS)
    form = dict(pairs)
    if repeated:
        form[repeated] = values
    return form


async def protected_form(request, *, max_bytes=MAX_FORM_BYTES, max_fields=5, repeated=None):
    form = await read_form(request, max_bytes=max_bytes, max_fields=max_fields, repeated=repeated)
    if not tokens_match(form.get("csrf_token"), request.state.session_nonce):
        raise HTTPException(403, "Недействительный токен формы", headers=PRIVATE_HEADERS)
    return form


@router.get("/admin/login", response_class=HTMLResponse)
def login(request: Request):
    return login_page(request)


@router.post("/admin/login")
async def start_session(request: Request):
    ip = request.client.host if request.client else "unknown"
    if retry := request.app.state.login_limiter.retry_after(ip):
        return login_page(request, status_code=429, error="Слишком много попыток. Попробуйте через минуту.",
                          headers={"Retry-After": str(retry)})
    form = await read_form(request)
    if not tokens_match(form.get("csrf_token"), request.cookies.get(LOGIN_COOKIE)):
        return login_page(request, status_code=403, error="Форма входа устарела. Попробуйте ещё раз.")
    if not tokens_match(form.get("password"), request.app.state.settings.admin_password.get_secret_value()):
        return login_page(request, status_code=401, error="Неверный пароль.")
    nonce = secrets.token_urlsafe(32)
    response = RedirectResponse("/admin", status_code=303, headers=PRIVATE_HEADERS)
    response.set_cookie(ADMIN_SESSION_COOKIE, request.app.state.session_signer.dumps(nonce),
                        max_age=SESSION_AGE, **cookie_options(request, "/admin"))
    response.delete_cookie(LOGIN_COOKIE, **cookie_options(request, "/admin/login"))
    return response


@router.post("/admin/logout")
async def end_session(request: Request):
    if blocked := guard(request):
        return blocked
    await protected_form(request)
    response = RedirectResponse("/admin/login", status_code=303, headers=PRIVATE_HEADERS)
    response.delete_cookie(ADMIN_SESSION_COOKIE, **cookie_options(request, "/admin"))
    return response


def format_time(row):
    moment = datetime.fromtimestamp(row["timestamp"], timezone.utc)
    row["time_text"] = moment.strftime("%Y-%m-%d %H:%M:%S UTC")
    row["time_iso"] = moment.isoformat()
    row["clock"] = moment.strftime("%H:%M:%S")
    row["date_short"] = moment.strftime("%d.%m.%y")
    return row


def body_preview(raw, headers, truncated):
    if not raw:
        return "", ""
    header_map = {name.lower(): value for name, value in headers}
    encoding = header_map.get("content-encoding", "identity").lower()
    media_type, _, params = header_map.get("content-type", "").partition(";")
    media_type = media_type.strip().lower()
    is_json = media_type.endswith(("/json", "+json"))
    is_text = media_type.startswith("text/") or media_type.endswith(("/xml", "+xml"))
    if encoding == "identity" and (is_json or is_text):
        charset = "utf-8"
        for param in params.split(";"):
            name, _, value = param.strip().partition("=")
            if name.lower() == "charset":
                charset = value.strip().strip('"')
        try:
            return raw.decode(charset, errors="replace" if truncated else "strict"), "JSON" if is_json else "Текст"
        except (UnicodeError, LookupError):
            pass
    return raw[:256].hex(" ") + (" …" if len(raw) > 256 else ""), "HEX"


def header_pairs(value):
    headers = json.loads(value)
    return list(headers.items()) if isinstance(headers, dict) else headers


def history_query(filters):
    query = urlencode({key: value for key, value in filters.items() if value})
    return f"?{query}" if query else ""


@router.get("/admin", response_class=HTMLResponse)
def history(request: Request, method: str = "", status: str = "", path: str = Query("", max_length=1024)):
    if blocked := guard(request):
        return blocked
    status_code = int(status) if status.isascii() and status.isdecimal() and len(status) <= 3 else None
    db = request.app.state.db
    rows = [format_time(row) for row in db.list(method=method, status=status_code, path=path)]
    observed_methods, observed_statuses = db.history_filters()
    methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    methods.extend(sorted(set(filter(None, (*observed_methods, method))) - set(methods)))
    statuses = sorted(set(observed_statuses) | ({status_code} if status_code is not None and status_code > 5 else set()))
    filters = {"method": method, "status": str(status_code) if status_code is not None else "", "path": path}
    return page(request, "history.html", rows=rows, filters=filters, methods=methods, statuses=statuses,
                detail_query=history_query(filters), today=datetime.now(timezone.utc).strftime("%d.%m.%y"))


@router.get("/admin/history/{item_id}", response_class=HTMLResponse)
def detail(request: Request, item_id: int):
    if blocked := guard(request):
        return blocked
    params = request.query_params
    back_url = "/admin" + history_query({key: params.get(key, "") for key in ("method", "status", "path")})
    row = request.app.state.db.get(item_id)
    if row is None:
        return page(request, "not_found.html", status_code=404, heading="Запись не найдена",
                    back_url=back_url, back_title="К истории")
    format_time(row)
    try:
        phrase = HTTPStatus(row["response_status"]).phrase
    except ValueError:
        phrase = ""
    for side in ("request", "response"):
        key = f"{side}_headers"
        headers = header_pairs(row[key])
        row[f"{side}_body_text"], row[f"{side}_body_kind"] = body_preview(
            row[f"{side}_body"], headers, row[f"{side}_truncated"]
        )
        row[key] = headers
    if row["forwarded_headers"] is not None:
        row["forwarded_headers"] = header_pairs(row["forwarded_headers"])
    return page(request, "detail.html", row=row, phrase=phrase, back_url=back_url)


def public_origin_and_prefix(request):
    config = request.app.state.settings
    origin = config.public_base_url or f"{request.url.scheme}://{request.url.netloc}"
    prefix = config.secret_path.get_secret_value().strip("/")
    return origin, "/" + quote(prefix, safe="/") if prefix else ""


def public_route_path(prefix, path):
    return prefix if prefix and path == "/" else prefix + path


def settings_context(request):
    config = request.app.state.settings
    routing = request.app.state.db.routing_config(config.target_url)
    origin, prefix = public_origin_and_prefix(request)
    for route in routing["routes"]:
        path = public_route_path(prefix, route["path"])
        route.update(public_path=path, public_url=origin + path)
    return routing


def routes_redirect():
    return RedirectResponse("/admin/settings", status_code=303, headers=PRIVATE_HEADERS)


def route_not_found(request):
    return page(request, "not_found.html", status_code=404, heading="Маршрут не найден",
                back_url="/admin/settings", back_title="К маршрутам")


def target_from_form(form):
    url = form.get("target_url", "")
    if len(url) > 4096:
        raise ValueError("Укажите URL длиной до 4096 символов")
    return validate_target(url)


@router.get("/admin/settings", response_class=HTMLResponse)
def settings(request: Request):
    if blocked := guard(request):
        return blocked
    return page(request, "settings.html", **settings_context(request))


@router.post("/admin/settings")
async def save(request: Request):
    if blocked := guard(request):
        return blocked
    form = await protected_form(request)
    fallback = form.get("fallback_mode")
    try:
        if fallback not in {None, "on", "off"}:
            raise ValueError("Выберите, как обрабатывать незаданные пути")
        target = target_from_form(form)
    except ValueError as exc:
        context = await run_in_threadpool(settings_context, request)
        context["target"] = form.get("target_url", "")
        if fallback in {"on", "off"}:
            context["fallback_enabled"] = fallback == "on"
        return page(request, "settings.html", status_code=400, error=str(exc), **context)
    enabled = None if fallback is None else fallback == "on"
    await run_in_threadpool(request.app.state.db.set_target, target, enabled)
    return routes_redirect()


def route_page(request, route, *, status_code=200, error=None, error_field=None, generated=False, test_error=None,
               template_copied=False, templates_copied=None, templates_deleted=None):
    origin, prefix = public_origin_and_prefix(request)
    try:
        path = validate_public_path(route["path"])
    except ValueError:
        public_url = ""
    else:
        public_url = origin + public_route_path(prefix, path)
    return page(request, "route.html", route=route, prefix=prefix, status_code=status_code,
                error=error, error_field=error_field, generated=generated, test_error=test_error, public_origin=origin,
                public_url=public_url, public_path_pattern=PUBLIC_PATH.pattern,
                reserved_paths=" ".join(sorted(RESERVED_NAMESPACES)), template_copied=template_copied,
                templates_copied=templates_copied, templates_deleted=templates_deleted)


def generate_public_path():
    return f"/hook/{secrets.token_urlsafe(18)}"


@router.get("/admin/settings/routes/new", response_class=HTMLResponse)
def new_route(request: Request):
    if blocked := guard(request):
        return blocked
    return route_page(request, {"path": "", "target_url": "", "enabled": True})


@router.get("/admin/settings/routes/{route_id:int}", response_class=HTMLResponse)
def edit_route(request: Request, route_id: int, template_copied: bool = False,
               templates_copied: int | None = Query(default=None, ge=2),
               templates_deleted: int | None = Query(default=None, ge=1)):
    if blocked := guard(request):
        return blocked
    route = request.app.state.db.route(route_id)
    if route is None:
        return route_not_found(request)
    return route_page(request, route, template_copied=template_copied, templates_copied=templates_copied,
                      templates_deleted=templates_deleted)


async def persist_route(request, route_id=None):
    if blocked := guard(request):
        return blocked
    form = await protected_form(request)
    route = {"id": route_id, "path": form.get("path", ""), "target_url": form.get("target_url", ""),
             "enabled": form.get("enabled") == "1"}
    db = request.app.state.db
    if form.get("action") == "generate":
        if route_id is not None and not await run_in_threadpool(db.route, route_id):
            return route_not_found(request)
        route["path"] = generate_public_path()
        return route_page(request, route, generated=True)

    auto_path = route_id is None and not route["path"].strip()
    try:
        path = "" if auto_path else validate_public_path(route["path"])
    except ValueError as exc:
        return route_page(request, route, status_code=400, error=str(exc), error_field="path")
    try:
        target = target_from_form(form)
    except ValueError as exc:
        return route_page(request, route, status_code=400, error=str(exc), error_field="target_url")
    if form.get("enabled") not in {"0", "1"}:
        return route_page(request, route, status_code=400, error="Выберите статус маршрута", error_field="enabled")

    for _ in range(3 if auto_path else 1):
        try:
            if route_id is None:
                await run_in_threadpool(db.create_route, generate_public_path() if auto_path else path,
                                        target, route["enabled"])
            elif not await run_in_threadpool(db.update_route, route_id, path, target, route["enabled"]):
                return route_not_found(request)
        except sqlite3.IntegrityError as exc:
            if exc.sqlite_errorcode != sqlite3.SQLITE_CONSTRAINT_UNIQUE:
                raise
        else:
            return routes_redirect()
    error = ("Не удалось подобрать свободный путь. Повторите сохранение."
             if auto_path else "Этот публичный путь уже используется.")
    return route_page(request, route, status_code=409, error=error, error_field="path")


@router.post("/admin/settings/routes/new")
async def create_route(request: Request):
    return await persist_route(request)


@router.post("/admin/settings/routes/{route_id:int}")
async def update_route(request: Request, route_id: int):
    return await persist_route(request, route_id)


def route_test_context(request, route):
    origin, prefix = public_origin_and_prefix(request)
    path = public_route_path(prefix, route["path"])
    return {
        "action": f"/admin/settings/routes/{route['id']}/test",
        "back_url": "/admin/settings",
        "public_url": origin + path,
        "target_url": route["target_url"],
        "template_route_id": route["id"],
    }


def select_delivery_template(request, context, form=None, *, use_route_default=False):
    source = request.query_params if form is None else form
    raw_id = source.get("template_id")
    if raw_id is None:
        template_id = None if use_route_default else 0
    elif len(raw_id) <= 19 and raw_id.isascii() and raw_id.isdecimal() and int(raw_id) < 2**63:
        template_id = int(raw_id)
    else:
        raise HTTPException(400, "Некорректный шаблон.", headers=PRIVATE_HEADERS)

    route_id = context["template_route_id"]
    choices, selected = request.app.state.db.test_template_selection(route_id, template_id) if route_id else ([], None)
    if template_id and selected is None:
        raise HTTPException(404, "Шаблон не найден для этого маршрута.", headers=PRIVATE_HEADERS)
    selected_id = selected["id"] if selected else 0
    template_name = selected["name"] if selected else ""
    context.update(
        template_choices=choices,
        template_id=selected_id,
        selected_template_name=template_name,
        template_name=form.get("template_name", template_name) if form is not None else template_name,
        template_saved=form is None and selected is not None and source.get("template_saved") == "1",
        template_copied=form is None and selected is not None and source.get("template_copied") == "1",
        templates_copied=positive_form_id(source.get("templates_copied", "")) if form is None and selected else None,
        template_deleted=form is None and template_id == 0 and source.get("template_deleted") == "1",
        templates_deleted=positive_form_id(source.get("templates_deleted", "")) if form is None and template_id == 0 else None,
        selected_is_default=any(choice["id"] == selected_id and choice["is_default"] for choice in choices),
        template_default_change=source.get("template_default") if form is None and selected else None,
    )
    return selected


def delivery_form_fields(defaults, form=None):
    return {key: defaults[key] if form is None else form.get(key, defaults[key]) for key in DEFAULT_TEST_FIELDS}


def test_route_page(request, context, fields, *, status_code=200, error=None, error_field=None):
    return page(request, "test_route.html", fields=fields, status_code=status_code,
                error=error, error_field=error_field, **context)


async def send_test_delivery(request, context, fields, public_path, target, *, query=b""):
    try:
        payload = parse_delivery_payload(fields)
    except InvalidDeliveryField as exc:
        return test_route_page(request, context, fields, status_code=400, error=str(exc), error_field=exc.field)

    item_id = await request.app.state.proxy_endpoint.test_route(
        request.app, public_path, target, payload, query=query,
    )
    if item_id is None:
        return test_route_page(request, context, fields, status_code=503, error="Тест выполнен, но результат не сохранился.")
    return RedirectResponse(f"/admin/history/{item_id}", status_code=303, headers=PRIVATE_HEADERS)


async def save_delivery_template(request, context, fields, *, update):
    route_id = context["template_route_id"]
    if route_id is None:
        return test_route_page(request, context, fields, status_code=409,
                               error="Для сохранения шаблона нужен отдельный маршрут.")
    template_id = context["template_id"] if update else None
    if update and not template_id:
        return test_route_page(request, context, fields, status_code=400, error="Выберите шаблон для обновления.")
    try:
        name = template_name(context["template_name"])
    except ValueError as exc:
        return test_route_page(request, context, fields, status_code=400, error_field="template_name",
                               error=str(exc))
    try:
        parse_delivery_payload(fields)
    except InvalidDeliveryField as exc:
        return test_route_page(request, context, fields, status_code=400, error=str(exc), error_field=exc.field)
    try:
        saved_id = await run_in_threadpool(request.app.state.db.save_test_template, route_id, name, fields, template_id)
    except sqlite3.IntegrityError as exc:
        if exc.sqlite_errorcode != sqlite3.SQLITE_CONSTRAINT_UNIQUE:
            raise
        return test_route_page(request, context, fields, status_code=409, error_field="template_name",
                               error="У этого маршрута уже есть шаблон с таким названием.")
    if saved_id is None:
        return route_not_found(request)
    return RedirectResponse(f"{context['action']}?template_id={saved_id}&template_saved=1",
                            status_code=303, headers=PRIVATE_HEADERS)


async def delete_delivery_template(request, context, fields):
    template_id = context["template_id"]
    if not template_id:
        return test_route_page(request, context, fields, status_code=400, error="Выберите шаблон для удаления.")
    if not await run_in_threadpool(request.app.state.db.delete_test_template, context["template_route_id"], template_id):
        raise HTTPException(404, "Шаблон не найден для этого маршрута.", headers=PRIVATE_HEADERS)
    return RedirectResponse(f"{context['action']}?template_id=0&template_deleted=1", status_code=303,
                            headers=PRIVATE_HEADERS)


async def change_default_template(request, context, fields, *, enabled):
    template_id = context["template_id"]
    if not template_id:
        return test_route_page(request, context, fields, status_code=400, error="Загрузите нужный шаблон.")
    if not await run_in_threadpool(request.app.state.db.set_default_test_template,
                                   context["template_route_id"], template_id, enabled=enabled):
        raise HTTPException(404, "Шаблон не найден для этого маршрута.", headers=PRIVATE_HEADERS)
    change = "set" if enabled else "cleared"
    return RedirectResponse(f"{context['action']}?template_id={template_id}&template_default={change}",
                            status_code=303, headers=PRIVATE_HEADERS)


@router.get("/admin/settings/routes/{route_id:int}/test", response_class=HTMLResponse)
def prepare_test_route(request: Request, route_id: int):
    if blocked := guard(request):
        return blocked
    db = request.app.state.db
    route = db.route(route_id)
    if route is None:
        return route_not_found(request)
    if not route["enabled"]:
        return route_page(request, route, status_code=409, test_error="Включите маршрут перед проверкой.")
    context = route_test_context(request, route)
    selected = select_delivery_template(request, context, use_route_default=True)
    return test_route_page(request, context, delivery_form_fields(selected or DEFAULT_TEST_FIELDS))


@router.post("/admin/settings/routes/{route_id:int}/test")
async def test_route(request: Request, route_id: int):
    if blocked := guard(request):
        return blocked
    form = await protected_form(request, max_bytes=MAX_TEST_FORM_BYTES, max_fields=8)
    db = request.app.state.db
    route = await run_in_threadpool(db.route, route_id)
    if route is None:
        return route_not_found(request)
    if not route["enabled"]:
        return route_page(request, route, status_code=409, test_error="Включите маршрут перед проверкой.")

    context = route_test_context(request, route)
    action = form.get("action")
    selected = await run_in_threadpool(select_delivery_template, request, context, form,
                                       use_route_default=action in (None, "save_template"))
    fields = delivery_form_fields(selected or DEFAULT_TEST_FIELDS, form)
    if action == "delete_template":
        return await delete_delivery_template(request, context, fields)
    if action in ("save_template", "update_template"):
        return await save_delivery_template(request, context, fields, update=action == "update_template")
    if action in ("set_default_template", "clear_default_template"):
        return await change_default_template(request, context, fields, enabled=action == "set_default_template")
    if action is not None:
        raise HTTPException(400, "Неизвестное действие формы.", headers=PRIVATE_HEADERS)

    _, prefix = public_origin_and_prefix(request)
    path = public_route_path(prefix, route["path"])
    return await send_test_delivery(request, context, fields, path, route["target_url"])


@router.get("/admin/settings/routes/{route_id:int}/templates/export")
def export_route_templates(request: Request, route_id: int,
                           template_id: int | None = Query(default=None, ge=1, le=2**63 - 1)):
    if blocked := guard(request):
        return blocked
    db = request.app.state.db
    if db.route(route_id) is None:
        return route_not_found(request)
    with closing(db.export_test_templates(route_id, template_id)) as rows:
        first = next(rows, None)
        if template_id is not None and first is None:
            raise HTTPException(404, "Шаблон не найден для этого маршрута.", headers=PRIVATE_HEADERS)
        try:
            document = encode_template_file(rows if first is None else chain((first,), rows))
        except TemplateFileTooLarge as exc:
            raise HTTPException(413, str(exc), headers=PRIVATE_HEADERS) from None
    suffix = f"-{template_id}" if template_id else ""
    filename = f"relay-templates-{route_id}{suffix}.json"
    return Response(document, media_type="application/json",
                    headers={**PRIVATE_HEADERS, "Content-Disposition": f'attachment; filename="{filename}"'})


def template_import_page(request, route, *, error=None, status_code=200, imported=None, renamed=0):
    prefix = f"/admin/settings/routes/{route['id']}"
    return page(request, "template_import.html", route=route, status_code=status_code, error=error,
                imported=imported, renamed=renamed, action=f"{prefix}/templates/import",
                back_url=f"{prefix}/test" if route["enabled"] else prefix)


@router.get("/admin/settings/routes/{route_id:int}/templates/import", response_class=HTMLResponse)
def prepare_template_import(request: Request, route_id: int,
                            imported: int | None = Query(default=None, ge=0), renamed: int = Query(default=0, ge=0)):
    if blocked := guard(request):
        return blocked
    route = request.app.state.db.route(route_id)
    if route is None:
        return route_not_found(request)
    return template_import_page(request, route, imported=imported, renamed=renamed)


async def read_template_upload(request):
    if request.headers.get("content-type", "").partition(";")[0].strip().lower() != "multipart/form-data":
        raise HTTPException(415, "Ожидается форма с файлом JSON.", headers=PRIVATE_HEADERS)
    parser = MultiPartParser(request.headers, limited_form_stream(request, MAX_TEMPLATE_FILE_BYTES + MAX_FORM_BYTES),
                             max_files=1, max_fields=1, max_part_size=MAX_FORM_BYTES)
    try:
        form = await parser.parse()
    except MultiPartException:
        raise ValueError("Выберите один файл JSON.") from None
    try:
        token, upload = form.get("csrf_token"), form.get("file")
        if not isinstance(token, str) or not tokens_match(token, request.state.session_nonce):
            raise HTTPException(403, "Недействительный токен формы", headers=PRIVATE_HEADERS)
        if not isinstance(upload, UploadFile) or not upload.filename:
            raise ValueError("Выберите файл JSON.")
        return await upload.read(MAX_TEMPLATE_FILE_BYTES + 1)
    finally:
        await form.close()


@router.post("/admin/settings/routes/{route_id:int}/templates/import")
async def import_route_templates(request: Request, route_id: int):
    if blocked := guard(request):
        return blocked
    db = request.app.state.db
    route = await run_in_threadpool(db.route, route_id)
    if route is None:
        return route_not_found(request)
    try:
        raw = await read_template_upload(request)
        records = await run_in_threadpool(decode_template_file, raw)
    except TemplateFileTooLarge as exc:
        return template_import_page(request, route, error=str(exc), status_code=413)
    except ValueError as exc:
        return template_import_page(request, route, error=str(exc), status_code=400)
    renamed = await run_in_threadpool(db.import_test_templates, route_id, records)
    if renamed is None:
        return route_not_found(request)
    location = f"/admin/settings/routes/{route_id}/templates/import?imported={len(records)}&renamed={renamed}"
    return RedirectResponse(location, status_code=303, headers=PRIVATE_HEADERS)


def copy_template_page(request, route_id, template_id, *, checked_ids=None, scope="selected", destination_id=None,
                       error=None, status_code=200):
    settings = request.app.state.settings
    db = request.app.state.db
    routes = db.routing_config(settings.target_url)["routes"]
    route = next((route for route in routes if route["id"] == route_id), None)
    if route is None:
        return route_not_found(request)
    prefix = f"/admin/settings/routes/{route_id}"
    choices, _ = db.test_template_selection(route_id, 0)
    if template_id and not any(choice["id"] == template_id for choice in choices):
        return page(request, "not_found.html", status_code=404, heading="Шаблон не найден",
                    back_url=prefix, back_title="К маршруту")
    checked_ids = {template_id} if checked_ids is None else checked_ids
    return page(request, "template_copy.html", source=route, choices=choices, checked_ids=checked_ids, scope=scope,
                destination_id=destination_id, status_code=status_code,
                destinations=[route for route in routes if route["id"] != route_id], error=error,
                back_url=f"{prefix}/test?template_id={template_id}" if route["enabled"] else prefix)


@router.get("/admin/settings/routes/{route_id:int}/templates/copy", response_class=HTMLResponse)
@router.get("/admin/settings/routes/{route_id:int}/templates/{template_id:int}/copy", response_class=HTMLResponse)
def prepare_template_copy(request: Request, route_id: int, template_id: int = 0):
    if blocked := guard(request):
        return blocked
    return copy_template_page(request, route_id, template_id)


def positive_form_id(raw):
    if 0 < len(raw) <= 19 and raw.isascii() and raw.isdecimal() and 0 < int(raw) < 2**63:
        return int(raw)
    return None


@router.post("/admin/settings/routes/{route_id:int}/templates/copy")
@router.post("/admin/settings/routes/{route_id:int}/templates/{template_id:int}/copy")
async def copy_route_template(request: Request, route_id: int, template_id: int = 0):
    if blocked := guard(request):
        return blocked
    form = await protected_form(request, max_bytes=32 * MAX_TEMPLATE_SELECTION_FIELDS,
                                max_fields=MAX_TEMPLATE_SELECTION_FIELDS, repeated="template_ids")
    destination_id = positive_form_id(form.get("destination_id", ""))
    scope = form.get("scope", "selected")
    checked_ids = {positive_form_id(raw) for raw in form["template_ids"]}
    if "scope" not in form and not checked_ids and template_id:
        checked_ids = {template_id}

    async def form_error(message, status=400):
        return await run_in_threadpool(copy_template_page, request, route_id, template_id, checked_ids=checked_ids,
                                       scope=scope, destination_id=destination_id, error=message, status_code=status)

    if destination_id is None:
        return await form_error("Выберите маршрут назначения.")
    if destination_id == route_id:
        return await form_error("Выберите другой маршрут.")
    if scope not in ("selected", "all") or scope == "selected" and (not checked_ids or None in checked_ids):
        return await form_error("Выберите шаблоны для копирования.")
    if max(route_id, template_id) >= 2**63:
        return await form_error("Маршрут или шаблон не найден.", 404)
    db = request.app.state.db
    copied = await run_in_threadpool(db.copy_test_templates, route_id,
                                    None if scope == "all" else checked_ids, destination_id)
    if copied is None:
        return await form_error("Маршрут назначения или выбранные шаблоны не найдены.", 404)
    copied_id, copied_count, enabled = copied
    prefix = f"/admin/settings/routes/{destination_id}"
    notice = "template_copied=1" if copied_count == 1 else f"templates_copied={copied_count}"
    location = f"{prefix}/test?template_id={copied_id}&{notice}" if enabled else f"{prefix}?{notice}"
    return RedirectResponse(location, status_code=303, headers=PRIVATE_HEADERS)


def delete_templates_page(request, route, choices, *, checked_ids=(), confirmation=None, selected=(),
                          error=None, status_code=200):
    prefix = f"/admin/settings/routes/{route['id']}"
    return page(request, "template_delete.html", route=route, choices=choices, checked_ids=checked_ids,
                confirmation=confirmation, selected=selected, action=f"{prefix}/templates/delete",
                back_url=f"{prefix}/test" if route["enabled"] else prefix, error=error, status_code=status_code)


@router.get("/admin/settings/routes/{route_id:int}/templates/delete", response_class=HTMLResponse)
def prepare_templates_delete(request: Request, route_id: int,
                             template_id: int | None = Query(default=None, ge=1, le=2**63 - 1)):
    if blocked := guard(request):
        return blocked
    db = request.app.state.db
    route = db.route(route_id) if route_id < 2**63 else None
    if route is None:
        return route_not_found(request)
    choices, _ = db.test_template_selection(route_id, 0)
    return delete_templates_page(request, route, choices, checked_ids={template_id})


@router.post("/admin/settings/routes/{route_id:int}/templates/delete")
async def review_templates_delete(request: Request, route_id: int):
    if blocked := guard(request):
        return blocked
    form = await protected_form(request, max_bytes=32 * MAX_TEMPLATE_SELECTION_FIELDS,
                                max_fields=MAX_TEMPLATE_SELECTION_FIELDS, repeated="template_ids")
    db = request.app.state.db
    route = await run_in_threadpool(db.route, route_id) if route_id < 2**63 else None
    if route is None:
        return route_not_found(request)
    choices, _ = await run_in_threadpool(db.test_template_selection, route_id, 0)
    checked_ids = {positive_form_id(raw) for raw in form["template_ids"]}
    if not checked_ids or None in checked_ids:
        return delete_templates_page(request, route, choices, checked_ids=checked_ids, status_code=400,
                                     error="Выберите шаблоны для удаления.")
    selected = [choice for choice in choices if choice["id"] in checked_ids]
    if len(selected) != len(checked_ids):
        return delete_templates_page(request, route, choices, checked_ids=checked_ids, status_code=409,
                                     error="Некоторые выбранные шаблоны недоступны. Проверьте список.")
    confirmation = request.app.state.session_signer.dumps({
        "route_id": route_id, "session": request.state.session_nonce,
        "ids": [choice["id"] for choice in selected], "digest": template_selection_digest(selected),
    }, salt=TEMPLATE_DELETE_SALT)
    return delete_templates_page(request, route, choices, confirmation=confirmation, selected=selected)


@router.post("/admin/settings/routes/{route_id:int}/templates/delete/confirm")
async def confirm_templates_delete(request: Request, route_id: int):
    if blocked := guard(request):
        return blocked
    form = await protected_form(request, max_bytes=32 * MAX_TEMPLATE_SELECTION_FIELDS, max_fields=2)
    db = request.app.state.db
    route = await run_in_threadpool(db.route, route_id) if route_id < 2**63 else None
    if route is None:
        return route_not_found(request)
    try:
        review = request.app.state.session_signer.loads(form.get("confirmation", ""), salt=TEMPLATE_DELETE_SALT,
                                                       max_age=TEMPLATE_DELETE_CONFIRM_AGE)
    except BadData:
        review = None
    if not review or review["route_id"] != route_id or review["session"] != request.state.session_nonce:
        choices, _ = await run_in_threadpool(db.test_template_selection, route_id, 0)
        return delete_templates_page(request, route, choices, status_code=400,
                                     error="Список для подтверждения устарел. Выберите шаблоны заново.")
    checked_ids = set(review["ids"])
    if not await run_in_threadpool(db.delete_test_templates, route_id, checked_ids, review["digest"]):
        choices, _ = await run_in_threadpool(db.test_template_selection, route_id, 0)
        return delete_templates_page(request, route, choices, checked_ids=checked_ids, status_code=409,
                                     error="Список шаблонов изменился. Проверьте выбор и подтвердите удаление заново.")
    prefix = f"/admin/settings/routes/{route_id}"
    location = f"{prefix}/test?template_id=0" if route["enabled"] else prefix
    notice = f"templates_deleted={len(checked_ids)}"
    return RedirectResponse(location + ("&" if route["enabled"] else "?") + notice, status_code=303,
                            headers=PRIVATE_HEADERS)


@router.api_route("/admin/history/{item_id:int}/replay", methods=["GET", "POST"], response_class=HTMLResponse)
async def replay_history(request: Request, item_id: int):
    if blocked := guard(request):
        return blocked
    form = (await protected_form(request, max_bytes=MAX_TEST_FORM_BYTES, max_fields=10)
            if request.method == "POST" else None)
    db = request.app.state.db
    row = await run_in_threadpool(db.get, item_id)
    if row is None:
        return page(request, "not_found.html", status_code=404, heading="Запись не найдена",
                    back_url="/admin", back_title="К истории")

    settings = request.app.state.settings
    path = row["path"]
    relative_path = resolve_public_path(unquote(path), settings.secret_path.get_secret_value())
    resolved = (await run_in_threadpool(db.resolve_route, relative_path, settings.target_url)
                if relative_path is not None else None)
    target = resolved["target_url"] if resolved is not None else None
    route_id = resolved["route_id"] if resolved is not None else None
    query_text = row["query"]
    query = query_text.encode("latin-1")
    origin, _ = public_origin_and_prefix(request)
    unavailable = "Для исходного пути сейчас нет действующего маршрута." if target is None else None
    target_url = None
    if target is not None:
        try:
            target_url = str(upstream_url(target, query))
        except (httpx.InvalidURL, UnicodeError):
            unavailable = "Исходную строку запроса невозможно передать как HTTP query."

    saved_headers = header_pairs(row["request_headers"])
    saved_body = row["request_body"] or b""
    defaults, omitted_headers = delivery_fields_from_history(row["method"], saved_headers, saved_body)
    truncated = bool(row["request_truncated"]) or any(
        name.lower() == "content-length" and len(value) <= 20 and value.isascii() and value.isdecimal()
        and int(value) > len(saved_body) for name, value in saved_headers
    )
    confirmed_partial = form is not None and form.get("confirm_partial") == "1"
    target_version = hashlib.sha256(f"{route_id}:{target_url}".encode()).hexdigest() if target_url else ""
    context = {
        "action": f"/admin/history/{item_id}/replay",
        "back_url": f"/admin/history/{item_id}",
        "public_url": origin + path + (f"?{query_text}" if query_text else ""),
        "target_url": target_url,
        "template_route_id": route_id,
        "replay": {
            "previous_target": row["target_url"] if target_url != row["target_url"] else None,
            "omitted_headers": omitted_headers,
            "truncated": truncated,
            "confirmed_partial": confirmed_partial,
            "target_version": target_version,
            "unavailable": unavailable,
        },
    }
    if unavailable:
        return test_route_page(request, context, delivery_form_fields(defaults, form), status_code=409)
    selected = await run_in_threadpool(select_delivery_template, request, context, form)
    fields = delivery_form_fields(selected or defaults, form)
    if form is None:
        return test_route_page(request, context, fields)
    if form.get("target_version") != target_version:
        return test_route_page(request, context, fields, status_code=409,
                               error="Целевой адрес изменился. Проверьте его и повторите отправку.")
    action = form.get("action")
    if action == "delete_template":
        return await delete_delivery_template(request, context, fields)
    if truncated and not confirmed_partial:
        return test_route_page(
            request, context, fields, status_code=400, error_field="confirm_partial",
            error="Подтвердите отправку тела, показанного в форме.",
        )
    if action in ("save_template", "update_template"):
        return await save_delivery_template(request, context, fields, update=action == "update_template")
    if action is not None:
        raise HTTPException(400, "Неизвестное действие формы.", headers=PRIVATE_HEADERS)
    return await send_test_delivery(request, context, fields, path, target, query=query)


@router.post("/admin/settings/routes/{route_id:int}/delete")
async def delete_route(request: Request, route_id: int):
    if blocked := guard(request):
        return blocked
    await protected_form(request)
    if not await run_in_threadpool(request.app.state.db.delete_route, route_id):
        return route_not_found(request)
    return routes_redirect()


@router.post("/admin/clear")
async def clear(request: Request):
    if blocked := guard(request):
        return blocked
    await protected_form(request)
    await run_in_threadpool(request.app.state.db.clear)
    return RedirectResponse("/admin", status_code=303, headers=PRIVATE_HEADERS)
