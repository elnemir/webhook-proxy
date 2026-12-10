import hashlib
import hmac
import json
import secrets
import sqlite3
from datetime import datetime, timezone
from http import HTTPStatus
from pathlib import Path
from urllib.parse import parse_qsl, urlencode

from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from itsdangerous import BadData, URLSafeTimedSerializer
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException

from .config import ADMIN_SESSION_COOKIE, validate_public_path, validate_target

router = APIRouter()
templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
PRIVATE_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                   "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"}


LOGIN_COOKIE = "relay_admin_login"
SESSION_AGE = 8 * 60 * 60
LOGIN_CHALLENGE_AGE = 10 * 60
MAX_FORM_BYTES = 16 * 1024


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


async def read_form(request):
    media_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if media_type != "application/x-www-form-urlencoded":
        raise HTTPException(415, "Ожидается HTML-форма", headers=PRIVATE_HEADERS)
    body = bytearray()
    async for chunk in request.stream():
        if len(chunk) > MAX_FORM_BYTES - len(body):
            raise HTTPException(413, "Форма слишком большая", headers=PRIVATE_HEADERS)
        body.extend(chunk)
    try:
        pairs = parse_qsl(body.decode("utf-8"), max_num_fields=4, keep_blank_values=True, errors="strict")
    except (UnicodeError, ValueError):
        raise HTTPException(400, "Некорректная форма", headers=PRIVATE_HEADERS) from None
    if len(pairs) != len(dict(pairs)):
        raise HTTPException(400, "Некорректная форма", headers=PRIVATE_HEADERS)
    return dict(pairs)


async def protected_form(request):
    form = await read_form(request)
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


def settings_context(request):
    config = request.app.state.settings
    routing = request.app.state.db.routing_config(config.target_url)
    routing["prefix"] = config.secret_path.get_secret_value().strip("/")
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


def route_page(request, route, *, status_code=200, error=None, error_field=None):
    prefix = request.app.state.settings.secret_path.get_secret_value().strip("/")
    return page(request, "route.html", route=route, prefix=prefix, status_code=status_code, error=error, error_field=error_field)


@router.get("/admin/settings/routes/new", response_class=HTMLResponse)
def new_route(request: Request):
    if blocked := guard(request):
        return blocked
    return route_page(request, {"path": "", "target_url": "", "enabled": True})


@router.get("/admin/settings/routes/{route_id:int}", response_class=HTMLResponse)
def edit_route(request: Request, route_id: int):
    if blocked := guard(request):
        return blocked
    route = request.app.state.db.route(route_id)
    return route_page(request, route) if route else route_not_found(request)


async def persist_route(request, route_id=None):
    if blocked := guard(request):
        return blocked
    form = await protected_form(request)
    route = {"id": route_id, "path": form.get("path", ""), "target_url": form.get("target_url", ""),
             "enabled": form.get("enabled") == "1"}
    try:
        path = validate_public_path(route["path"])
    except ValueError as exc:
        return route_page(request, route, status_code=400, error=str(exc), error_field="path")
    try:
        target = target_from_form(form)
    except ValueError as exc:
        return route_page(request, route, status_code=400, error=str(exc), error_field="target_url")
    if form.get("enabled") not in {"0", "1"}:
        return route_page(request, route, status_code=400, error="Выберите статус маршрута", error_field="enabled")

    db = request.app.state.db
    try:
        if route_id is None:
            await run_in_threadpool(db.create_route, path, target, route["enabled"])
        elif not await run_in_threadpool(db.update_route, route_id, path, target, route["enabled"]):
            return route_not_found(request)
    except sqlite3.IntegrityError as exc:
        if exc.sqlite_errorcode != sqlite3.SQLITE_CONSTRAINT_UNIQUE:
            raise
        return route_page(request, route, status_code=409, error="Этот публичный путь уже используется.",
                          error_field="path")
    return routes_redirect()


@router.post("/admin/settings/routes/new")
async def create_route(request: Request):
    return await persist_route(request)


@router.post("/admin/settings/routes/{route_id:int}")
async def update_route(request: Request, route_id: int):
    return await persist_route(request, route_id)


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
