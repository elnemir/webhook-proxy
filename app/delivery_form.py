import base64
import binascii
import re
from dataclasses import dataclass

from .proxy import HOP_BY_HOP, filter_headers

MAX_TEST_BODY_BYTES = 256 * 1024
MAX_TEST_HEADERS_BYTES = 16 * 1024
MAX_TEST_FORM_BYTES = 3 * (4 * ((MAX_TEST_BODY_BYTES + 2) // 3) + MAX_TEST_HEADERS_BYTES) + 4096
MAX_TEST_HEADERS = 100

DEFAULT_TEST_FIELDS = {
    "method": "POST",
    "headers": "Content-Type: application/json\nX-Relay-Test: 1",
    "body_mode": "text",
    "body": '{"test":true}',
}

HTTP_TOKEN = re.compile(r"[!#$%&'\*+\-.^_`|~0-9A-Za-z]+", re.ASCII)


class InvalidDeliveryField(ValueError):
    def __init__(self, field, message):
        super().__init__(message)
        self.field = field


@dataclass(frozen=True)
class DeliveryPayload:
    method: str
    headers: list[tuple[bytes, bytes]]
    body: bytes


def parse_headers(text):
    if len(text.encode("utf-8")) > MAX_TEST_HEADERS_BYTES:
        raise InvalidDeliveryField("headers", "Заголовки должны занимать не больше 16 КиБ.")
    headers = []
    for line_number, line in enumerate(text.replace("\r\n", "\n").split("\n"), start=1):
        if not line.strip(" \t"):
            continue
        name, separator, value = line.partition(":")
        if not separator or not HTTP_TOKEN.fullmatch(name):
            raise InvalidDeliveryField("headers", f"Строка {line_number} должна иметь вид «Имя: значение».")
        key = name.lower().encode("ascii")
        if key in HOP_BY_HOP or key == b"x-forwarded-for" or key.startswith(b"proxy-"):
            raise InvalidDeliveryField("headers", f"Заголовок {name} управляется прокси.")
        value = value.strip(" \t")
        if any((ord(char) < 32 and char != "\t") or ord(char) == 127 for char in value):
            raise InvalidDeliveryField("headers", f"В строке {line_number} есть управляющий символ.")
        try:
            headers.append((key, value.encode("latin-1")))
        except UnicodeEncodeError:
            raise InvalidDeliveryField("headers", f"Значение в строке {line_number} должно быть в Latin-1.") from None
        if len(headers) > MAX_TEST_HEADERS:
            raise InvalidDeliveryField("headers", "Добавьте не больше 100 заголовков.")
    return headers


def parse_body(text, mode):
    if mode == "text":
        body = text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
    elif mode == "base64":
        try:
            body = base64.b64decode("".join(text.split()), validate=True)
        except (binascii.Error, ValueError):
            raise InvalidDeliveryField("body", "Некорректное тело в Base64.") from None
    else:
        raise InvalidDeliveryField("body_mode", "Выберите текст или Base64.")
    if len(body) > MAX_TEST_BODY_BYTES:
        raise InvalidDeliveryField("body", "Тело запроса должно занимать не больше 256 КиБ.")
    return body


def parse_delivery_payload(fields):
    method = fields["method"].strip()
    if len(method) > 32 or not HTTP_TOKEN.fullmatch(method) or method.upper() == "CONNECT":
        raise InvalidDeliveryField("method", "Укажите допустимый HTTP-метод. CONNECT не поддерживается.")
    return DeliveryPayload(method, parse_headers(fields["headers"]), parse_body(fields["body"], fields["body_mode"]))


def delivery_fields_from_history(method, headers, body):
    raw_headers = [(name.encode("latin-1"), value.encode("latin-1")) for name, value in headers]
    visible = filter_headers(raw_headers, remove={b"x-forwarded-for"})
    omitted = [name.decode("latin-1") for name, value in visible if value == b"[REDACTED]"]
    lines = [f"{name.decode('latin-1')}: {value.decode('latin-1')}"
             for name, value in visible if value != b"[REDACTED]"]

    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None or any(byte < 32 and byte not in {9, 10} or byte == 127 for byte in body):
        mode, value = "base64", base64.b64encode(body).decode("ascii")
    else:
        mode, value = "text", text
    return {"method": method, "headers": "\n".join(lines), "body_mode": mode, "body": value}, omitted
