import hashlib
import json
from urllib.parse import urlencode

from .delivery_form import DEFAULT_TEST_FIELDS, MAX_TEST_FORM_BYTES, parse_delivery_payload

MAX_TEMPLATE_NAME = 80
MAX_TEMPLATE_FILE_BYTES = 16 * 1024 * 1024
FORMAT_VERSION = 1


def template_selection_digest(choices):
    encoded = json.dumps(choices, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class TemplateFileTooLarge(ValueError):
    pass


def template_name(value):
    name = value.strip()
    if not name or len(name) > MAX_TEMPLATE_NAME or not name.isprintable():
        raise ValueError(f"Введите название шаблона длиной до {MAX_TEMPLATE_NAME} символов.")
    return name


def unique_template_name(name, occupied):
    index = 2
    while True:
        suffix = f" ({index})"
        candidate = name[:MAX_TEMPLATE_NAME - len(suffix)].rstrip() + suffix
        if candidate not in occupied:
            return candidate
        index += 1


def encode_template_file(rows):
    content = bytearray(f'{{"version": {FORMAT_VERSION}, "templates": ['.encode())
    separator = b"\n  "
    for row in rows:
        entry = json.dumps({**row, "is_default": bool(row["is_default"])}, ensure_ascii=False).encode("utf-8")
        if len(content) + len(separator) + len(entry) + 4 > MAX_TEMPLATE_FILE_BYTES:
            raise TemplateFileTooLarge("Общий файл больше 16 МиБ. Выгрузите шаблоны по одному.")
        content.extend(separator)
        content.extend(entry)
        separator = b",\n  "
    content.extend(b"\n]}\n")
    return bytes(content)


def json_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Повторяющееся поле JSON.")
    return result


def decode_template_file(raw):
    if len(raw) > MAX_TEMPLATE_FILE_BYTES:
        raise TemplateFileTooLarge("Файл должен занимать не больше 16 МиБ.")
    try:
        document = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=json_object)
    except (ValueError, RecursionError):
        raise ValueError("Загрузите корректный JSON в кодировке UTF-8.") from None
    if (not isinstance(document, dict) or document.keys() != {"version", "templates"}
            or type(document["version"]) is not int or document["version"] != FORMAT_VERSION
            or not isinstance(document["templates"], list)):
        raise ValueError("Ожидается файл шаблонов Relay Proxy версии 1.")

    fields = {*DEFAULT_TEST_FIELDS, "name"}
    names = set()
    has_default = False
    result = []
    for position, row in enumerate(document["templates"], 1):
        try:
            if (not isinstance(row, dict) or row.keys() - {"is_default"} != fields
                    or not all(isinstance(row[key], str) for key in fields)):
                raise ValueError("Проверьте поля названия, метода, заголовков, формата и тела.")
            name = template_name(row["name"])
            if name in names:
                raise ValueError("Названия в файле должны быть уникальными.")
            requested_default = row.get("is_default", False)
            if type(requested_default) is not bool or requested_default and has_default:
                raise ValueError("В файле можно назначить только один шаблон по умолчанию.")
            form_values = {key: row[key] for key in DEFAULT_TEST_FIELDS}
            if len(urlencode(form_values)) > MAX_TEST_FORM_BYTES - 1024:
                raise ValueError("Параметры запроса слишком велики для формы теста.")
            parse_delivery_payload(row)
        except UnicodeError:
            raise ValueError(f"Шаблон №{position}. Поля содержат некорректный Unicode.") from None
        except ValueError as exc:
            raise ValueError(f"Шаблон №{position}. {exc}") from None
        names.add(name)
        has_default |= requested_default
        result.append({**row, "name": name, "is_default": requested_default})
    return result
