#!/usr/bin/env python3
"""A-записи имён каскада через API провайдера DNS (Cloudflare).

Когда новый сервер занимает место прежнего, имя, по которому к нему ходят
(origin-домен FRONT, имя запасного транспорта EXIT), должно указать на новый
адрес. Без ключа API запись меняет владелец в панели провайдера, и замена
сервера ждёт его. С ключом установщик меняет запись сам.

Модуль знает только вызовы провайдера и ничего не знает о каскаде: ключ, имена
и адреса он получает от установщика. Вызовы сверены с документацией Cloudflare
API v4 (developers.cloudflare.com/api) 2026-12-21:

  GET   /zones?name=ЗОНА                        зона по точному имени (право Zone Read)
  GET   /zones/{zone}/dns_records?type=A&name=  записи имени (право DNS Read или DNS Write)
  PATCH /zones/{zone}/dns_records/{id}          изменить запись (право DNS Write)
  POST  /zones/{zone}/dns_records               создать запись (право DNS Write)
  GET   /user/tokens/verify                     состояние пользовательского ключа

Срок хранения записи без проксирования - от 60 секунд; значение 1 означает
«авто» (300 секунд). Документация не говорит, хватает ли ключу с одним правом
DNS Write на зону для поиска зоны по имени, поэтому идентификатор зоны можно
передать готовым: тогда поиск не выполняется.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, NamedTuple

API_ROOT = "https://api.cloudflare.com/client/v4"
TIMEOUT_SECONDS = 20
MAX_RESPONSE_BYTES = 1024 * 1024
MIN_TTL_SECONDS = 60
AUTO_TTL = 1
AUTO_TTL_SECONDS = 300
# Записи с бóльшим сроком хранения при изменении получают наименьший: иначе
# резолверы помнили бы прежний адрес сервера дольше пяти минут.
MAX_KEPT_TTL_SECONDS = 300

_IDENTIFIER_RE = re.compile(r"^[0-9a-f]{32}$")
_NAME_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")

Transport = Callable[[str, str, str, "dict | None"], "tuple[int, bytes]"]


class DnsApiError(Exception):
    """Причина отказа словами для владельца. Ключа в тексте нет.

    status - код ответа провайдера; 0, если отказ не пришёл от провайдера (нет
    связи, неверные данные вызова).
    """

    def __init__(self, message: str, status: int = 0) -> None:
        super().__init__(message)
        self.status = status

    @property
    def denied(self) -> bool:
        """Провайдер отказал самому ключу: он неверен, истёк или не имеет права."""
        return self.status in (401, 403)


class DnsWriteUnconfirmed(DnsApiError):
    """Запись отправлена, но провайдер её не подтвердил: изменилась ли она, неизвестно.

    previous - запись до изменения (None - её не было), wanted - какой она
    должна была стать.
    """

    def __init__(self, message: str, status: int, previous: "Record | None", wanted: "Record") -> None:
        super().__init__(message, status)
        self.previous = previous
        self.wanted = wanted


class Record(NamedTuple):
    """A-запись в том виде, в каком её хранит провайдер."""

    id: str
    name: str
    content: str
    ttl: int
    proxied: bool

    @property
    def seconds(self) -> int:
        """Срок хранения в секундах: «авто» провайдера - это 300."""
        return AUTO_TTL_SECONDS if self.ttl == AUTO_TTL else self.ttl


def valid_identifier(value: str) -> bool:
    """Идентификатор зоны или записи: 32 шестнадцатеричных знака."""
    return bool(_IDENTIFIER_RE.match(value))


def normal_name(name: str) -> str:
    """Имя в том виде, в каком оно сравнивается: строчные буквы, без точки в конце."""
    value = name.strip().lower().rstrip(".")
    if not _NAME_RE.match(value):
        raise DnsApiError(f"имя {name!r} не похоже на доменное")
    return value


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Перенаправления не выполняются: с ними ключ ушёл бы на другой адрес."""

    def redirect_request(self, *_arguments: object, **_keywords: object) -> None:
        return None


def send(method: str, url: str, token: str, body: dict | None) -> tuple[int, bytes]:
    """Один запрос к API. Ответ с кодом ошибки возвращается как ответ, а не исключением.

    Перенаправление - тоже ответ (код 3xx): запрос по нему не повторяется.
    """
    request = urllib.request.Request(
        url,
        method=method,
        data=None if body is None else json.dumps(body).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "dns-record-client",
        },
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        try:
            with opener.open(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310 - адрес задан константой
                return int(response.status), response.read(MAX_RESPONSE_BYTES)
        except urllib.error.HTTPError as error:
            return int(error.code), error.read(MAX_RESPONSE_BYTES)
    except (OSError, ValueError, http.client.HTTPException) as error:
        raise DnsApiError(f"нет связи с API провайдера DNS ({type(error).__name__})") from None


def _printable(text: object, limit: int = 160) -> str:
    """Текст из ответа провайдера одной строкой без управляющих знаков."""
    cleaned = "".join(char if char.isprintable() else " " for char in str(text))
    return " ".join(cleaned.split())[:limit]


def describe_failure(status: int, document: object) -> str:
    """Отказ провайдера словами: код ответа и его собственные сообщения."""
    reasons: list[str] = []
    if isinstance(document, dict):
        for error in document.get("errors") or []:
            if isinstance(error, dict) and error.get("message"):
                reasons.append(_printable(f"{error.get('code', '')} {error['message']}".strip()))
    detail = f": {'; '.join(reasons[:3])}" if reasons else ""
    if status == 429:
        return f"провайдер DNS ограничил число запросов (HTTP 429{detail}); повторите через пять минут"
    if status in (400, 401, 403):
        return (
            f"провайдер DNS отклонил запрос (HTTP {status}{detail}). Проверьте ключ API: право "
            "изменять DNS этой зоны, срок действия и разрешённые адреса"
        )
    if not isinstance(document, dict):
        return f"провайдер DNS прислал ответ, который не разбирается (HTTP {status})"
    return f"провайдер DNS ответил отказом (HTTP {status}{detail})"


class Cloudflare:
    """Вызовы Cloudflare API v4, нужные для A-записей."""

    def __init__(self, token: str, transport: Transport | None = None) -> None:
        self.token = token.strip()
        self.transport = transport or send
        if not self.token or any(char.isspace() or not char.isprintable() for char in self.token):
            raise DnsApiError("ключ API пуст или содержит недопустимые знаки")

    def call(self, method: str, path: str, query: dict | None = None, body: dict | None = None) -> object:
        url = API_ROOT + path + (f"?{urllib.parse.urlencode(query)}" if query else "")
        try:
            status, raw = self.transport(method, url, self.token, body)
        except DnsApiError:
            raise
        except Exception as error:  # noqa: BLE001 - вызывающему достаточно одного вида отказа
            raise DnsApiError(f"нет связи с API провайдера DNS ({type(error).__name__})") from None
        try:
            document = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            document = None
        if not 200 <= status < 300 or not isinstance(document, dict) or document.get("success") is not True:
            raise DnsApiError(describe_failure(status, document), status)
        return document.get("result")

    def token_state(self) -> dict | None:
        """Состояние ключа и срок его действия, если провайдер их называет.

        Вызов проверяет только пользовательские ключи; для ключа учётной записи
        и при любом отказе возвращается None. Годность ключа для дела показывает
        чтение записей, а не этот вызов: фильтр адресов на него не действует.
        """
        try:
            result = self.call("GET", "/user/tokens/verify")
        except DnsApiError:
            return None
        if not isinstance(result, dict):
            return None
        return {
            "status": _printable(result.get("status") or "", 32),
            "expires_on": _printable(result.get("expires_on") or "", 40),
        }

    def zone_of(self, name: str) -> tuple[str, str] | None:
        """Зона, в которой лежит имя: (идентификатор, имя зоны); None - такой зоны у ключа нет.

        Поиск идёт от самого имени к корню и требует права читать зоны.
        """
        labels = normal_name(name).split(".")
        for start in range(len(labels) - 1):
            candidate = ".".join(labels[start:])
            result = self.call("GET", "/zones", {"name": candidate})
            for zone in result if isinstance(result, list) else []:
                if not isinstance(zone, dict):
                    continue
                identifier = str(zone.get("id") or "")
                if str(zone.get("name") or "").lower() == candidate and valid_identifier(identifier):
                    return identifier, candidate
        return None

    def a_records(self, zone_id: str, name: str) -> list[Record]:
        """A-записи имени в зоне."""
        if not valid_identifier(zone_id):
            raise DnsApiError("идентификатор зоны должен состоять из 32 шестнадцатеричных знаков")
        wanted = normal_name(name)
        result = self.call(
            "GET", f"/zones/{zone_id}/dns_records", {"type": "A", "name": wanted, "per_page": 100}
        )
        records: list[Record] = []
        for item in result if isinstance(result, list) else []:
            record = self._record(item)
            # Фильтр по имени провайдер применяет сам; сравнение здесь защищает от
            # ответа, в котором он применён иначе, чем ожидается.
            if record is not None and record.name == wanted:
                records.append(record)
        return records

    @staticmethod
    def _record(item: object) -> Record | None:
        if not isinstance(item, dict) or item.get("type") != "A":
            return None
        identifier = str(item.get("id") or "")
        if not valid_identifier(identifier):
            return None
        try:
            ttl = int(item.get("ttl") or AUTO_TTL)
        except (TypeError, ValueError, OverflowError):
            ttl = AUTO_TTL
        # Имя и адрес попадают на экран и в сообщения: принимаются только в том
        # виде, какой у них должен быть.
        try:
            name = normal_name(str(item.get("name") or ""))
            content = str(ipaddress.IPv4Address(str(item.get("content") or "")))
        except (DnsApiError, ValueError):
            raise DnsApiError("провайдер DNS прислал A-запись неожиданного вида") from None
        return Record(identifier, name, content, ttl if 0 < ttl <= 86400 * 365 else AUTO_TTL, bool(item.get("proxied")))

    def _write(self, method: str, path: str, record: Record) -> Record:
        result = self.call(
            method,
            path,
            body={
                "type": "A",
                "name": record.name,
                "content": record.content,
                "ttl": record.ttl,
                "proxied": record.proxied,
            },
        )
        written = self._record(result)
        if written is None or written.content != record.content or written.name != record.name:
            raise DnsApiError(f"провайдер DNS не подтвердил запись {record.name} → {record.content}")
        return written

    def _change(self, method: str, path: str, previous: Record | None, wanted: Record) -> Record:
        """Отправить запись. Отказ, после которого неизвестно, изменилась ли она, назван особо.

        Явный отказ провайдера (ответ 4xx) значит, что запись не тронута. Обрыв
        связи, ответ 5xx и ответ без подтверждения этого не говорят.
        """
        try:
            return self._write(method, path, wanted)
        except DnsApiError as error:
            if 400 <= error.status < 500:
                raise
            raise DnsWriteUnconfirmed(str(error), error.status, previous, wanted) from None

    def point(self, zone_id: str, name: str, ipv4: str) -> tuple[Record | None, Record]:
        """Направить имя на адрес. Возвращает запись до изменения (None - её не было) и после.

        Запись, которая уже указывает на адрес, не переписывается. Срок хранения
        дольше пяти минут снижается до наименьшего.
        """
        wanted = normal_name(name)
        try:
            address = str(ipaddress.IPv4Address(ipv4))
        except ValueError:
            raise DnsApiError(f"{ipv4!r} - не адрес IPv4") from None
        records = self.a_records(zone_id, wanted)
        if len(records) > 1:
            raise DnsApiError(
                f"у имени {wanted} несколько A-записей ({', '.join(record.content for record in records)}): "
                "оставьте одну"
            )
        if not records:
            return None, self._change(
                "POST", f"/zones/{zone_id}/dns_records", None, Record("", wanted, address, MIN_TTL_SECONDS, False)
            )
        previous = records[0]
        if previous.proxied:
            raise DnsApiError(
                f"запись {wanted} проксируется провайдером: имя не укажет на сам сервер. Выключите "
                "проксирование записи"
            )
        ttl = previous.ttl if previous.seconds <= MAX_KEPT_TTL_SECONDS else MIN_TTL_SECONDS
        if previous.content == address and previous.ttl == ttl:
            return previous, previous
        return previous, self._change(
            "PATCH",
            f"/zones/{zone_id}/dns_records/{previous.id}",
            previous,
            Record(previous.id, wanted, address, ttl, False),
        )

    def put_back(self, zone_id: str, previous: Record) -> None:
        """Вернуть записи прежние адрес и срок хранения."""
        if not valid_identifier(zone_id) or not valid_identifier(previous.id):
            raise DnsApiError("идентификатор зоны или записи имеет неожиданный вид")
        self._write("PATCH", f"/zones/{zone_id}/dns_records/{previous.id}", previous)
