#!/usr/bin/env python3
"""Аварийный канал VLESS через бакет S3 (транспорт Xray XDRIVE): холодный резерв.

Канал настроен целиком - бакет, ключи, отдельная служба Xray на FRONT, профиль
-BUCKET на устройствах, - но в холодном резерве служба остановлена, и FRONT не
шлёт в хранилище ни одного запроса: со стороны сервер ничем не выдаёт, что у
него есть такой канал. Работает он только после включения:

  kalimera-bucket on [--hours N]   включить: убрать старые объекты, запустить службу
  kalimera-bucket off              выключить: остановить службу, очистить папку бакета
  kalimera-bucket status           состояние; к хранилищу не обращается
  kalimera-bucket check            проверить бакет и ключи: запись, список, удаление
  kalimera-bucket watch            шаг таймера: срок включения, «стук», простой
  kalimera-bucket apply            привести службы в соответствие с состоянием (deploy)

Режим «стук» (wake: knock) - для случая, когда до сервера не добраться и по SSH:
раз в knock_seconds FRONT одним запросом читает список папки sessions/. Запись
в ней оставляет телефон, который подключается профилем -BUCKET; по ней служба
запускается сама, а после idle_minutes без трафика снова останавливается.

Программа общая для FRONT и для установщика на ENTRY (проверка бакета при
подключении), поэтому это обычный файл, а не шаблон: настройки она читает из
client-settings.json (раздел bucket).
"""

from __future__ import annotations

import argparse
import calendar
import email.utils
import fcntl
import hashlib
import hmac
import http.client
import json
import os
import secrets
import ssl
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from xml.etree import ElementTree

SETTINGS_FILE = Path("/usr/local/etc/xray/client-settings.json")
LOCK_FILE = Path("/run/kalimera-bucket.lock")
SYSTEMCTL = "/usr/bin/systemctl"
WAKE_MODES = ("manual", "knock")
# Период «стука» короче срока жизни записи телефона (session_ttl, 300 с): иначе
# запись успевала бы устареть между двумя опросами и канал не включался бы.
KNOCK_SECONDS_MAX = 240
# Сессия XDRIVE, которую телефон объявил и бросил, остаётся в Xray до его
# перезапуска и всё это время опрашивает хранилище (Xray 26.10-26.11). Поэтому
# служба канала, включённого командой, перезапускается сама: не чаще раза в
# REFRESH_HOURS и в тишине - когда счётчик трафика не менялся
# REFRESH_QUIET_SECONDS. Раньше тишиной считались idle_minutes (полчаса) без
# трафика. В аварии, когда телефоны подключены постоянно, такой тишины не
# бывает: служба не перезапускалась, а брошенные сессии копились без предела.
# Три минуты дольше срока, за который телефон без открытых соединений сам
# закрывает свою сессию (на стенде - до двух минут): такому телефону
# перезапуск стоит одной неудачной попытки. Открытое соединение, по которому
# ничего не идёт, счётчик не показывает: у такого телефона связь оборвётся.
REFRESH_HOURS = 6
REFRESH_QUIET_SECONDS = 180
# Если тишины нет и столько часов подряд, служба перезапускается в любом случае.
# Телефон, который в эту минуту работает через канал, сам связь может не
# вернуть. Раз в сутки это дешевле брошенных сессий: каждая читает список
# бакета дважды в секунду, пока служба работает.
REFRESH_LIMIT_HOURS = 24
# Шаг наблюдения ничего не печатает, и перезапуск службы не был виден нигде:
# владелец видел только телефон, потерявший связь. Поэтому о перезапусках
# говорит состояние канала.
REFRESH_REASON = "чтобы брошенные подключения не опрашивали хранилище"
REFRESH_ADVICE = ("Устройство, которое в эту минуту работает через канал, само связь может не вернуть: выключите "
                  "и включите на нём подключение.")
LIST_PAGE = 1000
RESPONSE_LIMIT = 8 * 1024 * 1024
UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
EMPTY_HASH = hashlib.sha256(b"").hexdigest()


class StorageError(Exception):
    """Хранилище не ответило или отказало; text - для владельца, без секретов."""

    def __init__(self, text: str, status: int = 0) -> None:
        super().__init__(text)
        self.status = status


# --- Подпись запросов AWS Signature Version 4 ---
# Правила и контрольные примеры: Amazon S3 Developer Guide, «Signature Calculations
# for the Authorization Header: Transferring Payload in a Single Chunk». Примеры
# из этого раздела повторяет tests/test_bucket_channel.py.


def uri_encode(text: str, keep_slash: bool = False) -> str:
    """Кодирование по правилам подписи: всё, кроме A-Z a-z 0-9 - . _ ~, в виде %XX."""
    encoded = []
    for byte in text.encode("utf-8"):
        char = chr(byte)
        if char in UNRESERVED or (keep_slash and char == "/"):
            encoded.append(char)
        else:
            encoded.append(f"%{byte:02X}")
    return "".join(encoded)


def canonical_query(query: dict) -> str:
    pairs = sorted((uri_encode(str(name)), uri_encode(str(value))) for name, value in query.items())
    return "&".join(f"{name}={value}" for name, value in pairs)


def canonical_request(method: str, path: str, query: dict, headers: dict, payload_hash: str) -> tuple:
    """Канонический запрос и список подписанных заголовков."""
    lowered = {str(name).lower(): str(value).strip() for name, value in headers.items()}
    names = sorted(lowered)
    lines = [method, uri_encode(path, keep_slash=True), canonical_query(query)]
    lines += [f"{name}:{lowered[name]}" for name in names]
    signed = ";".join(names)
    lines += ["", signed, payload_hash]
    return "\n".join(lines), signed


def signing_key(secret: str, date: str, region: str, service: str = "s3") -> bytes:
    key = ("AWS4" + secret).encode("utf-8")
    for part in (date, region, service, "aws4_request"):
        key = hmac.new(key, part.encode("utf-8"), hashlib.sha256).digest()
    return key


def sign(method: str, path: str, query: dict, headers: dict, payload_hash: str, secret: str, region: str,
         stamp: str) -> tuple:
    """Подпись запроса: (подпись, подписанные заголовки, область)."""
    request, signed = canonical_request(method, path, query, headers, payload_hash)
    scope = f"{stamp[:8]}/{region}/s3/aws4_request"
    text = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(request.encode("utf-8")).hexdigest()])
    digest = hmac.new(signing_key(secret, stamp[:8], region), text.encode("utf-8"), hashlib.sha256).hexdigest()
    return digest, signed, scope


def parse_time(text: str | None) -> float | None:
    """Время объекта из списка: 2009-10-12T17:50:30.000Z."""
    try:
        return float(calendar.timegm(time.strptime(str(text)[:19], "%Y-%m-%dT%H:%M:%S")))
    except (ValueError, TypeError):
        return None


class Bucket:
    """Бакет S3: список, запись, удаление. Только стандартная библиотека."""

    def __init__(self, endpoint: str, region: str, bucket: str, key_id: str, secret: str, path_style: bool = True,
                 timeout: float = 10.0, clock=time.time) -> None:
        parts = urllib.parse.urlsplit(endpoint)
        if parts.scheme not in ("https", "http") or not parts.hostname or parts.path not in ("", "/") \
                or parts.query or parts.fragment or parts.username:
            raise StorageError("адрес хранилища должен иметь вид https://имя-сервера без пути и параметров")
        try:
            port = parts.port
        except ValueError:
            raise StorageError("в адресе хранилища неверный порт") from None
        self.secure = parts.scheme == "https"
        self.host = parts.hostname if path_style else f"{bucket}.{parts.hostname}"
        self.port = port or (443 if self.secure else 80)
        self.host_header = self.host if port is None else f"{self.host}:{port}"
        self.base = f"/{bucket}/" if path_style else "/"
        self.region, self.key_id, self.secret = region, key_id, secret
        self.timeout, self.clock = timeout, clock
        self.connection: http.client.HTTPConnection | None = None
        self.requests = 0
        # Время хранилища из заголовка Date последнего ответа: по нему, а не по часам
        # этого сервера, считается возраст объектов.
        self.server_time: float | None = None

    def close(self) -> None:
        if self.connection is not None:
            try:
                self.connection.close()
            except OSError:
                pass
            self.connection = None

    def connect(self) -> http.client.HTTPConnection:
        if self.connection is None:
            if self.secure:
                self.connection = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout,
                                                              context=ssl.create_default_context())
            else:
                self.connection = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        return self.connection

    def headers(self, method: str, path: str, query: dict, body: bytes) -> dict:
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(self.clock()))
        payload_hash = hashlib.sha256(body).hexdigest() if body else EMPTY_HASH
        signed_headers = {"host": self.host_header, "x-amz-content-sha256": payload_hash, "x-amz-date": stamp}
        digest, signed, scope = sign(method, path, query, signed_headers, payload_hash, self.secret, self.region,
                                     stamp)
        return {
            "Host": self.host_header,
            "X-Amz-Content-Sha256": payload_hash,
            "X-Amz-Date": stamp,
            "Authorization": f"AWS4-HMAC-SHA256 Credential={self.key_id}/{scope}, SignedHeaders={signed}, "
                             f"Signature={digest}",
            "Content-Length": str(len(body)),
        }

    def request(self, method: str, key: str = "", query: dict | None = None, body: bytes = b"") -> tuple:
        """Один запрос; при обрыве соединения и ответе 5xx или 429 - ещё одна попытка."""
        query = dict(query or {})
        path = self.base + key
        target = uri_encode(path, keep_slash=True) + (("?" + canonical_query(query)) if query else "")
        failure = "нет ответа"
        for attempt in range(2):
            if attempt:
                time.sleep(0.5)
            try:
                connection = self.connect()
                connection.request(method, target, body=body or None, headers=self.headers(method, path, query, body))
                response = connection.getresponse()
                data = response.read(RESPONSE_LIMIT + 1)
                self.requests += 1
            except (OSError, ValueError, http.client.HTTPException) as error:
                # ValueError: имя сервера, которое не разбирается (пустая или слишком длинная
                # метка), - это тоже «связи нет», а не сбой программы.
                self.close()
                failure = f"нет связи с хранилищем ({type(error).__name__})"
                continue
            if len(data) > RESPONSE_LIMIT:
                self.close()
                raise StorageError("ответ хранилища слишком велик")
            stamp = response.getheader("Date")
            if stamp:
                try:
                    self.server_time = email.utils.parsedate_to_datetime(stamp).timestamp()
                except (TypeError, ValueError):
                    pass
            if response.status in (429, 500, 502, 503, 504):
                failure = f"хранилище ответило {response.status}"
                continue
            return response.status, data
        raise StorageError(failure)

    @staticmethod
    def refusal(status: int, data: bytes) -> StorageError:
        code = ""
        try:
            for element in ElementTree.fromstring(data).iter():
                if element.tag.rsplit("}", 1)[-1] == "Code" and element.text:
                    code = element.text.strip()[:60]
                    break
        except ElementTree.ParseError:
            pass
        hints = {
            "SignatureDoesNotMatch": "подпись не принята: проверьте секретный ключ и регион",
            "InvalidAccessKeyId": "хранилище не знает такого идентификатора ключа",
            "AccessDenied": "ключу не хватает прав на этот бакет",
            "NoSuchBucket": "такого бакета в хранилище нет",
            "AuthorizationHeaderMalformed": "хранилище ждёт другой регион",
            "RequestTimeTooSkewed": "часы сервера расходятся с часами хранилища",
        }
        text = f"хранилище ответило {status}" + (f" {code}" if code else "")
        return StorageError(text + (f": {hints[code]}" if code in hints else ""), status)

    def list(self, prefix: str, limit: int = 0, delimiter: str = "") -> list:
        """Объекты с этим началом имени: [(имя, время записи или None, размер)]. limit 0 - все."""
        found: list = []
        token = ""
        while True:
            page = min(LIST_PAGE, limit - len(found)) if limit else LIST_PAGE
            query = {"list-type": "2", "prefix": prefix, "max-keys": str(page)}
            if delimiter:
                query["delimiter"] = delimiter
            if token:
                query["continuation-token"] = token
            status, data = self.request("GET", "", query)
            if status != 200:
                raise self.refusal(status, data)
            try:
                root = ElementTree.fromstring(data)
            except ElementTree.ParseError:
                raise StorageError("хранилище ответило не списком объектов") from None
            truncated, following = False, ""
            for element in root:
                tag = element.tag.rsplit("}", 1)[-1]
                if tag == "Contents":
                    fields = {child.tag.rsplit("}", 1)[-1]: (child.text or "") for child in element}
                    if fields.get("Key"):
                        size = fields.get("Size", "")
                        found.append((fields["Key"], parse_time(fields.get("LastModified")),
                                      int(size) if size.isdigit() else 0))
                elif tag == "IsTruncated":
                    truncated = (element.text or "").strip().lower() == "true"
                elif tag == "NextContinuationToken":
                    following = (element.text or "").strip()
            if (limit and len(found) >= limit) or not truncated or not following or following == token:
                return found[:limit] if limit else found
            token = following

    def put(self, key: str, body: bytes) -> None:
        status, data = self.request("PUT", key, body=body)
        if status not in (200, 201, 204):
            raise self.refusal(status, data)

    def delete(self, key: str) -> None:
        status, data = self.request("DELETE", key)
        if status not in (200, 202, 204, 404):
            raise self.refusal(status, data)

    def now(self) -> float:
        return self.server_time if self.server_time is not None else self.clock()


def probe(bucket: Bucket, folder: str) -> int:
    """Проверка бакета и ключей тремя запросами: запись, список, удаление. Число объектов папки в списке."""
    name = f"{folder}/.check-{secrets.token_hex(8)}"
    bucket.put(name, b"")
    try:
        listed = bucket.list(folder + "/", limit=LIST_PAGE)
    finally:
        bucket.delete(name)
    if name not in [item[0] for item in listed] and len(listed) < LIST_PAGE:
        raise StorageError("хранилище приняло запись, но не показало объект в списке папки")
    return len([item for item in listed if item[0] != name])


# --- Настройки и состояние ---


def channel_settings(document: object) -> dict | None:
    """Раздел bucket из client-settings.json; None - канал не подключён."""
    raw = document.get("bucket") if isinstance(document, dict) else None
    if not isinstance(raw, dict) or not raw.get("enabled"):
        return None
    for name in ("endpoint", "region", "bucket", "folder", "key_id", "secret"):
        if not isinstance(raw.get(name), str) or not raw[name]:
            raise StorageError(f"в настройках канала через бакет нет поля {name}: выполните на ENTRY "
                               "kalimera-deploy --resume")
    wake = raw.get("wake", "manual")

    def number(name: str, default: int, low: int, high: int) -> int:
        value = raw.get(name, default)
        return min(high, max(low, value)) if isinstance(value, int) and not isinstance(value, bool) else default

    return {
        "endpoint": raw["endpoint"], "region": raw["region"], "bucket": raw["bucket"],
        "folder": raw["folder"].strip("/"), "key_id": raw["key_id"], "secret": raw["secret"],
        "path_style": raw.get("path_style", True) is not False,
        "wake": wake if wake in WAKE_MODES else "manual",
        "knock_seconds": number("knock_seconds", 60, 20, KNOCK_SECONDS_MAX),
        "idle_minutes": number("idle_minutes", 30, 5, 1440),
        "session_ttl": number("session_ttl", 300, 60, 3600),
        "metrics_port": number("metrics_port", 8446, 1, 65535),
        "inbound_tag": str(raw.get("inbound_tag") or "bucket-in"),
        "service": str(raw.get("service") or "kalimera-bucket.service"),
        "timer": str(raw.get("timer") or "kalimera-bucket-watch.timer"),
        "state_path": str(raw.get("state_path") or "/var/lib/kalimera-bucket/state.json"),
    }


def load_settings(path: Path) -> dict | None:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise StorageError(f"настройки FRONT не читаются ({type(error).__name__}): {path}") from None
    return channel_settings(document)


def clock_text(stamp: float | None) -> str:
    return time.strftime("%d.%m %H:%M UTC", time.gmtime(stamp)) if stamp else "-"


class Channel:
    """Канал этого FRONT: состояние, службы systemd и папка бакета."""

    def __init__(self, settings: dict, run=subprocess.run, clock=time.time, storage=None, traffic=None,
                 settle: float = 2.0) -> None:
        self.settings = settings
        # Сколько ждать после запуска службы, прежде чем считать её запущенной.
        self.settle = settle
        self.run = run
        self.clock = clock
        self.make_storage = storage or self.default_storage
        self.read_traffic = traffic or self.default_traffic
        self.state_path = Path(settings["state_path"])
        self.lines: list = []

    def say(self, status: str, text: str) -> None:
        self.lines.append([status, text])

    # Хранилище и трафик

    def default_storage(self) -> Bucket:
        item = self.settings
        return Bucket(item["endpoint"], item["region"], item["bucket"], item["key_id"], item["secret"],
                      item["path_style"])

    def default_traffic(self) -> int | None:
        """Сколько байт прошло через вход канала с запуска службы; None - служба не отвечает.

        Счётчики Xray отдаёт сам на local-адресе (раздел metrics конфигурации):
        ни журнала, ни запросов к хранилищу для этого не нужно.
        """
        connection = http.client.HTTPConnection("127.0.0.1", self.settings["metrics_port"], timeout=3)
        try:
            connection.request("GET", "/debug/vars")
            response = connection.getresponse()
            document = json.loads(response.read(RESPONSE_LIMIT))
        except (OSError, ValueError, http.client.HTTPException):
            return None
        finally:
            connection.close()
        try:
            counters = document["stats"]["inbound"][self.settings["inbound_tag"]]
            return int(counters.get("uplink", 0)) + int(counters.get("downlink", 0))
        except (KeyError, TypeError, ValueError, AttributeError):
            return None

    # Состояние

    def state(self) -> dict:
        try:
            value = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            value = None
        if not isinstance(value, dict) or value.get("state") not in ("cold", "active"):
            return {"schema": 1, "state": "cold"}
        return value

    def save(self, state: dict) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.state_path.with_name(self.state_path.name + ".new")
        temporary.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, self.state_path)

    # Службы

    def unit(self, *arguments: str) -> int:
        return self.run([SYSTEMCTL, *arguments], check=False, stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL).returncode

    def running(self) -> bool:
        return self.unit("is-active", "--quiet", self.settings["service"]) == 0

    def timer_wanted(self, state: dict) -> bool:
        """Таймер наблюдения нужен включённому каналу (срок, простой) и режиму «стук»."""
        return self.settings["wake"] == "knock" or state["state"] == "active"

    def reconcile(self, state: dict) -> bool:
        """Службы по состоянию: Xray канала - только пока канал включён, таймер - пока он нужен."""
        service, timer = self.settings["service"], self.settings["timer"]
        if state["state"] == "active":
            started = self.unit("enable", "--now", service) == 0
        else:
            self.unit("disable", "--now", service)
            started = True
        if self.timer_wanted(state):
            self.unit("enable", "--now", timer)
        else:
            self.unit("disable", "--now", timer)
        return started

    # Папка бакета

    def clean(self, keep_seconds: int, budget: float) -> tuple:
        """Удалить объекты папки старше keep_seconds: (удалено, оставлено свежих, не успели)."""
        storage = self.make_storage()
        deadline = time.monotonic() + budget
        removed = kept = 0
        try:
            entries = storage.list(self.settings["folder"] + "/")
            now = storage.now()
            for index, (name, modified, _size) in enumerate(entries):
                if keep_seconds and (modified is None or now - modified < keep_seconds):
                    kept += 1
                    continue
                if time.monotonic() > deadline:
                    return removed, kept, len(entries) - index
                storage.delete(name)
                removed += 1
        finally:
            storage.close()
        return removed, kept, 0

    def tidy(self, keep_seconds: int, budget: float, what: str) -> None:
        try:
            removed, _kept, left = self.clean(keep_seconds, budget)
        except StorageError as error:
            self.say("WARN", f"{what}: папка бакета не очищена - {error}.")
            return
        if left:
            self.say("WARN", f"{what}: из папки бакета удалено объектов - {removed}, ещё {left} удалить не "
                             "успели: их уберёт vless-user bucket off, либо очистите папку в консоли хранилища.")
        elif removed:
            self.say("INFO", f"{what}: из папки бакета удалено объектов - {removed}.")

    # Действия

    def on(self, hours: int = 0, by: str = "command") -> bool:
        state = self.state()
        now = self.clock()
        until = now + hours * 3600 if hours else None
        if state["state"] == "active":
            if by == "knock":
                return True
            state.update({"by": "command", "until": until})
            self.save(state)
            started = self.reconcile(state) and self.running()
            if started:
                self.say("OK", "Канал через бакет уже включён"
                         + (f"; выключится сам {clock_text(until)}." if until else "; работает, пока его не выключат."))
                begun = float(state.get("started") or state.get("since") or now)
                if now - begun >= REFRESH_LIMIT_HOURS * 3600:
                    # Канал разбудил «стук»: такая служба не перезапускается и могла работать
                    # дольше предела. Теперь он включён командой, и ближайший шаг наблюдения
                    # службу перезапустит - сразу после ответа «уже включён».
                    self.say("WARN", f"Служба канала запущена {clock_text(begun)}, больше {REFRESH_LIMIT_HOURS} ч "
                                     "назад: на ближайшем шаге наблюдения (раз в "
                                     f"{self.settings['knock_seconds']} с) она перезапустится, {REFRESH_REASON}. "
                                     + REFRESH_ADVICE)
            else:
                self.say("FAIL", "Канал через бакет включён, но служба Xray не запущена: journalctl -u "
                                 + self.settings["service"])
            return started
        # Объекты прежних подключений заставляют Xray опрашивать хранилище втрое
        # чаще и держат место. Объекты моложе срока жизни записи остаются: их
        # оставил телефон, который подключается, - в том числе тот, чей «стук»
        # включает канал; более старую запись Xray сам уже не примет.
        self.tidy(self.settings["session_ttl"], 20.0, "Перед включением")
        state = {"schema": 1, "state": "active", "by": by, "since": now, "until": until, "activity": now,
                 "traffic": None, "started": now}
        self.save(state)
        started = self.reconcile(state)
        for _attempt in range(10):
            if started and self.running():
                break
            time.sleep(0.5)
        else:
            started = False
        if started and self.settle:
            # Служба считается запущенной сразу после запуска процесса. Xray, которому
            # не достался порт или конфигурация, завершается через доли секунды.
            time.sleep(self.settle)
            started = self.running()
        if not started:
            self.say("FAIL", "Служба Xray канала через бакет не запустилась: journalctl -u "
                             f"{self.settings['service']}. Канал остаётся включённым, таймер повторит запуск.")
            return False
        if by == "knock":
            return True
        self.say("OK", "Канал через бакет включён: FRONT опрашивает хранилище и принимает подключения профиля "
                       "-BUCKET" + (f"; выключится сам {clock_text(until)}" if until else "") + ".")
        if not until:
            self.say("INFO", "Канал работает, пока его не выключат: vless-user bucket off. Пока он включён, "
                             "FRONT постоянно обращается к хранилищу.")
        return True

    def off(self, reason: str = "") -> bool:
        state = self.state()
        was_active = state["state"] == "active" or self.running()
        state = {"schema": 1, "state": "cold", "slept": self.clock(), "reason": reason}
        self.save(state)
        self.reconcile(state)
        stopped = not self.running()
        # Незавершённые передачи и записи телефонов, которые пробовали подключиться к
        # выключенному каналу, остаются в бакете объектами: их никто уже не прочтёт.
        # Папка очищается и у канала, который уже был выключен: это явная команда
        # владельца (либо отключение канала установщиком), сама она не выполняется.
        self.tidy(0, 60.0, "После выключения")
        if not stopped:
            self.say("FAIL", f"Служба {self.settings['service']} не остановилась: systemctl status "
                             f"{self.settings['service']}")
            return False
        knock = self.settings["wake"] == "knock"
        self.say("OK", ("Канал через бакет выключен" if was_active else "Канал через бакет уже выключен")
                 + (": служба остановлена, FRONT раз в "
                    f"{self.settings['knock_seconds']} с читает список папки и ждёт подключения телефона."
                    if knock else ": служба остановлена, FRONT к хранилищу не обращается."))
        return True

    def watch(self) -> bool:
        state = self.state()
        now = self.clock()
        if state["state"] == "active":
            if state.get("until") and now >= state["until"]:
                return self.off("срок включения вышел")
            running = self.running()
            if not running:
                self.reconcile(state)
                running = self.running()
            # Счётчики трафика Xray отдаёт сам на 127.0.0.1: хранилище не опрашивается.
            total = self.read_traffic() if running else None
            moved = total is not None and total != state.get("traffic")
            if moved:
                if isinstance(state.get("traffic"), int) and total < state["traffic"]:
                    # Счётчик стал меньше: службу перезапустили без этой программы (смена
                    # окна, изменение пользователей, deploy, предел памяти). Брошенных
                    # сессий в ней нет, и ещё один перезапуск только оборвал бы связь.
                    state["started"] = now
                state.update({"traffic": total, "activity": now})
            idle = now - float(state.get("activity") or state.get("since") or now)
            if running and state.get("by") != "knock":
                # Включён командой: сам не выключается, но служба перезапускается, чтобы
                # брошенные сессии не опрашивали хранилище без конца. Тишину показывает
                # только счётчик; предел действует и тогда, когда служба его не отдаёт.
                age = now - float(state.get("started") or state.get("since") or now)
                quiet = total is not None and idle >= REFRESH_QUIET_SECONDS
                if (quiet and age >= REFRESH_HOURS * 3600) or age >= REFRESH_LIMIT_HOURS * 3600:
                    self.unit("restart", self.settings["service"])
                    state.update({"started": now, "traffic": None, "activity": now})
                    self.save(state)
                    return running
            if moved:
                self.save(state)
                return True
            if idle < self.settings["idle_minutes"] * 60:
                return running
            if state.get("by") == "knock":
                # Включён «стуком»: выключается сам, телефон включит его снова. Так же и
                # когда служба не держится или не отдаёт счётчики: у «стука» нет срока,
                # и иначе она перезапускалась бы без конца.
                return self.off(f"нет трафика {self.settings['idle_minutes']} мин")
            return running
        if self.settings["wake"] != "knock":
            # Таймер в холодном резерве без «стука» не нужен: убрать, если остался.
            self.reconcile(state)
            return True
        storage = self.make_storage()
        try:
            try:
                entries = storage.list(self.settings["folder"] + "/sessions/", limit=50)
            except StorageError as error:
                # Хранилище не ответило: это не «стук» и не сбой службы. Шаг повторится
                # через knock_seconds, а состояние канала назовёт причину.
                if state.get("knock_error") != str(error):
                    state["knock_error"] = str(error)
                    self.save(state)
                return True
            now_there = storage.now()
            fresh = [item for item in entries
                     if item[1] is None or now_there - item[1] <= self.settings["session_ttl"]]
            for item in entries:
                if item not in fresh:
                    # Просроченную запись Xray всё равно отбросит; без уборки она
                    # попадала бы в каждый следующий список. Сбой уборки «стуку» не
                    # мешает: запись удалит один из следующих шагов.
                    try:
                        storage.delete(item[0])
                    except StorageError:
                        break
        finally:
            storage.close()
        if state.get("knock_error"):
            state.pop("knock_error")
            self.save(state)
        return self.on(by="knock") if fresh else True

    def status(self) -> dict:
        state = self.state()
        running = self.running()
        return {
            "enabled": True,
            "state": state["state"],
            "running": running,
            # Служба запущена, а состояние холодное (или наоборот) - этого быть не должно.
            "consistent": running == (state["state"] == "active"),
            "wake": self.settings["wake"],
            "knock_seconds": self.settings["knock_seconds"],
            "idle_minutes": self.settings["idle_minutes"],
            "by": state.get("by"),
            "since": state.get("since"),
            "until": state.get("until"),
            # Запуск службы, от которого считается срок до её перезапуска.
            "started": state.get("started"),
            "activity": state.get("activity"),
            "slept": state.get("slept"),
            "reason": state.get("reason"),
            # Режим «стук»: почему последний опрос хранилища не удался (None - удался).
            "knock_error": state.get("knock_error"),
            "storage": urllib.parse.urlsplit(self.settings["endpoint"]).hostname,
            "bucket": self.settings["bucket"],
        }

    def check(self) -> bool:
        storage = self.make_storage()
        try:
            count = probe(storage, self.settings["folder"])
        except StorageError as error:
            self.say("FAIL", f"Бакет не прошёл проверку: {error}.")
            return False
        finally:
            storage.close()
        self.say("OK", "Хранилище отвечает, ключ пишет, читает список и удаляет; в папке канала объектов: "
                       f"{count}.")
        return True


def status_lines(document: dict) -> list:
    if not document.get("enabled"):
        return [["OFF", "Канал через бакет не подключён: kalimera-deploy --resume --enable-bucket-channel на ENTRY."]]
    lines = []
    place = f"{document['storage']}, бакет {document['bucket']}"
    if document["state"] == "active":
        how = "«стуком» телефона" if document.get("by") == "knock" else "командой"
        text = f"Канал через бакет включён {how} с {clock_text(document.get('since'))} ({place})"
        if document.get("until"):
            text += f"; выключится сам {clock_text(document['until'])}"
        elif document.get("by") == "knock":
            text += f"; выключится сам после {document['idle_minutes']} мин без трафика"
        else:
            text += "; работает, пока его не выключат"
        lines.append(["OK" if document["running"] else "FAIL", text + "."])
        if not document["running"]:
            lines.append(["FAIL", "Служба Xray канала не запущена: vless-user bucket on."])
        elif document.get("by") != "knock" and (document.get("started") or document.get("since")):
            begun = float(document.get("started") or document["since"])
            first, limit = begun + REFRESH_HOURS * 3600, begun + REFRESH_LIMIT_HOURS * 3600
            until = document.get("until")
            # Канал, который выключится сам раньше, до перезапуска не доживёт.
            if not until or until > first:
                forced = f", без паузы - {clock_text(limit)}" if not until or until > limit else ""
                lines.append(["INFO", f"Служба канала перезапускается сама, {REFRESH_REASON}: прошлый запуск - "
                                      f"{clock_text(begun)}, следующий - после {clock_text(first)} в первую паузу в "
                                      f"{REFRESH_QUIET_SECONDS // 60} мин без трафика{forced}. {REFRESH_ADVICE}"])
        if document["wake"] == "knock" and document.get("by") != "knock":
            # «Стука» FRONT ждёт только в холодном резерве. У канала, включённого
            # командой, состояние то же, что и без этого режима: без строки не видно
            # ни того, что режим настроен, ни того, что нужно сделать.
            if document.get("until"):
                lines.append(["INFO", "Режим «стук» настроен: когда канал выключится, FRONT будет включать его сам "
                                      "по подключению телефона."])
            else:
                lines.append(["INFO", "Режим «стук» настроен, но канал включён командой и сам не выключится. Чтобы "
                                      "FRONT включал его по подключению телефона: vless-user bucket off."])
    else:
        text = f"Канал через бакет в холодном резерве ({place}): служба остановлена"
        if document["wake"] == "knock":
            text += (f", FRONT раз в {document['knock_seconds']} с читает список папки и включит канал, когда "
                     "подключится телефон")
        else:
            text += ", FRONT к хранилищу не обращается. Включить: vless-user bucket on"
        lines.append(["OFF" if document["consistent"] else "FAIL", text + "."])
        if document.get("knock_error"):
            lines.append(["WARN", f"Последний опрос хранилища не удался: {document['knock_error']}. Пока это так, "
                                  "телефон канал не включит. Проверка бакета и ключа: vless-user bucket check."])
        if not document["consistent"]:
            lines.append(["FAIL", "Служба Xray канала запущена, хотя канал выключен: vless-user bucket off."])
    return lines


def main(arguments: list | None = None) -> int:
    parser = argparse.ArgumentParser(prog="kalimera-bucket")
    parser.add_argument("--settings", default=str(SETTINGS_FILE), help=argparse.SUPPRESS)
    parser.add_argument("--json", action="store_true", help=argparse.SUPPRESS)
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("status", help="состояние канала; к хранилищу не обращается")
    switch = commands.add_parser("on", help="включить канал")
    switch.add_argument("--hours", type=int, default=0, metavar="ЧАСЫ",
                        help="выключить самому через столько часов (без ключа - работает, пока не выключат)")
    commands.add_parser("off", help="выключить канал и очистить папку бакета")
    commands.add_parser("check", help="проверить бакет и ключи: запись, список, удаление")
    commands.add_parser("watch", help=argparse.SUPPRESS)
    commands.add_parser("apply", help=argparse.SUPPRESS)
    args = parser.parse_args(arguments)
    command = args.command or "status"

    def finish(ok: bool, lines: list, document: dict | None = None) -> int:
        if args.json:
            print(json.dumps({"ok": ok, "lines": lines, "status": document}, ensure_ascii=False))
        else:
            for _status, text in lines:
                print(text)
        return 0 if ok else 1

    if os.geteuid() != 0:
        return finish(False, [["FAIL", "Команда должна запускаться через управление KalimeraWG"]])
    if command == "on" and not 0 <= args.hours <= 720:
        return finish(False, [["FAIL", "kalimera-bucket on --hours ЧАСЫ: от 1 до 720"]])
    try:
        settings = load_settings(Path(args.settings))
    except StorageError as error:
        return finish(False, [["FAIL", str(error)]])
    if settings is None:
        document = {"enabled": False}
        return finish(command in ("status", "watch", "apply"), status_lines(document), document)
    channel = Channel(settings)
    if command == "status":
        document = channel.status()
        return finish(document["consistent"], status_lines(document), document)
    with LOCK_FILE.open("w", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            if command == "on":
                ok = channel.on(args.hours)
            elif command == "off":
                ok = channel.off("команда")
            elif command == "check":
                ok = channel.check()
            elif command == "watch":
                ok = channel.watch()
            else:
                ok = channel.reconcile(channel.state())
        except StorageError as error:
            channel.say("FAIL", f"Хранилище: {error}.")
            ok = False
        return finish(ok, channel.lines, channel.status())


if __name__ == "__main__":
    raise SystemExit(main())
