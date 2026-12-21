"""Имитация хранилища S3 для тестов канала через бакет (tests/test_bucket_channel.py).

Понимает то, что шлют kalimera-bucket и транспорт XDRIVE настоящего Xray: запись,
чтение и удаление объекта и ListObjectsV2 со страницами. Каждый запрос должен
быть подписан AWS Signature V4 известным ключом: подпись пересчитывается
функцией sign программы kalimera-bucket, поэтому стенд сверяет её и с подписями
самого Xray. Запросы считаются по ключу доступа и виду - так тесты видят, что
холодный резерв не шлёт в хранилище ничего.
"""

from __future__ import annotations

import hashlib
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from xml.sax.saxutils import escape


class Stand:
    def __init__(self, sign, bucket: str = "lab", keys: dict | None = None, page: int = 1000) -> None:
        self.sign = sign
        self.bucket = bucket
        self.keys = dict(keys or {})
        self.page = page
        self.objects: dict = {}
        self.requests: list = []
        self.refused: list = []
        self.failures: dict = {}
        self.lock = threading.Lock()
        stand = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_arguments) -> None:
                return

            def answer(self, status: int, body: bytes = b"", kind: str = "application/xml") -> None:
                self.send_response(status)
                if status != 204:
                    self.send_header("Content-Type", kind)
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body and status != 204 and self.command != "HEAD":
                    self.wfile.write(body)

            def error(self, status: int, code: str) -> None:
                self.answer(status, f"<Error><Code>{code}</Code></Error>".encode())

            def handle_request(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                parts = urllib.parse.urlsplit(self.path)
                path = urllib.parse.unquote(parts.path)
                query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
                actor, problem = stand.verify(self.command, path, query, self.headers, body)
                if problem:
                    stand.refused.append((self.command, self.path, problem))
                    self.error(403, problem)
                    return
                prefix = f"/{stand.bucket}/"
                if not path.startswith(prefix):
                    self.error(404, "NoSuchBucket")
                    return
                key = path[len(prefix):]
                listing = self.command == "GET" and key == "" and "list-type" in query
                kind = "LIST" if listing else self.command
                with stand.lock:
                    stand.requests.append((actor, kind, key or query.get("prefix", "")))
                    planned = stand.failures.get(kind) or []
                    failure = planned.pop(0) if planned else None
                if failure:
                    self.error(failure[0], failure[1])
                    return
                if listing:
                    self.answer(200, stand.listing(query))
                elif self.command == "PUT":
                    with stand.lock:
                        stand.objects[key] = (body, time.time())
                    self.send_response(200)
                    self.send_header("ETag", '"0"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif self.command == "DELETE":
                    with stand.lock:
                        stand.objects.pop(key, None)
                    self.answer(204)
                else:
                    with stand.lock:
                        stored = stand.objects.get(key)
                    if stored is None:
                        self.error(404, "NoSuchKey")
                    else:
                        self.answer(200, stored[0], "application/octet-stream")

            do_GET = do_PUT = do_DELETE = do_HEAD = handle_request

        class Server(ThreadingHTTPServer):
            daemon_threads = True
            request_queue_size = 256

            def handle_error(self, _request, _address) -> None:
                # Клиент оборвал соединение (Xray остановлен посреди запроса): не ошибка стенда.
                return

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.endpoint = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    # Подпись

    def verify(self, method: str, path: str, query: dict, headers, body: bytes) -> tuple:
        """Ключ доступа запроса и причина отказа (пустая - подпись верна)."""
        text = headers.get("Authorization", "")
        if not text.startswith("AWS4-HMAC-SHA256 "):
            return "anonymous", "AccessDenied"
        fields = {}
        for part in text[len("AWS4-HMAC-SHA256 "):].split(","):
            name, _, value = part.strip().partition("=")
            fields[name] = value
        try:
            key_id, date, region, service, _tail = fields["Credential"].split("/")
            names = fields["SignedHeaders"].split(";")
            given = fields["Signature"]
        except (KeyError, ValueError):
            return "anonymous", "AuthorizationHeaderMalformed"
        if key_id not in self.keys:
            return key_id, "InvalidAccessKeyId"
        payload = headers.get("x-amz-content-sha256", "")
        if payload != hashlib.sha256(body).hexdigest():
            return key_id, "XAmzContentSHA256Mismatch"
        signed = {name: headers.get(name, "") for name in names}
        stamp = headers.get("x-amz-date", "")
        if service != "s3" or not stamp.startswith(date):
            return key_id, "AuthorizationHeaderMalformed"
        expected, _signed, _scope = self.sign(method, path, query, signed, payload, self.keys[key_id], region, stamp)
        return key_id, ("" if expected == given else "SignatureDoesNotMatch")

    # Содержимое

    def listing(self, query: dict) -> bytes:
        prefix = query.get("prefix", "")
        delimiter = query.get("delimiter", "")
        limit = min(self.page, int(query.get("max-keys", "1000")))
        after = query.get("continuation-token", "")
        with self.lock:
            names = sorted(name for name in self.objects if name.startswith(prefix) and name > after)
            stored = {name: self.objects[name] for name in names}
        entries, folders = [], set()
        for name in names:
            rest = name[len(prefix):]
            if delimiter and delimiter in rest:
                folder = prefix + rest.split(delimiter, 1)[0] + delimiter
                if folder not in folders:
                    folders.add(folder)
                    entries.append(("folder", folder, name))
            else:
                entries.append(("object", name, name))
        page, more = entries[:limit], len(entries) > limit
        xml = ['<?xml version="1.0" encoding="UTF-8"?>',
               '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">',
               f"<Name>{self.bucket}</Name><Prefix>{escape(prefix)}</Prefix>",
               f"<KeyCount>{len(page)}</KeyCount><MaxKeys>{limit}</MaxKeys>",
               f"<IsTruncated>{'true' if more else 'false'}</IsTruncated>"]
        if more:
            xml.append(f"<NextContinuationToken>{escape(page[-1][2])}</NextContinuationToken>")
        for kind, name, _last in page:
            if kind == "object":
                body, written = stored[name]
                stamp = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(written))
                xml.append(f"<Contents><Key>{escape(name)}</Key><LastModified>{stamp}</LastModified>"
                           f"<ETag>&quot;0&quot;</ETag><Size>{len(body)}</Size></Contents>")
            else:
                xml.append(f"<CommonPrefixes><Prefix>{escape(name)}</Prefix></CommonPrefixes>")
        xml.append("</ListBucketResult>")
        return "".join(xml).encode()

    def put(self, name: str, body: bytes = b"", age: float = 0.0) -> None:
        """Положить объект мимо запросов: age - сколько секунд назад он записан."""
        with self.lock:
            self.objects[name] = (body, time.time() - age)

    def names(self) -> list:
        with self.lock:
            return sorted(self.objects)

    def count(self, actor: str | None = None, kind: str | None = None) -> int:
        with self.lock:
            return len([item for item in self.requests
                        if (actor is None or item[0] == actor) and (kind is None or item[1] == kind)])

    def forget_requests(self) -> None:
        with self.lock:
            self.requests.clear()
