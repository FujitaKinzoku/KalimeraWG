#!/usr/bin/env python3
"""Регистрация EXIT устройством организации Cloudflare Zero Trust для WireGuard.

Регистрацию делает роль exit_warp при deploy: программа запускается
одноразовой службой systemd от одноразового пользователя, без прав root.
Сервисный токен организации (Client ID и Client Secret) приходит на стандартный
ввод вместе с именем организации и нигде не сохраняется.

Порядок (документированного API регистрации у Cloudflare нет; так делает
официальный клиент, разбор - проект wgcf-mesh, проверено им в октябре 2026):

1. GET https://<организация>.cloudflareaccess.com/warp с заголовками
   CF-Access-Client-Id и CF-Access-Client-Secret. Ответ 302 с адресом
   com.cloudflare.warp://<организация>.cloudflareaccess.com/auth?token=<JWT>;
   403 - токен отклонён (или нет правила Service Auth в Device enrollment).
   Перенаправление не выполняется: нужен сам адрес.
2. POST https://api.devices.cloudflare.com/v0/reg с заголовком
   Cf-Access-Jwt-Assertion и телом {"type": "linux", "key": <открытый ключ>, ...}.
   Ключ WireGuard создаётся здесь же; на сервер уходит только открытый.

В каталог --output пишутся два файла с правами 0600: профиль WireGuard
zerotrust.conf (в том же виде, что профиль wgcf) и zerotrust.json с
идентификатором устройства и его токеном API.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import http.client
import ipaddress
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

TEAM_PATTERN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
CLIENT_ID_PATTERN = re.compile(r"[0-9a-f]{32}\.access")
JWT_PATTERN = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
KEY_PATTERN = re.compile(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=")
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,512}")
ACCOUNT_PATTERN = re.compile(r"[0-9a-f]{32}")
ACCESS_BASE = "https://{team}.cloudflareaccess.com"
API_BASE = "https://api.devices.cloudflare.com"
ANSWER_LIMIT = 1_000_000
USER_AGENT = "kalimera-warp-zero-trust/1"
REDIRECTS = (301, 302, 303, 307, 308)


class Refused(Exception):
    """Отказ с понятной владельцу причиной и кодом выхода."""

    def __init__(self, message: str, code: int) -> None:
        super().__init__(message)
        self.code = code


def plain(value: object, limit: int = 100) -> str:
    """Короткая строка без управляющих символов: для имени, модели и версии ОС."""
    text = str(value or "").strip()
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        return ""
    return text[:limit]


def read_request(stream) -> dict:
    """Организация, сервисный токен и описание устройства со стандартного ввода."""
    try:
        document = json.loads(stream.read(65536) or "{}")
    except ValueError as error:
        raise Refused(f"на вход пришёл не JSON: {error}", 2) from None
    if not isinstance(document, dict):
        raise Refused("на вход пришёл не объект JSON", 2)
    team = str(document.get("team") or "").strip()
    client_id = str(document.get("client_id") or "").strip()
    secret = str(document.get("client_secret") or "").strip()
    # Скопированные из панели строки иногда приходят с именем заголовка.
    client_id = re.sub(r"(?i)^cf-access-client-id:\s*", "", client_id)
    secret = re.sub(r"(?i)^cf-access-client-secret:\s*", "", secret)
    if not TEAM_PATTERN.fullmatch(team):
        raise Refused("имя организации Zero Trust задано неверно: латинские буквы, цифры и дефис", 2)
    if not CLIENT_ID_PATTERN.fullmatch(client_id):
        raise Refused("Client ID сервисного токена задан неверно: 32 шестнадцатеричных знака и .access", 2)
    if not secret or len(secret) > 512 or not plain(secret, 512):
        raise Refused("Client Secret сервисного токена пуст или содержит недопустимые знаки", 2)
    return {
        "team": team,
        "client_id": client_id,
        "client_secret": secret,
        "name": plain(document.get("name")),
        "model": plain(document.get("model")),
        "os_version": plain(document.get("os_version")),
    }


def https(url: str, method: str, headers: dict, body: bytes | None, timeout: float) -> tuple[int, dict, bytes]:
    """Один запрос HTTPS без перенаправлений, сертификат проверяется: статус, заголовки, тело."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise Refused(f"адрес {url} не HTTPS", 2)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    connection = http.client.HTTPSConnection(
        parts.hostname, parts.port or 443, timeout=timeout, context=ssl.create_default_context(),
    )
    try:
        connection.request(method, path, body=body, headers={"User-Agent": USER_AGENT, **headers})
        answer = connection.getresponse()
        data = answer.read(ANSWER_LIMIT)
        return answer.status, {key.lower(): value for key, value in answer.getheaders()}, data
    except (OSError, http.client.HTTPException, ssl.SSLError) as error:
        raise Refused(f"{parts.hostname} не отвечает: {type(error).__name__}: {error}", 6) from None
    finally:
        connection.close()


def access_token(request: dict, access_base: str, timeout: float) -> str:
    """Шаг 1: сервисный токен организации обменивается на короткий JWT."""
    team = request["team"]
    url = access_base.format(team=team).rstrip("/") + "/warp"
    status, headers, body = https(url, "GET", {
        "CF-Access-Client-Id": request["client_id"],
        "CF-Access-Client-Secret": request["client_secret"],
    }, None, timeout)
    if status == 403:
        raise Refused(
            "Cloudflare Access отклонил сервисный токен (HTTP 403): проверьте Client ID и Client Secret и что в "
            "Device enrollment permissions есть правило с действием Service Auth для этого токена",
            3,
        )
    # Токен - в адресе перенаправления в приложение (com.cloudflare.warp://...
    # ?token=...). Если Access ответит страницей со ссылкой на тот же адрес, он
    # берётся из неё.
    if status in REDIRECTS:
        link = headers.get("location", "")
    elif status == 200:
        found = re.search(rb"com\.cloudflare\.warp://[^\s\"'<>]+", body)
        link = found.group(0).decode("ascii", "replace").replace("&amp;", "&") if found else ""
        if not link:
            raise Refused(f"неожиданный ответ {team}.cloudflareaccess.com: HTTP 200 без ссылки регистрации", 4)
    else:
        raise Refused(f"неожиданный ответ {team}.cloudflareaccess.com: HTTP {status} вместо перенаправления", 4)
    query = urllib.parse.urlsplit(link).query
    token = (urllib.parse.parse_qs(query).get("token") or [""])[0]
    if not JWT_PATTERN.fullmatch(token):
        raise Refused("Cloudflare Access не выдал токен регистрации устройства", 4)
    return token


def jwt_account(token: str) -> str:
    """Идентификатор учётной записи Cloudflare из JWT: нужен, чтобы потом удалить устройство."""
    payload = token.split(".")[1]
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (ValueError, binascii.Error):
        return ""
    account = str(claims.get("account_id") or "") if isinstance(claims, dict) else ""
    return account if ACCOUNT_PATTERN.fullmatch(account) else ""


def run_tool(argv: list[str], data: bytes | None = None) -> bytes:
    try:
        result = subprocess.run(argv, input=data, capture_output=True, timeout=20, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        raise Refused(f"{argv[0]} не запускается: {error}", 7) from None
    if result.returncode != 0:
        raise Refused(f"{argv[0]} завершился с кодом {result.returncode}", 7)
    return result.stdout


def generate_keys() -> tuple[str, str]:
    """Ключи WireGuard: закрытый остаётся здесь. wg, а без него - openssl."""
    wg = shutil.which("wg")
    if wg:
        private = run_tool([wg, "genkey"]).decode("ascii").strip()
        public = run_tool([wg, "pubkey"], (private + "\n").encode("ascii")).decode("ascii").strip()
    else:
        openssl = shutil.which("openssl")
        if not openssl:
            raise Refused("нет ни wg, ни openssl: ключ WireGuard создать нечем", 7)
        der = run_tool([openssl, "genpkey", "-algorithm", "X25519", "-outform", "DER"])
        public_der = run_tool([openssl, "pkey", "-inform", "DER", "-pubout", "-outform", "DER"], der)
        private = base64.b64encode(der[-32:]).decode("ascii")
        public = base64.b64encode(public_der[-32:]).decode("ascii")
    if not KEY_PATTERN.fullmatch(private) or not KEY_PATTERN.fullmatch(public):
        raise Refused("ключ WireGuard создан неверно", 7)
    return private, public


def register(request: dict, token: str, public: str, api_base: str, timeout: float) -> dict:
    """Шаг 2: регистрация устройства; ответ проверяется поле за полем."""
    body = {"type": "linux", "key": public}
    for key in ("name", "model", "os_version"):
        if request[key]:
            body[key] = request[key]
    status, _headers, data = https(api_base.rstrip("/") + "/v0/reg", "POST", {
        "Cf-Access-Jwt-Assertion": token,
        "Content-Type": "application/json",
    }, json.dumps(body).encode("utf-8"), timeout)
    try:
        answer = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        answer = None
    if status != 200 or not isinstance(answer, dict) or answer.get("success") is not True:
        errors = answer.get("errors") if isinstance(answer, dict) else None
        details = "; ".join(
            f"{plain(item.get('code'), 20)}: {plain(item.get('message'), 200)}"
            for item in errors or [] if isinstance(item, dict)
        )
        raise Refused(f"Cloudflare не зарегистрировал устройство: {details or f'HTTP {status}'}", 5)
    return answer


def profile_from(answer: dict, public: str) -> dict:
    """Из ответа регистрации - всё, что нужно туннелю; лишнее и неверное отбрасывается."""
    result = answer.get("result") if isinstance(answer.get("result"), dict) else {}
    try:
        device_id = str(result["id"])
        api_token = str(result["token"])
        config = result["config"]
        peer = config["peers"][0]
        peer_key = str(peer["public_key"])
        address = ipaddress.IPv4Address(str(config["interface"]["addresses"]["v4"]))
        endpoint = peer["endpoint"]
        host = ipaddress.IPv4Address(str(endpoint["v4"]).rpartition(":")[0] or str(endpoint["v4"]))
    except (KeyError, IndexError, TypeError, ValueError) as error:
        raise Refused(f"ответ регистрации неполный: {type(error).__name__}: {error}", 5) from None
    if not TOKEN_PATTERN.fullmatch(device_id) or ".." in device_id or not TOKEN_PATTERN.fullmatch(api_token):
        raise Refused("в ответе регистрации неверный идентификатор или токен устройства", 5)
    if str(result.get("key") or public) != public:
        raise Refused("Cloudflare вернул регистрацию чужого ключа", 5)
    if not KEY_PATTERN.fullmatch(peer_key):
        raise Refused("в ответе регистрации неверный ключ сервера Cloudflare", 5)
    ports = [
        int(port) for port in endpoint.get("ports") or []
        if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535
    ] or [2408]
    account = result.get("account") if isinstance(result.get("account"), dict) else {}
    return {
        "id": device_id,
        "token": api_token,
        "peer_key": peer_key,
        "address": str(address),
        "host": str(host),
        "ports": ports,
        "organization": plain(account.get("organization"), 63),
        "account_type": plain(account.get("account_type"), 20),
    }


def secret_write(path: Path, text: str) -> None:
    """Файл с ключом сразу с правами 0600: временный рядом, затем замена."""
    temporary = path.with_name(f".{path.name}.{os.getpid()}")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.replace(temporary, path)


def write_files(output: Path, request: dict, private: str, profile: dict, account: str) -> None:
    conf = (
        f"# Zero Trust: организация {request['team']}, устройство {profile['id']}\n"
        "[Interface]\n"
        f"PrivateKey = {private}\n"
        f"Address = {profile['address']}/32\n"
        "[Peer]\n"
        f"PublicKey = {profile['peer_key']}\n"
        "AllowedIPs = 0.0.0.0/0\n"
        f"Endpoint = {profile['host']}:{profile['ports'][0]}\n"
    )
    record = {
        "version": 1,
        "team": request["team"],
        "account": account,
        "id": profile["id"],
        "token": profile["token"],
        "name": request["name"],
        "ports": profile["ports"],
        "registered": int(time.time()),
    }
    secret_write(output / "zerotrust.conf", conf)
    secret_write(output / "zerotrust.json", json.dumps(record, ensure_ascii=False) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Регистрация EXIT в Cloudflare Zero Trust для WireGuard.")
    parser.add_argument("--output", required=True, type=Path, help="каталог для zerotrust.conf и zerotrust.json")
    parser.add_argument("--timeout", type=float, default=30)
    # Только для проверок: другие адреса Cloudflare Access и API устройств.
    parser.add_argument("--access-base", default=ACCESS_BASE, help=argparse.SUPPRESS)
    parser.add_argument("--api-base", default=API_BASE, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        if not args.output.is_dir():
            raise Refused(f"каталога {args.output} нет", 2)
        request = read_request(sys.stdin)
        private, public = generate_keys()
        token = access_token(request, args.access_base, args.timeout)
        answer = register(request, token, public, args.api_base, args.timeout)
        profile = profile_from(answer, public)
        write_files(args.output, request, private, profile, jwt_account(token))
    except Refused as error:
        print(f"Регистрация в Zero Trust не выполнена: {error}.", file=sys.stderr)
        return error.code
    except OSError as error:
        print(f"Регистрация в Zero Trust не выполнена: файлы не записаны: {error}.", file=sys.stderr)
        return 8
    print(
        f"Устройство зарегистрировано в Zero Trust: организация {request['team']}, "
        f"сервер Cloudflare {profile['host']}:{profile['ports'][0]}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
