"""Основной путь VLESS на настоящих программах, сервер и клиент разных версий Xray-core.

Телефоны обновляют встроенный Xray сами, FRONT обновляет владелец, поэтому на
каскаде всё время работает пара разных версий. Раньше настоящий Xray проверял
только разбор конфигураций (xray run -test) и канал через бакет. Здесь путь
собран целиком и по нему идут данные:

    профиль устройства -> nginx (TLS, HTTP/2) -> Xray FRONT -> сайт

* Профиль - тот, что vless-user выдаёт устройству с CDN: его собирают те же
  функции, что собирают файл подписки. На стенде другие только адрес и порт
  (nginx на 127.0.0.1 вместо CDN), отпечаток сертификата стенда и порты местных
  входов.
* nginx настоящий, с конфигурацией роли (nginx-front.conf.j2) целиком: путь
  XHTTP и сервер подписки на 127.0.0.1. Другие только адреса прослушивания и
  журнал запросов: по нему тест видит, какими запросами шёл аплинк.
* Конфигурация Xray FRONT - из шаблона роли (xray-config.json.j2) для версии
  сервера, с пользователями от vless-user. ENTRY на стенде нет: выход to-entry
  заменён выходом freedom к сайту на 127.0.0.1, как в стенде канала через бакет.

Участок FRONT -> ENTRY проверяется отдельно: выход to-entry из того же шаблона
(REALITY, Vision) против настоящего sing-box со входом из шаблона роли
front_backend. И вся цепочка разом: профиль -> nginx -> Xray FRONT -> sing-box
-> сайт, где в конфигурации FRONT другие только порты. Канал через бакет несёт
данные в обе стороны между теми же версиями: с хранилищем по открытому HTTP и
по HTTPS, где перед имитацией S3 стоит настоящий nginx (HTTP/2 и только
HTTP/1.1).

Первая программа из KALIMERA_TEST_XRAY - сервер, клиентом по очереди работает
каждая (как в остальных тестах с настоящим Xray). sing-box берётся из
KALIMERA_TEST_SING_BOX. Без этих переменных, без nginx или openssl тесты с
настоящими программами пропускаются; выбор имени списка правил freedom по
версии проверяется всегда. Две защиты роли (версия и архив одного выпуска,
версия установленной программы в точечном обновлении) выполняет настоящий
Ansible; без ansible-playbook проверяется только их запись в роли.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).parent))
# Тесты канала через бакет загружаются первыми: с ними загружается установщик, а
# он импортирует настоящие pwd и fcntl. Тесты vless-user ставят на их место
# заглушки, если модули ещё не загружены.
import test_bucket_channel as channel  # noqa: E402
import test_front_site as site  # noqa: E402
import test_front_xhttp_uplink as uplink  # noqa: E402
import test_perf_tuning as perf  # noqa: E402
import test_vless_client_direct as direct  # noqa: E402
import test_vless_subscription as sub  # noqa: E402

ROOT = Path(__file__).parents[1]
CDN = "edge.example.invalid"
# Сайт, под который маскируется вход REALITY на ENTRY: на стенде это местный сервер TLS.
DECOY = "decoy.example.invalid"
# Сайт за туннелем с TLS: на таком трафике Vision переходит к прямой передаче.
SECURE = "site.example.invalid"
MIB = 1048576
# Первая версия Xray-core, где список правил выхода freedom называется firewall.
FIREWALL_SINCE = (26, 12, 22)
FRONT_TASKS = ROOT / "roles" / "front" / "tasks"
# ansible-playbook лежит рядом с интерпретатором тестов и не всегда есть в PATH.
ANSIBLE_PLAYBOOK = shutil.which("ansible-playbook") or next(
    (str(candidate) for candidate in [Path(sys.executable).with_name("ansible-playbook")] if candidate.is_file()), "")
# Задачи точечного обновления между проверкой сервера подписки и рендером конфигурации.
ASKED = "Чтение версии установленного Xray-core"
CHECKED = "Проверка: установленный Xray-core назвал свою версию"
TAKEN = "Версия установленного Xray-core для серверной конфигурации"
RENDERED = "Установка серверной конфигурации VLESS Encryption"


def numbers(version: str) -> tuple[int, ...]:
    """Версия числами: как строка «26.9.30» больше «26.12.22»."""
    return tuple(int(part) for part in version.lstrip("v").split("."))


def xray_version(binary: str) -> str:
    shown = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=60, check=True).stdout
    return re.match(r"Xray (\d+(?:\.\d+)+)", shown).group(1)


def sing_box_version(binary: str) -> str:
    return subprocess.run([binary, "version"], capture_output=True, text=True, timeout=60, check=True).stdout.split()[2]


def sing_box_binaries() -> list[str]:
    value = os.environ.get("KALIMERA_TEST_SING_BOX", "")
    return [path for path in value.split(":") if path and os.access(path, os.X_OK)]


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def payload(size: int, seed: bytes = b"kalimera") -> bytes:
    """Данные для передачи: воспроизводимые и несжимаемые."""
    return hashlib.shake_256(seed).digest(size)


def front_config(version: str, **variables: object) -> dict:
    """Конфигурация Xray FRONT из шаблона роли для названной версии Xray-core."""
    values = uplink.context(front_xray_version=f"v{version}", **variables)
    return json.loads(uplink.render(uplink.SERVER_TEMPLATE, values))


def rules_key(settings: dict) -> str:
    """Имя списка правил в настройках выхода freedom: одно из двух."""
    found = [name for name in ("firewall", "finalRules") if name in settings]
    if len(found) != 1:
        raise AssertionError(f"в выходе freedom ожидался один список правил: {sorted(settings)}")
    return found[0]


def encryption_pair(binary: str) -> tuple[str, str]:
    """Настоящая пара VLESS Encryption (decryption, encryption) с видом потока, который подставляет роль."""
    generated = subprocess.run([binary, "vlessenc"], capture_output=True, text=True, timeout=60, check=True).stdout
    tail = generated.split("ML-KEM-768", 1)[1]
    appearance = uplink.load_defaults()["front_vless_encryption_appearance"]
    decryption, encryption = (
        re.sub(r"^(mlkem768x25519plus)[.](native|xorpub|random)[.]", rf"\1.{appearance}.",
               tail.split(f'"{name}": "', 1)[1].split('"', 1)[0])
        for name in ("decryption", "encryption"))
    return decryption, encryption


class Site:
    """Сайт за туннелем: отдаёт названное число байт, принимает отправку и называет её хеш.

    GET /bytes/N - N байт payload(N); POST - размер и SHA-256 принятого тела;
    любой другой GET возвращает значение заголовка X-Echo. С context - по TLS.
    """

    def __init__(self, context: ssl.SSLContext | None = None) -> None:
        self.context = context
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(128)
        self.port = self.server.getsockname()[1]
        self.served = 0
        threading.Thread(target=self.loop, daemon=True).start()

    def close(self) -> None:
        self.server.close()

    def loop(self) -> None:
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

    def handle(self, client: socket.socket) -> None:
        # Обрыв посреди запроса (программа остановлена, рукопожатие не завершено) - не ошибка.
        with contextlib.suppress(OSError, ValueError, KeyError):
            client.settimeout(120)
            if self.context is not None:
                client = self.context.wrap_socket(client, server_side=True)
            with client:
                head = b""
                while b"\r\n\r\n" not in head:
                    chunk = client.recv(65536)
                    if not chunk:
                        return
                    head += chunk
                head, _, rest = head.partition(b"\r\n\r\n")
                lines = head.decode("latin-1").split("\r\n")
                method, path, _ = lines[0].split(" ", 2)
                headers = {name.strip().lower(): value.strip()
                           for name, _, value in (line.partition(":") for line in lines[1:])}
                if method == "POST":
                    size, digest, got = int(headers["content-length"]), hashlib.sha256(rest), len(rest)
                    while got < size:
                        chunk = client.recv(min(262144, size - got))
                        if not chunk:
                            break
                        digest.update(chunk)
                        got += len(chunk)
                    body = json.dumps({"size": got, "sha256": digest.hexdigest()}).encode()
                elif path.startswith("/bytes/"):
                    body = payload(int(path.rsplit("/", 1)[-1]))
                else:
                    body = headers.get("x-echo", "").encode()
                client.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
                self.served += 1


def read_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise OSError("соединение закрыто раньше ответа")
        data += chunk
    return data


def through_socks(port: int, host: str, target_port: int, timeout: float) -> socket.socket:
    """Соединение с host:target_port через вход SOCKS5 программы Xray на 127.0.0.1:port."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        if read_exact(sock, 2) != b"\x05\x00":
            raise OSError("SOCKS: вход не принят")
        try:
            address = b"\x01" + socket.inet_aton(host)
        except OSError:
            address = b"\x03" + bytes([len(host)]) + host.encode("ascii")
        sock.sendall(b"\x05\x01\x00" + address + target_port.to_bytes(2, "big"))
        reply = read_exact(sock, 4)
        if reply[1] != 0:
            raise OSError(f"SOCKS: соединение не открыто, код {reply[1]}")
        read_exact(sock, {1: 4, 4: 16}.get(reply[3]) or read_exact(sock, 1)[0])
        read_exact(sock, 2)
    except BaseException:
        sock.close()
        raise
    return sock


def exchange(sock: socket.socket, method: str, path: str, body: bytes = b"", headers: dict | None = None,
             host: str = "127.0.0.1") -> bytes:
    """Запрос HTTP/1.0 по готовому соединению; тело ответа.

    Тело читается по Content-Length, а не до закрытия соединения: получив ответ,
    настоящий клиент закрывает соединение сам. Иначе Xray ждёт вторую сторону ещё
    две секунды (policy uplinkOnly), и каждый запрос длится на них дольше.
    """
    lines = [f"{method} {path} HTTP/1.0", f"Host: {host}"]
    lines += [f"{name}: {value}" for name, value in (headers or {}).items()]
    if method == "POST":
        lines.append(f"Content-Length: {len(body)}")
    sock.sendall("\r\n".join(lines).encode("ascii") + b"\r\n\r\n")
    if body:
        sock.sendall(body)
    answer = b""
    while b"\r\n\r\n" not in answer:
        chunk = sock.recv(262144)
        if not chunk:
            raise OSError(f"соединение закрыто раньше ответа: {answer[:60]!r}")
        answer += chunk
    head, _, content = answer.partition(b"\r\n\r\n")
    size = re.search(rb"(?i)\r\ncontent-length: *(\d+)", head)
    if not re.match(rb"HTTP/1\.[01] 200 ", head) or size is None:
        raise OSError(f"ответ {head[:60]!r}")
    parts, got = [content], len(content)
    while got < int(size.group(1)):
        chunk = sock.recv(262144)
        if not chunk:
            raise OSError(f"тело ответа оборвано: {got} из {int(size.group(1))} байт")
        parts.append(chunk)
        got += len(chunk)
    return b"".join(parts)


def unverified() -> ssl.SSLContext:
    """Клиент TLS стенда: сертификаты здесь самоподписанные, проверяются данные."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def role_tasks(name: str) -> list:
    """Задачи файла роли front, как их читает Ansible."""
    return yaml.safe_load((FRONT_TASKS / name).read_text(encoding="utf-8"))


def run_role_tasks(tasks: list, cases: list, variables: dict) -> list:
    """Выполнить задачи роли front настоящим Ansible, по разу на каждый случай.

    Задачи передаются такими, какими записаны в роли: сняты только владелец
    файлов и no_log (тест идёт не от root и читает сообщения). Сервер - FRONT из
    inventory с одним ENTRY, как на каскаде; variables - переменные всех
    случаев, cases - пары (название, переменные случая). Итог случая - "ok" либо
    сообщение задачи, на которой он остановился.
    """
    if not ANSIBLE_PLAYBOOK or os.name == "nt":
        raise unittest.SkipTest("нужен ansible-playbook на Linux")
    prepared = json.loads(json.dumps(tasks))
    for task in prepared:
        task.pop("no_log", None)
        for key, value in task.items():
            if key.startswith("ansible.builtin.") and isinstance(value, dict):
                value.pop("owner", None)
                value.pop("group", None)
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        # Шаблоны задачи называют по имени, как в роли.
        (work / "templates").symlink_to(ROOT / "roles" / "front" / "templates")
        blocks = [{
            "name": title, "vars": extra,
            "block": json.loads(json.dumps(prepared)) + [{"name": "Случай пройден", "ansible.builtin.copy": {
                "content": "ok", "dest": str(work / f"{number}.result"), "mode": "0600"}}],
            "rescue": [{"name": "Случай остановлен", "ansible.builtin.copy": {
                "content": "{{ ansible_failed_result.msg | default('остановлен без сообщения') }}",
                "dest": str(work / f"{number}.result"), "mode": "0600"}}],
        } for number, (title, extra) in enumerate(cases)]
        # Обработчики названы как в роли, но служб не трогают.
        handlers = [{"name": handler["name"], "listen": handler["listen"], "ansible.builtin.debug": {"msg": "вызван"}}
                    for handler in yaml.safe_load((ROOT / "roles/front/handlers/main.yml").read_text(encoding="utf-8"))]
        (work / "play.yml").write_text(yaml.safe_dump(
            [{"name": "Стенд", "hosts": "front", "gather_facts": False, "vars": variables, "tasks": blocks,
              "handlers": handlers}], allow_unicode=True, sort_keys=False), encoding="utf-8")
        (work / "hosts.yml").write_text(yaml.safe_dump({"all": {"children": {
            "front": {"hosts": {"front-managed": {"ansible_connection": "local",
                                                  "ansible_python_interpreter": sys.executable}}},
            "entry": {"hosts": {"entry-managed": {"ansible_connection": "local"}}}}}}), encoding="utf-8")
        environment = dict(os.environ, ANSIBLE_NOCOLOR="1", ANSIBLE_HOME=str(work / "home"),
                           ANSIBLE_LOCAL_TEMP=str(work / "tmp"), ANSIBLE_REMOTE_TEMP=str(work / "tmp"))
        environment.pop("ANSIBLE_CONFIG", None)
        result = subprocess.run([ANSIBLE_PLAYBOOK, "-i", str(work / "hosts.yml"), str(work / "play.yml")],
                                capture_output=True, text=True, cwd=work, env=environment, timeout=600, check=False)
        if result.returncode != 0:
            raise AssertionError((result.stdout + result.stderr)[-3000:])
        return [(work / f"{number}.result").read_text(encoding="utf-8") for number in range(len(cases))]


class FirewallNameTests(unittest.TestCase):
    """Имя списка правил выхода freedom выбирается по версии Xray-core, которую ставит роль.

    Xray-core 26.12.22 переименовал finalRules в firewall. Прежнее имя он ещё
    читает, но с предупреждением об устаревшей настройке, а версии до него
    незнакомое им firewall молча пропускают: местный адрес остаётся закрыт, и
    подписка внутри туннеля не отвечает при исправной на вид конфигурации.
    """

    def subscription(self, version: object) -> dict:
        config = json.loads(uplink.render(uplink.SERVER_TEMPLATE, uplink.context(
            front_xray_version=version, front_origin_domain=sub.ORIGIN, front_tunnel_subscription_active=True,
            front_tunnel_subscription_addresses=[])))
        return config["outbounds"][1]["settings"]

    def test_name_follows_the_version_of_xray(self) -> None:
        rule = [{"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": "8444"}]
        for version, name in (("v26.10.31", "finalRules"), ("v26.11.9", "finalRules"), ("v26.12.21", "finalRules"),
                              ("v26.12.22", "firewall"), ("v26.12.23", "firewall"), ("v27.1.5", "firewall"),
                              # Сравнение по числам: как строка «26.9.30» больше «26.12.22».
                              ("v26.9.30", "finalRules"), ("v26.100.1", "firewall"), ("26.12.22", "firewall")):
            with self.subTest(version=version):
                settings = self.subscription(version)
                self.assertEqual(settings, {"redirect": "127.0.0.1:8444", name: rule})

    def test_release_pins_a_version_that_knows_the_new_name(self) -> None:
        defaults = uplink.load_defaults()
        pinned = defaults["front_xray_version"]
        self.assertGreaterEqual(numbers(pinned), FIREWALL_SINCE)
        self.assertEqual(rules_key(self.subscription(pinned)), "firewall")
        # Оба архива выпуска названы той же версией: имя правила и программа не расходятся.
        for package in defaults["front_xray_packages"].values():
            self.assertIn(f"/releases/download/{pinned}/", package["url"])

    def test_role_refuses_a_package_of_another_version(self) -> None:
        # Роль ставит программу из front_xray_packages, а имя правила шаблон выбирает
        # по front_xray_version: запись, где они названы по-разному, дала бы
        # конфигурацию не для той программы.
        first = role_tasks("main.yml")[0]
        check = first["ansible.builtin.assert"]
        # Обе строки - условия первой задачи роли, а не её комментарии.
        self.assertIn("front_xray_version is match('^v[0-9]+[.][0-9]+[.][0-9]+$')", check["that"])
        self.assertIn("front_xray_packages[ansible_facts.architecture].url is search('/releases/download/' ~ "
                      "front_xray_version ~ '/')", check["that"])
        # Задача идёт на каждом включённом FRONT и ошибку не прощает.
        self.assertEqual({key: value for key, value in first.items() if key not in ("name", "ansible.builtin.assert")},
                         {"when": "front_relay_enabled | default(false) | bool"})
        # Сообщение называет причину: какие переменные, где они лежат и какими должны быть.
        message = " ".join(check["fail_msg"].split())
        for part in ("front_xray_version и front_xray_packages в group_vars/front.yml обязаны быть одного выпуска",
                     "версия вида vN.N.N", "/releases/download/vN.N.N/ с той же версией", "удалите обе переменные"):
            self.assertIn(part, message)

    def test_real_ansible_stops_the_role_on_a_record_of_two_releases(self) -> None:
        defaults = uplink.load_defaults()
        pinned = defaults["front_xray_version"]

        def packages(tag: str) -> dict:
            return {architecture: {"url": package["url"].replace(f"/{pinned}/", f"/{tag}/"),
                                   "checksum": "sha256:" + "a" * 64}
                    for architecture, package in defaults["front_xray_packages"].items()}

        older = {"front_xray_version": "v26.11.9", "front_xray_packages": packages("v26.11.9")}
        cases = [
            ("значения выпуска", {}, True),
            # Так запись оставляет --update-xray: версия и архивы вместе.
            ("запись одного выпуска", older, True),
            ("прежняя версия при архивах выпуска", {"front_xray_version": older["front_xray_version"]}, False),
            ("прежние архивы при версии выпуска", {"front_xray_packages": older["front_xray_packages"]}, False),
            ("версия без буквы v", {"front_xray_version": pinned.lstrip("v")}, False),
            ("FRONT выключен", {"front_relay_enabled": False, "front_xray_version": "v26.11.9"}, True),
        ]
        results = run_role_tasks(role_tasks("main.yml")[:1], [case[:2] for case in cases], uplink.context(
            front_relay_enabled=True, front_origin_domain="origin.example.invalid",
            front_certbot_email="owner@example.invalid", front_cdn_state="ready", ansible_facts={"architecture": "x86_64"}))
        for (title, _extra, accepted), result in zip(cases, results):
            with self.subTest(case=title):
                if accepted:
                    self.assertEqual(result, "ok")
                else:
                    self.assertIn("front_xray_version и front_xray_packages в group_vars/front.yml обязаны быть "
                                  "одного выпуска", " ".join(result.split()))

    def point_update_tasks(self) -> list:
        """Задачи точечного обновления от чтения версии до рендера конфигурации, как записаны в роли."""
        tasks = role_tasks("client-export-update.yml")
        names = [task["name"] for task in tasks]
        return tasks[names.index(ASKED):names.index(RENDERED) + 1]

    def test_point_update_takes_the_version_from_the_installed_program(self) -> None:
        # Точечное обновление (client-export-update.yml) программу не ставит: версию
        # для шаблона оно спрашивает у той, что уже стоит на сервере.
        tasks = self.point_update_tasks()
        self.assertEqual([task["name"] for task in tasks], [ASKED, CHECKED, TAKEN, RENDERED])
        asked, _checked, taken, rendered = tasks
        # Ни одна из задач не выключена условием и не прощает ошибку.
        for task in tasks:
            self.assertFalse({"when", "ignore_errors", "failed_when", "tags"} & set(task), task["name"])
        self.assertEqual(asked["ansible.builtin.command"], {"argv": ["{{ front_xray_binary_path }}", "version"]})
        # Версия берётся из ответа программы и уходит в переменную, по которой шаблон выбирает имя.
        fact = taken["ansible.builtin.set_fact"]
        self.assertEqual(list(fact), ["front_xray_version"])
        self.assertIn(f"{asked['register']}.stdout", fact["front_xray_version"])
        self.assertEqual(rendered["ansible.builtin.template"]["src"], "xray-config.json.j2")
        pattern = re.search(r"regex_search\('([^']+)', '\\1'\)", fact["front_xray_version"]).group(1)
        for shown, version in (("Xray 26.12.22 (Xray, Penetrates Everything.) cb0b20e (go1.27.5 linux/amd64)\n"
                                "A unified platform for anti-censorship.\n", "26.12.22"),
                               ("Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 linux/amd64)", "26.11.9")):
            self.assertEqual(re.search(pattern, shown).group(1), version)
        for binary in direct.xray_binaries():
            with self.subTest(binary=binary):
                shown = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=60).stdout
                self.assertEqual(re.search(pattern, shown).group(1), xray_version(binary))

    def test_real_ansible_renders_the_name_for_the_installed_program(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)

        def program(name: str, answer: str) -> str:
            """Подставная программа: на любой вызов отвечает строками answer."""
            path = root / name
            path.write_text("#!/bin/sh\n" + (f"cat <<'EOF'\n{answer}\nEOF\n" if answer else ""), encoding="utf-8")
            path.chmod(0o755)
            return str(path)

        # Версии чередуются: значение, оставшееся от прежнего случая или от роли, дало бы другое имя.
        rest = " (Xray, Penetrates Everything.) Custom (go1.27.5 linux/amd64)\nA unified platform for anti-censorship."
        cases = [
            ("ответ 26.11.9", program("older", "Xray 26.11.9" + rest), "finalRules"),
            ("ответ 26.12.22", program("newer", "Xray 26.12.22" + rest), "firewall"),
            ("ответ 26.9.30", program("oldest", "Xray 26.9.30" + rest), "finalRules"),
        ]
        for binary in direct.xray_binaries():
            version = xray_version(binary)
            cases.append((f"настоящий Xray {version}", binary,
                          "firewall" if numbers(version) >= FIREWALL_SINCE else "finalRules"))
        # Ответ без версии: обновление останавливается с названной причиной, конфигурация не пишется.
        cases += [("программа молчит", program("silent", ""), None),
                  ("другая программа", program("other", "V2Ray 5.16.1 (V2Fly, a community-driven edition.)"), None)]
        configs = [root / f"config-{number}.json" for number in range(len(cases))]
        results = run_role_tasks(
            self.point_update_tasks(),
            [(title, {"front_xray_binary_path": path, "front_xray_base_config_path": str(config)})
             for (title, path, _name), config in zip(cases, configs)],
            uplink.context(front_origin_domain=sub.ORIGIN, front_tunnel_subscription_active=True,
                           front_tunnel_subscription_addresses=[]))
        for (title, path, name), config, result in zip(cases, configs, results):
            with self.subTest(case=title):
                if name is None:
                    message = " ".join(result.split())
                    self.assertIn(f"Программа {path} не назвала свою версию", message)
                    self.assertIn("строкой вида «Xray N.N.N»", message)
                    self.assertFalse(config.exists())
                else:
                    self.assertEqual(result, "ok")
                    settings = json.loads(config.read_text(encoding="utf-8"))["outbounds"][1]["settings"]
                    self.assertEqual(rules_key(settings), name)


class Programs:
    """Настоящие программы стенда: запуск с журналом в каталоге теста, остановка, передача данных."""

    DOWN = 8 * MIB
    UP = 4 * MIB

    def find_binaries(self) -> None:
        self.binaries = direct.xray_binaries()
        if not self.binaries:
            self.skipTest("KALIMERA_TEST_XRAY не задан")
        self.processes: list = []

    def stop_all(self) -> None:
        for process in self.processes:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)
        self.processes.clear()

    def start(self, command: list, name: str, port: int) -> subprocess.Popen:
        """Запустить программу с журналом в файле и дождаться, пока она слушает порт."""
        log = open(self.root / f"{name}.log", "wb")
        self.addCleanup(log.close)
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
        self.processes.append(process)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                return process
            except OSError:
                if process.poll() is not None:
                    self.fail(f"{name} завершился при запуске: {self.log(name)}")
                time.sleep(0.1)
        self.fail(f"{name} не начал принимать соединения: {self.log(name)}")

    def start_xray(self, binary: str, config: dict, name: str, port: int) -> subprocess.Popen:
        path = self.root / f"{name}.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        return self.start([binary, "run", "-c", str(path)], name, port)

    def log(self, *names: str) -> str:
        return "".join(
            f"\n--- {name}\n" + (self.root / f"{name}.log").read_text(encoding="utf-8", errors="replace")[-3000:]
            for name in names if (self.root / f"{name}.log").is_file())

    def reality_public_key(self) -> str:
        """Открытый ключ REALITY для выхода на ENTRY: настоящий, иначе Xray не примет конфигурацию."""
        pair = subprocess.run([self.binaries[0], "x25519"], capture_output=True, text=True, timeout=60).stdout
        found = re.search(r"(?mi)^(?:Password|Public ?key)[^:]*:\s*(\S+)", pair)
        self.assertIsNotNone(found, pair)
        return found.group(1)

    def assert_alive_without_panic(self, **processes: subprocess.Popen) -> None:
        for name, process in processes.items():
            self.assertIsNone(process.poll(), f"{name} завершился: {self.log(name)}")
            text = (self.root / f"{name}.log").read_text(encoding="utf-8", errors="replace")
            self.assertNotRegex(text, r"(?i)\bpanic\b|goroutine \d+ \[", name)

    def assert_data_both_ways(self, socks: int, port: int, names: tuple, context: ssl.SSLContext | None = None,
                              host: str = "127.0.0.1") -> None:
        """Скачивание и отправка через туннель: принятое сверяется с отправленным по SHA-256."""

        def connection(timeout: float) -> socket.socket:
            sock = through_socks(socks, "127.0.0.1", port, timeout)
            return sock if context is None else context.wrap_socket(sock, server_hostname=host)

        try:
            with connection(180) as sock:
                received = exchange(sock, "GET", f"/bytes/{self.DOWN}", host=host)
            self.assertEqual((len(received), hashlib.sha256(received).hexdigest()),
                             (self.DOWN, hashlib.sha256(payload(self.DOWN)).hexdigest()), "скачивание")
            sent = payload(self.UP, b"uplink")
            with connection(300) as sock:
                answer = json.loads(exchange(sock, "POST", "/upload", sent, host=host))
            self.assertEqual(answer, {"size": self.UP, "sha256": hashlib.sha256(sent).hexdigest()}, "отправка")
        except OSError as error:
            self.fail(f"передача оборвалась: {error}{self.log(*names)}")

    def assert_short_requests(self, socks: int, port: int, count: int, names: tuple) -> None:
        """Короткие соединения подряд: случайная метка уходит на сайт и возвращается без изменений."""
        number = 0
        try:
            for number in range(count):
                mark = secrets.token_hex(16)
                with through_socks(socks, "127.0.0.1", port, 60) as sock:
                    self.assertEqual(exchange(sock, "GET", f"/echo/{number}", headers={"X-Echo": mark}),
                                     mark.encode(), f"запрос {number}")
        except OSError as error:
            self.fail(f"короткий запрос {number} не прошёл: {error}{self.log(*names)}")


class ConfigurationTests(Programs, channel.ProfileCase):
    """Каждая версия Xray принимает конфигурацию, записанную для неё, без замечаний об устаревшем."""

    def setUp(self) -> None:
        self.find_binaries()
        decryption, encryption = encryption_pair(self.binaries[0])
        self.VARS = dict(channel.BUCKET_VARS, front_vless_decryption=decryption, front_vless_encryption=encryption,
                         front_entry_reality_public_key=self.reality_public_key(), front_origin_domain=sub.ORIGIN,
                         front_tunnel_subscription_active=True,
                         front_tunnel_subscription_addresses=["203.0.113.10/32"])
        super().setUp()

    def test_main_and_bucket_configurations_of_every_version(self) -> None:
        bucket = self.ns["bucket_channel"](self.settings)
        for binary in self.binaries:
            version = xray_version(binary)
            name = "firewall" if numbers(version) >= FIREWALL_SINCE else "finalRules"
            self.base.write_text(json.dumps(front_config(version, **self.VARS)), encoding="utf-8")
            # Обе конфигурации собирает vless-user из одной базовой: основную и службы канала через бакет.
            documents = {"config": self.ns["render_active_config"](self.users),
                         "bucket": self.ns["render_bucket_config"](self.users, bucket)}
            for kind, document in documents.items():
                with self.subTest(version=version, configuration=kind):
                    self.assertEqual(rules_key(json.loads(document)["outbounds"][1]["settings"]), name)
                    path = self.root / f"{kind}-{version}.json"
                    path.write_bytes(document)
                    result = subprocess.run([binary, "run", "-test", "-c", str(path)], capture_output=True,
                                            text=True, timeout=120, check=False)
                    output = result.stdout + result.stderr
                    self.assertEqual(result.returncode, 0, output[-900:])
                    self.assertNotRegex(output, r"(?i)deprecat|removed|finalRules|firewall")


class BucketStand(Programs, channel.ProfileCase):
    """Стенд канала через бакет: служба и профиль -BUCKET от vless-user, хранилище - имитация S3.

    Имитация сверяет подпись каждого запроса. На стенде нет ENTRY: трафик службы
    выходит прямо к сайту на 127.0.0.1.
    """

    DOWN = 3 * MIB
    UP = 3 * MIB

    def setUp(self) -> None:
        self.find_binaries()
        decryption, encryption = encryption_pair(self.binaries[0])
        self.storage = channel.Stand(channel.bucket.sign, keys={channel.KEY_ID: channel.SECRET})
        self.addCleanup(self.storage.close)
        self.metrics = free_port()
        self.VARS = dict(channel.BUCKET_VARS, front_bucket_endpoint=self.endpoint(), front_bucket_name="lab",
                         front_vless_decryption=decryption, front_vless_encryption=encryption,
                         front_bucket_listen_port=free_port(), front_bucket_metrics_port=self.metrics,
                         front_entry_reality_public_key=self.reality_public_key(), front_origin_domain=sub.ORIGIN,
                         front_tunnel_subscription_active=True, front_tunnel_subscription_addresses=[])
        super().setUp()
        self.addCleanup(self.stop_all)
        self.site = Site()
        self.addCleanup(self.site.close)

    def endpoint(self) -> str:
        """Адрес хранилища, который получают служба и профиль."""
        return self.storage.endpoint

    def service(self) -> tuple[str, str, dict]:
        """Программа сервера, её версия и конфигурация службы канала для этой версии."""
        server_binary = self.binaries[0]
        version = xray_version(server_binary)
        self.base.write_text(json.dumps(front_config(version, **self.VARS)), encoding="utf-8")
        config = json.loads(self.ns["render_bucket_config"](self.users, self.ns["bucket_channel"](self.settings)))
        # На стенде нет ENTRY: трафик службы выходит прямо к сайту на 127.0.0.1 и никуда больше.
        name = rules_key(config["outbounds"][1]["settings"])
        config["outbounds"][0] = {"tag": "to-entry", "protocol": "freedom", "settings": {name: [
            {"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": str(self.site.port)},
            {"action": "block"}]}}
        config["log"] = {"loglevel": "warning"}
        return server_binary, version, config

    def fresh_session(self) -> None:
        """Прежняя пара остановлена, папка бакета пуста: сессия начинается заново."""
        self.stop_all()
        self.storage.objects.clear()
        self.storage.refused.clear()

    def pass_data(self, server_binary: str, config: dict, client_binary: str, trust: dict | None = None) -> None:
        """Запустить службу и профиль и провести данные в обе стороны.

        trust - настройки TLS транспорта XDRIVE, с которыми профиль доверяет
        сертификату хранилища стенда; в конфигурацию службы их добавляет тест.
        """
        # Вход XDRIVE порт не открывает: служба готова, когда отвечают её счётчики.
        server = self.start_xray(server_binary, config, "server", self.metrics)
        profile = self.ns["bucket_config"](sub.PHONE, self.settings)
        socks = free_port()
        profile["inbounds"][0]["port"] = socks
        profile["inbounds"][1]["port"] = free_port()
        if trust:
            profile["outbounds"][0]["streamSettings"].update(trust)
        client = self.start_xray(client_binary, profile, "client", socks)
        names = ("client", "server")
        self.assert_data_both_ways(socks, self.site.port, names)
        self.assert_short_requests(socks, self.site.port, 20, names)
        # Подписи обеих программ сошлись с подписью kalimera-bucket: отказов не было.
        self.assertEqual(self.storage.refused, [])
        self.assert_alive_without_panic(server=server, client=client)


class BucketBothWaysTests(BucketStand):
    """Канал через бакет между версиями Xray: скачивание и отправка.

    tests/test_bucket_channel.py проверяет на настоящем Xray холодный резерв,
    «стук» и скачивание. Здесь тот же канал несёт данные в обе стороны.
    Хранилище отвечает по открытому HTTP.
    """

    def test_data_passes_both_ways_between_the_versions(self) -> None:
        server_binary, version, config = self.service()
        for client_binary in self.binaries:
            self.fresh_session()
            with self.subTest(server=version, client=xray_version(client_binary)):
                self.pass_data(server_binary, config, client_binary)


class BucketOverTlsTests(BucketStand):
    """Тот же канал, когда хранилище отвечает по HTTPS, как настоящее.

    С хранилищем по HTTPS служба на FRONT и ядро на устройстве - клиенты HTTP/2,
    а в Xray-core 26.12.22 клиент HTTP/2 хранилища заменён: он повторяет
    поведение Chromium, а с сервером без HTTP/2 переходит на HTTP/1.1. Перед
    имитацией S3 здесь стоит настоящий nginx с TLS: в одном тесте он согласует
    HTTP/2, в другом знает только HTTP/1.1. От выданных vless-user конфигурации
    отличаются адресом хранилища и отпечатком сертификата стенда в настройках
    TLS транспорта XDRIVE: сертификат самоподписанный.
    """

    def setUp(self) -> None:
        self.openssl = shutil.which("openssl")
        self.nginx = os.environ.get("KALIMERA_TEST_NGINX") or shutil.which("nginx") or "/usr/sbin/nginx"
        if self.openssl is None or not os.access(self.nginx, os.X_OK):
            self.skipTest("нужны openssl и nginx")
        super().setUp()
        self.cert, self.key = self.root / "storage.crt", self.root / "storage.key"
        # Ключ и сертификат хранилища создаются в тесте.
        subprocess.run(
            [self.openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
             "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", str(self.key), "-out", str(self.cert)],
            check=True, capture_output=True,
        )
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(self.cert.read_text(encoding="ascii"))).hexdigest()
        self.trust = {"security": "tls", "tlsSettings": {"pinnedPeerCertSha256": fingerprint}}
        self.fronts = 0

    def endpoint(self) -> str:
        self.tls_port = free_port()
        return f"https://127.0.0.1:{self.tls_port}"

    def start_storage_front(self, http2: bool) -> Path:
        """nginx с TLS перед имитацией S3; возвращает журнал запросов к хранилищу."""
        self.fronts += 1
        work = self.root / f"storage-{self.fronts}"
        work.mkdir()
        (work / "nginx.conf").write_text(
            "daemon off;\nmaster_process off;\n"
            f"pid {work}/nginx.pid;\nerror_log {work}/error.log;\n"
            "events { worker_connections 1024; }\n"
            "http {\n"
            f"    client_body_temp_path {work}/body;\n    proxy_temp_path {work}/proxy;\n"
            f"    fastcgi_temp_path {work}/fastcgi;\n    uwsgi_temp_path {work}/uwsgi;\n"
            f"    scgi_temp_path {work}/scgi;\n"
            "    log_format stand '$server_protocol $request_method $status';\n"
            f"    access_log {work}/access.log stand;\n"
            "    server {\n"
            f"        listen 127.0.0.1:{self.tls_port} ssl{' http2' if http2 else ''};\n"
            f"        ssl_certificate {self.cert};\n        ssl_certificate_key {self.key};\n"
            # Части канала больше предела nginx по умолчанию.
            "        client_max_body_size 0;\n"
            "        location / {\n"
            f"            proxy_pass http://127.0.0.1:{self.storage.port};\n"
            # Имя сервера входит в подпись запроса: до имитации оно доходит как есть.
            "            proxy_set_header Host $http_host;\n"
            "        }\n"
            "    }\n"
            "}\n", encoding="utf-8")
        command = [self.nginx, "-p", str(work), "-c", str(work / "nginx.conf")]
        check = subprocess.run([*command, "-t"], capture_output=True, text=True, check=False)
        self.assertEqual(check.returncode, 0, check.stderr)
        self.start(command, f"storage-{self.fronts}", self.tls_port)
        return work / "access.log"

    def carry(self, http2: bool) -> None:
        server_binary, version, config = self.service()
        config["inbounds"][0]["streamSettings"].update(self.trust)
        for client_binary in self.binaries:
            self.fresh_session()
            with self.subTest(server=version, client=xray_version(client_binary)):
                access = self.start_storage_front(http2)
                self.pass_data(server_binary, config, client_binary, self.trust)
                # Обе программы говорили с хранилищем по тому протоколу, который оно согласует:
                # читали, писали и удаляли части.
                requests = {tuple(line.split()[:2]) for line in access.read_text(encoding="utf-8").splitlines()}
                self.assertEqual({protocol for protocol, _method in requests}, {"HTTP/2.0" if http2 else "HTTP/1.1"})
                self.assertGreaterEqual({method for _protocol, method in requests}, {"GET", "PUT", "DELETE"})

    def test_data_passes_both_ways_with_the_storage_over_http2(self) -> None:
        self.carry(True)

    def test_data_passes_both_ways_with_the_storage_over_http1_only(self) -> None:
        self.carry(False)


class Stand(Programs, sub.Case):
    """Общая часть стендов основного пути: сертификаты, сайты, sing-box в роли ENTRY."""

    def setUp(self) -> None:
        self.find_binaries()
        self.openssl = shutil.which("openssl")
        if self.openssl is None:
            self.skipTest("нужен openssl")
        super().setUp()
        self.addCleanup(self.stop_all)
        self.site = Site()
        self.addCleanup(self.site.close)

    def certificate(self, *names: str) -> tuple[Path, Path, str]:
        """Самоподписанный сертификат на имена: файл, ключ и отпечаток SHA-256. Ключ создаётся в тесте."""
        stem = self.root / names[0].split(".")[0]
        cert, key = stem.with_suffix(".crt"), stem.with_suffix(".key")
        subprocess.run(
            [self.openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", f"/CN={names[0]}",
             "-addext", "subjectAltName=" + ",".join(f"DNS:{name}" for name in names),
             "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True,
        )
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text(encoding="ascii"))).hexdigest()
        return cert, key, fingerprint

    def secure_site(self, name: str, alpn: tuple = ()) -> Site:
        """Сайт с TLS на имя name."""
        cert, key, _fingerprint = self.certificate(name)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert), str(key))
        if alpn:
            context.set_alpn_protocols(list(alpn))
        served = Site(context)
        self.addCleanup(served.close)
        return served

    def start_entry(self, box: str, sites: list) -> dict:
        """sing-box со входом роли front_backend; что нужно знать о нём FRONT.

        Вход - из шаблона роли. На стенде другие адрес прослушивания (только
        127.0.0.1) и сервер, у которого REALITY берёт рукопожатие: вместо сайта в
        интернете - местный сервер TLS. Выходы, маршруты и DNS роли (метки
        маршрутизации, резолверы ENTRY) заменены прямым выходом к сайтам стенда.
        """

        def generated(*command: str) -> str:
            return subprocess.run([box, "generate", *command], capture_output=True, text=True, timeout=60,
                                  check=True).stdout

        keys = generated("reality-keypair")
        private, public = (re.search(rf"(?m)^{name}:\s*(\S+)", keys).group(1) for name in ("PrivateKey", "PublicKey"))
        facts = {"port": free_port(), "uuid": generated("uuid").strip(), "public": public,
                 "short_id": secrets.token_hex(8)}
        # Сайт-образец согласует ALPN, как настоящий: REALITY повторяет размеры записей
        # его рукопожатия, и в запись без ALPN собственный ответ ENTRY не помещается.
        decoy = self.secure_site(DECOY, ("h2", "http/1.1"))
        rendered = json.loads(perf.render(perf.FRONT_BACKEND, **{
            **perf.FRONT_BACKEND_VARS, "reality_fallback_port": facts["port"],
            "reality_fallback_front_client_uuid": facts["uuid"], "reality_fallback_dest": DECOY,
            "reality_fallback_dest_port": decoy.port, "reality_fallback_private_key": private,
            "reality_fallback_short_id": facts["short_id"]}))
        inbound = rendered["inbounds"][0]
        inbound["listen"] = "127.0.0.1"
        inbound["tls"]["reality"]["handshake"]["server"] = "127.0.0.1"
        config = {
            "log": {"level": "warn", "timestamp": True},
            "inbounds": [inbound],
            "outbounds": [{"type": "direct", "tag": "direct-exit"}],
            # Со стенда трафик выходит только к его сайтам.
            "route": {"final": "direct-exit", "rules": [
                {"ip_cidr": ["127.0.0.1/32"], "port": [served.port for served in sites], "outbound": "direct-exit"},
                {"network": ["tcp", "udp"], "action": "reject"}]},
        }
        path = self.root / "entry.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        checked = subprocess.run([box, "check", "-c", str(path)], capture_output=True, text=True, check=False)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        facts["process"] = self.start([box, "run", "-c", str(path)], "entry", facts["port"])
        return facts

    @staticmethod
    def entry_variables(entry: dict) -> dict:
        """Переменные шаблона FRONT о входе ENTRY: адрес, порт, ключ REALITY, пользователь."""
        return {"front_entry_address": "127.0.0.1", "front_entry_reality_port": entry["port"],
                "front_entry_reality_dest": DECOY, "front_entry_reality_public_key": entry["public"],
                "front_entry_reality_short_id": entry["short_id"],
                "front_entry_reality_front_client_uuid": entry["uuid"]}


class MainPathTests(Stand):
    """Профиль устройства -> nginx роли -> Xray FRONT -> сайт: данные идут в обе стороны."""

    SMALL = 300

    def setUp(self) -> None:
        super().setUp()
        self.nginx = os.environ.get("KALIMERA_TEST_NGINX") or shutil.which("nginx") or "/usr/sbin/nginx"
        if not os.access(self.nginx, os.X_OK):
            self.skipTest("нужен nginx")
        self.defaults = uplink.load_defaults()
        self.ns.update(PROFILE_SETS_FILE=self.root / "vless-profile-sets.json", BASE_CONFIG=self.root / "config.base.json")
        self.decryption, self.encryption = encryption_pair(self.binaries[0])
        self.settings = sub.settings(front_vless_encryption=self.encryption)
        self.cert, self.key, self.fingerprint = self.certificate(sub.ORIGIN, CDN)
        self.receive_list()
        self.token_name = self.token()

    def start_nginx(self, xray_port: int, tls_port: int, subscription_port: int) -> subprocess.Popen:
        """nginx с конфигурацией роли; другие только адреса прослушивания и журнал запросов."""
        work = self.root / f"nginx-{tls_port}"
        work.mkdir()
        text = site.nginx_config(
            False,
            front_origin_domain=sub.ORIGIN,
            front_origin_cert_path=str(self.cert),
            front_origin_key_path=str(self.key),
            front_xhttp_listen_port=xray_port,
            front_xhttp_path=self.settings["xhttp"]["path"],
            front_nginx_keepalive_requests=self.defaults["front_nginx_keepalive_requests"],
            front_nginx_large_client_header_buffers=self.defaults["front_nginx_large_client_header_buffers"],
            front_tunnel_subscription_active=True,
            front_tunnel_subscription_listen_port=subscription_port,
            front_tunnel_subscription_dir=str(self.sub),
            front_tunnel_subscription_open_dir=str(self.opened),
            front_tunnel_subscription_gate_port=free_port(),
            front_tunnel_subscription_headers=self.defaults["front_tunnel_subscription_headers"],
            front_tunnel_subscription_announce_include=str(work / "announce.conf"),
        )
        # Непривилегированный процесс не откроет 80 и 443; сервер подписки и так на 127.0.0.1.
        text = text.replace("listen 443 ssl http2;", f"listen 127.0.0.1:{tls_port} ssl http2;")
        text = text.replace("listen 80;", f"listen 127.0.0.1:{free_port()};")
        text = text.replace("    listen [::]:443 ssl http2;\n", "").replace("    listen [::]:80;\n", "")
        # Журнал запросов на FRONT выключен. На стенде по нему видно, какими запросами
        # шёл аплинк; на передачу данных он не влияет.
        self.assertEqual(text.count("    access_log off;\n"), 3)
        text = text.replace("    access_log off;\n", f"    access_log {work}/access.log stand;\n")
        (work / "site.conf").write_text(text, encoding="utf-8")
        (work / "nginx.conf").write_text(
            "daemon off;\nmaster_process off;\n"
            f"pid {work}/nginx.pid;\nerror_log {work}/error.log;\n"
            "events { worker_connections 1024; }\n"
            "http {\n"
            "    default_type application/octet-stream;\n"
            f"    client_body_temp_path {work}/body;\n    proxy_temp_path {work}/proxy;\n"
            f"    fastcgi_temp_path {work}/fastcgi;\n    uwsgi_temp_path {work}/uwsgi;\n"
            f"    scgi_temp_path {work}/scgi;\n"
            "    log_format stand '$server_port $server_protocol $request_method $status $content_length $uri';\n"
            f"    include {work}/site.conf;\n"
            "}\n",
            encoding="utf-8",
        )
        command = [self.nginx, "-p", str(work), "-c", str(work / "nginx.conf")]
        check = subprocess.run([*command, "-t"], capture_output=True, text=True, check=False)
        self.assertEqual(check.returncode, 0, check.stderr)
        self.access_log = work / "access.log"
        return self.start(command, "nginx", tls_port)

    def server_config(self, version: str, xray_port: int, subscription_port: int, entry: dict | None = None) -> dict:
        """Конфигурация FRONT: шаблон роли и пользователи от vless-user.

        С entry выход to-entry остаётся таким, каким его записал шаблон: он ведёт
        на sing-box стенда. Без entry выхода на ENTRY нет, и он заменён.
        """
        self.ns["BASE_CONFIG"].write_text(json.dumps(front_config(
            version, front_origin_domain=sub.ORIGIN, front_tunnel_subscription_active=True,
            front_tunnel_subscription_addresses=[], front_tunnel_subscription_listen_port=subscription_port,
            front_xhttp_listen_port=xray_port, front_vless_decryption=self.decryption,
            front_vless_encryption=self.encryption, **(self.entry_variables(entry) if entry else {}))),
            encoding="utf-8")
        config = json.loads(self.ns["render_active_config"](self.users))
        self.assertEqual([outbound["tag"] for outbound in config["outbounds"]], ["to-entry", "subscription"])
        if entry is None:
            # На стенде нет ENTRY: трафик выходит прямо к сайту на 127.0.0.1 и никуда больше.
            # Список правил назван так же, как шаблон назвал его для этой версии.
            name = rules_key(config["outbounds"][1]["settings"])
            config["outbounds"][0] = {"tag": "to-entry", "protocol": "freedom", "settings": {name: [
                {"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": str(self.site.port)},
                {"action": "block"}]}}
        # В роли журнал Xray выключен; на стенде в нём ищут сбои.
        config["log"] = {"loglevel": "warning"}
        return config

    def profile(self, tls_port: int) -> tuple[dict, int]:
        """Профиль -MAIN устройства с CDN и порт его входа SOCKS."""
        profile = self.ns["finished_profile"](self.ns["client_config"](sub.PHONE, self.settings), [], self.settings)
        proxy = profile["outbounds"][0]
        self.assertEqual((proxy["settings"]["address"], proxy["settings"]["port"]), (CDN, 443))
        # CDN на стенде нет: соединение идёт прямо к nginx, сертификату стенда профиль
        # доверяет по отпечатку. Имя сервера, ALPN, отпечаток TLS и XHTTP - как выданы.
        proxy["settings"].update(address="127.0.0.1", port=tls_port)
        proxy["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"] = self.fingerprint
        socks = free_port()
        profile["inbounds"][0]["port"] = socks
        profile["inbounds"][1]["port"] = free_port()
        return profile, socks

    def requests(self) -> list:
        """Запросы к пути XHTTP из журнала nginx: (порт, протокол, метод, код, длина тела)."""
        path = self.settings["xhttp"]["path"]
        lines = [line.split(" ", 5) for line in self.access_log.read_text(encoding="utf-8").splitlines()]
        return [tuple(line[:5]) for line in lines if len(line) == 6 and line[5].startswith(path)]

    def run_pair(self, server_binary: str, client_binary: str, box: str | None = None) -> None:
        """Поднять стенд для пары версий и провести по нему данные."""
        xray_port, tls_port, subscription_port = free_port(), free_port(), free_port()
        programs: dict = {}
        entry = None
        if box is not None:
            entry = self.start_entry(box, [self.site])
            programs["entry"] = entry["process"]
        programs["server"] = self.start_xray(
            server_binary, self.server_config(xray_version(server_binary), xray_port, subscription_port, entry),
            "server", xray_port)
        programs["nginx"] = self.start_nginx(xray_port, tls_port, subscription_port)
        profile, socks = self.profile(tls_port)
        programs["client"] = self.start_xray(client_binary, profile, "client", socks)
        names = tuple(programs)

        self.site.served = 0
        self.assert_data_both_ways(socks, self.site.port, names)
        # Много коротких соединений подряд: каждое - своя сессия XHTTP.
        self.assert_short_requests(socks, self.site.port, self.SMALL, names)
        self.assertEqual(self.site.served, 2 + self.SMALL)

        # Подписка: запрос к origin-домену на порт 443 изнутри туннеля Xray FRONT
        # отдаёт серверу nginx на 127.0.0.1 - выходом freedom с разрешающим правилом.
        try:
            with through_socks(socks, sub.ORIGIN, 443, 60) as raw, \
                    unverified().wrap_socket(raw, server_hostname=sub.ORIGIN) as sock:
                issued = exchange(sock, "GET", f"/{self.token_name}", host=sub.ORIGIN)
        except OSError as error:
            self.fail(f"подписка через туннель не получена: {error}{self.log(*names)}")
        self.assertEqual(issued, (self.sub / self.token_name).read_bytes())

        self.assert_alive_without_panic(**programs)
        # Аплинк шёл так, как его пропускает CDN: запросами GET без тела; клиент
        # говорил с nginx по HTTP/2, и ни один запрос не получил отказа.
        requests = self.requests()
        self.assertGreater(len(requests), self.UP // 16426 + self.SMALL)
        self.assertEqual({request[:4] for request in requests}, {(str(tls_port), "HTTP/2.0", "GET", "200")},
                         self.log(*names))
        self.assertEqual({request[4] for request in requests}, {"-"})

    def test_data_passes_both_ways_between_the_versions(self) -> None:
        server = self.binaries[0]
        for client in self.binaries:
            self.stop_all()
            with self.subTest(server=xray_version(server), client=xray_version(client)):
                self.run_pair(server, client)

    def test_whole_chain_from_the_profile_to_entry(self) -> None:
        # Конфигурация FRONT здесь не меняется вовсе, кроме портов и журнала: выход
        # to-entry ведёт на sing-box со входом роли front_backend.
        boxes = sing_box_binaries()
        if not boxes:
            self.skipTest("KALIMERA_TEST_SING_BOX не задан")
        server = self.binaries[0]
        for client in self.binaries:
            self.stop_all()
            with self.subTest(server=xray_version(server), client=xray_version(client),
                              entry=sing_box_version(boxes[0])):
                self.run_pair(server, client, boxes[0])


class EntryLegTests(Stand):
    """FRONT -> ENTRY: выход to-entry шаблона (REALITY, Vision) против sing-box со входом роли front_backend."""

    def test_reality_leg_carries_plain_and_tls_traffic(self) -> None:
        boxes = sing_box_binaries()
        if not boxes:
            self.skipTest("KALIMERA_TEST_SING_BOX не задан")
        secure = self.secure_site(SECURE)
        for box in boxes:
            for binary in self.binaries:
                self.stop_all()
                with self.subTest(front=xray_version(binary), entry=sing_box_version(box)):
                    entry = self.start_entry(box, [self.site, secure])
                    config = front_config(xray_version(binary), **self.entry_variables(entry))
                    # Выход - как его записал шаблон роли. Вместо входа XHTTP на стенде вход
                    # SOCKS: через него тест подаёт трафик прямо в Xray FRONT.
                    self.assertEqual([outbound["tag"] for outbound in config["outbounds"]], ["to-entry"])
                    self.assertEqual(config["outbounds"][0]["settings"]["flow"], "xtls-rprx-vision-udp443")
                    socks = free_port()
                    config["inbounds"] = [{"listen": "127.0.0.1", "port": socks, "protocol": "socks",
                                           "settings": {"auth": "noauth"}}]
                    config["log"] = {"loglevel": "warning"}
                    front = self.start_xray(binary, config, "front", socks)
                    names = ("front", "entry")
                    self.assert_data_both_ways(socks, self.site.port, names)
                    # Трафик с TLS внутри: по его записям Vision решает, когда перейти к
                    # прямой передаче.
                    self.assert_data_both_ways(socks, secure.port, names, unverified(), SECURE)
                    self.assert_alive_without_panic(front=front, entry=entry["process"])


if __name__ == "__main__":
    unittest.main()
