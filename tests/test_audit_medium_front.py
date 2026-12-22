"""Аудит 2026-12-22, второй проход: FRONT (vless-user и задачи роли front).

Каждый класс - одна находка аудита. В описании класса сказано, что было не так;
тесты выполняют настоящий код: команды vless-user целиком через main(), сценарии
оболочки из шаблонов и задач роли - в bash с подставными программами, сами
задачи роли - настоящим Ansible на этом компьютере.
"""

from __future__ import annotations

import contextlib
import copy
import fcntl
import io
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).parent))
import test_selective_proxy as proxy_base  # noqa: E402
import test_vless_batch as batch  # noqa: E402

ROOT = Path(__file__).parents[1]


class _WatchedInput(io.BytesIO):
    """stdin, который в момент чтения записывает, свободен ли общий замок."""

    def __init__(self, data: bytes, lock_is_free) -> None:
        super().__init__(data)
        self.lock_is_free = lock_is_free
        self.seen: list = []

    def read(self, size: int = -1) -> bytes:
        self.seen.append(self.lock_is_free())
        return super().read(size)


class Front02ReservesAreReadBeforeTheLockAndTheLockHasALimit(batch.Cascade):
    """FRONT-02. vless-user auto читал резервы под общим замком, а замок ждали без срока.

    Пока оператор не закончил ввод (vless-user auto ИМЯ -), пока висело соединение
    ssh или молчал файл-канал, на FRONT ждали все остальные команды vless-user:
    уборка открытых ссылок, сборка подписок, приём списка с ENTRY, sync из deploy
    и из самовосстановления, меню. Ждали молча и сколько угодно.
    """

    def setUp(self) -> None:
        super().setUp()
        self.lock_path = self.ns["LOCK_FILE"]

    def reserve_export(self) -> bytes:
        """Обычный профиль пользователя phone с FRONT резервного каскада."""
        reserve = batch.Cascade(methodName="run")
        reserve.setUp()
        self.addCleanup(reserve.doCleanups)
        reserve.settings = batch.reserve_settings()
        reserve.settings_file.write_text(json.dumps(reserve.settings), encoding="utf-8")
        code, out, err = reserve.run_main("export", "phone")
        self.assertEqual(code, 0, err)
        return out.encode("utf-8")

    def lock_is_free(self) -> bool:
        """Свободен ли сейчас общий замок: проба с другого описателя того же файла."""
        with open(self.lock_path, "a", encoding="utf-8") as probe:
            try:
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return False
            fcntl.flock(probe, fcntl.LOCK_UN)
            return True

    def run_reading(self, *argv: str, stdin: object) -> tuple[int, str, str]:
        """Как run_main, но stdin - свой объект: по нему видно, когда программа читает."""
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, encoding="utf-8", write_through=True)
        err = io.StringIO()
        with mock.patch.object(sys, "argv", ["vless-user", *argv]), mock.patch.object(sys, "stdin", stdin), \
                mock.patch.object(os, "geteuid", return_value=0), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err), mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": "plain"}):
            try:
                code = self.ns["main"]()
            except SystemExit as stop:
                code = stop.code
        out.flush()
        return code, raw.getvalue().decode("utf-8"), err.getvalue()

    def test_reserves_from_stdin_are_read_before_the_lock(self) -> None:
        watched = _WatchedInput(self.reserve_export(), self.lock_is_free)
        code, _out, err = self.run_reading("auto", "phone", "-",
                                           stdin=types.SimpleNamespace(isatty=lambda: False, buffer=watched))
        self.assertEqual(code, 0, err)
        # Раньше в момент чтения замок был уже взят: остальные команды ждали конца ввода.
        self.assertEqual(watched.seen, [True])
        # Сама команда делает то же, что и раньше: резерв запомнен.
        self.assertEqual(len(self.reserves()["phone"]), 1)

    def test_reserve_file_that_does_not_answer_is_opened_before_the_lock(self) -> None:
        # Файл-канал: открытие ждёт, пока другая сторона не начнёт писать.
        pipe = self.root / "reserve.fifo"
        os.mkfifo(pipe)
        data = self.reserve_export()
        seen: list = []

        def writer() -> None:
            with open(pipe, "wb") as output:
                seen.append(self.lock_is_free())
                output.write(data)

        thread = threading.Thread(target=writer, daemon=True)
        thread.start()
        code, _out, err = self.run_main("auto", "phone", str(pipe))
        thread.join(5)
        self.assertEqual(code, 0, err)
        self.assertEqual(seen, [True])
        self.assertEqual(len(self.reserves()["phone"]), 1)

    def test_forget_does_not_wait_for_input(self) -> None:
        class Untouched:
            def isatty(self) -> bool:
                return False

            @property
            def buffer(self) -> object:
                raise AssertionError("vless-user auto ИМЯ --forget не читает stdin")

        code, _out, err = self.run_reading("auto", "phone", "--forget", stdin=Untouched())
        self.assertEqual(code, 0, err)
        # Отказ в самой команде остаётся прежним и тоже ничего не читает.
        code, _out, err = self.run_reading("auto", "phone", "-", "--forget", stdin=Untouched())
        self.assertEqual(code, 2)
        self.assertIn("без файлов резервов", err)

    def test_refusals_of_auto_keep_their_messages(self) -> None:
        export = self.reserve_export()
        for argv, stdin, message in (
            (("auto", "ghost", "-"), export, "Пользователь ghost не найден"),
            (("auto", "phone"), b"", "нужен хотя бы один профиль резервного каскада"),
            (("auto", "phone", "-"), b"not json", "Профиль резерва - не JSON"),
            (("auto", "phone", "-", "-"), export, "Из stdin можно передать только один резерв"),
            (("auto", "phone", str(self.root / "missing.json")), b"", "Не удалось прочитать профиль резерва"),
        ):
            with self.subTest(argv=argv):
                code, _out, err = self.run_main(*argv, stdin=stdin)
                self.assertEqual(code, 2)
                self.assertIn(message, err)
        self.assertEqual(self.reserves(), {})

    def test_busy_lock_is_refused_after_the_wait_limit(self) -> None:
        self.ns["LOCK_WAIT_SECONDS"] = 1
        holder = open(self.lock_path, "a", encoding="utf-8")  # noqa: SIM115 - замок держится до конца теста
        self.addCleanup(holder.close)
        fcntl.flock(holder, fcntl.LOCK_EX)
        # Страховка для кода без срока ожидания: через пять секунд замок
        # освобождается, и тест заканчивается отказом, а не висит.
        release = threading.Timer(5, lambda: fcntl.flock(holder, fcntl.LOCK_UN))
        release.start()
        self.addCleanup(release.cancel)
        started = time.monotonic()
        code, out, err = self.run_main("list")
        waited = time.monotonic() - started
        # Раньше команда молча ждала, пока замок не освободится.
        self.assertEqual(code, 1, err)
        self.assertEqual(out, "")
        self.assertIn("Другая команда vless-user на этом сервере не закончилась за 1 с", err)
        self.assertIn("ничего не изменено", err)
        self.assertLess(waited, 4)
        # Замок освободился - та же команда выполняется.
        fcntl.flock(holder, fcntl.LOCK_UN)
        code, out, err = self.run_main("list")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.splitlines(), ["phone\tcdn", "tablet\tcdn"])

    def test_short_wait_for_another_command_is_still_a_wait(self) -> None:
        self.ns["LOCK_WAIT_SECONDS"] = 5
        holder = open(self.lock_path, "a", encoding="utf-8")  # noqa: SIM115 - замок снимает таймер
        self.addCleanup(holder.close)
        fcntl.flock(holder, fcntl.LOCK_EX)
        release = threading.Timer(0.5, lambda: fcntl.flock(holder, fcntl.LOCK_UN))
        release.start()
        self.addCleanup(release.cancel)
        code, out, err = self.run_main("list")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.splitlines(), ["phone\tcdn", "tablet\tcdn"])

    def test_timer_of_the_wait_does_not_outlive_it(self) -> None:
        before = signal.getsignal(signal.SIGALRM)
        code, _out, err = self.run_main("list")
        self.assertEqual(code, 0, err)
        self.assertEqual(signal.getsignal(signal.SIGALRM), before)
        # Заведённого таймера не осталось: alarm(0) возвращает остаток прежнего.
        self.assertEqual(signal.alarm(0), 0)
        self.assertTrue(self.lock_is_free())


class Front06FailedSealDoesNotKeepNginxOnTheOldCertificate(proxy_base.ShellCase):
    """FRONT-06. Сбой seal в deploy hook Certbot не давал Nginx перечитать новый сертификат.

    Hook первой командой сохранял сертификат в пакет секретов и при её сбое
    (занят замок пакета, нет места, пакет закрыт) завершался до nginx -t и
    reload. Nginx отдавал прежний сертификат до его истечения, а проверка
    здоровья смотрела на файл и оставалась зелёной.
    """

    HOOK = ROOT / "roles/front/templates/certbot-deploy-hook.sh.j2"
    TOOLS = ("nginx", "systemctl", "kalimera-secretctl")

    def setUp(self) -> None:
        super().setUp()
        quote = proxy_base.shlex.quote
        for name in self.TOOLS:
            tool = self.fakebin / name
            # Подставная программа записывает вызов и отказывает, если тест создал файл ИМЯ-fails.
            tool.write_text(
                "#!/usr/bin/env bash\n"
                f"printf '%s %s\\n' {name} \"$*\" >>{quote(str(self.calls))}\n"
                f"[[ ! -e {quote(str(self.dir / (name + '-fails')))} ]] || exit 7\n",
                encoding="utf-8")
            tool.chmod(0o755)

    def hook(self, secrets: bool = True):
        text = proxy_base.render(self.HOOK, runtime_secrets_enabled=secrets,
                                 runtime_secrets_ctl_path=str(self.fakebin / "kalimera-secretctl"))
        for program in ("/usr/sbin/nginx", "/usr/bin/systemctl"):
            self.assertIn(program + " ", text)
            text = text.replace(program + " ", str(self.fakebin / Path(program).name) + " ")
        path = self.dir / "hook.sh"
        path.write_text(text, encoding="utf-8")
        return self.execute(path)

    def calls_made(self) -> list:
        return self.calls.read_text(encoding="utf-8").splitlines()

    def test_failed_seal_still_reloads_nginx_and_is_reported(self) -> None:
        self.flag("kalimera-secretctl-fails")
        result = self.hook()
        # Раньше: единственный вызов - seal, Nginx новый сертификат не перечитывал.
        self.assertEqual(self.calls_made(), ["nginx -t", "systemctl reload nginx.service", "kalimera-secretctl seal"])
        # Certbot узнаёт о сбое по коду возврата и записывает его в свой журнал.
        self.assertEqual(result.returncode, 7, result.stderr)

    def test_renewal_reloads_nginx_then_seals(self) -> None:
        result = self.hook()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls_made(), ["nginx -t", "systemctl reload nginx.service", "kalimera-secretctl seal"])

    def test_broken_nginx_configuration_is_not_reloaded_but_the_certificate_is_sealed(self) -> None:
        # Новый порядок не должен дать обратной зависимости: сертификат сохраняется
        # в пакет и тогда, когда Nginx перечитать нельзя.
        self.flag("nginx-fails")
        result = self.hook()
        self.assertEqual(self.calls_made(), ["nginx -t", "kalimera-secretctl seal"])
        self.assertEqual(result.returncode, 7, result.stderr)

    def test_failed_reload_does_not_skip_the_seal(self) -> None:
        self.flag("systemctl-fails")
        result = self.hook()
        self.assertEqual(self.calls_made(), ["nginx -t", "systemctl reload nginx.service", "kalimera-secretctl seal"])
        self.assertEqual(result.returncode, 7, result.stderr)

    def test_server_without_the_secrets_bundle_only_reloads(self) -> None:
        result = self.hook(secrets=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls_made(), ["nginx -t", "systemctl reload nginx.service"])
        self.flag("systemctl-fails")
        self.assertEqual(self.hook(secrets=False).returncode, 7)


def load_yaml(path: str):
    return yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))


def walk_tasks(node):
    """Все задачи файла, где бы они ни лежали (block, rescue, always)."""
    if isinstance(node, list):
        for item in node:
            yield from walk_tasks(item)
    elif isinstance(node, dict):
        if "name" in node:
            yield node
        for key in ("block", "rescue", "always"):
            yield from walk_tasks(node.get(key))


def front_task(name: str) -> dict:
    found = [task for task in walk_tasks(load_yaml("roles/front/tasks/main.yml")) if task.get("name") == name]
    assert len(found) == 1, f"задача «{name}»: найдено {len(found)}"
    return found[0]


def task_shell(task: dict) -> str:
    body = task["ansible.builtin.shell"]
    return body["cmd"] if isinstance(body, dict) else body


def render_shell(text: str, **variables: object) -> str:
    """Сценарий задачи с подставленными переменными, как его получает bash."""
    return proxy_base.environment().from_string(text).render(**variables)


def run_front_tasks(tasks: list, variables: dict, fakebin: Path, workdir: Path) -> subprocess.CompletedProcess:
    """Выполнить задачи роли front настоящим Ansible на этом компьютере.

    Задачи передаются такими, какими лежат в roles/front/tasks/main.yml. Названия,
    порядок и listen обработчиков - из roles/front/handlers/main.yml, но вместо
    systemd каждый записывает своё название в handlers.log: по файлу видно, какие
    обработчики вызваны и в каком порядке.
    """
    playbook_bin = shutil.which("ansible-playbook")
    if playbook_bin is None or os.name == "nt":
        raise unittest.SkipTest("нужен ansible-playbook на Linux")
    log = shlex.quote(str(workdir / "handlers.log"))
    handlers = [{"name": handler["name"], "listen": handler["listen"],
                 "ansible.builtin.shell": f"echo {shlex.quote(handler['name'])} >>{log}"}
                for handler in load_yaml("roles/front/handlers/main.yml")]
    play = [{"hosts": "localhost", "connection": "local", "gather_facts": False, "vars": variables,
             "tasks": tasks, "handlers": handlers}]
    playbook = workdir / "play.yml"
    playbook.write_text(yaml.safe_dump(play, allow_unicode=True, sort_keys=False), encoding="utf-8")
    env = {**os.environ, "PATH": f"{fakebin}{os.pathsep}{os.environ['PATH']}", "ANSIBLE_NOCOLOR": "1",
           "ANSIBLE_FORCE_COLOR": "0"}
    env.pop("ANSIBLE_CONFIG", None)
    return subprocess.run([playbook_bin, "-i", "localhost,", str(playbook)], capture_output=True, text=True,
                          env=env, cwd=workdir, timeout=300, check=False)


def handlers_called(workdir: Path) -> list:
    log = workdir / "handlers.log"
    return log.read_text(encoding="utf-8").splitlines() if log.exists() else []


class Front04PackagesDoNotRefreshAptListsThemselves(unittest.TestCase):
    """FRONT-04. Установка пакетов FRONT сама обновляла списки apt.

    Роль common обновляет списки устойчиво: недоступные зеркала на установленном
    сервере - предупреждение. Задача роли front после этого запускала своё
    обновление (update_cache с cache_valid_time) и при тех же зеркалах
    останавливала deploy FRONT, хотя пакеты уже стояли. Сам модуль apt здесь не
    выполнить (нужны root и настоящий apt), поэтому проверяются задачи роли.
    """

    def test_package_task_relies_on_the_lists_refreshed_by_common(self) -> None:
        module = front_task("Установка: пакеты FRONT-релея")["ansible.builtin.apt"]
        self.assertIs(module["update_cache"], False)
        self.assertNotIn("cache_valid_time", module)
        # Остальное как было: те же пакеты и то же ожидание замка dpkg.
        self.assertEqual(module["name"], ["nginx", "certbot", "unzip"])
        self.assertEqual((module["state"], module["lock_timeout"]), ("present", 600))

    def test_no_apt_task_of_the_role_refreshes_the_lists(self) -> None:
        checked = 0
        for path in sorted((ROOT / "roles/front").rglob("*.yml")):
            for task in walk_tasks(yaml.safe_load(path.read_text(encoding="utf-8"))):
                for key in ("ansible.builtin.apt", "apt"):
                    module = task.get(key)
                    if not isinstance(module, dict):
                        continue
                    checked += 1
                    with self.subTest(task=task["name"]):
                        self.assertIsNot(module.get("update_cache"), True)
                        self.assertNotIn("cache_valid_time", module)
        self.assertGreaterEqual(checked, 1)

    def test_common_refreshes_the_lists_before_front_in_every_playbook(self) -> None:
        # На этом стоит правка: к задаче роли front списки уже обновлены.
        for playbook in ("playbooks/front.yml", "playbooks/site.yml"):
            with self.subTest(playbook=playbook):
                orders = []
                for play in load_yaml(playbook):
                    roles = [item["role"] if isinstance(item, dict) else item for item in play.get("roles") or []]
                    if "front" in roles:
                        orders.append(roles)
                self.assertEqual(len(orders), 1)
                self.assertLess(orders[0].index("common"), orders[0].index("front"))
        first = load_yaml("roles/common/tasks/main.yml")[0]
        self.assertEqual(first["ansible.builtin.include_tasks"], "apt-refresh.yml")


class Front05CdnOutageDoesNotStopAnEstablishedFront(proxy_base.ShellCase):
    """FRONT-05. Недоступный с FRONT CDN останавливал роль front в самом начале.

    Проверка DNS и TLS домена CDN была обязательной при каждом deploy. В аварии
    CDN на FRONT нельзя было применить ничего: ни запасной CDN, ни канал через
    бакет, ни обновление Xray. Попутно проверялась только цепочка сертификата, а
    не его имя: чужой действительный сертификат проверку проходил.
    """

    TASK = "Проверка DNS и TLS готового CDN-ресурса"
    WARNING = "Предупреждение: CDN-ресурс недоступен с FRONT"
    DOMAIN = "cdn.example.invalid"
    # Части предупреждения: что применено, чем закончится deploy, что с секретами,
    # что с обновлением, что делать.
    APPLIED = (f"Ресурс CDN {DOMAIN} недоступен с FRONT после шести попыток: имя ресурса не разрешается (DNS). "
               "Этот FRONT уже работал через этот CDN, поэтому его настройка продолжается: запасной CDN, канал "
               "через бакет и обновления применяются. Профили через основной CDN не работают, пока он не отвечает.")
    ENDS_WITH_AN_ERROR = ("Deploy при этом закончится ошибкой, если CDN не ответит к его концу: проверка состояния "
                          "считает этот CDN обязательным.")
    NOT_SEALED = ("Она остановит запуск до сохранения секретов: применённое на FRONT не попадёт в зашифрованный "
                  "пакет, и после перезагрузки FRONT вернётся прежнее состояние.")
    REPEAT = "Когда CDN ответит, повторите kalimera-deploy --resume."

    def setUp(self) -> None:
        super().setUp()
        self.settings = self.dir / "client-settings.json"
        log = shlex.quote(str(self.calls))
        state = shlex.quote(str(self.dir))
        for name, body in (
            ("sleep", ""),
            ("getent", f'echo "getent $*" >>{log}\n[[ ! -e {state}/dns-fails ]] || exit 2\n'
                       f"echo '203.0.113.10 STREAM {self.DOMAIN}'\n"),
            ("openssl", f'echo "openssl $*" >>{log}\ncat >/dev/null\n[[ ! -e {state}/tls-fails ]] || exit 1\n'),
        ):
            tool = self.fakebin / name
            tool.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
            tool.chmod(0o755)

    def known(self, modes: tuple = ("direct", "cdn"), domain: str = DOMAIN) -> None:
        """Настройки клиентских профилей, какими их оставил прошлый deploy."""
        self.settings.write_text(json.dumps({
            "schema": 1, "access_modes": list(modes),
            "domains": {"direct": "origin.example.invalid", "cdn": domain}}), encoding="utf-8")

    def probe(self, **extra: str) -> subprocess.CompletedProcess:
        """Сценарий задачи в bash; путь настроек, как в задаче, приходит через окружение."""
        script = self.dir / "probe.sh"
        script.write_text(render_shell(task_shell(front_task(self.TASK)), front_cdn_domain=self.DOMAIN),
                          encoding="utf-8")
        env = {**os.environ, "PATH": f"{self.fakebin}{os.pathsep}{os.environ['PATH']}",
               "FRONT_CLIENT_SETTINGS": str(self.settings), **extra}
        self.calls.write_text("", encoding="utf-8")
        return subprocess.run([self.bash, str(script)], capture_output=True, text=True, env=env, timeout=60,
                              check=False)

    def deploy(self, *variants: dict, **play: object) -> subprocess.CompletedProcess:
        """Проверка, её предупреждение и следующая задача роли - настоящим Ansible.

        variants - наборы переменных поверх обычных: предупреждение выполняется по
        разу с каждым, все в одном запуске. play - переменные всего запуска.
        """
        tasks = [task for task in walk_tasks(load_yaml("roles/front/tasks/main.yml"))
                 if task["name"] in (self.TASK, self.WARNING)]
        self.assertEqual(tasks[0]["name"], self.TASK)
        warnings = tasks[1:]
        if variants:
            warnings = [{**task, "vars": variant} for variant in variants for task in warnings]
        after = {"name": "Следующая задача роли", "ansible.builtin.debug": {"msg": "РОЛЬ ИДЁТ ДАЛЬШЕ"}}
        return run_front_tasks(
            [tasks[0], *warnings, after],
            {"front_relay_enabled": True, "front_cdn_state": "ready", "front_cdn_domain": self.DOMAIN,
             "front_vless_client_settings_path": str(self.settings),
             "front_access_modes": ["direct", "cdn"], "runtime_secrets_enabled": True, **play},
            self.fakebin, self.dir)

    @staticmethod
    def warnings_shown(result: subprocess.CompletedProcess) -> list:
        """Тексты предупреждения из вывода Ansible, в порядке задач."""
        return [text for text in re.findall(r'^\s+"msg": "(.*)"$', result.stdout, flags=re.MULTILINE)
                if "недоступен с FRONT" in text]

    def test_reachable_cdn_passes_and_the_name_in_the_certificate_is_checked(self) -> None:
        result = self.probe()
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        calls = self.calls.read_text(encoding="utf-8").splitlines()
        self.assertEqual(calls[0], f"getent ahostsv4 {self.DOMAIN}")
        self.assertEqual(len(calls), 2)
        handshake = calls[1].split()
        self.assertEqual(handshake[:6], ["openssl", "s_client", "-connect", f"{self.DOMAIN}:443", "-servername",
                                         self.DOMAIN])
        self.assertIn("-verify_return_error", handshake)
        # Раньше имя не сверялось: проходил любой действительный сертификат.
        self.assertIn("-verify_hostname", handshake)
        self.assertEqual(handshake[handshake.index("-verify_hostname") + 1], self.DOMAIN)

    def test_outage_is_a_warning_code_only_where_this_cdn_already_worked(self) -> None:
        cases = (
            # (что записано прошлым deploy, что не отвечает, код, причина в сообщении)
            (None, "dns-fails", 1, "имя ресурса не разрешается (DNS)"),
            (None, "tls-fails", 1, "TLS-рукопожатие или проверка сертификата не прошли"),
            ((("direct", "cdn"), self.DOMAIN), "dns-fails", 3, "имя ресурса не разрешается (DNS)"),
            ((("cdn",), self.DOMAIN), "tls-fails", 3, "TLS-рукопожатие или проверка сертификата не прошли"),
            # Другой домен CDN или CDN ещё не включён: это первое подключение.
            ((("direct", "cdn"), "old-cdn.example.invalid"), "dns-fails", 1, "(DNS)"),
            ((("direct",), self.DOMAIN), "tls-fails", 1, "TLS"),
            ((("direct",), ""), "dns-fails", 1, "(DNS)"),
        )
        for saved, broken, code, reason in cases:
            with self.subTest(saved=saved, broken=broken):
                self.settings.unlink(missing_ok=True)
                if saved is not None:
                    self.known(*saved)
                for name in ("dns-fails", "tls-fails"):
                    self.flag(name, name == broken)
                result = self.probe()
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertIn(f"Ресурс CDN {self.DOMAIN} недоступен с FRONT после шести попыток: ", result.stderr)
                self.assertIn(reason, result.stderr)
                # Попыток по-прежнему шесть.
                self.assertEqual(len(self.call_lines("getent ")), 6)

    def test_unreadable_settings_keep_the_check_mandatory(self) -> None:
        self.flag("dns-fails")
        for content in ("", "не JSON", "[]", '{"access_modes": "cdn"}', '{"domains": {"cdn": "%s"}}' % self.DOMAIN):
            with self.subTest(content=content):
                self.settings.write_text(content, encoding="utf-8")
                self.assertEqual(self.probe().returncode, 1)

    def test_established_front_gets_a_warning_and_the_role_goes_on(self) -> None:
        self.known()
        self.flag("dns-fails")
        result = self.deploy()
        # Раньше роль останавливалась на этой задаче.
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"Ресурс CDN {self.DOMAIN} недоступен с FRONT после шести попыток: "
                      "имя ресурса не разрешается (DNS).", result.stdout)
        self.assertIn("Этот FRONT уже работал через этот CDN, поэтому его настройка продолжается", result.stdout)
        self.assertIn("РОЛЬ ИДЁТ ДАЛЬШЕ", result.stdout)

    def test_first_connection_of_the_cdn_still_stops_the_role(self) -> None:
        self.flag("tls-fails")
        result = self.deploy()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("TLS-рукопожатие или проверка сертификата не прошли", result.stdout)
        self.assertNotIn("РОЛЬ ИДЁТ ДАЛЬШЕ", result.stdout)
        self.assertNotIn("уже работал через этот CDN", result.stdout)

    def test_reachable_cdn_gives_no_warning(self) -> None:
        self.known()
        result = self.deploy()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # Задача предупреждения пропущена: её текста в выводе нет.
        self.assertNotIn("после шести попыток", result.stdout)
        self.assertNotIn("уже работал через этот CDN", result.stdout)
        self.assertIn("РОЛЬ ИДЁТ ДАЛЬШЕ", result.stdout)

    def test_the_warning_says_how_this_deploy_ends(self) -> None:
        """Предупреждение обещало меньше, чем происходит дальше.

        В нём было «проверка состояния в конце deploy сообщит об этом», и в аварии
        это читалось как «deploy пройдёт». Проверка состояния считает CDN
        обязательным: deploy заканчивается ошибкой, а обновление, которое установщик
        проверяет сам, откатывается.
        """
        self.known()
        self.flag("dns-fails")
        result = self.deploy(
            # Установщик: проверка состояния идёт отдельным шагом, после сохранения
            # секретов. Значение - строка, как её передаёт ключ -e ИМЯ=false.
            {"awg_health_run_during_deploy": "false"},
            # Playbook без установщика: проверка состояния внутри него, до сохранения секретов.
            {},
            # То же на сервере без зашифрованного пакета: пропадать при перезагрузке нечему.
            {"runtime_secrets_enabled": False},
            # CDN в этом запуске выключают: проверка состояния к нему не обращается.
            {"front_access_modes": ["direct"]},
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.warnings_shown(result), [
            f"{self.APPLIED} {self.ENDS_WITH_AN_ERROR} {self.REPEAT}",
            f"{self.APPLIED} {self.ENDS_WITH_AN_ERROR} {self.NOT_SEALED} {self.REPEAT}",
            f"{self.APPLIED} {self.ENDS_WITH_AN_ERROR} {self.REPEAT}",
            self.APPLIED,
        ])
        self.assertNotIn("сообщит об этом", result.stdout)
        # Обновление с автоматическим откатом до предупреждения не доходит (см. ниже).
        self.assertNotIn("--update-xray", result.stdout)

    def test_update_with_automatic_rollback_keeps_the_check_mandatory(self) -> None:
        """Обновление Xray при молчащем CDN применялось бы и сразу откатывалось.

        Роль на работавшем FRONT шла дальше с предупреждением, а проверка в конце
        deploy считает CDN обязательным: установщик откатывал только что
        установленное, Xray перезапускался дважды. В запуске с автоматическим
        откатом проверка CDN обязательна, как раньше: роль останавливается до
        изменений на FRONT.
        """
        self.known()
        self.flag("dns-fails")
        # Сама проверка: код 1 вместо 3, причина названа.
        result = self.probe(FRONT_CDN_CHECK_REQUIRED="1")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("имя ресурса не разрешается (DNS)", result.stderr)
        self.assertEqual(self.probe(FRONT_CDN_CHECK_REQUIRED="0").returncode, 3)
        # Роль с переменной установщика: остановка, предупреждения и следующих задач нет.
        result = self.deploy(front_cdn_check_required=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("имя ресурса не разрешается (DNS)", result.stdout)
        self.assertNotIn("РОЛЬ ИДЁТ ДАЛЬШЕ", result.stdout)
        self.assertNotIn("уже работал через этот CDN", result.stdout)
        # Значение по умолчанию оставляет обычный deploy прежним.
        self.assertIs(load_yaml("roles/front/defaults/main.yml")["front_cdn_check_required"], False)
        # С отвечающим CDN переменная ничего не меняет.
        self.flag("dns-fails", False)
        result = self.deploy(front_cdn_check_required=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("РОЛЬ ИДЁТ ДАЛЬШЕ", result.stdout)

    def test_the_warning_describes_the_checks_as_they_are(self) -> None:
        # На этом стоит текст предупреждения. Изменилось что-то из перечисленного -
        # изменился и конец deploy при молчащем CDN: текст надо привести к нему.
        def strict_checks(tasks) -> list:
            """Задачи, которые запускают awg-health --strict."""
            commands = ((task, task.get("ansible.builtin.command")) for task in walk_tasks(tasks))
            return [task for task, command in commands
                    if isinstance(command, dict) and "--strict" in command.get("argv", [])]

        health = (ROOT / "roles/health/templates/awg-health.sh.j2").read_text(encoding="utf-8")
        # Проверка состояния считает CDN обязательным (check, а не check_minor).
        self.assertRegex(health, r"(?m)^check 'TLS endpoint CDN доступен' ")
        # Установщик запускает её отдельным шагом, и код 1 останавливает deploy.
        strict = strict_checks(load_yaml("playbooks/verify.yml")[0]["tasks"])
        self.assertEqual(len(strict), 1)
        self.assertIn("rc not in [0, 3]", strict[0]["failed_when"])
        # Внутри playbook та же проверка идёт в роли health, если её не выключили...
        stage = strict_checks(load_yaml("roles/health/tasks/main.yml"))
        self.assertEqual(len(stage), 1)
        self.assertIn("awg_health_run_during_deploy", str(stage[0]["when"]))
        self.assertIs(load_yaml("roles/health/defaults/main.yml")["awg_health_run_during_deploy"], True)
        # ...а установщик её там выключает: к его проверке секреты уже сохранены.
        installer = (ROOT / "scripts/lib/interactive_deploy.py").read_text(encoding="utf-8")
        self.assertIn('"awg_health_run_during_deploy": False', installer)
        self.assertNotIn('"awg_health_run_during_deploy": True', installer)
        # Роль front и её проверка состояния стоят в site.yml раньше сохранения секретов.
        plays = load_yaml("playbooks/site.yml")
        roles = [[item["role"] if isinstance(item, dict) else item for item in play.get("roles") or []]
                 for play in plays]
        front = next(index for index, names in enumerate(roles) if "front" in names)
        sealing = next(index for index, names in enumerate(roles) if "runtime_secrets" in names)
        self.assertLess(roles[front].index("front"), roles[front].index("health"))
        self.assertLess(front, sealing)


class Front03InterruptedXrayUpdateIsNoticed(proxy_base.ShellCase):
    """FRONT-03. Прерванный deploy при смене версии Xray оставлял службу на прежнем бинарнике.

    Перезапуск после замены бинарника и юнита - обработчик в конце роли. Если
    роль обрывалась раньше, повторный deploy файлы уже не менял, а страховочная
    проверка сравнивала со временем запуска службы только config.json. Xray
    работал на старой версии, deploy и проверка состояния сообщали об успехе.
    Бинарник к тому же копируется со временем файла из архива выпуска: по
    времени содержимого новый бинарник выглядит старше запуска службы.
    """

    TASK = "Проверка: Xray-core запущен с нынешней конфигурацией"
    BUCKET_TASK = "Проверка: служба канала через бакет запущена с нынешней конфигурацией"
    RELOAD = "Перезагрузить модули systemd для Xray-core FRONT"
    RESTART = "Перезапустить Xray-core FRONT"
    BUCKET_RESTART = "Перезапустить Xray канала через бакет"
    RELEASED = 1793430000  # время файла в архиве выпуска: задолго до запуска службы

    def setUp(self) -> None:
        super().setUp()
        self.units = self.dir / "units"
        self.units.mkdir()
        self.config = self.dir / "config.json"
        self.bucket_config = self.dir / "bucket.json"
        self.binary = self.dir / "xray"
        self.unit = self.units / "xray.service"
        for path in (self.config, self.bucket_config, self.binary, self.unit):
            path.write_text("прежний\n", encoding="utf-8")
        state = shlex.quote(str(self.dir))
        tool = self.fakebin / "systemctl"
        # show печатает время запуска службы из файла started, is-active отвечает по файлу bucket-active.
        tool.write_text(
            "#!/usr/bin/env bash\n"
            'case "$1" in\n'
            f"    show) cat {state}/started ;;\n"
            f"    is-active) [[ -e {state}/bucket-active ]] ;;\n"
            "esac\n", encoding="utf-8")
        tool.chmod(0o755)
        self.variables = {
            "front_relay_enabled": True, "front_bucket_active": True,
            "front_systemctl_path": str(tool), "front_xray_service_name": "xray.service",
            "front_xray_config_path": str(self.config), "front_xray_binary_path": str(self.binary),
            "front_bucket_service_name": "kalimera-bucket.service",
            "front_bucket_config_path": str(self.bucket_config),
        }
        self.started = self.start_service()

    def start_service(self) -> int:
        """Служба запущена сейчас: все уже лежащие файлы не новее её запуска."""
        started = int(time.time())
        (self.dir / "started").write_text(f"@{started}\n", encoding="utf-8")
        return started

    def replace_after_start(self, path: Path, content_time: int | None = None) -> None:
        """Файл заменён после запуска службы, как это делает Ansible: новый файл под прежним именем.

        content_time - время содержимого, которое модуль copy переносит с исходного файла.
        """
        while time.time() < self.started + 1.1:
            time.sleep(0.05)
        fresh = path.with_name(path.name + ".new")
        fresh.write_text("новый\n", encoding="utf-8")
        if content_time is not None:
            os.utime(fresh, (content_time, content_time))
        os.replace(fresh, path)

    def task(self, name: str) -> dict:
        """Задача роли; каталог юнитов systemd в ней - временный."""
        task = copy.deepcopy(front_task(name))
        cmd = task["ansible.builtin.shell"]["cmd"]
        task["ansible.builtin.shell"]["cmd"] = cmd.replace("/etc/systemd/system/", f"{self.units}/")
        return task

    def check(self, name: str = TASK) -> subprocess.CompletedProcess:
        """Сценарий проверки в bash."""
        script = self.dir / "check.sh"
        script.write_text(render_shell(task_shell(self.task(name)), **self.variables), encoding="utf-8")
        return self.execute(script)

    def verdict(self, name: str = TASK) -> str:
        result = self.check(name)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        return result.stdout.strip()

    def test_service_started_after_its_files_is_left_alone(self) -> None:
        self.assertEqual(self.verdict(), "")
        self.flag("bucket-active")
        self.assertEqual(self.verdict(self.BUCKET_TASK), "")

    def test_binary_replaced_after_the_start_is_noticed(self) -> None:
        # Раньше бинарник не сравнивался вовсе. Время его содержимого - из архива
        # выпуска, намного раньше запуска службы: по нему замена не видна.
        self.replace_after_start(self.binary, self.RELEASED)
        self.assertLess(self.binary.stat().st_mtime, self.started)
        self.assertEqual(self.verdict(), "stale")

    def test_unit_replaced_after_the_start_is_noticed(self) -> None:
        self.replace_after_start(self.unit)
        self.assertEqual(self.verdict(), "stale")

    def test_configuration_replaced_after_the_start_is_noticed_as_before(self) -> None:
        self.replace_after_start(self.config)
        self.assertEqual(self.verdict(), "stale")

    def test_stopped_service_and_missing_unit_are_not_a_reason_to_restart(self) -> None:
        self.replace_after_start(self.binary, self.RELEASED)
        # Служба не запущена: её запустит следующая задача роли.
        for answer in ("\n", "@0\n", "n/a\n"):
            with self.subTest(answer=answer):
                (self.dir / "started").write_text(answer, encoding="utf-8")
                self.assertEqual(self.verdict(), "")
        # Файла юнита ещё нет (его ставит следующая задача): остальные файлы сравниваются.
        self.started = self.start_service()
        self.unit.unlink()
        self.assertEqual(self.verdict(), "")
        self.replace_after_start(self.config)
        self.assertEqual(self.verdict(), "stale")

    def test_bucket_service_notices_the_replaced_binary_too(self) -> None:
        self.replace_after_start(self.binary, self.RELEASED)
        # Остановленную службу канала (холодный резерв) проверка не трогает.
        self.assertEqual(self.verdict(self.BUCKET_TASK), "")
        self.flag("bucket-active")
        # Раньше сравнивалось время содержимого бинарника, и замена была не видна.
        self.assertEqual(self.verdict(self.BUCKET_TASK), "stale")

    def test_rerun_after_an_interrupted_update_restarts_xray(self) -> None:
        tasks = [self.task(self.TASK), self.task(self.BUCKET_TASK)]
        self.flag("bucket-active")
        result = run_front_tasks(tasks, self.variables, self.fakebin, self.dir)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(handlers_called(self.dir), [])
        # Прошлый deploy заменил бинарник и оборвался до обработчиков; этот его уже не меняет.
        self.replace_after_start(self.binary, self.RELEASED)
        result = run_front_tasks(tasks, self.variables, self.fakebin, self.dir)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # Раньше не вызывался ни один обработчик: Xray оставался на прежнем бинарнике.
        self.assertEqual(handlers_called(self.dir), [self.RELOAD, self.RESTART, self.BUCKET_RESTART])


if __name__ == "__main__":
    unittest.main()
