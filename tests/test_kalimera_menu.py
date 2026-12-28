"""Меню действий kalimera.

Требование владельца: управление каскадом должно быть простым и понятным, без
запоминания команд, и со всеми серверами с ENTRY - не теряя ни одной возможности.
Меню спрашивает параметры и запускает прежние команды. Здесь проверяется, что:

- каждое действие меню - команда, которую примет шлюз нужного сервера (и канал
  ENTRY, если сервер другой), с любыми ответами на вопросы меню;
- в меню есть каждая команда оболочки и каждый флаг deploy своей роли;
- пароль sudo спрашивается там же, где его спрашивает оболочка;
- сценарии: единый список устройств, новое устройство, профиль с резервом,
  «куда идёт сайт» и «направить иначе».
"""

from __future__ import annotations

import atexit
import importlib.util
import io
import itertools
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import test_kalimera_remote as remote  # noqa: E402
import test_status_screen as status  # noqa: E402

ROOT = Path(__file__).parents[1]
MENU = ROOT / "roles" / "terminal" / "files" / "kalimera-menu.py"
SHELL_TOOLS = ROOT / "roles" / "terminal" / "templates" / "kalimera-shell-tools.sh.j2"
TERMINAL_TASKS = ROOT / "roles" / "terminal" / "tasks" / "main.yml"
BASH = shutil.which("bash")


def load() -> object:
    spec = importlib.util.spec_from_file_location("kalimera_menu_under_test", MENU)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


menu_module = load()
GATEWAY, PASSWORD = menu_module.GATEWAY, menu_module.PASSWORD_GATEWAY
OPEN = ["sudo", "-n", GATEWAY]
ROLES = ("entry", "exit", "front")
FEATURE_KEYS = ("standby_exit", "cold_standby", "loss_switch", "reverse_probe", "fallback_transport",
                "ssh_transport", "size_masking",
                "dns_signature", "dns_via_exit", "exit_warp", "proxy_configured", "soax_auto",
                "proxy_refusal_fallback", "telegram", "front_site")


def data(role: str, **changes: object) -> dict:
    """Сведения kalimera-status --menu-data настоящей программы с изменёнными признаками."""
    value = status.Server(role).namespace["menu_data"]()
    value["config"].update(changes)
    return json.loads(json.dumps(value))


TIER_GATEWAYS: dict = {}
TIER_ANSWERS: dict = {}


def gateway_tier(role: str, argv: list) -> str:
    """Уровень местной команды: ответ настоящего шлюза роли на вопрос --tier."""
    if os.name == "nt" or BASH is None:
        return ""
    key = (role, tuple(argv))
    if key not in TIER_ANSWERS:
        if role not in TIER_GATEWAYS:
            directory = tempfile.mkdtemp(prefix="kalimera-menu-tier-")
            atexit.register(shutil.rmtree, directory, ignore_errors=True)
            TIER_GATEWAYS[role] = remote.FakeGateway(Path(directory), role)
        TIER_ANSWERS[key] = TIER_GATEWAYS[role].run("--tier", *argv).stdout.decode("utf-8", "replace").strip()
    return TIER_ANSWERS[key]


class FakeRunner:
    """Записывает запуски; отвечает заранее заданным выводом."""

    def __init__(self, root: bool = False, role: str = "entry") -> None:
        self.lines: list = []
        self.data: list = []
        self.outputs: dict = {}
        self.is_root = root
        # Роль сервера: от неё зависит ответ шлюза об уровне команды.
        self.role = role
        self.remote = remote.program("front")
        # Карта каскада (kalimera-status --cascade --json): None - сервер её ещё
        # не умеет. Служебный запрос карты в список запусков не входит.
        self.cascade: dict | None = None
        self.cascade_requests = 0

    def run(self, line: list, capture: bool = False, data: bytes | None = None, timeout: float | None = None) -> tuple:
        if self.command(line) == ["kalimera-status", "--cascade", "--json"]:
            self.cascade_requests += 1
            if self.cascade is None:
                return 2, "", "Использование: kalimera-status"
            if isinstance(self.cascade, tuple):
                return self.cascade
            return 0, json.dumps(self.cascade, ensure_ascii=False), ""
        self.lines.append(list(line))
        self.data.append(data)
        return self.outputs.get(tuple(self.command(line)), (0, "", ""))

    def classify(self, argv: list) -> str:
        verdict = self.remote["classify"](argv) if self.remote["valid_arguments"](argv) else None
        return verdict[0] if verdict else "refused"

    def tier(self, argv: list) -> str:
        return gateway_tier(self.role, argv)

    def root(self) -> bool:
        return self.is_root

    def password_gateway(self) -> bool:
        return True

    def remote_installed(self) -> bool:
        return True

    @staticmethod
    def command(line: list) -> list:
        """Аргументы шлюза: без sudo и имени шлюза."""
        for prefix in (OPEN, ["sudo", PASSWORD], [GATEWAY], [PASSWORD]):
            if line[:len(prefix)] == prefix:
                return line[len(prefix):]
        return line


class Screen:
    """Меню с подставным вводом: ответы по очереди, затем конец ввода."""

    def __init__(self, role: str, answers: list, width: int = 99, root: bool = False, **changes: object) -> None:
        self.runner = FakeRunner(root, role)
        self.stream = io.StringIO()
        self.answers = list(answers)
        self.prompts: list = []
        ui = menu_module.KalimeraUi(stream=self.stream, fancy=False, width=width)
        self.session = menu_module.Session(data(role, **changes), self.runner)
        self.menu = menu_module.Menu(self.session, ui=ui, reader=self.read)

    def read(self, prompt: str) -> str:
        self.prompts.append(prompt)
        if not self.answers:
            raise EOFError
        return self.answers.pop(0)

    def run(self) -> "Screen":
        self.menu.open(menu_module.build_tree(self.session))
        return self

    @property
    def text(self) -> str:
        return self.stream.getvalue()

    @property
    def commands(self) -> list:
        return [self.runner.command(line) for line in self.runner.lines]


def titles(node: object) -> list:
    return [child.title for child in node.children]


def number(node: object, title: str) -> str:
    """Номер пункта с таким началом названия."""
    found = [index for index, child in enumerate(node.children, 1) if child.title.startswith(title)]
    assert len(found) == 1, (title, titles(node))
    return str(found[0])


def path_keys(session: object, *names: str) -> list:
    """Ответы, которые ведут к пункту по названиям разделов."""
    node = menu_module.build_tree(session)
    keys = []
    for name in names:
        keys.append(number(node, name))
        node = node.children[int(keys[-1]) - 1]
    return keys


TEXT_SAMPLES = ("phone", "203.0.113.7", "203.0.113.0/24", "dns.example.net", "1.1.1.1,1.0.0.1", "02:20",
                "Asia/Manila", "ru", "SHA256:" + "A" * 43, "/dns-query",
                "1.1.1.1:cloudflare-dns.com,9.9.9.9:dns.quad9.net")


def samples(question: object) -> list:
    kind = question.kind
    if kind == "domain":
        return ["example.com"]
    if kind == "domains":
        return [["example.com", "sub.example.org"]]
    if kind == "names":
        return [["phone", "tablet"], ["phone"]]
    if kind == "yes":
        return [True, False]
    if kind == "number":
        first = question.default if question.default not in (None, "") else max(question.low, 1)
        return [first, question.high] + ([""] if question.optional else [])
    if kind == "choice":
        return [value for value, _label in question.options]
    if kind == "multi":
        values = [value for value, _label in question.options]
        return [[values[0]], values[:2], [values[-1]]]
    found = [text for text in TEXT_SAMPLES if question.pattern is None or question.pattern.fullmatch(text)]
    assert found, question.key
    return found[:1]


def variants(node: object) -> list:
    """Командные строки пункта при разных ответах: каждый вопрос перебирается по очереди."""
    questions = list(node.ask)
    base = {question.key: samples(question)[0] for question in questions}
    answer_sets = [base]
    for question in questions:
        for value in samples(question)[1:]:
            answer_sets.append(dict(base, **{question.key: value}))
    lines = []
    for answers in answer_sets:
        argv = node.command(answers) if callable(node.command) else menu_module.expand(node.command, answers)
        if argv not in lines:
            lines.append(argv)
    return lines


def leaves(session: object) -> list:
    """Все действия меню, включая меню устройств: [(путь, пункт)]."""
    found = menu_module.walk(menu_module.build_tree(session))
    if session.vless:
        found += menu_module.walk(menu_module.vless_device_menu("phone", session), ("Устройства", "phone"))
        found += menu_module.walk(menu_module.vless_device_menu("phone", session, False), ("Устройства", "без подписки"))
    if session.entry:
        found += menu_module.walk(menu_module.awg_device_menu("phone", session), ("Устройства", "phone"))
    return found


FLOW_COMMANDS = {
    # Сценарии запускают команды сами: что именно - проверяют тесты сценариев ниже.
    "route_flow": ["domain-route --json example.com"],
}


class TreeTests(unittest.TestCase):
    def sessions(self) -> list:
        found = []
        for role in ROLES:
            found.append(menu_module.Session(data(role, spare_cdn=True), FakeRunner()))
            found.append(menu_module.Session(data(role, **dict.fromkeys(FEATURE_KEYS, False), front_present=False,
                                                  mobile_available=False, legacy_available=False), FakeRunner()))
        entry = data("entry", **dict.fromkeys(FEATURE_KEYS, False))
        entry["config"].update(standby_exit=True, proxy_configured=True, front_present=True)
        found.append(menu_module.Session(entry, FakeRunner()))
        return found

    def test_every_item_is_a_section_an_action_a_scenario_or_a_note(self) -> None:
        for session in self.sessions():
            def check(node: object, path: tuple) -> None:
                kinds = [bool(node.children), node.command is not None, node.flow is not None, bool(node.text)]
                self.assertEqual(sum(kinds), 1, (path, node.title))
                names = titles(node)
                self.assertEqual(len(names), len(set(names)), (path, names))
                for child in node.children:
                    check(child, path + (child.title,))

            tree = menu_module.build_tree(session)
            for top in tree.children:
                check(top, (top.title,))
            self.assertLessEqual(len(tree.children), 10)
            for _path, node in leaves(session):
                if node.command is not None:
                    self.assertTrue(node.shown_command(), node.title)
                    self.assertNotIn("{", node.shown_command(), node.title)

    def test_roles_see_their_own_sections(self) -> None:
        tops = {role: titles(menu_module.build_tree(menu_module.Session(data(role), FakeRunner()))) for role in ROLES}
        self.assertEqual(tops["entry"], [
            "Состояние и проверка", "Устройства", "Сайты и маршруты", "Выход в интернет", "DNS",
            "Обновление и обслуживание", "Функции каскада", "FRONT", "Безопасность и уведомления",
            "Как устроено меню",
        ])
        self.assertEqual(tops["front"], ["Состояние и проверка", "Устройства", "Обновление и обслуживание",
                                         "Безопасность и уведомления", "Как устроено меню"])
        self.assertEqual(tops["exit"], ["Состояние и проверка", "Выход в интернет", "Обновление и обслуживание",
                                        "Безопасность и уведомления", "Как устроено меню"])
        bare = menu_module.Session(data("entry", **dict.fromkeys(FEATURE_KEYS, False), front_present=False),
                                   FakeRunner())
        self.assertNotIn("FRONT", titles(menu_module.build_tree(bare)))
        commands = {text.split()[0] for _path, node in leaves(bare)
                    for text in node.shown_command().split(" · ") if text}
        for absent in ("vless-user", "proxy-domain", "exit-warp", "exit-path", "soax-auto", "client-direct",
                       "warp-bypass", "ru-proxy", "kalimera-on"):
            self.assertNotIn(absent, commands)
        self.assertLessEqual({"vpn-user", "se-domain", "domain-route", "kalimera-deploy", "dns-status"}, commands)

    @unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
    def test_usual_exit_can_be_the_fastest_path(self) -> None:
        session = menu_module.Session(data("entry", standby_exit=True), FakeRunner())
        found = [node for _path, node in leaves(session) if node.title == "Выбрать обычный EXIT"]
        self.assertEqual(len(found), 1)
        self.assertEqual(
            variants(found[0]),
            [["exit-path", "prefer", "primary"], ["exit-path", "prefer", "standby"], ["exit-path", "prefer", "auto"]],
        )

    def test_every_action_is_a_command_its_server_accepts(self) -> None:
        # С любыми ответами на вопросы меню команда проходит настоящий шлюз того
        # сервера, где выполняется; команду другого сервера знает и канал ENTRY.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gateways = {(role, tier): remote.FakeGateway(root, role, tier)
                        for role in ROLES for tier in ("open", "password")}
            classify = FakeRunner().classify
            checked = 0
            for session in self.sessions():
                for path, node in leaves(session):
                    if node.command is None:
                        continue
                    if node.where in ("local", "front"):
                        places = [node.where]
                    else:
                        places = [code for code, _title in (session.exits() if node.where == "exit"
                                                            else session.servers())]
                    for argv in variants(node):
                        for where in places:
                            with self.subTest(role=session.role, item=" › ".join(path + (node.title,)), argv=argv,
                                              where=where):
                                if session.local(where):
                                    # Имя шлюза меню выбирает по его же ответу об уровне
                                    # формы: изменение без пароля шлюз не выполнит.
                                    tier = gateway_tier(session.role, argv)
                                    self.assertIn(tier, ("open", "password"))
                                    result = gateways[(session.role, tier)].run(*argv)
                                else:
                                    kind = classify(argv)
                                    self.assertIn(kind, ("view", "admin"))
                                    # На сервере шлюз запускает программа канала и
                                    # сообщает ему, каким ключом пришла команда.
                                    server = "front" if where == "front" else "exit"
                                    result = gateways[(server, "open")].run(*argv, kind=kind)
                                self.assertEqual(result.returncode, 0, result.stderr.decode())
                                self.assertTrue(result.stdout.decode().startswith(argv[0] if argv[0] not in (
                                    "kalimera-deploy", "cascade-reboot", "controller-backup", "maintenance-time")
                                    else "deploy"), result.stdout.decode())
                                checked += 1
            self.assertGreater(checked, 600)

    def test_every_command_of_the_shell_and_every_deploy_flag_is_in_the_menu(self) -> None:
        # Ничего не потеряно: команда, которая есть в оболочке сервера, есть и в меню.
        shell = set(re.findall(r"^\s+function ([a-z0-9-]+) ", SHELL_TOOLS.read_text(encoding="utf-8"), re.MULTILINE))
        only = status.CatalogueTests.ONLY
        flags: set = set()
        for role in ROLES:
            words: set = set()
            for session in [item for item in self.sessions() if item.role == role]:
                for _path, node in leaves(session):
                    lines = variants(node) if node.command is not None else [
                        text.split() for text in FLOW_COMMANDS.get(getattr(node.flow, "__name__", ""), [])]
                    if node.flow is not None and not lines:
                        lines = [text.split() for text in node.preview.split(" · ") if text]
                    # Справка: команда, которую выполняют не из меню, названа в тексте.
                    lines += [[name] for name in shell if node.text and name in node.text]
                    for argv in lines:
                        if argv:
                            words.add(argv[0])
                            flags.update(word for word in argv if word.startswith("--") and argv[0] == "kalimera-deploy")
            expected = {name for name in shell if role in only.get(name, set(ROLES))} - {"kalimera-on"}
            with self.subTest(role=role):
                self.assertEqual(expected - words, set())
        # Флаги нескольких функций одним запуском берутся из той же таблицы, что и пункты.
        for flag, _title, _key, _needs, _again in menu_module.FEATURES:
            flags.update({f"--enable-{flag}", f"--disable-{flag}"})
        self.assertEqual(status.gateway_deploy_flags() - flags, set())

    def test_menu_fits_the_terminal(self) -> None:
        for role in ROLES:
            for width in (60, 80, 100):
                session = menu_module.Session(data(role), FakeRunner())
                tree = menu_module.build_tree(session)
                sections = [()] + [(top.title,) for top in tree.children if top.children] + [
                    (top.title, child.title) for top in tree.children for child in top.children if child.children]
                for path in sections:
                    screen = Screen(role, [], width=width)
                    screen.menu.open(tree, path)
                    for line in screen.text.splitlines():
                        with self.subTest(role=role, width=width, path=path):
                            self.assertLessEqual(len(line), width, line)


class EngineTests(unittest.TestCase):
    def test_action_shows_the_command_and_runs_it_through_the_gateway(self) -> None:
        screen = Screen("entry", [])
        screen.answers = path_keys(screen.session, "Состояние и проверка", "Проверить весь каскад") + [""]
        screen.run()
        self.assertEqual(screen.runner.lines, [OPEN + ["cascade-check"]])
        self.assertIn("Команда: cascade-check", screen.text)
        self.assertIn("✓ готово", screen.text)
        self.assertNotIn("пароль sudo", screen.text)

    def test_command_of_another_server_goes_through_the_channel(self) -> None:
        screen = Screen("entry", [])
        screen.answers = path_keys(screen.session, "Состояние и проверка", "Строгая проверка") + ["2", ""]
        screen.run()
        self.assertEqual(screen.runner.lines, [OPEN + ["kalimera-on", "front", "awg-health", "--strict"]])
        self.assertIn("Команда: awg-health --strict  ·  на сервере FRONT", screen.text)
        # «Все серверы по очереди»: этот сервер, FRONT, оба EXIT.
        screen = Screen("entry", [])
        screen.answers = path_keys(screen.session, "Состояние и проверка", "Строгая проверка") + ["5", ""]
        screen.run()
        self.assertEqual(screen.commands, [
            ["awg-health", "--strict"], ["kalimera-on", "front", "awg-health", "--strict"],
            ["kalimera-on", "exit", "awg-health", "--strict"], ["kalimera-on", "exit2", "awg-health", "--strict"],
        ])
        # На самом FRONT и EXIT вопроса о сервере нет: действие местное.
        for role in ("front", "exit"):
            screen = Screen(role, [])
            screen.answers = path_keys(screen.session, "Состояние и проверка", "Строгая проверка") + [""]
            screen.run()
            self.assertEqual(screen.runner.lines, [OPEN + ["awg-health", "--strict"]])

    @unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
    def test_change_on_another_server_asks_for_the_sudo_password(self) -> None:
        screen = Screen("entry", [])
        screen.answers = path_keys(screen.session, "Выход в интернет", "Выход EXIT через Cloudflare WARP",
                                   "Выходить напрямую") + ["1", "д", ""]
        screen.run()
        self.assertEqual(screen.runner.lines, [["sudo", PASSWORD, "kalimera-on", "exit", "exit-warp", "off"]])
        self.assertIn("Действие требует пароль sudo", screen.text)
        # Просмотр того же сервера - без пароля; на резервном EXIT - свой адрес.
        screen = Screen("entry", [])
        screen.answers = path_keys(screen.session, "Выход в интернет", "Выход EXIT через Cloudflare WARP",
                                   "Как трафик выходит") + ["2", ""]
        screen.run()
        self.assertEqual(screen.runner.lines, [OPEN + ["kalimera-on", "exit2", "exit-warp", "status"]])
        # На самом EXIT та же команда местная. Изменение и там идёт с паролем sudo:
        # раньше шлюз EXIT выполнял его под именем без пароля.
        screen = Screen("exit", [])
        screen.answers = path_keys(screen.session, "Выход в интернет", "Выход EXIT через Cloudflare WARP",
                                   "Выходить напрямую") + ["д", ""]
        screen.run()
        self.assertEqual(screen.runner.lines, [["sudo", PASSWORD, "exit-warp", "off"]])
        self.assertIn("Действие требует пароль sudo", screen.text)
        # Просмотр на самом EXIT - без пароля.
        screen = Screen("exit", [])
        screen.answers = path_keys(screen.session, "Выход в интернет", "Выход EXIT через Cloudflare WARP",
                                   "Как трафик выходит") + [""]
        screen.run()
        self.assertEqual(screen.runner.lines, [OPEN + ["exit-warp", "status"]])
        self.assertNotIn("пароль sudo", screen.text)

    @unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
    def test_password_tier_matches_the_shell(self) -> None:
        # Уровень местной команды называет сам шлюз: без пароля - только просмотр.
        for argv in (["controller-backup", "key"], ["kalimera-deploy", "--resume", "--replace-front"],
                     ["controller-backup"], ["kalimera-deploy", "--resume"], ["vpn-user", "export", "phone"],
                     ["kalimera-deploy", "--resume", "--disable-standby-exit"], ["ru-proxy-set"],
                     ["kalimera-deploy", "--resume", "--commit-front-replacement"]):
            screen = Screen("entry", [])
            self.assertEqual(screen.session.command_line(argv, "local"), (["sudo", PASSWORD, *argv], True), argv)
        for argv in (["kalimera-deploy", "--attach"], ["vpn-user", "list"], ["cascade-check"],
                     ["kalimera-deploy", "--dns-api", "check"], ["kalimera-deploy", "--domains", "check"],
                     ["kalimera-deploy", "--spares", "check"]):
            screen = Screen("entry", [])
            self.assertEqual(screen.session.command_line(argv, "local"), (OPEN + argv, False), argv)
        # Шлюз прежнего выпуска об уровне не отвечает (сервер, где обновлён только
        # терминал): пароль спрашивается там же, где его спрашивал он.
        needs = menu_module.needs_password
        for argv in (["controller-backup", "key"], ["kalimera-deploy", "--resume", "--replace-front"],
                     ["kalimera-deploy", "--resume", "--enable-standby-exit"],
                     ["kalimera-deploy", "--resume", "--replace-exit"],
                     ["kalimera-deploy", "--resume", "--enable-exit-warp", "--enable-standby-exit"]):
            self.assertTrue(needs(argv), argv)
        for argv in (["controller-backup"], ["kalimera-deploy", "--resume"], ["kalimera-deploy", "--attach"],
                     ["kalimera-deploy", "--resume", "--disable-standby-exit"], ["vpn-user", "export", "phone"],
                     ["kalimera-deploy", "--resume", "--commit-front-replacement"]):
            self.assertFalse(needs(argv), argv)
        screen = Screen("entry", [])
        screen.runner.tier = lambda _argv: ""
        self.assertEqual(screen.session.command_line(["vpn-user", "export", "phone"], "local"),
                         (OPEN + ["vpn-user", "export", "phone"], False))
        self.assertEqual(screen.session.command_line(["controller-backup", "key"], "local"),
                         (["sudo", PASSWORD, "controller-backup", "key"], True))
        screen = Screen("entry", [])
        screen.answers = path_keys(screen.session, "FRONT", "Замена FRONT", "Подготовить новый FRONT") + ["д", ""]
        screen.run()
        self.assertEqual(screen.runner.lines, [["sudo", PASSWORD, "kalimera-deploy", "--resume", "--replace-front"]])
        # Сервер прежнего выпуска без второго имени шлюза: отказ назовёт сам шлюз.
        screen = Screen("entry", [])
        screen.runner.password_gateway = lambda: False
        screen.answers = path_keys(screen.session, "FRONT", "Замена FRONT", "Подготовить новый FRONT") + ["д", ""]
        screen.run()
        self.assertEqual(screen.runner.lines, [OPEN + ["kalimera-deploy", "--resume", "--replace-front"]])

    def test_refused_confirmation_runs_nothing(self) -> None:
        for answer in ("", "н", "нет"):
            screen = Screen("entry", [])
            screen.answers = path_keys(screen.session, "Обновление и обслуживание", "Перезагрузка каскада",
                                       "Перезагрузить FRONT, EXIT и ENTRY") + [answer]
            screen.run()
            self.assertEqual(screen.runner.lines, [], answer)
            self.assertIn("Отменено.", screen.text)

    def test_root_runs_the_gateway_without_sudo(self) -> None:
        screen = Screen("entry", [], root=True)
        screen.answers = path_keys(screen.session, "Состояние и проверка", "Проверить весь каскад") + [""]
        screen.run()
        self.assertEqual(screen.runner.lines, [[GATEWAY, "cascade-check"]])

    def test_questions_validate_and_cancel(self) -> None:
        screen = Screen("entry", [])
        keys = path_keys(screen.session, "Сайты и маршруты", "Через EXIT: список se-domain", "Добавить")
        # Адрес страницы принимается как домен; мусор отклоняется и спрашивается снова.
        screen.answers = keys + ["не домен", "https://Example.COM/path?x=1, mail.example.org.", ""]
        screen.run()
        self.assertEqual(screen.commands, [["se-domain", "add", "example.com", "mail.example.org"]])
        self.assertIn("Не домен: не", screen.text)
        # Пустой ответ на обязательный вопрос отменяет действие.
        screen = Screen("entry", [])
        screen.answers = keys + [""]
        screen.run()
        self.assertEqual(screen.commands, [])
        self.assertIn("Отменено.", screen.text)

    def test_templates_expand_into_arguments(self) -> None:
        expand = menu_module.expand
        self.assertEqual(expand("client-direct add {domains} {server?--server}",
                                {"domains": ["a.example", "b.example"], "server": True}),
                         ["client-direct", "add", "a.example", "b.example", "--server"])
        self.assertEqual(expand("client-direct add {domains} {server?--server}", {"domains": ["a.example"],
                                                                                 "server": False}),
                         ["client-direct", "add", "a.example"])
        self.assertEqual(expand("exit-path check {path} {hold:--hold}", {"path": "standby", "hold": ""}),
                         ["exit-path", "check", "standby"])
        self.assertEqual(expand("exit-path check {path} {hold:--hold}", {"path": "standby", "hold": 60}),
                         ["exit-path", "check", "standby", "--hold", "60"])
        # Ноль - значение, а не «не задано».
        self.assertEqual(expand("ru-proxy traffic {hosts?--hosts} {top:--top}", {"hosts": False, "top": 0}),
                         ["ru-proxy", "traffic", "--top", "0"])
        # Значение с пробелом остаётся одним аргументом: оболочка в запуске не участвует.
        self.assertEqual(expand("x {value}", {"value": "a b; id"}), ["x", "a b; id"])
        self.assertNotIn("shell=True", MENU.read_text(encoding="utf-8"))
        self.assertNotIn("os.system", MENU.read_text(encoding="utf-8"))

    def test_search_finds_actions_by_words_and_by_command(self) -> None:
        screen = Screen("entry", ["/подписк открыть"]).run()
        self.assertIn("НАЙДЕНО: подписк открыть", screen.text)
        # Действия с устройством тоже находятся: устройство меню спросит после выбора.
        self.assertIn("Открыть ссылку подписки для настройки нового телефона", screen.text)
        # Окончание слова поиску не мешает.
        for query in ("/подписка", "/устройства добавить", "/перезагрузка"):
            self.assertIn("НАЙДЕНО", Screen("entry", [query]).run().text, query)
        self.assertIn("vless-user subscription ИМЯ --open ЧАСЫ", screen.text)
        screen = Screen("entry", ["/warp", ""]).run()
        self.assertIn("Выполнить проверки туннеля WARP", screen.text)
        self.assertIn("exit-warp check", screen.text)
        # Слово без косой черты - тоже поиск; найденное действие выполняется по номеру.
        screen = Screen("entry", ["cascade-check", "1", ""]).run()
        self.assertEqual(screen.commands, [["cascade-check"]])
        screen = Screen("entry", ["/такогонет"]).run()
        self.assertIn("ничего не найдено", screen.text)
        # Справочник команд участвует в поиске.
        screen = Screen("entry", ["/kalimera-help", ""]).run()
        self.assertIn("В СПРАВОЧНИКЕ КОМАНД", screen.text)

    def test_odd_input_does_not_break_the_menu(self) -> None:
        # «²» и арабские цифры считаются цифрами, но числом не являются.
        picked = menu_module.picked
        self.assertEqual(picked("3", 5), 3)
        for bad in ("²", "٣", "0", "6", "", None, "1.0", "-1", " 1"):
            self.assertIsNone(picked(bad, 5), bad)
        screen = Screen("entry", ["²", "٣", "1", "²", ""]).run()
        self.assertEqual(screen.runner.lines, [])
        self.assertGreaterEqual(screen.text.count("Введите номер пункта."), 3)
        # Ctrl+C и байты не в UTF-8 в ответе - шаг назад или повтор вопроса, а не аварийный выход.
        events = iter([KeyboardInterrupt, UnicodeDecodeError("utf-8", b"\xff", 0, 1, "x"), "q"])

        def reader(_prompt: str) -> str:
            event = next(events)
            if isinstance(event, str):
                return event
            raise event

        session = menu_module.Session(data("entry"), FakeRunner())
        ui = menu_module.KalimeraUi(stream=io.StringIO(), fancy=False, width=99)
        menu = menu_module.Menu(session, ui=ui, reader=reader)
        self.assertIsNone(menu.read("? "))
        self.assertEqual(menu.read("? "), "\ufffd")

    def test_numbers_a_command_refuses_are_refused_by_the_menu(self) -> None:
        screen = Screen("entry", [])
        keys = path_keys(screen.session, "Выход в интернет", "Российский прокси (RU-прокси)",
                         "TCP-порты мимо прокси: ru-direct-ports", "Добавить порт")
        screen.answers = keys + ["25", "587", ""]
        screen.run()
        self.assertEqual(screen.commands, [["ru-direct-ports", "add", "587"]])
        self.assertIn("Значение 25 команда не принимает.", screen.text)
        # Учебный переход на запасной транспорт короче трёх минут программа не принимает.
        screen = Screen("entry", [])
        keys = path_keys(screen.session, "Выход в интернет", "Пути до EXIT", "Учебный переход на запасной транспорт")
        screen.answers = keys + ["1", "2", "3", ""]
        screen.run()
        self.assertEqual(screen.commands, [["exit-path", "transport-drill", "--minutes", "3"]])

    def test_refusal_covers_every_server(self) -> None:
        # Отказ от подтверждения относится ко всем серверам, а не только к первому.
        screen = Screen("entry", ["5", "н"])
        node = menu_module.Node("Проверка", command="awg-health --strict", where="any", everywhere=True,
                                confirm="Продолжить?")
        screen.menu.perform(node)
        self.assertEqual(screen.runner.lines, [])
        self.assertEqual(screen.text.count("Отменено."), 1)

    def test_other_servers_wait_for_the_full_deploy(self) -> None:
        # После обновления только терминала программы канала ещё нет: меню говорит,
        # что сделать, вместо отказа шлюза «команда не входит в список».
        screen = Screen("entry", [])
        screen.runner.remote_installed = lambda: False
        screen.answers = path_keys(screen.session, "Состояние и проверка", "Строгая проверка") + ["2", ""]
        screen.run()
        self.assertEqual(screen.runner.lines, [])
        self.assertIn("ещё не установлены: выполните kalimera-deploy --resume", screen.text)
        # О частичном обновлении главное меню ENTRY говорит сразу.
        self.assertIn("Сервер обновлён не полностью", " ".join(screen.text.split()))
        self.assertNotIn("Сервер обновлён не полностью", " ".join(Screen("entry", []).run().text.split()))
        # Действие этого сервера выполняется как обычно.
        screen = Screen("entry", [])
        screen.runner.remote_installed = lambda: False
        screen.answers = path_keys(screen.session, "Состояние и проверка", "Строгая проверка") + ["1", ""]
        screen.run()
        self.assertEqual(screen.commands, [["awg-health", "--strict"]])

    def test_leaving_the_menu(self) -> None:
        for answers in (["q"], ["0"], [""], []):
            screen = Screen("entry", list(answers)).run()
            self.assertTrue(screen.menu.finished)
            self.assertEqual(screen.runner.lines, [])
        # Из раздела Enter возвращает на уровень выше, q выходит совсем.
        screen = Screen("entry", ["1", "", "q"]).run()
        self.assertEqual(screen.text.count("KalimeraWG · меню"), 3)

    def test_program_runs_only_in_a_terminal(self) -> None:
        err = io.StringIO()
        with mock.patch.object(sys, "argv", ["kalimera-menu"]), mock.patch.object(sys, "stderr", err), \
                mock.patch.object(sys, "stdin", io.StringIO()):
            self.assertEqual(menu_module.main(), 2)
        self.assertIn("только в терминале", err.getvalue())
        with mock.patch.object(sys, "argv", ["kalimera-menu", "--oops"]), mock.patch.object(sys, "stderr", err):
            self.assertEqual(menu_module.main(), 2)

    def test_role_installs_the_menu_and_the_shell_opens_it(self) -> None:
        tasks = TERMINAL_TASKS.read_text(encoding="utf-8")
        self.assertIn("    src: kalimera-menu.py\n    dest: /usr/local/sbin/kalimera-menu\n", tasks)
        source = MENU.read_text(encoding="utf-8")
        # Файл ставится как есть (copy, не template) и запускается без прав root:
        # каждое действие идёт через sudo и шлюз, как в оболочке.
        self.assertIn("  ansible.builtin.copy:\n    src: kalimera-menu.py\n", tasks)
        self.assertIn('["sudo", "-n", GATEWAY, *gateway_arguments]', source)
        self.assertIn('["sudo", gateway, *gateway_arguments]', source)
        self.assertIn("/usr/local/sbin/kalimera-menu", SHELL_TOOLS.read_text(encoding="utf-8"))


VPN_USERS = """\
ИМЯ                      ПРОФИЛЬ     АДРЕС             ИСТОЧНИК    СОСТОЯНИЕ
------------------------ ----------- ----------------- ----------- ----------------
laptop                   balanced    10.8.0.2/32       local       активен
old-phone                mobile/AWG3+ 10.9.0.2/32      local       3 ч назад

Порты: 443/UDP
"""
VLESS_USERS = json.dumps({"schema": 1, "users": [
    {"name": "phone", "mode": "cdn", "address": "cdn.example.invalid", "profile": "по подписке", "status": "OK"},
    {"name": "tablet", "mode": "direct", "address": "origin.example.invalid", "profile": "устарел: export",
     "status": "WARN"},
]})


class DeviceTests(unittest.TestCase):
    def screen(self, role: str, answers: list, **changes: object) -> Screen:
        screen = Screen(role, [], **changes)
        screen.answers = path_keys(screen.session, "Устройства", answers[0]) + answers[1:]
        screen.runner.outputs[("vpn-user", "list")] = (0, VPN_USERS, "")
        listing = ("kalimera-on", "front", "vless-user", "list", "--json") if role == "entry" \
            else ("vless-user", "list", "--json")
        screen.runner.outputs[listing] = (0, VLESS_USERS, "")
        return screen

    def test_one_list_holds_both_kinds_of_devices(self) -> None:
        screen = self.screen("entry", ["Все устройства"]).run()
        text = screen.text
        for row in (r"1 +laptop +AmneziaWG · balanced +активен", r"2 +old-phone +AmneziaWG · mobile/AWG3\+ +3 ч назад",
                    r"3 +phone +VLESS · через CDN +профиль: по подписке",
                    r"4 +tablet +VLESS · напрямую +профиль: устарел: export"):
            self.assertRegex(text, row)
        # Списки читаются без пароля: с FRONT - ключом просмотра.
        self.assertEqual(screen.runner.lines, [OPEN + ["vpn-user", "list"],
                                              OPEN + ["kalimera-on", "front", "vless-user", "list", "--json"]])

    @unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
    def test_device_actions_follow_the_kind(self) -> None:
        screen = self.screen("entry", ["Все устройства", "3", "2", "", ""]).run()
        self.assertIn(["kalimera-on", "front", "vless-user", "subscription", "phone", "--open", "1"], screen.commands)
        self.assertIn(["sudo", PASSWORD, "kalimera-on", "front", "vless-user", "subscription", "phone", "--open", "1"],
                      screen.runner.lines)
        screen = self.screen("entry", ["Все устройства", "1", "1", ""]).run()
        # Конфиг устройства - его ключи: местная команда тоже идёт с паролем sudo.
        self.assertIn(["sudo", PASSWORD, "vpn-user", "export", "laptop"], screen.runner.lines)
        # Удаление спрашивает подтверждение и возвращает к обновлённому списку.
        screen = self.screen("entry", ["Все устройства", "1", "2", "д", ""]).run()
        self.assertIn(["vpn-user", "delete", "laptop", "--yes"], screen.commands)
        self.assertEqual(screen.commands.count(["vpn-user", "list"]), 2)
        screen = self.screen("entry", ["Все устройства", "1", "2", "н"]).run()
        self.assertNotIn(["vpn-user", "delete", "laptop", "--yes"], screen.commands)

    def test_unreachable_front_leaves_the_other_devices_usable(self) -> None:
        screen = self.screen("entry", ["Все устройства"])
        screen.runner.outputs[("kalimera-on", "front", "vless-user", "list", "--json")] = (
            1, "", "Канал до сервера FRONT ещё не установлен. Выполните kalimera-deploy --resume.\n")
        screen.run()
        self.assertRegex(screen.text, r"1 +laptop +AmneziaWG")
        self.assertIn("Список VLESS с FRONT не получен: Канал до сервера FRONT ещё не установлен", screen.text)

    def test_found_device_action_asks_for_the_device(self) -> None:
        screen = Screen("entry", ["/закрыть открытую ссылку", "1", "2", ""])
        screen.runner.outputs[("kalimera-on", "front", "vless-user", "list", "--json")] = (0, VLESS_USERS, "")
        screen.run()
        self.assertEqual(screen.commands, [
            ["kalimera-on", "front", "vless-user", "list", "--json"],
            ["kalimera-on", "front", "vless-user", "subscription", "tablet", "--close"],
        ])

    @unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
    def test_front_lists_and_manages_its_own_users(self) -> None:
        screen = self.screen("front", ["Все устройства", "1", "1", ""]).run()
        # Список читается без пароля, ссылка подписки выдаётся с паролем sudo.
        self.assertEqual(screen.runner.lines[:2], [OPEN + ["vless-user", "list", "--json"],
                                                  ["sudo", PASSWORD, "vless-user", "subscription", "phone"]])
        self.assertNotIn("laptop", screen.text)

    def test_new_vless_device_gets_a_link_for_the_first_setup(self) -> None:
        listing = OPEN + ["kalimera-on", "front", "vless-user", "list", "--json"]
        screen = self.screen("entry", ["Добавить устройство", "2", "iphone", "д", ""]).run()
        self.assertEqual(screen.runner.lines, [
            ["sudo", PASSWORD, "kalimera-on", "front", "vless-user", "create", "iphone"],
            listing,
            ["sudo", PASSWORD, "kalimera-on", "front", "vless-user", "subscription", "iphone", "--open", "1"],
        ])
        # Enter после вывода команды ссылку в интернет не открывает: нужно явное «да».
        screen = self.screen("entry", ["Добавить устройство", "2", "iphone", "", ""]).run()
        self.assertEqual(screen.runner.lines[1:], [listing])
        # Когда включены оба входа, меню спрашивает, каким пользоваться.
        screen = self.screen("entry", ["Добавить устройство", "2", "iphone", "2", "н", ""],
                             front_direct_enabled=True, front_cdn_enabled=True).run()
        self.assertEqual(screen.commands[0], ["kalimera-on", "front", "vless-user", "create", "iphone", "direct"])
        # Недопустимое имя спрашивается снова.
        screen = self.screen("entry", ["Добавить устройство", "2", "мой телефон", "iphone", "н", ""]).run()
        self.assertEqual(screen.commands[0], ["kalimera-on", "front", "vless-user", "create", "iphone"])

    def test_front_without_subscription_offers_no_link_actions(self) -> None:
        off = json.dumps({"schema": 1, "subscription": False, "users": json.loads(VLESS_USERS)["users"]})
        screen = self.screen("entry", ["Добавить устройство", "2", "iphone", ""])
        screen.runner.outputs[("kalimera-on", "front", "vless-user", "list", "--json")] = (0, off, "")
        screen.run()
        self.assertNotIn("subscription", " ".join(map(str, screen.commands)))
        self.assertIn("Подписка на этом FRONT выключена", screen.text)
        self.assertNotIn("Открыть ссылку подписки на час", screen.text)
        # В действиях устройства вместо ссылок - пояснение; профиль файлом остаётся.
        screen = self.screen("entry", ["Все устройства", "3", "1", ""])
        screen.runner.outputs[("kalimera-on", "front", "vless-user", "list", "--json")] = (0, off, "")
        screen.run()
        self.assertIn("Подписка на этом FRONT выключена", screen.text)
        self.assertNotIn("Открыть ссылку подписки для настройки нового телефона", screen.text)
        self.assertIn("Профиль JSON для импорта вручную", screen.text)
        self.assertNotIn("subscription", " ".join(map(str, screen.commands)))

    @unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
    def test_new_amneziawg_device_gets_a_profile(self) -> None:
        screen = self.screen("entry", ["Добавить устройство", "1", "laptop2", "1", ""]).run()
        # Новое устройство получает рабочий профиль VPN: с паролем sudo.
        self.assertEqual(screen.runner.lines, [["sudo", PASSWORD, "vpn-user", "laptop2", "balanced"]])
        # Имя-команду vpn-user принял бы за действие: «delete balanced» вместо нового устройства.
        screen = self.screen("entry", ["Добавить устройство", "1", "delete", "--help", "-x", "laptop2", "1", ""]).run()
        self.assertEqual(screen.commands, [["vpn-user", "laptop2", "balanced"]])
        self.assertIn("«delete» - слово команды, так назвать нельзя.", screen.text)
        screen = self.screen("entry", ["Добавить устройство", "1", "laptop2", "4", ""]).run()
        self.assertEqual(screen.commands, [["vpn-user", "laptop2", "mobile"]])
        # Без FRONT вопроса о виде подключения нет.
        screen = self.screen("entry", ["Добавить устройство", "laptop2", "1", ""], front_present=False).run()
        self.assertEqual(screen.commands, [["vpn-user", "laptop2", "balanced"]])

    def test_reserve_cascade_profiles_are_pasted_and_sent_in_stdin(self) -> None:
        profile = {"outbounds": [{"tag": "proxy", "protocol": "vless"}], "remarks": "резерв"}
        pasted = json.dumps(profile, ensure_ascii=False, indent=2).splitlines()
        answers = ["Все устройства", "3", "8", *pasted, "д", "{", '"обрыв": 1', "", *pasted, "н", "н", ""]
        screen = self.screen("entry", answers).run()
        line = ["sudo", PASSWORD, "kalimera-on", "front", "vless-user", "auto", "phone", "-"]
        self.assertIn(line, screen.runner.lines)
        sent = screen.runner.data[screen.runner.lines.index(line)]
        self.assertEqual(json.loads(sent.decode("utf-8")), [profile, profile])
        self.assertIn("Это не JSON профиля", screen.text)
        # Свой выбор групп для профиля с резервом: ключ --direct.
        screen = self.screen("entry", ["Все устройства", "3", "8", *pasted, "н", "д", "3 4", ""]).run()
        self.assertIn(["kalimera-on", "front", "vless-user", "auto", "phone", "-", "--direct", "gov,banks"],
                      screen.commands)
        # Ctrl+C во время вставки отменяет действие, а не закрывает меню.
        self.assertIsNone(menu_module.read_json_paste(lambda _prompt: (_ for _ in ()).throw(KeyboardInterrupt)))
        # Пустая строка вместо JSON отменяет действие.
        screen = self.screen("entry", ["Все устройства", "3", "8", ""]).run()
        self.assertNotIn("auto", " ".join(map(str, screen.commands)))

    def test_several_vless_devices_in_one_command(self) -> None:
        batch = "Несколько VLESS-устройств сразу"
        screen = self.screen("entry", [batch, "1", "Mobile_phone Family_phone Panel", "д", ""])
        screen.answers = path_keys(screen.session, "Устройства", batch, "Создать несколько устройств") \
            + ["Mobile_phone Family_phone Panel", "д", ""]
        screen.run()
        self.assertIn(["sudo", PASSWORD, "kalimera-on", "front", "vless-user", "create", "Mobile_phone", "Family_phone",
                       "Panel"], screen.runner.lines)
        # Повтор имени и недопустимое имя спрашиваются снова.
        screen = self.screen("entry", [batch])
        screen.answers = path_keys(screen.session, "Устройства", batch, "Удалить несколько устройств") \
            + ["Aux1 Aux1", "Aux1 мой", "Aux1 Aux2 Reserve", "д", ""]
        screen.run()
        self.assertEqual(screen.commands, [["kalimera-on", "front", "vless-user", "delete", "Aux1", "Aux2", "Reserve",
                                            "--yes"]])
        self.assertIn("Имя Aux1 названо дважды.", screen.text)
        self.assertIn("Не имя устройства: мой.", screen.text)
        screen = self.screen("entry", [batch])
        screen.answers = path_keys(screen.session, "Устройства", batch,
                                   "Ссылки подписки нескольких устройств, открытые для настройки") \
            + ["phone tablet", "", ""]
        screen.run()
        self.assertEqual(screen.commands, [["kalimera-on", "front", "vless-user", "subscription", "phone", "tablet",
                                            "--open", "24"]])
        screen = self.screen("entry", [batch])
        screen.answers = path_keys(screen.session, "Устройства", batch,
                                   "Пакет резервов для подписок основного каскада") + ["phone tablet", "д", ""]
        screen.run()
        self.assertEqual(screen.commands, [["kalimera-on", "front", "vless-user", "bundle", "phone", "tablet"]])

    def test_reserve_bundle_is_pasted_and_sent_in_stdin(self) -> None:
        block = [menu_module.BUNDLE_BEGIN, "eJyrVkrLz1eyUkpKLFKqBQAeMQRi", menu_module.BUNDLE_END]
        batch = "Несколько VLESS-устройств сразу"
        screen = self.screen("entry", [batch])
        screen.answers = path_keys(screen.session, "Устройства", batch, "Принять пакет резервов с резервного каскада") \
            + ["vk$ vless-user bundle phone", *block, "", "д", ""]
        flushed: list = []
        with mock.patch.object(menu_module, "drop_pending_input", lambda: flushed.append(True)):
            screen.run()
        # Остаток вставки убирается из ввода терминала, а не достаётся вопросу о часах.
        self.assertEqual(flushed, [True])
        line = ["sudo", PASSWORD, "kalimera-on", "front", "vless-user", "bundle-import", "--open", "24"]
        self.assertIn(line, screen.runner.lines)
        sent = screen.runner.data[screen.runner.lines.index(line)].decode("utf-8")
        self.assertEqual(sent, "\n".join(["vk$ vless-user bundle phone", *block]) + "\n")
        # 0 часов - ссылки не открываются.
        screen = self.screen("entry", [batch])
        screen.answers = path_keys(screen.session, "Устройства", batch, "Принять пакет резервов с резервного каскада") \
            + [*block, "0", "д", ""]
        screen.run()
        self.assertEqual(screen.commands, [["kalimera-on", "front", "vless-user", "bundle-import"]])
        # Блок без строки BEGIN не принимается; пустая строка отменяет.
        screen = self.screen("entry", [batch])
        screen.answers = path_keys(screen.session, "Устройства", batch, "Принять пакет резервов с резервного каскада") \
            + [block[1], block[2], ""]
        screen.run()
        self.assertEqual(screen.commands, [])
        self.assertIn("Пакет не принят: нет строки BEGIN", screen.text)

    def test_pasted_block_ends_at_the_end_line(self) -> None:
        queue: list = []

        def paste(*lines: str) -> object:
            queue[:] = list(lines)
            return menu_module.read_block_paste(lambda _prompt: queue.pop(0) if queue else (_ for _ in ()).throw(EOFError))

        begin, end = menu_module.BUNDLE_BEGIN, menu_module.BUNDLE_END
        self.assertEqual(paste(begin, "QUJD", end, "лишнее"), f"{begin}\nQUJD\n{end}\n")
        # Строка после END не прочитана.
        self.assertEqual(queue, ["лишнее"])
        self.assertIsNone(paste(""))
        self.assertIsNone(paste())
        self.assertIsInstance(paste(begin, "QUJD"), ValueError)
        self.assertIsNone(menu_module.read_block_paste(lambda _prompt: (_ for _ in ()).throw(KeyboardInterrupt)))

    def test_pasted_json_ends_when_it_is_complete(self) -> None:
        def paste(*lines: str) -> object:
            queue = list(lines)
            return menu_module.read_json_paste(lambda _prompt: queue.pop(0) if queue else (_ for _ in ()).throw(EOFError))

        self.assertEqual(paste('{"a": {', '"b": [1, 2]', "}}", "лишнее"), {"a": {"b": [1, 2]}})
        self.assertIsNone(paste(""))
        self.assertIsNone(paste())
        self.assertIsInstance(paste("{", ""), ValueError)
        self.assertIsInstance(paste("{" + '"x": "' + "я" * 200000 + '"', "}"), ValueError)

    def test_tables_of_both_commands_are_parsed(self) -> None:
        users = menu_module.parse_vpn_users(VPN_USERS)
        self.assertEqual([(user["name"], user["link"], user["state"]) for user in users],
                         [("laptop", "AmneziaWG · balanced", "активен"),
                          ("old-phone", "AmneziaWG · mobile/AWG3+", "3 ч назад")])
        self.assertEqual(menu_module.parse_vpn_users("ошибка"), [])
        self.assertIsNone(menu_module.parse_vless_users("не JSON"))
        self.assertEqual(menu_module.parse_vless_users('{"users": [{"name": "../x"}, 5]}'), [])


def route(**changes: object) -> dict:
    answer = {
        "domain": "example.com", "owner": None, "warp_bypass": "", "children": [], "addresses": [
            {"address": "203.0.113.5", "sets": []}, {"address": "198.51.100.77", "sets": ["force_ru", "ru"]}],
        "awg": {"path": "exit", "text": "через EXIT, дальше через Cloudflare WARP", "why": "адрес зарубежный"},
        "vless": {"path": "exit", "text": "через EXIT, дальше через Cloudflare WARP", "why": "адрес зарубежный"},
        "phone": {"way": "cascade", "rule": "", "group": "", "other_groups": [], "text": "через каскад"},
        "notes": [],
    }
    answer.update(changes)
    return answer


class RouteTests(unittest.TestCase):
    def screen(self, answer: dict, answers: list, devices: dict | None = None, **changes: object) -> Screen:
        screen = Screen("entry", [], **changes)
        screen.answers = path_keys(screen.session, "Сайты и маршруты", "Куда идёт сайт и как") + answers
        screen.runner.outputs[("domain-route", "--json", "example.com")] = (0, json.dumps({
            "answers": [answer], "assumptions": ["Ответ для AmneziaWG верен, пока устройство спрашивает DNS у каскада."],
        }), "")
        screen.runner.outputs[("kalimera-on", "front", "vless-user", "route", "--json", "example.com")] = (
            0, json.dumps({"devices": devices if devices is not None else {
                "phone": {"routes": {"example.com": ["direct", "example.com"]}, "profile": "subscription"},
                "tablet": {"routes": {"example.com": ["cascade", ""]}, "profile": "stale"},
            }}), "")
        return screen

    def options(self, answer: dict, devices: dict | None = None, **changes: object) -> list:
        session = menu_module.Session(data("entry", **changes), FakeRunner())
        return menu_module.redirect_options(session, answer["domain"], answer, devices or {})

    def labels(self, answer: dict, **changes: object) -> str:
        return "\n".join(label for label, _steps, _confirm in self.options(answer, **changes))

    def test_screen_names_the_path_of_both_transports_and_every_device(self) -> None:
        screen = self.screen(route(), ["example.com"]).run()
        text = screen.text
        self.assertIn("КУДА ИДЁТ example.com", text)
        self.assertRegex(text, r"AmneziaWG +через EXIT, дальше через Cloudflare WARP")
        self.assertRegex(text, r"VLESS через каскад +через EXIT")
        self.assertRegex(text, r"VLESS на телефоне +через каскад")
        self.assertRegex(text, r"phone +· напрямую с телефона \(example\.com\)")
        self.assertRegex(text, r"tablet +через каскад · профиль устарел")
        # Адреса показаны с наборами, в которых лежат, и оговорки ответа названы.
        self.assertRegex(text, r"Адреса +203\.0\.113\.5, 198\.51\.100\.77 \(ru-domain, российские сети\)")
        self.assertIn("Ответ для AmneziaWG верен, пока устройство спрашивает DNS у каскада.", text)
        # Оба ответа получены без пароля.
        self.assertEqual(screen.runner.lines, [
            OPEN + ["domain-route", "--json", "example.com"],
            OPEN + ["kalimera-on", "front", "vless-user", "route", "--json", "example.com"],
        ])

    @unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
    def test_one_choice_sends_the_site_another_way(self) -> None:
        screen = self.screen(route(), ["example.com", "2", ""]).run()
        # Просмотр пути шёл без пароля, смена списка - с паролем sudo.
        self.assertIn(["sudo", PASSWORD, "entry-domain", "add", "example.com"], screen.runner.lines)
        # После изменения путь показывается заново.
        self.assertEqual(screen.commands.count(["domain-route", "--json", "example.com"]), 2)

    def test_choices_follow_the_present_state(self) -> None:
        labels = self.labels(route())
        for expected in ("Через EXIT", "Напрямую с ENTRY", "Российским маршрутом", "Через RU-прокси",
                         "С адреса EXIT, мимо WARP", "Напрямую с телефона у всех устройств VLESS"):
            self.assertIn(expected, labels)
        self.assertNotIn("Убрать из списка", labels)
        # Сайт уже в списке: его предлагают убрать, а не добавить туда же.
        owned = route(owner={"list": "se-domain", "name": "example.com"})
        labels = self.labels(owned)
        self.assertNotIn("Через EXIT (зарубежный адрес)", labels)
        self.assertIn("Убрать из списка se-domain", labels)
        self.assertIn((["se-domain", "del", "example.com"], "local"),
                      [step for _label, steps, _confirm in self.options(owned) if isinstance(steps, list)
                       for step in steps])
        # Правило задано доменом выше: убирается та запись, с предупреждением.
        parent = route(domain="api.example.com", owner={"list": "ru-domain", "name": "example.com"})
        option = next(item for item in self.options(parent) if item[0].startswith("Правило задано выше"))
        self.assertEqual(option[1], [(["ru-domain", "del", "example.com"], "local")])
        self.assertIn("Продолжить?", option[2])
        # Без RU-прокси и WARP таких путей не предлагают; без FRONT - телефона.
        bare = self.labels(route(), proxy_configured=False, exit_warp=False, front_present=False)
        for absent in ("RU-прокси", "WARP", "VLESS"):
            self.assertNotIn(absent, bare)

    def test_warp_bypass_is_offered_with_the_route_through_exit(self) -> None:
        # Пометка действует только на то, что идёт через EXIT.
        via_entry = route(awg={"path": "entry", "text": "напрямую с ENTRY", "why": "список entry-domain"},
                          owner={"list": "entry-domain", "name": "example.com"})
        option = next(item for item in self.options(via_entry) if item[0].startswith("С адреса EXIT, мимо WARP"))
        self.assertEqual(option[1], [(["se-domain", "add", "example.com"], "local"),
                                     (["warp-bypass", "add", "example.com"], "local")])
        option = next(item for item in self.options(route()) if item[0].startswith("С адреса EXIT, мимо WARP"))
        self.assertEqual(option[1], [(["warp-bypass", "add", "example.com"], "local")])
        marked = self.labels(route(warp_bypass="example.com"))
        self.assertIn("Снова выпускать через WARP", marked)
        self.assertNotIn("С адреса EXIT, мимо WARP", marked)

    def test_phone_list_is_changed_with_the_right_command(self) -> None:
        group = route(phone={"way": "direct", "rule": "example.com", "group": "banks", "other_groups": [],
                             "text": "напрямую с телефона"})
        steps = {label: steps for label, steps, _confirm in self.options(group)}
        self.assertEqual(steps["Через каскад у всех устройств VLESS (убрать из «напрямую с телефона»)"],
                         [(["client-direct", "exclude", "example.com"], "local")])
        own = route(phone={"way": "direct", "rule": "example.com", "group": "custom", "other_groups": [],
                           "text": "напрямую с телефона"})
        steps = {label: steps for label, steps, _confirm in self.options(own)}
        self.assertEqual(steps["Через каскад у всех устройств VLESS (убрать из «напрямую с телефона»)"],
                         [(["client-direct", "del", "example.com"], "local")])
        # Серверный список не действует на телефоны, которые открывают сайт сами: меню говорит об этом.
        screen = self.screen(group, ["example.com", "1", ""]).run()
        self.assertIn(["se-domain", "add", "example.com"], screen.commands)
        self.assertIn("серверный список на них не подействует", " ".join(screen.text.split()))

    def test_direct_from_the_phone_asks_about_amneziawg(self) -> None:
        screen = self.screen(route(), ["example.com", "6", "д", ""]).run()
        self.assertIn(["client-direct", "add", "example.com", "--server"], screen.commands)
        screen = self.screen(route(), ["example.com", "6", "н", ""]).run()
        self.assertIn(["client-direct", "add", "example.com"], screen.commands)

    def test_one_device_gets_its_own_decision_on_front(self) -> None:
        screen = self.screen(route(), ["example.com", "7", "2", "2", ""]).run()
        self.assertIn(["sudo", PASSWORD, "kalimera-on", "front", "vless-user", "direct", "tablet", "exclude",
                       "example.com"], screen.runner.lines)

    def test_failed_answer_is_reported(self) -> None:
        screen = self.screen(route(), ["example.com", ""])
        screen.runner.outputs[("domain-route", "--json", "example.com")] = (1, "", "Команда не установлена\n")
        screen.run()
        self.assertIn("Путь сайта не получен: Команда не установлена", screen.text)
        self.assertEqual(len(screen.runner.lines), 1)
        # Недоступный FRONT не мешает увидеть путь на сервере.
        screen = self.screen(route(), ["example.com"])
        screen.runner.outputs[("kalimera-on", "front", "vless-user", "route", "--json", "example.com")] = (
            1, "", "FRONT не отвечает по SSH\n")
        screen.run()
        self.assertIn("Пути по устройствам VLESS с FRONT не получены: FRONT не отвечает по SSH", screen.text)
        self.assertRegex(screen.text, r"AmneziaWG +через EXIT")


class FeatureTests(unittest.TestCase):
    def test_each_function_shows_its_state_and_the_opposite_action(self) -> None:
        on = menu_module.Session(data("entry"), FakeRunner())
        nodes = {node.title: node for node in menu_module.feature_nodes(on)}
        warp = nodes["Выход EXIT в интернет через Cloudflare WARP"]
        self.assertEqual(warp.note, "сейчас: включено")
        self.assertEqual([child.command for child in warp.children], ["kalimera-deploy --resume --disable-exit-warp"])
        # Прокси и Telegram можно включить заново: это замена параметров.
        self.assertEqual([child.title for child in nodes["Российский SOCKS5-прокси"].children],
                         ["Заменить параметры", "Выключить"])
        off = menu_module.Session(data("entry", exit_warp=False, standby_exit=False), FakeRunner())
        nodes = {node.title: node for node in menu_module.feature_nodes(off)}
        self.assertEqual([child.command for child in nodes["Выход EXIT в интернет через Cloudflare WARP"].children],
                         ["kalimera-deploy --resume --enable-exit-warp"])
        self.assertIn("нужен пароль sudo", nodes["Резервный EXIT"].children[0].note)
        # Без резервного EXIT функций, которым он нужен, в списке нет.
        self.assertNotIn("Холодный резерв: туннель запасного пути закрыт", nodes)

    def test_several_functions_go_in_one_deploy(self) -> None:
        screen = Screen("entry", [], exit_warp=False, dns_via_exit=False)
        screen.answers = path_keys(screen.session, "Функции каскада", "Несколько функций одним запуском")
        options = [f"--{'disable' if screen.session.flag(key) else 'enable'}-{flag}"
                   for flag, _title, key, needs, _again in menu_module.FEATURES
                   if menu_module.feature_available(screen.session, needs)]
        chosen = [options.index("--enable-exit-warp") + 1, options.index("--enable-dns-via-exit") + 1]
        screen.answers += [" ".join(map(str, chosen)), "д", ""]
        screen.run()
        self.assertEqual(screen.commands, [["kalimera-deploy", "--resume", "--enable-exit-warp",
                                            "--enable-dns-via-exit"]])


if __name__ == "__main__":
    unittest.main()
