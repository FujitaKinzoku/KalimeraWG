"""Переход с ansible-core 2.18 на 2.21: что в проекте вело себя иначе.

Линия 2.18 снята с поддержки, проект перешёл на 2.21. С версии 2.19 у Ansible
новый движок шаблонов: типы значений сохраняются, результат условия обязан быть
true или false, неопределённое значение чаще даёт ошибку, а рядом с ошибкой
печатается задача, в которой она случилась. Проверка синтаксиса и прежние тесты
этого не видят: задача с таким условием падает только на сервере.

Каждый класс - один вид расхождения. Управляющее окружение на ENTRY обновляется
при первом kalimera-deploy, а еженедельное окно до него идёт на прежней версии,
поэтому всё здесь проходит и в 2.18, и в 2.21.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import warnings
from pathlib import Path
from unittest import mock

import jinja2
import yaml
from jinja2 import nodes

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import deploy_progress as progress  # noqa: E402

DEPLOY_SPEC = importlib.util.spec_from_file_location(
    "interactive_deploy_core_line", ROOT / "scripts" / "lib" / "interactive_deploy.py"
)
deploy = importlib.util.module_from_spec(DEPLOY_SPEC)
DEPLOY_SPEC.loader.exec_module(deploy)

PLAYBOOK = shutil.which("ansible-playbook")
ADHOC = shutil.which("ansible")
BASH = shutil.which("bash")
# Разбор, а не выполнение: расширения нужны, чтобы читались шаблоны с do и break.
JINJA = jinja2.Environment(extensions=["jinja2.ext.do", "jinja2.ext.loopcontrols"])


class _AnsibleYaml(yaml.SafeLoader):
    """SafeLoader, который не спотыкается о теги Ansible (!vault, !unsafe)."""


def _any_tag(loader: yaml.SafeLoader, _suffix: str, node: yaml.Node):
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_mapping(node)


_AnsibleYaml.add_multi_constructor("!", _any_tag)

CONDITION_KEYS = ("when", "that", "failed_when", "changed_when", "until", "break_when")
# Поля итога задачи. Они всегда true или false, но только у значения, которое
# записал register: поле с таким же именем у значения из inventory может быть строкой.
RESULT_FIELDS = frozenset({"changed", "failed", "skipped"})
# Поля ответа модуля stat: true или false, когда взяты из .stat.
STAT_FIELDS = frozenset({"exists", "isdir", "isreg", "executable"})
# Тесты, которые до 2.19 отвечали на значение, которого нет, без ошибки. Список -
# все тесты Jinja2 и Ansible, у которых исход в 2.18 и 2.21 разный.
TYPE_TESTS = frozenset({
    "boolean", "callable", "escaped", "false", "float", "integer", "mapping", "none", "number", "sameas",
    "sequence", "string", "true", "uri", "url", "urn",
})
# Задачи, сообщение которых пишет автор роли, и поля с этим сообщением.
MESSAGE_FIELDS = {"fail": ("msg",), "assert": ("fail_msg", "msg")}
# Модули, которые кладут в сообщение об отказе вывод программы из validate.
VALIDATE_ECHO = frozenset({"lineinfile", "blockinfile", "replace"})
TASK_LISTS = ("block", "rescue", "always", "tasks", "pre_tasks", "post_tasks", "handlers")


def task_files() -> list[Path]:
    found = [*(ROOT / "roles").rglob("*.yml"), *(ROOT / "playbooks").rglob("*.yml"),
             *(ROOT / "tests").glob("*.yml"), *(ROOT / "tests" / "tasks").glob("*.yml")]
    return sorted(set(found))


def documents_of(path: Path) -> list:
    return list(yaml.load_all(path.read_text(encoding="utf-8"), Loader=_AnsibleYaml))


def registered_names(node) -> set[str]:
    """Имена, под которыми задачи записывают свой итог (register)."""
    found: set[str] = set()
    if isinstance(node, dict):
        if isinstance(node.get("register"), str):
            found.add(node["register"])
        for value in node.values():
            found |= registered_names(value)
    elif isinstance(node, list):
        for item in node:
            found |= registered_names(item)
    return found


def conditions(node, where: str = ""):
    """Условия задач документа: (название задачи, ключ, список условий как в файле)."""
    if isinstance(node, dict):
        name = node.get("name") if isinstance(node.get("name"), str) else where
        for key, value in node.items():
            if key in CONDITION_KEYS:
                yield name, key, value if isinstance(value, list) else [value]
            yield from conditions(value, name)
    elif isinstance(node, list):
        for item in node:
            yield from conditions(item, where)


def expression(text: str):
    """Дерево выражения условия; None - в условии разделители шаблона или ошибка."""
    if "{{" in text or "{%" in text:
        return None
    try:
        with warnings.catch_warnings():
            # Разборщик Jinja2 предупреждает о «\.» в образцах регулярных выражений.
            warnings.filterwarnings("ignore", message="invalid escape sequence", category=DeprecationWarning)
            return JINJA.parse("{{ " + text + " }}").body[0].nodes[0]
    except jinja2.TemplateSyntaxError:
        return None


def tests_of(tree) -> list:
    """Все тесты выражения по порядку, вместе с самим выражением, если оно - тест."""
    return ([tree] if isinstance(tree, nodes.Test) else []) + list(tree.find_all(nodes.Test))


def root_name(node) -> str:
    while isinstance(node, (nodes.Getattr, nodes.Getitem)):
        node = node.node
    return node.name if isinstance(node, nodes.Name) else ""


def gives_boolean(node, registered: frozenset[str] = frozenset()) -> bool:
    """Результат выражения - true или false при любых значениях переменных.

    registered - имена итогов задач: только у них поля changed, failed и skipped
    считаются логическими.
    """
    if isinstance(node, (nodes.Compare, nodes.Test, nodes.Not)):
        return True
    if isinstance(node, nodes.Const):
        return isinstance(node.value, bool)
    if isinstance(node, (nodes.And, nodes.Or)):
        # and и or возвращают один из операндов, а не true или false.
        return gives_boolean(node.left, registered) and gives_boolean(node.right, registered)
    if isinstance(node, nodes.CondExpr):
        return (node.expr2 is not None and gives_boolean(node.expr1, registered)
                and gives_boolean(node.expr2, registered))
    if isinstance(node, nodes.Filter):
        if node.name == "bool":
            return True
        if node.name in ("default", "d"):
            return bool(node.args) and gives_boolean(node.args[0], registered) and gives_boolean(node.node, registered)
        return False
    if isinstance(node, nodes.Getattr):
        if node.attr in STAT_FIELDS:
            # x.stat.exists и (x.stat | default({})).exists
            source = node.node
            if isinstance(source, nodes.Filter) and source.name in ("default", "d"):
                source = source.node
            return isinstance(source, nodes.Getattr) and source.attr == "stat"
        # Итог одного прохода цикла приходит элементом списка results: item.
        return node.attr in RESULT_FIELDS and root_name(node) in registered | {"item"}
    if isinstance(node, nodes.Call):
        return isinstance(node.node, nodes.Getattr) and node.node.attr in ("startswith", "endswith")
    return False


def not_boolean(document, registered: frozenset[str] | None = None) -> list[str]:
    """Условия документа, результат которых может оказаться не true и не false.

    registered - имена итогов задач всех файлов; None - только этого документа.
    """
    known = frozenset(registered_names(document)) if registered is None else registered
    found = []
    for name, key, items in conditions(document):
        for item in items:
            if isinstance(item, bool):
                continue
            tree = expression(item) if isinstance(item, str) else None
            if tree is None or not gives_boolean(tree, known):
                found.append(f"[{name}] {key}: {' '.join(str(item).split())[:140]}")
    return found


def has_default(node) -> bool:
    while isinstance(node, nodes.Filter):
        if node.name in ("default", "d"):
            return True
        node = node.node
    return False


def unguarded_type_tests(document) -> list[str]:
    """Тесты типа в условиях пропуска задачи на значении, которого может не быть.

    Проверка assert сюда не входит: там и false, и ошибка останавливают запуск.
    Защитой считается `имя is defined` раньше в том же списке или выражении.
    """
    found = []
    for name, key, items in conditions(document):
        if key == "that":
            continue
        defined: set[str] = set()
        for item in items:
            tree = expression(item) if isinstance(item, str) else None
            if tree is None:
                continue
            for test in tests_of(tree):
                subject = root_name(test.node)
                if test.name == "defined":
                    defined.add(subject)
                elif test.name in TYPE_TESTS and subject and subject != "item" \
                        and subject not in defined and not has_default(test.node):
                    found.append(f"[{name}] {key}: {' '.join(item.split())[:140]}")
    return found


def assigned_names(tree) -> set[str]:
    """Имена, которые шаблон задаёт сам: set, for и параметры macro."""
    found: set[str] = set()
    for node in tree.find_all((nodes.Assign, nodes.AssignBlock, nodes.For)):
        targets = [node.target, *node.target.find_all((nodes.Name, nodes.NSRef))]
        found.update(target.name for target in targets if isinstance(target, (nodes.Name, nodes.NSRef)))
    for macro in tree.find_all(nodes.Macro):
        found.update(argument.name for argument in macro.args)
    return found


def template_type_tests(text: str) -> list[str] | None:
    """Тесты типа в тексте шаблона на значении, которого может не быть.

    В шаблоне, в отличие от проверки assert, исход разный: до 2.19 выполнялась
    ветка «нет», с 2.19 шаблон падает. Защита - `имя is defined` раньше в тексте,
    фильтр default или имя, которое задал сам шаблон. None - текст не разобран.
    """
    try:
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message="invalid escape sequence", category=DeprecationWarning)
            tree = JINJA.parse(text)
    except jinja2.TemplateSyntaxError:
        return None
    known = assigned_names(tree) | {"item"}
    found = []
    for test in tree.find_all(nodes.Test):
        subject = root_name(test.node)
        if test.name == "defined":
            known.add(subject)
        elif test.name in TYPE_TESTS and subject and subject not in known and not has_default(test.node):
            found.append(f"строка {test.lineno}: {subject} is {test.name}")
    return found


def templated_values(node, key: str = ""):
    """Строки документа с выражениями Jinja вне ключей условий: (ключ, текст)."""
    if isinstance(node, dict):
        for child, value in node.items():
            if child not in CONDITION_KEYS:
                yield from templated_values(value, str(child))
    elif isinstance(node, list):
        for item in node:
            yield from templated_values(item, key)
    elif isinstance(node, str) and ("{{" in node or "{%" in node):
        yield key, node


def hidden_tasks(node, hidden: bool = False):
    """Задачи, вывод которых скрыт no_log: своим, блока или сценария."""
    if isinstance(node, list):
        for item in node:
            yield from hidden_tasks(item, hidden)
    elif isinstance(node, dict):
        here = hidden or node.get("no_log") not in (None, False)
        parts = [node[key] for key in TASK_LISTS if key in node]
        for part in parts:
            yield from hidden_tasks(part, here)
        if here and not parts and "hosts" not in node:
            yield node


def included_file(task: dict) -> tuple[bool, str]:
    """Подключает ли задача другие задачи и какой файл; пусто - файл по тексту задачи не узнать."""
    for key, value in task.items():
        module = key.rsplit(".", 1)[-1]
        if module in ("include_role", "import_role"):
            return True, ""
        if module in ("include_tasks", "import_tasks"):
            name = value.get("file", "") if isinstance(value, dict) else value
            return True, name if isinstance(name, str) and "{{" not in name else ""
    return False, ""


def revealing(task: dict) -> list[str]:
    """Чем задача под no_log выдала бы значение переменной в сообщении об отказе."""
    found = []
    for key, value in task.items():
        module = key.rsplit(".", 1)[-1]
        arguments = value if isinstance(value, dict) else {"msg": value}
        for field in MESSAGE_FIELDS.get(module, ()):
            text = str(arguments.get(field, ""))
            if "{{" in text or "{%" in text:
                found.append(f"{module}: {field} собирается из переменных")
        if module in VALIDATE_ECHO and isinstance(value, dict) and "validate" in value:
            found.append(f"{module}: validate - вывод программы проверки попадает в сообщение")
    return found


def hidden_messages(files: dict[Path, list]) -> tuple[int, list[str]]:
    """Сколько сообщений fail и assert скрыто no_log и какие задачи под no_log выдали бы значение.

    files - документы по путям файлов. Файл задач, подключённый под no_log,
    скрыт целиком: задачи наследуют no_log от подключения.
    """
    whole: list[Path] = []
    found: list[str] = []
    seen: set[int] = set()
    checked = 0

    def scan(path: Path, documents: list, hidden: bool) -> None:
        nonlocal checked
        for play in (item for document in documents if isinstance(document, list) for item in document):
            if isinstance(play, dict) and play.get("roles") and play.get("no_log") not in (None, False):
                found.append(f"{path.name} [{play.get('name', '?')}] no_log сценария: задачи его ролей не проверены")
        for task in hidden_tasks(documents, hidden):
            if id(task) in seen:
                continue
            seen.add(id(task))
            name = task.get("name", "?")
            includes, target = included_file(task)
            if includes:
                places = [place for place in (path.parent / target, path.parent / "tasks" / target)
                          if target and place in files]
                if not places:
                    found.append(f"{path.name} [{name}] подключение под no_log: файл задач не определён")
                elif places[0] not in whole:
                    whole.append(places[0])
                continue
            checked += sum(1 for key in task if key.rsplit(".", 1)[-1] in MESSAGE_FIELDS)
            found.extend(f"{path.name} [{name}] {reason}" for reason in revealing(task))

    for path, documents in files.items():
        scan(path, documents, False)
    for path in whole:  # список растёт, пока находятся вложенные подключения
        scan(path, files[path], True)
    return checked, found


def find_task(relative: str, name: str) -> dict:
    """Задача роли по названию, из любого блока файла."""
    found: list[dict] = []

    def walk(items) -> None:
        for item in items or []:
            if isinstance(item, dict):
                if item.get("name") == name:
                    found.append(item)
                for key in ("block", "rescue", "always"):
                    walk(item.get(key))

    walk(yaml.load((ROOT / relative).read_text(encoding="utf-8"), Loader=_AnsibleYaml))
    assert len(found) == 1, (relative, name, len(found))
    return found[0]


def run_play(directory: Path, tasks: list, play_vars: dict | None = None,
             environment: dict | None = None) -> subprocess.CompletedProcess:
    """Сценарий из задач на localhost настоящим ansible-playbook."""
    book = [{"hosts": "localhost", "gather_facts": False, "connection": "local", "become": False,
             "vars": play_vars or {}, "tasks": tasks}]
    (directory / "play.yml").write_text(
        yaml.safe_dump(book, allow_unicode=True, sort_keys=False, width=1000), encoding="utf-8")
    env = dict(os.environ)
    env.pop("ANSIBLE_CONFIG", None)
    env.update({"ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORCE_COLOR": "0", "ANSIBLE_LOCALHOST_WARNING": "False",
                "ANSIBLE_RETRY_FILES_ENABLED": "False", "ANSIBLE_LOCAL_TEMP": str(directory / "tmp"),
                "ANSIBLE_REMOTE_TEMP": str(directory / "tmp")})
    env.update(environment or {})
    return subprocess.run(  # noqa: S603
        [PLAYBOOK, "-i", "localhost,", str(directory / "play.yml")],
        capture_output=True, text=True, env=env, cwd=directory, timeout=300, check=False,
    )


class ConditionsGiveTrueOrFalse(unittest.TestCase):
    """Условие, результат которого не true и не false, с 2.19 - ошибка задачи.

    До 2.19 Ansible принимал любое непустое значение за «да». В пяти ролях адрес
    проверялся условием `адрес | ansible.utils.ipv4`: фильтр возвращает сам адрес,
    строку. В 2.21 такая проверка отвергала верный адрес с ошибкой «Conditionals
    must have a boolean result», а так как у этих задач no_log, причина на
    экране deploy была бы скрыта. Проверка синтаксиса плейбуков этого не видит.
    """

    def test_every_condition_of_roles_and_playbooks_gives_true_or_false(self) -> None:
        files = {path: documents_of(path) for path in task_files()}
        registered = frozenset(registered_names(list(files.values())))
        checked = 0
        found: list[str] = []
        for path, documents in files.items():
            for document in documents:
                checked += sum(len(items) for _name, _key, items in conditions(document))
                found += [f"{path.relative_to(ROOT).as_posix()} {line}" for line in not_boolean(document, registered)]
        self.assertEqual(found, [])
        self.assertGreater(checked, 2500)

    def test_the_scanner_sees_the_mistakes_it_is_written_for(self) -> None:
        probe = {"name": "Проба", "ansible.builtin.stat": {"path": "/etc/awg"}, "register": "probe"}
        broken = (
            "address | ansible.utils.ipv4",
            "names | length",
            "ready",
            "probe",
            "answer | default('')",
            "name is defined and name",
            "names | length == 0 or names.first | ansible.utils.ipv4",
            "probe.rc",
            "probe.stdout",
            "{{ ready }}",
            # Поле с «логическим» именем у значения, которое не итог задачи: в
            # inventory такое поле может быть строкой.
            "item.enabled",
            "profile.outbounds[0].mux.enabled",
            "inbound.settings.udp",
            "cascade.changed",
            "server.exists",
            "probe.changed or cascade.failed",
        )
        for text in broken:
            with self.subTest(condition=text):
                self.assertEqual(len(not_boolean([probe, {"name": "Задача", "when": text}])), 1)
        correct = (
            "(address | ansible.utils.ipv4) is truthy",
            "names | length > 0",
            "ready | bool",
            "probe is failed",
            "not (ready | bool) or probe.rc == 0",
            "probe.stat.exists | default(false)",
            "(probe.stat | default({})).exists | default(false)",
            "item.stat.isreg",
            "probe.changed or item.changed",
            "profile.outbounds[0].mux.enabled is true",
            "names | length == 0 or (names.first | ansible.utils.ipv4) is truthy",
            "name.startswith('awg') and not name.endswith('-old')",
            True,
        )
        for text in correct:
            with self.subTest(condition=text):
                self.assertEqual(
                    not_boolean([probe, {"name": "Задача", "ansible.builtin.assert": {"that": [text]}}]), [])
        # Итог задачи записан в другом файле: его имя приходит общим списком.
        task = [{"name": "Задача", "when": "front_probe.changed"}]
        self.assertEqual(len(not_boolean(task)), 1)
        self.assertEqual(not_boolean(task, frozenset({"front_probe"})), [])


@unittest.skipUnless(PLAYBOOK and os.name != "nt", "нужен ansible-playbook на Linux")
class AddressChecksOfRoles(unittest.TestCase):
    """Проверки адресов из ролей настоящим Ansible: верный адрес принят, неверный - нет.

    Условия берутся из самих файлов ролей. На 2.21 до исправления верный адрес
    давал ошибку условия, и deploy останавливался на mobile AWG, межсерверном
    AWG 3+, российском DoT, локальном DoH и запасном транспорте.
    """

    DOT = {"address": "77.88.8.8", "tls_name": "common.dot.dns.yandex.net"}
    CASES = (
        ("roles/awg3_mobile/tasks/main.yml", "Проверка параметров mobile AWG 3.1",
         {"entry_mobile_client_address": "10.68.0.1/24"}, {"entry_mobile_client_address": "ENTRY"}),
        ("roles/awg3_transit/tasks/main.yml", "Проверка параметров межсерверного AWG 3+",
         {"awg3_peer_tunnel_address": "10.77.0.2", "awg3_transit_address": "10.77.0.1/32"},
         {"awg3_peer_tunnel_address": "10.77.0.2", "awg3_transit_address": ""}),
        ("roles/awg3_transit/tasks/main.yml", "Проверка параметров межсерверного AWG 3+",
         {"awg3_peer_tunnel_address": "10.77.0.2", "awg3_transit_address": "10.77.0.1/32"},
         {"awg3_peer_tunnel_address": "exit.example.invalid", "awg3_transit_address": "10.77.0.1/32"}),
        ("roles/entry_dns/tasks/main.yml", "Проверка upstream-серверов локального переопределения DoT",
         {"item": DOT}, {"item": {"address": "dns.example.invalid", "tls_name": "dns.example.invalid"}}),
        ("roles/entry_dns/tasks/main.yml", "Российские имена: проверка серверов DoT",
         {"item": DOT}, {"item": {"tls_name": "common.dot.dns.yandex.net"}}),
        ("roles/sing_box/tasks/main.yml", "Проверка структуры постоянного локального переопределения DoH",
         {"sing_box_runtime_dns_override": {"server": "77.88.8.8"}},
         {"sing_box_runtime_dns_override": {"server": "dns.example.invalid"}}),
        ("roles/sing_box/tasks/main.yml", "Проверка структуры постоянного локального переопределения DoH",
         {"sing_box_runtime_dns_override": {}}, {"sing_box_runtime_dns_override": {"server_port": 443}}),
        ("roles/transit_tls/tasks/main.yml", "Проверка параметров запасного транспорта на EXIT",
         {"security_interserver_peer_ipv4": "198.51.100.10"}, {"security_interserver_peer_ipv4": ""}),
    )

    def test_valid_address_passes_and_wrong_one_is_refused(self) -> None:
        tasks: list[dict] = []
        expected: dict[int, tuple[str, str]] = {}
        for relative, name, good, bad in self.CASES:
            checks = [item for item in find_task(relative, name)["ansible.builtin.assert"]["that"]
                      if "ansible.utils.ipv4" in item]
            self.assertTrue(checks, name)
            for values, outcome in ((good, ("False", "All assertions passed")), (bad, ("True", "Assertion failed"))):
                number = len(expected)
                expected[number] = outcome
                tasks.append({"name": name, "ansible.builtin.assert": {"that": checks}, "vars": values,
                              "register": f"check_{number}", "ignore_errors": True})
                tasks.append({"ansible.builtin.debug": {
                    "msg": f"RESULT {number} {{{{ check_{number} is failed }}}} {{{{ check_{number}.msg | default('') }}}}"}})
        with tempfile.TemporaryDirectory() as folder:
            result = run_play(Path(folder), tasks)
        output = result.stdout + result.stderr
        if re.search(r"ansible\.utils\.ipv4.{0,120}(not found|Could not load|No filter named)"
                     r"|(not found|Could not load|No filter named).{0,120}ansible\.utils\.ipv4", output):
            self.skipTest("нужна коллекция ansible.utils")
        self.assertEqual(result.returncode, 0, output[-3000:])
        # Ответ читается только из вывода debug: рядом с ошибкой Ansible с 2.19
        # печатает и строки сценария с тем же текстом.
        found = {int(number): (failed, message)
                 for number, failed, message in re.findall(r'"msg": "RESULT (\d+) (True|False) ([^"]*)"', result.stdout)}
        self.assertEqual(found, expected, output[-3000:])


class TypeTestsOnValuesThatMayBeMissing(unittest.TestCase):
    """Тест типа на значении, которого нет, с 2.19 - ошибка, а не «нет».

    До 2.19 `x is mapping`, `is string`, `is none`, `is number`, `is true`, `is
    false`, `is sameas(...)` на неопределённой переменной отвечали false (а с not
    - true), и задача молча пропускалась; `is callable` отвечал true. В 2.21 то
    же условие останавливает задачу ошибкой «is undefined». В проверках assert
    исход прежний - запуск останавливается; в условии пропуска задачи и в
    шаблоне значение сначала проверяется на `is defined` или получает default.
    """

    def test_no_task_is_skipped_by_a_type_test_on_a_missing_value(self) -> None:
        found: list[str] = []
        for path in task_files():
            for document in documents_of(path):
                found += [f"{path.relative_to(ROOT).as_posix()} {line}" for line in unguarded_type_tests(document)]
        self.assertEqual(found, [])

    def test_no_template_or_value_tests_the_type_of_a_missing_value(self) -> None:
        # Условия задач - не единственное место: тот же тест типа в шаблоне .j2 или
        # в значении переменной до 2.19 вёл в ветку «нет», а с 2.19 роняет задачу.
        found: list[str] = []
        checked = 0
        templates = [*(ROOT / "roles").rglob("*.j2"), *(ROOT / "playbooks").rglob("*.j2"),
                     *(ROOT / "tests").rglob("*.j2")]
        for path in sorted(templates):
            checked += 1
            lines = template_type_tests(path.read_text(encoding="utf-8"))
            self.assertIsNotNone(lines, f"{path.relative_to(ROOT).as_posix()}: шаблон не разобран")
            found += [f"{path.relative_to(ROOT).as_posix()} {line}" for line in lines]
        for path in sorted({*task_files(), *(ROOT / "inventory" / "example").rglob("*.yml")}):
            for key, text in templated_values(documents_of(path)):
                checked += 1
                lines = template_type_tests(text)
                self.assertIsNotNone(lines, f"{path.relative_to(ROOT).as_posix()} {key}: выражение не разобрано")
                found += [f"{path.relative_to(ROOT).as_posix()} {key}: {line}" for line in lines]
        self.assertEqual(found, [])
        self.assertGreater(checked, 2500)

    def test_the_scanner_reads_templates(self) -> None:
        unguarded = (
            "{% if pair is mapping %}{{ pair | to_json }}{% endif %}",
            "{{ 'да' if pair.key is none else 'нет' }}",
            "{% if pair is true %}включено{% endif %}",
            # Имя проверено на is defined, но тест типа стоит раньше.
            "{% if pair is string or pair is defined %}{{ pair }}{% endif %}",
        )
        for text in unguarded:
            with self.subTest(template=text):
                self.assertEqual(len(template_type_tests(text)), 1)
        guarded = (
            "{% if pair is defined and pair is mapping %}{{ pair | to_json }}{% endif %}",
            "{% set found = layers | default({}) %}{{ found is mapping }}",
            "{% for row in rows %}{{ row is string }}{% endfor %}",
            "{% for name, value in pairs.items() %}{{ value is none }}{% endfor %}",
            "{% set box = namespace(value=1) %}{% set box.value = 2 %}{{ box.value is number }}",
            "{% macro show(value) %}{{ value is string }}{% endmacro %}",
            "{{ (pair | default('')) is string }}",
            "{{ item is mapping }}",
            "{{ pair is defined }}",
        )
        for text in guarded:
            with self.subTest(template=text):
                self.assertEqual(template_type_tests(text), [])
        self.assertIsNone(template_type_tests("{% if pair is mapping %}"))
        values = [{"name": "Задача", "when": "{{ skipped }}", "vars": {"kind": "{{ pair is mapping }}"},
                   "ansible.builtin.copy": {"content": "{{ text }}", "dest": "/etc/awg/stand", "mode": "0600"}}]
        self.assertEqual(list(templated_values(values)), [("kind", "{{ pair is mapping }}"), ("content", "{{ text }}")])

    def test_the_scanner_tells_a_guarded_test_from_an_unguarded_one(self) -> None:
        unguarded = [{"name": "Перенос", "when": ["enabled | bool", "pair is mapping"]}]
        self.assertEqual(len(unguarded_type_tests(unguarded)), 1)
        self.assertEqual(len(unguarded_type_tests([{"name": "Перенос", "when": "pair.key is not none"}])), 1)
        # Эти тесты до 2.19 тоже отвечали на значение, которого нет, без ошибки.
        for test in ("true", "false", "sameas(false)", "callable", "boolean", "sequence", "escaped", "url"):
            with self.subTest(test=test):
                self.assertEqual(len(unguarded_type_tests([{"name": "Перенос", "when": f"pair is {test}"}])), 1)
        # is defined, truthy и сравнение на значении, которого нет, ведут себя в 2.21 как раньше.
        for test in ("pair is defined", "pair is truthy", "pair is match('^a')", "pair == 'a'"):
            with self.subTest(test=test):
                self.assertEqual(unguarded_type_tests([{"name": "Перенос", "when": test}]), [])
        for guarded in (
            ["pair is defined", "pair is mapping"],
            ["pair is defined and pair is mapping"],
            ["(pair | default({})) is mapping"],
            ["pair | default('') is string"],
        ):
            with self.subTest(condition=guarded):
                self.assertEqual(unguarded_type_tests([{"name": "Перенос", "when": guarded}]), [])
        # Проверка assert останавливает запуск при любом из двух исходов.
        self.assertEqual(
            unguarded_type_tests([{"name": "Проверка", "ansible.builtin.assert": {"that": ["pair is mapping"]}}]), [])

    @unittest.skipUnless(PLAYBOOK and os.name != "nt", "нужен ansible-playbook на Linux")
    def test_condition_list_stops_at_the_first_false_item(self) -> None:
        # На это опирается перенос пары VLESS Encryption (roles/front): условие с
        # тестом типа стоит в списке после `is defined` и без переменной не вычисляется.
        transfer = find_task("roles/front/tasks/main.yml", "Перенос: пара VLESS Encryption прежнего FRONT")
        guard = [item for item in transfer["when"] if "vault_front_vless_encryption_pair" in item]
        self.assertEqual(guard[:2], ["vault_front_vless_encryption_pair is defined",
                                     "vault_front_vless_encryption_pair is mapping"])
        tasks = [{"name": "Перенос", "ansible.builtin.debug": {"msg": "RAN"}, "when": guard}]
        with tempfile.TemporaryDirectory() as folder:
            result = run_play(Path(folder), tasks, environment={"ANSIBLE_DISPLAY_SKIPPED_HOSTS": "True"})
        self.assertEqual(result.returncode, 0, result.stdout[-2000:] + result.stderr[-2000:])
        self.assertIn("skipping: [localhost]", result.stdout)
        self.assertNotIn('"msg": "RAN"', result.stdout)


@unittest.skipUnless(PLAYBOOK and os.name != "nt", "нужен ansible-playbook на Linux")
class ValueThatRefersToAMissingVariable(unittest.TestCase):
    """lookup('vars', имя, default=...) с 2.19 не заменяет значение, которое нельзя вычислить.

    Файл настроек сервера (roles/settings) записывает null вместо значения
    переменной, которая ссылается на несуществующую. До 2.19 это делал сам
    lookup. В 2.21 он подставляет default только для имени, которого нет вовсе, а
    для такой переменной возвращает неопределённое значение: шаблон падал, и файл
    записывался без единого значения. Список и словарь с такой ссылкой внутри
    lookup в 2.21 возвращает как есть, и шаблон падал позже, при записи.
    """

    TEMPLATE = ROOT / "roles" / "settings" / "templates" / "settings.json.j2"
    VALUES = {
        "stand_plain": True,
        "stand_number": 5300,
        "stand_servers": [{"address": "77.88.8.8", "tls_name": "{{ 'common' ~ '.dot.dns.yandex.net' }}"}],
        "stand_broken": "{{ stand_no_such_variable }}",
        "stand_chain": "{{ stand_broken }}",
        "stand_broken_list": ["{{ stand_no_such_variable }}"],
        "stand_broken_servers": [{"address": "77.88.8.8", "tls_name": "{{ stand_no_such_variable }}"}],
        "stand_broken_deep": {"paths": [{"exit": {"address": "{{ stand_no_such_variable }}"}}], "port": 443},
        "stand_points_at_broken": "{{ stand_broken_servers if stand_plain else [] }}",
        "stand_wrong_filter": ["{{ 'proxy' | stand_no_such_filter }}"],
    }

    def render(self, directory: Path, names: list[str]) -> subprocess.CompletedProcess:
        play_vars = {
            "awg_node_role": "exit",
            "settings_unset_mark": "__kalimera_settings_unset__",
            "settings_features": {},
            "settings_registry": [{"key": "stand", "roles": ["exit"], "config_vars": names}],
            **self.VALUES,
        }
        tasks = [{"ansible.builtin.template": {
            "src": str(self.TEMPLATE), "dest": str(directory / "settings.json"), "mode": "0600"}}]
        return run_play(directory, tasks, play_vars)

    def test_settings_file_keeps_the_other_values(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            result = self.render(directory, ["stand_plain", "stand_broken", "stand_absent"])
            self.assertEqual(result.returncode, 0, result.stdout[-3000:] + result.stderr[-2000:])
            written = json.loads((directory / "settings.json").read_text(encoding="utf-8"))
        self.assertEqual(written, {
            "schema": 1, "role": "exit", "layers": None,
            "settings": {"stand": {"config": {"stand_plain": True, "stand_broken": None, "stand_absent": None}}},
        })

    def test_reference_inside_a_list_or_a_dictionary_gives_null_too(self) -> None:
        broken = ["stand_broken", "stand_chain", "stand_broken_list", "stand_broken_servers", "stand_broken_deep",
                  "stand_points_at_broken", "stand_absent"]
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            result = self.render(directory, ["stand_plain", "stand_number", "stand_servers", *broken])
            self.assertEqual(result.returncode, 0, result.stdout[-3000:] + result.stderr[-2000:])
            written = json.loads((directory / "settings.json").read_text(encoding="utf-8"))
        self.assertEqual(written["settings"]["stand"]["config"], {
            "stand_plain": True,
            "stand_number": 5300,
            "stand_servers": [{"address": "77.88.8.8", "tls_name": "common.dot.dns.yandex.net"}],
            **dict.fromkeys(broken),
        })

    def test_value_that_cannot_be_computed_for_another_reason_still_fails(self) -> None:
        # Ошибка в самом выражении - не «переменной нет»: шаблон падает в обеих
        # версиях, и роль записывает файл без значений (ветка rescue).
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            result = self.render(directory, ["stand_plain", "stand_wrong_filter"])
            self.assertFalse((directory / "settings.json").exists())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("stand_no_such_filter", result.stdout + result.stderr)


class FailureReasonOfHiddenTasks(unittest.TestCase):
    """С 2.19 no_log скрывает вывод задачи, но не причину её отказа.

    До 2.19 об отказавшей задаче с no_log в выводе была одна строка «вывод
    скрыт». В 2.21 перед ней печатается «[ERROR]: Task failed: ...» с сообщением
    задачи или модуля: оно идёт в журнал deploy и в kalimera-deploy --attach.
    Вывод команды, её аргументы и содержимое файлов по-прежнему скрыты. Поэтому
    сообщение fail и assert под no_log - только постоянный текст: значение
    переменной в нём оказалось бы в журнале. То же с validate у lineinfile,
    blockinfile и replace: в сообщение попадает вывод программы проверки.
    """

    def test_no_hidden_task_puts_a_value_into_its_failure_message(self) -> None:
        checked, found = hidden_messages({path: documents_of(path) for path in task_files()})
        self.assertEqual(found, [])
        # Сканер видит проверки под no_log: в ролях и плейбуках их два десятка.
        self.assertGreaterEqual(checked, 20)

    def test_the_scanner_sees_a_message_built_from_variables(self) -> None:
        stand = Path("/stand/roles/stand/tasks/main.yml")
        inner = Path("/stand/roles/stand/tasks/inner.yml")

        def found(tasks: list, included: list | None = None) -> list[str]:
            return hidden_messages({stand: [tasks], inner: [included or []]})[1]

        fail = {"name": "Отказ", "ansible.builtin.fail": {"msg": "Неверный ключ {{ vault_stand_key }}"}}
        check = {"name": "Проверка", "ansible.builtin.assert": {
            "that": ["vault_stand_key | length == 44"], "fail_msg": "Ключ {{ vault_stand_key }} не той длины"}}
        alias = {"name": "Проверка", "assert": {"that": ["ready | bool"], "msg": "{% if ready %}а{% endif %}"}}
        validated = {"name": "Строка", "ansible.builtin.lineinfile": {
            "path": "/etc/awg/stand.conf", "line": "key={{ vault_stand_key }}", "validate": "/usr/bin/stand-check %s"}}
        for task in (fail, check, alias, validated):
            with self.subTest(task=task["name"], how="свой no_log"):
                self.assertEqual(len(found([{**task, "no_log": True}])), 1)
            with self.subTest(task=task["name"], how="no_log блока"):
                self.assertEqual(len(found([{"name": "Блок", "no_log": True, "block": [task]}])), 1)
            with self.subTest(task=task["name"], how="no_log сценария"):
                self.assertEqual(len(found([{"hosts": "all", "no_log": True, "tasks": [task]}])), 1)
            with self.subTest(task=task["name"], how="без no_log"):
                self.assertEqual(found([task, {**task, "no_log": False}]), [])
        constant = {"name": "Проверка", "no_log": True, "ansible.builtin.assert": {
            "that": ["vault_stand_key | length == 44"], "fail_msg": "Ключ не той длины"}}
        copied = {"name": "Файл", "no_log": True, "ansible.builtin.copy": {
            "dest": "/etc/awg/stand.conf", "content": "{{ vault_stand_key }}", "validate": "/usr/bin/stand-check %s"}}
        self.assertEqual(hidden_messages({stand: [[constant, copied]]}), (1, []))
        # Задачи подключённого файла наследуют no_log подключения.
        include = {"name": "Подключение", "ansible.builtin.include_tasks": "inner.yml", "no_log": True}
        self.assertEqual(len(found([include], [fail])), 1)
        self.assertEqual(found([{**include, "no_log": False}], [fail]), [])
        self.assertEqual(found([include], [constant]), [])
        # Файл, который по тексту задачи не узнать, проверить нельзя: об этом сказано.
        for unknown in ({"ansible.builtin.include_tasks": "{{ stand_file }}"},
                        {"ansible.builtin.include_role": {"name": "stand"}}):
            with self.subTest(include=unknown):
                self.assertEqual(len(found([{"name": "Подключение", "no_log": True, **unknown}])), 1)
        self.assertEqual(len(found([{"hosts": "all", "no_log": True, "roles": ["stand"]}])), 1)
        self.assertEqual(found([{"hosts": "all", "roles": ["stand"], "tasks": [constant]}]), [])

    @unittest.skipUnless(PLAYBOOK and os.name != "nt", "нужен ansible-playbook на Linux")
    def test_failed_hidden_tasks_keep_the_values_out_of_the_output(self) -> None:
        # Значение стенда - не секрет: по нему видно, попало ли значение в вывод.
        value = "STAND-VALUE-of-a-hidden-task"
        accounts = find_task("roles/security/tasks/main.yml", "Проверка материала учётных записей")
        peers = find_task("roles/exit/tasks/main.yml", "Проверка: EXIT сервер - этап 4")
        cases = (
            (accounts, {"security_admin_user": "kalimera", "security_admin_password_hash": value,
                        "security_root_password_hash": value}),
            (peers, {"awg_interserver_entry_address": "10.77.0.1/32", "vault_exit_peers": [{"allowed_ips": [value]}]}),
        )
        tasks: list[dict] = []
        for task, values in cases:
            self.assertIs(task.get("no_log"), True, task["name"])
            tasks.append({"name": task["name"], "ansible.builtin.assert": task["ansible.builtin.assert"],
                          "vars": values})
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            tasks.append({"name": "Команда", "ansible.builtin.command": {
                "argv": ["/bin/sh", "-c", f"echo out-{value}; echo err-{value} >&2; exit 3"]}})
            tasks.append({"name": "Файл", "ansible.builtin.copy": {
                "content": f"{value}\n", "dest": str(directory / "absent" / "stand.conf"), "mode": "0600"}})
            tasks.append({"name": "Цикл", "ansible.builtin.command": {"argv": ["/bin/false", "{{ item }}"]},
                          "loop": [value]})
            for number, task in enumerate(tasks):
                task.update({"no_log": True, "ignore_errors": True, "register": f"hidden_{number}"})
            tasks.append({"ansible.builtin.debug": {"msg": "FAILED " + " ".join(
                f"{{{{ hidden_{number} is failed }}}}" for number in range(len(tasks)))}})
            result = run_play(directory, tasks)
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output[-3000:])
        self.assertIn('"msg": "FAILED True True True True True"', result.stdout, output[-3000:])
        blocks = result.stdout.split("\nTASK [")[1:6]
        self.assertEqual(len(blocks), 5, output[-3000:])
        for block in blocks:
            self.assertIn("the output has been hidden", block)
        self.assertNotIn(value, output)


class DsaWarningAtEveryStart(unittest.TestCase):
    """ansible-core 2.19-2.21 с cryptography 51 печатает предупреждение при каждом запуске.

    Модуль ansible._internal._ssh._ssh_agent подключает из cryptography ключи DSA,
    а cryptography 51 объявила их устаревшими. Две строки в stderr шли в журнал
    deploy при каждом ansible-galaxy и ansible-playbook, а когда шаг не мог
    начаться, занимали на экране место причины ошибки. Снимается одно это
    сообщение одного модуля: остальные предупреждения Python видны.
    """

    FILTER = "ignore:DSA is deprecated and support will be removed:UserWarning:ansible._internal._ssh._ssh_agent"

    def test_filter_is_added_once_and_the_owner_filters_stay(self) -> None:
        self.assertEqual(progress.ANSIBLE_DSA_WARNING_FILTER, self.FILTER)
        env: dict[str, str] = {}
        progress.quiet_ansible_dsa_warning(env)
        self.assertEqual(env, {"PYTHONWARNINGS": self.FILTER})
        progress.quiet_ansible_dsa_warning(env)
        self.assertEqual(env, {"PYTHONWARNINGS": self.FILTER})
        env = {"PYTHONWARNINGS": "error::ResourceWarning"}
        progress.quiet_ansible_dsa_warning(env)
        self.assertEqual(env["PYTHONWARNINGS"], "error::ResourceWarning," + self.FILTER)

    def test_stage_environment_carries_the_filter(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            tracker = progress.DeployProgress(
                ["apply:site.yml"], Path(folder) / progress.PROFILE_NAME, baseline_path=None, environment={})
            env = tracker.environment({"PATH": "/usr/bin", "PYTHONWARNINGS": "default"}, "apply:site.yml")
        self.assertEqual(env["PYTHONWARNINGS"], "default," + self.FILTER)
        self.assertEqual(env["PATH"], "/usr/bin")

    def test_installer_sets_the_filter_before_it_starts_anything(self) -> None:
        # Еженедельное окно запускает установщик без ./deploy (kalimera-weekly).
        seen: list[str] = []
        session = deploy.deploy_detach.DeploySession()
        with mock.patch.dict(os.environ, {"PYTHONWARNINGS": "default"}), \
                mock.patch.object(deploy, "SESSION", session), \
                mock.patch.object(deploy, "run_installer",
                                  side_effect=lambda: seen.append(os.environ["PYTHONWARNINGS"])):
            deploy.main()
        self.assertEqual(seen, ["default," + self.FILTER])

    def test_only_this_message_of_this_module_is_hidden(self) -> None:
        program = (
            "import warnings\n"
            "class CryptographyDeprecationWarning(UserWarning):\n"
            "    pass\n"
            "def say(text, module):\n"
            "    warnings.warn_explicit(text, CryptographyDeprecationWarning, 'stand.py', 18, module=module)\n"
            "say('DSA is deprecated and support will be removed in a future release. Use a more modern "
            "signature algorithm.', 'ansible._internal._ssh._ssh_agent')\n"
            "say('RSA key is too short', 'ansible._internal._ssh._ssh_agent')\n"
            "say('DSA is deprecated and support will be removed in a future release.', 'paramiko.dsskey')\n"
            "warnings.warn('stand warning of the program', UserWarning)\n"
        )
        env = {"PATH": os.environ.get("PATH", "")}
        progress.quiet_ansible_dsa_warning(env)
        result = subprocess.run([sys.executable, "-c", program], capture_output=True, text=True, env=env,  # noqa: S603
                                timeout=60, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        # Python принял фильтр: о неверном параметре -W он сообщил бы в stderr.
        self.assertNotIn("Invalid -W option", result.stderr)
        self.assertEqual(result.stderr.count("DSA is deprecated"), 1, result.stderr)
        self.assertIn("RSA key is too short", result.stderr)
        self.assertIn("stand warning of the program", result.stderr)

    @unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
    def test_wrapper_gives_the_filter_to_galaxy_and_to_the_installer(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            calls = root / "calls.txt"
            venv = root / "data" / "awg-iac" / "controller-venv" / "bin"
            venv.mkdir(parents=True)
            # Python управляющего окружения записывает вызов и свой PYTHONWARNINGS;
            # проверку блокировки deploy выполняет настоящий Python.
            (venv / "python").write_text(
                "#!/usr/bin/env bash\n"
                'printf "python|%s|%s\\n" "${PYTHONWARNINGS:-}" "$*" >> "$CALLS"\n'
                f'if [[ "$*" == *deploy_detach.py* ]]; then exec {sys.executable} "$@"; fi\n'
                "exit 0\n",
                encoding="utf-8",
            )
            (venv / "ansible-galaxy").write_text(
                '#!/usr/bin/env bash\nprintf "galaxy|%s|%s\\n" "${PYTHONWARNINGS:-}" "$*" >> "$CALLS"\n',
                encoding="utf-8",
            )
            tools = root / "tools"
            tools.mkdir()
            for name in ("python3", "ssh", "ssh-keygen", "ssh-copy-id", "openssl", "sshpass", "ssss-split",
                         "ssss-combine"):
                (tools / name).write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            for path in (venv / "python", venv / "ansible-galaxy", *tools.iterdir()):
                path.chmod(0o755)
            # ANSIBLE_LOCAL_TEMP задан: без него ./deploy от root создаёт каталог
            # /run/kalimera-ansible на самой системе, вне каталога теста.
            base = {
                "PATH": f"{tools}:/usr/bin:/bin", "HOME": str(root), "XDG_DATA_HOME": str(root / "data"),
                "CALLS": str(calls), "TERM": "dumb", progress.ENV_LOG_DIR: str(root / "state"),
                "ANSIBLE_LOCAL_TEMP": str(root / "tmp"),
            }
            for given, wanted in (
                (None, self.FILTER),
                ("error::ResourceWarning", "error::ResourceWarning," + self.FILTER),
                ("default," + self.FILTER, "default," + self.FILTER),
            ):
                with self.subTest(given=given):
                    calls.unlink(missing_ok=True)
                    env = dict(base) if given is None else {**base, "PYTHONWARNINGS": given}
                    result = subprocess.run([BASH, str(ROOT / "deploy"), "--summary"], env=env,  # noqa: S603
                                            capture_output=True, text=True, timeout=60, check=False)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    lines = calls.read_text(encoding="utf-8").splitlines()
                    galaxy = [line.split("|")[1] for line in lines if line.startswith("galaxy|")]
                    installer = [line.split("|")[1] for line in lines if "interactive_deploy.py" in line]
                    self.assertEqual((galaxy, installer), ([wanted], [wanted]), lines)

    @unittest.skipUnless(PLAYBOOK and os.name != "nt", "нужен ansible-playbook на Linux")
    def test_real_start_shows_the_reason_and_other_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            # Постороннее предупреждение Python в том же процессе Ansible.
            (directory / "site").mkdir()
            (directory / "site" / "sitecustomize.py").write_text(
                "import warnings\nwarnings.warn('stand warning at start', UserWarning)\n", encoding="utf-8")
            env = dict(os.environ)
            env.pop("ANSIBLE_CONFIG", None)
            env.pop("PYTHONWARNINGS", None)
            env.update({"ANSIBLE_NOCOLOR": "1", "ANSIBLE_LOCALHOST_WARNING": "False",
                        "ANSIBLE_LOCAL_TEMP": str(directory / "tmp"), "PYTHONPATH": str(directory / "site")})
            progress.quiet_ansible_dsa_warning(env)
            result = subprocess.run(  # noqa: S603
                [PLAYBOOK, "-i", "localhost,", str(directory / "missing-playbook.yml")],
                capture_output=True, text=True, env=env, cwd=directory, timeout=120, check=False,
            )
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("DSA is deprecated", output)
        self.assertNotIn("Invalid -W option", output)
        self.assertIn("stand warning at start", result.stderr)
        self.assertIn("missing-playbook.yml", output)


class OutputOfShortCommands(unittest.TestCase):
    """Рядом с ошибкой короткой команды Ansible с 2.19 печатает саму задачу.

    Перед строками ответа сервера появился блок «[ERROR]: ... Origin: ...» с
    текстом команды, а сообщение об отказе команды стало другим. Это сообщение
    Ansible дописывает к выводу программы без перевода строки: оно приклеивается
    к последней строке ответа. Предохранители перезагрузки завершаются с кодом 1
    или 3 при каждом FAIL, WAIT и HOLD, и к подсказке с командой в причине отказа
    перезагрузки и в Telegram добавлялся текст Ansible - в 2.21 более длинный.
    """

    HEAD = (
        "NEED\tyes\tlinux-image-6.8.0-100-generic\n"
        "OK\tсервер работает достаточно долго\t\n"
        "HOLD\tядро 6.8.0-100-generic установлено недавно\t10 ч назад\n"
    )
    FAIL = ("FAIL\tхранилище секретов не откроется после перезагрузки\t"
            "пакет не читается: cascade-check; sudo kalimera-secretctl check")
    WAIT = "WAIT\tидёт kalimera-deploy\t"
    # Как печатает сам Ansible: 2.18 - одна строка заголовка, 2.21 - ещё и блок об ошибке перед ней.
    BEFORE = "exit-managed | FAILED | rc=1 >>\n{rows}non-zero return code\n"
    AFTER = (
        "[ERROR]: Task failed: Module failed: The command exited with a non-zero return code.\n"
        "Origin: <adhoc 'command' task>\n"
        "\n"
        "{{'action': 'command', 'args': {{'_raw_params': '/usr/local/sbin/kalimera-reboot-guard prepare'}}, "
        "'timeout': 0, 'async_val': 0, [...]\n"
        "\n"
        "exit-managed | FAILED | rc=1 >>\n{rows}The command exited with a non-zero return code.\n"
    )

    def test_guard_rows_are_read_from_the_output_of_both_versions(self) -> None:
        for label, shape in (("2.18", self.BEFORE), ("2.21", self.AFTER)):
            with self.subTest(version=label, last="FAIL"):
                report = deploy.parse_guard_output("exit", shape.format(rows=self.HEAD + self.FAIL))
                self.assertTrue(report.answered and report.need)
                self.assertEqual(report.need_reason, "linux-image-6.8.0-100-generic")
                self.assertEqual(report.problems("FAIL"), [
                    "хранилище секретов не откроется после перезагрузки: "
                    "пакет не читается: cascade-check; sudo kalimera-secretctl check"])
                self.assertEqual(report.problems("HOLD"), ["ядро 6.8.0-100-generic установлено недавно: 10 ч назад"])
            with self.subTest(version=label, last="WAIT"):
                # Строка без подробностей: текст Ansible занимал их место.
                report = deploy.parse_guard_output("exit", shape.format(rows=self.HEAD + self.WAIT))
                self.assertEqual(report.problems("WAIT"), ["идёт kalimera-deploy"])
                self.assertEqual(report.rows[-1], ("WAIT", "идёт kalimera-deploy", ""))
        # Без отказа Ansible ничего не дописывает: ответ читается как есть.
        calm = "exit-managed | CHANGED | rc=0 >>\nNEED\tno\t\nOK\tконфигурация SSH без ошибок\t\n"
        self.assertEqual(deploy.parse_guard_output("exit", calm).rows, (("OK", "конфигурация SSH без ошибок", ""),))
        # На ENTRY программа запускается без Ansible: её строки не меняются.
        local = "NEED\tno\t\nFAIL\tконфигурация SSH содержит ошибку\tпричина: sudo sshd -t\n"
        self.assertEqual(deploy.parse_guard_output("entry", local).problems("FAIL"),
                         ["конфигурация SSH содержит ошибку: причина: sudo sshd -t"])
        # Сервер недоступен: строки NEED нет, ответом это не считается.
        unreachable = (
            "[ERROR]: Task failed: Failed to connect to the host via ssh: ssh: connect to host 192.0.2.20 port 22: "
            "Connection refused\nOrigin: <adhoc 'command' task>\n\n{'action': 'command', 'args': {'_raw_params': "
            "'/usr/local/sbin/kalimera-reboot-guard check'}, 'timeout': 0, 'async_val': [...]\n\n"
            "exit.example.invalid | UNREACHABLE! => {\n    \"changed\": false,\n    \"unreachable\": true\n}\n"
        )
        self.assertFalse(deploy.parse_guard_output("exit", unreachable).answered)

    @unittest.skipUnless(ADHOC and BASH and os.name != "nt", "нужен ansible на Linux")
    def test_real_short_command_gives_the_guard_rows_without_the_text_of_ansible(self) -> None:
        # Настоящий ansible и та же функция, что вызывает перезагрузка каскада;
        # вместо kalimera-reboot-guard - программа с его строками и кодами возврата.
        cases = (
            (1, self.FAIL, ("FAIL", "хранилище секретов не откроется после перезагрузки",
                            "пакет не читается: cascade-check; sudo kalimera-secretctl check")),
            (3, self.WAIT, ("WAIT", "идёт kalimera-deploy", "")),
            (0, "OK\tхранилище секретов откроется после перезагрузки\t",
             ("OK", "хранилище секретов откроется после перезагрузки", "")),
        )
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            (directory / "hosts.yml").write_text(yaml.safe_dump({"all": {"hosts": {"exit-managed": {
                "ansible_connection": "local", "ansible_become": False,
                "ansible_python_interpreter": sys.executable}}}}), encoding="utf-8")
            (directory / "vault-password").write_text("stand\n", encoding="utf-8")
            guard = directory / "guard"
            environment = {"ANSIBLE_NOCOLOR": "1", "ANSIBLE_LOCAL_TEMP": str(directory / "tmp"),
                           "ANSIBLE_REMOTE_TEMP": str(directory / "tmp"), "ANSIBLE_HOME": str(directory / "home")}
            with mock.patch.dict(os.environ, environment), \
                    mock.patch.object(deploy, "REBOOT_GUARD_PATH", guard), \
                    mock.patch.object(deploy, "SESSION", deploy.deploy_detach.DeploySession()):
                os.environ.pop("ANSIBLE_CONFIG", None)
                for code, last, expected in cases:
                    with self.subTest(code=code):
                        rows = "".join(f"printf '%s\\n' '{row}'\n" for row in (self.HEAD + last).splitlines())
                        guard.write_text(f"#!{BASH}\n{rows}exit {code}\n", encoding="utf-8")
                        guard.chmod(0o755)
                        report = deploy.run_reboot_guard(
                            directory, directory / "hosts.yml", directory / "vault-password", "exit-managed", "prepare")
                        self.assertTrue(report.answered and report.need, report)
                        self.assertEqual(report.need_reason, "linux-image-6.8.0-100-generic")
                        self.assertEqual(report.rows[-1], expected)
                        self.assertEqual(len(report.rows), 3)


if __name__ == "__main__":
    unittest.main()
