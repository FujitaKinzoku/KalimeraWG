#!/usr/bin/env python3
"""Слои настроек каскада: какое значение получает каждый сервер и из какого файла.

Одна и та же переменная может быть задана в нескольких местах: в значениях
выпуска (roles/*/defaults/main.yml), для всего каскада (группа all), для роли
(группы entry, exit, front) и для одного сервера. Ansible берёт верхнее из
заданных, и по самим файлам не видно, какое значение действует на каком сервере
и какая запись лишняя. Модуль читает inventory в том же порядке, что и Ansible,
и отвечает на эти вопросы без запуска Ansible и без пароля Vault.

Порядок источников, от низшего к высшему. Он сверен с настоящим
ansible-inventory в tests/test_settings_layers.py:

    значения выпуска                      roles/*/defaults/main.yml
    каскад   hosts.yml, vars группы all
    роль     hosts.yml, vars групп сервера
    каскад   group_vars/all
    роль     group_vars/<группа>
    сервер   hosts.yml, переменные самого сервера
    сервер   host_vars/<сервер>

Слои в этом списке чередуются: vars группы в hosts.yml стоят ниже
group_vars/all. Поэтому слой берётся у того источника, чьё значение действует,
а не выводится из названия файла.

Значения показаны такими, какими записаны: выражения Jinja не вычисляются.
Секреты не выводятся: файл, зашифрованный Vault целиком, пропускается и только
называется, значение с тегом !vault и переменная с секретным именем заменяются
пометкой. Переменные из зашифрованного файла модулю не видны вовсе.

Вне модуля остаётся то, что Ansible накладывает поверх inventory во время
запуска: параметры -e, set_fact, vars ролей и сценариев.
"""

from __future__ import annotations

import argparse
import datetime
import difflib
import hashlib
import json
import re
import sys
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

# Соседний модуль с общим оформлением вывода: каталог добавляется в путь поиска
# так же, как в interactive_deploy.py. Без него остаётся простой текст.
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import deploy_progress  # noqa: E402
except ImportError:
    deploy_progress = None

LAYER_ORDER = ("default", "cascade", "role", "host")
LAYER_WORDS = {"default": "выпуск", "cascade": "каскад", "role": "роль", "host": "сервер", "unset": "не задано"}
ROLE_TITLES = {"entry": "ENTRY", "exit": "EXIT", "front": "FRONT"}
EVERYONE = "все серверы"
HIDDEN = "скрыто"
COMMAND = "kalimera-settings layers"
HOSTS_FILES = ("hosts.yml", "hosts.yaml")
VAULT_HEADER = "$ANSIBLE_VAULT;"
# Порядок, в котором Ansible ищет переменные группы или сервера: имя без
# расширения (каталог либо файл), затем эти расширения. Берётся первое найденное.
EXTENSIONS = ("", ".yml", ".yaml", ".json")
# Что скрывается по имени. Кроме паролей и ключей - то, что выдаёт каскад
# наблюдателю или относится к владельцу: параметры маскировки AmneziaWG, путь и
# имена маскировки XHTTP, зёрна генерации, идентификаторы REALITY, почта, имя
# запасного профиля AmneziaWG (по нему находят адрес ENTRY). Вывод
# команды виден без пароля sudo, поэтому при сомнении значение скрывается.
SECRET_NAME = re.compile(
    r"password|passwd|secret|token|private|psk|credential|obfuscation|seed|email|uuid|short_id|"
    r"xhttp_path|xhttp_disguise_names|endpoint_name"
)
# Имя роли в начале переменной признаком секрета не считается:
# runtime_secrets_threshold - число долей, а не секрет.
ROLE_PREFIXES = ("runtime_secrets_",)
# Короткий список или словарь печатается как есть, длинный - называется.
INLINE_LIMIT = 48
VALUE_LIMIT = 60
FULL_LINES = 40
# Вложенность групп в hosts.yml: якорь YAML может замкнуть группу на саму себя.
GROUP_DEPTH_LIMIT = 16
DIRECTORY_DEPTH_LIMIT = 8


class UnknownHost(LookupError):
    """Сервера с таким именем нет в hosts.yml."""

    def __str__(self) -> str:
        return f"сервера {self.args[0]} нет в inventory"


class Vaulted:
    """Значение с тегом !vault. Шифртекст не хранится: остаётся отпечаток для сравнения."""

    __slots__ = ("digest",)

    def __init__(self, text: str) -> None:
        self.digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Vaulted) and other.digest == self.digest

    def __hash__(self) -> int:
        return hash(self.digest)

    def __repr__(self) -> str:
        return "<vault>"


class Literal(str):
    """Строка с тегом !unsafe: Ansible не вычисляет в ней шаблон, это не выражение."""


class _Loader(yaml.SafeLoader):
    """SafeLoader с тегами Ansible: без них файл с !vault или !unsafe не читается совсем."""


def _construct_vault(loader: yaml.Loader, node: yaml.Node) -> Vaulted:
    return Vaulted(str(getattr(node, "value", "")))


def _construct_unsafe(loader: yaml.Loader, node: yaml.Node) -> Any:
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return Literal(loader.construct_scalar(node))


_Loader.add_constructor("!vault", _construct_vault)
_Loader.add_constructor("!vault-encrypted", _construct_vault)
_Loader.add_constructor("!unsafe", _construct_unsafe)


@dataclass(eq=False)
class Source:
    """Одно место, где заданы значения: файл или раздел hosts.yml."""

    layer: str   # default | cascade | role | host
    scope: str   # all, имя группы, имя сервера; у значений выпуска - имя роли
    file: str    # путь от каталога inventory, у значений выпуска - roles/<роль>/defaults/main.yml
    values: dict[str, Any]


# --- Секреты, выражения, показ значения ---


def secret_name(name: str) -> bool:
    """Похоже ли имя переменной на секрет."""
    lowered = name.lower()
    if lowered.startswith("vault_"):
        return True
    for prefix in ROLE_PREFIXES:
        if lowered.startswith(prefix):
            lowered = lowered[len(prefix):]
            break
    return lowered.endswith(("_key", "_keys")) or bool(SECRET_NAME.search(lowered))


def _vault_inside(value: Any) -> bool:
    if isinstance(value, Vaulted):
        return True
    if isinstance(value, dict):
        return any(_vault_inside(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(_vault_inside(item) for item in value)
    return False


def _secret_key_inside(value: Any) -> bool:
    """Есть ли в глубине значения ключ с секретным именем (например, private_key у клиента)."""
    if isinstance(value, dict):
        return any(
            (secret_name(str(key)) and not isinstance(item, bool)) or _secret_key_inside(item)
            for key, item in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_secret_key_inside(item) for item in value)
    return False


def secret_value(name: str, value: Any) -> bool:
    """Нужно ли скрыть значение: секретное имя, !vault или секретный ключ внутри."""
    if _vault_inside(value) or _secret_key_inside(value):
        return True
    if isinstance(value, bool):
        # Выключатель секретом не бывает: ssh_password_authentication: false скрывать незачем.
        return False
    return secret_name(name)


def has_expression(value: Any) -> bool:
    """Есть ли в значении шаблон Jinja: тогда показанное - запись, а не итог."""
    if isinstance(value, Literal):
        return False
    if isinstance(value, str):
        return "{{" in value or "{%" in value
    if isinstance(value, dict):
        return any(has_expression(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(has_expression(item) for item in value)
    return False


def _plain(value: Any) -> Any:
    """Значение для JSON и YAML: без служебных типов загрузчика."""
    if isinstance(value, Vaulted):
        return HIDDEN
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_plain(item) for item in value), key=str)
    if isinstance(value, (datetime.date, datetime.datetime)):
        return value.isoformat()
    if isinstance(value, bytes):
        return f"двоичные данные, байт: {len(value)}"
    if isinstance(value, str):
        return str(value)
    return value


def _fingerprint(value: Any) -> str:
    """Строка для сравнения значений: true и 1, "1" и 1 считаются разными."""

    def encode(item: Any) -> Any:
        if isinstance(item, Vaulted):
            return {"!vault": item.digest}
        if isinstance(item, dict):
            return {str(key): encode(part) for key, part in item.items()}
        if isinstance(item, (list, tuple)):
            return [encode(part) for part in item]
        if isinstance(item, bytes):
            return {"!bytes": item.hex()}
        return _plain(item)

    return json.dumps(encode(value), sort_keys=True, ensure_ascii=False)


def _fit(text: str, width: int) -> str:
    return text if len(text) <= width else text[: max(0, width - 1)] + "…"


def _scalar(value: Any) -> bool:
    return value is None or isinstance(value, (bool, int, float, str, datetime.date))


def _word(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return " ".join(value.split()) or '""'
    return str(_plain(value))


def brief(value: Any, limit: int = VALUE_LIMIT) -> str:
    """Значение одной строкой: длинные списки и словари называются, а не печатаются."""
    if isinstance(value, Vaulted):
        return HIDDEN
    if isinstance(value, (list, tuple)):
        if not value:
            return "[]"
        if all(_scalar(item) for item in value):
            text = "[" + ", ".join(_word(item) for item in value) + "]"
            if len(text) <= min(limit, INLINE_LIMIT):
                return text
        return f"список из {len(value)}"
    if isinstance(value, dict):
        if not value:
            return "{}"
        if all(_scalar(item) for item in value.values()):
            text = "{" + ", ".join(f"{key}: {_word(item)}" for key, item in value.items()) + "}"
            if len(text) <= min(limit, INLINE_LIMIT):
                return text
        count = len(value)
        return f"словарь из {count} {'ключа' if count % 10 == 1 and count % 100 != 11 else 'ключей'}"
    return _fit(_word(value), limit)


def _abbreviated(value: Any) -> bool:
    return isinstance(value, (list, dict)) and brief(value).startswith(("список из", "словарь из"))


def _full(value: Any) -> list[str]:
    """Список или словарь целиком, как его записали бы в YAML."""
    text = yaml.safe_dump(_plain(value), allow_unicode=True, default_flow_style=False, sort_keys=False, width=100)
    lines = text.rstrip("\n").split("\n")
    if len(lines) > FULL_LINES:
        lines = lines[:FULL_LINES] + [f"… и ещё строк: {len(lines) - FULL_LINES}"]
    return lines


# --- Чтение файлов ---


def _is_dir(path: Path) -> bool:
    # До Python 3.12 is_dir и is_file при отказе в доступе не отвечают «нет», а падают.
    try:
        return path.is_dir()
    except OSError:
        return False


def _is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def _directory_files(path: Path, unreadable: list[Path], depth: int = 0) -> list[Path]:
    """Файлы каталога переменных в порядке Ansible: по имени, вложенные каталоги на своём месте."""
    try:
        names = sorted(item.name for item in path.iterdir())
    except OSError:
        unreadable.append(path)
        return []
    found: list[Path] = []
    for name in names:
        if name.startswith(".") or name.endswith("~"):
            continue
        item = path / name
        if _is_dir(item) and "." not in item.suffix:
            # Предел глубины: ссылка каталога на самого себя иначе обходилась бы без конца.
            if depth < DIRECTORY_DEPTH_LIMIT:
                found += _directory_files(item, unreadable, depth + 1)
        elif _is_file(item) and item.suffix in EXTENSIONS:
            found.append(item)
    return found


def _vars_files(base: Path, name: str) -> tuple[Path | None, list[Path], list[Path], list[Path]]:
    """Что Ansible прочитает для группы или сервера.

    Возвращает выбранный путь, его файлы, заслонённые пути и каталоги, которые
    не удалось открыть. Ansible перебирает <имя>, <имя>.yml, <имя>.yaml,
    <имя>.json и останавливается на первом найденном: каталог group_vars/all
    заслоняет файл group_vars/all.yml.
    """
    taken: Path | None = None
    files: list[Path] = []
    ignored: list[Path] = []
    unreadable: list[Path] = []
    for extension in EXTENSIONS:
        path = base / (name + extension)
        directory = _is_dir(path)
        if not directory and not _is_file(path):
            continue
        if taken is None:
            taken = path
            files = _directory_files(path, unreadable) if directory else [path]
        else:
            ignored.append(path)
    return taken, files, ignored, unreadable


def _read_error(error: Exception) -> str:
    if isinstance(error, FileNotFoundError):
        return "файл не найден"
    if isinstance(error, PermissionError):
        return "нет прав на чтение"
    if isinstance(error, UnicodeError):
        return "файл не в кодировке UTF-8"
    return "файл не читается"


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("true", "yes", "on", "1")
    return bool(value)


class Layers:
    """Прочитанный inventory: источники значений по серверам и ответ о каждой переменной."""

    def __init__(self, inventory: Path, roles: Path | None = None, hosts_file: Path | None = None) -> None:
        self.inventory = inventory
        self.roles = roles
        self.hosts: list[str] = []
        self.encrypted: list[str] = []
        self.problems: list[str] = []
        # Действующие источники inventory в порядке показа: каскад, роли, серверы.
        self.sources: list[Source] = []
        # Значения выпуска по ролям.
        self.defaults: list[Source] = []
        # Файлы групп и серверов, которых нет в hosts.yml: Ansible их не применяет.
        self.idle: list[Source] = []
        self._hosts_name = HOSTS_FILES[0]
        self._depth: dict[str, int] = {}
        self._priority: dict[str, int] = {}
        self._group_inline: dict[str, dict[str, Any]] = {}
        self._host_inline: dict[str, dict[str, Any]] = {}
        self._member: dict[str, dict[str, None]] = {}
        self._active_groups: list[str] = []
        self._chains: dict[str, list[Source]] = {}
        self._titles: dict[str, str] = {}
        self._default_index: dict[str, list[Source]] = {}
        self._names: list[str] = []
        self._read_hosts(hosts_file)
        self._read_sources()
        self._read_defaults()
        self._names = sorted({name for source in self.sources for name in source.values})

    # --- Чтение ---

    def _relative(self, path: Path) -> str:
        try:
            return path.relative_to(self.inventory).as_posix()
        except ValueError:
            return path.as_posix()

    def _read(self, path: Path, shown: str) -> dict[str, Any] | None:
        """Переменные одного файла. None - файл пропущен: зашифрован либо испорчен."""
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as error:
            self.problems.append(f"{shown}: {_read_error(error)}")
            return None
        if text.startswith(VAULT_HEADER):
            self.encrypted.append(shown)
            return None
        try:
            data = yaml.load(text, Loader=_Loader)
        except (yaml.YAMLError, ValueError, RecursionError) as error:
            # Текст ошибки PyYAML цитирует строку файла, а в ней может быть секрет:
            # в сообщение идёт только номер строки.
            mark = getattr(error, "problem_mark", None)
            self.problems.append(f"{shown}: ошибка YAML" + (f", строка {mark.line + 1}" if mark is not None else ""))
            return None
        if data is None:
            return {}
        if not isinstance(data, dict):
            self.problems.append(f"{shown}: ожидался словарь переменных")
            return None
        return {str(key): value for key, value in data.items()}

    def _walk(self, name: str, body: Any, ancestors: tuple[str, ...]) -> None:
        """Группа hosts.yml: её vars, серверы и вложенные группы."""
        self._depth[name] = max(self._depth.get(name, 0), len(ancestors))
        if body is None or len(ancestors) > GROUP_DEPTH_LIMIT:
            return
        if not isinstance(body, dict):
            self.problems.append(f"{self._hosts_name}: группа {name} записана не словарём")
            return
        variables = body.get("vars")
        if isinstance(variables, dict):
            for key, value in variables.items():
                if str(key) == "ansible_group_priority":
                    # Для Ansible это не переменная, а место группы среди групп того же уровня.
                    try:
                        self._priority[name] = int(value)
                    except (TypeError, ValueError):
                        pass
                else:
                    self._group_inline.setdefault(name, {})[str(key)] = value
        elif variables is not None:
            self.problems.append(f"{self._hosts_name}: vars группы {name} записаны не словарём")
        hosts = body.get("hosts")
        if isinstance(hosts, dict):
            for host, values in hosts.items():
                inline = self._host_inline.setdefault(str(host), {})
                if isinstance(values, dict):
                    inline.update({str(key): value for key, value in values.items()})
                member = self._member.setdefault(str(host), {})
                for group in (*ancestors, name):
                    member[group] = None
        elif hosts is not None:
            self.problems.append(f"{self._hosts_name}: серверы группы {name} записаны не словарём")
        children = body.get("children")
        if isinstance(children, dict):
            for child, child_body in children.items():
                self._walk(str(child), child_body, (*ancestors, name))

    def _read_hosts(self, hosts_file: Path | None) -> None:
        if hosts_file is None:
            found = [self.inventory / name for name in HOSTS_FILES if _is_file(self.inventory / name)]
            hosts_file = found[0] if found else self.inventory / HOSTS_FILES[0]
        self._hosts_name = self._relative(hosts_file)
        document = self._read(hosts_file, self._hosts_name) or {}
        for name, body in document.items():
            self._walk(name, body, () if name == "all" else ("all",))
        for member in self._member.values():
            member.pop("all", None)
            if not member:
                # Сервер, записанный прямо в all, Ansible относит к группе ungrouped.
                member["ungrouped"] = None
                self._depth.setdefault("ungrouped", 1)

    def _files(self, folder: str, name: str, layer: str) -> list[Source]:
        taken, files, ignored, unreadable = _vars_files(self.inventory / folder, name)
        for path in ignored:
            self.problems.append(
                f"{self._relative(path)}: Ansible его не читает, потому что есть {self._relative(taken)}"
            )
        self.problems += [f"{self._relative(path)}: каталог не читается" for path in unreadable]
        sources = []
        for path in files:
            shown = self._relative(path)
            values = self._read(path, shown)
            if values is not None:
                sources.append(Source(layer, name, shown, values))
        return sources

    def _stems(self, folder: str) -> list[str]:
        """Имена, для которых в group_vars или host_vars лежит файл либо каталог."""
        base = self.inventory / folder
        try:
            entries = sorted(item.name for item in base.iterdir())
        except (FileNotFoundError, NotADirectoryError):
            return []
        except OSError:
            self.problems.append(f"{folder}: каталог не читается")
            return []
        stems: dict[str, None] = {}
        for entry in entries:
            if entry.startswith(".") or entry.endswith("~"):
                continue
            path = base / entry
            if _is_dir(path):
                stems.setdefault(entry)
            elif path.suffix in EXTENSIONS[1:]:
                stems.setdefault(entry[: -len(path.suffix)])
            elif not path.suffix:
                stems.setdefault(entry)
        return list(stems)

    def _read_sources(self) -> None:
        documented = list(self._member)
        groups: dict[str, None] = {}
        for host in documented:
            for group in self._member[host]:
                groups.setdefault(group)
        self._active_groups = [name for name in ROLE_TITLES if name in groups]
        self._active_groups += [name for name in groups if name not in ROLE_TITLES]

        cascade: list[Source] = []
        if self._group_inline.get("all"):
            cascade.append(Source("cascade", "all", self._hosts_name, self._group_inline["all"]))
        cascade_files = self._files("group_vars", "all", "cascade")
        group_inline = {
            group: Source("role", group, self._hosts_name, self._group_inline[group])
            for group in self._active_groups if self._group_inline.get(group)
        }
        group_files = {group: self._files("group_vars", group, "role") for group in self._active_groups}
        host_inline = {
            host: Source("host", host, self._hosts_name, self._host_inline[host])
            for host in documented if self._host_inline.get(host)
        }
        host_files = {host: self._files("host_vars", host, "host") for host in documented}

        for host in documented:
            ordered = self.groups(host)
            chain = list(cascade)
            chain += [group_inline[group] for group in ordered if group in group_inline]
            chain += cascade_files
            for group in ordered:
                chain += group_files[group]
            if host in host_inline:
                chain.append(host_inline[host])
            self._chains[host] = chain + host_files[host]

        self.hosts = self._ordered_hosts(documented)
        self._make_titles()
        self.sources = cascade + cascade_files
        for group in self._active_groups:
            self.sources += ([group_inline[group]] if group in group_inline else []) + group_files[group]
        for host in self.hosts:
            self.sources += ([host_inline[host]] if host in host_inline else []) + host_files[host]

        for group, values in self._group_inline.items():
            if group != "all" and group not in groups and values:
                self.idle.append(Source("role", group, self._hosts_name, values))
        for folder, known, layer in (
            ("group_vars", {"all", *groups}, "role"),
            ("host_vars", set(documented), "host"),
        ):
            for stem in self._stems(folder):
                if stem not in known:
                    self.idle += self._files(folder, stem, layer)

    def _read_defaults(self) -> None:
        if self.roles is None:
            return
        try:
            roles = sorted(item for item in self.roles.iterdir() if _is_dir(item))
        except OSError:
            self.problems.append(f"{self.roles}: каталог ролей не найден, значения выпуска не прочитаны")
            return
        for role in roles:
            _taken, files, _ignored, _unreadable = _vars_files(role / "defaults", "main")
            for path in files:
                shown = "roles/" + path.relative_to(self.roles).as_posix()
                values = self._read(path, shown)
                if values:
                    source = Source("default", role.name, shown, values)
                    self.defaults.append(source)
                    for name in values:
                        self._default_index.setdefault(name, []).append(source)

    def _standby(self, host: str) -> bool:
        trace = self.trace(host, "exit_standby", defaults=False)
        return bool(trace) and _truthy(trace[-1][1])

    def _ordered_hosts(self, documented: list[str]) -> list[str]:
        """ENTRY, затем EXIT (основной раньше резервного), затем FRONT, затем остальные."""

        def members(group: str) -> list[str]:
            return [host for host in documented if group in self._member[host]]

        exits = members("exit")
        standby = [host for host in exits if self._standby(host)]
        ordered = [*members("entry"), *(host for host in exits if host not in standby), *standby, *members("front")]
        return list(dict.fromkeys([*ordered, *documented]))

    def _make_titles(self) -> None:
        exits = [host for host in self.hosts if "exit" in self._member[host]]
        titles = {}
        for host in self.hosts:
            member = self._member[host]
            if "entry" in member:
                titles[host] = "ENTRY"
            elif "exit" in member:
                if len(exits) > 1:
                    titles[host] = "EXIT резервный" if self._standby(host) else "EXIT основной"
                else:
                    titles[host] = "EXIT"
            elif "front" in member:
                titles[host] = "FRONT"
            else:
                titles[host] = host
        # Два сервера с одним названием различаются именем.
        repeated = {title for title in titles.values() if list(titles.values()).count(title) > 1}
        self._titles = {
            host: f"{title} {host}" if title in repeated and title != host else title
            for host, title in titles.items()
        }

    # --- Ответы ---

    def groups(self, host: str) -> list[str]:
        """Группы сервера без all, от низшей к высшей: так Ansible накладывает их значения."""
        if host not in self._member:
            raise UnknownHost(host)
        return sorted(
            self._member[host],
            key=lambda group: (self._depth.get(group, 1), self._priority.get(group, 1), group),
        )

    def title(self, host: str) -> str:
        if host not in self._titles:
            raise UnknownHost(host)
        return self._titles[host]

    def names(self) -> list[str]:
        """Имена, заданные в inventory хотя бы для одного сервера (без значений выпуска)."""
        return list(self._names)

    def default_names(self) -> list[str]:
        return sorted(self._default_index)

    def knows(self, name: str) -> bool:
        return (
            name in self._default_index
            or any(name in source.values for source in self.sources)
            or any(name in source.values for source in self.idle)
        )

    def chain(self, host: str) -> list[Source]:
        """Источники inventory для сервера, от низшего к высшему."""
        if host not in self._chains:
            raise UnknownHost(host)
        return list(self._chains[host])

    def trace(self, host: str, name: str, defaults: bool = True) -> list[tuple[Source, Any]]:
        """Все места, где переменная задана для сервера, от низшего к высшему. Значения - как в файлах."""
        if host not in self._chains:
            raise UnknownHost(host)
        found: list[tuple[Source, Any]] = []
        if defaults:
            # Имя бывает в значениях нескольких ролей. Ближе всех к серверу роль,
            # названная как его группа: она ставится выше остальных.
            member = self._member[host]
            ranked = sorted(self._default_index.get(name, ()), key=lambda source: source.scope in member)
            found += [(source, source.values[name]) for source in ranked]
        found += [(source, source.values[name]) for source in self._chains[host] if name in source.values]
        return found

    def resolve(self, host: str, name: str) -> dict[str, Any]:
        """Значение переменной для сервера, его слой и файл, и вся цепочка источников."""
        trace = self.trace(host, name)
        chain = []
        for source, value in trace:
            secret = secret_value(name, value)
            item: dict[str, Any] = {"layer": source.layer, "file": source.file}
            if not secret:
                item["value"] = _plain(value)
            item["secret"] = secret
            chain.append(item)
        result: dict[str, Any] = {
            "name": name,
            "defined": any(source.layer != "default" for source, _ in trace),
            "layer": "unset",
            "file": "",
            "secret": secret_name(name),
            "expression": False,
        }
        if trace:
            top = chain[-1]
            result.update(layer=top["layer"], file=top["file"], secret=top["secret"])
            result["expression"] = has_expression(trace[-1][1])
            if "value" in top:
                result["value"] = top["value"]
        result["chain"] = chain
        return result

    def hosts_of(self, source: Source) -> list[str]:
        """Серверы, для которых источник входит в цепочку."""
        return [host for host in self.hosts if any(item is source for item in self._chains[host])]

    def audience(self, hosts: list[str]) -> str:
        """Как назвать набор серверов: все, роль целиком или перечень."""
        chosen = set(hosts)
        if len(self.hosts) > 1 and chosen == set(self.hosts):
            return EVERYONE
        parts: list[str] = []
        named: set[str] = set()
        for host in self.hosts:
            if host not in chosen or host in named:
                continue
            for group in self._active_groups:
                members = [item for item in self.hosts if group in self._member[item]]
                # Оба EXIT вместе называются ролью, а не двумя названиями подряд.
                if host in members and len(members) > 1 and chosen.issuperset(members):
                    parts.append(ROLE_TITLES.get(group, group))
                    named.update(members)
                    break
            else:
                parts.append(self._titles[host])
                named.add(host)
        return ", ".join(parts)

    def scope_title(self, source: Source) -> str:
        if source.layer in ("default", "cascade"):
            return EVERYONE
        if source.layer == "role":
            return ROLE_TITLES.get(source.scope, source.scope)
        return self._titles.get(source.scope, source.scope)


def load(inventory: Path, roles: Path | None = None) -> Layers:
    """Прочитать inventory и значения выпуска. Испорченный файл не останавливает чтение: он в problems.

    roles не задан - каталог ролей ищется рядом с inventory (../../roles), затем в
    проекте этого файла; не найден - значения выпуска остаются пустыми.
    """
    inventory = Path(inventory)
    hosts_file = None
    if _is_file(inventory):
        # Передан сам hosts.yml: group_vars и host_vars Ansible ищет рядом с ним.
        hosts_file, inventory = inventory, inventory.parent
    if roles is None:
        for base in (inventory, Path(__file__).parent):
            try:
                candidate = base.resolve().parents[1] / "roles"
            except (OSError, RuntimeError, IndexError):
                continue
            if _is_dir(candidate):
                roles = candidate
                break
    return Layers(inventory, Path(roles) if roles is not None else None, hosts_file)


# --- Сводки ---


def manifest(layers: Layers, host: str, names: list[str]) -> dict[str, Any]:
    """Слой и файл каждой из названных настроек для одного сервера. Значений нет."""
    settings = {}
    for name in names:
        found = layers.resolve(host, name)
        settings[name] = {key: found[key] for key in ("layer", "file", "defined", "secret")}
    # Имена из зашифрованных файлов не видны: названная «не задано» настройка может лежать там.
    return {"host": host, "title": layers.title(host), "settings": settings, "encrypted": list(layers.encrypted)}


def _side(name: str, source: Source) -> dict[str, Any]:
    value = source.values[name]
    secret = secret_value(name, value)
    side: dict[str, Any] = {"layer": source.layer, "file": source.file, "scope": source.scope}
    if not secret:
        side["value"] = _plain(value)
    side["secret"] = secret
    return side


def _overlaps(layers: Layers) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Пары соседних источников одной переменной: исключения (значения разные) и повторы (одинаковые)."""
    pairs: dict[tuple[str, int, int], dict[str, Any]] = {}
    for host in layers.hosts:
        for name in layers.names():
            trace = layers.trace(host, name, defaults=False)
            for (lower, lower_value), (upper, upper_value) in zip(trace, trace[1:]):
                pair = pairs.setdefault((name, id(upper), id(lower)), {
                    "name": name, "upper": upper, "lower": lower, "hosts": [],
                    "same": _fingerprint(upper_value) == _fingerprint(lower_value),
                })
                pair["hosts"].append(host)
    exceptions: list[dict[str, Any]] = []
    duplicates: list[dict[str, Any]] = []
    for pair in pairs.values():
        name, upper = pair["name"], pair["upper"]
        item = {
            "name": name, "hosts": pair["hosts"], "title": layers.audience(pair["hosts"]),
            **_side(name, upper), "over": _side(name, pair["lower"]),
        }
        if not pair["same"]:
            exceptions.append(item)
            continue
        # Верхняя запись лишняя, только если она повторяет нижнюю на каждом своём
        # сервере: иначе её удаление изменило бы значение где-то ещё.
        repeated = {
            host for other in pairs.values()
            if other["name"] == name and other["upper"] is upper and other["same"] for host in other["hosts"]
        }
        if set(layers.hosts_of(upper)) <= repeated:
            duplicates.append(item)

    def order(item: dict[str, Any]) -> tuple[str, int, int]:
        return item["name"], LAYER_ORDER.index(item["layer"]), layers.hosts.index(item["hosts"][0])

    return sorted(exceptions, key=order), sorted(duplicates, key=order)


def report(layers: Layers, detailed: bool = False) -> dict[str, Any]:
    """Сводка слоёв: сколько значений в каждом файле, исключения, повторы, пропущенные файлы.

    detailed добавляет settings: ответ resolve() по каждой переменной и серверу.
    """
    exceptions, duplicates = _overlaps(layers)
    levels = []
    for layer in LAYER_ORDER:
        sources = layers.defaults if layer == "default" else [item for item in layers.sources if item.layer == layer]
        levels.append({
            "layer": layer,
            "word": LAYER_WORDS[layer],
            "values": sum(len(source.values) for source in sources),
            "files": [
                {"file": source.file, "scope": source.scope, "title": layers.scope_title(source),
                 "values": len(source.values)}
                for source in sources
            ],
        })
    data: dict[str, Any] = {
        "inventory": str(layers.inventory),
        "hosts": [
            {"host": host, "title": layers.title(host), "groups": layers.groups(host)} for host in layers.hosts
        ],
        "layers": levels,
        "idle": [
            {"layer": source.layer, "scope": source.scope, "file": source.file, "values": len(source.values)}
            for source in layers.idle
        ],
        "counts": {"names": len(layers.names()), "exceptions": len(exceptions), "duplicates": len(duplicates)},
        "exceptions": exceptions,
        "duplicates": duplicates,
        "encrypted": list(layers.encrypted),
        "problems": list(layers.problems),
    }
    if detailed:
        data["settings"] = {
            name: {host: layers.resolve(host, name) for host in layers.hosts} for name in layers.names()
        }
    return data


# --- Экраны ---


def _shown(side: dict[str, Any], limit: int = VALUE_LIMIT) -> str:
    return HIDDEN if side["secret"] else brief(side["value"], limit)


def _idle_text(item: dict[str, Any]) -> str:
    whose = f"серверов группы {item['scope']}" if item["layer"] == "role" else f"сервера {item['scope']}"
    return f"{item['file']}: не действует, {whose} в hosts.yml нет"


def _layer_rows(data: dict[str, Any]) -> list[list[str]]:
    """Строки раздела «СЛОИ НАСТРОЕК»: слой, для кого, файл, число значений."""
    rows = []
    for level in data["layers"]:
        files = level["files"]
        if level["layer"] == "default":
            # Ролей десятки: значения выпуска идут одной строкой.
            if files:
                rows.append([level["word"], EVERYONE, f"roles/*/defaults, файлов: {len(files)}", str(level["values"])])
            continue
        for index, item in enumerate(files):
            rows.append([level["word"] if index == 0 else "", item["title"], item["file"], str(item["values"])])
        if not files:
            rows.append([level["word"], "", "значений нет", "0"])
    return rows


def _exception_text(item: dict[str, Any], room: int | None = None) -> str:
    """«значение (слой) вместо значение (слой)»; при одном слое с обеих сторон называется файл."""
    same_layer = item["layer"] == item["over"]["layer"]
    # В таблице место дорого: файлы одного каталога различаются уже именем.
    upper, lower = Path(item["file"]), Path(item["over"]["file"])
    short = room is not None and upper.parent == lower.parent

    def place(side: dict[str, Any]) -> str:
        word = LAYER_WORDS[side["layer"]]
        if room is not None and not same_layer:
            return word
        return f"{word}, {Path(side['file']).name if short else side['file']}"

    left, right = _shown(item), _shown(item["over"])
    if room is not None:
        # Место делится между двумя значениями: короткое не отнимает его у длинного.
        free = max(16, room - len(f" ({place(item)}) вместо  ({place(item['over'])})"))
        if len(left) + len(right) > free:
            if len(left) <= free // 2:
                right = _fit(right, free - len(left))
            elif len(right) <= free // 2:
                left = _fit(left, free - len(right))
            else:
                left, right = _fit(left, free // 2), _fit(right, free - free // 2)
    return f"{left} ({place(item)}) вместо {right} ({place(item['over'])})"


def _duplicate_groups(layers: Layers, duplicates: list[dict[str, Any]]) -> list[tuple[str, list[str]]]:
    """Повторы по парам файлов: «верхний (слой) повторяет нижний (слой)» и имена переменных."""
    groups: dict[str, list[str]] = {}
    for item in duplicates:
        upper = LAYER_WORDS[item["layer"]] + ("" if item["layer"] == "cascade" else f" {item['title']}")
        text = f"{item['file']} ({upper}) повторяет {item['over']['file']} ({LAYER_WORDS[item['over']['layer']]})"
        groups.setdefault(text, []).append(item["name"])
    return list(groups.items())


DUPLICATE_HINT = "запись в верхнем слое лишняя: её можно убрать, значение не изменится"
NAME_HINT = f"подробно об одной настройке: {COMMAND} ИМЯ"
ALL_HINT = f"все значения: {COMMAND} --all"


def _summary(data: dict[str, Any]) -> str:
    counts = data["counts"]
    return (f"настроек в inventory: {counts['names']} · исключений: {counts['exceptions']} · "
            f"задано дважды: {counts['duplicates']}")


def _name_view(layers: Layers, name: str) -> dict[str, Any]:
    """Одна настройка по серверам. Серверы с одной и той же цепочкой источников идут вместе."""
    view: dict[str, Any] = {
        "name": name, "known": layers.knows(name), "blocks": [], "close": [],
        "idle": [source.file for source in layers.idle if name in source.values],
    }
    if not view["known"]:
        known = sorted({*layers.names(), *layers.default_names()})
        view["close"] = difflib.get_close_matches(name, known, n=5, cutoff=0.6)
        return view
    grouped: dict[tuple[int, ...], tuple[list[str], list[tuple[Source, Any]]]] = {}
    for host in layers.hosts:
        trace = layers.trace(host, name)
        grouped.setdefault(tuple(id(source) for source, _ in trace), ([], trace))[0].append(host)
    for hosts, trace in grouped.values():
        top = trace[-1][0].layer if trace else "unset"
        several_roles = sum(1 for source, _ in trace if source.layer == "default") > 1
        rows = []
        for index, (source, value) in enumerate(reversed(trace)):
            # Значения одного имени в разных ролях друг друга не перекрывают: у каждой роли своё.
            label = "действует" if index == 0 else "выпуск" if top == "default" else "перекрыто"
            where = LAYER_WORDS[source.layer]
            if source.layer == "default" and several_roles:
                where += f", роль {source.scope}"
            shown = HIDDEN if secret_value(name, value) else brief(value)
            rows.append((label, f"{shown} · {where} · {source.file}", "OK" if index == 0 else "OFF"))
        notes = []
        full: list[str] = []
        if not trace:
            notes.append("не задано: значения нет ни в inventory, ни в выпуске")
        else:
            value = trace[-1][1]
            if top == "default":
                notes.append("в inventory не задана: действует значение выпуска")
            if has_expression(value):
                notes.append("значение - выражение: показано как записано, без вычисления")
            if not secret_value(name, value) and _abbreviated(value):
                full = _full(value)
        view["blocks"].append({
            "hosts": hosts, "title": layers.audience(hosts), "rows": rows, "notes": notes, "full": full,
        })
    return view


def _unknown_lines(layers: Layers, view: dict[str, Any]) -> list[str]:
    lines = [f"настройки {view['name']} нет ни в inventory, ни в значениях выпуска"]
    if view["close"]:
        lines.append("похожие имена: " + ", ".join(view["close"]))
    if layers.encrypted:
        lines.append("зашифрованные файлы не читаются, настройка может быть в них: " + ", ".join(layers.encrypted))
    return lines


def _all_view(layers: Layers) -> list[dict[str, Any]]:
    """Все настройки inventory по файлам, чьё значение действует хотя бы на одном сервере."""
    winners: dict[int, dict[str, list[str]]] = {}
    for host in layers.hosts:
        for name in layers.names():
            trace = layers.trace(host, name, defaults=False)
            if trace:
                winners.setdefault(id(trace[-1][0]), {}).setdefault(name, []).append(host)
    blocks = []
    for source in layers.sources:
        won = winners.get(id(source), {})
        if not won:
            continue
        scope = layers.hosts_of(source)
        rows = []
        for name in sorted(won):
            # Источник общий, а на части серверов его перекрывает верхний слой.
            others = [host for host in scope if host not in won[name]]
            rows.append((name, _side(name, source), f"кроме: {layers.audience(others)}" if others else ""))
        blocks.append({
            "word": LAYER_WORDS[source.layer], "file": source.file, "title": layers.audience(scope), "rows": rows,
        })
    return blocks


def _hint(ui: Any, text: str) -> list[str]:
    """Подсказка, перенесённая по ширине экрана: ui.hint длинную строку не переносит."""
    chunks = textwrap.wrap(text, width=max(16, ui.width - 4), break_on_hyphens=False) or [""]
    return ui.hint(chunks[0]) + ["    " + ui.paint(chunk, "muted") for chunk in chunks[1:]]


def _overview_screen(layers: Layers, ui: Any) -> list[str]:
    data = report(layers)
    out = ui.header("слои настроек", "контроллер")
    out += ui.section("СЛОИ НАСТРОЕК", "от низшего к высшему")
    out += ui.table(["Слой", "Для кого", "Файл", "Значений"], _layer_rows(data))
    for path in data["encrypted"]:
        out += ui.note("OFF", f"{path}: зашифрован, значения не показаны")
    for item in data["idle"]:
        out += ui.note("OFF", _idle_text(item))
    for text in data["problems"]:
        out += ui.note("WARN", text)

    out += ui.section("ИСКЛЮЧЕНИЯ", "значение роли или сервера вместо общего")
    exceptions = data["exceptions"]
    if exceptions:
        name_width = max([len("Настройка"), *(len(item["name"]) for item in exceptions)])
        title_width = max([len("Для кого"), *(len(item["title"]) for item in exceptions)])
        room = ui.width - 6 - name_width - title_width
        out += ui.table(
            ["Настройка", "Для кого", "Действует"],
            [[item["name"], item["title"], _exception_text(item, room)] for item in exceptions],
        )
    else:
        out += ui.note("OK", "исключений нет: у ролей и серверов нет значений поверх общих")

    out += ui.section("ЗАДАНО ДВАЖДЫ", "одно значение в двух слоях")
    groups = _duplicate_groups(layers, data["duplicates"])
    for text, names in groups:
        out += ui.note("INFO", text)
        out += ["      " + ui.paint(chunk, "strong")
                for chunk in textwrap.wrap(", ".join(names), width=max(16, ui.width - 6), break_on_hyphens=False)]
    out += _hint(ui, DUPLICATE_HINT) if groups else ui.note("OK", "повторов нет")

    lines: list[Any] = [NAME_HINT, ALL_HINT]
    if data["problems"]:
        lines.insert(0, (f"не прочитано файлов: {len(data['problems'])}, сводка неполная", "WARN"))
    return out + [""] + ui.box("WARN" if data["problems"] else "OK", _summary(data), lines)


def _name_screen(layers: Layers, ui: Any, name: str) -> list[str]:
    view = _name_view(layers, name)
    out = ui.header(f"настройка {name}", "контроллер")
    if not view["known"]:
        lines = _unknown_lines(layers, view)
        return out + [""] + ui.box("FAIL", lines[0], lines[1:] + [ALL_HINT])
    if not layers.hosts:
        out += ui.note("WARN", "в hosts.yml нет серверов")
    for block in view["blocks"]:
        out += ui.section(block["title"], ", ".join(block["hosts"]))
        out += ui.rows(block["rows"])
        out += ["      " + ui.paint(_fit(line, ui.width - 6), "muted") for line in block["full"]]
        for note in block["notes"]:
            out += _hint(ui, note)
    for path in view["idle"]:
        out += ui.note("OFF", f"задана и в {path}: файл не действует, его серверов в hosts.yml нет")
    return out


def _all_screen(layers: Layers, ui: Any) -> list[str]:
    out = ui.header("все настройки inventory", "контроллер")
    blocks = _all_view(layers)
    for block in blocks:
        out += ui.section(f"{block['word']} · {block['file']}", block["title"])
        name_width = max([len("Настройка"), *(len(row[0]) for row in block["rows"])])
        rows = []
        for name, side, note in block["rows"]:
            tail = f" · {note}" if note else ""
            rows.append([name, _shown(side, max(16, ui.width - 4 - name_width - len(tail))) + tail])
        out += ui.table(["Настройка", "Значение"], rows)
    if not blocks:
        out += ui.note("OFF", "в inventory нет настроек")
    for path in layers.encrypted:
        out += ui.note("OFF", f"{path}: зашифрован, значения не показаны")
    for text in layers.problems:
        out += ui.note("WARN", text)
    return out + _hint(ui, NAME_HINT)


def screen(layers: Layers, ui: Any, name: str | None = None, show_all: bool = False) -> list[str]:
    """Экран в общем оформлении KalimeraWG (ui - KalimeraUi): сводка, одна настройка или все значения."""
    if name is not None:
        return _name_screen(layers, ui, name)
    if show_all:
        return _all_screen(layers, ui)
    return _overview_screen(layers, ui)


def _overview_plain(layers: Layers) -> list[str]:
    data = report(layers)
    lines = ["СЛОИ НАСТРОЕК (от низшего к высшему)"]
    word = ""
    for row in _layer_rows(data):
        word = row[0] or word
        lines.append("  " + " · ".join(part for part in (word, row[1], row[2], f"значений: {row[3]}") if part))
    lines += [f"  {path}: зашифрован, значения не показаны" for path in data["encrypted"]]
    lines += ["  " + _idle_text(item) for item in data["idle"]]
    lines += ["  " + text for text in data["problems"]]
    lines += ["", "ИСКЛЮЧЕНИЯ (значение роли или сервера вместо общего)"]
    lines += [f"  {item['name']} · {item['title']} · {_exception_text(item)}" for item in data["exceptions"]]
    if not data["exceptions"]:
        lines.append("  исключений нет")
    lines += ["", "ЗАДАНО ДВАЖДЫ (одно значение в двух слоях)"]
    groups = _duplicate_groups(layers, data["duplicates"])
    lines += [f"  {text}: {', '.join(names)}" for text, names in groups]
    lines.append("  " + (DUPLICATE_HINT if groups else "повторов нет"))
    lines += ["", "Итог: " + _summary(data)]
    if data["problems"]:
        lines.append(f"Не прочитано файлов: {len(data['problems'])}, сводка неполная")
    return lines + [NAME_HINT, ALL_HINT]


def _name_plain(layers: Layers, name: str) -> list[str]:
    view = _name_view(layers, name)
    if not view["known"]:
        return _unknown_lines(layers, view) + [ALL_HINT]
    lines = [f"Настройка {name}"]
    if not layers.hosts:
        lines.append("в hosts.yml нет серверов")
    for block in view["blocks"]:
        lines += ["", f"{block['title']} ({', '.join(block['hosts'])})"]
        lines += [f"  {label}: {text}" for label, text, _status in block["rows"]]
        lines += ["      " + line for line in block["full"]]
        lines += ["  " + note for note in block["notes"]]
    if view["idle"]:
        lines.append("")
    lines += [f"задана и в {path}: файл не действует, его серверов в hosts.yml нет" for path in view["idle"]]
    return lines


def _all_plain(layers: Layers) -> list[str]:
    lines: list[str] = []
    for block in _all_view(layers):
        lines += [f"{block['word']} · {block['file']} · {block['title']}"]
        for name, side, note in block["rows"]:
            lines.append(f"  {name}: {_shown(side)}" + (f" · {note}" if note else ""))
        lines.append("")
    if not lines:
        lines += ["в inventory нет настроек", ""]
    lines += [f"{path}: зашифрован, значения не показаны" for path in layers.encrypted]
    lines += list(layers.problems)
    return lines + [NAME_HINT]


def plain(layers: Layers, name: str | None = None, show_all: bool = False) -> list[str]:
    """То же, что screen(), простым текстом: для файла, конвейера и журнала."""
    if name is not None:
        return _name_plain(layers, name)
    if show_all:
        return _all_plain(layers)
    return _overview_plain(layers)


# --- Команда ---


def _ui() -> Any:
    return deploy_progress.KalimeraUi() if deploy_progress is not None else None


def _dump(data: Any) -> str:
    # Только ASCII: JSON читают программы, и вывод не должен зависеть от локали.
    return json.dumps(data, ensure_ascii=True, indent=2)


def _manifest_lines(layers: Layers, data: dict[str, Any], ui: Any) -> list[str]:
    rows = [[name, LAYER_WORDS[item["layer"]], item["file"]] for name, item in data["settings"].items()]
    if ui is not None and ui.fancy:
        out = ui.header(f"слои настроек: {data['title']}", data["host"])
        return out + [""] + ui.table(["Настройка", "Слой", "Файл"], rows)
    return [f"{data['title']} ({data['host']})"] + ["  " + " · ".join(part for part in row if part) for row in rows]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="settings_layers.py",
        description="Слои настроек каскада: какое значение получает каждый сервер и из какого файла.",
    )
    parser.add_argument("--inventory", required=True, type=Path, metavar="DIR",
                        help="каталог inventory: hosts.yml, group_vars, host_vars")
    parser.add_argument("--roles", type=Path, metavar="DIR", help="каталог ролей со значениями выпуска")
    parser.add_argument("--host", metavar="H", help="один сервер: слой и файл его настроек, без значений")
    parser.add_argument("--names", metavar="a,b,c", help="с --host: имена настроек через запятую")
    parser.add_argument("--name", metavar="VAR", help="одна настройка подробно: значение и цепочка по серверам")
    parser.add_argument("--all", action="store_true", dest="show_all", help="все значения inventory")
    parser.add_argument("--json", action="store_true", dest="as_json", help="вывод в JSON")
    args = parser.parse_args(argv)

    if not _is_dir(args.inventory) and not _is_file(args.inventory):
        print(f"каталог inventory не найден: {args.inventory}", file=sys.stderr)
        return 2
    if args.names is not None and args.host is None:
        print("--names задаётся только вместе с --host", file=sys.stderr)
        return 2
    layers = load(args.inventory, args.roles)
    ui = None if args.as_json else _ui()

    if args.host is not None:
        names = layers.names() if args.names is None else [
            name.strip() for name in args.names.split(",") if name.strip()
        ]
        try:
            data = manifest(layers, args.host, names)
        except UnknownHost as error:
            print(str(error), file=sys.stderr)
            return 2
        print(_dump(data) if args.as_json else "\n".join(_manifest_lines(layers, data, ui)))
        return 0

    known = args.name is None or layers.knows(args.name)
    if args.as_json:
        if args.name is not None:
            data = {
                "name": args.name, "known": known,
                "hosts": {host: layers.resolve(host, args.name) for host in layers.hosts},
            }
        else:
            data = report(layers, detailed=True)
        print(_dump(data))
    elif ui is not None and ui.fancy:
        ui.out(screen(layers, ui, args.name, args.show_all))
    else:
        print("\n".join(plain(layers, args.name, args.show_all)))
    return 0 if known else 1


if __name__ == "__main__":
    sys.exit(main())
