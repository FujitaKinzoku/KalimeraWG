#!/usr/bin/env python3
"""Интерактивный production-оркестратор ENTRY, EXIT и необязательного FRONT."""

from __future__ import annotations

import argparse
import atexit
import base64
import binascii
import contextlib
import getpass
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
import pwd
import re
import secrets
import shlex
import shutil
import signal
import socket
import threading
import ssl
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import urllib.parse
import urllib.request
import uuid
import zoneinfo
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

import yaml
from ansible.parsing.vault import VaultLib, VaultSecret
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

# Соседний модуль: программа запускается как файл, а тесты загружают её по пути,
# поэтому каталог добавляется в путь поиска явно.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cascade_state  # noqa: E402
import controller_backup  # noqa: E402
import deploy_detach  # noqa: E402
import dns_api  # noqa: E402
import deploy_progress  # noqa: E402

# Запуск установщика: блокировка, файл состояния для kalimera-deploy --attach и
# защищённая фаза, в которой обрыв SSH не останавливает deploy (deploy_detach).
SESSION = deploy_detach.SESSION

# Серверы, отложенные в этом запуске (--skip-unreachable): они не ответили по
# SSH, и запуск идёт без них. Это могут быть только резервный EXIT и FRONT:
# ENTRY и основной EXIT держат основной путь трафика, и без любого из них
# применять нечего. Отложенный сервер остаётся на прежней ревизии и получает
# нынешнюю при следующем обычном запуске; до тех пор cascade-check называет его
# отставшим.
DEFERRED_HOSTS: list[str] = []
# Серверы EXIT, которыми в этом запуске управляют через туннель (--via-tunnel):
# имя сервера в inventory и его адрес внутри туннеля. Публичный адрес такого
# сервера по SSH не отвечает (бан адреса, заморозка TCP к сети хостера), а туннель
# работает. Ansible и проверки установщика входят на него по адресу внутри
# туннеля; ключ узла сверяется с записанным для публичного адреса.
TUNNEL_HOSTS: dict[str, str] = {}
# Настройка ssh для Ansible на время такого запуска.
TUNNEL_SSH_CONFIG = Path("/run/kalimera-deploy-tunnel.ssh")
EXIT_PATH_SCRIPT = Path("/usr/local/sbin/kalimera-exit-path")
EXIT_PATH_QUARANTINE = Path("/var/lib/kalimera-exit-path/quarantine.json")
# Туннель пути в холодном резерве открывается на 180 секунд; пока идёт запуск
# через туннель, он открывается заново раз в две минуты.
TUNNEL_HOLD_REFRESH_SECONDS = 120
# Отметка роли ENTRY: конфигурация туннеля изменилась, но в запуске через туннель
# не установлена (entry_awg_deferred_marker).
TUNNEL_CONFIG_DEFERRED = Path("/var/lib/awg-iac/tunnel-config-deferred")
# С ключом --via-tunnel выполняется только обычное применение: эти параметры
# запуска операцией не являются и сами ничего не записывают. --skip-unreachable
# нужен, когда вместе с публичным адресом EXIT не отвечает ещё и другой сервер.
VIA_TUNNEL_PLAIN_ARGUMENTS = frozenset(
    {"help", "repo_root", "resume", "via_tunnel", "no_address_check", "skip_unreachable"}
)
# Проверка адреса EXIT объёмом. К сетям части зарубежных хостеров соединение
# открывается и молча замирает после первых ~16 КБ, а адрес может быть закрыт
# целиком ещё с прежнего владельца. Короткая команда по SSH при этом проходит.
# Поэтому по SSH передаётся столько байт в каждую сторону, сколько заведомо
# больше порога. Выключатель - ключ --no-address-check. Проверка - свойство одного
# запуска: её включает run_installer() по своим ключам и выключает конец main().
# Функции установщика, вызванные не из запуска, сами в сеть не ходят.
ADDRESS_CHECK_BYTES = 262144
ADDRESS_CHECK_ENABLED = False
# Сколько секунд ждать передачу в одну сторону. Замершее соединение ssh закрывает
# сам через 15 секунд тишины; срок нужен на случай, когда молчит сама команда.
ADDRESS_CHECK_TIMEOUT = 90
# Короткие проверки по SSH (вход, адрес сеанса) шли без срока и без проверки
# связи: соединение, которое открылось и замерло, держало запуск бессрочно, а с
# ним и блокировку deploy. Теперь замершее соединение ssh закрывает сам через 15
# секунд тишины, а срок - на случай, когда ssh молчит ещё до входа на сервер.
SSH_CHECK_TIMEOUT = 60
SSH_ALIVE_OPTIONS = ("-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3")


def fail(message: str) -> None:
    raise SystemExit(message)


def telegram_credentials_valid(token: str, chat_id: str) -> bool:
    """Проверить структуру токена BotFather и числового Telegram chat ID."""
    return bool(
        re.fullmatch(r"[0-9]{6,20}:[A-Za-z0-9_-]{20,}", token)
        and re.fullmatch(r"-?[1-9][0-9]{0,19}", chat_id)
    )


def telegram_api_result(token: str, method: str) -> object | None:
    """Вызвать безопасный метод Bot API, не включая токен в сообщения ошибок."""
    # Заголовок User-Agent - обычный для библиотеки: название проекта сторонним
    # службам не сообщается.
    request = urllib.request.Request(f"https://api.telegram.org/bot{token}/{method}")
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            payload = json.load(response)
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict) or payload.get("ok") is not True:
        return None
    return payload.get("result")


def telegram_latest_chat_from_updates(updates: object) -> tuple[str, str] | None:
    """Извлечь последний доступный chat ID и безопасную подпись из updates."""
    if not isinstance(updates, list):
        return None
    for update in reversed(updates):
        if not isinstance(update, dict):
            continue
        candidates = [
            update.get("message"),
            update.get("edited_message"),
            update.get("channel_post"),
            update.get("my_chat_member"),
            update.get("chat_member"),
        ]
        callback = update.get("callback_query")
        if isinstance(callback, dict):
            candidates.append(callback.get("message"))
        for candidate in candidates:
            if not isinstance(candidate, dict):
                continue
            chat = candidate.get("chat")
            if not isinstance(chat, dict) or not isinstance(chat.get("id"), int):
                continue
            label = str(
                chat.get("title")
                or chat.get("username")
                or chat.get("first_name")
                or chat.get("type")
                or "Telegram chat"
            )
            return str(chat["id"]), label
    return None


def configure_line_editing() -> None:
    """Включить предсказуемое редактирование ввода в SSH, WSL и терминале."""
    try:
        import readline
    except ImportError:
        return

    # Терминалы передают Backspace как Ctrl-H либо DEL. Обрабатываем оба
    # варианта, чтобы пользователь мог исправить ввод и не видел символ ``^H``.
    readline.parse_and_bind('"\\C-h": backward-delete-char')
    readline.parse_and_bind('"\\C-?": backward-delete-char')


_ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[1;31m",
    "green": "\033[1;32m",
    "yellow": "\033[1;33m",
    "blue": "\033[1;34m",
    "magenta": "\033[1;35m",
    "cyan": "\033[1;36m",
    "white": "\033[1;37m",
}

AWG3_COMPONENT_KEYS = (
    "awg3_go_version",
    "awg3_go_archives",
    "awg3_go_source_version",
    "awg3_go_source_commit",
    "awg3_tools_source_version",
    "awg3_tools_source_commit",
)


def color_output_enabled() -> bool:
    """Использовать цвет только в настоящем совместимом терминале."""
    return (
        sys.stdout.isatty()
        and os.environ.get("TERM", "dumb") != "dumb"
        and "NO_COLOR" not in os.environ
    )


def styled(value: object, tone: str) -> str:
    text = str(value)
    if not color_output_enabled():
        return text
    return f"{_ANSI[tone]}{text}{_ANSI['reset']}"


def ui_width() -> int:
    columns = shutil.get_terminal_size((88, 24)).columns
    return max(48, min(100, columns - 1))


def say(text: object) -> None:
    """Напечатать сообщение; в терминале длинная строка переносится по словам.

    Строку длиннее окна терминал переносит на своей границе, посреди слова. Вне
    терминала (файл, tee, журнал) строка печатается как есть: одной строкой её
    ищут и сравнивают. Слово длиннее окна (ключ, адрес) не разрывается.
    """
    message = str(text)
    if not sys.stdout.isatty():
        print(message)
        return
    for line in message.split("\n"):
        if not line.strip():
            print(line)
            continue
        indent = " " * (len(line) - len(line.lstrip(" ")))
        print("\n".join(textwrap.wrap(
            line, width=ui_width(), subsequent_indent=indent,
            replace_whitespace=False, break_long_words=False, break_on_hyphens=False,
        )))


def kalimera_ui() -> deploy_progress.KalimeraUi:
    """Общий стиль вывода KalimeraWG: тот же, что у команд на серверах."""
    return deploy_progress.KalimeraUi(sys.stdout, fancy=color_output_enabled(), width=ui_width())


# Тон панели прежнего оформления -> состояние строк в общем стиле. Жёлтая панель
# предупреждает, красная сообщает об ошибке; остальные цвета были украшением.
_PANEL_STATUS = {"yellow": "WARN", "red": "FAIL"}


def ui_panel(title: str, lines: list[str], tone: str = "blue") -> None:
    """Показать раздел: заголовок и строки с переносом длинных."""
    ui = kalimera_ui()
    status = _PANEL_STATUS.get(tone, "")
    output = ui.section(title)
    for raw_line in lines or [""]:
        raw = str(raw_line)
        indent = " " * (len(raw) - len(raw.lstrip(" ")))
        wrapped = textwrap.wrap(
            raw,
            width=max(10, ui.width - 2),
            subsequent_indent=indent,
            replace_whitespace=False,
            break_on_hyphens=False,
        ) or [""]
        output.extend("  " + (ui.paint(line, status) if status else line) for line in wrapped)
    ui.out(output)


def ui_rows(title: str, rows: list[tuple[str, object]], tone: str = "blue") -> None:
    """Показать выровненный набор параметров без раскрытия секретов."""
    if not rows:
        ui_panel(title, ["Нет данных"], tone)
        return
    ui = kalimera_ui()
    label_width = min(28, max(len(str(label)) for label, _ in rows))
    ui.out(ui.section(title) + ui.rows([(label, value) for label, value in rows], label_width=label_width))


# Число разделов мастера чистой установки.
INSTALL_SECTIONS = 7


def ui_section(number: int, title: str, description: str = "") -> None:
    """Заголовок раздела. number 0 - отдельная команда вне мастера, без счётчика."""
    ui = kalimera_ui()
    note = f"раздел {number} из {INSTALL_SECTIONS}" if number else ""
    output = ui.section(title, note)
    if description:
        output.append("  " + ui.paint(description, "muted"))
    ui.out(output)


def ui_step(title: str, description: str) -> None:
    ui = kalimera_ui()
    print()
    print(f"  {ui.paint('▶', 'title')} {ui.paint(title, 'strong')}")
    print("    " + ui.paint(description, "muted"))


def ui_success(message: str) -> None:
    ui = kalimera_ui()
    ui.out([""] + ui.box("OK", message))


def show_installer_banner() -> None:
    ui = kalimera_ui()
    ui.out(ui.header("установка каскада", "ENTRY → EXIT"))
    ui.out([
        "  Управляемый DNS · маршрутизация RU · SOCKS5 · резервный EXIT · защита SSH",
        "  " + ui.paint("Значение в [квадратных скобках] принимается клавишей Enter.", "muted"),
        "  " + ui.paint("Секреты вводятся без отображения и сохраняются в Ansible Vault.", "muted"),
    ])


def migrate_production_inventory(production: Path) -> bool:
    """Безопасно обновить известные устаревшие несекретные параметры inventory."""
    entry_path = production / "group_vars" / "entry.yml"
    exit_path = production / "group_vars" / "exit.yml"
    all_path = production / "group_vars" / "all" / "main.yml"
    if not entry_path.is_file():
        return False
    entry_vars = load_yaml(entry_path)
    exit_vars = load_yaml(exit_path) if exit_path.is_file() else {}
    all_vars = load_yaml(all_path) if all_path.is_file() else {}
    changed = False
    all_changed = False

    hosts_path = production / "hosts.yml"
    front_path = production / "group_vars" / "front.yml"
    hosts_document = load_yaml(hosts_path) if hosts_path.is_file() else {}
    front_hosts = (
        hosts_document.get("all", {})
        .get("children", {})
        .get("front", {})
        .get("hosts", {})
    )
    front_present = isinstance(front_hosts, dict) and bool(front_hosts)
    legacy_front = bool(entry_vars.get("front_relay_enabled", False)) or front_present
    if legacy_front:
        front_vars = load_yaml(front_path) if front_path.is_file() else {}
        origin_domain = str(front_vars.get("front_origin_domain", "")).strip()
        client_domain = str(front_vars.get("front_client_domain", "")).strip()
        cdn_ready = bool(
            front_vars.get("front_cdn_state") == "ready"
            or (client_domain and client_domain != origin_domain)
        )
        access_modes = front_vars.get("front_access_modes")
        if not isinstance(access_modes, list) or not access_modes:
            access_modes = ["direct", "cdn"] if cdn_ready else ["direct"]
        front_defaults: dict[str, object] = {
            "front_enabled": True,
            "front_relay_enabled": True,
            "front_active_id": str(front_vars.get("front_active_id", "front-1")),
            "front_replacement_state": "active",
            "front_access_modes": access_modes,
            "front_cdn_state": "ready" if cdn_ready else "not_configured",
            "front_direct_domain": str(
                front_vars.get("front_direct_domain", origin_domain)
            ),
            "front_cdn_domain": str(
                front_vars.get("front_cdn_domain", client_domain if cdn_ready else "")
            ),
            "front_subscription_enabled": False,
            "front_vless_encryption_enabled": True,
            "front_xhttp_disguise_enabled": True,
            "awg3_transit_enabled": False,
        }
        front_changed = False
        for key, value in front_defaults.items():
            if key not in front_vars:
                front_vars[key] = value
                front_changed = True
        for key, value in {
            "front_enabled": True,
            "front_relay_enabled": True,
            "front_subscription_enabled": False,
            "front_vless_encryption_enabled": True,
            "front_xhttp_disguise_enabled": True,
            "awg3_transit_enabled": False,
        }.items():
            if front_vars.get(key) != value:
                front_vars[key] = value
                front_changed = True
        entry_front_defaults: dict[str, object] = {
            "front_enabled": True,
            "front_relay_enabled": True,
            "front_backend_enabled": True,
            "reality_fallback_enabled": True,
            "reality_fallback_direct_client_enabled": False,
        }
        for key, value in entry_front_defaults.items():
            if entry_vars.get(key) != value:
                entry_vars[key] = value
                changed = True
        if front_changed:
            yaml_write(front_path, front_vars)
            changed = True
        if front_changed or changed:
            print(
                "Production inventory обновлён: FRONT переведён на модель "
                "front_enabled/access_modes/cdn_state с отдельным backend ENTRY."
            )

    awg3_defaults_path = (
        production.parents[1] / "roles" / "awg3_transit" / "defaults" / "main.yml"
    )
    if all_path.is_file() and awg3_defaults_path.is_file():
        awg3_defaults = load_yaml(awg3_defaults_path)
        for key in AWG3_COMPONENT_KEYS:
            if key not in all_vars and key in awg3_defaults:
                all_vars[key] = awg3_defaults[key]
                all_changed = True
        if all_changed:
            print(
                "Production inventory обновлён: текущая проверенная сборка AWG3 "
                "закреплена для воспроизводимых повторных deploy."
            )
    # Отдельной сборки mobile AWG 3.1 больше нет - интерфейс поднимает
    # kernel-модуль, поэтому и закреплять для него нечего. Оставшиеся в
    # inventory ключи прежней сборки безвредны и просто перестают читаться.
    mobile_build_keys = (
        "awg3_mobile_go_version",
        "awg3_mobile_go_archives",
        "awg3_mobile_go_source_version",
        "awg3_mobile_go_source_commit",
        "awg3_mobile_tools_source_version",
        "awg3_mobile_tools_source_commit",
    )
    if all_path.is_file() and any(key in all_vars for key in mobile_build_keys):
        for key in mobile_build_keys:
            all_vars.pop(key, None)
        all_changed = True
        print(
            "Production inventory обновлён: mobile/AWG3+ переведён на kernel-модуль, "
            "закрепление отдельной сборки убрано."
        )
    if (
        entry_vars.get("entry_ru_tun_stack") == "mixed"
        and entry_vars.get("entry_ru_endpoint_independent_nat") is False
    ):
        entry_vars["entry_ru_tun_stack"] = "gvisor"
        entry_vars["entry_ru_endpoint_independent_nat"] = True
        changed = True
        print("Production inventory обновлён: RU TUN переведён на стабильный стек gvisor.")

    old_mobile_public_port = entry_vars.pop("entry_mobile_client_public_port", None)
    old_mobile_internal_port = entry_vars.pop("entry_mobile_client_internal_port", None)
    old_mobile_i1_mode = entry_vars.pop("entry_mobile_i1_mode", None)
    if old_mobile_i1_mode is not None:
        changed = True
    if old_mobile_public_port is not None or old_mobile_internal_port is not None:
        entry_vars["entry_mobile_legacy_public_port"] = int(
            old_mobile_public_port if old_mobile_public_port is not None else 53
        )
        entry_vars["entry_mobile_legacy_internal_port"] = int(
            old_mobile_internal_port if old_mobile_internal_port is not None else 39746
        )
        entry_vars["entry_mobile_client_listen_port"] = 8443
        changed = True
        print(
            "Production inventory обновлён: mobile AWG переведён с внешнего "
            "UDP/53 и перенаправления на прямой UDP/8443."
        )
    elif (
        entry_vars.get("entry_mobile_client_available", False)
        and "entry_mobile_client_listen_port" not in entry_vars
    ):
        entry_vars["entry_mobile_client_listen_port"] = 8443
        changed = True

    if (
        entry_vars.get("entry_mobile_client_available", False)
        and (
            entry_vars.get("entry_mobile_profile_generation") != "awg3.1"
            or not awg_mobile_awg3_profile_is_complete(
                entry_vars.get("entry_mobile_awg_obfuscation")
            )
        )
    ):
        entry_vars.update(
            {
                "entry_mobile_profile_generation": "awg3.1",
                "entry_mobile_awg_obfuscation": awg_mobile_awg3_obfuscation(),
            }
        )
        changed = True
        print(
            "Production inventory обновлён: профиль mobile заменён на mobile/AWG3+. "
            "Ранее выданные mobile-конфиги нужно выпустить заново."
        )

    # Переход mobile/AWG3+ с отдельного userspace-движка на kernel-модуль.
    # Отдельно от блока выше: имя службы меняется без смены профиля, поэтому
    # переиздавать клиентские конфиги не требуется.
    if (
        entry_vars.get("entry_mobile_client_available", False)
        and entry_vars.get("entry_mobile_service_name") != MOBILE_SERVICE_NAME
    ):
        entry_vars["entry_mobile_service_name"] = MOBILE_SERVICE_NAME
        changed = True
        print(
            "Production inventory обновлён: mobile/AWG3+ переведён на kernel-модуль "
            "AmneziaWG; ранее выданные конфиги остаются действительными."
        )

    # Прежние диапазоны таймеров mobile/AWG3+ на простаивающем соединении давали
    # рукопожатие старше срока жизни ключа обычного WireGuard.
    timers_changed = False
    for key, (former, feature) in AWG3_MOBILE_FORMER_TIMERS.items():
        if str(entry_vars.get(key, "")) == former:
            entry_vars[key] = AWG3_MOBILE_FEATURE_DEFAULTS[feature]
            timers_changed = True
    if timers_changed:
        changed = True
        print(
            "Production inventory обновлён: таймеры mobile/AWG3+ приведены к пределам "
            "WireGuard. Выданные конфиги продолжают работать; роутеру, который сообщал "
            "о разрывах, выдайте конфиг заново: vpn-user export ИМЯ."
        )

    cps_changed = False
    for document, profile_names in (
        (
            entry_vars,
            (
                "entry_awg0_obfuscation",
                "entry_awg1_obfuscation",
                "entry_mobile_awg_obfuscation",
                "awg3_transit_obfuscation",
            ),
        ),
        (exit_vars, ("exit_awg_obfuscation", "awg3_transit_obfuscation")),
    ):
        for profile_name in profile_names:
            profile = document.get(profile_name)
            if not isinstance(profile, dict):
                continue
            for index in range(1, 6):
                key = f"i{index}"
                value = profile.get(key)
                if not isinstance(value, str):
                    continue
                normalized = normalize_awg_cps_signature(value)
                if normalized != value:
                    profile[key] = normalized
                    cps_changed = True

    if cps_changed:
        changed = True
        print(
            "Production inventory обновлён: CPS-теги I1–I5 приведены к "
            "документированному пределу 1000 байт."
        )
    if changed:
        yaml_write(entry_path, entry_vars)
        if exit_path.is_file():
            yaml_write(exit_path, exit_vars)
    if all_changed:
        yaml_write(all_path, all_vars)
    return changed or all_changed


def enable_mobile_profile(production: Path, vault_password: Path) -> bool:
    """Добавить отсутствующий mobile/AWG3+-профиль в production inventory."""
    entry_path = production / "group_vars" / "entry.yml"
    vault_path = production / "group_vars" / "all" / "vault.yml"
    if not entry_path.is_file() or not vault_path.is_file() or not vault_password.is_file():
        fail("Для включения mobile-профиля нужны production inventory и пароль Vault")

    entry_vars = load_yaml(entry_path)
    known_networks: list[ipaddress.IPv4Network] = []
    for key in (
        "entry_client_subnet",
        "entry_legacy_client_subnet",
        "awg3_transit_address",
        "entry_exit_tunnel_address",
    ):
        value = entry_vars.get(key)
        if not isinstance(value, str) or "{{" in value:
            continue
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            continue
        if isinstance(network, ipaddress.IPv4Network):
            known_networks.append(network)

    mobile_network: ipaddress.IPv4Network | None = None
    configured_mobile_network_usable = False
    configured_mobile_subnet = entry_vars.get("entry_mobile_client_subnet")
    if isinstance(configured_mobile_subnet, str):
        try:
            candidate = ipaddress.ip_network(configured_mobile_subnet, strict=True)
        except ValueError:
            candidate = None
        if (
            isinstance(candidate, ipaddress.IPv4Network)
            and candidate.num_addresses >= 2
            and not any(candidate.overlaps(network) for network in known_networks)
        ):
            mobile_network = candidate
            configured_mobile_network_usable = True

    if mobile_network is None:
        for candidate in ipaddress.ip_network("10.68.0.0/16").subnets(new_prefix=24):
            if not any(candidate.overlaps(network) for network in known_networks):
                mobile_network = candidate
                break
    if mobile_network is None:
        fail("Не удалось автоматически выбрать отдельную IPv4-подсеть mobile AWG")

    mobile_hosts = mobile_network.hosts()
    try:
        mobile_server_address = next(mobile_hosts)
        next(mobile_hosts)
    except StopIteration:
        fail("Подсеть mobile AWG должна содержать адреса сервера и клиента")

    entry_changed = not bool(entry_vars.get("entry_mobile_client_available", False))
    mobile_defaults: dict[str, object] = {
        "entry_mobile_client_available": True,
        "entry_mobile_client_enabled": False,
        "entry_mobile_client_interface": "awg-mobile",
        "entry_mobile_client_address": (
            f"{mobile_server_address}/{mobile_network.prefixlen}"
        ),
        "entry_mobile_client_listen_address": str(mobile_server_address),
        "entry_mobile_client_subnet": str(mobile_network),
        "entry_mobile_client_listen_port": 8443,
        "entry_mobile_legacy_public_port": 53,
        "entry_mobile_legacy_internal_port": 39746,
        "entry_mobile_client_mtu": 1380,
        "entry_mobile_service_name": MOBILE_SERVICE_NAME,
        "entry_mobile_profile_generation": "awg3.1",
    }
    mobile_network_keys = {
        "entry_mobile_client_address",
        "entry_mobile_client_listen_address",
        "entry_mobile_client_subnet",
    }
    for key, value in mobile_defaults.items():
        if (
            key == "entry_mobile_client_available"
            or key not in entry_vars
            or (not configured_mobile_network_usable and key in mobile_network_keys)
        ):
            if entry_vars.get(key) != value:
                entry_vars[key] = value
                entry_changed = True
    if not isinstance(entry_vars.get("entry_mobile_awg_obfuscation"), dict):
        entry_vars["entry_mobile_awg_obfuscation"] = awg_mobile_awg3_obfuscation()
        entry_changed = True

    vault_secret = vault_password.read_bytes().rstrip(b"\r\n")
    if not vault_secret:
        fail("Файл пароля Ansible Vault пуст")
    vault_lib = VaultLib([("default", VaultSecret(vault_secret))])
    try:
        vault_document = yaml.safe_load(vault_lib.decrypt(vault_path.read_bytes()))
    except Exception as error:
        fail(f"Не удалось расшифровать production Vault: {type(error).__name__}")
    if not isinstance(vault_document, dict):
        fail("Production Vault должен содержать словарь переменных")

    vault_changed = False
    if not vault_document.get("vault_awg_entry_mobile_private_key"):
        vault_document["vault_awg_entry_mobile_private_key"] = awg_private_key()
        vault_changed = True
    if not vault_document.get("vault_awg_entry_mobile_header_protection_key"):
        vault_document["vault_awg_entry_mobile_header_protection_key"] = awg_private_key()
        vault_changed = True
    if not isinstance(vault_document.get("vault_entry_mobile_client_peers"), list):
        vault_document["vault_entry_mobile_client_peers"] = []
        vault_changed = True

    if vault_changed:
        encrypted = vault_lib.encrypt(
            yaml.safe_dump(vault_document, sort_keys=False).encode()
        )
        temporary = vault_path.with_name(
            f".{vault_path.name}.{secrets.token_hex(8)}.tmp"
        )
        try:
            secure_write(temporary, encrypted)
            os.replace(temporary, vault_path)
            vault_path.chmod(0o600)
        finally:
            temporary.unlink(missing_ok=True)
    if entry_changed:
        yaml_write(entry_path, entry_vars)

    if entry_changed or vault_changed:
        print(
            "Production inventory обновлён: добавлен отдельный mobile/AWG3+ "
            f"{mobile_network} на UDP/8443; интерфейс пока выключен."
        )
    return entry_changed or vault_changed


def ensure_mobile_awg3_vault_material(
    production: Path, vault_password: Path
) -> bool:
    """Добавить отдельный HeaderProtectionKey при переходе на mobile/AWG3+."""
    entry_path = production / "group_vars" / "entry.yml"
    vault_path = production / "group_vars" / "all" / "vault.yml"
    if not entry_path.is_file() or not vault_path.is_file():
        return False
    entry_vars = load_yaml(entry_path)
    if not entry_vars.get("entry_mobile_client_available", False):
        return False
    vault_secret = vault_password.read_bytes().rstrip(b"\r\n")
    if not vault_secret:
        fail("Файл пароля Ansible Vault пуст")
    vault_lib = VaultLib([("default", VaultSecret(vault_secret))])
    try:
        document = yaml.safe_load(vault_lib.decrypt(vault_path.read_bytes()))
    except Exception as error:
        fail(f"Не удалось расшифровать production Vault: {type(error).__name__}")
    if not isinstance(document, dict):
        fail("Production Vault должен содержать словарь переменных")
    if document.get("vault_awg_entry_mobile_header_protection_key"):
        return False
    document["vault_awg_entry_mobile_header_protection_key"] = awg_private_key()
    encrypted = vault_lib.encrypt(yaml.safe_dump(document, sort_keys=False).encode())
    temporary = vault_path.with_name(f".{vault_path.name}.{secrets.token_hex(8)}.tmp")
    try:
        secure_write(temporary, encrypted)
        os.replace(temporary, vault_path)
        vault_path.chmod(0o600)
    finally:
        temporary.unlink(missing_ok=True)
    print("Production Vault обновлён: создан отдельный HeaderProtectionKey mobile/AWG3+.")
    return True


def updated_production_vault(
    production: Path,
    vault_password: Path,
    updates: dict[str, object] | None = None,
    remove: tuple[str, ...] = (),
    current: bytes | None = None,
) -> bytes | None:
    """Новое зашифрованное содержимое production Vault; None - менять нечего.

    На диск ничего не пишется. current - содержимое Vault, подготовленное раньше
    и ещё не записанное (InventoryWrites); без него читается файл.
    """
    vault_path = production / "group_vars" / "all" / "vault.yml"
    if not vault_path.is_file() or not vault_password.is_file():
        fail("Не найден production Vault или внешний пароль Ansible Vault")
    vault_secret = vault_password.read_bytes().rstrip(b"\r\n")
    if not vault_secret:
        fail("Файл пароля Ansible Vault пуст")
    vault_lib = VaultLib([("default", VaultSecret(vault_secret))])
    try:
        document = yaml.safe_load(vault_lib.decrypt(vault_path.read_bytes() if current is None else current))
    except Exception as error:
        fail(f"Не удалось расшифровать production Vault: {type(error).__name__}")
    if not isinstance(document, dict):
        fail("Production Vault должен содержать словарь переменных")
    changed = False
    for key, value in (updates or {}).items():
        if document.get(key) != value or key not in document:
            document[key] = value
            changed = True
    for key in remove:
        if key in document:
            del document[key]
            changed = True
    if not changed:
        return None
    return vault_lib.encrypt(yaml.safe_dump(document, sort_keys=False).encode())


def update_production_vault(
    production: Path,
    vault_password: Path,
    updates: dict[str, object] | None = None,
    remove: tuple[str, ...] = (),
) -> bool:
    """Записать или удалить значения в production Vault.

    Возвращает True, если содержимое изменилось. Файл заменяется атомарно, значения
    на экран не выводятся.
    """
    vault_path = production / "group_vars" / "all" / "vault.yml"
    encrypted = updated_production_vault(production, vault_password, updates, remove)
    if encrypted is None:
        return False
    temporary = vault_path.with_name(f".{vault_path.name}.{secrets.token_hex(8)}.tmp")
    try:
        secure_write(temporary, encrypted)
        os.replace(temporary, vault_path)
    finally:
        temporary.unlink(missing_ok=True)
    # Файл уже заменён: новое содержимое в Vault, и ошибка прав его не отменяет
    # (временный файл создан с правами 0600, так что они и так прежние).
    try:
        vault_path.chmod(0o600)
    except OSError as error:
        # Терминала уже может не быть (обрыв SSH): ошибка печати не должна
        # выглядеть как незаписанный Vault - ключ в нём уже новый.
        with contextlib.suppress(OSError, ValueError):
            print(
                f"Vault записан, но права 0600 на {vault_path} не установлены ({error.strerror or error}): "
                f"проверьте их - chmod 600 {vault_path}."
            )
    return True


def read_production_vault(production: Path, vault_password: Path) -> dict:
    """Прочитать production Vault. Значения на экран не выводятся."""
    vault_path = production / "group_vars" / "all" / "vault.yml"
    if not vault_path.is_file() or not vault_password.is_file():
        fail("Не найден production Vault или внешний пароль Ansible Vault")
    vault_secret = vault_password.read_bytes().rstrip(b"\r\n")
    if not vault_secret:
        fail("Файл пароля Ansible Vault пуст")
    try:
        document = yaml.safe_load(
            VaultLib([("default", VaultSecret(vault_secret))]).decrypt(vault_path.read_bytes())
        )
    except Exception as error:
        fail(f"Не удалось расшифровать production Vault: {type(error).__name__}")
    if not isinstance(document, dict):
        fail("Production Vault должен содержать словарь переменных")
    return document


# Клиенты, созданные установщиком и ещё не переданные команде vpn-user
# (roles/operations/tasks/initial_clients.yml).
INITIAL_CLIENTS_VAULT_KEY = "vault_entry_initial_clients"
# Списки пиров inventory и профиль интерфейса, к которому они относятся.
INVENTORY_CLIENT_LISTS = (
    ("vault_entry_client_peers", "main"),
    ("vault_entry_legacy_client_peers", "legacy"),
    ("vault_entry_mobile_client_peers", "mobile"),
)
# Признаки «профиль включён при установке»: нужны только первому deploy.
INSTALL_TIME_PROFILE_FLAGS = ("entry_legacy_client_enabled", "entry_mobile_client_enabled")
DEFAULT_CLIENT_OUTPUT_DIR = "/root/awg-client-configs"
_AWG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
_CLIENT_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_CLIENT_ADDRESS_RE = re.compile(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}/32$")


def initial_client_profile(kind: str, default_profile: object = None) -> str:
    """Название профиля, с которым vpn-user показывает клиента установки."""
    if kind == "mobile":
        return "mobile/AWG3+"
    if kind == "legacy":
        return "old"
    return str(default_profile or "balanced")


def initial_client_record(
    peer: object, kind: str, default_profile: object, config: Path | None
) -> dict[str, str] | None:
    """Запись о клиенте для передачи vpn-user; None - клиент остаётся в inventory.

    vpn-user хранит клиента одним адресом /32 и обязательным PSK. Пир inventory,
    заданный иначе (вписанный вручную), в такой вид не переводится и управляется
    как раньше. config - конфигурация клиента на управляющем узле: только в ней
    есть его закрытый ключ.
    """
    if not isinstance(peer, dict):
        return None
    name = str(peer.get("name") or "")
    public_key = str(peer.get("public_key") or "")
    preshared_key = str(peer.get("preshared_key") or "")
    allowed = peer.get("allowed_ips")
    if not (
        _CLIENT_NAME_RE.match(name)
        and _AWG_KEY_RE.match(public_key)
        and _AWG_KEY_RE.match(preshared_key)
        and isinstance(allowed, list)
        and len(allowed) == 1
        and _CLIENT_ADDRESS_RE.match(str(allowed[0]))
    ):
        return None
    return {
        "name": name,
        "kind": kind,
        "profile": initial_client_profile(kind, default_profile),
        "public_key": public_key,
        "preshared_key": preshared_key,
        "address": str(allowed[0]),
        "config_source": str(config) if config is not None else "",
    }


def adopt_inventory_clients(production: Path, vault_password: Path, clients_dir: Path) -> list[str]:
    """Передать клиентов inventory команде vpn-user. Возвращает их имена.

    Клиент, созданный установщиком, был пиром в конфигурации интерфейса: vpn-user
    показывал его в списке, но не мог ни выдать его конфиг, ни удалить. Запись
    переносится из списка пиров в vault_entry_initial_clients; ближайший deploy
    создаёт по ней peer-файл и конфигурацию на ENTRY, как у клиента vpn-user, а
    finish_initial_clients затем убирает запись из Vault. Ключи и адрес клиента
    не меняются, его действующий конфиг продолжает работать.
    """
    entry_path = production / "group_vars" / "entry.yml"
    vault_path = production / "group_vars" / "all" / "vault.yml"
    if not entry_path.is_file() or not vault_path.is_file() or not vault_password.is_file():
        return []
    entry_vars = load_yaml(entry_path)
    # Конфигурации интерфейсов ведёт не установщик: пир остался бы в них и после
    # переноса, и удалённый клиент вернулся бы при перезагрузке.
    if not entry_vars.get("entry_manage_awg_configs", False):
        return []
    document = read_production_vault(production, vault_password)
    pending = document.get(INITIAL_CLIENTS_VAULT_KEY)
    pending = list(pending) if isinstance(pending, list) else []
    known = {str(item.get("name")) for item in pending if isinstance(item, dict)}
    updates: dict[str, object] = {}
    moved: list[str] = []
    for key, kind in INVENTORY_CLIENT_LISTS:
        peers = document.get(key)
        if not isinstance(peers, list) or not peers:
            continue
        kept: list[object] = []
        for peer in peers:
            name = str(peer.get("name") or "") if isinstance(peer, dict) else ""
            config = clients_dir / f"{name}.conf"
            record = initial_client_record(
                peer,
                kind,
                entry_vars.get("entry_awg_client_default_profile"),
                config if name and config.is_file() else None,
            )
            if record is None or record["name"] in known:
                kept.append(peer)
                continue
            pending.append(record)
            known.add(record["name"])
            moved.append(record["name"])
        if len(kept) != len(peers):
            updates[key] = kept
    if not moved:
        return []
    updates[INITIAL_CLIENTS_VAULT_KEY] = pending
    update_production_vault(production, vault_password, updates)
    print(
        "Production inventory обновлён: клиент установки передаётся команде vpn-user ("
        + ", ".join(moved)
        + "). После deploy его можно выдать заново (vpn-user export ИМЯ) и удалить; "
        "ключи и адрес не меняются."
    )
    return moved


def _client_private_key(path: Path) -> str:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return ""
    match = re.search(r"(?m)^PrivateKey\s*=\s*(\S+)\s*$", text)
    return match.group(1) if match else ""


def installer_bookkeeping(function):
    """Отметка, которую установщик пишет в inventory после применения.

    Такая запись применения не требует: inventory после неё по-прежнему считается
    применённым целиком (cascade_state.Operation.bookkeeping). Иначе после чистой
    установки и после обновления пакетов запуск без недоступного сервера и через
    туннель отказывал бы из-за собственных отметок установщика.
    """

    def wrapper(*args, **kwargs):
        with cascade_state.OPERATION.bookkeeping():
            return function(*args, **kwargs)

    wrapper.__name__ = function.__name__
    wrapper.__doc__ = function.__doc__
    wrapper.__wrapped__ = function
    wrapper.installer_bookkeeping = True
    return wrapper


@installer_bookkeeping
def finish_initial_clients(production: Path, vault_password: Path, clients_dir: Path) -> list[str]:
    """Завершить передачу клиентов установки после успешного deploy.

    Запись убирается из Vault: клиент дальше живёт только на ENTRY, как созданный
    vpn-user. Признаки «профиль включён при установке» сбрасываются: состояние
    интерфейсов old и mobile/AWG3+ теперь определяет наличие клиентов, и deploy не
    должен заново открывать порт профиля, последнего клиента которого удалили.

    На ENTRY, который сам управляет каскадом, копия конфигурации в каталоге
    установщика удаляется, если vpn-user уже хранит такую же: иначе после
    удаления клиента его закрытый ключ остался бы лежать на сервере. На отдельном
    управляющем компьютере копия остаётся: это экземпляр владельца.
    """
    entry_path = production / "group_vars" / "entry.yml"
    vault_path = production / "group_vars" / "all" / "vault.yml"
    if not entry_path.is_file() or not vault_path.is_file() or not vault_password.is_file():
        return []
    document = read_production_vault(production, vault_password)
    pending = document.get(INITIAL_CLIENTS_VAULT_KEY)
    if not isinstance(pending, list):
        return []
    names = [str(item.get("name")) for item in pending if isinstance(item, dict) and item.get("name")]
    update_production_vault(production, vault_password, remove=(INITIAL_CLIENTS_VAULT_KEY,))
    entry_vars = load_yaml(entry_path)
    flags_changed = False
    for key in INSTALL_TIME_PROFILE_FLAGS:
        if entry_vars.get(key):
            entry_vars[key] = False
            flags_changed = True
    if flags_changed:
        yaml_write(entry_path, entry_vars)
    if entry_vars.get("runtime_secrets_controller_client_state_path"):
        all_path = production / "group_vars" / "all" / "main.yml"
        all_vars = load_yaml(all_path) if all_path.is_file() else {}
        output_dir = Path(
            str(
                entry_vars.get("awg_client_output_dir")
                or all_vars.get("awg_client_output_dir")
                or DEFAULT_CLIENT_OUTPUT_DIR
            )
        )
        for name in names:
            own = clients_dir / f"{name}.conf"
            private_key = _client_private_key(own)
            if private_key and private_key == _client_private_key(output_dir / f"{name}.conf"):
                own.unlink(missing_ok=True)
    return names


class StagedRun:
    """Общий запуск нескольких функций: что ждёт записи в production inventory.

    В таком запуске функции меняют не сам inventory, а его копию: пока владелец не
    ответил на последний вопрос, настоящие файлы остаются прежними. Сообщение об
    изменении, действие вне inventory и установка ключа на новый сервер поэтому
    откладываются до записи.
    """

    def __init__(self) -> None:
        self.notes: list[str] = []
        self.actions: list[tuple[Callable[..., object], tuple[object, ...]]] = []
        self.standby: StandbyExitServer | None = None
        # Третий EXIT, названный в этом запуске: ключ ставится после вопросов.
        self.third: StandbyExitServer | None = None
        # Ключи SOAX, выпущенные в этом запуске (docs/soax-package.md): их секрет
        # только в копии inventory, и при остановке до записи они остаются у SOAX.
        self.soax_keys: list[str] = []
        # Новые имена запасного профиля AmneziaWG: их A-записи созданы до записи
        # inventory и при остановке остаются у провайдера.
        self.dns_names: list[str] = []

    def stop_note(self, note: str) -> str:
        """Сообщение об остановке до записи и о том, что уже сделано у SOAX и провайдера DNS."""
        if self.dns_names:
            note = (
                f"{note} A-запись {', '.join(self.dns_names)} для запасного профиля остаётся: если имя "
                "не нужно, удалите её у провайдера DNS."
            ).strip()
        if not self.soax_keys:
            return note
        return (
            note + " У SOAX в этом запуске уже выпущен " + "; ".join(self.soax_keys) + ". Его секрет "
            "был только в копии inventory и удалён вместе с ней, повторный запуск выпустит новый "
            "ключ: этот отзовите в кабинете SOAX → Settings → API keys."
        ).strip()


# Не None, только пока apply_feature_switches задаёт вопросы общего запуска.
STAGED_RUN: StagedRun | None = None


def inventory_updated(message: str) -> None:
    """Сообщить, что production inventory изменён.

    В общем запуске нескольких функций сообщение печатается после настоящей записи.
    """
    if STAGED_RUN is None:
        say(message)
    else:
        STAGED_RUN.notes.append(message)


def outside_inventory(action: Callable[..., object], *arguments: object) -> None:
    """Выполнить действие вне inventory: сразу, а в общем запуске - после записи."""
    if STAGED_RUN is None:
        action(*arguments)
    else:
        STAGED_RUN.actions.append((action, arguments))


PROXY_SCOPES = ("all", "selected")
_PROXY_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


def prompt_proxy_scope(default: str = "all") -> str:
    """Спросить, что направлять через RU-прокси: всё российское или только списки."""
    ui_panel(
        "ЧТО НАПРАВЛЯТЬ ЧЕРЕЗ ПРОКСИ",
        [
            "1 · только выбранные домены и адреса (списки proxy-domain и proxy-address)",
            "2 · весь российский трафик",
            "Списки proxy-domain и proxy-address идут через прокси в обоих вариантах.",
        ],
        "cyan",
    )
    choice = prompt("Выберите вариант", "1" if default == "selected" else "2")
    if choice not in {"1", "2"}:
        fail("Выберите 1 для выбранных адресов или 2 для всего российского трафика")
    return "selected" if choice == "1" else "all"


# Проверочные адреса для SOCKS5: хватит ответа одного. Первый стоит за Cloudflare
# и из сетей части российских провайдеров недоступен.
SOCKS5_PROBE_URLS = (
    "https://api.ipify.org",
    "https://ipv4-internet.yandex.net/api/v0/ip",
    "https://checkip.amazonaws.com",
)


def probe_socks5_proxy(host: str, port: int, username: str, password: str) -> str | None:
    """Вернуть внешний IPv4 прокси или None, если запрос через него не прошёл.

    Учётные данные передаются curl через stdin, а не аргументами командной строки:
    аргументы видны другим пользователям системы.
    """
    curl = shutil.which("curl")
    if curl is None:
        return None
    for url in SOCKS5_PROBE_URLS:
        answer = socks5_probe_answer(curl, host, port, username, password, url)
        if answer is not None:
            return answer
    return None


def socks5_probe_answer(curl: str, host: str, port: int, username: str, password: str, url: str) -> str | None:
    """Внешний IPv4 прокси по ответу одного проверочного адреса или None."""
    lines = [
        "silent",
        "ipv4",
        "max-time = 15",
        f'proxy = "socks5h://{host}:{port}"',
        f'url = "{url}"',
    ]
    if username:
        escaped = f"{username}:{password}".replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'proxy-user = "{escaped}"')
    try:
        result = subprocess.run(
            [curl, "--config", "-"],
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            timeout=25,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    # Часть служб отдаёт адрес строкой JSON, в кавычках.
    answer = result.stdout.strip().strip('"')
    try:
        return str(ipaddress.IPv4Address(answer))
    except ValueError:
        return None


def enable_ru_proxy(production: Path, vault_password: Path) -> bool:
    """Включить RU-прокси на установленном каскаде или заменить его параметры.

    Меняются только inventory и Vault. Клиентские конфиги и ключи AWG не
    затрагиваются; серверы настраивает последующий обычный deploy.
    """
    entry_path = production / "group_vars" / "entry.yml"
    if not entry_path.is_file():
        fail("Для включения RU-прокси нужен production inventory")
    entry_vars = load_yaml(entry_path)
    already_enabled = bool(entry_vars.get("entry_ru_proxy_enabled", False))
    ui_section(
        0,
        "RU-ПРОКСИ",
        "SOCKS5 с российским адресом. Клиентские конфиги не меняются.",
    )
    if already_enabled:
        print("RU-прокси уже включён: введённые значения заменят текущие.")
    current_host = str(entry_vars.get("entry_proxy_server") or "")
    host = prompt(
        "Адрес SOCKS5-прокси",
        current_host if current_host not in {"", "127.0.0.1"} else None,
    ).strip()
    if not _PROXY_HOST_RE.fullmatch(host):
        fail("Адрес SOCKS5-прокси должен быть доменным именем или IPv4-адресом")
    current_port = entry_vars.get("entry_proxy_port")
    port = prompt_port(
        "Порт SOCKS5-прокси", current_port if isinstance(current_port, int) else 1080
    )
    username = prompt_secret("Имя пользователя SOCKS5, если требуется (ввод скрыт): ")
    password = prompt_secret("Пароль SOCKS5, если требуется (ввод скрыт): ")
    if bool(username) != bool(password):
        fail("Имя пользователя и пароль SOCKS5 должны быть указаны вместе либо оба оставлены пустыми")

    external_ip = probe_socks5_proxy(host, port, username, password)
    if external_ip is None:
        print("Проверочный запрос через прокси не прошёл: адрес, порт или учётные данные неверны либо прокси недоступен с этого сервера.")
        if not prompt_bool("Сохранить параметры без проверки", False):
            fail("RU-прокси не включён: параметры не сохранены")
    else:
        print(f"Прокси отвечает, внешний адрес: {external_ip}")

    # С автонастройкой SOAX адрес выхода меняется при каждой смене узла сессии:
    # заданный ожидаемый адрес проваливал бы каждую проверку сторожа, и прокси
    # навсегда оставался бы в обходе. Вопрос не задаётся, значение пустое.
    expected_ip = ""
    if not entry_vars.get(SOAX_AUTO_KEY):
        expected_ip = prompt(
            "Ожидаемый внешний IPv4 прокси; пусто - не проверять (нужно для прокси со сменой адреса)",
            "",
        ).strip()
    if expected_ip:
        try:
            expected_ip = str(ipaddress.IPv4Address(expected_ip))
        except ValueError:
            fail("Ожидаемый внешний адрес должен быть IPv4-адресом")
    # Без записи в inventory область - all, как в роли: каскад, установленный до
    # появления областей, после смены пароля прокси не должен молча перейти с
    # «весь российский трафик через прокси» на «только списки».
    current_scope = str(entry_vars.get("entry_ru_proxy_scope", "all"))
    scope = prompt_proxy_scope(
        current_scope if already_enabled and current_scope in PROXY_SCOPES else "selected"
    )

    updates: dict[str, object] = {
        "entry_ru_proxy_enabled": True,
        "entry_proxy_server": host,
        "entry_proxy_port": port,
        "entry_ru_proxy_expected_ip": expected_ip,
        "entry_ru_proxy_scope": scope,
    }
    entry_changed = any(entry_vars.get(key) != value for key, value in updates.items())
    vault_changed = update_production_vault(
        production,
        vault_password,
        {"vault_proxy_username": username, "vault_proxy_password": password},
    )
    if entry_changed:
        entry_vars.update(updates)
        yaml_write(entry_path, entry_vars)
    if scope == "selected":
        inventory_updated(
            "Production inventory обновлён: RU-прокси включён для выбранных адресов. "
            "После deploy добавьте их на ENTRY: proxy-domain add ДОМЕН, proxy-address add АДРЕС."
        )
    else:
        inventory_updated("Production inventory обновлён: RU-прокси включён для всего российского трафика.")
    return entry_changed or vault_changed


def disable_ru_proxy(production: Path) -> bool:
    """Выключить RU-прокси: российский трафик снова выходит напрямую с ENTRY."""
    entry_path = production / "group_vars" / "entry.yml"
    if not entry_path.is_file():
        fail("Для выключения RU-прокси нужен production inventory")
    entry_vars = load_yaml(entry_path)
    if not entry_vars.get("entry_ru_proxy_enabled", False):
        print("RU-прокси уже выключен.")
        return False
    entry_vars["entry_ru_proxy_enabled"] = False
    yaml_write(entry_path, entry_vars)
    inventory_updated(
        "Production inventory обновлён: RU-прокси выключен. Списки proxy-domain и "
        "proxy-address сохраняются на ENTRY и снова начнут действовать после включения."
    )
    return True


def prompt_telegram_credentials() -> tuple[str, str]:
    """Запросить и проверить токен собственного бота и chat ID."""
    ui_panel(
        "ЛИЧНЫЙ TELEGRAM-БОТ",
        [
            "1 · у меня уже есть токен собственного бота",
            "2 · нужно создать нового бота через официальный @BotFather",
            "KalimeraWG не предоставляет общего бота и не получает ваши данные.",
        ],
        "cyan",
    )
    telegram_setup = prompt("Выберите вариант", "1")
    if telegram_setup not in {"1", "2"}:
        fail("Выберите 1 для готового бота или 2 для создания нового")
    if telegram_setup == "2":
        ui_panel(
            "СОЗДАНИЕ БОТА ЧЕРЕЗ @BOTFATHER",
            [
                "1. Откройте в Telegram официальный @BotFather с отметкой проверки.",
                "2. Отправьте команду /newbot.",
                "3. Укажите отображаемое имя бота.",
                "4. Укажите уникальное имя пользователя, оканчивающееся на bot.",
                "5. Скопируйте выданный токен целиком вместе с двоеточием.",
            ],
            "magenta",
        )
        input("Нажмите Enter после получения токена от @BotFather: ")
    telegram_token = getpass.getpass(
        "Полный токен Telegram-бота с двоеточием (ввод скрыт): "
    ).strip()
    if not re.fullmatch(r"[0-9]{6,20}:[A-Za-z0-9_-]{20,}", telegram_token):
        fail(
            "Некорректный токен Telegram: введите всю строку BotFather "
            "целиком вместе с двоеточием"
        )
    bot = telegram_api_result(telegram_token, "getMe")
    if not isinstance(bot, dict) or not bot.get("username"):
        fail("Telegram не подтвердил токен бота. Проверьте токен и доступ в Интернет")
    print(f"Telegram-бот подтверждён: @{bot['username']}")

    telegram_chat = prompt(
        "Числовой Telegram chat ID; Enter - определить автоматически"
    )
    if not telegram_chat:
        ui_panel(
            "ОПРЕДЕЛЕНИЕ TELEGRAM CHAT ID",
            [
                f"Откройте @{bot['username']} в Telegram.",
                "Нажмите Start и отправьте боту любое сообщение.",
                "После отправки вернитесь сюда и нажмите Enter.",
            ],
            "cyan",
        )
        input("Нажмите Enter после отправки сообщения боту: ")
        discovered = telegram_latest_chat_from_updates(
            telegram_api_result(telegram_token, "getUpdates?timeout=10")
        )
        if discovered is None:
            fail(
                "Chat ID не найден. Отправьте сообщение непосредственно боту "
                "или введите ранее сохранённый числовой Chat ID"
            )
        telegram_chat, chat_label = discovered
        print(f"Telegram chat найден: {chat_label} (ID {telegram_chat})")
    if not telegram_credentials_valid(telegram_token, telegram_chat):
        fail("Telegram chat ID должен быть отдельным положительным или отрицательным числом")
    return telegram_token, telegram_chat


def enable_telegram_monitor(production: Path, vault_password: Path) -> bool:
    """Включить Telegram-уведомления на установленном каскаде или заменить бота."""
    all_vars_path = production / "group_vars" / "all" / "main.yml"
    if not all_vars_path.is_file():
        fail("Для включения Telegram нужен production inventory")
    all_vars = load_yaml(all_vars_path)
    ui_section(
        0,
        "TELEGRAM-УВЕДОМЛЕНИЯ",
        "Собственный бот сообщает о сбоях и восстановлении серверов каскада.",
    )
    if all_vars.get("awg_telegram_monitor_enabled", False):
        print("Telegram-уведомления уже включены: введённые значения заменят текущие.")
    token, chat = prompt_telegram_credentials()
    vault_changed = update_production_vault(
        production,
        vault_password,
        {"vault_telegram_bot_token": token, "vault_telegram_chat_id": chat},
    )
    vars_changed = not bool(all_vars.get("awg_telegram_monitor_enabled", False))
    if vars_changed:
        all_vars["awg_telegram_monitor_enabled"] = True
        yaml_write(all_vars_path, all_vars)
    inventory_updated(
        "Production inventory обновлён: Telegram-уведомления включены. "
        "После deploy проверьте отправку командой telegram-test."
    )
    return vars_changed or vault_changed


def disable_telegram_monitor(production: Path, vault_password: Path) -> bool:
    """Выключить Telegram-уведомления и удалить токен бота из Vault."""
    all_vars_path = production / "group_vars" / "all" / "main.yml"
    if not all_vars_path.is_file():
        fail("Для выключения Telegram нужен production inventory")
    all_vars = load_yaml(all_vars_path)
    vars_changed = bool(all_vars.get("awg_telegram_monitor_enabled", False))
    if vars_changed:
        all_vars["awg_telegram_monitor_enabled"] = False
        yaml_write(all_vars_path, all_vars)
    vault_changed = update_production_vault(
        production,
        vault_password,
        remove=("vault_telegram_bot_token", "vault_telegram_chat_id"),
    )
    if vars_changed or vault_changed:
        inventory_updated("Production inventory обновлён: Telegram-уведомления выключены, токен бота удалён из Vault.")
    else:
        print("Telegram-уведомления уже выключены.")
    return vars_changed or vault_changed


def set_dns_via_exit(production: Path, enabled: bool) -> bool:
    """Включить или выключить разрешение зарубежных имён резолвером EXIT.

    Меняется одна переменная inventory, общая для ENTRY и EXIT. Резолвер на EXIT,
    правило UFW для него и пересылку в Unbound ENTRY настраивает обычный deploy.
    При включении ENTRY остаётся на серверах DoT, пока резолвер EXIT не ответит
    по туннелю: зарубежные имена не перестают разрешаться на время установки.
    """
    all_vars_path = production / "group_vars" / "all" / "main.yml"
    if not all_vars_path.is_file():
        fail("Для настройки DNS нужен production inventory")
    all_vars = load_yaml(all_vars_path)
    if bool(all_vars.get("entry_dns_default_via_exit", False)) == enabled:
        print(
            "Зарубежные имена уже разрешает резолвер EXIT."
            if enabled
            else "Зарубежные имена уже разрешают серверы DoT."
        )
        return False
    all_vars["entry_dns_default_via_exit"] = enabled
    yaml_write(all_vars_path, all_vars)
    inventory_updated(
        "Production inventory обновлён: зарубежные имена будет разрешать резолвер EXIT "
        "внутри туннеля."
        if enabled
        else "Production inventory обновлён: зарубежные имена будут разрешать серверы DoT."
    )
    return True


EXIT_WARP_KEY = "exit_warp_enabled"
# Что владелец должен знать до включения выхода через WARP. Эти же строки
# показывает мастер чистой установки.
EXIT_WARP_NOTICE = [
    "Зарубежный трафик клиентов и запросы резолвера на каждом EXIT будут уходить в",
    "интернет через Cloudflare WARP, а не с собственного адреса сервера: адрес, с",
    "которым соединяется ENTRY, и адрес, который видят сайты, станут разными.",
    "WARP - сторонняя бесплатная служба. С каждого EXIT в Cloudflare регистрируется",
    "устройство, а для запасного протокола MASQUE - второе, и от вашего имени",
    "принимаются условия использования Cloudflare.",
    "Лицензия WARP личная. Общий выход нескольких людей через неофициальный клиент",
    "ею не предусмотрен: Cloudflare может ограничить или прекратить обслуживание",
    "без предупреждения.",
    "Сайты увидят адреса Cloudflare. Часть сайтов показывает таким адресам проверку",
    "«вы не робот» или отказывает во входе.",
    "Пока WARP неисправен, трафик сам идёт напрямую, с собственного адреса сервера,",
    "и возвращается на WARP, когда тот снова работает. О затяжных перебоях WARP",
    "приходит сообщение в Telegram, если он настроен. Описание: docs/exit-warp.md.",
]
EXIT_WARP_QUESTION = "Принять условия Cloudflare WARP и включить выход через WARP"


def stdin_is_terminal() -> bool:
    """Есть ли у установщика терминал, в котором владелец может ответить сам."""
    try:
        return sys.stdin.isatty()
    except (AttributeError, ValueError):
        return False


def confirm_exit_warp() -> bool:
    """Показать условия выхода через WARP и получить явное согласие владельца."""
    ui_panel("ВЫХОД ЧЕРЕЗ CLOUDFLARE WARP", EXIT_WARP_NOTICE, "yellow")
    return prompt_bool(EXIT_WARP_QUESTION, False)


def set_exit_warp(production: Path, enabled: bool) -> bool:
    """Записать в inventory, включён ли выход через WARP на EXIT.

    Меняется одна переменная, общая для всех серверов: по ней роль exit_warp
    ставит или снимает сторожа на каждом EXIT, а роль security - правило UFW.
    Согласие владельца эта функция не спрашивает: его получают enable_exit_warp
    и мастер чистой установки.
    """
    all_vars_path = production / "group_vars" / "all" / "main.yml"
    if not all_vars_path.is_file():
        fail("Для настройки выхода через WARP нужен production inventory")
    all_vars = load_yaml(all_vars_path)
    if bool(all_vars.get(EXIT_WARP_KEY, False)) == enabled:
        print(
            "Выход через WARP уже включён."
            if enabled
            else "Выход через WARP уже выключен."
        )
        return False
    all_vars[EXIT_WARP_KEY] = enabled
    yaml_write(all_vars_path, all_vars)
    inventory_updated(
        "Production inventory обновлён: выход через WARP включён; устройство WARP на "
        "каждом EXIT зарегистрирует и сторожа поставит текущий deploy."
        if enabled
        else "Production inventory обновлён: выход через WARP выключен; сторожа, правила и "
        "интерфейс на каждом EXIT снимет текущий deploy. Регистрация WARP на серверах остаётся."
    )
    return True


ZERO_TRUST_KEY = "exit_warp_zero_trust_enabled"
ZERO_TRUST_TEAM_KEY = "exit_warp_zero_trust_team"
ZERO_TRUST_VAULT_KEYS = ("vault_exit_warp_zero_trust_client_id", "vault_exit_warp_zero_trust_client_secret")
ZERO_TRUST_TEAM_PATTERN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
ZERO_TRUST_CLIENT_ID_PATTERN = re.compile(r"[0-9a-f]{32}\.access")
# Что владелец должен знать до перевода WireGuard на Zero Trust (docs/exit-warp.md).
ZERO_TRUST_NOTICE = [
    "WireGuard на каждом EXIT будет работать через устройство вашей организации",
    "Cloudflare Zero Trust, а не на бесплатной регистрации WARP. MASQUE остаётся",
    "на обычной регистрации и служит запасным протоколом: если Zero Trust не",
    "отвечает, сторож сам переходит на MASQUE, а потом возвращается.",
    "Договор подписки Cloudflare (п. 2.2.1(j)) запрещает без письменного",
    "разрешения использовать сервисы, чтобы предоставлять VPN или похожие",
    "прокси-услуги. Организация привязана к вашей почте и карте: если Cloudflare",
    "её заблокирует, Zero Trust перестанет работать сразу на всех EXIT, и трафик",
    "уйдёт на MASQUE.",
    "Шлюз Zero Trust по умолчанию записывает DNS, соединения и HTTP. Запись",
    "выключается в Traffic controls > Traffic settings > Traffic logging.",
    "Для регистрации серверов нужен сервисный токен: Access controls > Service",
    "credentials > Service Tokens, и правило с действием Service Auth для него в",
    "Team & Resources > Devices > Device enrollment permissions. Токен хранится",
    "в Vault на ENTRY. Описание: docs/exit-warp.md, раздел «Zero Trust».",
]
ZERO_TRUST_QUESTION = "Принять условия Cloudflare Zero Trust и перевести WireGuard на Zero Trust"


def prompt_zero_trust_credentials() -> tuple[str, str, str]:
    """Имя организации и сервисный токен Zero Trust; проверка вида, как у программы регистрации."""
    team = prompt("Имя организации Zero Trust (team name, как в Zero Trust > Settings)").strip()
    if not ZERO_TRUST_TEAM_PATTERN.fullmatch(team):
        fail("Имя организации Zero Trust: латинские буквы, цифры и дефис, без точек и пробелов")
    client_id = re.sub(r"(?i)^cf-access-client-id:\s*", "", prompt("Client ID сервисного токена").strip())
    if not ZERO_TRUST_CLIENT_ID_PATTERN.fullmatch(client_id):
        fail("Client ID сервисного токена - 32 шестнадцатеричных знака и .access, например 0123...cdef.access")
    secret = re.sub(
        r"(?i)^cf-access-client-secret:\s*", "", prompt_secret("Client Secret сервисного токена (ввод скрыт): ").strip(),
    )
    if not secret or len(secret) > 512 or any(ord(char) < 33 or ord(char) == 127 for char in secret):
        fail("Client Secret сервисного токена пуст или содержит пробелы и управляющие знаки")
    return team, client_id, secret


def enable_warp_zero_trust(production: Path, vault_password: Path) -> bool:
    """Перевести WireGuard выхода через WARP на Zero Trust; повторный запуск заменяет токен.

    Выход через WARP должен быть включён (можно этим же запуском:
    --enable-exit-warp --enable-warp-zero-trust). Без терминала команда
    отказывает: условия и токен спрашиваются у владельца.
    """
    all_vars_path = production / "group_vars" / "all" / "main.yml"
    if not all_vars_path.is_file():
        fail("Для настройки Zero Trust нужен production inventory")
    all_vars = load_yaml(all_vars_path)
    if not all_vars.get(EXIT_WARP_KEY, False):
        fail(
            "Zero Trust - учётная запись WireGuard выхода через WARP, а он выключен. Включите оба "
            "одним запуском: kalimera-deploy --resume --enable-exit-warp --enable-warp-zero-trust"
        )
    if not all_vars.get("exit_warp_masque_enabled", True):
        fail(
            "Zero Trust работает с запасным протоколом MASQUE, а он выключен "
            "(exit_warp_masque_enabled: false): если Zero Trust не ответит, трафику некуда уйти, кроме "
            "прямого выхода. Уберите exit_warp_masque_enabled: false из group_vars/all/main.yml и повторите"
        )
    if not stdin_is_terminal():
        fail(
            "Zero Trust включается только в терминале: установщик показывает условия Cloudflare и "
            "спрашивает сервисный токен. Запустите: kalimera-deploy --resume --enable-warp-zero-trust"
        )
    already = bool(all_vars.get(ZERO_TRUST_KEY, False))
    if already:
        print("Zero Trust уже включён: введённые имя организации и токен заменят текущие.")
    else:
        ui_panel("ZERO TRUST ДЛЯ WARP", ZERO_TRUST_NOTICE, "yellow")
        if not prompt_bool(ZERO_TRUST_QUESTION, False):
            print("WireGuard остаётся на обычной регистрации WARP.")
            raise SystemExit(0)
    team, client_id, secret = prompt_zero_trust_credentials()
    vault_changed = update_production_vault(
        production, vault_password,
        {ZERO_TRUST_VAULT_KEYS[0]: client_id, ZERO_TRUST_VAULT_KEYS[1]: secret},
    )
    vars_changed = not already or all_vars.get(ZERO_TRUST_TEAM_KEY) != team
    if vars_changed:
        all_vars[ZERO_TRUST_KEY] = True
        all_vars[ZERO_TRUST_TEAM_KEY] = team
        yaml_write(all_vars_path, all_vars)
    inventory_updated(
        f"Production inventory обновлён: WireGuard на каждом EXIT переходит на Zero Trust "
        f"(организация {team}); устройства зарегистрирует текущий deploy, токен - в Vault."
    )
    return vars_changed or vault_changed


def disable_warp_zero_trust(production: Path, vault_password: Path) -> bool:
    """Вернуть WireGuard на обычную регистрацию WARP и удалить сервисный токен из Vault."""
    all_vars_path = production / "group_vars" / "all" / "main.yml"
    if not all_vars_path.is_file():
        fail("Для настройки Zero Trust нужен production inventory")
    all_vars = load_yaml(all_vars_path)
    vars_changed = bool(all_vars.get(ZERO_TRUST_KEY, False)) or ZERO_TRUST_TEAM_KEY in all_vars
    if vars_changed:
        all_vars[ZERO_TRUST_KEY] = False
        all_vars.pop(ZERO_TRUST_TEAM_KEY, None)
        yaml_write(all_vars_path, all_vars)
    vault_changed = update_production_vault(production, vault_password, remove=ZERO_TRUST_VAULT_KEYS)
    if vars_changed or vault_changed:
        inventory_updated(
            "Production inventory обновлён: WireGuard на каждом EXIT вернётся на обычную регистрацию "
            "WARP, сервисный токен удалён из Vault. Устройства остаются в организации: удалите их в "
            "Team & Resources > Devices, если они больше не нужны."
        )
    else:
        print("Zero Trust уже выключен.")
    return vars_changed or vault_changed


def enable_exit_warp(production: Path) -> bool:
    """Включить выход через WARP на работающем каскаде после согласия владельца.

    Без терминала согласие получить не от кого, поэтому команда отказывает: чужие
    условия использования не принимаются молча.
    """
    all_vars_path = production / "group_vars" / "all" / "main.yml"
    if not all_vars_path.is_file():
        fail("Для настройки выхода через WARP нужен production inventory")
    if load_yaml(all_vars_path).get(EXIT_WARP_KEY, False):
        print("Выход через WARP уже включён.")
        return False
    if not stdin_is_terminal():
        fail(
            "Выход через WARP включается только с согласия владельца: установщик "
            "показывает условия Cloudflare WARP и ждёт ответа. Запустите команду в "
            "терминале: kalimera-deploy --resume --enable-exit-warp"
        )
    if not confirm_exit_warp():
        print("Выход через WARP оставлен выключенным.")
        raise SystemExit(0)
    return set_exit_warp(production, True)


# Автонастройка сессии SOAX (roles/entry_soax_auto, docs/soax-auto.md). С API
# SOAX установщик работает тем же клиентом, что программа soax-auto на ENTRY:
# она загружается из каталога роли.
SOAX_AUTO_KEY = "entry_soax_auto_enabled"
SOAX_AUTO_VAULT_KEY = "vault_soax_api_key"
# Пароль пакета для входа в постоянную сессию: отдельно от пароля прежнего
# входа RU-прокси (vault_proxy_password), который автонастройка не трогает.
SOAX_AUTO_PASSWORD_KEY = "vault_soax_auto_password"
SOAX_AUTO_PROGRAM = (
    Path(__file__).resolve().parents[2] / "roles" / "entry_soax_auto" / "files" / "kalimera-soax-auto.py"
)
SOAX_API_BASE = "https://api.platform.soax.com/v1"
SOAX_KEY_RE = re.compile(r"^s_live_[A-Za-z0-9_-]{8,200}$")
SOAX_NETWORKS = (
    ("mobile", "мобильные операторы"),
    ("wifi", "домашние подключения"),
    ("any", "любые сети"),
)
SOAX_AUTO_NOTICE = [
    "У SOAX создаётся одна постоянная сессия с выбранными регионом, городом и",
    "оператором; sing-box подключается к ней под именем stateful-<имя> с паролем",
    "пакета. Адрес выхода не меняется, пока узел SOAX работает.",
    "Когда проход через прокси перестаёт работать, программа soax-auto на ENTRY",
    "просит новый адрес, затем по шагам расширяет правила: другой оператор, другой",
    "город, любой город региона, любой адрес в стране. Через несколько часов",
    "исправной работы она пробует вернуться к первому уровню.",
    "Нужен ключ API SOAX с правами proxy:packages:read и proxy:packages:write;",
    "proxy:analytics:read - трафик пакета, account:read - баланс аккаунта и",
    "сообщение о низком остатке (по желанию). Лучше - ключ, ограниченный одним",
    "пакетом. Ключ хранится в Vault, на ENTRY - в защищённом файле только для",
    "root. Описание: docs/soax-auto.md.",
    "Отдельный пакет для этого каскада: введите разовый ключ администратора",
    "(дополнительно api-keys:write, без ограничения по пакетам). Установщик",
    "создаст пакет с настройками нынешнего, выпустит для каскада ключ только к",
    "нему и сохранит этот ключ; ключ администратора не сохраняется. Описание:",
    "docs/soax-package.md.",
]
SOAX_REQUIRED_SCOPES = ("proxy:packages:read", "proxy:packages:write")
SOAX_OPTIONAL_SCOPE = "proxy:analytics:read"
SOAX_BALANCE_SCOPE = "account:read"
# Ключ администратора (docs/soax-package.md): создаёт пакеты и ключи и не
# ограничен пакетами. Он нужен один раз и не сохраняется.
SOAX_ADMIN_SCOPES = ("proxy:packages:read", "proxy:packages:write", "api-keys:write")
# Права выпущенного ключа каскада: обязательные и те из необязательных, что есть
# у ключа администратора (права нового ключа - подмножество прав выпускающего).
SOAX_KEY_SCOPES_MINT = SOAX_REQUIRED_SCOPES + (SOAX_OPTIONAL_SCOPE, SOAX_BALANCE_SCOPE)
# Поля запроса создания пакета (PackageCreateRequest, additionalProperties: false),
# которые копируются из прежнего пакета как есть, если у значения нужный тип.
SOAX_PACKAGE_COPY_FIELDS = {
    "tiers": list, "allowed_countries": list, "allowed_users": list, "dns_resolver": str,
    "http_allowed": bool, "https_allowed": bool, "socks5_tcp_allowed": bool,
    "socks5_udp_allowed": bool, "allowed_ips": list, "allowed_target_types": list,
}
SOAX_PACKAGE_PORT_FIELDS = ("tcp_allowed_ports", "udp_allowed_ports", "tcp_blocked_ports", "udp_blocked_ports")
SOAX_PACKAGE_TARGET_FIELDS = ("allowed_targets", "blocked_targets")
SOAX_SLUG_RE = re.compile(r"^[a-z0-9]{1,16}$")
SOAX_KEY_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
SOAX_OWN_SESSION_RE = re.compile(r"^kw[a-z0-9]{10}$")
SOAX_PACKAGE_PAGES = 20
SOAX_SESSION_NAME_RE = re.compile(r"^[a-z0-9]{1,16}$")
SOAX_SESSION_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
# Файл с именем сессии, которое роль entry_soax_auto создаёт на самом ENTRY,
# когда в inventory имени нет (entry_soax_auto_session_name_path).
SOAX_SESSION_NAME_FILE = Path("/var/lib/kalimera-soax-auto-session-name")
# Локальное переопределение ru-proxy-set на ENTRY (sing_box_runtime_override_path).
RU_PROXY_OVERRIDE_FILE = Path("/etc/awg/ru-proxy-override.json")
_SOAX_MODULE = None


def soax_program():
    """Программа soax-auto как модуль: её клиент API и цепочка уровней."""
    global _SOAX_MODULE
    if _SOAX_MODULE is None:
        spec = importlib.util.spec_from_file_location("kalimera_soax_auto", SOAX_AUTO_PROGRAM)
        if spec is None or spec.loader is None:
            fail(f"Не найдена программа soax-auto: {SOAX_AUTO_PROGRAM}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _SOAX_MODULE = module
    return _SOAX_MODULE


def soax_api_client(key: str, package_id: str = ""):
    """Клиент API SOAX. Ключ уходит только в заголовке запроса."""
    return soax_program().SoaxApi(SOAX_API_BASE, key, package_id, max_calls=200)


def soax_location_line(number: int, item: dict) -> str:
    volume = item.get("volume_level")
    tail = f" · объём {volume}" if volume not in (None, "") else ""
    return f"  {number:>3} · {item.get('name', '')} ({item.get('code', '')}){tail}"


def soax_pick_one(title: str, items: list[dict], current: str = "") -> dict | None:
    """Выбрать один пункт списка мест SOAX; Enter - любой."""
    print()
    print(styled(title, "cyan"))
    for number, item in enumerate(items, start=1):
        print(soax_location_line(number, item))
    codes = [str(item.get("code", "")) for item in items]
    default = str(codes.index(current) + 1) if current in codes else ""
    while True:
        answer = prompt("Номер; 0 или Enter - любой", default or None)
        if answer in ("", "0"):
            return None
        if answer.isdigit() and 1 <= int(answer) <= len(items):
            return items[int(answer) - 1]
        print(f"Введите номер от 1 до {len(items)} или 0.")


def soax_pick_many(title: str, items: list[dict], current: list[str]) -> list[dict]:
    """Выбрать несколько пунктов в порядке предпочтения; Enter - любой."""
    print()
    print(styled(title, "cyan"))
    for number, item in enumerate(items, start=1):
        print(soax_location_line(number, item))
    codes = [str(item.get("code", "")) for item in items]
    default = " ".join(str(codes.index(code) + 1) for code in current if code in codes)
    while True:
        answer = prompt(
            "Номера в порядке предпочтения через пробел или запятую; 0 или Enter - любой",
            default or None,
        )
        if answer in ("", "0"):
            return []
        words = [word for word in re.split(r"[\s,;]+", answer) if word]
        if words and all(word.isdigit() and 1 <= int(word) <= len(items) for word in words):
            chosen: list[dict] = []
            for word in words:
                item = items[int(word) - 1]
                if item not in chosen:
                    chosen.append(item)
            return chosen
        print(f"Введите номера от 1 до {len(items)} через пробел или 0.")


def soax_choose_package(packages: list[dict], current: str) -> dict:
    """Пакет SOAX: единственный берётся сам, из нескольких выбирает владелец."""
    if len(packages) == 1:
        package = packages[0]
        print(f"Пакет SOAX: {package.get('name') or package.get('id')} ({package.get('status', '')}).")
        return package
    print()
    print(styled("Пакеты SOAX, доступные ключу", "cyan"))
    for number, package in enumerate(packages, start=1):
        types = ", ".join(str(kind) for kind in package.get("types") or [])
        print(f"  {number:>3} · {package.get('name') or 'без названия'} · {package.get('status', '')}"
              + (f" · {types}" if types else ""))
    ids = [str(package.get("id", "")) for package in packages]
    default = str(ids.index(current) + 1) if current in ids else None
    while True:
        answer = prompt("Номер пакета", default)
        if answer.isdigit() and 1 <= int(answer) <= len(packages):
            return packages[int(answer) - 1]
        print(f"Введите номер от 1 до {len(packages)}.")


def soax_key_scopes(info: object) -> list[str] | None:
    """Права ключа из ответа GET /v1/api-keys/me; None - определить нельзя.

    По документации scopes - список строк. Принимается и строка через пробел
    или запятую, и список объектов с именем права (name, scope). Всё прочее -
    отсутствие поля, другой тип, объект без имени - значит, что права
    неизвестны: тогда установщик отказывает, а не гадает.
    """
    scopes = info.get("scopes") if isinstance(info, dict) else None
    if isinstance(scopes, str):
        return [word for word in re.split(r"[\s,]+", scopes) if word]
    if not isinstance(scopes, list):
        return None
    result: list[str] = []
    for item in scopes:
        if isinstance(item, dict):
            item = item.get("name", item.get("scope"))
        if not isinstance(item, str) or not item.strip():
            return None
        result.append(item.strip())
    return result


def soax_check_key(info: dict) -> None:
    """Права ключа: без чтения и записи пакетов автонастройка не работает."""
    scopes = soax_key_scopes(info)
    if scopes is None:
        fail(
            "API SOAX не сообщил права ключа: в ответе GET /v1/api-keys/me нет списка scopes "
            "или он в незнакомом виде. Без прав proxy:packages:read и proxy:packages:write "
            "программа не создаст сессию, а проверить их нельзя, поэтому автонастройка не "
            "включена. Проверьте права ключа в кабинете SOAX (Settings → API keys) и "
            "повторите: kalimera-deploy --resume --enable-soax-auto"
        )
    missing = [scope for scope in SOAX_REQUIRED_SCOPES if scope not in scopes]
    if missing:
        fail(
            "У ключа API SOAX нет прав " + ", ".join(missing) + ": без них программа не "
            "создаст и не изменит сессию, а sing-box остался бы без неё. Создайте ключ с "
            "правами proxy:packages:read и proxy:packages:write (кабинет SOAX, Settings → "
            "API keys) и повторите: kalimera-deploy --resume --enable-soax-auto"
        )
    if SOAX_OPTIONAL_SCOPE not in scopes:
        print(
            "У ключа нет права proxy:analytics:read: автонастройка работает, но трафик за "
            "сегодня soax-auto status не покажет."
        )
    if SOAX_BALANCE_SCOPE not in scopes:
        print(
            "У ключа нет права account:read: баланс аккаунта SOAX и сообщение о низком "
            "остатке soax-auto не покажет. Ключ с этим правом можно выпустить установщиком "
            "(docs/soax-package.md)."
        )


def soax_check_package(client, info: dict, package: dict, api_error) -> None:
    """Ключ должен доставать до выбранного пакета: список пакетов этого не обещает."""
    package_id = str(package.get("id"))
    allowed = info.get("package_ids")
    if isinstance(allowed, list) and package_id not in [str(item) for item in allowed]:
        fail(
            f"Ключ API SOAX ограничен другими пакетами, а не «{package.get('name') or package_id}». "
            "Разрешите ключу этот пакет в кабинете SOAX или выберите другой пакет"
        )
    try:
        details = client.package(package_id)
    except api_error as error:
        fail(f"Ключ API SOAX не открывает пакет «{package.get('name') or package_id}»: {error}")
    status = str(details.get("status") or package.get("status") or "")
    if status and status != "active":
        print(
            f"Пакет SOAX сейчас в состоянии {status}: сессия заработает, когда пакет станет "
            "активным. До этого sing-box остаётся на прежнем имени пользователя RU-прокси."
        )
    package["password"] = details.get("password")


def soax_entry_session_name(production: Path, entry_vars: dict) -> str:
    """Имя сессии, которое роль уже создала на самом ENTRY (inventory без имени).

    Файл только для root лежит на ENTRY; прочитать его можно, только когда
    установщик работает на самом ENTRY (обычная схема, kalimera-deploy от
    root). Иначе или если файл не читается - пустая строка.
    """
    hosts_path = production / "hosts.yml"
    try:
        hosts = yaml.safe_load(hosts_path.read_text(encoding="utf-8")) if hosts_path.is_file() else None
    except (OSError, yaml.YAMLError, UnicodeDecodeError):
        hosts = None
    if not isinstance(hosts, dict) or not controller_runs_on_entry(hosts):
        return ""
    path = Path(str(entry_vars.get("entry_soax_auto_session_name_path") or SOAX_SESSION_NAME_FILE))
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return ""
    name = lines[0].strip() if lines else ""
    return name if SOAX_SESSION_NAME_RE.fullmatch(name) else ""


def soax_session_name(client, current: str, api_error, on_entry: str = "") -> str:
    """Имя сессии: прежнее из inventory, имя с ENTRY или новое случайное, свободное в пакете.

    on_entry - имя, которое роль уже создала на самом ENTRY (inventory был
    собран вручную): оно и берётся, иначе прежняя сессия осталась бы у SOAX
    без хозяина и занимала бы место в пакете. Имя из имени узла у всех
    каскадов совпало бы (ENTRY везде entry-managed), а одну сессию делить
    нельзя: каскады мешали бы друг другу.
    """
    if SOAX_SESSION_NAME_RE.fullmatch(current):
        return current
    if SOAX_SESSION_NAME_RE.fullmatch(on_entry):
        print(f"Имя сессии SOAX взято с ENTRY: {on_entry} (его создал прежний deploy).")
        return on_entry
    for _attempt in range(5):
        name = "kw" + "".join(secrets.choice(SOAX_SESSION_ALPHABET) for _ in range(10))
        try:
            if client.find_session(name) is None:
                return name
        except api_error as error:
            fail(f"Список сессий SOAX не получен: {error}")
    fail("Не удалось подобрать свободное имя сессии SOAX; повторите команду")
    return ""


def soax_password_ok(value: str) -> bool:
    """Пароль пакета для входа SOCKS5: одна строка без пробелов, до 255 байт (RFC 1929)."""
    return bool(value) and len(value.encode("utf-8")) <= 255 and not any(
        char.isspace() or ord(char) < 32 for char in value
    )


def soax_api_password_check(value: str) -> None:
    """Пароль пакета из ответа API SOAX: годится и для входа SOCKS5, и для Vault.

    Значение пришло с сервера, а не введено, и prompt_secret его не видел.
    Пароль задаёт владелец аккаунта SOAX, поэтому последовательность шаблона
    Ansible в нём проверяется так же, как во введённом: с ней значение
    выполнилось бы на управляющем узле от root при первом чтении переменной,
    а безобидное `{#` ломало бы каждый следующий deploy.
    """
    if not soax_password_ok(value):
        fail(
            "SOAX вернул пароль пакета, который нельзя использовать для входа SOCKS5 "
            "(пробелы или длиннее 255 байт). Смените пароль пакета в кабинете SOAX и "
            "повторите: kalimera-deploy --resume --enable-soax-auto"
        )
    if template_marker_problem(value):
        fail(
            "SOAX вернул пароль пакета с последовательностью {{, {% или {#: Ansible принимает "
            "её за начало шаблона, и сохранить такой пароль в Vault нельзя. Смените пароль "
            "пакета в кабинете SOAX и повторите: kalimera-deploy --resume --enable-soax-auto"
        )


def soax_host(server: object) -> bool:
    """Узел SOAX: soax.com или его поддомен (proxy.soax.com)."""
    host = str(server or "").strip().lower().rstrip(".")
    return host == "soax.com" or host.endswith(".soax.com")


def ru_proxy_override_state(production: Path, entry_vars: dict) -> str:
    """Локальное переопределение ru-proxy-set на ENTRY: soax, other или none; "" - не узнать.

    Переопределение выше Vault: пока оно есть, прежним входом RU-прокси служит
    оно. Файл только для root лежит на ENTRY; прочитать его можно, только когда
    установщик работает на самом ENTRY. Пароль из файла не берётся.
    """
    hosts_path = production / "hosts.yml"
    try:
        hosts = yaml.safe_load(hosts_path.read_text(encoding="utf-8")) if hosts_path.is_file() else None
    except (OSError, yaml.YAMLError, UnicodeDecodeError):
        hosts = None
    if not isinstance(hosts, dict) or not controller_runs_on_entry(hosts):
        return ""
    path = Path(str(entry_vars.get("sing_box_runtime_override_path") or RU_PROXY_OVERRIDE_FILE))
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return "none"
    except (OSError, UnicodeDecodeError, ValueError):
        return ""
    server = document.get("server") if isinstance(document, dict) else None
    return "soax" if soax_host(server) else "other"


SOAX_OVERRIDE_NOTICE = (
    "На ENTRY задано локальное переопределение ru-proxy-set со шлюзом SOAX: прежним входом "
    "RU-прокси служит оно, а не Vault, и запись в Vault его не меняет. Если в нём старый пароль "
    "пакета, задайте нынешний: ru-proxy-set (sing-box при этом остаётся в сессии) - или удалите "
    "переопределение: ru-proxy-set reset."
)
SOAX_OVERRIDE_MAYBE = (
    " Если на ENTRY задано локальное переопределение ru-proxy-set, прежним входом служит оно (оно "
    "выше Vault), и запись в Vault его не меняет: исправить его - ru-proxy-set, удалить - "
    "ru-proxy-set reset."
)


def soax_legacy_password_update(
    new_password: str, vault: dict, entry_vars: dict, package_id: str, override: str = ""
) -> dict:
    """Предложить тот же пароль пакета и прежнему входу RU-прокси (vault_proxy_password).

    Прежний вход - запасной: на него sing-box возвращается при выключении
    автонастройки, а deploy ставит его вместо сессии, только если он прошёл
    проверку. С паролем, который SOAX уже сменил, запасного входа нет. Пароль
    меняется только с согласия владельца и только если ясно, что это тот же
    пакет: шлюз soax.com и имя с правилами этого пакета (package-<id>-...) или
    прежний пароль совпадал с прежним паролем для сессии. Иначе не трогается.

    override - ru_proxy_override_state: переопределение ru-proxy-set выше Vault,
    и запись в Vault его не исправит. Со шлюзом SOAX - об этом говорится всегда;
    не узнать ("") - вместе с предложением.
    """
    if new_password and override == "soax":
        print(SOAX_OVERRIDE_NOTICE)
    maybe = SOAX_OVERRIDE_MAYBE if override == "" else ""
    legacy_password = str(vault.get("vault_proxy_password") or "")
    username = str(vault.get("vault_proxy_username") or "")
    if not username or not new_password or legacy_password == new_password:
        return {}
    if not soax_host(entry_vars.get("entry_proxy_server")):
        return {}
    saved = str(vault.get(SOAX_AUTO_PASSWORD_KEY) or "")
    prefix = f"package-{package_id}".lower()
    lowered = username.lower()
    same_package = lowered == prefix or lowered.startswith(prefix + "-") or (
        bool(saved) and legacy_password == saved
    )
    if not same_package:
        print(
            "Пароль прежнего входа RU-прокси (vault_proxy_password) не совпадает с паролем "
            "пакета, но установщик не может определить, тот же ли это пакет SOAX: пароль "
            "прежнего входа не изменён. На него sing-box вернётся при --disable-soax-auto; "
            "deploy проверит его перед этим. Задать его: kalimera-deploy --resume --enable-ru-proxy"
        )
        return {}
    print(
        "Прежний вход RU-прокси - тот же пакет SOAX, а пароль у него в Vault прежний: SOAX "
        "принимает только нынешний пароль пакета. Прежний вход - запасной: на него sing-box "
        "вернётся при --disable-soax-auto." + maybe
    )
    if prompt_bool("Записать нынешний пароль пакета и для прежнего входа RU-прокси", True):
        return {"vault_proxy_password": new_password}
    print(
        "Пароль прежнего входа не изменён. Если SOAX его не примет, deploy оставит sing-box "
        "на сессии, а --disable-soax-auto откажет, пока пароль не исправлен."
    )
    return {}


def soax_session_password(from_api: object, vault: dict, proxy_server: str = "") -> str:
    """Пароль пакета для входа в постоянную сессию (vault_soax_auto_password).

    Пароль прежнего входа RU-прокси (vault_proxy_password) не меняется: по нему
    sing-box работает, пока сессия не подтверждена, и после выключения. Если
    API вернул пароль пакета, берётся он; отличие от сохранённого владелец
    подтверждает, а отказ останавливает включение: с прежним паролем SOAX не
    примет вход. Без пароля в ответе API пароль спрашивается скрытым вводом.
    Вход с ним проверит deploy, прежде чем sing-box перейдёт на сессию.
    Пароль прежнего входа RU-прокси предлагается по Enter, только если и
    прежний вход идёт к SOAX (proxy_server - узел soax.com): пароль другого
    поставщика не должен уйти шлюзу SOAX.
    """
    saved = str(vault.get(SOAX_AUTO_PASSWORD_KEY) or "")
    if isinstance(from_api, str) and from_api:
        soax_api_password_check(from_api)
        if saved and saved != from_api:
            print(
                "Пароль пакета в SOAX не совпадает с паролем для сессии, сохранённым в Vault "
                "(его, вероятно, сменили в кабинете SOAX). Сессия SOAX принимает только "
                "нынешний пароль пакета."
            )
            if not prompt_bool("Записать в Vault нынешний пароль пакета", True):
                fail(
                    "Автонастройка SOAX не включена: с прежним паролем SOAX не примет вход в "
                    "сессию. Inventory и Vault не изменены."
                )
        elif not saved:
            print(
                "Пароль пакета для входа в сессию записывается в Vault отдельно "
                f"({SOAX_AUTO_PASSWORD_KEY}); пароль RU-прокси не меняется."
            )
        return from_api
    print(
        "API SOAX не вернул пароль пакета. Он есть в кабинете SOAX: пакет → Access; "
        "тот же пароль подходит и для входа с правилами в имени пользователя."
    )
    legacy = str(vault.get("vault_proxy_password") or "") if soax_host(proxy_server) else ""
    default = saved or legacy
    hint = (
        "; Enter - сохранённый пароль для сессии" if saved
        else "; Enter - пароль RU-прокси из Vault" if legacy else ""
    )
    value = prompt_secret(f"Пароль пакета SOAX для входа в сессию (ввод скрыт{hint}): ").strip() or default
    if not soax_password_ok(value):
        fail(
            "Пароль пакета SOAX - одна строка без пробелов, не длиннее 255 байт. Автонастройка "
            "SOAX не включена; повторите: kalimera-deploy --resume --enable-soax-auto"
        )
    print(
        "Вход с этим паролем проверит deploy: sing-box перейдёт на сессию, только если SOAX "
        "его примет."
    )
    return value


def soax_chain_preview(entry_values: dict) -> list[str]:
    """Уровни правил, как их построит soax-auto: строки для экрана установщика."""
    program = soax_program()
    cfg = program.Config({
        "package_id": entry_values["entry_soax_auto_package_id"],
        "key_path": "/nonexistent",
        "session_name": "preview",
        "country": entry_values.get("entry_soax_auto_country", "ru"),
        "network": entry_values["entry_soax_auto_network"],
        "region": entry_values["entry_soax_auto_region"],
        "cities": entry_values["entry_soax_auto_cities"],
        "isps": entry_values["entry_soax_auto_isps"],
        "labels": entry_values["entry_soax_auto_labels"],
        "state_dir": "/nonexistent",
        "data_dir": "/nonexistent",
    })
    return [
        f"{number} · {program.describe_level(cfg, level)}"
        for number, level in enumerate(program.build_chain(cfg), start=1)
    ]


def soax_choose_places(entry_vars: dict, fetch, api_error) -> tuple[dict, str]:
    """Тип сети, регион, города и операторы: вопросы по спискам мест SOAX.

    fetch(kind, country, network, region, city) - список мест пакета (метод
    locations клиента или его замена). Возвращает значения inventory без пакета
    и имени сессии и код страны.
    """
    current_network = str(entry_vars.get("entry_soax_auto_network") or "mobile")
    ui_panel(
        "ТИП СЕТИ УЗЛОВ",
        [f"{number} · {words}" for number, (_name, words) in enumerate(SOAX_NETWORKS, start=1)],
        "cyan",
    )
    names = [name for name, _words in SOAX_NETWORKS]
    while True:
        answer = prompt("Выберите вариант", str(names.index(current_network) + 1) if current_network in names else "1")
        if answer in {"1", "2", "3"}:
            network = names[int(answer) - 1]
            break
        print("Выберите 1, 2 или 3.")

    country = str(entry_vars.get("entry_soax_auto_country") or "ru")
    labels: dict[str, str] = {}

    def remember(items: list[dict]) -> list[str]:
        codes = []
        for item in items:
            code = str(item.get("code", ""))
            name = str(item.get("name", ""))
            if not soax_program().CODE_RE.fullmatch(code):
                fail(f"SOAX вернул код места, который нельзя сохранить: {code!r}")
            if name and not template_marker_problem(name):
                labels[code] = name
            codes.append(code)
        return codes

    def places(kind: str, title: str, region: str = "", city: str = "") -> list[dict]:
        try:
            return fetch(kind, country, network, region, city)
        except api_error as error:
            fail(f"Список «{title}» не получен: {error}")
        return []

    regions = places("regions", "регионы")
    if not regions:
        fail(f"SOAX не вернул ни одного региона страны {country.upper()} для этого пакета и типа сети")
    region_item = soax_pick_one(
        f"Регионы ({country.upper()}): выберите один", regions, str(entry_vars.get("entry_soax_auto_region") or "")
    )
    region = remember([region_item])[0] if region_item else ""
    # Прежний выбор: город - код или {code, isps}.
    previous_cities: list[str] = []
    previous_isps: dict[str, list[str]] = {}
    for item in entry_vars.get("entry_soax_auto_cities") or []:
        code = str(item.get("code", "")) if isinstance(item, dict) else str(item)
        previous_cities.append(code)
        own = item.get("isps") if isinstance(item, dict) else None
        previous_isps[code] = [str(isp) for isp in own] if isinstance(own, list) else [
            str(isp) for isp in entry_vars.get("entry_soax_auto_isps") or []
        ]
    city_codes: list[str] = []
    if region:
        city_items = places("cities", "города", region)
        if city_items:
            city_codes = remember(soax_pick_many(
                "Города региона: можно несколько, первый - самый желанный",
                city_items,
                previous_cities,
            ))
    # Операторы выбираются для каждого города из списка SOAX именно этого
    # города: оператор, которого в городе нет, SOAX не примет в правилах.
    cities: list[dict] = []
    for city in city_codes:
        isp_items = places("isps", f"операторы города {labels.get(city, city)}", region, city)
        chosen: list[str] = []
        if isp_items:
            chosen = remember(soax_pick_many(
                f"Операторы города {labels.get(city, city)}: можно несколько, первый - самый желанный",
                isp_items,
                previous_isps.get(city, []),
            ))
        cities.append({"code": city, "isps": chosen})
    isps: list[str] = []
    if not cities:
        isp_items = places("isps", "операторы", region)
        if isp_items:
            isps = remember(soax_pick_many(
                "Операторы" + (" региона" if region else "") + ": можно несколько, первый - самый желанный",
                isp_items,
                [str(code) for code in entry_vars.get("entry_soax_auto_isps") or []],
            ))
    return {
        "entry_soax_auto_network": network,
        "entry_soax_auto_region": region,
        "entry_soax_auto_cities": cities,
        "entry_soax_auto_isps": isps,
        "entry_soax_auto_labels": labels,
    }, country


def soax_preview_and_expected_ip(entry_vars: dict, updates: dict, country: str) -> None:
    """Порядок уровней на экран; проверка одного внешнего адреса снимается."""
    ui_panel("ПОРЯДОК УРОВНЕЙ", soax_chain_preview({**updates, "entry_soax_auto_country": country}), "cyan")
    if entry_vars.get("entry_ru_proxy_expected_ip"):
        # Адрес сессии меняется при каждом отступлении: проверка одного адреса
        # заставила бы сторожа считать исправный прокси отказавшим.
        updates["entry_ru_proxy_expected_ip"] = ""
        print(
            "Проверка ожидаемого внешнего адреса RU-прокси снята: у сессии SOAX адрес "
            "меняется при каждой смене узла."
        )


SOAX_ENABLED_NOTE = (
    "Production inventory обновлён: автонастройка SOAX включена. Сессию у SOAX создаст "
    "и программу soax-auto на ENTRY поставит текущий deploy."
)


def soax_balance_notify_question(all_vars: dict, scopes: list[str] | None, entry_vars: dict) -> bool | None:
    """Сообщать ли о низком балансе SOAX с этого каскада; None - вопрос не задаётся.

    Спрашивается, только если Telegram-уведомления включены и у сохраняемого
    ключа есть право account:read: без него баланс не узнать.
    """
    if not all_vars.get("awg_telegram_monitor_enabled") or SOAX_BALANCE_SCOPE not in (scopes or []):
        return None
    if not str(all_vars.get("awg_telegram_label") or "").strip():
        print(
            "Метка каскада в Telegram (awg_telegram_label) не задана: сообщения двух каскадов "
            "не различить. Задать: docs/operations.md."
        )
    current = entry_vars.get("entry_soax_auto_balance_notify")
    return prompt_bool(
        "Сообщать в Telegram о низком балансе SOAX с этого каскада (баланс общий для всех "
        "пакетов аккаунта; если сообщает другой каскад, здесь можно выключить)",
        current if isinstance(current, bool) else True,
    )


def soax_controller_on_entry(production: Path) -> bool:
    """Установщик запущен на самом ENTRY (по hosts.yml production inventory)."""
    hosts_path = production / "hosts.yml"
    try:
        hosts = yaml.safe_load(hosts_path.read_text(encoding="utf-8")) if hosts_path.is_file() else None
    except (OSError, yaml.YAMLError, UnicodeDecodeError):
        hosts = None
    return isinstance(hosts, dict) and controller_runs_on_entry(hosts)


def soax_admin_capable(info: object) -> bool:
    """Ключ администратора: создаёт пакеты и ключи и не ограничен пакетами.

    Права не узнать (soax_key_scopes вернул None) или поле package_ids
    отсутствует - не ключ администратора: тогда идёт обычное включение.
    """
    scopes = soax_key_scopes(info)
    return (
        scopes is not None
        and all(scope in scopes for scope in SOAX_ADMIN_SCOPES)
        and isinstance(info, dict)
        and "package_ids" in info
        and info["package_ids"] is None
    )


def soax_admin_choice(typed: bool) -> str:
    """Что сделать с ключом администратора: 1 - новый пакет, 2 - ключ к пакету, 3 - сохранить."""
    ui_panel(
        "КЛЮЧ АДМИНИСТРАТОРА",
        [
            "Этот ключ может создавать пакеты и ключи и не ограничен пакетами. Хранить такой",
            "ключ на ENTRY не нужно: установщик выпустит для каскада ключ только к одному пакету.",
            "1 · создать отдельный пакет SOAX для этого каскада (рекомендуется)",
            "2 · взять существующий пакет и выпустить для каскада ключ только к нему",
            "3 · сохранить этот ключ как есть (не рекомендуется)",
        ],
        "cyan",
    )
    while True:
        answer = prompt("Выберите вариант", "1" if typed else "3")
        if answer in {"1", "2", "3"}:
            return answer
        print("Выберите 1, 2 или 3.")


def soax_admin_packages(client) -> list[dict]:
    """Все пакеты аккаунта по ключу администратора, постранично; удалённые не берутся."""
    result: list[dict] = []
    cursor = ""
    for _page in range(SOAX_PACKAGE_PAGES):
        answer = client.request("GET", "/proxy/packages", {"limit": 100, "cursor": cursor})
        if not isinstance(answer, dict):
            break
        items = answer.get("data")
        for item in items if isinstance(items, list) else []:
            if isinstance(item, dict) and item.get("id") and str(item.get("status") or "") != "deleted":
                result.append(item)
        meta = answer.get("pagination_metadata") if isinstance(answer.get("pagination_metadata"), dict) else answer
        cursor = str(meta.get("next_cursor") or "") if meta.get("has_more") else ""
        if not cursor:
            break
    return result


def soax_cascade_slug(label: object) -> str:
    """Метка каскада для названия пакета: строчные латинские буквы и цифры, до 16."""
    return re.sub(r"[^a-z0-9]", "", str(label or "").lower())[:16]


def soax_label_looks_like_host(label: object) -> bool:
    """Метка похожа на домен или адрес (точка или двоеточие): в SOAX она не уходит."""
    text = str(label or "").strip()
    return "." in text or ":" in text


def soax_label_slug(label: object) -> str:
    """Метка из awg_telegram_label, которая берётся без вопроса; "" - спросить.

    Без вопроса - только метка, которая уже сама годится в название пакета:
    латинские буквы (регистр не важен) и цифры, до 16 знаков. Всё прочее -
    домен, адрес, дефисы, точки, кириллица, слишком длинная - установщик
    спрашивает: иначе в название пакета у SOAX молча ушло бы то, чего владелец
    не видел (например, домен каскада без точек).
    """
    text = str(label or "").strip().lower()
    return text if SOAX_SLUG_RE.fullmatch(text) else ""


def soax_slug_default(label: object) -> str:
    """Подсказка вопроса о метке: только очищенная метка каскада; "" - подсказки нет.

    Домен или адрес не подсказывается (в SOAX он не уходит), а общей подсказки
    вроде «cascade» нет: у двух каскадов на одном аккаунте SOAX с метками-доменами
    она совпала бы, и Enter на каждом вопросе отдал бы второму каскаду пакет и
    сессию первого.
    """
    if soax_label_looks_like_host(label):
        return ""
    return soax_cascade_slug(label)


SOAX_OWN_PACKAGE_RE = re.compile(r"^kalimera-([a-z0-9]{1,16})-(kw[a-z0-9]{10})$")


def soax_inventory_slug(package_name: object) -> str:
    """Метка из названия пакета каскада (kalimera-<метка>-kw...); "" - не такое название."""
    match = SOAX_OWN_PACKAGE_RE.fullmatch(str(package_name or ""))
    return match.group(1) if match else ""


def soax_own_session_suffix(package_name: object) -> str:
    """Имя сессии из названия пакета каскада (kalimera-<метка>-kw...); "" - не такое название."""
    match = SOAX_OWN_PACKAGE_RE.fullmatch(str(package_name or ""))
    return match.group(2) if match else ""


def soax_choose_slug(label: object, inventory_name: object = "") -> tuple[str, str]:
    """Метка для названия пакета и ключа: (метка, откуда она).

    inventory_name - название пакета каскада из inventory: метка прошлого запуска
    называется подсказкой в тексте, но по Enter не берётся.
    """
    slug = soax_label_slug(label)
    if slug:
        return slug, "из awg_telegram_label"
    default = soax_slug_default(label)
    if soax_label_looks_like_host(label):
        print(
            "Метка каскада (awg_telegram_label) похожа на домен или адрес сервера: в название "
            "пакета SOAX она не берётся. Введите метку сами - ответа по умолчанию нет."
        )
    elif default:
        print(
            "В метке каскада (awg_telegram_label) есть знаки, кроме латинских букв и цифр, "
            "или она длиннее 16 знаков: подтвердите метку для названия пакета SOAX."
        )
    else:
        print(
            "Метки каскада (awg_telegram_label) нет или в ней нет латинских букв и цифр: "
            "введите метку для названия пакета SOAX - ответа по умолчанию нет."
        )
    previous = soax_inventory_slug(inventory_name)
    if previous and not default:
        print(f"Прошлый запуск этого каскада взял метку «{previous}» (пакет «{inventory_name}»).")
    return soax_ask_slug(default or None), "введена вручную"


# Общее слово, которое владельцы разных каскадов ввели бы одинаково (раньше оно
# было подсказкой): с ним второй каскад на том же аккаунте принял бы пакет
# первого за свой.
SOAX_GENERIC_SLUGS = frozenset({"cascade"})


def soax_ask_slug(default: str | None = None) -> str:
    """Метка, введённая владельцем; без default Enter спрашивает снова."""
    print(
        "Метка нужна для названия пакета: у каждого каскада своя, иначе установщик "
        "второго каскада примет пакет первого за свой."
    )
    while True:
        answer = prompt(
            "Метка каскада для названия пакета SOAX (латиница и цифры, до 16; без имён серверов и доменов)",
            default,
        ).lower()
        if not answer:
            print("Введите метку: подсказки нет, чтобы два каскада на одном аккаунте SOAX не получили одну и ту же.")
        elif answer in SOAX_GENERIC_SLUGS:
            print(
                f"«{answer}» - общее слово: владелец другого каскада на этом же аккаунте SOAX мог "
                "ввести его же, и каскады приняли бы пакеты друг друга за свои. Выберите метку, "
                "свою для этого каскада (например, cas1 и cas2)."
            )
        elif SOAX_SLUG_RE.fullmatch(answer):
            return answer
        else:
            print("Только строчные латинские буквы и цифры, от 1 до 16 знаков.")


def soax_new_session_name() -> str:
    return "kw" + "".join(secrets.choice(SOAX_SESSION_ALPHABET) for _ in range(10))


def soax_package_copy_body(detail: dict, name: str, traffic_limit: int | None) -> dict:
    """Тело POST /v1/proxy/packages с настройками прежнего пакета.

    Берутся только поля запроса создания (лишнее поле SOAX отклоняет с 422) и
    только значения нужного типа. Поля только для чтения (id, status, password,
    traffic_*, *_available_ports, special_allowed_targets, max_connections) и
    ограничение трафика прежнего пакета не копируются.
    """
    body: dict[str, object] = {"name": name}
    types: list[str] = []
    for kind in detail.get("types") if isinstance(detail.get("types"), list) else []:
        for item in ("wifi", "mobile") if kind == "mix" else (kind,):
            if item in ("wifi", "mobile") and item not in types:
                types.append(item)
    if types:
        body["types"] = types
    for field, kind in SOAX_PACKAGE_COPY_FIELDS.items():
        value = detail.get(field)
        if isinstance(value, kind) and (kind is bool or not isinstance(value, bool)):
            body[field] = value
    if body.get("dns_resolver") not in (None, "node", "server"):
        del body["dns_resolver"]
    target_types = body.get("allowed_target_types")
    if isinstance(target_types, list) and sorted(set(map(str, target_types))) == ["hostname", "ipv4", "ipv6"]:
        del body["allowed_target_types"]
    auth = detail.get("auth_method")
    if auth == "ip":
        print(
            "У прежнего пакета вход по адресу (auth_method ip), а sing-box входит в сессию "
            "с паролем: новый пакет создаётся со входом по паролю."
        )
        body["auth_method"] = "pwd"
    elif auth == "pwd":
        body["auth_method"] = "pwd"
    for mode_field, lists in (("ports_mode", SOAX_PACKAGE_PORT_FIELDS), ("targets_mode", SOAX_PACKAGE_TARGET_FIELDS)):
        mode = detail.get(mode_field)
        if mode not in ("inherit", "blocklist", "allowlist"):
            continue
        body[mode_field] = mode
        if mode != "inherit":
            for field in lists:
                if isinstance(detail.get(field), list):
                    body[field] = detail[field]
    if traffic_limit:
        body["traffic_limit"] = int(traffic_limit)
    return body


def soax_package_summary(body: dict, slug: str = "", slug_source: str = "") -> list[str]:
    """Строки панели НОВЫЙ ПАКЕТ: что получит пакет каскада.

    slug - метка каскада: она уходит в SOAX в названии пакета и ключа, поэтому
    панель называет её отдельно и говорит, откуда она взята.
    """
    protocols = [
        title for title, field in (
            ("SOCKS5 TCP", "socks5_tcp_allowed"), ("SOCKS5 UDP", "socks5_udp_allowed"),
            ("HTTP", "http_allowed"), ("HTTPS", "https_allowed"),
        ) if body.get(field, True)
    ]
    limit = body.get("traffic_limit")
    lines = [f"Название: {body['name']}"]
    if slug:
        source = f" ({slug_source})" if slug_source else ""
        lines.append(f"Метка каскада: {slug}{source} - её видит SOAX в названии пакета и ключа")
    lines += [
        "Типы сети: " + (", ".join(body.get("types") or []) or "wifi, mobile (по умолчанию)"),
        "Уровни: " + (", ".join(str(tier) for tier in body["tiers"]) if "tiers" in body else "1, 2, 3 (по умолчанию)"),
        "Страны: " + (", ".join(str(code).upper() for code in body["allowed_countries"])
                      if body.get("allowed_countries") else "любые"),
        "Протоколы: " + (", ".join(protocols) or "нет"),
        "DNS: " + {"server": "на сервере SOAX (server)"}.get(str(body.get("dns_resolver")), "на узле (node)"),
        f"Порты: {body.get('ports_mode', 'inherit')}; адреса назначения: {body.get('targets_mode', 'inherit')}",
        "Ограничение трафика: " + (f"{limit / 1024**3:g} ГБ" if limit else "нет"),
        "Плата за сам пакет в документации SOAX не указана: кредиты общие для всех пакетов "
        "аккаунта (docs/soax-package.md).",
    ]
    if not body.get("socks5_tcp_allowed", True):
        lines.append("В прежнем пакете запрещён SOCKS5 TCP: sing-box через такой пакет не подключится.")
    return lines


def soax_traffic_limit_question() -> int | None:
    """Ограничение трафика нового пакета в байтах (ГБ - гибибайты, как в примере SOAX)."""
    print("При исчерпании SOAX отвечает TRAFFIC_LIMIT_EXCEEDED, и RU-прокси уходит напрямую с ENTRY.")
    while True:
        answer = prompt("Ограничение трафика нового пакета, ГБ (Enter - без ограничения)").replace(",", ".")
        if not answer:
            return None
        try:
            value = float(answer)
        except ValueError:
            value = 0.0
        if 0 < value < 10**9:
            return max(1, int(value * 1024**3))
        print("Введите число больше нуля или нажмите Enter.")


def soax_leftover_packages(packages: list[dict], slug: str, source_id: str) -> list[dict]:
    """Пакеты kalimera-<метка>-..., кроме образца: их, вероятно, создали прошлые запуски.

    Название пакета задаёт владелец аккаунта SOAX, и взятое название пишется в
    inventory (entry_soax_auto_package_name). Установщик называет свои пакеты
    только буквами, цифрами и дефисом, поэтому название с последовательностью
    шаблона Ansible своим быть не может и в список не попадает: записанное в
    inventory, оно выполнилось бы на управляющем узле от root.
    """
    prefix = f"kalimera-{slug}-"
    return [
        package for package in packages
        if str(package.get("name") or "").startswith(prefix) and str(package.get("id")) != source_id
        and not template_marker_problem(str(package.get("name") or ""))
    ]


def soax_pending_path() -> Path:
    """Названия пакетов, отправленных этим установщиком на создание (docs/soax-package.md).

    Файл 0600 в каталоге состояния установщика, рядом с конфигурациями клиентов.
    Название записывается до запроса создания: ответ SOAX может не дойти (сеть,
    обрыв SSH), а inventory пишется только после выпуска ключа. По этой записи
    повторный запуск узнаёт свой пакет и отличает его от пакета другого каскада
    с той же меткой. В общем запуске нескольких функций файл тоже пишется сразу:
    пакет у SOAX остаётся и тогда, когда копия inventory удаляется.
    """
    return Path.home() / ".local" / "share" / "awg-iac" / "production" / "soax-pending-packages.json"


SOAX_PENDING_LIMIT = 8


def soax_pending_packages() -> list[str]:
    try:
        document = json.loads(soax_pending_path().read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return []
    names = document.get("names") if isinstance(document, dict) else None
    return [name for name in names if isinstance(name, str) and name] if isinstance(names, list) else []


def soax_write_pending(names: list[str]) -> None:
    path = soax_pending_path()
    if not names:
        path.unlink(missing_ok=True)
        return
    data = json.dumps({"names": names[-SOAX_PENDING_LIMIT:]}, ensure_ascii=False).encode("utf-8")
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    try:
        secure_write(temporary, data)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def soax_remember_pending(name: str) -> None:
    """Записать название до запроса создания; ошибка записи не останавливает."""
    try:
        soax_write_pending([item for item in soax_pending_packages() if item != name] + [name])
    except OSError as error:
        print(
            f"Название нового пакета не записано в {soax_pending_path()} ({error.strerror or error}): "
            "если ответ SOAX на создание не дойдёт, повторный запуск спросит о пакете без ответа "
            "по умолчанию."
        )


def soax_forget_pending(name: str) -> None:
    """Пакет записан в inventory или не создан: запись о нём больше не нужна."""
    with contextlib.suppress(OSError):
        names = soax_pending_packages()
        if name in names:
            soax_write_pending([item for item in names if item != name])


def soax_find_own_package(
    packages: list[dict], slug: str, inventory_name: str, source_id: str, pending: list[str] | tuple[str, ...] = (),
) -> tuple[dict | None, str]:
    """Пакет этого каскада, уже созданный раньше: (пакет, вид) или (None, "").

    inventory - название из inventory (пакет прошлого удачного запуска);
    pending - название, которое этот установщик отправил на создание, а ответ
    не дошёл или ключ не выпущен (soax_pending_path). Оба - точно свои.
    leftover - единственный пакет kalimera-<метка>-..., кроме образца, которого
    не называют ни inventory, ни запись: его мог создать и другой каскад на этом
    же аккаунте с той же меткой. Несколько таких - (None, "several"): какой из
    них свой, решает владелец (soax_pick_leftover).
    """
    if inventory_name:
        for package in packages:
            if str(package.get("name") or "") == inventory_name:
                return package, "inventory"
    for name in reversed(list(pending)):
        for package in packages:
            if str(package.get("name") or "") == name and str(package.get("id")) != source_id:
                return package, "pending"
    matches = soax_leftover_packages(packages, slug, source_id)
    if len(matches) > 1:
        return None, "several"
    return (matches[0], "leftover") if matches else (None, "")


# Состояния ключа в ответе GET /v1/api-keys/, при которых он уже не работает
# (в описании API поле status - строка без перечня значений).
SOAX_KEY_DEAD_STATUSES = frozenset({"revoked", "deleted", "inactive", "disabled", "expired"})


def soax_admin_keys(admin, api_error) -> tuple[list[dict] | None, str]:
    """Ключи аккаунта (GET /v1/api-keys/: id, name, package_ids, status, без секретов).

    (None, причина) - список не получен: право на него в описании API не
    названо, и ключ администратора может его не иметь. Это не останавливает.
    """
    try:
        answer = admin.request("GET", "/api-keys/")
    except api_error as error:
        return None, str(error)
    if isinstance(answer, dict):
        answer = answer.get("data", answer.get("items"))
    if not isinstance(answer, list):
        return None, "ответ в незнакомом виде"
    return [item for item in answer if isinstance(item, dict)], ""


def soax_package_key_users(keys: list[dict] | None, package_id: str, own_key_id: str) -> list[dict]:
    """Действующие ключи, ограниченные этим пакетом, кроме ключа этого каскада."""
    users = []
    for item in keys or []:
        allowed = item.get("package_ids")
        if not isinstance(allowed, list) or package_id not in [str(value) for value in allowed]:
            continue
        if str(item.get("status") or "").lower() in SOAX_KEY_DEAD_STATUSES:
            continue
        if own_key_id and str(item.get("id") or "").lower() == own_key_id.lower():
            continue
        users.append(item)
    return users


def soax_key_users_text(users: list[dict]) -> str:
    return ", ".join(f"«{item.get('name') or 'без названия'}» (id {item.get('id')})" for item in users)


def soax_leftover_line(package: dict) -> str:
    created = package.get("created_at")
    when = f" · создан {created[:10]}" if isinstance(created, str) and created[:10] else ""
    status = f" · {package.get('status')}" if package.get("status") else ""
    return f"{package.get('name')} · id {package.get('id')}{when}{status}"


SOAX_FOREIGN_WARNING = [
    "Ни inventory, ни запись прошлых запусков этого установщика его не называют: возможно,",
    "его создал другой каскад на этом же аккаунте SOAX с той же меткой. Взяв чужой пакет,",
    "этот каскад войдёт в ту же сессию, и каскады будут менять её друг другу.",
]


def soax_confirm_leftover(package: dict, users: list[dict] | None, keys_why: str) -> bool:
    """Один пакет kalimera-<метка>-..., которого не называют ни inventory, ни запись.

    По умолчанию - не брать: Enter ведёт к созданию нового пакета (после
    обычного подтверждения). Взять его можно только явным ответом y.
    """
    lines = [soax_leftover_line(package), *SOAX_FOREIGN_WARNING]
    if users:
        lines.append("Пакетом уже пользуется другой ключ: " + soax_key_users_text(users) + ".")
    elif users is None:
        lines.append(f"Список ключей SOAX не получен ({keys_why}): пользуется ли пакетом другой ключ, не проверено.")
    lines.append("Enter - не брать: будет создан новый пакет (после подтверждения).")
    ui_panel("НАЙДЕН ПАКЕТ С ТАКОЙ ЖЕ МЕТКОЙ", lines, "yellow")
    return prompt_bool(f"Взять пакет «{package.get('name')}», хотя он может быть пакетом другого каскада", False)


def soax_pick_leftover(matches: list[dict], key_users: dict[str, list[dict]] | None = None,
                       keys_why: str = "") -> dict | None:
    """Несколько пакетов kalimera-<метка>-...: какой взять или None - создать новый.

    Ответа по умолчанию нет: Enter спрашивает снова, а без терминала (EOF)
    установщик останавливается до любых изменений - ни лишний пакет, ни выбор
    наугад не получаются молча. key_users - действующие ключи других каскадов
    по пакетам; None - список ключей не получен (keys_why).
    """
    lines = [
        "Ни inventory, ни запись прошлых запусков этого установщика их не называют: возможно,",
        "их создал другой каскад на этом же аккаунте SOAX с той же меткой. Берите пакет, только",
        "если уверены, что он этого каскада; лишние можно удалить: кабинет SOAX → Packages.",
    ]
    if key_users is None:
        lines.append(f"Список ключей SOAX не получен ({keys_why}): пользуются ли пакетами другие ключи, не проверено.")
    for number, package in enumerate(matches, start=1):
        users = (key_users or {}).get(str(package.get("id")))
        busy = f" · им пользуется ключ {soax_key_users_text(users)}" if users else ""
        lines.append(f"{number} · {soax_leftover_line(package)}{busy}")
    lines.append("0 · создать новый пакет")
    ui_panel("ПАКЕТЫ С МЕТКОЙ ЭТОГО КАСКАДА", lines, "yellow")
    while True:
        answer = prompt("Номер пакета, который взять, или 0 - создать новый")
        if answer == "0":
            return None
        if answer.isdigit() and 1 <= int(answer) <= len(matches):
            return matches[int(answer) - 1]
        print(f"Введите номер от 1 до {len(matches)} или 0.")


def soax_create_package(client, body: dict, api_error) -> dict:
    """Создать пакет; ответ без идентификатора или без ответа - отказ с подсказкой повтора."""
    name = body["name"]
    rerun = (
        "Повторите kalimera-deploy --resume --enable-soax-auto с тем же ключом администратора: "
        f"установщик найдёт пакет по названию «{name}» и не создаст второй."
    )
    soax_remember_pending(name)
    try:
        answer = client.request("POST", "/proxy/packages", body=body)
    except api_error as error:
        if error.status <= 0 or error.status >= 500:
            fail(f"Нет ответа API SOAX на создание пакета ({error}): пакет мог создаться. {rerun}")
        soax_forget_pending(name)
        fail(f"Пакет не создан: {error}. Inventory и Vault не изменены.")
    package_id = str(answer.get("id") or "") if isinstance(answer, dict) else ""
    if not soax_program().PACKAGE_RE.fullmatch(package_id):
        fail(f"API SOAX не вернул идентификатор нового пакета: пакет мог создаться. {rerun}")
    print(f"Пакет создан: «{name}».")
    return answer


def soax_package_password(client, package_id: str, created: dict | None, api_error) -> tuple[str, str]:
    """Пароль пакета: (пароль, причина отказа).

    Из ответа на создание, иначе из GET пакета, иначе - только для пакета,
    созданного в этом запуске, - новый пароль (rotate-password): этим пакетом
    ещё никто не пользуется.
    """
    value = created.get("password") if isinstance(created, dict) else None
    if isinstance(value, str) and value:
        return value, ""
    why = "API SOAX не вернул пароль пакета"
    try:
        value = client.package(package_id).get("password")
    except api_error as error:
        value, why = None, f"пакет не открылся: {error}"
    if isinstance(value, str) and value:
        return value, ""
    if created is None:
        return "", why
    try:
        answer = client.request("POST", f"/proxy/packages/{package_id}/rotate-password")
    except api_error as error:
        return "", f"новый пароль не выдан: {error}"
    value = answer.get("password") if isinstance(answer, dict) else None
    return (value, "") if isinstance(value, str) and value else ("", "в ответе на смену пароля его нет")


def soax_mint_key(client, name: str, scopes: list[str], package_id: str, api_error) -> tuple[str, str]:
    """Выпустить ключ каскада только к одному пакету: (секрет, идентификатор)."""
    answer = client.request(
        "POST", "/api-keys/", body={"name": name, "scopes": list(scopes), "package_ids": [package_id]}
    )
    secret = answer.get("secret") if isinstance(answer, dict) else None
    key_id = str(answer.get("id") or "") if isinstance(answer, dict) else ""
    if not isinstance(secret, str) or not SOAX_KEY_RE.fullmatch(secret) or not key_id:
        if key_id:
            soax_revoke_key(client, key_id, api_error)
        raise api_error(200, "в ответе нет ключа или его идентификатора")
    return secret, key_id


def soax_scope_too_strong(scope: str) -> bool:
    """Право, которого у ключа каскада не должно быть: выпуск ключей или запись в аккаунт."""
    return scope.startswith("api-keys:") or (scope.startswith("account:") and scope != SOAX_BALANCE_SCOPE)


def soax_verify_minted(secret: str, package_id: str, api_error, mint_scopes: list[str] | tuple[str, ...]) -> str:
    """Проверить выпущенный ключ его же запросами; "" - в порядке, иначе причина.

    Права должны быть подмножеством запрошенных (mint_scopes) и без права
    выпускать ключи или менять аккаунт: ключ с лишними правами, даже если SOAX
    выдал их сам, на ENTRY не попадает. Если права в ответе не названы вовсе,
    отказ - как и раньше, из-за отсутствия обязательных.
    """
    try:
        info = soax_api_client(secret).key_info()
    except api_error as error:
        return f"ключ не принят: {error}"
    allowed = info.get("package_ids")
    if not isinstance(allowed, list) or [str(item) for item in allowed] != [package_id]:
        return "ключ не ограничен одним пакетом каскада"
    reported = soax_key_scopes(info)
    scopes = reported or []
    missing = [scope for scope in SOAX_REQUIRED_SCOPES if scope not in scopes]
    if missing:
        return "у ключа нет прав " + ", ".join(missing)
    extra = sorted({scope for scope in scopes if scope not in mint_scopes or soax_scope_too_strong(scope)})
    if extra:
        return "у ключа лишние права " + ", ".join(extra) + " - ключ каскада получает только запрошенные"
    try:
        soax_api_client(secret, package_id).package(package_id)
    except api_error as error:
        return f"ключ не открывает пакет: {error}"
    return ""


def soax_revoke_key(client, key_id: str, api_error) -> bool:
    """Отозвать выпущенный ключ, если что-то пошло не так; ошибка не останавливает."""
    try:
        client.request("DELETE", f"/api-keys/{urllib.parse.quote(key_id, safe='')}")
    except api_error:
        return False
    return True


SOAX_REVOKE_TIMEOUT = 5.0


def soax_revoke_after_interrupt(client, key_id: str, api_error) -> bool:
    """Отзыв ключа после Ctrl+C или обрыва SSH: одна попытка с коротким ожиданием.

    Ожидание ограничено SOAX_REVOKE_TIMEOUT, любая ошибка прекращает попытку:
    установщик должен завершиться, а не ждать API. Повторный Ctrl+C на это
    время не действует (soax_admin_interrupted).
    """
    if not key_id or client is None:
        return False
    with contextlib.suppress(AttributeError, TypeError):
        client.timeout = min(float(client.timeout), SOAX_REVOKE_TIMEOUT)
    try:
        return soax_revoke_key(client, key_id, api_error)
    except (Exception, KeyboardInterrupt):  # noqa: BLE001 - отзыв по возможности
        return False


def soax_interrupt_signals() -> dict[int, object]:
    """Обрыв SSH (SIGHUP) и остановка (SIGTERM) - тем же путём, что Ctrl+C.

    Возвращает прежние обработчики для soax_restore_signals. Не в главном потоке
    обработчик не ставится (ValueError) - тогда остаётся только Ctrl+C.
    """
    handlers: dict[int, object] = {}
    for name in ("SIGHUP", "SIGTERM"):
        number = getattr(signal, name, None)
        if number is None:
            continue
        with contextlib.suppress(OSError, ValueError):
            handlers[number] = signal.signal(number, _raise_keyboard_interrupt)
    return handlers


def soax_restore_signals(handlers: dict[int, object]) -> None:
    for number, handler in handlers.items():
        with contextlib.suppress(OSError, ValueError, TypeError):
            signal.signal(number, signal.SIG_DFL if handler is None else handler)


@contextlib.contextmanager
def soax_signals_ignored():
    """Ctrl+C, SIGHUP и SIGTERM не прерывают короткую запись файла после прерывания."""
    saved: dict[int, object] = {}
    for name in ("SIGINT", "SIGHUP", "SIGTERM"):
        number = getattr(signal, name, None)
        if number is None:
            continue
        with contextlib.suppress(OSError, ValueError):
            saved[number] = signal.signal(number, signal.SIG_IGN)
    try:
        yield
    finally:
        soax_restore_signals(saved)


def soax_inventory_recovery(prefix: str, package_name: str, legacy_from: str = "") -> str:
    """Vault уже с ключом нового пакета, а inventory прежний: как закончить переход.

    Обычный путь с сохранённым ключом (Enter) сам берёт пакет, к которому
    ограничен ключ, и идентификатор ключа, а у пакета этого каскада - и его
    название (enable_soax_auto).
    """
    text = (
        f"{prefix} В Vault уже ключ и пароль пакета «{package_name}», а inventory прежний; прежний вход "
        "RU-прокси не менялся, sing-box остаётся на рабочем входе. Закончить переход: "
        "kalimera-deploy --resume --enable-soax-auto, на вопросе о ключе - Enter (сохранённый ключ "
        f"открывает только пакет «{package_name}»): установщик запишет в inventory этот пакет и "
        "идентификатор ключа, а у пакета, созданного для этого каскада, и его название."
    )
    if legacy_from:
        text += (
            f" Перевод прежнего входа RU-прокси на новый пакет не записан: он остаётся на пакете «{legacy_from}»."
        )
    return text


def soax_admin_interrupted(
    production: Path,
    vault_password: Path,
    admin,
    api_error,
    progress: dict,
    key_name: str,
    package_name: str,
    create: bool,
) -> None:
    """Ctrl+C, обрыв SSH или EOF между выпуском ключа каскада и концом записи.

    Весь разбор прерывания идёт с Ctrl+C, SIGHUP и SIGTERM без действия: второй
    сигнал (двойное нажатие, повтор SIGHUP после обрыва SSH) не оставляет
    выпущенный ключ без отзыва или подсказки. Прежние обработчики возвращаются
    при выходе; сама причина поднимается дальше вызывающим.
    """
    with soax_signals_ignored():
        _soax_admin_interrupted(
            production, vault_password, admin, api_error, progress, key_name, package_name, create)


def _soax_admin_interrupted(
    production: Path,
    vault_password: Path,
    admin,
    api_error,
    progress: dict,
    key_name: str,
    package_name: str,
    create: bool,
) -> None:
    """Разбор прерывания для soax_admin_interrupted (сигналы уже не действуют).

    progress: stage - mint (ключ выпускается, его идентификатор не известен),
    verify (выпущен, Vault не записан), vault (Vault пишется), inventory (Vault
    записан, inventory пишется), legacy (inventory записан, пишется перевод
    прежнего входа), done; key_id, secret, package_id, package_name,
    key_id_value, write_inventory, write_legacy, legacy_from.
    Ключ, которого нет в Vault, отзывается (одна короткая попытка). Если Vault
    уже с новым ключом, он не отзывается: установщик один раз дописывает
    inventory (локальный файл пишется и после обрыва SSH), затем перевод
    прежнего входа, если владелец согласился. Не вышло - печатается, как
    закончить переход. Inventory уже был записан целиком - называется только
    прежний ключ каскада, если он был. В общем запуске нескольких функций
    Vault и inventory - во временной копии, которая при прерывании удаляется:
    ключ отзывается всегда.
    """
    stage = str(progress.get("stage") or "")
    if stage == "done":
        return
    staged = STAGED_RUN is not None
    target = str(progress.get("package_name") or package_name)
    legacy_from = str(progress.get("legacy_from") or "")
    write_legacy = progress.get("write_legacy")
    rerun = "Повторите kalimera-deploy --resume --enable-soax-auto с ключом администратора" + (
        f": установщик возьмёт пакет «{package_name}», второй не создаст." if create else "."
    )
    written: bool | None = False
    if stage == "legacy" and not staged:
        written = True
    elif stage in ("vault", "inventory") and not staged:
        try:
            written = read_production_vault(production, vault_password).get(SOAX_AUTO_VAULT_KEY) == progress.get("secret")
        except BaseException:  # noqa: BLE001 - Vault не прочитан: не узнать
            # Стадия inventory ставится только после записи Vault: ключ в нём.
            written = True if stage == "inventory" else None
    inventory_done = stage == "legacy"
    already_written = False
    if written and stage == "inventory":
        key_id_value = str(progress.get("key_id_value") or "")
        with contextlib.suppress(Exception):
            entry_vars = load_yaml(production / "group_vars" / "entry.yml")
            inventory_done = already_written = bool(
                key_id_value
                and entry_vars.get("entry_soax_auto_key_id") == key_id_value
                and entry_vars.get("entry_soax_auto_package_id") == progress.get("package_id")
            )
    message = ""
    if stage == "mint":
        message = (
            "Прервано при выпуске ключа каскада. Inventory и Vault не изменены: каскад работает "
            f"как прежде. Если ключ «{key_name}» всё же появился в кабинете SOAX (Settings → API "
            f"keys), отзовите его. {rerun}"
        )
    elif written:
        lead = "Прервано после записи inventory"
        if not inventory_done:
            error: BaseException | None = None
            try:
                progress["write_inventory"]()
            except (Exception, SystemExit, KeyboardInterrupt) as caught:  # noqa: BLE001 - сказать, как закончить
                error = caught
            if error is not None:
                message = soax_inventory_recovery(
                    f"Прервано после записи Vault; inventory дописать не удалось ({str(error) or type(error).__name__}).",
                    target, legacy_from if callable(write_legacy) else "",
                )
            else:
                lead = "Прервано после записи Vault; inventory дописан"
                inventory_done = True
        if inventory_done:
            if create:
                # Пакет уже в inventory: запись о нём как об отправленном на создание не нужна.
                soax_forget_pending(package_name)
            legacy_note = ""
            previous = str(progress.get("previous_key_note") or "")
            if callable(write_legacy):
                failure = ""
                try:
                    write_legacy()
                except (Exception, SystemExit, KeyboardInterrupt) as caught:  # noqa: BLE001
                    failure = str(caught) or type(caught).__name__
                legacy_note = (
                    " Прежний вход RU-прокси переведён на новый пакет." if not failure else
                    f" Перевод прежнего входа RU-прокси на новый пакет не записан ({failure}): он остаётся "
                    f"на пакете «{legacy_from}»."
                )
            elif already_written and not previous:
                # Inventory уже был записан целиком: прерывать было нечего.
                return
            message = (
                f"{lead}: переход на пакет «{target}» записан. Следующий kalimera-deploy --resume "
                "применит его: sing-box перейдёт в новую сессию только после проверки входа."
                + legacy_note + (" " + previous if previous else "")
            )
    elif written is None:
        message = (
            "Прервано во время записи Vault, и проверить, записан ли он, не удалось; ключ "
            f"«{key_name}» не отозван, inventory не изменён. Повторите kalimera-deploy --resume "
            "--enable-soax-auto до следующего deploy, на вопросе о ключе - Enter: если в Vault уже "
            f"ключ пакета «{target}», установщик закончит переход - запишет в inventory этот пакет и "
            "идентификатор ключа. Если ключ каскада в Vault остался прежним, "
            f"отзовите ключ «{key_name}» в кабинете SOAX (Settings → API keys)."
        )
    else:
        revoked = soax_revoke_after_interrupt(admin, str(progress.get("key_id") or ""), api_error)
        message = (
            "Прервано: выпущенный ключ "
            + ("отозван" if revoked else
               f"отозвать не удалось - отзовите ключ «{key_name}» в кабинете SOAX (Settings → API keys)")
            + f". Inventory и Vault не изменены: каскад работает как прежде. {rerun}"
        )
    # После обрыва SSH терминала уже нет: печать не должна заслонить причину.
    with contextlib.suppress(OSError, ValueError):
        print("\n" + message)


SOAX_PACKAGE_TOKEN_RE = re.compile(r"(^|-)package-")
SOAX_SUBACCOUNT_TOKEN_RE = re.compile(r"(^|-)(subaccount|sa)(-|$)")


def soax_legacy_package_switch(
    vault: dict,
    entry_vars: dict,
    source: dict,
    source_password: object,
    target_password: str,
    override: str,
    on_entry: bool,
) -> dict:
    """Перевести прежний вход RU-прокси на пакет каскада (только пароль), если можно.

    На новой платформе SOAX имя пользователя содержит только правила, а пакет
    определяется паролем: перевод - запись пароля нового пакета в
    vault_proxy_password. Предлагается, только если вход идёт к SOAX, имя без
    идентификатора пакета или субаккаунта и пароль входа - пароль пакета source.
    По умолчанию - нет: запасной вход не зависит от нового пакета.
    """
    username = str(vault.get("vault_proxy_username") or "")
    legacy = str(vault.get("vault_proxy_password") or "")
    server = entry_vars.get("entry_proxy_server")
    if not soax_host(server) or not username or not legacy or legacy == target_password:
        return {}
    source_id = str(source.get("id") or "")
    source_name = str(source.get("name") or source_id)
    lowered = username.lower()
    if SOAX_PACKAGE_TOKEN_RE.search(lowered) or SOAX_SUBACCOUNT_TOKEN_RE.search(lowered):
        print(
            "Прежний вход RU-прокси содержит идентификатор пакета или субаккаунта: такого вида "
            "имени нет в документации новой платформы SOAX, перевести его на новый пакет "
            f"правильно нельзя. Он остаётся на пакете «{source_name}»: на него sing-box вернётся "
            "при --disable-soax-auto, deploy проверит его перед этим."
        )
        return {}
    saved = str(vault.get(SOAX_AUTO_PASSWORD_KEY) or "")
    if isinstance(source_password, str) and source_password:
        on_source = legacy == source_password
    else:
        on_source = bool(saved) and legacy == saved and (
            str(entry_vars.get("entry_soax_auto_package_id") or "") == source_id
        )
    if not on_source:
        print("Не понять, к какому пакету относится прежний вход RU-прокси: он не изменён.")
        return {}
    if override == "soax":
        print(SOAX_OVERRIDE_NOTICE)
    if on_entry:
        program = soax_program()
        try:
            port = int(entry_vars.get("entry_proxy_port") or 0)
        except (TypeError, ValueError):
            port = 0
        result = program.probe_session(
            {"server": str(server), "port": port, "username": username, "password": target_password}
        )
        if program.login_rank(result) == 0:
            why = str(result.get("why") or "") if isinstance(result, dict) else ""
            print(
                "Шлюз SOAX не принял прежнее имя с паролем нового пакета"
                + (f" ({why})" if why else "") + ": вход не переведён."
            )
            return {}
    print(
        "Имя прежнего входа RU-прокси содержит только правила, пакет определяется паролем. "
        "Перевести вход на новый пакет - записать пароль нового пакета."
    )
    print(
        f"Нет (по умолчанию): запасной вход останется на пакете «{source_name}» - он не зависит "
        f"от ограничений и смены пароля нового пакета; его трафик учитывается в «{source_name}»."
    )
    print("Да: весь трафик каскада - в своём пакете.")
    if prompt_bool("Перевести прежний вход RU-прокси на новый пакет", False):
        return {"vault_proxy_password": target_password}
    return {}


def enable_soax_auto(production: Path, vault_password: Path) -> bool:
    """Включить автонастройку сессии SOAX или заменить её параметры.

    Меняются только inventory и Vault; программу на ENTRY ставит обычный deploy.
    Списки регионов, городов и операторов берутся у SOAX по ключу владельца.
    С ключом администратора (docs/soax-package.md) установщик создаёт пакет
    каскада или выпускает ключ только к существующему пакету.
    """
    entry_path = production / "group_vars" / "entry.yml"
    if not entry_path.is_file():
        fail("Для автонастройки SOAX нужен production inventory")
    entry_vars = load_yaml(entry_path)
    if not entry_vars.get("entry_ru_proxy_enabled", False):
        fail(
            "Автонастройка SOAX работает только вместе с RU-прокси, а он выключен. "
            "Включите оба одним запуском: kalimera-deploy --resume --enable-ru-proxy "
            "--enable-soax-auto"
        )
    ui_section(
        0,
        "АВТОНАСТРОЙКА SOAX",
        "Постоянная сессия SOAX с отступлением по шагам. Клиентские конфиги не меняются.",
    )
    ui_panel("ЧТО ИЗМЕНИТСЯ", SOAX_AUTO_NOTICE, "cyan")
    if entry_vars.get(SOAX_AUTO_KEY):
        print("Автонастройка SOAX уже включена: выбранные значения заменят текущие.")
    vault = read_production_vault(production, vault_password)
    all_path = production / "group_vars" / "all" / "main.yml"
    all_vars = load_yaml(all_path) if all_path.is_file() else {}
    saved_key = str(vault.get(SOAX_AUTO_VAULT_KEY) or "")
    typed_key = prompt_secret(
        "Ключ API SOAX, s_live_... (ввод скрыт"
        + ("; Enter - оставить сохранённый" if saved_key else "")
        + "): "
    ).strip()
    key = typed_key or saved_key
    if not SOAX_KEY_RE.fullmatch(key):
        fail(
            "Ключ API SOAX начинается с s_live_ и состоит из латинских букв, цифр, '_' и "
            "'-'. Его показывают один раз при создании: кабинет SOAX, Settings → API keys"
        )
    api_error = soax_program().ApiError
    try:
        key_info = soax_api_client(key).key_info()
    except api_error as error:
        fail(f"API SOAX не принял ключ или недоступен: {error}")
    choice = soax_admin_choice(bool(typed_key)) if soax_admin_capable(key_info) else ""
    if choice in ("1", "2"):
        return soax_enable_with_admin_key(
            production, vault_password, entry_vars, all_vars, vault, key, key_info, create=choice == "1"
        )
    if choice == "3":
        print(
            "Ключ сохраняется как есть: если ENTRY скомпрометирован, этим ключом можно "
            "создавать и удалять пакеты и ключи аккаунта."
        )
    extra = sorted({scope for scope in soax_key_scopes(key_info) or [] if soax_scope_too_strong(scope)})
    if not choice and extra:
        # Например, ключ ограничен пакетами, но с api-keys:write: ключом
        # администратора он не считается, а лишнее право остаётся на ENTRY.
        print(
            "У ключа есть права, которые автонастройке не нужны: " + ", ".join(extra) + ". Если "
            "ENTRY скомпрометирован, с ними можно выпускать и отзывать ключи или менять аккаунт "
            "SOAX. Лучше ключ без них: кабинет SOAX, Settings → API keys, или установщик с ключом "
            "администратора (docs/soax-package.md)."
        )
    soax_check_key(key_info)
    try:
        packages = soax_api_client(key).packages()
    except api_error as error:
        fail(f"API SOAX не принял ключ или недоступен: {error}")
    packages = [package for package in packages if package.get("id")]
    if not packages:
        fail("Ключу не доступен ни один пакет SOAX: проверьте ограничение ключа по пакетам в кабинете SOAX")
    package = soax_choose_package(packages, str(entry_vars.get("entry_soax_auto_package_id") or ""))
    package_id = str(package["id"])
    # Идентификатор пришёл из API и пишется в inventory: только UUID, как требует роль.
    if not soax_program().PACKAGE_RE.fullmatch(package_id):
        fail(
            "SOAX вернул идентификатор пакета в незнакомом виде; автонастройка SOAX не включена, "
            "inventory и Vault не изменены."
        )
    client = soax_api_client(key, package_id)
    soax_check_package(client, key_info, package, api_error)
    inventory_package = str(entry_vars.get("entry_soax_auto_package_id") or "")
    previous_key_id = str(entry_vars.get("entry_soax_auto_key_id") or "")
    # Сохранённый ключ ограничен одним пакетом, а inventory называет другой:
    # ключ выпустил установщик, а inventory не дописан (прерывание после записи
    # Vault, docs/soax-package.md). Inventory переводится на пакет ключа - с его
    # названием и идентификатором ключа, а не с пустым названием и чужим ключом.
    allowed = key_info.get("package_ids")
    adopt = (
        bool(saved_key) and (not typed_key or typed_key == saved_key)
        and isinstance(allowed, list) and [str(item) for item in allowed] == [package_id]
        and package_id != inventory_package
    )
    package_title = str(package.get("name") or package_id)
    # Название и имя сессии из него берутся только у пакета этого каскада: его
    # название в inventory или в записи об отправленных на создание. Пакет,
    # выбранный в варианте 2, может быть пакетом другого каскада - его сессию
    # (kalimera-<метка>-<сессия>) этот каскад занимать не должен.
    own_package = adopt and bool(package.get("name")) and (
        package.get("name") == entry_vars.get("entry_soax_auto_package_name")
        or package.get("name") in soax_pending_packages()
    )
    own_suffix = soax_own_session_suffix(package.get("name")) if own_package else ""
    key_id_value = str(key_info.get("id") or "").lower() if adopt else ""
    if not SOAX_KEY_ID_RE.fullmatch(key_id_value):
        key_id_value = ""
    if adopt:
        taken = [part for part, ok in (("названием пакета", own_suffix), ("идентификатором ключа", key_id_value)) if ok]
        print(
            f"Сохранённый ключ открывает только пакет «{package_title}», а в inventory "
            + (f"другой пакет ({inventory_package})" if inventory_package else "пакета нет")
            + f": inventory переводится на «{package_title}»"
            + (" - с " + " и ".join(taken) + " из SOAX." if taken else ".")
        )
    current_name = str(entry_vars.get("entry_soax_auto_session_name") or "")
    # Имя сессии остаётся, пока пакет тот же (как в варианте 2): в другом пакете
    # прежнюю сессию soax-auto приняла бы за свою.
    keep = not adopt or not inventory_package
    session_name = own_suffix or soax_session_name(
        client, current_name if keep else "", api_error,
        soax_entry_session_name(production, entry_vars)
        if keep and not SOAX_SESSION_NAME_RE.fullmatch(current_name) else "",
    )

    api_password = package.pop("password", None)
    session_password = soax_session_password(api_password, vault, str(entry_vars.get("entry_proxy_server") or ""))
    vault_updates: dict[str, object] = {
        SOAX_AUTO_VAULT_KEY: key,
        SOAX_AUTO_PASSWORD_KEY: session_password,
    }
    # Прежнему входу RU-прокси предлагается только пароль, который сообщил сам
    # API SOAX: введённый вручную (или взятый по Enter) никто ещё не проверил.
    if isinstance(api_password, str) and api_password == session_password:
        vault_updates.update(soax_legacy_password_update(
            session_password, vault, entry_vars, package_id, ru_proxy_override_state(production, entry_vars)))

    values, country = soax_choose_places(entry_vars, client.locations, api_error)
    updates: dict[str, object] = {
        SOAX_AUTO_KEY: True,
        "entry_soax_auto_package_id": package_id,
        "entry_soax_auto_session_name": session_name,
        **values,
    }
    # Название отдельного пакета и идентификатор выпущенного ключа записал прошлый
    # запуск с ключом администратора (docs/soax-package.md). Для другого пакета
    # или другого ключа они уже неверны: по названию повторный запуск с ключом
    # администратора узнаёт пакет каскада, а чужой пакет им не должен считаться.
    if own_suffix:
        updates["entry_soax_auto_package_name"] = package_title
    elif entry_vars.get("entry_soax_auto_package_name") and package_id != inventory_package:
        updates["entry_soax_auto_package_name"] = ""
    if key_id_value:
        updates["entry_soax_auto_key_id"] = key_id_value
    elif entry_vars.get("entry_soax_auto_key_id") and typed_key and typed_key != saved_key:
        updates["entry_soax_auto_key_id"] = ""
    soax_preview_and_expected_ip(entry_vars, updates, country)
    notify = soax_balance_notify_question(all_vars, soax_key_scopes(key_info), entry_vars)
    if notify is not None:
        updates["entry_soax_auto_balance_notify"] = notify
    entry_changed = any(entry_vars.get(name) != value for name, value in updates.items())
    vault_changed = update_production_vault(production, vault_password, vault_updates)
    if entry_changed:
        entry_vars.update(updates)
        yaml_write(entry_path, entry_vars)
    inventory_updated(SOAX_ENABLED_NOTE)
    if key_id_value and previous_key_id and previous_key_id != key_id_value:
        inventory_updated(
            f"Прежний ключ API этого каскада ({previous_key_id}) больше не используется: если им "
            "не пользуется другой каскад, отзовите его в Settings → API keys."
        )
    return entry_changed or vault_changed


def soax_enable_with_admin_key(
    production: Path,
    vault_password: Path,
    entry_vars: dict,
    all_vars: dict,
    vault: dict,
    admin_key: str,
    admin_info: dict,
    create: bool,
) -> bool:
    """Включение с разовым ключом администратора (docs/soax-package.md).

    create - создать отдельный пакет каскада с настройками выбранного (или взять
    созданный прошлым запуском), иначе - выбранный пакет как есть. В обоих
    случаях для каскада выпускается ключ только к этому пакету; в Vault
    записывается он, а ключ администратора не сохраняется нигде. Ключ
    выпускается последним, после всех вопросов: при любом отказе раньше inventory
    и Vault не меняются, а созданный пакет повторный запуск находит по названию.
    """
    entry_path = production / "group_vars" / "entry.yml"
    api_error = soax_program().ApiError
    admin_scopes = soax_key_scopes(admin_info) or []
    admin = soax_api_client(admin_key)
    try:
        packages = soax_admin_packages(admin)
    except api_error as error:
        fail(f"API SOAX не принял ключ или недоступен: {error}")
    if not packages:
        fail(
            "В аккаунте SOAX нет ни одного пакета: создайте первый в кабинете SOAX (Packages) "
            "и повторите. Inventory и Vault не изменены."
        )
    inventory_package = str(entry_vars.get("entry_soax_auto_package_id") or "")
    previous_key_id = str(entry_vars.get("entry_soax_auto_key_id") or "")
    print(
        "Выберите пакет-образец: его настройки получит новый пакет каскада." if create
        else "Выберите пакет, к которому будет выпущен ключ каскада."
    )
    source = soax_choose_package(packages, inventory_package)
    source_id = str(source["id"])
    source_name = str(source.get("name") or source_id)
    try:
        source_detail = admin.package(source_id)
    except api_error as error:
        fail(f"Пакет «{source_name}» не открывается ключом администратора: {error}. Inventory и Vault не изменены.")
    inventory_name = str(entry_vars.get("entry_soax_auto_package_name") or "")
    slug, slug_source = soax_choose_slug(all_vars.get("awg_telegram_label"), inventory_name)
    current_name = str(entry_vars.get("entry_soax_auto_session_name") or "")
    created: dict | None = None
    reused = ""
    if create:
        session_name = soax_new_session_name()
        package_name = f"kalimera-{slug}-{session_name}"
        own, kind = soax_find_own_package(packages, slug, inventory_name, source_id, soax_pending_packages())
        take = False
        if kind in ("several", "leftover"):
            # Пакет только с той же меткой может быть пакетом другого каскада на
            # этом же аккаунте: он не берётся без явного ответа.
            leftovers = soax_leftover_packages(packages, slug, source_id)
            keys, keys_why = soax_admin_keys(admin, api_error)
            key_users = None if keys is None else {
                str(item.get("id")): soax_package_key_users(keys, str(item.get("id")), previous_key_id)
                for item in leftovers
            }
            if kind == "several":
                own = soax_pick_leftover(leftovers, key_users, keys_why)
                take = own is not None
            else:
                take = soax_confirm_leftover(
                    own, None if key_users is None else key_users.get(str(own.get("id")), []), keys_why)
            kind = "leftover"
        elif own is not None and kind == "inventory":
            take = prompt_bool(f"Пакет этого каскада уже создан: «{own.get('name')}». Взять его (новый не создаётся)", True)
        elif own is not None:
            take = prompt_bool(
                f"Найден пакет «{own.get('name')}» - его отправил на создание прошлый запуск этого "
                "установщика, который не выпустил ключ. Взять его (новый не создаётся)", True)
        if own is not None and take:
            package_id = str(own["id"])
            package_name = str(own.get("name"))
            suffix = soax_own_session_suffix(package_name)
            if suffix:
                session_name = suffix
            elif kind == "inventory" and SOAX_SESSION_NAME_RE.fullmatch(current_name):
                session_name = current_name
            reused = kind
            print(f"Берётся пакет «{package_name}»; новый не создаётся.")
        else:
            limit = soax_traffic_limit_question()
            body = soax_package_copy_body(source_detail, package_name, limit)
            ui_panel("НОВЫЙ ПАКЕТ", soax_package_summary(body, slug, slug_source), "cyan")
            if not prompt_bool("Создать пакет у SOAX", True):
                print("Ничего не создано; inventory и Vault не изменены.")
                raise SystemExit(0)
            created = soax_create_package(admin, body, api_error)
            package_id = str(created["id"])
    else:
        package_id = source_id
        # Название пакета каскада остаётся, только пока пакет тот же: по нему
        # повторный запуск с ключом администратора узнаёт свой пакет.
        package_name = (str(entry_vars.get("entry_soax_auto_package_name") or "")
                        if package_id == inventory_package else "")
        status = str(source_detail.get("status") or source.get("status") or "")
        if status and status != "active":
            print(
                f"Пакет SOAX сейчас в состоянии {status}: сессия заработает, когда пакет станет "
                "активным. До этого sing-box остаётся на прежнем имени пользователя RU-прокси."
            )
        # Имя сессии остаётся, пока пакет тот же. В другом пакете - новое: иначе
        # soax-auto приняла бы прежнюю сессию (в прежнем пакете) за свою.
        keep = package_id == inventory_package or not inventory_package
        session_name = soax_session_name(
            soax_api_client(admin_key, package_id), current_name if keep else "", api_error,
            soax_entry_session_name(production, entry_vars)
            if keep and not SOAX_SESSION_NAME_RE.fullmatch(current_name) else "",
        )

    # Пароль пакета каскада для входа в сессию.
    server = str(entry_vars.get("entry_proxy_server") or "")
    if package_id == inventory_package:
        password = soax_session_password(
            soax_package_password(admin, package_id, created, api_error)[0] or None, vault, server)
    else:
        password, why = soax_package_password(admin, package_id, created, api_error)
        if password:
            soax_api_password_check(password)
        if not password and created is not None:
            fail(
                f"Пароль нового пакета не получен: {why}. Повторите команду: установщик возьмёт "
                f"уже созданный пакет «{package_name}»."
            )
        if not password:
            # Пароль другого пакета (сохранённый или прежнего входа) здесь не предлагается.
            password = soax_session_password(None, {}, "")

    # Списки мест: у нового пакета их может ещё не быть - тогда у образца
    # (коды мест - по стране, а страны и уровни у копии те же).
    target_client = soax_api_client(admin_key, package_id)
    source_client = soax_api_client(admin_key, source_id)
    fallback = create and package_id != source_id and reused != "inventory"
    told: list[bool] = []

    def fetch(kind: str, country: str, network: str, region: str, city: str) -> list[dict]:
        if not fallback:
            return target_client.locations(kind, country, network, region, city)
        try:
            items = target_client.locations(kind, country, network, region, city)
        except api_error as error:
            if not 400 <= error.status < 500:
                raise
            items = []
        if items:
            return items
        if not told:
            print(f"Списки мест взяты у пакета «{source_name}»: новый пакет их ещё не отдаёт.")
            told.append(True)
        return source_client.locations(kind, country, network, region, city)

    values, country = soax_choose_places(entry_vars, fetch, api_error)
    # Идентификатор и название пакета пришли из API SOAX. В inventory они
    # пишутся только в том виде, который проверяет и роль: идентификатор -
    # UUID, название - без последовательностей шаблона Ansible.
    if not soax_program().PACKAGE_RE.fullmatch(package_id) or template_marker_problem(package_name):
        fail(
            "SOAX вернул идентификатор или название пакета в виде, который нельзя записать в "
            "inventory. Inventory и Vault не изменены; проверьте пакет в кабинете SOAX → Packages."
        )
    updates: dict[str, object] = {
        SOAX_AUTO_KEY: True,
        "entry_soax_auto_package_id": package_id,
        "entry_soax_auto_package_name": package_name,
        "entry_soax_auto_session_name": session_name,
        **values,
    }
    soax_preview_and_expected_ip(entry_vars, updates, country)

    # Прежний вход RU-прокси: пакет, на котором он, скорее всего, - образец
    # (новый пакет) или пакет из inventory (ключ к другому пакету).
    # Перевод прежнего входа пишется в Vault отдельно и только после inventory
    # с включённой автонастройкой: тогда deploy возьмёт новый пароль прежнего
    # входа лишь через choose-login с проверкой входа (roles/entry_soax_auto).
    legacy_updates: dict[str, object] = {}
    legacy_source: dict | None = None
    legacy_password: object = None
    if create:
        legacy_source, legacy_password = source, source_detail.get("password")
    elif inventory_package and inventory_package != package_id:
        legacy_source = next(
            (item for item in packages if str(item.get("id")) == inventory_package), {"id": inventory_package})
        try:
            legacy_password = admin.package(inventory_package).get("password")
        except api_error:
            legacy_password = None
    if legacy_source is not None and str(legacy_source.get("id")) != package_id:
        legacy_updates.update(soax_legacy_package_switch(
            vault, entry_vars, legacy_source, legacy_password, password,
            ru_proxy_override_state(production, entry_vars), soax_controller_on_entry(production)))

    mint_scopes = [scope for scope in SOAX_KEY_SCOPES_MINT if scope in SOAX_REQUIRED_SCOPES or scope in admin_scopes]
    if SOAX_OPTIONAL_SCOPE not in mint_scopes:
        print(
            "Ключ администратора без права proxy:analytics:read: выпущенный ключ его тоже не "
            "получит, трафик пакета soax-auto status не покажет."
        )
    if SOAX_BALANCE_SCOPE not in mint_scopes:
        print(
            "Ключ администратора без права account:read: выпущенный ключ его тоже не получит, "
            "баланс аккаунта soax-auto не покажет."
        )
    notify = soax_balance_notify_question(all_vars, mint_scopes, entry_vars)
    if notify is not None:
        updates["entry_soax_auto_balance_notify"] = notify

    # Ключ каскада - последнее изменение у SOAX. От выпуска ключа до записи
    # inventory Ctrl+C, обрыв SSH (SIGHUP), остановка (SIGTERM) или EOF не
    # оставляют молча ключ без хозяина или Vault без inventory:
    # soax_admin_interrupted отзывает ключ либо дописывает inventory сам.
    key_name = package_name or f"kalimera-{slug}-{session_name}"
    legacy_from = str((legacy_source or {}).get("name") or (legacy_source or {}).get("id") or "")
    entry_changed = False
    vault_changed = False

    def write_inventory() -> None:
        if entry_changed:
            entry_vars.update(updates)
            yaml_write(entry_path, entry_vars)

    def write_legacy() -> bool:
        return bool(legacy_updates) and update_production_vault(production, vault_password, legacy_updates)

    old_key = str(vault.get(SOAX_AUTO_VAULT_KEY) or "")
    previous_key_note = (
        f"Прежний ключ API этого каскада ({previous_key_id or 'из Vault'}) больше не используется: если им "
        "не пользуется другой каскад, отзовите его в Settings → API keys."
    ) if old_key else ""
    progress: dict[str, object] = {
        "stage": "mint", "package_id": package_id, "package_name": package_name or source_name,
        "write_inventory": write_inventory, "write_legacy": write_legacy if legacy_updates else None,
        "legacy_from": legacy_from, "previous_key_note": previous_key_note,
    }
    handlers = soax_interrupt_signals()
    try:
        try:
            secret, key_id = soax_mint_key(admin, key_name, mint_scopes, package_id, api_error)
        except api_error as error:
            maybe = (
                f" Если ключ «{key_name}» всё же появился в кабинете SOAX (Settings → API keys), отзовите его."
                if error.status <= 0 or error.status >= 500 else ""
            )
            if create:
                fail(
                    f"Пакет «{package_name}» есть, но ключ для него не выпущен: {error}. Inventory и Vault "
                    "не изменены: каскад работает как прежде. Повторите kalimera-deploy --resume "
                    "--enable-soax-auto с ключом администратора - установщик возьмёт этот пакет, второй "
                    "не создаст. Удалить пакет: кабинет SOAX → Packages." + maybe
                )
            fail(f"Ключ не выпущен: {error}. Inventory и Vault не изменены." + maybe)
        progress.update(stage="verify", key_id=key_id, secret=secret)
        revoke_hint = f"отозвать его не удалось - отзовите ключ «{key_name}» в кабинете SOAX (Settings → API keys)"
        why = soax_verify_minted(secret, package_id, api_error, mint_scopes)
        if why:
            revoked = soax_revoke_key(admin, key_id, api_error)
            progress["stage"] = "done"
            fail(
                f"Выпущенный ключ не прошёл проверку ({why}) "
                + ("и отозван" if revoked else "и " + revoke_hint)
                + ". Inventory и Vault не изменены."
            )

        vault_updates: dict[str, object] = {SOAX_AUTO_VAULT_KEY: secret, SOAX_AUTO_PASSWORD_KEY: password}
        if admin_key in vault_updates.values() or admin_key in legacy_updates.values():
            soax_revoke_key(admin, key_id, api_error)
            progress["stage"] = "done"
            fail("Ключ администратора не должен попасть в Vault. Inventory и Vault не изменены.")
        # Идентификатор ключа нужен только для подсказок; роль принимает лишь UUID,
        # поэтому значение другого вида в inventory не попадает.
        key_id_value = key_id.lower()
        updates["entry_soax_auto_key_id"] = key_id_value if SOAX_KEY_ID_RE.fullmatch(key_id_value) else ""
        progress["key_id_value"] = str(updates["entry_soax_auto_key_id"])
        entry_changed = any(entry_vars.get(name) != value for name, value in updates.items())
        progress["stage"] = "vault"
        try:
            vault_changed = update_production_vault(production, vault_password, vault_updates)
        except (Exception, SystemExit) as error:  # noqa: BLE001 - выпущенный ключ отзывается, если его нет в Vault
            # Ошибка могла случиться и после замены файла: тогда ключ уже в Vault,
            # отзывать его нельзя - запись идёт дальше, как после удачной.
            try:
                in_vault = read_production_vault(production, vault_password).get(SOAX_AUTO_VAULT_KEY) == secret
            except (Exception, SystemExit):  # noqa: BLE001 - Vault не прочитан: в нём ключа нет
                in_vault = False
            if not in_vault:
                revoked = soax_revoke_key(admin, key_id, api_error)
                progress["stage"] = "done"
                fail(
                    f"Vault не записан: {error}. "
                    + ("Выпущенный ключ отозван" if revoked else "Выпущенный ключ " + revoke_hint)
                    + (f"; пакет «{package_name}» остался - повторный запуск возьмёт его." if create else ".")
                )
            vault_changed = True
            with contextlib.suppress(OSError, ValueError):
                print(f"Vault записан, хотя запись закончилась ошибкой ({error}); ключ каскада не отзывается.")
        progress["stage"] = "inventory"
        try:
            write_inventory()
        except (Exception, SystemExit) as error:  # noqa: BLE001
            progress["stage"] = "done"
            fail(soax_inventory_recovery(
                f"Inventory не записан: {error}.", package_name or source_name, legacy_from if legacy_updates else ""))
        progress["stage"] = "legacy"
        if legacy_updates:
            try:
                vault_changed = write_legacy() or vault_changed
            except (Exception, SystemExit) as error:  # noqa: BLE001 - переход уже записан
                print(
                    f"Перевод прежнего входа RU-прокси на новый пакет не записан ({error}): он остаётся "
                    f"на пакете «{legacy_from}». Переход на пакет каскада записан."
                )
        progress["stage"] = "done"
    except (KeyboardInterrupt, EOFError):
        soax_admin_interrupted(
            production, vault_password, admin, api_error, progress, key_name, package_name, create)
        raise
    finally:
        soax_restore_signals(handlers)
    if create:
        # Пакет записан в inventory: запись о нём как о созданном больше не нужна.
        outside_inventory(soax_forget_pending, package_name)
    if isinstance(STAGED_RUN, StagedRun):
        STAGED_RUN.soax_keys.append(
            f"ключ SOAX «{key_name}» (id {key_id}) для пакета «{package_name or source_name}»"
        )
    del admin_key
    admin = target_client = source_client = None

    inventory_updated(SOAX_ENABLED_NOTE)
    if create:
        inventory_updated(
            f"Пакет каскада: «{package_name}». Ключ API каскада открывает только его; ключ "
            "администратора не сохранён - если он больше не нужен, отзовите его: кабинет SOAX, "
            "Settings → API keys."
        )
    else:
        inventory_updated(
            f"Ключ API каскада открывает только пакет «{source_name}»; ключ администратора не "
            "сохранён - если он больше не нужен, отзовите его: кабинет SOAX, Settings → API keys."
        )
    if (
        inventory_package and SOAX_SESSION_NAME_RE.fullmatch(current_name)
        and (inventory_package != package_id or current_name != session_name)
    ):
        old_package = next(
            (str(item.get("name") or inventory_package) for item in packages if str(item.get("id")) == inventory_package),
            inventory_package,
        )
        inventory_updated(
            f"Прежняя сессия stateful-{current_name} в пакете «{old_package}» оставлена: sing-box "
            "уходит с неё, только когда deploy проверит вход в новую. После этого (soax-auto "
            "status: вход в сессию принят) её можно удалить: кабинет SOAX → Packages → "
            f"«{old_package}» → Stateful sessions. Сессии не тарифицируются."
        )
    if previous_key_note and old_key != secret:
        inventory_updated(previous_key_note)
    return entry_changed or vault_changed


def disable_soax_auto(production: Path) -> bool:
    """Выключить автонастройку SOAX; выбранные значения и ключ остаются."""
    entry_path = production / "group_vars" / "entry.yml"
    if not entry_path.is_file():
        fail("Для автонастройки SOAX нужен production inventory")
    entry_vars = load_yaml(entry_path)
    if not entry_vars.get(SOAX_AUTO_KEY, False):
        print("Автонастройка SOAX уже выключена.")
        return False
    entry_vars[SOAX_AUTO_KEY] = False
    yaml_write(entry_path, entry_vars)
    inventory_updated(
        "Production inventory обновлён: автонастройка SOAX выключена. Программу и таймер "
        "на ENTRY снимет текущий deploy, sing-box вернётся к имени пользователя RU-прокси "
        "из Vault: deploy сначала проверит этот вход и, если SOAX его не принимает, а "
        "сессия работает, остановится, ничего не меняя. Регион, города, операторы и ключ "
        "API сохранены; сессия у SOAX остаётся."
    )
    return True


PROXY_REFUSAL_FALLBACK_KEY = "entry_proxy_refusal_fallback_enabled"


def set_proxy_refusal_fallback(production: Path, enabled: bool) -> bool:
    """Выключить обход отказов SOAX или включить его снова (docs/proxy-refusals.md).

    Сайт, которому SOAX по своим правилам отказывает, служба на ENTRY ведёт
    напрямую с ENTRY. Обход действует вместе с RU-прокси, пока не выключен:
    выключение записывает false в переменную ENTRY, включение убирает эту строку.
    Остальное делает обычный deploy; сохранённый список на ENTRY остаётся.
    """
    entry_path = production / "group_vars" / "entry.yml"
    if not entry_path.is_file():
        fail("Для настройки обхода отказов SOAX нужен production inventory")
    entry_vars = load_yaml(entry_path)
    if enabled and not entry_vars.get("entry_ru_proxy_enabled"):
        fail(
            "Обход отказов SOAX работает только с RU-прокси: без него отказывать некому. "
            "Сначала включите прокси: kalimera-deploy --resume --enable-ru-proxy"
        )
    if bool(entry_vars.get(PROXY_REFUSAL_FALLBACK_KEY, True)) == enabled:
        print("Обход отказов SOAX уже включён." if enabled else "Обход отказов SOAX уже выключен.")
        return False
    if enabled:
        del entry_vars[PROXY_REFUSAL_FALLBACK_KEY]
    else:
        entry_vars[PROXY_REFUSAL_FALLBACK_KEY] = False
    yaml_write(entry_path, entry_vars)
    inventory_updated(
        "Production inventory обновлён: обход отказов SOAX включён; службу на ENTRY поставит "
        "текущий deploy. Сайт, которому SOAX отказывает, пойдёт напрямую с ENTRY."
        if enabled
        else "Production inventory обновлён: обход отказов SOAX выключен; службу на ENTRY "
        "снимет текущий deploy. Сайты, которым SOAX отказывает, снова пойдут в прокси; "
        "сохранённый список на ENTRY остаётся до повторного включения."
    )
    return True


LOSS_SWITCH_KEY = "entry_exit_path_loss_switch_enabled"


def set_loss_switch(production: Path, enabled: bool) -> bool:
    """Включить или выключить уход с пути до EXIT, который теряет пакеты.

    Меняется одна переменная ENTRY; правило применяет переключатель путей после
    обычного deploy. Без резервного EXIT уходить некуда, поэтому включение без
    него отклоняется.
    """
    entry_path = production / "group_vars" / "entry.yml"
    if not entry_path.is_file():
        fail("Для настройки переключателя путей нужен production inventory")
    entry_vars = load_yaml(entry_path)
    if enabled and not entry_vars.get("entry_standby_exit_enabled"):
        fail(
            "Уход с теряющего пути работает только с резервным EXIT: без него уходить "
            "некуда. Сначала подключите его: kalimera-deploy --resume --enable-standby-exit"
        )
    if bool(entry_vars.get(LOSS_SWITCH_KEY, False)) == enabled:
        print(
            "Уход с теряющего пути уже включён."
            if enabled
            else "Уход с теряющего пути уже выключен."
        )
        return False
    if enabled:
        entry_vars[LOSS_SWITCH_KEY] = True
    else:
        del entry_vars[LOSS_SWITCH_KEY]
    yaml_write(entry_path, entry_vars)
    inventory_updated(
        "Production inventory обновлён: трафик будет уходить с пути до EXIT, который "
        "устойчиво теряет пакеты, если другой путь чист."
        if enabled
        else "Production inventory обновлён: путь до EXIT меняется, только когда перестал "
        "отвечать."
    )
    return True


FASTEST_PATH_KEY = "entry_exit_path_fastest"
FASTEST_PATH_QUESTION = "Выбор самого быстрого и устойчивого пути до EXIT"


def set_fastest_path(production: Path, enabled: bool) -> bool:
    """Включить или выключить выбор самого быстрого пути до EXIT (docs/standby-exit.md).

    Меняется одна переменная ENTRY; её читает переключатель путей после обычного
    deploy. Выбор между путями возможен только с резервным EXIT, поэтому
    включение без него отклоняется. Команда exit-path prefer на ENTRY меняет
    выбор, не трогая inventory.
    """
    entry_path = production / "group_vars" / "entry.yml"
    if not entry_path.is_file():
        fail("Для настройки переключателя путей нужен production inventory")
    entry_vars = load_yaml(entry_path)
    if enabled and not entry_vars.get("entry_standby_exit_enabled"):
        fail(
            "Выбор самого быстрого пути работает только с резервным EXIT: без него выбирать "
            "не из чего. Сначала подключите его: kalimera-deploy --resume --enable-standby-exit"
        )
    if bool(entry_vars.get(FASTEST_PATH_KEY, False)) == enabled:
        print(
            "Выбор самого быстрого пути уже включён."
            if enabled
            else "Выбор самого быстрого пути уже выключен."
        )
        return False
    if enabled:
        entry_vars[FASTEST_PATH_KEY] = True
    else:
        del entry_vars[FASTEST_PATH_KEY]
    yaml_write(entry_path, entry_vars)
    inventory_updated(
        "Production inventory обновлён: трафик пойдёт по самому быстрому и устойчивому "
        "пути до EXIT, постоянного обычного пути не будет."
        if enabled
        else "Production inventory обновлён: трафик идёт по обычному пути до EXIT и "
        "возвращается на него после отказа."
    )
    return True


REVERSE_PROBE_KEY = "exit_reverse_probe_enabled"
REVERSE_PROBE_QUESTION = (
    "Обратная проверка: EXIT, который перестал слышать ENTRY, сам отправляет ему запросы"
)


def set_reverse_probe(production: Path, enabled: bool) -> bool:
    """Включить или выключить обратную проверку (docs/reverse-probe.md).

    Меняется одна переменная, общая для всех серверов: по ней роль
    exit_reverse_probe ставит или снимает программу на каждом EXIT, а
    переключатель путей на ENTRY считает её запросы и отвечает на них. Результат
    читает переключатель путей, а он работает только с резервным EXIT, поэтому
    включение без него отклоняется.
    """
    all_vars_path = production / "group_vars" / "all" / "main.yml"
    entry_path = production / "group_vars" / "entry.yml"
    if not all_vars_path.is_file() or not entry_path.is_file():
        fail("Для настройки обратной проверки нужен production inventory")
    all_vars = load_yaml(all_vars_path)
    if enabled and not load_yaml(entry_path).get("entry_standby_exit_enabled"):
        fail(
            "Обратная проверка работает только с резервным EXIT: её результат записывает "
            "переключатель путей, которого без резервного сервера нет. Сначала подключите "
            "его: kalimera-deploy --resume --enable-standby-exit"
        )
    if bool(all_vars.get(REVERSE_PROBE_KEY, False)) == enabled:
        print(
            "Обратная проверка уже включена."
            if enabled
            else "Обратная проверка уже выключена."
        )
        return False
    if enabled:
        all_vars[REVERSE_PROBE_KEY] = True
    else:
        del all_vars[REVERSE_PROBE_KEY]
    yaml_write(all_vars_path, all_vars)
    inventory_updated(
        "Production inventory обновлён: обратная проверка включена; программу на каждом "
        "EXIT и правила на ENTRY поставит текущий deploy."
        if enabled
        else "Production inventory обновлён: обратная проверка выключена; программу на "
        "каждом EXIT и правила на ENTRY снимет текущий deploy."
    )
    return True


COLD_STANDBY_KEY = "entry_exit_path_cold_standby"


def cold_standby_wanted(all_vars: dict) -> bool:
    """Не выключен ли холодный резерв: он действует, пока в inventory нет false."""
    return bool(all_vars.get(COLD_STANDBY_KEY, True))


def set_cold_standby(production: Path, enabled: bool) -> bool:
    """Выключить холодный резерв или включить его снова.

    Туннель до EXIT, который не несёт трафик, закрыт между проверками: о сервере
    сообщает сердцебиение, а туннель открывается раз в несколько часов. Режим
    действует на каждом каскаде с резервным EXIT, пока не выключен: выключение
    записывает false в переменную inventory, включение убирает эту строку.
    Переменная общая для ENTRY и обоих EXIT: по ней awg-health на EXIT судит,
    свежо ли рукопожатие с ENTRY. Остальное делает обычный deploy.
    """
    all_vars_path = production / "group_vars" / "all" / "main.yml"
    entry_path = production / "group_vars" / "entry.yml"
    exit_path = production / "group_vars" / "exit.yml"
    if not all_vars_path.is_file() or not entry_path.is_file():
        fail("Для настройки холодного резерва нужен production inventory")
    all_vars = load_yaml(all_vars_path)
    entry_vars = load_yaml(entry_path)
    exit_vars = load_yaml(exit_path) if exit_path.is_file() else {}
    if enabled:
        if not entry_vars.get("entry_standby_exit_enabled"):
            fail(
                "Холодный резерв работает только с резервным EXIT и включается вместе с "
                "ним: kalimera-deploy --resume --enable-standby-exit"
            )
        if entry_vars.get("awg3_transit_enabled", False) or exit_vars.get("awg3_transit_enabled", False):
            fail(
                "Холодный резерв работает только с kernel-движком туннеля ENTRY-EXIT: на "
                "userspace-движке keepalive шлёт и сам EXIT, и туннель не был бы закрыт."
            )
        for source in (all_vars, entry_vars, exit_vars):
            for key in ("security_liveness_enabled", "entry_exit_path_diagnosis_enabled"):
                if source.get(key) is False:
                    fail(
                        f"Холодному резерву нужна проверка адреса сервера, а в inventory задано "
                        f"{key}: false. Она служит сердцебиением: уберите эту строку."
                    )
    if cold_standby_wanted(all_vars) == enabled:
        print("Холодный резерв уже включён." if enabled else "Холодный резерв уже выключен.")
        return False
    if enabled:
        del all_vars[COLD_STANDBY_KEY]
    else:
        all_vars[COLD_STANDBY_KEY] = False
    yaml_write(all_vars_path, all_vars)
    inventory_updated(
        "Production inventory обновлён: туннель до EXIT, который не несёт трафик, будет "
        "закрыт между проверками."
        if enabled
        else "Production inventory обновлён: туннели до обоих EXIT будут работать постоянно."
    )
    return True


FRONT_SITE_KEYS = (
    "front_site_enabled",
    "front_site_seed",
    "front_site_created",
    "front_site_language",
    "front_site_title",
)
FRONT_SITE_LANGUAGES = ("ru", "en")


def front_site_title_problem(title: str) -> str:
    """Почему название сайта нельзя принять; пустая строка - можно."""
    if len(title) > 60:
        return "Название сайта не должно быть длиннее 60 символов"
    if re.search(r"[\x00-\x1f\x7f]", title):
        return "В названии сайта не должно быть управляющих символов"
    if template_marker_problem(title):
        return "В названии сайта не должно быть {{, {% или {#"
    return ""


def new_front_site(language: str = "en", title: str = "") -> dict[str, object]:
    """Настройки сайта в корне FRONT для одной установки.

    Зерно случайное и нигде больше не используется: сборщик на FRONT выводит из
    него название сервиса, палитру, адреса страниц и файлы демо-медиатеки,
    поэтому у каждой установки сайт свой. День включения записывается один раз:
    от него отсчитываются даты файлов, и при следующих обновлениях каскада они
    не сдвигаются.
    """
    if language not in FRONT_SITE_LANGUAGES:
        fail("Язык сайта FRONT: en или ru")
    problem = front_site_title_problem(title)
    if problem:
        fail(problem)
    return {
        "front_site_enabled": True,
        "front_site_seed": secrets.token_hex(16),
        "front_site_created": time.strftime("%Y-%m-%d", time.gmtime()),
        "front_site_language": language,
        "front_site_title": title,
    }


def ask_front_site() -> dict[str, object]:
    """Спросить язык и название сайта; остальное выбирается случайно.

    Язык по умолчанию - английский: сайт выглядит как сайт международного
    сервиса. Русский остаётся доступным.
    """
    language = prompt("Язык сайта: en или ru", "en").lower()
    if language not in FRONT_SITE_LANGUAGES:
        fail("Язык сайта FRONT: en или ru")
    title = prompt("Название сервиса на сайте (Enter - выбрать автоматически)")
    return new_front_site(language, title)


def enable_front_site(production: Path) -> bool:
    """Включить сайт в корне FRONT вместо ответа 404.

    Меняются только переменные FRONT в inventory. Каталог сайта собирает и
    подключает к Nginx обычный deploy; путь XHTTP, ключи и клиентские профили
    не затрагиваются.
    """
    front_path = production / "group_vars" / "front.yml"
    if not front_path.is_file():
        fail(
            "Сайт размещается на FRONT, а FRONT в каскаде нет. "
            "Сначала подключите его: ./deploy --resume --enable-front"
        )
    front_vars = load_yaml(front_path)
    if not front_vars.get("front_enabled"):
        fail("FRONT в inventory выключен: сайт размещать негде")
    if front_vars.get("front_site_enabled"):
        # Сайт, включённый раньше на русском, одной командой переводится на
        # английский: зерно, название и день включения остаются прежними.
        if front_vars.get("front_site_language", "en") != "en" and prompt_bool(
            "Сайт в корне FRONT уже включён, язык - русский. Переключить сайт на английский", True
        ):
            front_vars["front_site_language"] = "en"
            yaml_write(front_path, front_vars)
            inventory_updated("Production inventory обновлён: сайт в корне FRONT будет пересобран на английском.")
            return True
        print("Сайт в корне FRONT уже включён.")
        return False
    ui_panel(
        "САЙТ В КОРНЕ FRONT",
        [
            "Сейчас FRONT отвечает 404 на всё, кроме пути VLESS: домен с настоящим",
            "сертификатом выглядит заглушкой. С сайтом тот же Nginx отдаёт сайт",
            "вымышленного сервиса хранения фото, видео, аудио и документов:",
            "главная, рабочая панель с медиатекой, коллекциями и просмотром файлов,",
            "справка и контакты. Формы и «загрузка» ничего не отправляют, сайт",
            "закрыт от поисковиков. Содержимое у каждой установки своё.",
            "VLESS и клиентские профили не меняются.",
        ],
        "cyan",
    )
    if front_vars.get("front_site_seed") and prompt_bool(
        "Вернуть прежний сайт (нет - собрать новый, с другим содержимым)", True
    ):
        front_vars["front_site_enabled"] = True
    else:
        front_vars.update(ask_front_site())
    yaml_write(front_path, front_vars)
    inventory_updated("Production inventory обновлён: сайт в корне FRONT будет собран текущим deploy.")
    return True


def disable_front_site(production: Path) -> bool:
    """Выключить сайт в корне FRONT: Nginx снова отвечает 404.

    Зерно и остальные настройки остаются в inventory: повторное включение может
    вернуть тот же сайт.
    """
    front_path = production / "group_vars" / "front.yml"
    if not front_path.is_file():
        fail("FRONT в каскаде нет: выключать нечего")
    front_vars = load_yaml(front_path)
    if not front_vars.get("front_site_enabled"):
        print("Сайт в корне FRONT уже выключен.")
        return False
    del front_vars["front_site_enabled"]
    yaml_write(front_path, front_vars)
    inventory_updated(
        "Production inventory обновлён: FRONT снова будет отвечать 404 на всё, кроме пути "
        "VLESS; каталог сайта будет удалён текущим deploy."
    )
    return True


_DOMAIN_RE = re.compile(
    r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# --- Запасной CDN: ещё один ресурс CDN с тем же источником (docs/front-relay.md) ---

# Сколько запасных доменов стоит в профилях: телефон с -AUTO опрашивает каждый.
SPARE_CDN_MAX = 2
# Сколько их в списке front_spare_cdn_domains: первые два в профилях, остальные ждут
# в очереди (kalimera-deploy --domains). То же число проверяет роль front.
SPARE_CDN_LIST_MAX = 6
SPARE_CDN_KEY = "front_spare_cdn_domains"
# Домены, которые владелец ещё настраивает у провайдера CDN. Роли их не читают.
SPARE_CDN_PREPARING_KEY = "front_spare_cdn_preparing"
# Домены, которые заменили (vless-user domains replace): в профили и в очередь не входят.
SPARE_CDN_RETIRED_KEY = "front_spare_cdn_retired"
# Меньше стольких дней до конца сертификата домен не принимается: CDN продлевает его
# раньше, и такой остаток значит, что продление не работает.
SPARE_CDN_CERT_DAYS = 7
_SPARE_CDN_DOMAIN_RE = re.compile(
    r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)


def spare_cdn_name_problem(domain: str, front_vars: dict) -> str:
    """Почему такое имя не может быть запасным доменом; проверка без обращения к сети."""
    if not _SPARE_CDN_DOMAIN_RE.match(domain):
        return "нужно доменное имя вида cdn2.example.com"
    if domain in (str(front_vars.get("front_origin_domain") or ""), str(front_vars.get("front_cdn_domain") or "")):
        return "это домен самого FRONT или его основного CDN: запасному CDN нужен свой домен"
    return ""


def spare_cdn_problem(domain: str, front_vars: dict) -> str:
    """Почему домен не годится запасным CDN этого FRONT; пустая строка - годится."""
    return spare_cdn_name_problem(domain, front_vars) or cdn_domain_problem(domain, front_vars)


def cdn_domain_problem(domain: str, front_vars: dict) -> str:
    """Почему домен CDN не ведёт на этот FRONT; пустая строка - ведёт.

    У ресурса CDN источник - origin-домен FRONT. Один и тот же запрос на путь XHTTP
    (он не кэшируется) уходит напрямую на origin-домен и через домен CDN: ответы
    должны совпасть. Настоящий пакет аплинка через запасной CDN проверяет
    awg-health на самом FRONT при применении.
    """
    origin = str(front_vars.get("front_origin_domain") or "")
    path = str(front_vars.get("front_xhttp_path") or "/")
    direct = http_status(f"https://{origin}{path}")
    if direct is None or direct >= 500:
        return (
            f"сам FRONT не ответил по HTTPS на {origin} (ответ: {direct if direct is not None else 'нет'}): "
            "сверить запасной CDN не с чем"
        )
    through = http_status(f"https://{domain}{path}")
    if through is None:
        return (
            f"{domain} не отвечает по HTTPS: ресурс CDN ещё не создан, не получил сертификат либо имя "
            "не указывает на CDN"
        )
    if through != direct:
        return (
            f"через {domain} приходит ответ {through}, а от самого FRONT - {direct}. Источником ресурса "
            f"CDN должен быть {origin} по HTTPS (заголовок Host и SNI - {origin}), кэширование "
            "пути VLESS выключено"
        )
    return ""


def served_certificate(domain: str, timeout: float = 10.0) -> dict | None:
    """Имена и остаток срока сертификата, который отдаёт домен; None - не прочитан."""
    try:
        with socket.create_connection((domain, 443), timeout=timeout) as raw, \
                ssl.create_default_context().wrap_socket(raw, server_hostname=domain) as sock:
            certificate = sock.getpeercert()
        names = [value.lower() for kind, value in certificate.get("subjectAltName", ()) if kind == "DNS"]
        days = int((ssl.cert_time_to_seconds(certificate["notAfter"]) - time.time()) // 86400)
    except (OSError, ValueError, KeyError):
        return None
    return {"names": names, "days": days}


def spare_domains_of(front_vars: dict, key: str = SPARE_CDN_KEY) -> list[str]:
    value = front_vars.get(key)
    return [str(item) for item in value if item] if isinstance(value, list) else []


def spare_domain_review(domain: str, production: Path, front_vars: dict) -> tuple[str, list[str]]:
    """Приёмка домена CDN: (почему не принят, замечания). Пустая причина - принят.

    Кроме ответа FRONT проверяется то, что связывает домены между собой: один
    сертификат на два домена каскада или общий регистрируемый домен позволяют
    закрыть оба сразу.
    """
    problem = cdn_domain_problem(domain, front_vars)
    if problem:
        return problem, []
    notes: list[str] = []
    others = [name for name in cascade_public_names(production) if name != domain]
    certificate = served_certificate(domain)
    if certificate is None:
        notes.append("сертификат прочитать не удалось: сверьте его в кабинете CDN")
    else:
        shared = [name for name in certificate["names"] if name in others]
        if shared:
            return (
                f"сертификат выдан сразу на {', '.join([domain, *shared])}: по нему видно, что домены "
                "принадлежат одному каскаду. Выпустите этому домену отдельный сертификат"
            ), []
        if certificate["days"] < SPARE_CDN_CERT_DAYS:
            return (
                f"сертификат истекает через {max(0, certificate['days'])} дн.: проверьте его продление в кабинете CDN"
            ), []
        foreign = [name for name in certificate["names"] if name not in (domain, f"*.{domain.split('.', 1)[-1]}")]
        if foreign:
            notes.append(f"в сертификате есть и другие имена ({', '.join(foreign[:3])}): лучше отдельный сертификат")
    relatives = [name for name in others if registered_domain(name) == registered_domain(domain)]
    if relatives:
        notes.append(
            f"общий домен {registered_domain(domain)} с {', '.join(relatives[:3])}: если закроют весь домен, "
            "перестанут работать все эти имена"
        )
    return "", notes


def cdn_front(production: Path) -> tuple[Path, dict]:
    """Переменные FRONT, который работает через CDN; без него запасные домены подключать некуда."""
    front_path = production / "group_vars" / "front.yml"
    if not front_path.is_file():
        fail(
            "Запасной CDN подключается к FRONT, а FRONT в каскаде нет. "
            "Сначала подключите его: ./deploy --resume --enable-front"
        )
    front_vars = load_yaml(front_path)
    if not front_vars.get("front_enabled"):
        fail("FRONT в inventory выключен: запасной CDN подключать некуда")
    if "cdn" not in (front_vars.get("front_access_modes") or []):
        fail(
            "Запасной CDN нужен FRONT, который работает через CDN. У этого FRONT только прямой "
            "доступ: основной CDN подключается при --enable-front."
        )
    return front_path, front_vars


def enable_spare_cdn(production: Path) -> bool:
    """Подключить запасной CDN к FRONT (docs/front-relay.md, «Запасной CDN»).

    Меняются только переменные FRONT в inventory: nginx и Xray на FRONT остаются
    как есть, новый домен попадает в клиентские профили. Сам ресурс CDN владелец
    создаёт у провайдера заранее.
    """
    front_path, front_vars = cdn_front(production)
    origin = str(front_vars.get("front_origin_domain") or "")
    current = spare_domains_of(front_vars)
    lines = [
        "Запасной CDN - ещё один ресурс CDN, у другого провайдера или на другом",
        f"домене, с тем же источником: {origin}. На FRONT для него ничего не",
        "меняется; его домен попадает в профили подписки:",
        "  -SPARE - этот каскад через запасной CDN, выбирается в приложении;",
        "  -AUTO  - основной CDN, затем запасной, затем резервные каскады.",
        "Ресурс CDN создайте у провайдера заранее: источник по HTTPS, заголовок",
        f"Host и SNI - {origin}, кэширование пути VLESS выключено.",
        "Холодный резерв: запасной CDN не входит в -AUTO, телефоны его не",
        "опрашивают, FRONT не шлёт через него проб. Через него не идёт ни одного",
        "запроса, пока вы сами не выберете профиль -SPARE.",
    ]
    if current:
        lines.append("Сейчас подключён: " + ", ".join(current[:SPARE_CDN_MAX]) + ".")
    if current[SPARE_CDN_MAX:]:
        lines.append("Ждут в очереди: " + ", ".join(current[SPARE_CDN_MAX:]) + ".")
    ui_panel("ЗАПАСНОЙ CDN", lines, "cyan")
    domains = list(current)
    if len(current) >= SPARE_CDN_LIST_MAX:
        print(f"Запасных доменов уже {len(current)}: больше не подключается. Можно изменить режим.")
    elif not current or prompt_bool("Добавить ещё один домен запасного CDN", False):
        while True:
            domain = prompt("Домен запасного CDN").strip().lower().rstrip(".")
            notes: list[str] = []
            problem = "уже подключён" if domain in current else spare_cdn_name_problem(domain, front_vars)
            if not problem:
                problem, notes = spare_domain_review(domain, production, front_vars)
            if not problem:
                for note in notes:
                    print(f"{domain}: {note}.")
                break
            print(f"Домен {domain or '(пусто)'} не принят: {problem}.")
            if prompt("Enter - ввести домен снова, «-» - остановиться, ничего не меняя", "").strip() == "-":
                print("Запасной CDN не подключён: inventory не изменён.")
                raise SystemExit(0)
        domains.append(domain)
    auto = prompt_bool(
        "Включить запасной CDN в профиль AUTO (нет - холодный резерв: только профиль -SPARE)",
        bool(front_vars.get("front_spare_cdn_auto", True)),
    )
    if domains == current and auto == bool(front_vars.get("front_spare_cdn_auto", True)):
        print("Запасной CDN уже подключён так: изменений нет.")
        return False
    store_spare_domains(front_vars, domains, [name for name in spare_domains_of(front_vars, SPARE_CDN_PREPARING_KEY)
                                              if name not in domains])
    front_vars["front_spare_cdn_auto"] = auto
    yaml_write(front_path, front_vars)
    queued = domains[SPARE_CDN_MAX:]
    inventory_updated(
        "Production inventory обновлён: запасной CDN " + ", ".join(domains[:SPARE_CDN_MAX])
        + (" войдёт в профили -AUTO и -SPARE" if auto else " в холодном резерве, только профиль -SPARE")
        + " после текущего deploy."
        + (f" В очереди: {', '.join(queued)}." if queued else "")
    )
    return True


def store_names(front_vars: dict, key: str, names: list[str]) -> None:
    """Записать список в переменные FRONT; пустой список в inventory не хранится."""
    if names:
        front_vars[key] = names
    else:
        front_vars.pop(key, None)


def store_spare_domains(front_vars: dict, domains: list[str], preparing: list[str]) -> None:
    store_names(front_vars, SPARE_CDN_KEY, domains)
    store_names(front_vars, SPARE_CDN_PREPARING_KEY, preparing)
    if not domains:
        front_vars.pop("front_spare_cdn_auto", None)


def disable_spare_cdn(production: Path) -> bool:
    """Отключить запасной CDN: его домены уходят из клиентских профилей."""
    front_path = production / "group_vars" / "front.yml"
    if not front_path.is_file():
        fail("FRONT в каскаде нет: отключать нечего")
    front_vars = load_yaml(front_path)
    if not front_vars.get("front_spare_cdn_domains"):
        print("Запасной CDN не подключён.")
        return False
    domains = ", ".join(spare_domains_of(front_vars))
    store_spare_domains(front_vars, [], spare_domains_of(front_vars, SPARE_CDN_PREPARING_KEY))
    yaml_write(front_path, front_vars)
    inventory_updated(
        f"Production inventory обновлён: запасной CDN ({domains}) отключён. Профили -SPARE исчезнут "
        "из подписок при их обновлении; ресурс CDN у провайдера удалите сами."
    )
    return True


# --- Запас доменов CDN (kalimera-deploy --domains, docs/front-relay.md) ---
#
# Домен закрывают быстрее, чем владелец успевает подготовить новый. Поэтому домены
# готовятся заранее и ждут в очереди: первые два из front_spare_cdn_domains стоят в
# профилях, следующие занимают освободившееся место. Команды меняют только
# inventory; ключ провайдера DNS для этих доменов не нужен и не используется.


def domain_places(front_vars: dict) -> list[tuple[str, str, str]]:
    """(домен, место, состояние) для всех доменов CDN каскада, по порядку замены."""
    auto = bool(front_vars.get("front_spare_cdn_auto", True))
    rows = [(str(front_vars.get("front_cdn_domain") or ""), "основной", "в профиле")]
    for position, name in enumerate(spare_domains_of(front_vars)):
        if position < SPARE_CDN_MAX:
            rows.append((name, "запасной", "в профиле" if auto else "в профиле, холодный резерв"))
        else:
            rows.append((name, f"в очереди, {position - SPARE_CDN_MAX + 1}-й", "готов"))
    rows += [(name, "-", "готовится") for name in spare_domains_of(front_vars, SPARE_CDN_PREPARING_KEY)]
    rows += [(name, "-", "заблокирован") for name in spare_domains_of(front_vars, SPARE_CDN_RETIRED_KEY)]
    return rows


def domains_list(production: Path) -> None:
    """Показать домены CDN и их место (kalimera-deploy --domains). Спрашивает только FRONT."""
    _front_path, front_vars = cdn_front(production)
    front_vars, note = domains_in_force(front_vars)
    ui = kalimera_ui()
    ui.out(ui.section("ДОМЕНЫ CDN") + ui.table(["Домен", "Место", "Состояние"], [list(row) for row in domain_places(front_vars)]))
    if note:
        ui.out(ui.note("INFO", note))
    ready = spare_domains_of(front_vars)[SPARE_CDN_MAX:]
    if ready:
        ui.out(ui.note("OK", f"готовых доменов в очереди: {len(ready)}"))
    else:
        ui.out(ui.note("INFO", "очередь пуста: если домен закроют, заменить его будет нечем"))
    print("Проверить домены: kalimera-deploy --domains check. Какие из них работают у телефонов: kalimera-domains")
    print("Добавить домен: kalimera-deploy --domains add ДОМЕН")
    if ready:
        print("Заменить закрытый домен готовым, без deploy: vless-user domains replace ДОМЕН")


def exit_tunnel_interface(production: Path) -> str:
    """Интерфейс туннеля, через который ENTRY выпускает зарубежный трафик; пусто - его здесь нет."""
    entry_path = production / "group_vars" / "entry.yml"
    entry_vars = load_yaml(entry_path) if entry_path.is_file() else {}
    table = str(entry_vars.get("entry_exit_table") or 100)
    if not table.isdigit():
        return ""
    try:
        listing = subprocess.run(["ip", "-4", "route", "show", "table", table], capture_output=True, text=True,
                                 timeout=10, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    found = re.search(r"(?m)^default\b.*?\bdev (awg[0-9a-z-]{1,12})\b", listing)
    return found.group(1) if found else ""


def answers_from_abroad(domain: str, interface: str) -> bool | None:
    """Отвечает ли домен через туннель EXIT; None - проверить отсюда нельзя."""
    if not interface:
        return None
    try:
        result = subprocess.run(
            ["curl", "-4", "-sS", "-o", "/dev/null", "--connect-timeout", "6", "--max-time", "10",
             "-w", "%{http_code}", "--interface", interface, f"https://{domain}/"],
            capture_output=True, text=True, timeout=20, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    # 45 - привязать соединение к интерфейсу не разрешено: проверки не было.
    if result.returncode == 45:
        return None
    return result.returncode == 0 and re.fullmatch(r"[1-4][0-9]{2}", result.stdout.strip()) is not None


def domains_check(production: Path) -> bool:
    """Проверить все домены CDN каскада (kalimera-deploy --domains check). Ничего не меняет.

    False - не проходит проверку домен, который уже стоит в профиле или в очереди.
    """
    _front_path, front_vars = cdn_front(production)
    front_vars, front_note = domains_in_force(front_vars)
    places = [row for row in domain_places(front_vars) if row[2] != "заблокирован"]
    interface = exit_tunnel_interface(production)
    print("Проверяю домены CDN...")

    def review(name: str) -> tuple:
        problem, notes = spare_domain_review(name, production, front_vars)
        return problem, notes, answers_from_abroad(name, interface)

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(review, [name for name, _place, _state in places]))
    ui = kalimera_ui()
    ui.out(ui.section("ПРОВЕРКА ДОМЕНОВ CDN"))
    if front_note:
        ui.out(ui.note("INFO", front_note))
    healthy = True
    for (name, place, state), (problem, notes, abroad) in zip(places, results):
        title = f"{name} ({state if place == '-' else place})"
        if problem:
            preparing = state == "готовится"
            healthy = healthy and preparing
            ui.out(ui.note("INFO" if preparing else "WARN", f"{title}: {problem}"))
        elif state == "готовится":
            ui.out(ui.note("OK", f"{title}: проверку проходит. Поставить в очередь: kalimera-deploy --domains add {name}"))
        else:
            ui.out(ui.note("OK", f"{title}: ведёт на этот FRONT" + ("" if abroad is None else
                           ", из-за рубежа отвечает" if abroad else ", из-за рубежа не отвечает")))
        for note in notes:
            ui.out(ui.note("INFO", f"{name}: {note}"))
    print("Срок регистрации этих доменов раз в сутки проверяет FRONT: cascade-check.")
    return healthy


def domains_add(production: Path, typed: str = "") -> bool:
    """Принять домен в запас (kalimera-deploy --domains add). True - inventory изменён."""
    front_path, front_vars = cdn_front(production)
    domains, preparing = spare_domains_of(front_vars), spare_domains_of(front_vars, SPARE_CDN_PREPARING_KEY)
    if not typed:
        origin = str(front_vars.get("front_origin_domain") or "")
        ui_panel("НОВЫЙ ДОМЕН CDN", [
            "Домен нужен отдельный, не похожий на остальные, со своим ресурсом CDN и",
            f"своим сертификатом. Источник ресурса - {origin} по HTTPS, заголовок Host",
            f"и SNI - {origin}, кэширование пути VLESS выключено. Запись DNS домена -",
            "CNAME на CDN, без проксирования у провайдера DNS.",
        ], "cyan")
        typed = prompt("Домен")
    domain = typed.strip().lower().rstrip(".")
    problem = spare_cdn_name_problem(domain, front_vars)
    if problem:
        fail(f"Домен {domain or '(пусто)'} не принят: {problem}.")
    if domain in domains:
        print(f"{domain} уже принят: {dict((name, place) for name, place, _state in domain_places(front_vars))[domain]}.")
        return False
    if len(domains) >= SPARE_CDN_LIST_MAX:
        fail(f"В запасе уже {len(domains)} доменов: сначала уберите лишний, kalimera-deploy --domains remove ДОМЕН")
    problem, notes = spare_domain_review(domain, production, front_vars)
    for note in notes:
        print(f"{domain}: {note}.")
    if problem:
        print(f"Проверку {domain} пока не проходит: {problem}.")
        if domain in preparing:
            print("Он остаётся в состоянии «готовится».")
            return False
        if len(preparing) >= SPARE_CDN_LIST_MAX or not prompt_bool("Записать его как «готовится», чтобы проверить позже", True):
            print("Домен не записан: inventory не изменён.")
            return False
        store_spare_domains(front_vars, domains, [*preparing, domain])
        yaml_write(front_path, front_vars)
        print(f"{domain} записан как «готовится». Когда CDN будет настроен: kalimera-deploy --domains add {domain}")
        return True
    domains.append(domain)
    store_spare_domains(front_vars, domains, [name for name in preparing if name != domain])
    retired = [name for name in spare_domains_of(front_vars, SPARE_CDN_RETIRED_KEY) if name != domain]
    store_names(front_vars, SPARE_CDN_RETIRED_KEY, retired)
    yaml_write(front_path, front_vars)
    if len(domains) > SPARE_CDN_MAX:
        print(f"{domain} принят: готов, {len(domains) - SPARE_CDN_MAX}-й в очереди.")
    else:
        print(f"{domain} принят: запасных доменов в профилях меньше двух, поэтому он войдёт в них сразу.")
    print("Передать список на FRONT: kalimera-deploy --resume")
    return True


def domains_remove(production: Path, typed: str) -> bool:
    """Убрать домен из запаса (kalimera-deploy --domains remove). True - inventory изменён."""
    front_path, front_vars = cdn_front(production)
    domain = typed.strip().lower().rstrip(".")
    domains, preparing = spare_domains_of(front_vars), spare_domains_of(front_vars, SPARE_CDN_PREPARING_KEY)
    if domain == str(front_vars.get("front_cdn_domain") or ""):
        fail(f"{domain} - основной домен CDN этого FRONT: из запаса его не убрать")
    if domain in preparing:
        store_spare_domains(front_vars, domains, [name for name in preparing if name != domain])
        yaml_write(front_path, front_vars)
        print(f"{domain} убран: он только готовился, на серверах ничего не меняется.")
        return True
    retired = spare_domains_of(front_vars, SPARE_CDN_RETIRED_KEY)
    if domain in retired:
        store_names(front_vars, SPARE_CDN_RETIRED_KEY, [name for name in retired if name != domain])
        yaml_write(front_path, front_vars)
        print(f"{domain} убран из списка заблокированных: на серверах ничего не меняется.")
        return True
    if domain not in domains:
        fail(f"Домена {domain or '(пусто)'} в запасе нет. Список: kalimera-deploy --domains")
    if domains.index(domain) < SPARE_CDN_MAX:
        following = domains[SPARE_CDN_MAX] if len(domains) > SPARE_CDN_MAX else ""
        print(f"{domain} стоит в профилях телефонов. " + (
            f"Его место займёт {following}." if following else "Готового домена на его место нет."))
        if not prompt_bool("Убрать его из профилей", False):
            print("Ничего не изменено.")
            return False
    domains.remove(domain)
    store_spare_domains(front_vars, domains, preparing)
    yaml_write(front_path, front_vars)
    print(f"{domain} убран из запаса. Передать список на FRONT: kalimera-deploy --resume")
    print("Ресурс CDN у провайдера удалите, когда телефоны обновят подписку: она обновляется раз в час.")
    return True


def front_domain_order() -> dict | None:
    """Какие домены CDN FRONT использует сейчас (vless-user domains --json); None - узнать нельзя."""
    if not REMOTE_COMMAND_PATH.is_file():
        return None
    try:
        result = subprocess.run(
            [str(REMOTE_COMMAND_PATH), "call", "--tier", "open", "--", "front", "vless-user", "domains", "--json"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False)
        document = json.loads(result.stdout) if result.returncode == 0 else None
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    if not isinstance(document, dict):
        return None
    lists = {key: document.get(key) for key in ("order", "retired")}
    if any(not isinstance(value, list) or not all(isinstance(name, str) for name in value) for value in lists.values()):
        return None
    # Без признака «порядок изменён на FRONT» ответ лишь повторяет прежний inventory.
    return {**lists, "changed": document.get("changed") is True}


def domains_kept_on_front(front_vars: dict) -> bool:
    """Мог ли FRONT сам поменять домены местами: есть канал через CDN и запасные домены."""
    return bool("cdn" in (front_vars.get("front_access_modes") or []) and front_vars.get("front_cdn_domain")
                and spare_domains_of(front_vars))


def with_front_domains(front_vars: dict, current: dict | None) -> dict | None:
    """Переменные FRONT с порядком доменов, который действует на нём; None - inventory менять не с чего.

    От FRONT берётся только порядок доменов, которые уже есть в inventory: имён,
    которых владелец не принимал, оттуда не добавить. И только когда порядок
    изменён на самом FRONT (vless-user domains replace или restore). Иначе он
    отвечает порядком из прежнего inventory, и смена основного домена, которую
    владелец записал в inventory сам, отменялась бы каждым запуском.
    """
    if current is None or not current["changed"]:
        return None
    main = str(front_vars.get("front_cdn_domain") or "")
    known = [main, *spare_domains_of(front_vars)]
    retired = [name for name in current["retired"] if name in known]
    order = [name for name in dict.fromkeys(current["order"]) if name in known and name not in retired]
    # Основной домен, которого FRONT не знает, владелец сменил в inventory после замены.
    if main not in order and main not in retired:
        order.insert(0, main)
    # Домены, которых FRONT ещё не получил, остаются в конце очереди.
    order += [name for name in known if name not in order and name not in retired]
    if not order or order == known:
        return None
    updated = {**front_vars, "front_cdn_domain": order[0]}
    if front_vars.get("front_client_domain") == main:
        updated["front_client_domain"] = order[0]
    store_spare_domains(updated, order[1:], spare_domains_of(front_vars, SPARE_CDN_PREPARING_KEY))
    store_names(updated, SPARE_CDN_RETIRED_KEY,
                list(dict.fromkeys([*spare_domains_of(front_vars, SPARE_CDN_RETIRED_KEY), *retired])))
    return updated


def domains_in_force(front_vars: dict) -> tuple[dict, str]:
    """Домены, как они стоят на FRONT сейчас, и замечание к показу; inventory не меняется."""
    if not domains_kept_on_front(front_vars) or not REMOTE_COMMAND_PATH.is_file():
        return front_vars, ""
    current = front_domain_order()
    if current is None:
        return front_vars, "FRONT не сообщил, какие домены стоят в профилях сейчас: места показаны по inventory"
    updated = with_front_domains(front_vars, current)
    if updated is None:
        return front_vars, ""
    return updated, "домены заменены на самом FRONT; в inventory это запишет kalimera-deploy --resume"


def settle_replaced_domains(production: Path) -> bool:
    """Записать в inventory замену домена, сделанную на FRONT (vless-user domains replace).

    FRONT меняет домен в профилях сам, без deploy. Остальному каскаду - проверкам и
    DNS на ENTRY, nginx на FRONT - новый набор передаёт это применение. True -
    inventory изменён.
    """
    front_path = production / "group_vars" / "front.yml"
    front_vars = load_yaml(front_path) if front_path.is_file() else {}
    if not domains_kept_on_front(front_vars):
        return False
    updated = with_front_domains(front_vars, front_domain_order())
    if updated is None:
        return False
    yaml_write(front_path, updated)
    before = spare_domains_of(front_vars, SPARE_CDN_RETIRED_KEY)
    retired = [name for name in spare_domains_of(updated, SPARE_CDN_RETIRED_KEY) if name not in before]
    main = updated["front_cdn_domain"]
    if retired:
        print("Записываю в inventory замену доменов CDN, сделанную на FRONT: "
              f"{', '.join(retired)} больше не используется, основной домен - {main}.")
    else:
        print(f"Записываю в inventory порядок доменов CDN, который действует на FRONT: основной - {main}.")
    return True


def front_values_for_servers(production: Path) -> dict:
    """Переменные FRONT без списков, которых серверы не читают: «готовится» и «заблокирован»."""
    path = production / "group_vars" / "front.yml"
    values = load_yaml(path) if path.is_file() else {}
    return {key: value for key, value in values.items() if key not in (SPARE_CDN_PREPARING_KEY, SPARE_CDN_RETIRED_KEY)}


def remember_domains_written(state_root: Path | None, production: Path, before: str, served: dict) -> None:
    """Запись команды --domains не должна запирать каскад, пока не отвечает один из серверов.

    Команда меняет inventory вне применения. Без отметки запуск без недоступного
    сервера (--skip-unreachable) и замена другого EXIT отказывали бы: «в inventory
    есть изменения, которые ещё не применены». Ключей в этой записи нет. Поэтому
    список «готовится», которого серверы не читают, считается применённым, а
    принятый или убранный домен - тем, что оставил остановленный обычный запуск.
    before и served - отпечаток inventory и переменные FRONT до команды.
    """
    if state_root is None or cascade_state.inventory_digest(production) == before:
        return
    if (pending_replacement(state_root) or {}).get("inventory") == before:
        remember_replacement(state_root, production)
    if cascade_state.inventory_is_applied(state_root, before) and front_values_for_servers(production) == served:
        cascade_state.remember_settled(state_root, production)
    else:
        remember_stopped_run(state_root, production, before, deferrable=True, plain=True)


def run_domains_command(production: Path, words: list[str], state_root: Path | None = None) -> bool:
    """kalimera-deploy --domains [list|add|check|remove]; False - есть неисправный домен."""
    action = words[0] if words else "list"
    if action == "check":
        return domains_check(production)
    if action not in ("add", "remove"):
        domains_list(production)
        return True
    before, served = cascade_state.inventory_digest(production), front_values_for_servers(production)
    try:
        # Места доменов берутся с FRONT: замена, сделанная на нём, могла поставить в
        # профили домен, который по inventory ещё ждёт в очереди.
        if not front_restore_unfinished(state_root):
            settle_replaced_domains(production)
        if action == "add":
            domains_add(production, words[1] if len(words) > 1 else "")
        else:
            domains_remove(production, words[1])
    finally:
        remember_domains_written(state_root, production, before, served)
    return True


# --- Запасной профиль AmneziaWG с именем вместо адреса (docs/operations.md) ---
#
# Облако меняет адрес ENTRY целиком: прежний пропадает сразу, и все профили с
# адресом перестают работать. Профиль с именем раздаётся заранее: после смены
# адреса меняется одна A-запись, а на устройстве профиль выключают и включают.
# Ключи у обоих профилей одни, отличается только строка Endpoint.

NAMED_PROFILE_KEY = "entry_client_endpoint_name"
# Сколько раз и с какой паузой искать имя, которое установщик только что создал.
NAMED_RECORD_ATTEMPTS = 4
NAMED_RECORD_PAUSE_SECONDS = 4


def controller_state_dir() -> Path:
    return Path.home() / ".local" / "share" / "awg-iac" / "production"


def entry_public_address(production: Path) -> str:
    """Публичный IPv4 ENTRY по inventory; пустая строка - адреса в нём нет, только имя.

    Адрес, по которому подключаются клиенты, может быть записан именем. Тогда
    берётся тот, с которого ENTRY приходит на остальные серверы: он всегда
    записан цифрами.
    """
    hosts_path = production / "hosts.yml"
    if not hosts_path.is_file():
        return ""
    hosts = load_yaml(hosts_path).get("all", {}).get("children", {}).get("entry", {}).get("hosts", {})
    variables = next(iter(hosts.values()), None) if isinstance(hosts, dict) else None
    variables = variables if isinstance(variables, dict) else {}
    groups = {}
    for group in ("entry", "exit"):
        path = production / "group_vars" / f"{group}.yml"
        groups[group] = load_yaml(path) if path.is_file() else {}
    for value in (
        groups["entry"].get("entry_public_endpoint"),
        groups["exit"].get("security_interserver_peer_ipv4"),
        variables.get("runtime_secrets_advertise_ipv4"),
        variables.get("ansible_host"),
    ):
        with contextlib.suppress(ValueError):
            address = ipaddress.IPv4Address(str(value or ""))
            if address.is_global:
                return str(address)
    return ""


def cascade_public_names(production: Path) -> list[str]:
    """Имена каскада, которые видны снаружи: с ними запасному профилю нельзя делить домен."""
    names: list[str] = []
    front_path = production / "group_vars" / "front.yml"
    front_vars = load_yaml(front_path) if front_path.is_file() else {}
    for key in ("front_origin_domain", "front_direct_domain", "front_cdn_domain"):
        names.append(str(front_vars.get(key) or ""))
    names += spare_domains_of(front_vars) + spare_domains_of(front_vars, SPARE_CDN_PREPARING_KEY)
    names += [name for name, what, _address in cascade_dns_names(production) if what != NAMED_PROFILE_TITLE]
    entry_path = production / "group_vars" / "entry.yml"
    names.append(str((load_yaml(entry_path) if entry_path.is_file() else {}).get("entry_public_endpoint") or ""))
    found: list[str] = []
    for name in names:
        name = name.strip().lower().rstrip(".")
        if name and name not in found and _DOMAIN_RE.match(name) and not re.fullmatch(r"[0-9.]+", name):
            found.append(name)
    return found


def registered_domain(name: str) -> str:
    """Домен, который регистрирует владелец: две последние части имени, а в зонах вида co.uk - три.

    Полного списка таких зон у установщика нет: по этой оценке он только предупреждает.
    """
    labels = name.split(".")
    second_level = {"ac", "co", "com", "edu", "gov", "go", "ne", "net", "or", "org"}
    shared_zone = len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in second_level
    return ".".join(labels[-3:] if shared_zone else labels[-2:])


def named_record_problem(name: str, address: str) -> str:
    """Почему по имени нельзя подключиться к ENTRY; пустая строка - имя указывает на него."""
    def found(family: int) -> set[str]:
        try:
            return {str(item[4][0]) for item in socket.getaddrinfo(name, None, family)}
        except (OSError, UnicodeError):
            return set()

    addresses = found(socket.AF_INET)
    if not addresses:
        return (
            "имя не находится: записи нет либо домен ещё не подключён к провайдеру DNS. Если запись "
            "создана только что, подождите несколько минут: этот сервер мог запомнить прежний ответ"
        )
    if addresses != {address}:
        return (
            f"имя указывает на {', '.join(sorted(addresses))}, а адрес ENTRY - {address}. Нужна одна "
            "A-запись, без проксирования"
        )
    if found(socket.AF_INET6):
        return (
            "у имени есть и запись AAAA: устройство может выбрать IPv6, а клиентов ENTRY принимает по "
            "IPv4. Удалите её"
        )
    return ""


def named_record_taken(state_root: Path, vault_password: Path, name: str, address: str) -> str:
    """Занято ли имя чужой записью: её адрес; пустая строка - свободно или узнать нельзя.

    Установщик не переписывает запись, которую не создавал: ею может
    пользоваться что-то другое.
    """
    status = dns_api_status(state_root)
    if status is None:
        return ""
    try:
        client = dns_client(load_dns_token(state_root, vault_password))
        zone = dns_zone_for(client, status, name)
        records = client.a_records(zone, name) if zone is not None else []
    except (dns_api.DnsApiError, ValueError):
        # Причину назовёт dns_point: она выполняется следующей.
        return ""
    return ", ".join(record.content for record in records if record.content != address)


def settle_named_record(state_root: Path, vault_password: Path, name: str, address: str) -> None:
    """Добиться, чтобы имя указывало на ENTRY: ключом API либо руками владельца."""
    problem = ""
    checked = dns_point(state_root, vault_password, name, address, "Запасной профиль")
    if checked:
        for attempt in range(NAMED_RECORD_ATTEMPTS):
            time.sleep(NAMED_RECORD_PAUSE_SECONDS if attempt else 0)
            problem = named_record_problem(name, address)
            if not problem:
                break
    else:
        # Имя не ищется, пока записи нет: резолвер этого сервера запомнил бы, что
        # имени не существует, и ещё долго отвечал бы так же.
        print(
            f"Создайте у провайдера DNS A-запись: {name} → {address}. Без проксирования (у Cloudflare - "
            "серое облако, «DNS only»), срок хранения 60 секунд или наименьший."
        )
    while problem or not checked:
        if checked:
            print(f"Имя {name} не готово: {problem}.")
        answer = prompt(
            "Enter - запись готова, проверить; «+» - продолжить без проверки; «-» - остановиться, ничего "
            "не меняя", "",
        ).strip()
        if answer == "-":
            print("Запасной профиль не включён: inventory не изменён.")
            raise SystemExit(0)
        if answer == "+":
            print(f"Имя {name} не проверено: до проверки запасной профиль может не подключаться.")
            break
        problem, checked = named_record_problem(name, address), True
    else:
        print(f"Имя {name} указывает на ENTRY ({address}).")


def ask_named_endpoint(production: Path, state_root: Path, vault_password: Path, address: str) -> str:
    """Спросить имя для запасного профиля; случайную часть предлагает установщик."""
    public_names = cascade_public_names(production)
    while True:
        domain = prompt("Домен, в котором будет имя (отдельный, вида example.net)").strip().lower().rstrip(".")
        if not _DOMAIN_RE.match(domain) or re.fullmatch(r"[0-9.]+", domain):
            print("Нужно доменное имя вида example.net.")
            continue
        name = prompt(
            "Имя для профиля (Enter - случайное)", f"{secrets.token_hex(4)}.{domain}"
        ).strip().lower().rstrip(".")
        if not _DOMAIN_RE.match(name) or not name.endswith(f".{domain}"):
            print(f"Имя должно лежать в домене {domain}, например a1b2c3.{domain}.")
            continue
        if name in public_names:
            print(f"{name} уже служит каскаду: запасному профилю нужно своё имя.")
            continue
        shared = [other for other in public_names if registered_domain(other) == registered_domain(name)]
        if shared and not prompt_bool(
            f"В домене {registered_domain(name)} уже есть имена каскада ({', '.join(shared)}): кто знает "
            "их, легче найдёт и ENTRY, а блокировка домена закроет всё сразу. Всё равно взять этот домен",
            False,
        ):
            continue
        taken = named_record_taken(state_root, vault_password, name, address)
        if taken:
            print(f"Имя {name} занято: его A-запись указывает на {taken}. Возьмите другое имя.")
            continue
        return name


def enable_named_profile(production: Path, vault_password: Path) -> bool:
    """Включить запасной профиль AmneziaWG с именем; повторный запуск проверяет запись или меняет имя.

    В inventory меняется одна переменная ENTRY: сервер, ключи и порты остаются
    прежними, новую строку Endpoint подставляет vpn-user export --domain.
    """
    entry_path = production / "group_vars" / "entry.yml"
    if not entry_path.is_file():
        fail("Не найдены переменные ENTRY в production inventory")
    entry_vars = load_yaml(entry_path)
    address = entry_public_address(production)
    if not address:
        fail("В inventory нет публичного IPv4-адреса ENTRY: имени не на что указывать")
    current = str(entry_vars.get(NAMED_PROFILE_KEY) or "")
    lines = [
        "Второй профиль для тех же устройств: ключи те же, но вместо адреса ENTRY",
        "в нём имя. Когда облако сменит адрес, профили с адресом перестанут",
        "работать все сразу, а в этом достаточно изменить одну запись DNS. Поэтому",
        "раздать его нужно заранее. Основным остаётся профиль с адресом: он",
        "работает без DNS. Включают всегда только один из двух.",
        "Кто знает имя, узнаёт и новый адрес: имя случайное, домен отдельный от",
        "доменов FRONT и CDN, больше нигде оно не нужно.",
        f"Имя укажет на {address}, без проксирования.",
    ]
    if current:
        lines.append(f"Сейчас включён с именем {current}.")
    ui_panel("ЗАПАСНОЙ ПРОФИЛЬ AMNEZIAWG С ИМЕНЕМ", lines, "cyan")
    state_root = controller_state_dir()
    name = current
    if not current or not prompt_bool(
        "Оставить это имя и проверить запись (нет - взять новое: выданные профили с прежним именем "
        "придётся заменить)", True,
    ):
        name = ask_named_endpoint(production, state_root, vault_password, address)
    with dns_changes_follow_the_command():
        settle_named_record(state_root, vault_password, name, address)
    if name == current:
        print("Запасной профиль уже включён с этим именем: inventory не изменён.")
        return False
    if STAGED_RUN is not None:
        STAGED_RUN.dns_names.append(name)
    entry_vars[NAMED_PROFILE_KEY] = name
    yaml_write(entry_path, entry_vars)
    inventory_updated(
        f"Production inventory обновлён: запасной профиль AmneziaWG с именем {name} выдаёт команда "
        "vpn-user export ИМЯ --domain после текущего deploy."
    )
    return True


def disable_named_profile(production: Path) -> bool:
    """Выключить запасной профиль с именем: vpn-user его больше не выдаёт."""
    entry_path = production / "group_vars" / "entry.yml"
    entry_vars = load_yaml(entry_path) if entry_path.is_file() else {}
    name = str(entry_vars.get(NAMED_PROFILE_KEY) or "")
    if not name:
        print("Запасной профиль AmneziaWG с именем не включён.")
        return False
    entry_vars.pop(NAMED_PROFILE_KEY, None)
    yaml_write(entry_path, entry_vars)
    inventory_updated(
        f"Production inventory обновлён: запасной профиль с именем {name} выключен. Уже выданные профили "
        f"с этим именем работают, пока цела A-запись {name}: удалите её у провайдера DNS сами."
    )
    return True


# --- Аварийный канал через бакет S3 (docs/bucket-channel.md) ---

BUCKET_PROGRAM = Path(__file__).resolve().parents[2] / "roles" / "front" / "files" / "kalimera-bucket.py"
_BUCKET_MODULE = None
BUCKET_VAULT_KEYS = ("vault_front_bucket_key_id", "vault_front_bucket_secret")
BUCKET_FRONT_KEYS = (
    "front_bucket_enabled", "front_bucket_endpoint", "front_bucket_region", "front_bucket_name",
    "front_bucket_folder", "front_bucket_wake",
)
# Вид адреса бакета установщик не спрашивает: его задают в inventory для хранилища,
# которое не принимает адрес с именем бакета в пути. При отключении канала он
# убирается вместе с остальным: следующее хранилище может быть другим.
BUCKET_PATH_STYLE_KEY = "front_bucket_path_style"
_BUCKET_ENDPOINT_RE = re.compile(r"^https://[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?$")
_BUCKET_REGION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
_BUCKET_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_BUCKET_KEY_ID_RE = re.compile(r"^[A-Za-z0-9_+/=.-]{4,128}$")
# Что владелец должен знать до подключения канала (docs/bucket-channel.md).
BUCKET_NOTICE = [
    "Аварийный канал - VLESS через бакет S3. Телефон и FRONT не соединяются",
    "друг с другом: оба пишут объекты в бакет и читают их. Это последний",
    "резерв на случай, когда недоступны и CDN, и прямой адрес FRONT, а само",
    "хранилище открыто. Канал медленнее CDN.",
    "Холодный резерв: канал настроен целиком, но служба на FRONT остановлена",
    "и к хранилищу не обращается. Включить: vless-user bucket on на FRONT",
    "(с ENTRY: kalimera-on front vless-user bucket on), выключить: off.",
    "Пока канал включён, FRONT опрашивает хранилище несколько раз в секунду:",
    "там, где запросы платные, это стоит денег. Правила некоторых облаков",
    "запрещают проксирование через их сервисы: бакет могут заблокировать",
    "вместе с учётной записью.",
    "Бакет создайте заранее, лучше в учётной записи, где нет FRONT и CDN.",
    "Ключ доступа должен давать права только на этот бакет: он же попадает",
    "в профили -BUCKET на устройствах.",
]


def bucket_program():
    """Программа kalimera-bucket из выпуска как модуль: клиент S3 тот же, что на FRONT."""
    global _BUCKET_MODULE
    if _BUCKET_MODULE is None:
        spec = importlib.util.spec_from_file_location("kalimera_bucket", BUCKET_PROGRAM)
        if spec is None or spec.loader is None:
            fail(f"Не найдена программа канала через бакет: {BUCKET_PROGRAM}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _BUCKET_MODULE = module
    return _BUCKET_MODULE


def bucket_storage_problem(endpoint: str, region: str, name: str, folder: str, key_id: str, secret: str,
                           path_style: bool = True) -> str:
    """Почему бакет не годится каналу; пустая строка - годится.

    Три запроса с этого сервера: запись пустого объекта в папку канала, список
    папки и удаление объекта. Так проверяются адрес, регион, имя бакета и все
    права ключа, которые нужны каналу.
    """
    program = bucket_program()
    try:
        bucket = program.Bucket(endpoint, region, name, key_id, secret, path_style)
        try:
            program.probe(bucket, folder)
        finally:
            bucket.close()
    except program.StorageError as error:
        return str(error)
    return ""


def prompt_bucket_storage() -> tuple[str, str, str, str, str]:
    """Адрес хранилища, регион, бакет и ключ доступа; проверка вида, как у роли front."""
    endpoint = prompt("Адрес хранилища (например https://storage.yandexcloud.net)").strip().rstrip("/")
    if not _BUCKET_ENDPOINT_RE.fullmatch(endpoint):
        fail("Адрес хранилища: https://имя-сервера без пути, например https://storage.yandexcloud.net")
    region = prompt("Регион хранилища (например ru-central1)").strip()
    if not _BUCKET_REGION_RE.fullmatch(region):
        fail("Регион хранилища: латинские буквы, цифры и дефис, например ru-central1")
    name = prompt("Имя бакета").strip()
    if not _BUCKET_NAME_RE.fullmatch(name):
        fail("Имя бакета: строчные латинские буквы, цифры, точка и дефис, от 3 до 63 знаков")
    key_id = prompt("Идентификатор ключа доступа").strip()
    if not _BUCKET_KEY_ID_RE.fullmatch(key_id):
        fail("Идентификатор ключа доступа пуст или содержит пробелы")
    secret = prompt_secret("Секретный ключ (ввод скрыт): ").strip()
    if not secret or len(secret) > 512 or any(ord(char) < 33 or ord(char) == 127 for char in secret):
        fail("Секретный ключ пуст или содержит пробелы и управляющие знаки")
    return endpoint, region, name, key_id, secret


def enable_bucket_channel(production: Path, vault_password: Path) -> bool:
    """Подключить аварийный канал через бакет; повторный запуск меняет бакет, ключ или режим.

    Меняются переменные FRONT в inventory и ключ доступа в Vault. Канал после
    применения остаётся в холодном резерве: включает его владелец командой
    vless-user bucket on. Без терминала команда отказывает: ключ спрашивается у
    владельца.
    """
    front_path = production / "group_vars" / "front.yml"
    if not front_path.is_file():
        fail(
            "Канал через бакет работает на FRONT, а FRONT в каскаде нет. "
            "Сначала подключите его: ./deploy --resume --enable-front"
        )
    front_vars = load_yaml(front_path)
    if not front_vars.get("front_enabled"):
        fail("FRONT в inventory выключен: канал через бакет подключать некуда")
    if front_vars.get("front_vless_encryption_enabled", True) is False:
        fail(
            "Каналу через бакет нужен VLESS Encryption, а он выключен (front_vless_encryption_enabled: "
            "false): без него хранилище видело бы трафик. Уберите эту строку из group_vars/front.yml"
        )
    if not stdin_is_terminal():
        fail(
            "Канал через бакет подключается только в терминале: установщик спрашивает ключ доступа к "
            "бакету. Запустите: kalimera-deploy --resume --enable-bucket-channel"
        )
    already = bool(front_vars.get("front_bucket_enabled"))
    lines = list(BUCKET_NOTICE)
    if already:
        lines.append(
            f"Сейчас подключён бакет {front_vars.get('front_bucket_name')} "
            f"({front_vars.get('front_bucket_endpoint')})."
        )
    ui_panel("АВАРИЙНЫЙ КАНАЛ ЧЕРЕЗ БАКЕТ", lines, "yellow")
    if not already and not prompt_bool("Подключить аварийный канал через бакет", False):
        print("Канал через бакет не подключён: inventory не изменён.")
        raise SystemExit(0)
    values = {key: front_vars.get(key) for key in BUCKET_FRONT_KEYS}
    vault_updates: dict[str, object] = {}
    if not already or prompt_bool("Заменить бакет и ключ доступа", False):
        endpoint, region, name, key_id, secret = prompt_bucket_storage()
        # Папка в бакете своя у каждого каскада: два каскада в одном бакете не
        # читают объекты друг друга. При замене бакета она остаётся прежней.
        folder = str(front_vars.get("front_bucket_folder") or "") or f"assets/{secrets.token_hex(4)}"
        if prompt_bool("Проверить бакет и ключ сейчас с этого сервера (запись, список, удаление)", True):
            while True:
                # Проверка идёт тем же видом адреса, которым будут пользоваться FRONT и устройства.
                problem = bucket_storage_problem(
                    endpoint, region, name, folder, key_id, secret,
                    path_style=front_vars.get(BUCKET_PATH_STYLE_KEY, True) is not False,
                )
                if not problem:
                    print("Бакет проверен: ключ пишет, читает список и удаляет.")
                    break
                print(f"Бакет не прошёл проверку: {problem}.")
                answer = prompt(
                    "Enter - ввести бакет и ключ снова, «+» - подключить без проверки, "
                    "«-» - остановиться, ничего не меняя", "",
                ).strip()
                if answer == "-":
                    print("Канал через бакет не подключён: inventory не изменён.")
                    raise SystemExit(0)
                if answer == "+":
                    break
                endpoint, region, name, key_id, secret = prompt_bucket_storage()
        values.update({
            "front_bucket_endpoint": endpoint, "front_bucket_region": region, "front_bucket_name": name,
            "front_bucket_folder": folder,
        })
        vault_updates = {BUCKET_VAULT_KEYS[0]: key_id, BUCKET_VAULT_KEYS[1]: secret}
    knock = prompt_bool(
        "Включать канал «стуком» телефона (нет - только командой: в холодном резерве FRONT к "
        "хранилищу не обращается совсем)",
        front_vars.get("front_bucket_wake") == "knock",
    )
    values.update({"front_bucket_enabled": True, "front_bucket_wake": "knock" if knock else "manual"})
    vault_changed = update_production_vault(production, vault_password, vault_updates) if vault_updates else False
    vars_changed = any(front_vars.get(key) != value for key, value in values.items())
    if not vars_changed and not vault_changed:
        print("Канал через бакет уже подключён так: изменений нет.")
        return False
    if vars_changed:
        front_vars.update(values)
        yaml_write(front_path, front_vars)
    inventory_updated(
        f"Production inventory обновлён: аварийный канал через бакет {values['front_bucket_name']} "
        "установит текущий deploy, ключ доступа - в Vault. Канал останется в холодном резерве: "
        + ("FRONT раз в минуту читает список папки и включит его, когда подключится телефон."
           if knock else "включить его - vless-user bucket on на FRONT.")
    )
    return True


def disable_bucket_channel(production: Path, vault_password: Path) -> bool:
    """Отключить канал через бакет: служба на FRONT снимается, ключ удаляется из Vault."""
    front_path = production / "group_vars" / "front.yml"
    if not front_path.is_file():
        fail("FRONT в каскаде нет: отключать нечего")
    front_vars = load_yaml(front_path)
    removed = (*BUCKET_FRONT_KEYS, BUCKET_PATH_STYLE_KEY)
    vars_changed = any(key in front_vars for key in removed)
    name = str(front_vars.get("front_bucket_name") or "")
    if vars_changed:
        for key in removed:
            front_vars.pop(key, None)
        yaml_write(front_path, front_vars)
    vault_changed = update_production_vault(production, vault_password, remove=BUCKET_VAULT_KEYS)
    if not vars_changed and not vault_changed:
        print("Канал через бакет не подключён.")
        return False
    inventory_updated(
        "Production inventory обновлён: аварийный канал через бакет" + (f" {name}" if name else "")
        + " отключён, ключ доступа удалён из Vault. Текущий deploy остановит службу на FRONT и очистит "
        "папку бакета; профили -BUCKET исчезнут из подписок при их обновлении. Ключ доступа у "
        "провайдера отзовите сами: он остаётся в профилях, которые устройства ещё не обновили."
    )
    return True


def enable_front_profile(production: Path, vault_password: Path) -> bool:
    """Добавить FRONT-релей (CDN-фронтированный VLESS+XHTTP) к production inventory.

    В отличие от enable_mobile_profile это добавляет НОВЫЙ хост, а не просто
    флаги существующему - требует интерактивных данных подключения. См.
    docs/front-relay.md для ручных шагов (DNS/CDN), которые нужны отдельно.
    """
    hosts_path = production / "hosts.yml"
    entry_path = production / "group_vars" / "entry.yml"
    front_path = production / "group_vars" / "front.yml"
    if not hosts_path.is_file() or not entry_path.is_file() or not vault_password.is_file():
        fail("Для включения FRONT-релея нужны production inventory и пароль Vault")

    hosts_document = load_yaml(hosts_path)
    children = hosts_document.setdefault("all", {}).setdefault("children", {})
    if "front" in children and children["front"].get("hosts"):
        print("FRONT-релей уже подключён к production inventory; повторное включение не требуется.")
        return False

    ui_panel(
        "FRONT-РЕЛЕЙ: CDN-ФРОНТИРОВАННЫЙ VLESS ДЛЯ РЕЖИМА БЕЛЫХ СПИСКОВ",
        [
            "Отдельная VPS с Nginx+Xray-core и служебным каналом до ENTRY.",
            "Прямой режим работает без CDN. CDN-режим включается только после",
            "подтверждения готового внешнего CDN-ресурса.",
        ],
        "cyan",
    )
    front_host = prompt("IP-адрес или DNS-имя FRONT сервера")
    if not front_host:
        fail("Необходимо указать адрес FRONT сервера")
    require_public_endpoint(front_host, "Адрес FRONT сервера")
    # Постоянный публичный IPv4, а не front_host как есть (может быть
    # DNS-именем) - нужен для изолированного UFW-правила на ENTRY, тем же
    # способом, что security_interserver_peer_ipv4 для пары ENTRY/EXIT.
    front_public_ipv4 = resolve_single_public_ipv4(front_host, "Адрес FRONT сервера")
    front_user = prompt("Пользователь SSH FRONT сервера", "root")
    front_port = prompt_port("Текущий SSH-порт FRONT сервера", 22)
    front_new_port = prompt_port("Новый управляемый SSH-порт FRONT сервера", 56777)
    if front_new_port < 1024:
        fail("Управляемый SSH-порт FRONT должен находиться в диапазоне 1024–65535")
    show_control_key_hint(Path.home() / ".ssh" / "awg-iac-production.pub")
    front_password = prompt_secret("Пароль SSH FRONT сервера (ввод скрыт; Enter - вход по SSH-ключу): ")
    # Пустой пароль - вход по ключу: своим файлом ключа либо управляющим ключом каскада.
    front_key = None if front_password else ask_login_key()

    front_origin_domain = prompt("Origin-домен FRONT (A-запись уже указывает на этот сервер)")
    if not _DOMAIN_RE.match(front_origin_domain or ""):
        fail("Origin-домен FRONT должен быть корректным DNS-именем")
    front_certbot_email = prompt("E-mail для уведомлений Let's Encrypt/Certbot")
    if not _EMAIL_RE.match(front_certbot_email or ""):
        fail("Некорректный e-mail для Certbot")

    ui_panel(
        "РЕЖИМ ДОСТУПА FRONT",
        [
            "1 · прямой TLS+XHTTP через FRONT без CDN",
            "2 · TLS+XHTTP только через уже готовый CDN",
            "3 · оба варианта одновременно",
        ],
        "cyan",
    )
    access_choice = prompt("Выберите режим FRONT", "1")
    access_modes_by_choice = {
        "1": ["direct"],
        "2": ["cdn"],
        "3": ["direct", "cdn"],
    }
    if access_choice not in access_modes_by_choice:
        fail("Выбран неподдерживаемый режим FRONT")
    front_access_modes = access_modes_by_choice[access_choice]
    front_direct_domain = front_origin_domain
    front_cdn_domain = ""
    front_cdn_state = "not_configured"
    if "direct" in front_access_modes:
        print(f"Домен прямого доступа FRONT: {front_origin_domain}")
    if "cdn" in front_access_modes:
        if not prompt_bool("CDN-ресурс уже создан и готов к проверке", False):
            fail(
                "CDN-режим нельзя включить до готовности ресурса. "
                "Выберите прямой режим и добавьте CDN следующим deploy."
            )
        front_cdn_domain = prompt("Публичный домен готового CDN-ресурса")
        if not _DOMAIN_RE.match(front_cdn_domain or ""):
            fail("Публичный домен CDN должен быть корректным DNS-именем")
        front_cdn_state = "ready"

    # Сайт в корне домена: без него FRONT отвечает 404 на всё, кроме пути VLESS.
    front_site = (
        ask_front_site()
        if prompt_bool("Разместить в корне домена сайт вместо ответа 404", True)
        else {}
    )

    entry_vars = load_yaml(entry_path)
    entry_changed = False
    for key, value in {
        "front_enabled": True,
        "front_relay_enabled": True,
        "front_backend_enabled": True,
        "reality_fallback_enabled": True,
        "reality_fallback_direct_client_enabled": False,
        "front_public_ipv4": front_public_ipv4,
    }.items():
        if entry_vars.get(key) != value:
            entry_vars[key] = value
            entry_changed = True

    front_vars = {
        "awg_node_role": "front",
        "front_enabled": True,
        "front_relay_enabled": True,
        "front_active_id": "front-1",
        "front_replacement_state": "active",
        "front_access_modes": front_access_modes,
        "front_cdn_state": front_cdn_state,
        "front_direct_domain": front_direct_domain,
        "front_cdn_domain": front_cdn_domain,
        "front_client_domain": (
            front_cdn_domain if front_access_modes == ["cdn"] else front_direct_domain
        ),
        "front_subscription_enabled": False,
        "front_vless_encryption_enabled": True,
        "front_xhttp_disguise_enabled": True,
        "awg3_transit_enabled": False,
        # Дефолт роли ("/api/stream") - общеизвестный путь и лёгкий
        # fingerprint; путь генерируется здесь, потому что он должен быть
        # постоянным (входит в клиентские ссылки и правила кэширования CDN),
        # а не пересчитываться при каждом deploy.
        "front_xhttp_path": "/" + secrets.token_urlsafe(9),
        # Свой набор имён маскировки XHTTP вместо общих значений роли.
        **new_front_disguise(),
        "front_origin_domain": front_origin_domain,
        "front_certbot_email": front_certbot_email,
        **front_site,
    }

    ssh_private = Path.home() / ".ssh" / "awg-iac-production"
    ssh_public = Path(str(ssh_private) + ".pub")
    if not ssh_private.is_file() or not ssh_public.is_file():
        fail("Не найден управляющий SSH-ключ awg-iac-production")
    if front_password:
        front_password = bootstrap_key(
            front_host,
            front_user,
            front_port,
            front_password,
            ssh_public,
            "FRONT сервер",
        )
    else:
        front_user, front_password = new_server_login(
            front_host, front_user, front_port, "", ssh_public, ssh_private, "FRONT сервер", front_key
        )
    front_automation_source_ipv4 = remote_observed_ssh_source_ipv4(
        front_host,
        front_user,
        front_port,
        ssh_private,
    )
    if not front_automation_source_ipv4:
        fail("FRONT не подтвердил исходный IPv4 управляющего SSH-сеанса")
    # Пароль sudo нужен только пользователю не root, у которого sudo его спрашивает:
    # после входа по ключу он бывает пуст.
    front_become = front_user != "root" and bool(front_password)
    # Vault и файлы inventory встают на место вместе: с адресом FRONT в entry.yml
    # без самого сервера в hosts.yml следующий запуск создавал настройки FRONT
    # для сервера, которого в каскаде нет.
    writes = InventoryWrites()
    if front_become:
        vault_path = production / "group_vars" / "all" / "vault.yml"
        vault_secret = vault_password.read_bytes().rstrip(b"\r\n")
        vault_lib = VaultLib([("default", VaultSecret(vault_secret))])
        try:
            vault_document = yaml.safe_load(vault_lib.decrypt(vault_path.read_bytes()))
        except Exception as error:
            fail(f"Не удалось открыть Vault для FRONT: {type(error).__name__}")
        if not isinstance(vault_document, dict):
            fail("Production Vault должен содержать словарь переменных")
        vault_document["vault_front_become_password"] = front_password
        writes.data(
            vault_path,
            vault_lib.encrypt(yaml.safe_dump(vault_document, sort_keys=False).encode("utf-8")),
        )
    front_host_vars: dict[str, object] = {
        "ansible_host": front_host,
        "ansible_user": front_user,
        "ansible_port": front_port,
        "ansible_become": True,
        "ansible_ssh_private_key_file": str(ssh_private),
        "ssh_listen_port": front_new_port,
        "security_allow_ssh_port_change": front_port != front_new_port,
        "security_automation_source_ipv4": front_automation_source_ipv4,
    }
    if front_become:
        front_host_vars["ansible_become_password"] = "{{ vault_front_become_password }}"
    # Inventory меняется только теперь, когда ключ установлен и FRONT подтвердил
    # адрес управляющего сеанса. Раньше entry.yml и front.yml писались до этого:
    # после неверного пароля или недоступного сервера на ENTRY оставались
    # backend FRONT и правило UFW для сервера, которого в каскаде нет.
    if entry_changed:
        writes.yaml_write(entry_path, entry_vars)
    writes.yaml_write(front_path, front_vars)
    children["front"] = {"hosts": {"front-managed": front_host_vars}}
    writes.yaml_write(hosts_path, hosts_document)
    writes.apply()

    print(
        "Production inventory обновлён: добавлен FRONT-релей "
        f"({front_origin_domain}); он будет применён текущим deploy."
    )
    return True


STANDBY_EXIT_HOST = "exit-standby-managed"
STANDBY_EXIT_INTERFACE = "awg4"


def standby_transit_network(used: list[object]) -> ipaddress.IPv4Network:
    """Свободная служебная подсеть туннеля ENTRY - резервный EXIT."""
    occupied: list[ipaddress.IPv4Network] = []
    for value in used:
        if not value:
            continue
        try:
            occupied.append(ipaddress.ip_network(str(value), strict=False))
        except ValueError:
            continue
    for third_octet in range(78, 100):
        candidate = ipaddress.ip_network(f"10.{third_octet}.0.0/24")
        if not any(candidate.overlaps(network) for network in occupied):
            return candidate
    fail("Не найдена свободная подсеть 10.78.0.0/24-10.99.0.0/24 для туннеля резервного EXIT")


def standby_transit_profile(primary: object) -> dict[str, object]:
    """Профиль обфускации туннеля до резервного EXIT.

    Профиль свой, но S4 совпадает с основным туннелем: S4 добавляется к каждому
    пакету данных и входит в расчёт MTU, а MTU каскада один на оба пути. Вид I1
    тоже берётся у основного туннеля: если там оставлен QUIC-подобный пакет,
    новый путь получает такой же, а не другой вид без ведома владельца.
    """
    profile = awg3_transit_obfuscation()
    if isinstance(primary, dict) and primary.get("s4") is not None:
        profile["s4"] = int(primary["s4"])
    if isinstance(primary, dict) and awg_signature_kind(primary.get("i1")) == "quic":
        profile["i1"] = awg_signature("quic")
    validate_awg_obfuscation(profile)
    return profile


def standby_exit_configured(hosts_document: dict) -> bool:
    exit_hosts = (
        hosts_document.get("all", {}).get("children", {}).get("exit", {}).get("hosts", {})
    )
    return isinstance(exit_hosts, dict) and STANDBY_EXIT_HOST in exit_hosts


def repair_standby_exit_inventory(production: Path) -> bool:
    """Дополнить хост резервного EXIT значениями, которые выводятся из настроек ENTRY.

    Установщик записывает хост один раз и при повторном запуске его не трогает.
    Значение, добавленное в установщик позже, без этого шага не попало бы в уже
    созданный inventory, и deploy останавливался бы на проверке роли exit.
    """
    hosts_path = production / "hosts.yml"
    entry_path = production / "group_vars" / "entry.yml"
    if not hosts_path.is_file() or not entry_path.is_file():
        return False
    hosts_document = load_yaml(hosts_path)
    if not standby_exit_configured(hosts_document):
        return False
    standby = hosts_document["all"]["children"]["exit"]["hosts"][STANDBY_EXIT_HOST]
    if not isinstance(standby, dict):
        return False
    entry_tunnel_address = load_yaml(entry_path).get("entry_standby_exit_tunnel_address")
    expected: dict[str, object] = {}
    if entry_tunnel_address:
        expected["awg_interserver_entry_address"] = str(entry_tunnel_address)
    changed = False
    for key, value in expected.items():
        if standby.get(key) != value:
            standby[key] = value
            changed = True
    if changed:
        yaml_write(hosts_path, hosts_document)
        print("Production inventory дополнен: недостающие значения резервного EXIT.")
    return changed


STANDBY_ROUTE_PROBES = 100
# Доля подключений с потерей, начиная с которой маршрут считается плохим.
STANDBY_ROUTE_LOSS_PERCENT = 2
# Первый пакет TCP-соединения ядро повторяет через секунду: подключение, занявшее
# столько, прошло со второй попытки - пакет или ответ на него потерялся.
ROUTE_RETRANSMIT_SECONDS = 0.9


def probe_tcp_route(
    host: str,
    port: int,
    count: int = STANDBY_ROUTE_PROBES,
    pause: float = 0.1,
    timeout: float = 5.0,
) -> dict[str, int | None]:
    """Серия TCP-подключений к серверу: сколько из них прошло с первой попытки.

    Данные не передаются, соединение сразу закрывается. Потери пакетов на маршруте
    видны как подключения, занявшие секунду и больше либо оставшиеся без ответа.
    """
    clean: list[float] = []
    slow = failed = done = 0
    for index in range(count):
        started = time.monotonic()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                pass
        except OSError:
            failed += 1
        else:
            elapsed = time.monotonic() - started
            if elapsed >= ROUTE_RETRANSMIT_SECONDS:
                slow += 1
            else:
                clean.append(elapsed)
        done = index + 1
        # Порт закрыт или адрес неверен: ждать всю серию незачем.
        if failed == done and done >= 5:
            break
        if done < count:
            time.sleep(pause)
    clean.sort()
    return {
        "count": done,
        "clean": len(clean),
        "slow": slow,
        "failed": failed,
        "rtt_ms": int(clean[len(clean) // 2] * 1000) if clean else None,
    }


def standby_route_verdict(host: str, port: int, role: str = "резервный EXIT") -> str:
    """Измерить маршрут от ENTRY до нового сервера и спросить владельца, если он плох.

    Найдено на рабочем каскаде: сервер был исправен и доступен, а маршрут между
    хостингами терял 3-5% пакетов - скорость через готовый туннель оказалась в
    сорок раз ниже, чем через основной EXIT. role - кем станет сервер: так он
    назван в сообщениях. Ответ: clean - маршрут чист, accepted - теряет пакеты,
    но владелец настоял, declined - владелец отказался, silent - порт не отвечает.
    """
    say(
        f"Проверка маршрута до {host}: {STANDBY_ROUTE_PROBES} TCP-подключений к порту "
        f"{port}, около 20 секунд..."
    )
    result = probe_tcp_route(host, port)
    count = int(result["count"] or 0)
    lost = int(result["slow"] or 0) + int(result["failed"] or 0)
    if int(result["failed"] or 0) == count:
        return "silent"
    if lost * 100 < STANDBY_ROUTE_LOSS_PERCENT * count:
        verdict = (
            "все с первой попытки"
            if lost == 0
            else f"со второй попытки или без ответа {lost} (в пределах нормы)"
        )
        say(
            f"Маршрут до нового сервера: подключений {count}, {verdict}, "
            f"задержка {result['rtt_ms']} мс."
        )
        return "clean"
    ui_panel(
        "МАРШРУТ ДО НОВОГО СЕРВЕРА ТЕРЯЕТ ПАКЕТЫ",
        [
            f"Из {count} подключений к {host}:{port} с первой попытки прошли "
            f"{result['clean']}, со второй - {result['slow']}, без ответа - {result['failed']}.",
            f"При таких потерях скорость через {role} будет в десятки раз ниже",
            "обычной. Причина в маршруте между хостингами: настройками каскада она не",
            "устраняется. Надёжнее взять сервер у другого хостера или повторить",
            "проверку в другое время суток.",
        ],
        "yellow",
    )
    return "accepted" if prompt_bool("Всё равно подключить этот сервер", False) else "declined"


def standby_route_silent_message(host: str, port: int) -> str:
    return (
        f"Сервер {host} не отвечает на TCP-порту {port}: проверьте адрес, SSH-порт и "
        "сетевые правила хостера"
    )


def confirm_standby_route(host: str, port: int, role: str = "резервный EXIT") -> None:
    """Проверить маршрут от ENTRY до нового сервера, пока ничего не изменено."""
    verdict = standby_route_verdict(host, port, role)
    if verdict == "silent":
        fail(standby_route_silent_message(host, port))
    if verdict == "declined":
        print(f"{role[0].upper()}{role[1:]} не подключён: inventory и сервер не изменены.")
        raise SystemExit(0)


class StandbyExitServer(NamedTuple):
    """Новый резервный EXIT: ответы владельца и то, что выяснено на самом сервере.

    automation_source_ipv4 пуст, пока на сервер не поставлен управляющий ключ.
    login_key - файл ключа владельца для первого входа, если пароля нет; после
    входа он больше не нужен и в записи не остаётся.
    """

    host: str
    ipv4: str
    user: str
    port: int
    new_port: int
    password: str
    automation_source_ipv4: str = ""
    login_key: LoginKey | None = None


# Порт проверки адреса сервера по умолчанию (roles/security/defaults/main.yml).
SECURITY_LIVENESS_PORT = 4434


def exit_ssh_port_problem(settings: dict, current_port: int, managed_port: int, title: str) -> str:
    """Почему SSH-порты EXIT не подходят каскаду; пустая строка - подходят.

    Сторож транспорта на EXIT закрывает порт запасного транспорта, пока туннель
    идёт прямым, а на порту проверки адреса EXIT отвечает ENTRY отказом. Раньше
    первое сверялось только при включении транспорта и замене EXIT, второе - нигде:
    третий EXIT с таким портом терял SSH с ENTRY, а deploy останавливался на
    проверке роли security, когда inventory и Vault уже были изменены.
    settings - переменные inventory (all и exit); title - чей порт, в родительном
    падеже.
    """

    def port_of(key: str, default: int) -> int:
        try:
            return int(settings.get(key, default))
        except (TypeError, ValueError):
            # Значение задано шаблоном: его сверит роль во время deploy.
            return 0

    ports = {current_port, managed_port}
    tls_port = port_of("transit_tls_port", 443)
    if settings.get("transit_tls_enabled") and tls_port in ports:
        return (
            f"Порт SSH {title} совпадает с TCP-портом запасного транспорта "
            f"({tls_port}): сторож транспорта закрыл бы SSH. "
            "Выберите другой управляемый SSH-порт."
        )
    ssh_transport_port = port_of("transit_ssh_port", TRANSIT_SSH_PORT)
    if settings.get("transit_ssh_enabled") and ssh_transport_port in ports:
        return (
            f"Порт SSH {title} совпадает с портом третьего транспорта туннеля "
            f"({ssh_transport_port}): сторож транспорта закрыл бы SSH. "
            "Выберите другой управляемый SSH-порт."
        )
    liveness_port = port_of("security_liveness_port", SECURITY_LIVENESS_PORT)
    if settings.get("security_liveness_enabled", True) is not False and liveness_port in ports:
        return (
            f"Порт SSH {title} совпадает с портом проверки адреса сервера ({liveness_port}): "
            "на этом порту EXIT отвечает ENTRY отказом, и deploy с ним не пройдёт. "
            "Нужен другой SSH-порт."
        )
    return ""


def ask_standby_exit_server(
    default_new_port: int, taken_addresses: set[str], settings: dict | None = None
) -> StandbyExitServer:
    """Спросить адрес и вход нового резервного EXIT; на сервере ничего не меняется.

    settings - переменные inventory, с которыми сверяются SSH-порты сервера
    (exit_ssh_port_problem); в мастере чистой установки inventory ещё нет.
    """
    standby_host = prompt("IP-адрес или DNS-имя резервного EXIT")
    if not standby_host:
        fail("Необходимо указать адрес резервного EXIT")
    require_public_endpoint(standby_host, "Адрес резервного EXIT")
    standby_ipv4 = resolve_single_public_ipv4(standby_host, "Адрес резервного EXIT")
    if standby_ipv4 in taken_addresses:
        fail("Этот адрес уже занят другим сервером каскада: резервному EXIT нужен отдельный сервер")
    standby_user = prompt("Пользователь SSH резервного EXIT", "root")
    standby_port = prompt_port("Текущий SSH-порт резервного EXIT", 22)
    standby_new_port = prompt_port("Новый управляемый SSH-порт резервного EXIT", default_new_port)
    if standby_new_port < 1024:
        fail("Управляемый SSH-порт резервного EXIT должен находиться в диапазоне 1024–65535")
    port_problem = exit_ssh_port_problem(settings or {}, standby_port, standby_new_port, "резервного EXIT")
    if port_problem:
        fail(port_problem)
    show_control_key_hint(Path.home() / ".ssh" / "awg-iac-production.pub")
    standby_password = prompt_secret(
        "Пароль SSH резервного EXIT (ввод скрыт; Enter - вход по SSH-ключу): "
    )
    standby_key = None if standby_password else ask_login_key()
    return StandbyExitServer(
        standby_host, standby_ipv4, standby_user, standby_port, standby_new_port, standby_password,
        login_key=standby_key,
    )


def prepare_standby_exit_server(
    server: StandbyExitServer, ssh_public: Path, ssh_private: Path, role: str = "резервный EXIT"
) -> StandbyExitServer:
    """Поставить на новый сервер управляющий ключ и узнать исходный адрес SSH-сеанса.

    role - как сервер назван в сообщениях: резервный или третий EXIT. В ответе
    пользователь тот, под которым сервер принял вход, а пароль - пароль sudo.
    """
    user, password = new_server_login(
        server.host, server.user, server.port, server.password, ssh_public, ssh_private, role,
        server.login_key,
    )
    # Ключ владельца своё отслужил: в записи о сервере он не остаётся.
    server = server._replace(user=user, password=password, login_key=None)
    automation_source_ipv4 = remote_observed_ssh_source_ipv4(
        server.host, server.user, server.port, ssh_private
    )
    if not automation_source_ipv4:
        fail(f"{role[:1].upper()}{role[1:]} не подтвердил исходный IPv4 управляющего SSH-сеанса")
    require_exit_address_usable(server.host, server.user, server.port, ssh_private, role)
    return server._replace(automation_source_ipv4=automation_source_ipv4)


def enable_standby_exit(
    production: Path, vault_password: Path, server: StandbyExitServer | None = None
) -> bool:
    """Добавить резервный EXIT к production inventory (docs/standby-exit.md).

    Новый сервер входит в группу exit вторым хостом. ENTRY получает второй туннель
    и переключатель путей; основной EXIT, клиентские ключи и конфиги не меняются.
    server передаёт мастер чистой установки: вопросы уже заданы, а ключ на сервер
    поставлен вместе с остальными, поэтому здесь inventory только дополняется.
    """
    hosts_path = production / "hosts.yml"
    all_path = production / "group_vars" / "all" / "main.yml"
    entry_path = production / "group_vars" / "entry.yml"
    exit_path = production / "group_vars" / "exit.yml"
    if not all(path.is_file() for path in (hosts_path, all_path, entry_path, exit_path)):
        fail("Для подключения резервного EXIT нужен установленный production inventory")
    if not vault_password.is_file():
        fail("Для подключения резервного EXIT нужен пароль Ansible Vault")

    hosts_document = load_yaml(hosts_path)
    children = hosts_document.setdefault("all", {}).setdefault("children", {})
    exit_hosts = children.get("exit", {}).get("hosts", {})
    if standby_exit_configured(hosts_document):
        print("Резервный EXIT уже подключён к production inventory; повторное включение не требуется.")
        return False
    if not isinstance(exit_hosts, dict) or list(exit_hosts) != ["exit-managed"]:
        fail("Резервный EXIT подключается к каскаду с одним основным EXIT (exit-managed)")

    entry_vars = load_yaml(entry_path)
    exit_vars = load_yaml(exit_path)
    if entry_vars.get("awg3_transit_enabled", False) or exit_vars.get("awg3_transit_enabled", False):
        fail(
            "Резервный EXIT работает только с kernel-модулем AmneziaWG. Межсерверный канал "
            "этого каскада на userspace-движке: переключите его scripts/toggle-transit-engine.py."
        )
    if not entry_vars.get("entry_manage_awg_configs", False):
        fail("Резервный EXIT требует, чтобы конфигурации AWG на ENTRY вёл установщик")

    taken_addresses = {
        str(entry_vars.get("security_interserver_peer_ipv4", "")),
        str(exit_vars.get("security_interserver_peer_ipv4", "")),
        str(entry_vars.get("front_public_ipv4", "")),
    }
    prepared = server is not None
    if server is None:
        ui_panel(
            "РЕЗЕРВНЫЙ EXIT: ВТОРОЙ ЗАРУБЕЖНЫЙ СЕРВЕР",
            [
                "ENTRY держит туннель до обоих серверов и сам переводит зарубежный",
                "трафик на резервный, когда основной перестаёт отвечать. Клиентские",
                "конфиги не меняются. Сервер должен быть у другого хостера и в другой",
                "сети, чем основной EXIT, с чистой Ubuntu 24.04.",
                "Учётные записи на нём будут те же, что на основном EXIT: вход kalimera",
                "по тому же SSH-ключу и с тем же паролем sudo. Новый пароль не создаётся.",
            ],
            "cyan",
        )
        server = ask_standby_exit_server(
            int(exit_hosts["exit-managed"].get("ssh_listen_port", 56777)),
            taken_addresses,
            {**load_yaml(all_path), **exit_vars},
        )
    elif server.ipv4 in taken_addresses:
        fail("Этот адрес уже занят другим сервером каскада: резервному EXIT нужен отдельный сервер")
    elif not server.automation_source_ipv4:
        fail("Резервный EXIT не подготовлен: исходный IPv4 управляющего SSH-сеанса неизвестен")
    standby_ipv4 = server.ipv4

    network = standby_transit_network(
        [
            exit_vars.get("exit_awg_subnet"),
            entry_vars.get("entry_client_subnet"),
            entry_vars.get("entry_legacy_client_subnet"),
            entry_vars.get("entry_mobile_client_subnet"),
            entry_vars.get("entry_ru_tun_address"),
        ]
    )
    exit_tunnel_ip, entry_tunnel_ip = list(network.hosts())[:2]
    exit_listen_port = int(exit_vars.get("exit_awg_listen_port", 443))
    used_ports = {
        int(entry_vars.get(key) or 0)
        for key in (
            "awg3_transit_listen_port",
            "security_interserver_listen_port",
            "entry_awg0_listen_port",
            "entry_legacy_client_listen_port",
            "entry_mobile_client_listen_port",
            "entry_mobile_legacy_internal_port",
        )
    }
    entry_listen_port = int(entry_vars.get("awg3_transit_listen_port") or 39745) + 1
    while entry_listen_port in used_ports:
        entry_listen_port += 1
    if entry_listen_port > 65535:
        fail("Не найден свободный UDP-порт ENTRY для туннеля резервного EXIT")
    profile = standby_transit_profile(entry_vars.get("entry_awg1_obfuscation"))

    ssh_private = Path.home() / ".ssh" / "awg-iac-production"
    ssh_public = Path(str(ssh_private) + ".pub")
    if not ssh_private.is_file() or not ssh_public.is_file():
        fail("Не найден управляющий SSH-ключ awg-iac-production")
    if not prepared:
        # Маршрут проверяется с этой машины, поэтому проверка имеет смысл, только
        # когда установщик работает на самом ENTRY (обычная схема).
        entry_hosts = children.get("entry", {}).get("hosts", {})
        if isinstance(entry_hosts, dict) and any(
            isinstance(values, dict) and values.get("ansible_connection") == "local"
            for values in entry_hosts.values()
        ):
            confirm_standby_route(standby_ipv4, server.port)
        else:
            print("Маршрут от ENTRY до нового сервера не проверен: установщик запущен не на ENTRY.")
        if STAGED_RUN is None:
            server = prepare_standby_exit_server(server, ssh_public, ssh_private)
        else:
            # Общий запуск нескольких функций: ключ ставится на сервер после
            # последнего вопроса запуска (finish_staged_standby_exit).
            STAGED_RUN.standby = server
    standby_user = server.user
    standby_port = server.port
    standby_new_port = server.new_port
    standby_password = server.password
    automation_source_ipv4 = server.automation_source_ipv4

    entry_private = awg_private_key()
    exit_private = awg_private_key()
    transit_psk = awg_psk()
    vault_updates: dict[str, object] = {
        "vault_awg_entry_standby_exit_private_key": entry_private,
        "vault_awg_entry_standby_exit_peer_public_key": awg_public_key(exit_private),
        "vault_awg_entry_standby_exit_psk": transit_psk,
        "vault_awg_entry_standby_exit_entry_public_key": awg_public_key(entry_private),
        "vault_awg_standby_header_protection_key": awg_private_key(),
        "vault_awg_standby_exit_private_key": exit_private,
        "vault_standby_exit_peers": [
            {
                "name": "entry",
                "public_key": awg_public_key(entry_private),
                "allowed_ips": [f"{entry_tunnel_ip}/32"],
                "preshared_key": transit_psk,
            }
        ],
    }
    # Пароль sudo нужен только пользователю не root, у которого sudo его спрашивает:
    # после входа по ключу он бывает пуст, и хранить тогда нечего.
    standby_become = standby_user != "root" and bool(standby_password)
    if standby_become:
        vault_updates["vault_exit_standby_become_password"] = standby_password
    # Vault и три файла inventory встают на место вместе: с признаком резервного
    # EXIT без сервера в hosts.yml ENTRY поднял бы туннель до сервера, которого нет.
    writes = InventoryWrites()
    writes.vault(production, vault_password, vault_updates)

    entry_vars.update(
        {
            "entry_standby_exit_enabled": True,
            "entry_standby_exit_interface": STANDBY_EXIT_INTERFACE,
            "entry_standby_exit_host": STANDBY_EXIT_HOST,
            "entry_standby_exit_public_ipv4": standby_ipv4,
            "entry_standby_exit_endpoint": f"{standby_ipv4}:{exit_listen_port}",
            "entry_standby_exit_listen_port": entry_listen_port,
            "entry_standby_exit_tunnel_address": f"{entry_tunnel_ip}/32",
            "entry_standby_exit_peer_tunnel_address": str(exit_tunnel_ip),
            "entry_standby_exit_subnet": str(network),
            "entry_standby_exit_obfuscation": profile,
        }
    )
    writes.yaml_write(entry_path, entry_vars)

    standby_vars: dict[str, object] = {
        # Адрес, а не имя: по нему же остальные серверы ограничивают выдачу своей
        # доли ключа (from= в authorized_keys), а sshd сверяет там адрес соединения.
        "ansible_host": standby_ipv4,
        "ansible_user": standby_user,
        "ansible_port": standby_port,
        "ansible_become": True,
        "ansible_ssh_private_key_file": str(ssh_private),
        "ssh_listen_port": standby_new_port,
        "security_allow_ssh_port_change": standby_port != standby_new_port,
        "security_automation_source_ipv4": automation_source_ipv4,
        "exit_standby": True,
        # Адрес ENTRY в туннеле этого сервера. Общее значение каскада относится к
        # туннелю основного EXIT, а роль exit сверяет с ним список peers.
        "awg_interserver_entry_address": f"{entry_tunnel_ip}/32",
        "exit_awg_address": f"{exit_tunnel_ip}/{network.prefixlen}",
        "exit_awg_subnet": str(network),
        "exit_awg_obfuscation": profile,
        "awg3_transit_address": f"{exit_tunnel_ip}/{network.prefixlen}",
        "awg3_peer_endpoint_port": entry_listen_port,
        "awg3_peer_tunnel_address": str(entry_tunnel_ip),
        "awg3_transit_allowed_ips": [f"{entry_tunnel_ip}/32"],
        "awg3_transit_obfuscation": profile,
        "awg3_transit_private_key": "{{ vault_awg_standby_exit_private_key }}",
        "awg3_transit_peer_public_key": "{{ vault_awg_entry_standby_exit_entry_public_key }}",
        # Имена секретов те же, что читает роль exit: у резервного сервера они
        # указывают на его собственные ключи.
        "vault_awg_exit_private_key": "{{ vault_awg_standby_exit_private_key }}",
        "vault_exit_peers": "{{ vault_standby_exit_peers }}",
        "vault_awg3_header_protection_key": "{{ vault_awg_standby_header_protection_key }}",
        "runtime_secrets_advertise_ipv4": standby_ipv4,
    }
    if standby_become:
        standby_vars["ansible_become_password"] = "{{ vault_exit_standby_become_password }}"
    children["exit"]["hosts"][STANDBY_EXIT_HOST] = standby_vars
    writes.yaml_write(hosts_path, hosts_document)

    # Новый сервер проходит тот же двухшаговый переход SSH, что и при установке:
    # сначала работают оба порта и root, затем вход остаётся только у kalimera.
    all_vars = load_yaml(all_path)
    if all_vars.get("security_finalize_admin_access") is not False:
        all_vars["security_finalize_admin_access"] = False
        writes.yaml_write(all_path, all_vars)
    writes.apply()

    inventory_updated(
        "Production inventory обновлён: добавлен резервный EXIT "
        f"({standby_ipv4}); он будет установлен текущим deploy."
    )
    return True


def finish_staged_standby_exit(
    production: Path, vault_password: Path, server: StandbyExitServer
) -> None:
    """Поставить ключ на резервный EXIT, названный в общем запуске нескольких функций.

    enable_standby_exit в таком запуске записывает сервер в копию inventory, не
    трогая его самого. Здесь на сервер ставится управляющий ключ, и в ту же копию
    дописывается то, что выясняется только на нём: исходный адрес управляющего
    SSH-сеанса и пароль, если при установке ключа его пришлось ввести заново.
    """
    ssh_private = Path.home() / ".ssh" / "awg-iac-production"
    prepared = prepare_standby_exit_server(server, Path(str(ssh_private) + ".pub"), ssh_private)
    hosts_path = production / "hosts.yml"
    hosts_document = load_yaml(hosts_path)
    standby = hosts_document["all"]["children"]["exit"]["hosts"][STANDBY_EXIT_HOST]
    standby["security_automation_source_ipv4"] = prepared.automation_source_ipv4
    # При входе по ключу сервер мог попросить войти другим пользователем, а пароль
    # sudo, если он нужен, становится известен только теперь.
    standby["ansible_user"] = prepared.user
    become = prepared.user != "root" and bool(prepared.password)
    if become:
        standby["ansible_become_password"] = "{{ vault_exit_standby_become_password }}"
    yaml_write(hosts_path, hosts_document)
    if become:
        update_production_vault(
            production, vault_password, {"vault_exit_standby_become_password": prepared.password}
        )


STANDBY_EXIT_VAULT_KEYS = (
    "vault_awg_entry_standby_exit_private_key",
    "vault_awg_entry_standby_exit_peer_public_key",
    "vault_awg_entry_standby_exit_psk",
    "vault_awg_entry_standby_exit_entry_public_key",
    "vault_awg_standby_header_protection_key",
    "vault_awg_standby_exit_private_key",
    "vault_standby_exit_peers",
    "vault_exit_standby_become_password",
)


def standby_exit_carries_traffic(entry_vars: dict) -> bool:
    """Идёт ли зарубежный трафик через резервный EXIT прямо сейчас.

    Читается файл переключателя путей на этой машине; если установщик запущен не
    на ENTRY, файла нет и ответ отрицательный.
    """
    state_dir = Path(str(entry_vars.get("entry_exit_path_state_dir") or "/run/kalimera-exit-path"))
    interface = str(entry_vars.get("entry_standby_exit_interface") or STANDBY_EXIT_INTERFACE)
    try:
        return (state_dir / "active").read_text(encoding="utf-8").strip() == interface
    except OSError:
        return False


def forget_ssh_host(host: str, ports: set[int]) -> None:
    """Убрать записи сервера из known_hosts этой машины.

    Иначе сервер, переустановленный на том же адресе, не прошёл бы проверку ключа
    узла при повторном подключении.
    """
    known_hosts = Path.home() / ".ssh" / "known_hosts"
    ssh_keygen = shutil.which("ssh-keygen")
    if not host or ssh_keygen is None or not known_hosts.is_file():
        return
    for name in [host] + [f"[{host}]:{port}" for port in sorted(ports) if port != 22]:
        subprocess.run(
            [ssh_keygen, "-R", name, "-f", str(known_hosts)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )


def disable_standby_exit(production: Path, vault_password: Path) -> bool:
    """Отключить резервный EXIT: каскад возвращается к одному зарубежному серверу.

    Меняются только inventory и Vault. Второй туннель и переключатель путей на
    ENTRY снимает обычный deploy, который идёт следом. Сам отключённый сервер не
    изменяется: к этому моменту он может быть уже недоступен.
    """
    hosts_path = production / "hosts.yml"
    entry_path = production / "group_vars" / "entry.yml"
    if not hosts_path.is_file() or not entry_path.is_file() or not vault_password.is_file():
        fail("Для отключения резервного EXIT нужны production inventory и пароль Vault")
    hosts_document = load_yaml(hosts_path)
    entry_vars = load_yaml(entry_path)
    host_present = standby_exit_configured(hosts_document)
    # Вместе с резервным EXIT уходит и правило, которому без него некуда уводить трафик.
    entry_keys = [
        key for key in entry_vars
        if key.startswith("entry_standby_exit_") or key in (LOSS_SWITCH_KEY, FASTEST_PATH_KEY)
    ]
    # Прерванное отключение могло успеть убрать только хост: настройки ENTRY тогда
    # убираются этим же запуском.
    if not host_present and not entry_keys:
        print("Резервный EXIT не подключён: отключать нечего.")
        return False
    if third_exit_configured(hosts_document):
        fail(
            "В каскаде есть третий EXIT: роли считают резервным второй сервер группы, третьим - "
            "третий. Сначала отключите третий: kalimera-deploy --resume --disable-third-exit"
        )
    if standby_exit_carries_traffic(entry_vars):
        fail(
            "Зарубежный трафик сейчас идёт через резервный EXIT, отключение оборвало бы "
            "его. Сначала верните трафик на основной сервер: состояние - exit-path status, "
            "закрепить основной путь - exit-path use primary"
        )
    all_vars_path = production / "group_vars" / "all" / "main.yml"
    if all_vars_path.is_file() and load_yaml(all_vars_path).get("transit_tls_enabled"):
        fail(
            "Включён запасной транспорт туннеля, а им управляет переключатель путей, "
            "который работает только с резервным EXIT. Сначала выключите транспорт: "
            "kalimera-deploy --resume --disable-fallback-transport"
        )
    standby: dict = {}
    if host_present:
        candidate = hosts_document["all"]["children"]["exit"]["hosts"][STANDBY_EXIT_HOST]
        standby = candidate if isinstance(candidate, dict) else {}
    address = str(standby.get("ansible_host") or entry_vars.get("entry_standby_exit_public_ipv4") or "")
    ui_panel(
        "ОТКЛЮЧЕНИЕ РЕЗЕРВНОГО EXIT",
        [
            f"Сервер {address} выводится из каскада. ENTRY снимает второй туннель и",
            "переключатель путей, зарубежный трафик идёт только через основной EXIT.",
            "Клиентские конфиги не меняются.",
            "Сам сервер не изменяется: на нём остаются ключи его туннеля, его доля",
            "ключа хранилища и зашифрованная копия состояния контроллера. После",
            "отключения удалите сервер у хостера или переустановите на нём систему.",
        ],
        "yellow",
    )
    if not prompt_bool("Отключить резервный EXIT", False):
        print("Резервный EXIT оставлен подключённым.")
        raise SystemExit(0)

    # Файлы inventory и Vault встают на место вместе, а не по одному.
    writes = InventoryWrites()
    if host_present:
        del hosts_document["all"]["children"]["exit"]["hosts"][STANDBY_EXIT_HOST]
        writes.yaml_write(hosts_path, hosts_document)
    if entry_keys:
        for key in entry_keys:
            del entry_vars[key]
        writes.yaml_write(entry_path, entry_vars)
    # Холодный резерв без резервного EXIT не имеет смысла, а на основном EXIT по
    # этой переменной awg-health перестал бы ждать свежего рукопожатия.
    # Обратную проверку читает переключатель путей: без него программа на
    # основном EXIT отправляла бы запросы, которые никто не считает.
    if all_vars_path.is_file():
        all_vars = load_yaml(all_vars_path)
        stale_keys = [key for key in (COLD_STANDBY_KEY, REVERSE_PROBE_KEY) if key in all_vars]
        if stale_keys:
            for key in stale_keys:
                del all_vars[key]
            writes.yaml_write(all_vars_path, all_vars)
    writes.vault(production, vault_password, remove=STANDBY_EXIT_VAULT_KEYS)
    writes.apply()
    ports = {
        int(standby.get(key) or 22) for key in ("ansible_port", "ssh_listen_port")
    }
    outside_inventory(forget_ssh_host, address, ports)
    inventory_updated(
        f"Production inventory обновлён: резервный EXIT ({address}) отключён; второй "
        "туннель и переключатель путей на ENTRY снимет текущий deploy."
    )
    return True


# --- Третий EXIT ---
#
# Ещё один резерв (docs/standby-exit.md, «Третий EXIT»). Подключается к каскаду, где
# уже есть основной и резервный EXIT, третьим хостом группы exit и устроен так же,
# как резервный: свой туннель на ENTRY (awg5), свои ключи, подсеть, порт и профиль
# маскировки. Переключатель путей знает его как путь third. Отключается он раньше
# резервного: роли считают резервным второй сервер группы, третьим - третий.

THIRD_EXIT_HOST = "exit-third-managed"
THIRD_EXIT_INTERFACE = "awg5"
THIRD_EXIT_VAULT_KEYS = (
    "vault_awg_entry_third_exit_private_key",
    "vault_awg_entry_third_exit_peer_public_key",
    "vault_awg_entry_third_exit_psk",
    "vault_awg_entry_third_exit_entry_public_key",
    "vault_awg_third_header_protection_key",
    "vault_awg_third_exit_private_key",
    "vault_third_exit_peers",
    "vault_exit_third_become_password",
)


def third_exit_configured(hosts_document: dict) -> bool:
    exit_hosts = (
        hosts_document.get("all", {}).get("children", {}).get("exit", {}).get("hosts", {})
    )
    return isinstance(exit_hosts, dict) and THIRD_EXIT_HOST in exit_hosts


def third_exit_carries_traffic(entry_vars: dict) -> bool:
    """Идёт ли зарубежный трафик через третий EXIT прямо сейчас (файл переключателя на ENTRY)."""
    state_dir = Path(str(entry_vars.get("entry_exit_path_state_dir") or "/run/kalimera-exit-path"))
    interface = str(entry_vars.get("entry_third_exit_interface") or THIRD_EXIT_INTERFACE)
    try:
        return (state_dir / "active").read_text(encoding="utf-8").strip() == interface
    except OSError:
        return False


def ask_third_exit_server(
    default_new_port: int, taken_addresses: set[str], settings: dict | None = None
) -> StandbyExitServer:
    """Спросить адрес и вход нового третьего EXIT; на сервере ничего не меняется.

    settings - как у ask_standby_exit_server: с ними сверяются SSH-порты сервера.
    """
    host = prompt("IP-адрес или DNS-имя третьего EXIT")
    if not host:
        fail("Необходимо указать адрес третьего EXIT")
    require_public_endpoint(host, "Адрес третьего EXIT")
    ipv4 = resolve_single_public_ipv4(host, "Адрес третьего EXIT")
    if ipv4 in taken_addresses:
        fail("Этот адрес уже занят другим сервером каскада: третьему EXIT нужен отдельный сервер")
    user = prompt("Пользователь SSH третьего EXIT", "root")
    port = prompt_port("Текущий SSH-порт третьего EXIT", 22)
    new_port = prompt_port("Новый управляемый SSH-порт третьего EXIT", default_new_port)
    if new_port < 1024:
        fail("Управляемый SSH-порт третьего EXIT должен находиться в диапазоне 1024–65535")
    port_problem = exit_ssh_port_problem(settings or {}, port, new_port, "третьего EXIT")
    if port_problem:
        fail(port_problem)
    show_control_key_hint(Path.home() / ".ssh" / "awg-iac-production.pub")
    password = prompt_secret(
        "Пароль SSH третьего EXIT (ввод скрыт; Enter - вход по SSH-ключу): "
    )
    login_key = None if password else ask_login_key()
    return StandbyExitServer(host, ipv4, user, port, new_port, password, login_key=login_key)


def enable_third_exit(
    production: Path,
    vault_password: Path,
    server: StandbyExitServer | None = None,
    tls_name: str | None = None,
) -> bool:
    """Добавить третий EXIT к production inventory.

    Новый сервер входит в группу exit третьим хостом. ENTRY получает третий туннель,
    переключатель путей - путь third; основной и резервный EXIT, клиентские ключи и
    конфиги не меняются. server передаёт мастер чистой установки.
    """
    hosts_path = production / "hosts.yml"
    all_path = production / "group_vars" / "all" / "main.yml"
    entry_path = production / "group_vars" / "entry.yml"
    exit_path = production / "group_vars" / "exit.yml"
    if not all(path.is_file() for path in (hosts_path, all_path, entry_path, exit_path)):
        fail("Для подключения третьего EXIT нужен установленный production inventory")
    if not vault_password.is_file():
        fail("Для подключения третьего EXIT нужен пароль Ansible Vault")

    hosts_document = load_yaml(hosts_path)
    children = hosts_document.setdefault("all", {}).setdefault("children", {})
    exit_hosts = children.get("exit", {}).get("hosts", {})
    if third_exit_configured(hosts_document):
        print("Третий EXIT уже подключён к production inventory; повторное включение не требуется.")
        return False
    if not isinstance(exit_hosts, dict) or list(exit_hosts) != ["exit-managed", STANDBY_EXIT_HOST]:
        fail(
            "Третий EXIT подключается к каскаду с основным и резервным EXIT. Сначала подключите "
            "резервный: kalimera-deploy --resume --enable-standby-exit"
        )
    entry_vars = load_yaml(entry_path)
    exit_vars = load_yaml(exit_path)
    all_vars = load_yaml(all_path)
    if entry_vars.get("awg3_transit_enabled", False) or exit_vars.get("awg3_transit_enabled", False):
        fail(
            "Третий EXIT работает только с kernel-модулем AmneziaWG. Межсерверный канал "
            "этого каскада на userspace-движке: переключите его scripts/toggle-transit-engine.py."
        )
    if not entry_vars.get("entry_manage_awg_configs", False):
        fail("Третий EXIT требует, чтобы конфигурации AWG на ENTRY вёл установщик")
    standby = exit_hosts[STANDBY_EXIT_HOST] if isinstance(exit_hosts[STANDBY_EXIT_HOST], dict) else {}

    taken_addresses = {
        str(entry_vars.get("security_interserver_peer_ipv4", "")),
        str(exit_vars.get("security_interserver_peer_ipv4", "")),
        str(entry_vars.get("front_public_ipv4", "")),
        str(entry_vars.get("entry_standby_exit_public_ipv4", "")),
        str(standby.get("ansible_host", "")),
    }
    prepared = server is not None
    if server is None:
        ui_panel(
            "ТРЕТИЙ EXIT: ЕЩЁ ОДИН ЗАРУБЕЖНЫЙ СЕРВЕР",
            [
                "ENTRY держит туннель до всех трёх серверов. Трафик идёт через один из них,",
                "остальные отдыхают в холодном резерве; при отказе или деградации трафик",
                "уходит на следующий. Клиентские конфиги не меняются. Сервер должен быть у",
                "другого хостера и в другой сети, чем основной и резервный EXIT, с чистой",
                "Ubuntu 24.04. Учётные записи на нём будут те же, что на основном EXIT.",
            ],
            "cyan",
        )
        server = ask_third_exit_server(
            int(exit_hosts["exit-managed"].get("ssh_listen_port", 56777)),
            taken_addresses,
            {**all_vars, **exit_vars},
        )
    elif server.ipv4 in taken_addresses:
        fail("Этот адрес уже занят другим сервером каскада: третьему EXIT нужен отдельный сервер")
    elif not server.automation_source_ipv4:
        fail("Третий EXIT не подготовлен: исходный IPv4 управляющего SSH-сеанса неизвестен")
    third_ipv4 = server.ipv4

    # Запасной транспорт включён: третьему EXIT нужно своё имя и свой сертификат.
    # Мастер чистой установки передаёт имя, уже сверенное с адресом сервера.
    if not all_vars.get("transit_tls_enabled"):
        tls_name = ""
    else:
        if tls_name is None:
            tls_name = prompt(f"Имя запасного транспорта для третьего EXIT ({third_ipv4})")
        tls_name = str(tls_name).strip().lower().rstrip(".")
        names = {
            str(values.get("transit_tls_server_name") or "")
            for values in exit_hosts.values()
            if isinstance(values, dict)
        }
        problem = transit_tls_name_problem(tls_name, "третьего EXIT", third_ipv4, names - {""})
        if problem:
            fail(problem)

    network = standby_transit_network(
        [
            exit_vars.get("exit_awg_subnet"),
            entry_vars.get("entry_standby_exit_subnet"),
            standby.get("exit_awg_subnet"),
            entry_vars.get("entry_client_subnet"),
            entry_vars.get("entry_legacy_client_subnet"),
            entry_vars.get("entry_mobile_client_subnet"),
            entry_vars.get("entry_ru_tun_address"),
        ]
    )
    exit_tunnel_ip, entry_tunnel_ip = list(network.hosts())[:2]
    exit_listen_port = int(exit_vars.get("exit_awg_listen_port", 443))
    used_ports = {
        int(entry_vars.get(key) or 0)
        for key in (
            "awg3_transit_listen_port",
            "entry_standby_exit_listen_port",
            "security_interserver_listen_port",
            "entry_awg0_listen_port",
            "entry_legacy_client_listen_port",
            "entry_mobile_client_listen_port",
            "entry_mobile_legacy_internal_port",
        )
    }
    entry_listen_port = max(
        int(entry_vars.get("awg3_transit_listen_port") or 39745),
        int(entry_vars.get("entry_standby_exit_listen_port") or 0),
    ) + 1
    while entry_listen_port in used_ports:
        entry_listen_port += 1
    if entry_listen_port > 65535:
        fail("Не найден свободный UDP-порт ENTRY для туннеля третьего EXIT")
    profile = standby_transit_profile(entry_vars.get("entry_awg1_obfuscation"))

    ssh_private = Path.home() / ".ssh" / "awg-iac-production"
    ssh_public = Path(str(ssh_private) + ".pub")
    if not ssh_private.is_file() or not ssh_public.is_file():
        fail("Не найден управляющий SSH-ключ awg-iac-production")
    if not prepared:
        entry_hosts = children.get("entry", {}).get("hosts", {})
        if isinstance(entry_hosts, dict) and any(
            isinstance(values, dict) and values.get("ansible_connection") == "local"
            for values in entry_hosts.values()
        ):
            confirm_standby_route(third_ipv4, server.port, "третий EXIT")
        else:
            print("Маршрут от ENTRY до нового сервера не проверен: установщик запущен не на ENTRY.")
        if STAGED_RUN is None:
            server = prepare_standby_exit_server(server, ssh_public, ssh_private, "третий EXIT")
        else:
            # Общий запуск нескольких функций: ключ ставится после последнего вопроса.
            STAGED_RUN.third = server

    entry_private = awg_private_key()
    exit_private = awg_private_key()
    transit_psk = awg_psk()
    vault_updates: dict[str, object] = {
        "vault_awg_entry_third_exit_private_key": entry_private,
        "vault_awg_entry_third_exit_peer_public_key": awg_public_key(exit_private),
        "vault_awg_entry_third_exit_psk": transit_psk,
        "vault_awg_entry_third_exit_entry_public_key": awg_public_key(entry_private),
        "vault_awg_third_header_protection_key": awg_private_key(),
        "vault_awg_third_exit_private_key": exit_private,
        "vault_third_exit_peers": [
            {
                "name": "entry",
                "public_key": awg_public_key(entry_private),
                "allowed_ips": [f"{entry_tunnel_ip}/32"],
                "preshared_key": transit_psk,
            }
        ],
    }
    # Пароль sudo нужен только пользователю не root, у которого sudo его спрашивает:
    # после входа по ключу он бывает пуст, и хранить тогда нечего.
    third_become = server.user != "root" and bool(server.password)
    if third_become:
        vault_updates["vault_exit_third_become_password"] = server.password
    if tls_name:
        material = dict(read_production_vault(production, vault_password).get(TRANSIT_TLS_VAULT_KEY) or {})
        material[THIRD_EXIT_HOST] = transit_material(tls_name, all_vars)
        vault_updates[TRANSIT_TLS_VAULT_KEY] = material
    # Vault и файлы inventory встают на место вместе, как у резервного EXIT.
    writes = InventoryWrites()
    writes.vault(production, vault_password, vault_updates)

    entry_vars.update(
        {
            "entry_third_exit_enabled": True,
            "entry_third_exit_interface": THIRD_EXIT_INTERFACE,
            "entry_third_exit_host": THIRD_EXIT_HOST,
            "entry_third_exit_public_ipv4": third_ipv4,
            "entry_third_exit_endpoint": f"{third_ipv4}:{exit_listen_port}",
            "entry_third_exit_listen_port": entry_listen_port,
            "entry_third_exit_tunnel_address": f"{entry_tunnel_ip}/32",
            "entry_third_exit_peer_tunnel_address": str(exit_tunnel_ip),
            "entry_third_exit_subnet": str(network),
            "entry_third_exit_obfuscation": profile,
        }
    )
    writes.yaml_write(entry_path, entry_vars)

    third_vars: dict[str, object] = {
        "ansible_host": third_ipv4,
        "ansible_user": server.user,
        "ansible_port": server.port,
        "ansible_become": True,
        "ansible_ssh_private_key_file": str(ssh_private),
        "ssh_listen_port": server.new_port,
        "security_allow_ssh_port_change": server.port != server.new_port,
        "security_automation_source_ipv4": server.automation_source_ipv4,
        # Резерв, как и резервный EXIT; какой именно - говорит exit_path_name.
        "exit_standby": True,
        "exit_path_name": "third",
        "awg_interserver_entry_address": f"{entry_tunnel_ip}/32",
        "exit_awg_address": f"{exit_tunnel_ip}/{network.prefixlen}",
        "exit_awg_subnet": str(network),
        "exit_awg_obfuscation": profile,
        "awg3_transit_address": f"{exit_tunnel_ip}/{network.prefixlen}",
        "awg3_peer_endpoint_port": entry_listen_port,
        "awg3_peer_tunnel_address": str(entry_tunnel_ip),
        "awg3_transit_allowed_ips": [f"{entry_tunnel_ip}/32"],
        "awg3_transit_obfuscation": profile,
        "awg3_transit_private_key": "{{ vault_awg_third_exit_private_key }}",
        "awg3_transit_peer_public_key": "{{ vault_awg_entry_third_exit_entry_public_key }}",
        "vault_awg_exit_private_key": "{{ vault_awg_third_exit_private_key }}",
        "vault_exit_peers": "{{ vault_third_exit_peers }}",
        "vault_awg3_header_protection_key": "{{ vault_awg_third_header_protection_key }}",
        "runtime_secrets_advertise_ipv4": third_ipv4,
    }
    if third_become:
        third_vars["ansible_become_password"] = "{{ vault_exit_third_become_password }}"
    if tls_name:
        third_vars["transit_tls_server_name"] = tls_name
    children["exit"]["hosts"][THIRD_EXIT_HOST] = third_vars
    writes.yaml_write(hosts_path, hosts_document)

    if all_vars.get("security_finalize_admin_access") is not False:
        all_vars["security_finalize_admin_access"] = False
        writes.yaml_write(all_path, all_vars)
    writes.apply()

    inventory_updated(
        "Production inventory обновлён: добавлен третий EXIT "
        f"({third_ipv4}); он будет установлен текущим deploy."
    )
    return True


def finish_staged_third_exit(production: Path, vault_password: Path, server: StandbyExitServer) -> None:
    """Поставить ключ на третий EXIT, названный в общем запуске нескольких функций."""
    ssh_private = Path.home() / ".ssh" / "awg-iac-production"
    prepared = prepare_standby_exit_server(
        server, Path(str(ssh_private) + ".pub"), ssh_private, "третий EXIT"
    )
    hosts_path = production / "hosts.yml"
    hosts_document = load_yaml(hosts_path)
    third = hosts_document["all"]["children"]["exit"]["hosts"][THIRD_EXIT_HOST]
    third["security_automation_source_ipv4"] = prepared.automation_source_ipv4
    # При входе по ключу сервер мог попросить войти другим пользователем, а пароль
    # sudo, если он нужен, становится известен только теперь.
    third["ansible_user"] = prepared.user
    become = prepared.user != "root" and bool(prepared.password)
    if become:
        third["ansible_become_password"] = "{{ vault_exit_third_become_password }}"
    yaml_write(hosts_path, hosts_document)
    if become:
        update_production_vault(
            production, vault_password, {"vault_exit_third_become_password": prepared.password}
        )


def disable_third_exit(production: Path, vault_password: Path) -> bool:
    """Отключить третий EXIT: каскад возвращается к основному и резервному.

    Меняются только inventory и Vault; третий туннель на ENTRY снимает обычный deploy.
    Сам сервер не изменяется.
    """
    hosts_path = production / "hosts.yml"
    entry_path = production / "group_vars" / "entry.yml"
    if not hosts_path.is_file() or not entry_path.is_file() or not vault_password.is_file():
        fail("Для отключения третьего EXIT нужны production inventory и пароль Vault")
    hosts_document = load_yaml(hosts_path)
    entry_vars = load_yaml(entry_path)
    host_present = third_exit_configured(hosts_document)
    entry_keys = [key for key in entry_vars if key.startswith("entry_third_exit_")]
    if not host_present and not entry_keys:
        print("Третий EXIT не подключён: отключать нечего.")
        return False
    if third_exit_carries_traffic(entry_vars):
        fail(
            "Зарубежный трафик сейчас идёт через третий EXIT, отключение оборвало бы его. "
            "Сначала переведите трафик на другой сервер: состояние - exit-path status, "
            "закрепить основной путь - exit-path use primary"
        )
    third: dict = {}
    if host_present:
        candidate = hosts_document["all"]["children"]["exit"]["hosts"][THIRD_EXIT_HOST]
        third = candidate if isinstance(candidate, dict) else {}
    address = str(third.get("ansible_host") or entry_vars.get("entry_third_exit_public_ipv4") or "")
    ui_panel(
        "ОТКЛЮЧЕНИЕ ТРЕТЬЕГО EXIT",
        [
            f"Сервер {address} выводится из каскада. ENTRY снимает третий туннель,",
            "зарубежный трафик идёт через основной и резервный EXIT. Клиентские",
            "конфиги не меняются. Сам сервер не изменяется: на нём остаются ключи его",
            "туннеля, его доля ключа хранилища и зашифрованная копия состояния",
            "контроллера. После отключения удалите сервер у хостера.",
        ],
        "yellow",
    )
    if not prompt_bool("Отключить третий EXIT", False):
        print("Третий EXIT оставлен подключённым.")
        raise SystemExit(0)
    # Файлы inventory и Vault встают на место вместе, как при отключении резервного EXIT.
    writes = InventoryWrites()
    if host_present:
        del hosts_document["all"]["children"]["exit"]["hosts"][THIRD_EXIT_HOST]
        writes.yaml_write(hosts_path, hosts_document)
    if entry_keys:
        for key in entry_keys:
            del entry_vars[key]
        writes.yaml_write(entry_path, entry_vars)
    vault_updates: dict[str, object] = {}
    material = read_production_vault(production, vault_password).get(TRANSIT_TLS_VAULT_KEY)
    if isinstance(material, dict) and THIRD_EXIT_HOST in material:
        vault_updates[TRANSIT_TLS_VAULT_KEY] = {
            host: value for host, value in material.items() if host != THIRD_EXIT_HOST
        }
    writes.vault(production, vault_password, vault_updates, remove=THIRD_EXIT_VAULT_KEYS)
    writes.apply()
    ports = {int(third.get(key) or 22) for key in ("ansible_port", "ssh_listen_port")}
    outside_inventory(forget_ssh_host, address, ports)
    inventory_updated(
        f"Production inventory обновлён: третий EXIT ({address}) отключён; третий туннель "
        "на ENTRY снимет текущий deploy."
    )
    return True


TRANSIT_TLS_VAULT_KEY = "vault_transit_tls"
_TRANSIT_TLS_NAME_RE = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


def transit_tls_certificate(name: str) -> tuple[str, str]:
    """Закрытый ключ и самоподписанный сертификат запасного транспорта (PEM).

    Сертификат не публичный намеренно: подключается к этому порту только ENTRY, и
    он доверяет именно этому сертификату. В TLS 1.3 сертификат сервера наблюдателю
    не виден, а в журналы прозрачности сертификатов имя EXIT не попадает.
    """
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    return key_pem, certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


def transit_ssh_keys() -> dict[str, str]:
    """Ключи третьего транспорта (SSH) одного EXIT: его сервера и ENTRY.

    К ключу управления каскадом отношения не имеют: войти с ними на сервер нельзя,
    отдельный sshd пускает по ним только к приёмнику туннеля.
    """
    from cryptography.hazmat.primitives.asymmetric import ed25519

    keys: dict[str, str] = {}
    for owner in ("host", "client"):
        key = ed25519.Ed25519PrivateKey.generate()
        keys[f"ssh_{owner}_key"] = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        ).decode("ascii")
        keys[f"ssh_{owner}_public"] = key.public_key().public_bytes(
            serialization.Encoding.OpenSSH,
            serialization.PublicFormat.OpenSSH,
        ).decode("ascii")
    return keys


def transit_material(name: str, all_vars: dict) -> dict[str, str]:
    """Что запасные транспорты одного EXIT хранят в Vault. У нового сервера всё своё."""
    private_key, certificate = transit_tls_certificate(name)
    material = {
        "uuid": str(uuid.uuid4()),
        "certificate": certificate,
        "private_key": private_key,
    }
    if all_vars.get("transit_ssh_enabled"):
        material.update(transit_ssh_keys())
    return material


def fallback_transport_in_use(entry_vars: dict, only: str = "") -> list[str]:
    """Пути, чей туннель сейчас идёт запасным транспортом (по файлу переключателя).

    only - имя одного транспорта; без него - любой, кроме прямого.
    """
    state_dir = Path(str(entry_vars.get("entry_exit_path_state_dir") or "/run/kalimera-exit-path"))
    try:
        state = json.loads((state_dir / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    paths = state.get("paths") if isinstance(state, dict) else None
    if not isinstance(paths, dict):
        return []
    return [
        name
        for name, entry in paths.items()
        if isinstance(entry, dict)
        and (entry.get("transport") == only if only else entry.get("transport") not in (None, "awg"))
    ]


TRANSIT_TLS_PANEL = [
    "Тот же туннель AmneziaWG внутри TLS по TCP: для случая, когда прямой путь",
    "по UDP перестаёт проходить. Одновременно открыт один транспорт; запасной",
    "не слушает, и его порт закрыт, пока ENTRY его не запросит.",
    "Каждому EXIT нужно своё имя, которое указывает на адрес этого сервера",
    "(A-запись, без проксирования). Сертификат создаётся здесь же и публичным",
    "не является: подключается только ENTRY.",
]
TRANSIT_TLS_SERVERS = (("exit-managed", "основного EXIT"), (STANDBY_EXIT_HOST, "резервного EXIT"))


class TransitTlsAnswers(NamedTuple):
    """Ответы о запасном транспорте: порт и имя каждого EXIT."""

    port: int
    names: dict[str, str]


def transit_tls_name_problem(
    name: str,
    title: str,
    address: str,
    taken: set[str],
    retry_hint: str = "повторите команду",
) -> str:
    """Почему имя не подходит серверу; пустая строка - имя подходит.

    Имя должно быть доменным, своим у каждого EXIT и указывать на адрес сервера.
    """
    if not _TRANSIT_TLS_NAME_RE.match(name):
        return f"Имя для {title} должно быть доменным именем вида st-4k7m2x.example.com"
    if name in taken:
        return "Каждому EXIT нужно своё имя: адреса у серверов разные"
    try:
        resolved = resolve_single_public_ipv4(name, f"Имя для {title}")
        expected = resolve_single_public_ipv4(address, f"Адрес {title}")
    except SystemExit as error:
        return str(error)
    if resolved != expected:
        return (
            f"Имя {name} указывает на {resolved}, а адрес {title} - {expected}. "
            f"Исправьте A-запись (без проксирования) и {retry_hint}."
        )
    return ""


def enable_fallback_transport(
    production: Path, vault_password: Path, answers: TransitTlsAnswers | None = None
) -> bool:
    """Включить запасной транспорт туннеля ENTRY - EXIT (docs/fallback-transport.md).

    Меняются только inventory и Vault; серверы настраивает обычный deploy, который
    идёт следом. Туннель при этом продолжает идти прямым транспортом: запасной
    не слушает и закрыт, пока прямой работает. answers передаёт мастер чистой
    установки: порт и имена уже спрошены и сверены с адресами серверов.
    """
    hosts_path = production / "hosts.yml"
    all_path = production / "group_vars" / "all" / "main.yml"
    if not hosts_path.is_file() or not all_path.is_file() or not vault_password.is_file():
        fail("Для включения запасного транспорта нужны production inventory и пароль Vault")
    hosts_document = load_yaml(hosts_path)
    all_vars = load_yaml(all_path)
    if all_vars.get("transit_tls_enabled"):
        print("Запасной транспорт уже включён; повторное включение не требуется.")
        return False
    if not standby_exit_configured(hosts_document):
        fail(
            "Запасной транспорт подключается к каскаду с резервным EXIT: транспортом "
            "управляет переключатель путей. Сначала: kalimera-deploy --resume "
            "--enable-standby-exit"
        )
    exit_hosts = hosts_document["all"]["children"]["exit"]["hosts"]
    servers = list(TRANSIT_TLS_SERVERS)
    if third_exit_configured(hosts_document):
        servers.append((THIRD_EXIT_HOST, "третьего EXIT"))
    for host, _title in servers:
        if not isinstance(exit_hosts.get(host), dict):
            fail(f"В inventory нет сервера {host}")
    names: dict[str, str] = {}
    if answers is None:
        ui_panel("ЗАПАСНОЙ ТРАНСПОРТ ТУННЕЛЯ ENTRY - EXIT", TRANSIT_TLS_PANEL, "cyan")
        port = prompt_port("TCP-порт запасного транспорта на EXIT", 443)
        # Сторож транспорта на EXIT закрывает этот порт, пока работает прямой
        # транспорт: совпадение с портом SSH отрезало бы ENTRY от управления EXIT.
        ssh_ports = {
            int(exit_hosts[host].get(key) or 0)
            for host, _title in servers
            for key in ("ansible_port", "ssh_listen_port", "security_previous_ssh_port")
        }
        if port in ssh_ports:
            fail(f"TCP-порт {port} занят SSH на EXIT: выберите для запасного транспорта другой порт")
        for host, title in servers:
            address = str(exit_hosts[host].get("ansible_host", ""))
            name = prompt(f"Имя для {title} ({address})").strip().lower().rstrip(".")
            problem = transit_tls_name_problem(name, title, address, set(names.values()))
            if problem:
                fail(problem)
            names[host] = name
    else:
        port = int(answers.port)
        for host, title in servers:
            name = str(answers.names.get(host, ""))
            if not _TRANSIT_TLS_NAME_RE.match(name) or name in names.values():
                fail(f"Имя запасного транспорта для {title} не задано или повторяется")
            names[host] = name

    material: dict[str, dict[str, str]] = {}
    for host, _title in servers:
        material[host] = transit_material(names[host], all_vars)
    # Сертификаты в Vault, имена серверов и признак транспорта встают на место вместе.
    writes = InventoryWrites()
    writes.vault(production, vault_password, {TRANSIT_TLS_VAULT_KEY: material})
    for host, _title in servers:
        exit_hosts[host]["transit_tls_server_name"] = names[host]
    writes.yaml_write(hosts_path, hosts_document)
    all_vars["transit_tls_enabled"] = True
    all_vars["transit_tls_port"] = port
    writes.yaml_write(all_path, all_vars)
    writes.apply()
    inventory_updated(
        "Production inventory обновлён: запасной транспорт туннеля включён; серверы "
        "настроит текущий deploy."
    )
    return True


class InstallResilience(NamedTuple):
    """Что мастер чистой установки ставит сверх базового каскада."""

    standby: StandbyExitServer | None
    transit_tls: TransitTlsAnswers | None
    size_masking: bool
    dns_via_exit: bool
    loss_switch: bool
    # Действует вместе с резервным EXIT, пока от него не отказались.
    cold_standby: bool = True
    # Выход через WARP: только после явного согласия владельца.
    exit_warp: bool = False
    # Обратная проверка: измерение, которое добавляет трафик; только с резервным
    # EXIT и только по отдельному ответу.
    reverse_probe: bool = False
    # Выбор самого быстрого пути до EXIT: только с резервным EXIT.
    fastest_path: bool = False
    # Третий EXIT: только вместе с резервным; имя запасного транспорта для него,
    # если транспорт включён.
    third: StandbyExitServer | None = None
    third_tls_name: str = ""


def ask_install_standby_exit(
    default_new_port: int, taken_addresses: set[str], check_route: bool
) -> StandbyExitServer | None:
    """Спросить резервный EXIT в мастере установки; None - каскад ставится без него.

    Ошибка в ответе не обрывает мастер: к этому разделу уже введено больше
    двадцати значений, поэтому вопрос задаётся заново. Маршрут до сервера
    измеряется сразу, пока ни один сервер не изменён.
    """
    while True:
        try:
            server = ask_standby_exit_server(default_new_port, taken_addresses)
        except SystemExit as error:
            print(str(error))
            server = None
        if server is not None and check_route:
            verdict = standby_route_verdict(server.ipv4, server.port)
            if verdict == "silent":
                print(standby_route_silent_message(server.ipv4, server.port))
            if verdict in ("silent", "declined"):
                server = None
        elif server is not None:
            print("Маршрут от ENTRY до резервного EXIT не проверен: установщик запущен не на ENTRY.")
        if server is not None:
            return server
        if not prompt_bool("Указать резервный EXIT заново (нет - установить каскад без него)", True):
            print("Каскад будет установлен без резервного EXIT и запасного транспорта.")
            return None


def ask_install_third_exit(
    default_new_port: int, taken_addresses: set[str], check_route: bool, settings: dict | None = None
) -> StandbyExitServer | None:
    """Спросить третий EXIT в мастере установки; None - каскад ставится без него.

    settings - запасной транспорт, выбранный в мастере раньше: с его портом
    сверяются SSH-порты сервера.
    """
    while True:
        try:
            server = ask_third_exit_server(default_new_port, taken_addresses, settings)
        except SystemExit as error:
            print(str(error))
            server = None
        if server is not None and check_route:
            verdict = standby_route_verdict(server.ipv4, server.port, "третий EXIT")
            if verdict == "silent":
                print(standby_route_silent_message(server.ipv4, server.port))
            if verdict in ("silent", "declined"):
                server = None
        elif server is not None:
            print("Маршрут от ENTRY до третьего EXIT не проверен: установщик запущен не на ENTRY.")
        if server is not None:
            return server
        if not prompt_bool("Указать третий EXIT заново (нет - установить каскад без него)", True):
            print("Каскад будет установлен без третьего EXIT.")
            return None


def ask_install_third_tls_name(address: str, taken: set[str]) -> str:
    """Имя запасного транспорта для третьего EXIT; спрашивается, пока не подойдёт."""
    while True:
        name = prompt(f"Имя для третьего EXIT ({address})").strip().lower().rstrip(".")
        problem = transit_tls_name_problem(name, "третьего EXIT", address, taken, "введите имя заново")
        if not problem:
            return name
        print(problem)


def ask_install_transit_tls(
    addresses: dict[str, str], busy_tcp_ports: set[int]
) -> TransitTlsAnswers | None:
    """Спросить порт и имена запасного транспорта; None - каскад ставится без него.

    addresses - адрес каждого EXIT по имени хоста inventory. Имя сверяется с
    адресом сразу: A-запись можно исправить и проверить снова, не начиная мастер
    заново.
    """
    while True:
        port = prompt_port("TCP-порт запасного транспорта на EXIT", 443)
        if port not in busy_tcp_ports:
            break
        print(f"TCP-порт {port} занят SSH одного из EXIT: выберите другой.")
    print(
        "Имя каждого EXIT должно указывать на его адрес (A-запись, без проксирования). "
        "Если запись ещё не создана, создайте её сейчас и нажмите Enter для повторной "
        "проверки; «-» - установить каскад без запасного транспорта."
    )
    names: dict[str, str] = {}
    for host, title in TRANSIT_TLS_SERVERS:
        address = addresses[host]
        previous: str | None = None
        while True:
            name = prompt(f"Имя для {title} ({address})", previous).strip().lower().rstrip(".")
            if name == "-":
                print("Каскад будет установлен без запасного транспорта.")
                return None
            problem = (
                transit_tls_name_problem(
                    name, title, address, set(names.values()), "нажмите Enter для повторной проверки"
                )
                if name
                else f"Укажите имя для {title} или «-»"
            )
            if not problem:
                break
            print(problem)
            previous = name or previous
        names[host] = name
    return TransitTlsAnswers(port, names)


def ask_install_resilience(
    exit_address: str,
    exit_ssh_ports: set[int],
    taken_addresses: set[str],
    check_route: bool,
    default_standby_port: int = 56777,
) -> InstallResilience:
    """Раздел мастера: резервный EXIT, запасной транспорт и функции без вопросов.

    Спрашивается только то, чего установщик знать не может: второй сервер и
    доменные имена. Остальное включается одним ответом. До этого раздела ни один
    сервер не изменён, поэтому отказ или ошибка ничего не оставляют после себя.
    """
    ui_panel(
        "ЧТО СТАВИТСЯ ВМЕСТЕ С КАСКАДОМ",
        [
            "Резервный EXIT - второй зарубежный сервер: ENTRY сам переводит на него",
            "зарубежный трафик, когда основной перестал отвечать. Нужен сервер с",
            "чистой Ubuntu 24.04 у другого хостера и в другой сети. Учётные записи на",
            "нём те же, что на основном EXIT.",
            "Запасной транспорт - тот же туннель внутри TLS по TCP на случай, когда",
            "UDP между серверами не проходит. Нужны резервный EXIT и по одному",
            "доменному имени с A-записью на адрес каждого EXIT.",
            "Без вопросов включаются маскировка размеров пакетов, зарубежный DNS через",
            "резолвер EXIT и уход с пути, который теряет пакеты.",
            "Холодный резерв - туннель до сервера, который не несёт трафик, закрыт между",
            "проверками: постоянного второго канала с адреса ENTRY нет. Действует вместе",
            "с резервным EXIT; выключается командой --disable-cold-standby.",
            "Третий EXIT - ещё один резерв к резервному: трафик идёт через самый",
            "быстрый из трёх, остальные отдыхают. Спрашивается после резервного.",
            "Обратная проверка - измерение для каскада с резервным EXIT: сервер,",
            "который перестал слышать ENTRY, сам отправляет ему короткие запросы, и по",
            "ним видно, односторонняя ли блокировка. Спрашивается отдельно.",
            "Всё ставится этим же запуском. Отказаться можно от любой части: позже она",
            "включается командой kalimera-deploy --resume.",
        ],
        "cyan",
    )
    standby: StandbyExitServer | None = None
    transit_tls: TransitTlsAnswers | None = None
    if prompt_bool("Подключить резервный EXIT", True):
        standby = ask_install_standby_exit(default_standby_port, taken_addresses, check_route)
    if standby is not None and prompt_bool("Включить запасной транспорт туннеля (TLS по TCP)", True):
        transit_tls = ask_install_transit_tls(
            {"exit-managed": exit_address, STANDBY_EXIT_HOST: standby.ipv4},
            exit_ssh_ports | {standby.port, standby.new_port},
        )
    third: StandbyExitServer | None = None
    third_tls_name = ""
    if standby is not None and prompt_bool("Подключить третий EXIT", False):
        # Третий EXIT спрашивается после порта запасного транспорта: совпадение его
        # порта SSH с этим портом раньше не замечалось, и сторож транспорта закрывал SSH.
        third = ask_install_third_exit(
            default_standby_port,
            taken_addresses | {standby.ipv4},
            check_route,
            {"transit_tls_enabled": True, "transit_tls_port": transit_tls.port} if transit_tls is not None else {},
        )
    if third is not None and transit_tls is not None:
        third_tls_name = ask_install_third_tls_name(third.ipv4, set(transit_tls.names.values()))
    features = "маскировку размеров пакетов, зарубежный DNS через EXIT"
    if standby is not None:
        features += ", уход с теряющего пути, холодный резерв и выбор самого быстрого пути"
    size_masking = dns_via_exit = cold_standby = True
    loss_switch = fastest_path = standby is not None
    if not prompt_bool(f"Включить {features}", True):
        size_masking = prompt_bool("Маскировка размеров пакетов AmneziaWG", True)
        dns_via_exit = prompt_bool("Зарубежный DNS через резолвер EXIT", True)
        if standby is not None:
            loss_switch = prompt_bool("Уход с пути до EXIT, который теряет пакеты", True)
            cold_standby = prompt_bool(
                "Холодный резерв: туннель до EXIT без трафика закрыт между проверками", True
            )
            fastest_path = prompt_bool(FASTEST_PATH_QUESTION, True)
    # Обратная проверка - измерение, а не защита, и она добавляет исходящий
    # трафик EXIT: общий ответ «включить всё» на неё не распространяется. Без
    # резервного EXIT её результат некому записать, и вопрос не задаётся.
    reverse_probe = standby is not None and prompt_bool(REVERSE_PROBE_QUESTION, False)
    # Отдельный вопрос с ответом «нет» по умолчанию: функция принимает условия
    # сторонней службы, и общий ответ «включить всё» на неё не распространяется.
    exit_warp = confirm_exit_warp()
    return InstallResilience(
        standby, transit_tls, size_masking, dns_via_exit, loss_switch, cold_standby, exit_warp,
        reverse_probe, fastest_path, third, third_tls_name,
    )


def install_resilience_summary(resilience: InstallResilience) -> str:
    """Одной строкой: что из дополнительных функций ставится вместе с каскадом."""
    parts: list[str] = []
    if resilience.standby is not None:
        parts.append(f"резервный EXIT ({resilience.standby.ipv4})")
        if resilience.third is not None:
            parts.append(f"третий EXIT ({resilience.third.ipv4})")
        if resilience.transit_tls is not None:
            parts.append(f"запасной транспорт на TCP/{resilience.transit_tls.port}")
        if resilience.loss_switch:
            parts.append("уход с теряющего пути")
        if resilience.cold_standby:
            parts.append("холодный резерв")
        if resilience.fastest_path:
            parts.append("выбор самого быстрого пути")
        if resilience.reverse_probe:
            parts.append("обратная проверка")
    if resilience.size_masking:
        parts.append("маскировка размеров пакетов")
    if resilience.dns_via_exit:
        parts.append("зарубежный DNS через резолвер EXIT")
    if resilience.exit_warp:
        parts.append("выход через WARP")
    return ", ".join(parts)


def apply_install_resilience(
    inventory: Path,
    vault_password: Path,
    repo: Path,
    resilience: InstallResilience,
    pending_passwords: dict[str, str] | None = None,
) -> None:
    """Дописать в собранный inventory чистой установки то, что выбрано в мастере.

    Те же функции, что включают команды kalimera-deploy --resume на работающем
    каскаде: они меняют только inventory и Vault. Вызывается до того, как
    inventory становится production, поэтому серверы сразу ставятся со всем
    выбранным, одним deploy. pending_passwords - куда положить пароль учётной
    записи, если его пришлось создать: мастер покажет его вместе с остальными.
    """
    if resilience.standby is not None:
        enable_standby_exit(inventory, vault_password, resilience.standby)
        if resilience.transit_tls is not None:
            enable_fallback_transport(inventory, vault_password, resilience.transit_tls)
        # Третий EXIT - после транспорта: его имя транспорта дописывается к уже
        # включённому.
        if resilience.third is not None:
            enable_third_exit(inventory, vault_password, resilience.third, resilience.third_tls_name)
        # Новому серверу нужны доля ключа хранилища, ключ обмена долями и те же
        # учётные записи, что у основного EXIT.
        ensure_runtime_secret_material(inventory, vault_password)
        ensure_admin_account_material(
            inventory, vault_password, repo, pending_passwords=pending_passwords
        )
        if resilience.loss_switch:
            set_loss_switch(inventory, True)
        # Холодный резерв действует сам; записывается только отказ от него.
        if not resilience.cold_standby:
            set_cold_standby(inventory, False)
        if resilience.reverse_probe:
            set_reverse_probe(inventory, True)
        if resilience.fastest_path:
            set_fastest_path(inventory, True)
    if resilience.dns_via_exit:
        set_dns_via_exit(inventory, True)
    # Согласие владельца получено в мастере: здесь только запись в inventory.
    if resilience.exit_warp:
        set_exit_warp(inventory, True)


def disable_fallback_transport(production: Path, vault_password: Path) -> bool:
    """Выключить запасной транспорт: на EXIT остаётся один прямой транспорт."""
    hosts_path = production / "hosts.yml"
    all_path = production / "group_vars" / "all" / "main.yml"
    entry_path = production / "group_vars" / "entry.yml"
    if not hosts_path.is_file() or not all_path.is_file() or not vault_password.is_file():
        fail("Для выключения запасного транспорта нужны production inventory и пароль Vault")
    all_vars = load_yaml(all_path)
    if not all_vars.get("transit_tls_enabled"):
        print("Запасной транспорт не включён: выключать нечего.")
        return False
    busy = fallback_transport_in_use(load_yaml(entry_path) if entry_path.is_file() else {})
    if busy:
        fail(
            "Туннель сейчас идёт запасным транспортом, выключение оборвало бы его. "
            "Сначала верните прямой транспорт: exit-path retest, затем exit-path status"
        )
    if all_vars.get("transit_ssh_enabled"):
        print("Вместе с ним выключится и третий транспорт (SSH): он работает только в паре.")
    if not prompt_bool("Выключить запасной транспорт туннеля", False):
        print("Запасной транспорт оставлен включённым.")
        raise SystemExit(0)
    for key in ("transit_tls_enabled", "transit_tls_port", *TRANSIT_SSH_KEYS):
        all_vars.pop(key, None)
    # Файлы встают на место вместе: с убранным признаком транспорта и оставшимися
    # именами и сертификатами повтор команды отвечал бы «выключать нечего».
    writes = InventoryWrites()
    writes.yaml_write(all_path, all_vars)
    hosts_document = load_yaml(hosts_path)
    exit_hosts = hosts_document.get("all", {}).get("children", {}).get("exit", {}).get("hosts", {})
    for values in exit_hosts.values() if isinstance(exit_hosts, dict) else []:
        if isinstance(values, dict):
            values.pop("transit_tls_server_name", None)
    writes.yaml_write(hosts_path, hosts_document)
    writes.vault(production, vault_password, remove=(TRANSIT_TLS_VAULT_KEY,))
    writes.apply()
    inventory_updated(
        "Production inventory обновлён: запасной транспорт выключен; службы и сторожа "
        "транспорта на серверах снимет текущий deploy."
    )
    return True


TRANSIT_SSH_KEYS = ("transit_ssh_enabled", "transit_ssh_port")
TRANSIT_SSH_PORT = 2222
TRANSIT_SSH_PANEL = [
    "Тот же туннель AmneziaWG внутри SSH. Последний в очереди: до него доходит,",
    "только если не проходят ни UDP, ни TLS, а SSH проходит. Пока он не нужен,",
    "порт на EXIT закрыт и не слушает.",
    "На EXIT это отдельный sshd без прав root, со своим портом и ключом: войти",
    "через него на сервер нельзя. Настройки основного SSH не меняются.",
]


def transit_ssh_port_problem(port: int, all_vars: dict, exit_hosts: dict) -> str:
    """Почему порт не подходит третьему транспорту; пустая строка - подходит."""
    if port == 22:
        return (
            "TCP-порт 22 не подходит: новый сервер до первой установки принимает SSH на нём, а "
            "сторож транспорта закрыл бы его для ENTRY"
        )
    ssh_ports = {
        int(values.get(key) or 0)
        for values in exit_hosts.values()
        if isinstance(values, dict)
        for key in ("ansible_port", "ssh_listen_port", "security_previous_ssh_port")
    }
    if port in ssh_ports:
        return f"TCP-порт {port} занят SSH на EXIT: сторож транспорта закрыл бы управление сервером"
    if port == int(all_vars.get("transit_tls_port", 443)):
        return f"TCP-порт {port} занят запасным транспортом (TLS)"
    if port == int(all_vars.get("security_liveness_port") or SECURITY_LIVENESS_PORT):
        return f"TCP-порт {port} занят проверкой адреса сервера"
    return ""


def enable_ssh_transport(production: Path, vault_password: Path) -> bool:
    """Включить третий транспорт туннеля: внутри SSH (docs/fallback-transport.md)."""
    hosts_path = production / "hosts.yml"
    all_path = production / "group_vars" / "all" / "main.yml"
    if not hosts_path.is_file() or not all_path.is_file() or not vault_password.is_file():
        fail("Для включения третьего транспорта нужны production inventory и пароль Vault")
    all_vars = load_yaml(all_path)
    if all_vars.get("transit_ssh_enabled"):
        print("Третий транспорт (SSH) уже включён; повторное включение не требуется.")
        return False
    if not all_vars.get("transit_tls_enabled"):
        fail(
            "Третий транспорт (SSH) пробуется после запасного (TLS) и пользуется его "
            "сторожем. Сначала: kalimera-deploy --resume --enable-fallback-transport"
        )
    exit_hosts = load_yaml(hosts_path)["all"]["children"]["exit"]["hosts"]
    material = read_production_vault(production, vault_password).get(TRANSIT_TLS_VAULT_KEY)
    if not isinstance(material, dict) or any(host not in material for host in exit_hosts):
        fail("В Vault нет параметров запасного транспорта для всех EXIT: выполните kalimera-deploy --resume")
    ui_panel("ТРЕТИЙ ТРАНСПОРТ ТУННЕЛЯ ENTRY - EXIT: SSH", TRANSIT_SSH_PANEL, "cyan")
    port = prompt_port("TCP-порт третьего транспорта на EXIT", TRANSIT_SSH_PORT)
    problem = transit_ssh_port_problem(port, all_vars, exit_hosts)
    if problem:
        fail(problem + ". Выберите другой порт.")
    writes = InventoryWrites()
    writes.vault(production, vault_password, {
        TRANSIT_TLS_VAULT_KEY: {host: {**values, **transit_ssh_keys()} for host, values in material.items()}
    })
    all_vars["transit_ssh_enabled"] = True
    all_vars["transit_ssh_port"] = port
    writes.yaml_write(all_path, all_vars)
    writes.apply()
    inventory_updated(
        "Production inventory обновлён: третий транспорт туннеля (SSH) включён; серверы "
        "настроит текущий deploy."
    )
    return True


def disable_ssh_transport(production: Path, vault_password: Path) -> bool:
    """Выключить третий транспорт: остаются прямой и запасной (TLS)."""
    all_path = production / "group_vars" / "all" / "main.yml"
    entry_path = production / "group_vars" / "entry.yml"
    if not all_path.is_file() or not vault_password.is_file():
        fail("Для выключения третьего транспорта нужны production inventory и пароль Vault")
    all_vars = load_yaml(all_path)
    if not all_vars.get("transit_ssh_enabled"):
        print("Третий транспорт (SSH) не включён: выключать нечего.")
        return False
    if fallback_transport_in_use(load_yaml(entry_path) if entry_path.is_file() else {}, "ssh"):
        fail(
            "Туннель сейчас идёт внутри SSH, выключение оборвало бы его. Сначала верните "
            "прямой транспорт: exit-path retest, затем exit-path status"
        )
    if not prompt_bool("Выключить третий транспорт туннеля (SSH)", False):
        print("Третий транспорт оставлен включённым.")
        raise SystemExit(0)
    for key in TRANSIT_SSH_KEYS:
        all_vars.pop(key, None)
    writes = InventoryWrites()
    writes.yaml_write(all_path, all_vars)
    material = read_production_vault(production, vault_password).get(TRANSIT_TLS_VAULT_KEY)
    if isinstance(material, dict):
        writes.vault(production, vault_password, {TRANSIT_TLS_VAULT_KEY: {
            host: {key: value for key, value in values.items() if not key.startswith("ssh_")}
            for host, values in material.items()
        }})
    writes.apply()
    inventory_updated(
        "Production inventory обновлён: третий транспорт (SSH) выключен; его службы и ключи "
        "на серверах снимет текущий deploy."
    )
    return True


PRIMARY_EXIT_HOST = "exit-managed"


class ExitSlot(NamedTuple):
    """Место EXIT в каскаде.

    name - имя пути у переключателя (exit-path use ИМЯ) и значение ключа
    --replace-exit; host - сервер в inventory; who, whom и by - как место названо
    в сообщениях (кто, кого, кем).
    """

    name: str
    host: str
    who: str
    whom: str
    by: str


EXIT_SLOTS: tuple[ExitSlot, ...] = (
    ExitSlot("primary", PRIMARY_EXIT_HOST, "основной EXIT", "основного EXIT", "основным EXIT"),
    ExitSlot("standby", STANDBY_EXIT_HOST, "резервный EXIT", "резервного EXIT", "резервным EXIT"),
    ExitSlot("third", THIRD_EXIT_HOST, "третий EXIT", "третьего EXIT", "третьим EXIT"),
)
# Значение ключа --replace-exit без имени места: установщик спросит сам.
REPLACE_EXIT_ASK = "ask"
# Место, которое заменил этот запуск (replace_exit); пусто - замены не было.
REPLACED_EXIT_SLOT = ""


def exit_slot(name: str) -> ExitSlot:
    return next(slot for slot in EXIT_SLOTS if slot.name == name)


def configured_exit_slots(hosts_document: dict) -> list[ExitSlot]:
    """Места EXIT, занятые в этом каскаде, в порядке основной - резервный - третий."""
    exit_hosts = hosts_document.get("all", {}).get("children", {}).get("exit", {}).get("hosts", {})
    if not isinstance(exit_hosts, dict):
        return []
    return [slot for slot in EXIT_SLOTS if isinstance(exit_hosts.get(slot.host), dict)]


def exit_path_state(entry_vars: dict) -> dict[str, object]:
    """Что переключатель путей на этой машине знает о путях до EXIT.

    active - имя пути, через который идёт зарубежный трафик; failing - пути, чья
    проверка сейчас не проходит, либо None, если переключатель этого не записал.
    Пусто, если файла переключателя нет: установщик запущен не на ENTRY либо
    переключатель не работает.
    """
    state_dir = Path(str(entry_vars.get("entry_exit_path_state_dir") or "/run/kalimera-exit-path"))
    try:
        interface = (state_dir / "active").read_text(encoding="utf-8").strip()
    except OSError:
        return {}
    names = {
        str(entry_vars.get("entry_standby_exit_interface") or STANDBY_EXIT_INTERFACE): "standby",
        str(entry_vars.get("entry_third_exit_interface") or THIRD_EXIT_INTERFACE): "third",
    }
    failing: set[str] | None
    try:
        saved = json.loads((state_dir / "state.json").read_text(encoding="utf-8"))
        failing = {
            str(name) for name, item in saved["paths"].items() if int(item.get("fail") or 0) > 0
        }
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        failing = None
    return {"active": names.get(interface, "primary"), "failing": failing}


# --- Замена сервера, которая ещё не применена целиком ---
#
# Замена EXIT (--replace-exit) и восстановление FRONT (--restore-front) записывают
# в inventory новый сервер, а серверы настраивает deploy, который идёт следом.
# Пока он не дошёл до конца, inventory отличается от применённого. Отметка на
# контроллере говорит, что это отличие - именно замена: по ней запуск без
# сервера, который не отвечает по SSH (--skip-unreachable), отличает прерванную
# замену от чужих неприменённых изменений. slot в отметке - место сервера:
# primary, standby, third или front.

REPLACEMENT_NAME = "replacement.json"


def pending_replacement(state_root: Path | None) -> dict | None:
    """Отметка о замене сервера, которая начата и ещё не применена целиком."""
    if state_root is None:
        return None
    record = cascade_state.load_json(state_root / REPLACEMENT_NAME)
    return record if record and record.get("host") else None


def remember_replacement(state_root: Path, production: Path, **fields: object) -> None:
    """Записать отметку о замене вместе с отпечатком нынешнего inventory."""
    record = dict(pending_replacement(state_root) or {})
    record.update(fields)
    record["inventory"] = cascade_state.inventory_digest(production)
    cascade_state.write_private(
        state_root / REPLACEMENT_NAME, json.dumps(record, ensure_ascii=False, indent=2) + "\n"
    )


def refresh_replacement(state_root: Path, production: Path) -> None:
    """При выходе из запуска запомнить, каким замена оставила inventory.

    Следующий запуск сверит с этим отпечатком inventory до своих изменений: если
    они совпали, в inventory нет ничего, кроме этой замены.
    """
    try:
        if pending_replacement(state_root):
            remember_replacement(state_root, production)
    except Exception:  # noqa: BLE001 - отметка не должна менять итог запуска
        pass


def refreshes_replacement(
    starts_replacement: bool, other_command: bool, state_root: Path, inventory_at_start: str
) -> bool:
    """Вправе ли этот запуск при выходе обновить отпечаток inventory в отметке о замене.

    Отпечаток говорит следующему запуску: в inventory нет ничего, кроме замены.
    Поэтому его обновляет только запуск, который сам начал замену, и простое её
    продолжение (обычное применение поверх inventory, каким его оставила
    замена). Запуск с другой командой меняет inventory по-своему: если бы он
    обновил отметку, его изменения сошли бы за замену и применились бы без
    сервера, который пропущен.
    """
    if starts_replacement:
        return True
    if other_command:
        return False
    return (pending_replacement(state_root) or {}).get("inventory") == inventory_at_start


def forget_replacement(state_root: Path) -> None:
    """Замена применена целиком: отметка больше не нужна."""
    with contextlib.suppress(OSError):
        (state_root / REPLACEMENT_NAME).unlink(missing_ok=True)


def settle_replacement(
    state_root: Path, hosts_document: dict, all_vars: dict, inventory_at_start: str
) -> None:
    """Убрать отметку о замене, которая уже применена, а запуск оборвался в самом конце.

    Признак: inventory совпадает с применённым целиком, и переход SSH завершён.
    """
    if not pending_replacement(state_root):
        return
    if cascade_state.inventory_is_applied(state_root, inventory_at_start) and not ssh_transition_pending(
        hosts_document, all_vars
    ):
        forget_replacement(state_root)


def unreachable_servers(hosts_document: dict, skip: set[str]) -> list[tuple[str, str, dict]]:
    """Серверы каскада, которые не отвечают по управляющему SSH: (группа, имя, переменные).

    skip - имена, которые проверять не нужно: сервер, который сейчас заменяют.
    """
    silent: list[tuple[str, str, dict]] = []
    children = hosts_document.get("all", {}).get("children", {})
    for group in ("entry", "exit", "front"):
        hosts = children.get(group, {}).get("hosts", {})
        for name, variables in (hosts.items() if isinstance(hosts, dict) else []):
            if not isinstance(variables, dict) or name in skip:
                continue
            if variables.get("ansible_connection") == "local":
                continue
            if not ssh_connection_works(
                str(variables.get("ansible_host") or ""),
                str(variables.get("ansible_user") or "kalimera"),
                int(variables.get("ansible_port") or 22),
                Path(str(variables.get("ansible_ssh_private_key_file") or "")),
            ):
                silent.append((group, str(name), variables))
    note = quarantine_note([str(variables.get("ansible_host") or "") for _group, _name, variables in silent])
    if note:
        print(note)
    return silent


def quarantined_addresses(addresses: list[str]) -> list[str]:
    """Какие из адресов в карантине переключателя путей: ENTRY сам отклоняет соединения с ними."""
    if not EXIT_PATH_SCRIPT.is_file():
        return []
    try:
        records = json.loads(EXIT_PATH_QUARANTINE.read_text(encoding="utf-8"))
        resting = {str(item.get("address")) for item in records.values()}
    except (OSError, ValueError, AttributeError):
        return []
    return sorted(resting.intersection(addresses))


def quarantine_note(addresses: list[str]) -> str:
    """Причина молчания серверов, адреса которых в карантине; пустая строка - дело не в нём."""
    return "\n".join(
        f"Адрес {address} в карантине: ENTRY к нему не обращается. Вернуть: exit-path quarantine off"
        for address in quarantined_addresses(addresses)
    )


def servers_skipped_by_replacement(
    hosts_document: dict,
    all_vars: dict,
    replaced_host: str,
    state_root: Path | None,
    inventory_at_start: str,
) -> list[str]:
    """Серверы, без которых пойдёт замена: они не отвечают по SSH, и запуск их пропустит.

    Пропустить можно резервный и третий EXIT и FRONT. Если не отвечает сервер,
    без которого конфигурация не применяется, либо замену без сервера начинать
    нельзя, функция останавливает запуск до первой записи в inventory.
    """
    silent = unreachable_servers(hosts_document, {replaced_host})
    for group, name, variables in silent:
        if deferrable_host(group, variables):
            continue
        address = str(variables.get("ansible_host") or "")
        if group == "exit":
            fail(
                f"Основной EXIT ({address}) не отвечает по SSH, а без него конфигурация каскада "
                "не применяется. Сначала замените его: kalimera-deploy --resume --replace-exit "
                "primary; затем повторите эту команду. Ничего не изменено."
            )
        fail(
            f"Сервер {name} ({address}) не отвечает по SSH, а без него конфигурация каскада не "
            "применяется. Верните его на связь и повторите команду. Ничего не изменено."
        )
    if not silent:
        return []
    names = ", ".join(
        f"{name} ({variables.get('ansible_host')})" for _group, name, variables in silent
    )
    if ssh_transition_pending(hosts_document, all_vars):
        fail(
            f"Не отвечает по SSH: {names}. На серверах не завершён переход SSH прежней "
            "операции: его этап проверяет вход на каждый сервер. Верните сервер на связь и "
            "выполните kalimera-deploy --resume, затем повторите замену. Ничего не изменено."
        )
    # Записи обычного запуска, остановленного из-за этого же сервера, и команды
    # --domains замене не мешают: ключей в них нет, и применит их она сама.
    stopped = bool(inventory_at_start) and inventory_at_start == stopped_run_inventory(state_root, plain_only=True)
    if not cascade_state.inventory_is_applied(state_root, inventory_at_start) and not stopped:
        fail(
            f"Не отвечает по SSH: {names}. В inventory есть изменения, которые ещё не "
            "применены целиком (что это было: kalimera-deploy --journal), либо контроллер ещё "
            "не записал применённую конфигурацию. Замена без сервера возможна только поверх "
            "inventory, применённого целиком. Ничего не изменено."
        )
    return [name for _group, name, _variables in silent]


def controller_runs_on_entry(hosts_document: dict) -> bool:
    """Запущен ли установщик на самом ENTRY (обычная схема)."""
    entry_hosts = (
        hosts_document.get("all", {}).get("children", {}).get("entry", {}).get("hosts", {})
    )
    return isinstance(entry_hosts, dict) and any(
        isinstance(values, dict) and values.get("ansible_connection") == "local"
        for values in entry_hosts.values()
    )


def passwordless_sudo_works(host: str, user: str, port: int, private_key: Path) -> bool:
    """Выполняется ли на сервере sudo без пароля для этого пользователя.

    Вход идёт только управляющим ключом (IdentitiesOnly), как и проверка этого
    ключа в new_server_login: ключ из ssh-agent владельца её не подменяет.
    """
    result = SESSION.run(
        [
            require_command("ssh"), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ConnectTimeout=10", "-o", "ConnectionAttempts=1",
            "-i", str(private_key), "-p", str(port), f"{user}@{host}", "sudo -n true",
        ],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return result.returncode == 0


def show_control_key_hint(public_key: Path) -> None:
    """Сказать перед вопросом о пароле, как открыть сервер без пароля.

    Пустой ответ на вопрос о пароле - вход по ключу: своим файлом ключа, который
    сервер уже принимает, либо управляющим ключом каскада, если его указали
    хостеру при создании сервера. Управляющий ключ показывается здесь же.
    """
    say(
        "Если у сервера нет пароля и вход только по SSH-ключу, на вопрос о пароле нажмите Enter и "
        "укажите файл закрытого ключа, которым вы входите на сервер. Пользователь может быть не root."
    )
    try:
        line = public_key.read_text(encoding="utf-8").strip()
    except OSError:
        return
    if not line:
        return
    say(
        "Файл не нужен, если на сервере уже стоит управляющий ключ каскада: укажите при создании "
        "сервера этот ключ либо сами допишите его в ~/.ssh/authorized_keys пользователя, и на оба "
        "вопроса нажмите Enter:"
    )
    # Ключ стоит с начала строки: с отступом он на два знака не помещался в окно
    # в 100 столбцов и переносился посреди имени.
    print(line)


def ensure_control_key(ssh_private: Path) -> None:
    """Создать управляющую пару ключей каскада, если её ещё нет."""
    if not ssh_private.exists():
        ssh_private.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        run(
            [
                require_command("ssh-keygen"),
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                str(ssh_private),
                "-C",
                "awg-iac-production",
            ]
        )
    ssh_private.chmod(0o600)


class LoginKey(NamedTuple):
    """Закрытый SSH-ключ владельца, которым новый сервер открывается в первый раз.

    Ключ принадлежит владельцу. Путь к файлу и парольная фраза живут только в
    памяти установщика на время запуска: в inventory, Vault, журнал и каталог
    состояния они не попадают, а сам файл установщик не меняет и не удаляет.
    """

    path: Path
    passphrase: str = ""


class LoginKeyError(Exception):
    """Ключ владельца не годится для входа; текст - причина простыми словами."""


# Сколько раз спрашивается файл ключа, парольная фраза и пароль sudo и сколько раз
# повторяется вход по ключу: столько же, сколько bootstrap_key повторяет пароль.
LOGIN_ATTEMPTS = 3
# Срок одного входа ключом владельца: как у установки ключа по паролю.
LOGIN_KEY_TIMEOUT = 45
_PRIVATE_KEY_HEAD_RE = re.compile(r"-{5}BEGIN [A-Z0-9 ]*PRIVATE KEY-{5}")
_PUBLIC_KEY_PREFIXES = ("ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-")
# Облачные образы Ubuntu принимают ключ и для root, но вместо команды отвечают
# этой фразой. Имя берётся только в виде, допустимом для учётной записи: это
# ответ сервера, и он попадёт в inventory.
_LOGIN_AS_RE = re.compile(r'Please login as the user "([a-z_][a-z0-9_-]{0,31})"')


def login_key_problem(path: Path) -> str:
    """Почему файл не годится как закрытый ключ для ssh; пустая строка - годится.

    Права файла установщик не исправляет: ключ принадлежит владельцу, поэтому
    называется точная команда.
    """
    try:
        status = path.stat()
    except OSError:
        return f"файла {path} нет либо он недоступен."
    if not stat.S_ISREG(status.st_mode):
        return f"{path} - не обычный файл."
    try:
        with path.open("rb") as handle:
            head = handle.read(4096).decode("utf-8", "replace").lstrip()
    except OSError as error:
        return f"файл {path} не читается ({error.strerror or type(error).__name__})."
    if path.name.endswith(".pub") or head.startswith(_PUBLIC_KEY_PREFIXES):
        return (
            f"{path} - открытый ключ. Нужен файл закрытого ключа: обычно он лежит рядом, "
            "под тем же именем без .pub."
        )
    if head.startswith("PuTTY-User-Key-File"):
        return (
            f"{path} - ключ в формате PuTTY. Сохраните его в формате OpenSSH "
            "(PuTTYgen: Conversions - Export OpenSSH key) и укажите новый файл."
        )
    if not _PRIVATE_KEY_HEAD_RE.match(head):
        return f"{path} не похож на закрытый ключ: файл начинается не со строки BEGIN ... PRIVATE KEY."
    if stat.S_IMODE(status.st_mode) & 0o077:
        return (
            f"файл {path} открыт другим пользователям, и ssh такой ключ не принимает. "
            f"Выполните и укажите файл снова:\n  chmod 600 {shlex.quote(str(path))}"
        )
    return ""


def ssh_keygen_environment() -> dict[str, str]:
    """Окружение ssh-keygen, в котором он не зовёт оконный запрос парольной фразы."""
    environment = {
        name: value
        for name, value in os.environ.items()
        if name not in ("DISPLAY", "WAYLAND_DISPLAY", "SSH_ASKPASS")
    }
    environment["SSH_ASKPASS_REQUIRE"] = "never"
    return environment


def login_key_is_protected(path: Path) -> bool | None:
    """Защищён ли закрытый ключ парольной фразой; None - ssh-keygen не читает файл как ключ."""
    try:
        result = subprocess.run(
            [require_command("ssh-keygen"), "-y", "-P", "", "-f", str(path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=ssh_keygen_environment(),
            timeout=30,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None
    if result.returncode == 0:
        return False
    return True if b"incorrect passphrase" in (result.stderr or b"") else None


def login_key_scratch_directory() -> str | None:
    """Каталог в памяти для копии ключа владельца без парольной фразы; None - такого нет.

    Копия на постоянном диске оставалась бы в его свободных блоках и после
    удаления. От root это /run, как у остальных временных секретов установщика;
    без прав root - каталог сеанса пользователя либо /dev/shm.
    """
    for candidate in (volatile_directory(), os.environ.get("XDG_RUNTIME_DIR"), "/dev/shm"):
        if candidate and os.path.isdir(candidate) and os.access(candidate, os.W_OK | os.X_OK):
            return candidate
    return None


# Каталог копии ключа владельца без парольной фразы. Копия живёт один вход:
# снятие фразы и сам вход вместе короче IDENTITY_COPY_MAX_AGE секунд.
IDENTITY_COPY_PREFIX = "kalimera-login-key-"
IDENTITY_COPY_MAX_AGE = 600


def remove_stale_login_key_copies() -> None:
    """Удалить копии ключа владельца, которые оставил оборванный запуск.

    Запуск, который убит (SIGKILL, нехватка памяти), копию за собой не удаляет,
    и она лежала бы в памяти до перезагрузки. Каталог моложе срока не трогается:
    им может пользоваться другой запуск, который входит на сервер прямо сейчас.
    """
    scratch = login_key_scratch_directory()
    if scratch is None:
        return
    with contextlib.suppress(OSError):
        for stale in Path(scratch).glob(f"{IDENTITY_COPY_PREFIX}*"):
            with contextlib.suppress(OSError):
                status = stale.lstat()
                if (
                    stat.S_ISDIR(status.st_mode)
                    and status.st_uid == os.geteuid()
                    and time.time() - status.st_mtime > IDENTITY_COPY_MAX_AGE
                ):
                    shutil.rmtree(stale, ignore_errors=True)


@contextlib.contextmanager
def hangup_as_interrupt() -> Iterator[None]:
    """На время блока обрыв SSH (SIGHUP) и остановка (SIGTERM) идут тем же путём, что Ctrl+C.

    По умолчанию эти сигналы завершают процесс сразу, без блоков finally:
    временный файл с секретом остался бы лежать. Обработчик, который уже стоит
    (запуск нескольких функций, защищённая часть deploy), не заменяется.
    """
    replaced: dict[int, object] = {}
    for name in ("SIGHUP", "SIGTERM"):
        number = getattr(signal, name, None)
        if number is None:
            continue
        with contextlib.suppress(OSError, ValueError):
            if signal.getsignal(number) is signal.SIG_DFL:
                replaced[number] = signal.signal(number, _raise_keyboard_interrupt)
    try:
        yield
    finally:
        for number, handler in replaced.items():
            with contextlib.suppress(OSError, ValueError, TypeError):
                signal.signal(number, handler)


@contextlib.contextmanager
def login_key_identity(key: LoginKey) -> Iterator[Path]:
    """Файл ключа для ssh -i: сам ключ владельца либо его копия без парольной фразы.

    ssh без терминала парольную фразу не спрашивает, а передать её аргументом
    или переменной окружения значило бы показать её в списке процессов. Поэтому
    фраза снимается с копии ключа: копия лежит в памяти с правами 0600 и
    удаляется, как только вход выполнен, в том числе при обрыве SSH и остановке
    установщика (hangup_as_interrupt). Фразу ssh-keygen читает со стандартного
    ввода; с терминалом он читал бы её с терминала, поэтому запускается в своём
    сеансе, без него. Файл владельца не меняется.
    """
    if not key.passphrase:
        yield key.path
        return
    scratch = login_key_scratch_directory()
    if scratch is None:
        raise LoginKeyError(
            "ключ защищён парольной фразой, а каталога в памяти для его временной копии на этой "
            "машине нет. Сделайте копию ключа, снимите с неё фразу (ssh-keygen -p -f КОПИЯ) и "
            "укажите копию."
        )
    remove_stale_login_key_copies()
    with hangup_as_interrupt(), tempfile.TemporaryDirectory(
        prefix=IDENTITY_COPY_PREFIX, dir=scratch
    ) as directory:
        os.chmod(directory, 0o700)
        identity = Path(directory) / "identity"
        try:
            secure_write(identity, key.path.read_bytes())
            result = subprocess.run(
                [require_command("ssh-keygen"), "-p", "-N", "", "-f", str(identity)],
                input=(key.passphrase + "\n").encode("utf-8"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                env=ssh_keygen_environment(),
                start_new_session=True,
                timeout=60,
                check=False,
            )
        except OSError as error:
            raise LoginKeyError(
                f"копия ключа не создана ({error.strerror or type(error).__name__})."
            ) from None
        except subprocess.TimeoutExpired:
            raise LoginKeyError("ssh-keygen не снял парольную фразу за 60 секунд.") from None
        if result.returncode != 0:
            if b"incorrect passphrase" in (result.stderr or b""):
                raise LoginKeyError("парольная фраза к ключу не подошла.")
            raise LoginKeyError("ssh-keygen не смог снять парольную фразу с копии ключа.")
        yield identity


def prompt_passphrase(label: str) -> str:
    """Скрытый ввод парольной фразы ключа владельца.

    В Vault и inventory она не записывается, поэтому на знаки шаблонов Ansible не
    проверяется: фраза с ними - обычная фраза.
    """
    if SESSION.detached:
        fail(f"{unanswered(label.strip().rstrip(':'))}. Deploy остановлен; повторите команду из терминала")
    return getpass.getpass(label)


def open_login_key(path: Path) -> LoginKey:
    """Проверить файл ключа владельца; у ключа с парольной фразой спросить и проверить её.

    Причину отказа несёт LoginKeyError. На сервер проверка не ходит.
    """
    problem = login_key_problem(path)
    if problem:
        raise LoginKeyError(problem)
    protected = login_key_is_protected(path)
    if protected is None:
        if login_key_has_windows_line_ends(path):
            # Ключ в формате OpenSSH с такими переводами строк ssh не читает, а
            # ключ в формате PEM читает, поэтому причина называется только после отказа.
            raise LoginKeyError(
                f"в файле {path} переводы строк Windows (CRLF), и ssh такой ключ не читает. "
                f"Уберите их и укажите файл снова:\n  sed -i 's/\\r$//' {shlex.quote(str(path))}"
            )
        raise LoginKeyError(f"ssh-keygen не читает {path} как закрытый ключ.")
    if not protected:
        return LoginKey(path)
    passphrase = prompt_passphrase(f"Парольная фраза ключа {path.name} (ввод скрыт): ")
    if not passphrase:
        # Ключ без фразы идёт в ssh как есть (login_key_identity): защищённый файл
        # сервер не открыл бы, а причиной отказа был бы назван сам сервер.
        raise LoginKeyError("ключ защищён парольной фразой, а фраза не введена.")
    key = LoginKey(path, passphrase)
    with login_key_identity(key):
        pass
    return key


def login_key_has_windows_line_ends(path: Path) -> bool:
    """Есть ли в начале файла ключа переводы строк Windows."""
    try:
        with path.open("rb") as handle:
            return b"\r\n" in handle.read(4096)
    except OSError:
        return False


def ask_login_key(server_state: str = "") -> LoginKey | None:
    """Спросить файл закрытого ключа, которым владелец входит на новый сервер.

    Задаётся после пустого ответа на вопрос о пароле этого сервера. Пустой ответ
    и здесь значит, что на сервере уже стоит управляющий ключ каскада (None).
    Ошибка в ответе не останавливает запуск: к этому вопросу в мастере введено
    больше двадцати значений, поэтому он задаётся заново, всего три раза.

    server_state - что сказать о сервере, если ответ так и не принят. Первый раз
    вопрос задаётся до любого входа; повторно - после отказа сервера, когда
    управляющий ключ мог быть уже записан (new_server_login).
    """
    for attempt in range(1, LOGIN_ATTEMPTS + 1):
        answer = prompt(
            "Файл закрытого SSH-ключа для входа на этот сервер "
            "(Enter - на сервере уже стоит управляющий ключ)"
        )
        if not answer:
            return None
        path = Path(os.path.abspath(os.path.expanduser(answer)))
        try:
            return open_login_key(path)
        except LoginKeyError as error:
            print(f"Не подходит: {error}")
        if attempt < LOGIN_ATTEMPTS:
            print("Укажите файл ключа ещё раз.")
    fail(
        f"Файл закрытого SSH-ключа не принят с {LOGIN_ATTEMPTS} попыток"
        + (f". {server_state}" if server_state else ": вход на сервер не выполнялся")
    )


# Запись управляющего ключа пользователю на сервере. Строка ключа приходит
# стандартным вводом. Ключ, который уже записан, второй раз не добавляется, а
# файл без перевода строки в конце сначала получает его: иначе новый ключ
# склеился бы с последним, и не работал бы ни тот, ни другой (install_local_key).
# Оболочка входа у пользователя может быть любой, поэтому команду выполняет sh.
_INSTALL_CONTROL_KEY_SCRIPT = (
    "umask 077; cd || exit 1; "
    'IFS= read -r key || [ -n "$key" ] || exit 1; [ -n "$key" ] || exit 1; '
    "mkdir -p .ssh || exit 1; file=.ssh/authorized_keys; "
    'if [ -f "$file" ] && grep -qxF -- "$key" "$file"; then exit 0; fi; '
    'if [ -s "$file" ] && [ -n "$(tail -c 1 "$file")" ]; then echo >> "$file" || exit 1; fi; '
    'printf "%s\\n" "$key" >> "$file"'
)
INSTALL_CONTROL_KEY_COMMAND = "exec sh -c " + shlex.quote(_INSTALL_CONTROL_KEY_SCRIPT)
# Проверка пароля sudo: sudo читает его со стандартного ввода (-S) и не
# принимает вместо него вход, запомненный раньше (-k). Сообщения sudo нужны на
# английском: по ним различаются неверный пароль и отсутствие прав.
SUDO_PASSWORD_CHECK_COMMAND = "env LC_ALL=C sudo -k -S -p '' true"


def first_login_ssh(host: str, user: str, port: int, identity: Path, command: str) -> list[str]:
    """Вызов ssh первого входа на новый сервер: ровно названный ключ и ни одного вопроса."""
    return [
        require_command("ssh"),
        "-o", "BatchMode=yes",
        "-o", "IdentitiesOnly=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=10",
        "-o", "ConnectionAttempts=1",
        *SSH_ALIVE_OPTIONS,
        "-i", str(identity),
        "-p", str(port),
        f"{user}@{host}",
        command,
    ]


def install_control_key(
    host: str, user: str, port: int, identity: Path, public_key: Path
) -> tuple[int, str]:
    """Войти ключом владельца и записать управляющий ключ пользователю на сервере.

    Возвращает код ssh и то, что ответили ssh и сервер.
    """
    result = subprocess.run(
        first_login_ssh(host, user, port, identity, INSTALL_CONTROL_KEY_COMMAND),
        input=public_key.read_text(encoding="utf-8").strip() + "\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=LOGIN_KEY_TIMEOUT,
        check=False,
    )
    return result.returncode, (result.stdout or "") + (result.stderr or "")


def suggested_login_user(output: str) -> str:
    """Пользователь, которым сервер просит входить; пусто - сервер никого не называет."""
    found = _LOGIN_AS_RE.search(output)
    return found.group(1) if found else ""


def key_login_refusal(output: str, user: str) -> str:
    """Почему сервер не открылся ключом, простыми словами; пусто - причина неизвестна."""
    suggested = suggested_login_user(output)
    if suggested:
        return f"сервер просит входить пользователем {suggested}, а не {user}"
    if "Please login as the user" in output:
        return f"сервер просит входить другим пользователем, а не {user}"
    # Так ssh сообщает об отказе во входе; отказ в записи файла выглядит иначе.
    if "Permission denied (" in output:
        return f"сервер не принимает этот ключ для пользователя {user}"
    if "REMOTE HOST IDENTIFICATION HAS CHANGED" in output or "Host key verification failed" in output:
        return (
            "ключ узла сервера не совпадает с записанным на этой машине в known_hosts: сервер "
            "переустановлен либо по этому адресу отвечает другой сервер"
        )
    for marker, reason in (
        ("Connection refused", "на этом порту сервер не принимает соединения SSH"),
        ("Connection timed out", "сервер не ответил на этом порту"),
        ("No route to host", "до сервера нет маршрута"),
        ("Could not resolve hostname", "имя сервера не разрешается в адрес"),
    ):
        if marker in output:
            return reason
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines:
        return ""
    # Ответ сервера печатается без управляющих символов терминала.
    return "ответ ssh: " + "".join(char for char in lines[-1] if char.isprintable())[:200]


def sudo_password_verdict(
    host: str, user: str, port: int, private_key: Path, password: str
) -> tuple[str, str]:
    """Проверить пароль sudo на сервере: «ok», «wrong» или «denied» и пояснение.

    Пароль уходит на сервер стандартным вводом ssh: ни в аргументах ssh, ни в
    командной строке на сервере его нет.
    """
    try:
        result = subprocess.run(
            first_login_ssh(host, user, port, private_key, SUDO_PASSWORD_CHECK_COMMAND),
            input=password + "\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=SSH_CHECK_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "wrong", f"проверка пароля sudo не ответила за {SSH_CHECK_TIMEOUT} с"
    if result.returncode == 0:
        return "ok", ""
    output = (result.stdout or "") + (result.stderr or "")
    lowered = output.lower()
    if result.returncode == 127 or "command not found" in lowered or "sudo: not found" in lowered:
        return "denied", "команды sudo на сервере нет"
    if any(
        marker in lowered
        for marker in ("is not in the sudoers file", "is not allowed to", "may not run sudo")
    ):
        return "denied", "sudo ему не разрешён"
    if any(
        marker in lowered
        for marker in ("incorrect password", "try again", "no password was provided")
    ):
        return "wrong", "пароль sudo не подошёл"
    return "wrong", key_login_refusal(output, user) or "sudo не принял пароль"


def first_login_trace(user: str, key_installed: bool) -> str:
    """Что осталось на сервере, когда первый вход остановлен; этим кончается отказ.

    key_installed - записан ли управляющий ключ этим запуском в authorized_keys
    пользователя user.
    """
    if key_installed:
        return (
            f"В ~/.ssh/authorized_keys пользователя {user} остался управляющий ключ каскада; "
            "больше на сервере ничего не изменено."
        )
    return "Ничего не изменено."


def ask_sudo_password(
    host: str, user: str, port: int, private_key: Path, label: str, key_installed: bool
) -> str:
    """Спросить и проверить пароль sudo пользователя, у которого sudo его требует.

    Дальше пароль служит так же, как пароль SSH пользователя не root: лежит в
    Vault до перехода на учётную запись kalimera. key_installed - записан ли на
    сервер управляющий ключ этим запуском: от этого зависит, что сказать при отказе.
    """
    title = f"{label[:1].upper()}{label[1:]}"
    unchanged = first_login_trace(user, key_installed)
    say(f"{title}: вход по ключу работает, sudo пользователя {user} спрашивает пароль.")
    for attempt in range(1, LOGIN_ATTEMPTS + 1):
        candidate = prompt_secret(f"Пароль sudo пользователя {user} на {host} (ввод скрыт): ")
        if candidate:
            verdict, detail = sudo_password_verdict(host, user, port, private_key, candidate)
            if verdict == "ok":
                print(f"{label}: пароль sudo проверен.")
                return candidate
            if verdict == "denied":
                fail(
                    f"{title}: у пользователя {user} нет прав sudo ({detail}). Установщику нужен "
                    f"root либо пользователь с sudo. {unchanged}"
                )
        else:
            detail = "пароль sudo не может быть пустым"
        print(f"{title}: {detail}." + (" Введите его ещё раз." if attempt < LOGIN_ATTEMPTS else ""))
    fail(
        f"{title}: sudo пользователя {user} требует пароль, а верный пароль не введён с "
        f"{LOGIN_ATTEMPTS} попыток. {unchanged}"
    )


def new_server_login(
    host: str,
    user: str,
    port: int,
    password: str,
    public_key: Path,
    private_key: Path,
    label: str,
    login_key: LoginKey | None = None,
) -> tuple[str, str]:
    """Подготовить вход на новый сервер по управляющему ключу.

    С паролем ключ ставится на сервер, как раньше. Без пароля сервер открывается
    ключом. login_key - файл ключа владельца, который сервер уже принимает: им
    установщик входит и записывает управляющий ключ пользователю. Без login_key
    управляющий ключ на сервере уже стоит (его указали хостеру при создании
    сервера): вход проверяется, и на сервере ничего не меняется.

    Отказ не останавливает запуск сразу: причина называется, и файл ключа
    спрашивается заново, всего три попытки. После входа по ключу выясняется, как
    пользователь получает права root. Возвращает пользователя, под которым сервер
    принял вход (сервер может попросить войти другим), и пароль, с которым
    выполняется sudo; пусто - вход идёт от root либо sudo работает без пароля.
    """
    if password:
        return user, bootstrap_key(host, user, port, password, public_key, label)
    title = f"{label[:1].upper()}{label[1:]}"
    # Записан ли управляющий ключ на сервер этим запуском и какому пользователю:
    # от этого зависит, что правдиво сказать при отказе.
    installed = False
    key_user = user
    opened = False
    refused = reason = ""
    for attempt in range(1, LOGIN_ATTEMPTS + 1):
        output = ""
        timed_out = False
        # Управляющий ключ проверяется один, без ключей из ssh-agent (последний
        # аргумент ssh_connection_works): иначе вход удался бы ключом владельца
        # из агента, а управляющего ключа на сервере могло бы и не быть.
        if login_key is None:
            reply: list[str] = []
            opened = ssh_connection_works(host, user, port, private_key, "", reply, True)
            output = "".join(reply)
            refused = f"{title} не принимает управляющий ключ ({user}@{host}:{port})"
            reason = key_login_refusal(output, user)
        else:
            say(
                f"{label}: вход вашим ключом и установка управляющего ключа для "
                f"{user}@{host}:{port} (попытка {attempt}/{LOGIN_ATTEMPTS})..."
            )
            refused = f"{title} не открылся вашим ключом ({user}@{host}:{port})"
            try:
                with login_key_identity(login_key) as identity:
                    code, output = install_control_key(host, user, port, identity, public_key)
            except subprocess.TimeoutExpired:
                timed_out = True
                reason = (
                    f"сервер не ответил за {LOGIN_KEY_TIMEOUT} секунд. Проверьте доступность "
                    f"TCP/{port} с управляющего сервера, UFW, Fail2Ban и firewall хостинга"
                )
            except LoginKeyError as error:
                reason = str(error).rstrip(".")
            else:
                if code != 0:
                    reason = key_login_refusal(output, user)
                else:
                    installed = True
                    key_user = user
                    opened = ssh_connection_works(host, user, port, private_key, "", None, True)
                    reason = (
                        f"ваш ключ принят, управляющий ключ записан в ~/.ssh/authorized_keys "
                        f"пользователя {user}, но вход по нему сервер не принимает. Вероятно, "
                        "sshd читает ключи из другого файла (AuthorizedKeysFile)"
                    )
        if opened or attempt == LOGIN_ATTEMPTS:
            break
        print(refused + (f": {reason}." if reason else "."))
        suggested = suggested_login_user(output)
        if suggested and suggested != user and prompt_bool(f"Войти пользователем {suggested}", True):
            user = suggested
        elif timed_out:
            print(f"{label}: повтор подключения без повторного вопроса о ключе.")
        else:
            # Вход на сервер уже был: отказ на этом вопросе говорит, что на сервере осталось.
            login_key = ask_login_key(first_login_trace(key_user, installed))
    if not opened:
        refusal = refused + (f": {reason}" if reason else "")
        unchanged = first_login_trace(key_user, installed)
        if login_key is None:
            fail(
                f"{refusal}. Пароль не указан: добавьте на сервер ключ, показанный выше, либо "
                f"повторите команду и введите пароль SSH или укажите файл своего ключа. {unchanged}"
            )
        fail(
            f"{refusal}. Проверьте вход обычной командой: "
            f"ssh -i ФАЙЛ_КЛЮЧА -p {port} {user}@{host}. {unchanged}"
        )
    if login_key is not None:
        say(
            f"{label}: управляющий ключ установлен, вход по нему проверен. Файл {login_key.path} "
            "для этого сервера больше не нужен: если он положен на ENTRY для установки, удалите его."
        )
    if user == "root" or passwordless_sudo_works(host, user, port, private_key):
        if login_key is None:
            print(f"{label}: вход по управляющему ключу уже работает, пароль не нужен.")
        elif user != "root":
            print(f"{label}: sudo пользователя {user} работает без пароля.")
        return user, ""
    return user, ask_sudo_password(host, user, port, private_key, label, installed)


# --- Запас серверов EXIT (docs/standby-exit.md) ---
#
# Замену заблокированному EXIT ищут в самый неподходящий момент: нужен новый
# сервер, вход на него и чистый маршрут. Сервер запаса принимается заранее: на
# него ставится управляющий ключ, проверяются система и маршрут, и дальше каскад
# к нему не обращается. Замена берёт его без вопросов (--from-spares).
#
# Список лежит в состоянии контроллера, а не в inventory: запасной сервер - не
# часть каскада, и отличие от применённого он создавать не должен. Секретов в
# списке нет, поэтому сервер, где sudo спрашивает пароль, в запас не годится.

SPARES_NAME = "spare-exits.json"
SPARES_MAX = 3
# Сколько серверов готово, без адресов: это читает переключатель путей, которому
# домашний каталог установщика закрыт.
SPARES_MARK_NAME = "spare-exits"
# Только чтение. Каждая строка ответа - «имя=значение».
SPARE_REVIEW_COMMAND = (
    '. /etc/os-release; echo "system=$ID $VERSION_ID"; echo "virt=$(systemd-detect-virt 2>/dev/null)"; '
    'echo "route=$(ip -4 route show default 2>/dev/null | head -n 1)"; '
    "for item in /etc/awg /etc/amnezia /etc/sing-box /usr/local/etc/xray; do "
    '[ ! -e "$item" ] || echo "used=$item"; done; echo "end=1"'
)
CONTAINER_KINDS = frozenset({"docker", "lxc", "lxc-libvirt", "openvz", "podman", "systemd-nspawn", "wsl"})


def spare_exits(state_root: Path | None) -> list[dict]:
    """Серверы запаса по порядку замены; повреждённая запись пропускается."""
    record = cascade_state.load_json(state_root / SPARES_NAME) if state_root is not None else None
    servers = (record or {}).get("servers")
    found: list[dict] = []
    for item in servers if isinstance(servers, list) else []:
        try:
            address = str(ipaddress.IPv4Address(str(item["address"])))
            found.append({**item, "address": address, "port": int(item["port"]), "managed_port": int(item["managed_port"]),
                          "user": str(item["user"])})
        except (KeyError, TypeError, ValueError):
            continue
    return found


def store_spare_exits(production: Path, state_root: Path, servers: list[dict]) -> None:
    taken = cascade_server_addresses(production)
    cascade_state.write_private(
        state_root / SPARES_NAME, json.dumps({"schema": 1, "servers": servers}, ensure_ascii=False, indent=2) + "\n"
    )
    entry_path = production / "group_vars" / "entry.yml"
    entry_vars = load_yaml(entry_path) if entry_path.is_file() else {}
    folder = Path(str(entry_vars.get("entry_exit_path_mode_file") or "/var/lib/kalimera-exit-path/mode")).parent
    # Каталог есть только на ENTRY с переключателем путей.
    if folder.is_dir():
        with contextlib.suppress(OSError):
            mark = folder / SPARES_MARK_NAME
            # Сервер, который уже стоит в каскаде, на замену не годится.
            ready = sum(not item.get("problem") and item["address"] not in taken for item in servers)
            mark.write_text(f"{ready}\n", encoding="ascii")
            mark.chmod(0o644)


def settle_spare_exits(production: Path, state_root: Path) -> None:
    """Убрать из запаса сервер, который вошёл в каскад без ключа --from-spares.

    Третий EXIT или замену с введённым адресом запас не видел: сервер оставался в
    списке, и сообщение о блокировке обещало замену, которой нет. Вызывается после
    полного применения: до него сервер каскаду ещё не служит.
    """
    servers = spare_exits(state_root)
    if not servers:
        return
    taken = cascade_server_addresses(production)
    left = [item for item in servers if item["address"] not in taken]
    if left == servers:
        return
    store_spare_exits(production, state_root, left)
    gone = ", ".join(item["address"] for item in servers if item["address"] in taken)
    print(f"Сервер {gone} теперь в каскаде и из запаса убран; осталось: {len(left)}.")


def cascade_server_addresses(production: Path) -> dict[str, str]:
    """Адреса серверов каскада: {адрес: чей он}."""
    documents = {}
    for group in ("entry", "exit"):
        path = production / "group_vars" / f"{group}.yml"
        documents[group] = load_yaml(path) if path.is_file() else {}
    entry_vars = documents["entry"]
    found = {
        str(entry_vars.get("front_public_ipv4") or ""): "FRONT",
        str(documents["exit"].get("security_interserver_peer_ipv4") or ""): "ENTRY",
        entry_public_address(production): "ENTRY",
        str(entry_vars.get("security_interserver_peer_ipv4") or ""): "основной EXIT",
        str(entry_vars.get("entry_standby_exit_public_ipv4") or ""): "резервный EXIT",
        str(entry_vars.get("entry_third_exit_public_ipv4") or ""): "третий EXIT",
    }
    found.pop("", None)
    return found


def spare_review_problem(output: str) -> str:
    """Чем сервер не годится каскаду по ответу SPARE_REVIEW_COMMAND; пусто - годится."""
    lines = [line.partition("=") for line in output.splitlines()]
    values = {name: value.strip() for name, _sign, value in lines}
    if "end" not in values:
        return "проверка системы не выполнилась"
    if values.get("system") != "ubuntu 24.04":
        return f"нужна Ubuntu 24.04, а на сервере {values.get('system') or 'неизвестная система'}"
    if values.get("virt") in CONTAINER_KINDS:
        return f"это контейнер ({values['virt']}): модуль ядра AmneziaWG в нём не работает"
    used = [value.strip() for name, _sign, value in lines if name == "used"]
    if used:
        return f"система не чистая, есть {', '.join(used)}: переустановите её"
    if not values.get("route"):
        return "на сервере нет маршрута IPv4 по умолчанию"
    return ""


def spare_exit_problem(server: dict, private_key: Path, on_entry: bool) -> tuple[str, str]:
    """Проверить сервер запаса: (что не так, замечание). На сервере ничего не меняется."""
    address, user, port = server["address"], server["user"], server["port"]
    reply: list[str] = []
    if not ssh_connection_works(address, user, port, private_key, "", reply, True):
        reason = key_login_refusal("".join(reply), user) or "сервер не ответил"
        return f"вход по управляющему ключу не проходит: {reason}", ""
    if user != "root" and not passwordless_sudo_works(address, user, port, private_key):
        return f"sudo пользователя {user} спрашивает пароль, а запас паролей не хранит", ""
    try:
        result = subprocess.run(
            first_login_ssh(address, user, port, private_key, SPARE_REVIEW_COMMAND), stdin=subprocess.DEVNULL,
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=SSH_CHECK_TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return f"проверка системы не ответила за {SSH_CHECK_TIMEOUT} с", ""
    problem = spare_review_problem(result.stdout or "")
    if problem:
        return problem, ""
    name = str(server.get("tls_name") or "")
    if name and current_public_ipv4(name) != address:
        return f"имя запасного транспорта {name} не указывает на этот сервер", ""
    if not on_entry:
        return "", "маршрут от ENTRY отсюда не проверить"
    route = probe_tcp_route(address, port)
    count = int(route["count"] or 0)
    lost = int(route["slow"] or 0) + int(route["failed"] or 0)
    if lost * 100 >= STANDBY_ROUTE_LOSS_PERCENT * count:
        return f"маршрут от ENTRY теряет пакеты: {lost} из {count} подключений", ""
    return "", f"маршрут чистый, задержка {route['rtt_ms']} мс"


def control_key_pair() -> tuple[Path, Path]:
    private = Path.home() / ".ssh" / "awg-iac-production"
    public = Path(str(private) + ".pub")
    if not private.is_file() or not public.is_file():
        fail("Не найден управляющий SSH-ключ awg-iac-production")
    return private, public


def spares_list(production: Path, state_root: Path) -> None:
    """Показать запас серверов EXIT (kalimera-deploy --spares). К серверам не обращается."""
    servers = spare_exits(state_root)
    taken = cascade_server_addresses(production)
    ui = kalimera_ui()
    rows = [
        [item["address"], f"{item['user']}, порт {item['port']}",
         f"в каскаде: {taken[item['address']]}" if item["address"] in taken else "не годится" if item.get("problem") else "готов",
         str(item.get("checked") or "-")]
        for item in servers
    ]
    ui.out(ui.section("ЗАПАС СЕРВЕРОВ EXIT") + (ui.table(["Сервер", "Вход", "Состояние", "Проверен"], rows) if rows else []))
    for item in servers:
        if item.get("problem"):
            ui.out(ui.note("WARN", f"{item['address']}: {item['problem']}"))
    if not servers:
        ui.out(ui.note("INFO", "запас пуст: при блокировке EXIT сервер на замену придётся искать и готовить сразу"))
    print("Принять сервер: kalimera-deploy --spares add. Проверить: kalimera-deploy --spares check")
    if any(not item.get("problem") and item["address"] not in taken for item in servers):
        print("Поставить на место EXIT без вопросов: kalimera-deploy --resume --replace-exit primary|standby|third --from-spares")


def spares_check(production: Path, state_root: Path) -> bool:
    """Проверить серверы запаса (kalimera-deploy --spares check). False - есть негодный."""
    taken = cascade_server_addresses(production)
    servers = [item for item in spare_exits(state_root) if item["address"] not in taken]
    if not servers:
        print("В запасе нет серверов. Принять: kalimera-deploy --spares add")
        return True
    private_key, _public = control_key_pair()
    on_entry = controller_runs_on_entry(load_yaml(production / "hosts.yml"))
    print(f"Проверяю серверы запаса: {len(servers)}, до минуты...")
    with ThreadPoolExecutor(max_workers=SPARES_MAX) as pool:
        results = list(pool.map(lambda item: spare_exit_problem(item, private_key, on_entry), servers))
    verdicts = {item["address"]: result for item, result in zip(servers, results)}
    ui = kalimera_ui()
    ui.out(ui.section("ПРОВЕРКА ЗАПАСА EXIT"))
    for address, (problem, note) in verdicts.items():
        ui.out(ui.note("WARN" if problem else "OK", f"{address}: {problem or 'готов' + (', ' + note if note else '')}"))
    # Пока шла проверка, замена могла забрать сервер: список читается заново.
    now = cascade_state.stamp()
    store_spare_exits(production, state_root, [
        {**item, "checked": now, "problem": verdicts[item["address"]][0]} if item["address"] in verdicts else item
        for item in spare_exits(state_root)
    ])
    return not any(problem for problem, _note in verdicts.values())


def spares_add(production: Path, state_root: Path, typed: str = "") -> bool:
    """Принять сервер в запас (kalimera-deploy --spares add). Inventory не меняется."""
    hosts_path = production / "hosts.yml"
    if not hosts_path.is_file():
        fail("Для запаса серверов нужен установленный production inventory")
    hosts_document = load_yaml(hosts_path)
    private_key, public_key = control_key_pair()
    settings: dict = {}
    for path in (production / "group_vars" / "all" / "main.yml", production / "group_vars" / "exit.yml"):
        settings.update(load_yaml(path) if path.is_file() else {})
    if not typed:
        ui_panel("НОВЫЙ СЕРВЕР В ЗАПАС EXIT", [
            "Нужна чистая Ubuntu 24.04 у другого хостера или в другой сети. Установщик",
            "поставит на сервер управляющий ключ, проверит систему и маршрут и больше",
            "к нему не обратится. Вход - root либо пользователь с sudo без пароля.",
        ], "cyan")
        typed = prompt("IP-адрес или DNS-имя сервера")
    if not typed:
        fail("Необходимо указать адрес сервера")
    require_public_endpoint(typed, "Адрес сервера")
    address = resolve_single_public_ipv4(typed, "Адрес сервера")
    owner = cascade_server_addresses(production).get(address)
    if owner:
        fail(f"{address} уже в каскаде: {owner}. В запас нужен отдельный сервер. Ничего не изменено.")
    servers = spare_exits(state_root)
    known = next((item for item in servers if item["address"] == address), None)
    if known is None and len(servers) >= SPARES_MAX:
        fail(f"В запасе уже {len(servers)} сервера: сначала уберите лишний, kalimera-deploy --spares remove АДРЕС")
    user = prompt("Пользователь SSH", known["user"] if known else "root")
    port = prompt_port("Текущий SSH-порт", known["port"] if known else 22)
    primary = hosts_document.get("all", {}).get("children", {}).get("exit", {}).get("hosts", {}).get(PRIMARY_EXIT_HOST) or {}
    managed_port = prompt_port("SSH-порт после установки в каскад",
                               known["managed_port"] if known else int(primary.get("ssh_listen_port", 56777)))
    if managed_port < 1024:
        fail("SSH-порт после установки должен находиться в диапазоне 1024–65535")
    problem = exit_ssh_port_problem(settings, port, managed_port, "сервера запаса")
    if problem:
        fail(problem)
    # С ключом API провайдера DNS имя переведёт сама замена.
    tls_name = ""
    if settings.get("transit_tls_enabled") and dns_api_status(state_root) is None:
        tls_name = prompt(
            "Имя запасного транспорта для этого сервера, A-запись уже указывает на него "
            "(Enter - назвать при замене)", (known or {}).get("tls_name") or None,
        ).strip().lower().rstrip(".")
        if tls_name and not _TRANSIT_TLS_NAME_RE.match(tls_name):
            fail("Имя запасного транспорта должно быть доменным именем вида st-4k7m2x.example.com")
    if known is not None and prompt_bool("Этот сервер уже был в запасе. Он переустановлен начисто", False):
        forget_ssh_host(address, {known["port"], known["managed_port"], port, managed_port})
    show_control_key_hint(public_key)
    password = prompt_secret("Пароль SSH (ввод скрыт; Enter - вход по SSH-ключу): ")
    login_key = None if password else ask_login_key()
    title = f"сервер {address}"
    if password:
        bootstrap_key(address, user, port, password, public_key, title)
    elif login_key is not None:
        user, _sudo_password = new_server_login(address, user, port, "", public_key, private_key, title, login_key)
    server = {"address": address, "user": user, "port": port, "managed_port": managed_port, "tls_name": tls_name,
              "accepted": cascade_state.stamp()}
    print("Проверяю систему и маршрут, около 20 секунд...")
    problem, note = spare_exit_problem(server, private_key, controller_runs_on_entry(hosts_document))
    if problem:
        fail(f"{address} в запас не принят: {problem}. На сервере остался только управляющий ключ каскада.")
    require_exit_address_usable(address, user, port, private_key, title)
    server.update({"checked": server["accepted"], "problem": ""})
    store_spare_exits(production, state_root, [item for item in spare_exits(state_root) if item["address"] != address] + [server])
    print(f"{address} принят в запас" + (f": {note}" if note else "") + ".")
    print("Каскад к нему не обращается. Проверяйте его раз в месяц: kalimera-deploy --spares check")
    return True


def spares_remove(production: Path, state_root: Path, typed: str) -> bool:
    """Убрать сервер из запаса (kalimera-deploy --spares remove). На сервере ничего не меняется."""
    servers = spare_exits(state_root)
    if typed.strip() not in [item["address"] for item in servers]:
        fail(f"Сервера {typed.strip() or '(пусто)'} в запасе нет. Список: kalimera-deploy --spares")
    store_spare_exits(production, state_root, [item for item in servers if item["address"] != typed.strip()])
    print(f"{typed.strip()} убран из запаса. На сервере остался управляющий ключ каскада: удалите сервер у хостера.")
    return True


def run_spares_command(production: Path, state_root: Path, words: list[str]) -> bool:
    """kalimera-deploy --spares [list|add|check|remove]; False - есть негодный сервер."""
    action = words[0] if words else "list"
    if action == "add":
        spares_add(production, state_root, words[1] if len(words) > 1 else "")
    elif action == "remove":
        spares_remove(production, state_root, words[1])
    elif action == "check":
        return spares_check(production, state_root)
    else:
        spares_list(production, state_root)
    return True


def take_spare_exit(production: Path, state_root: Path | None, on_entry: bool, silent: bool) -> dict | None:
    """Первый сервер запаса, который сейчас проходит проверку; None - взять нечего.

    silent - команда дана с --from-spares: вопросов нет, а пустой запас и запас без
    годных серверов останавливают её. Без ключа установщик предлагает сервер.
    """
    taken = cascade_server_addresses(production)
    servers = [item for item in spare_exits(state_root) if item["address"] not in taken]
    if not servers:
        if silent:
            fail("В запасе нет серверов. Принять: kalimera-deploy --spares add. Замена с вопросами: "
                 "та же команда без --from-spares. Ничего не изменено.")
        return None
    if not silent and not prompt_bool(f"Взять сервер из запаса ({', '.join(item['address'] for item in servers)})", True):
        return None
    private_key, _public = control_key_pair()
    for item in servers:
        print(f"Проверяю сервер запаса {item['address']}, около 20 секунд...")
        problem, note = spare_exit_problem(item, private_key, on_entry)
        if not problem:
            print(f"{item['address']}: годится" + (f", {note}" if note else "") + ".")
            return item
        print(f"{item['address']}: {problem}.")
    if silent:
        fail("Ни один сервер запаса проверку не прошёл. Замена с вопросами: та же команда без --from-spares. "
             "Ничего не изменено.")
    print("Ни один сервер запаса проверку не прошёл: назовите другой.")
    return None


def choose_exit_to_replace(production: Path, requested: str) -> str:
    """Какое место EXIT заменяет команда: названное в ключе либо выбранное владельцем.

    В каскаде с одним EXIT вопроса нет. Сам выбор ничего не меняет.
    """
    hosts_path = production / "hosts.yml"
    if not hosts_path.is_file():
        fail("Для замены EXIT нужен установленный production inventory")
    hosts_document = load_yaml(hosts_path)
    slots = configured_exit_slots(hosts_document)
    if not slots:
        fail("В production inventory нет ни одного EXIT")
    names = [slot.name for slot in slots]
    if requested != REPLACE_EXIT_ASK:
        if requested not in names:
            fail(
                f"В каскаде нет {exit_slot(requested).whom}: заменять нечего. "
                "Подключены: " + ", ".join(f"{slot.who} ({slot.name})" for slot in slots) + "."
            )
        return requested
    if len(slots) == 1:
        return slots[0].name
    entry_path = production / "group_vars" / "entry.yml"
    state = exit_path_state(load_yaml(entry_path)) if entry_path.is_file() else {}
    failing = state.get("failing")
    exit_hosts = hosts_document["all"]["children"]["exit"]["hosts"]
    lines: list[str] = []
    suggested: str | None = None
    for number, slot in enumerate(slots, 1):
        notes: list[str] = []
        if state.get("active") == slot.name:
            notes.append("через него идёт зарубежный трафик")
        if isinstance(failing, set) and slot.name in failing:
            notes.append("проверка пути не проходит")
            suggested = suggested or str(number)
        address = str(exit_hosts[slot.host].get("ansible_host") or "")
        lines.append(f"{number}  {slot.who}  {address}" + (f": {', '.join(notes)}" if notes else ""))
    ui_panel("КАКОЙ EXIT ЗАМЕНИТЬ", lines, "cyan")
    while True:
        answer = prompt("Номер сервера, который заменяется", suggested).strip().lower()
        if answer.isdigit() and 1 <= int(answer) <= len(slots):
            return slots[int(answer) - 1].name
        if answer in names:
            return answer
        print(f"Введите номер от 1 до {len(slots)}.")


def undoing_dns_changes(function: Callable) -> Callable:
    """Команда, которая возвращает записи DNS к прежним значениям, если остановилась.

    Команда замены или восстановления сервера меняет запись через API провайдера
    DNS последним шагом перед записью inventory (dns_point). Если она после этого
    не дошла до конца, каскад остался на прежнем сервере, и запись возвращается к
    нему (dns_changes_follow_the_command).
    """

    def guarded(*arguments: object, **keywords: object) -> object:
        with dns_changes_follow_the_command():
            return function(*arguments, **keywords)

    guarded.__name__ = function.__name__
    guarded.__doc__ = function.__doc__
    return guarded


@undoing_dns_changes
def replace_exit(
    production: Path,
    vault_password: Path,
    target: str = "primary",
    state_root: Path | None = None,
    inventory_at_start: str = "",
    skip_allowed: bool = False,
    from_spares: bool = False,
) -> bool:
    """Заменить EXIT новым сервером (docs/standby-exit.md).

    target - место, которое занимает новый сервер: primary, standby или third.
    Новый сервер занимает в inventory место прежнего: получает новые ключи
    туннеля, новый профиль обфускации и, если включён запасной транспорт, новый
    сертификат. Адреса внутри туннеля, порты и доля ключа хранилища остаются за
    местом. Прежний сервер не затрагивается: к этому моменту он обычно недоступен.
    Сам сервер ставит обычный deploy, который идёт следом; зарубежный трафик всё
    это время идёт через другой EXIT, если он есть.

    state_root и inventory_at_start нужны, когда не отвечает ещё один сервер:
    замена без него разрешена только поверх inventory, применённого целиком.
    skip_allowed - команда дана с ключом --skip-unreachable, вопроса об этом нет.
    from_spares - взять сервер из запаса без вопросов (--from-spares).
    """
    global REPLACED_EXIT_SLOT
    slot = exit_slot(target)
    # Место запоминается для итога: имя из ключа команды может быть словом ask.
    REPLACED_EXIT_SLOT = slot.name
    reserve = slot.name != "primary"
    prefix = f"entry_{slot.name}_exit_"
    hosts_path = production / "hosts.yml"
    all_path = production / "group_vars" / "all" / "main.yml"
    entry_path = production / "group_vars" / "entry.yml"
    exit_path = production / "group_vars" / "exit.yml"
    if not all(path.is_file() for path in (hosts_path, all_path, entry_path, exit_path)):
        fail(f"Для замены {slot.whom} нужен установленный production inventory")
    if not vault_password.is_file():
        fail(f"Для замены {slot.whom} нужен пароль Ansible Vault")

    hosts_document = load_yaml(hosts_path)
    exit_hosts = hosts_document.get("all", {}).get("children", {}).get("exit", {}).get("hosts", {})
    if not isinstance(exit_hosts, dict) or not isinstance(exit_hosts.get(slot.host), dict):
        fail(f"В production inventory нет {slot.whom} ({slot.host})")
    current = exit_hosts[slot.host]
    entry_vars = load_yaml(entry_path)
    exit_vars = load_yaml(exit_path)
    all_vars = load_yaml(all_path)
    if entry_vars.get("awg3_transit_enabled", False) or exit_vars.get("awg3_transit_enabled", False):
        fail(
            f"Замена {slot.whom} работает только с kernel-модулем AmneziaWG. Межсерверный "
            "канал этого каскада на userspace-движке: переключите его "
            "scripts/toggle-transit-engine.py."
        )
    if not entry_vars.get("entry_manage_awg_configs", False):
        fail(f"Замена {slot.whom} требует, чтобы конфигурации AWG на ENTRY вёл установщик")
    tunnel_key = (prefix if reserve else "entry_exit_") + "tunnel_address"
    entry_tunnel_address = str(entry_vars.get(tunnel_key) or "")
    if not entry_tunnel_address:
        fail(f"В настройках ENTRY нет адреса туннеля до {slot.whom} ({tunnel_key})")

    others = [item for item in configured_exit_slots(hosts_document) if item.name != slot.name]
    on_entry = controller_runs_on_entry(hosts_document)
    old_address = str(current.get("ansible_host") or "")
    old_ipv4 = str(
        entry_vars.get(prefix + "public_ipv4" if reserve else "security_interserver_peer_ipv4")
        or old_address
    )
    # Deploy удерживает путь от переключения: трафик, оставшийся на заменяемом
    # сервере, не шёл бы никуда до конца установки нового. Без файла переключателя
    # на ENTRY считается, что трафик идёт через основной EXIT.
    path_state = exit_path_state(entry_vars) if on_entry else {}
    active = str(path_state.get("active") or ("primary" if on_entry else ""))
    failing = path_state.get("failing")
    carries = bool(others) and on_entry and active == slot.name
    # Куда трафик можно перевести: путь, чья проверка проходит. Если переключатель
    # этого не записал, путь считается рабочим.
    usable = [item for item in others if not isinstance(failing, set) or item.name not in failing]
    if carries and usable:
        fail(
            f"Зарубежный трафик сейчас идёт через {slot.who}: замена оборвала бы его до "
            "конца установки. Сначала переведите трафик на другой сервер: exit-path use "
            f"{usable[0].name}; после замены верните автоматику: exit-path auto"
        )
    # Перевести трафик некуда. Если проверка самого заменяемого EXIT при этом
    # проходит, он - единственный рабочий путь: замена оборвала бы зарубежную связь
    # целиком. Замена идёт дальше, только когда не отвечает и он сам.
    if carries and isinstance(failing, set) and slot.name not in failing:
        silent = ", ".join(item.who for item in others)
        fail(
            f"Зарубежный трафик сейчас идёт через {slot.who}, и это единственный путь, чья "
            f"проверка проходит: {silent} не отвечает. Замена оборвала бы зарубежную связь до "
            "конца установки. Сначала замените сервер, который не отвечает: kalimera-deploy "
            f"--resume --replace-exit {others[0].name}. Если его проверка не прошла случайно, "
            "повторите команду через минуту: exit-path status"
        )

    # Остальные серверы каскада: deploy, который идёт следом, применяет
    # конфигурацию ко всем. Выясняется до первого вопроса и до любой записи.
    skipped = servers_skipped_by_replacement(
        hosts_document, all_vars, slot.host, state_root, inventory_at_start
    )

    lines = [
        f"Новый сервер занимает место {slot.whom} и получает новые ключи туннеля и",
        "новый профиль маскировки. Клиентские конфиги не меняются.",
    ]
    if not others:
        lines += [
            "Резервного EXIT нет: зарубежный трафик не будет работать, пока новый",
            "сервер не установится, обычно 10-20 минут.",
        ]
    elif carries:
        lines += [
            f"Трафик числится за {slot.by}, а проверка остальных EXIT не проходит:",
            "зарубежной связи нет и сейчас. Она вернётся, когда новый сервер",
            "установится, обычно через 10-20 минут.",
        ]
    elif not reserve and active in ("", "standby") and len(others) == 1:
        lines += [
            "Зарубежный трафик всё это время идёт через резервный EXIT; на новый",
            "основной он вернётся сам через 15 минут после установки.",
        ]
    else:
        carrier = exit_slot(active).who if active else "другие EXIT"
        lines += [
            f"Зарубежный трафик всё это время идёт через {carrier}: замена его не",
            "прерывает. Новый сервер войдёт в выбор пути после установки.",
        ]
    if skipped:
        lines += [
            f"Не отвечает по SSH и в замене не участвует: {', '.join(skipped)}. Он останется",
            "на прежней ревизии; замените его следующей командой либо, когда он",
            "вернётся, выполните kalimera-deploy --resume.",
        ]
    lines += [
        f"Прежний сервер ({old_address}) не изменяется и может быть уже недоступен.",
        "На нём остаются прежние ключи туннеля, его доля ключа хранилища и",
        "зашифрованная копия состояния контроллера: после замены удалите его у",
        "хостера. Новому серверу нужна чистая Ubuntu 24.04 и другая сеть, если",
        "прежний адрес заблокирован. Учётные записи на нём будут те же, что на",
        "прежнем EXIT: вход kalimera по тому же SSH-ключу и с тем же паролем sudo.",
    ]
    ui_panel(f"ЗАМЕНА {slot.whom.upper()}", lines, "cyan")
    if others and not on_entry:
        print(
            "Установщик запущен не на ENTRY: через какой EXIT сейчас идёт трафик, отсюда "
            f"не видно. Если через {slot.who}, он прервётся до конца установки."
        )
    if not from_spares and not prompt_bool(f"Заменить {slot.who} новым сервером", False):
        print(f"{slot.who[:1].upper()}{slot.who[1:]} не заменён: inventory и серверы не изменены.")
        raise SystemExit(0)
    if skipped and not skip_allowed and not prompt_bool(
        f"Продолжить без сервера, который не отвечает ({', '.join(skipped)})", False
    ):
        print(f"{slot.who[:1].upper()}{slot.who[1:]} не заменён: inventory и серверы не изменены.")
        raise SystemExit(0)

    ssh_private, ssh_public = control_key_pair()

    # Сервер из запаса уже принят: его адрес, вход и порты известны.
    spare = take_spare_exit(production, state_root, on_entry, from_spares)
    new_host = spare["address"] if spare else prompt(f"IP-адрес или DNS-имя нового {slot.whom}")
    if not new_host:
        fail(f"Необходимо указать адрес нового {slot.whom}")
    require_public_endpoint(new_host, f"Адрес нового {slot.whom}")
    new_ipv4 = resolve_single_public_ipv4(new_host, f"Адрес нового {slot.whom}")
    exit_addresses = {
        "primary": str(entry_vars.get("security_interserver_peer_ipv4", "")),
        "standby": str(entry_vars.get("entry_standby_exit_public_ipv4", "")),
        "third": str(entry_vars.get("entry_third_exit_public_ipv4", "")),
    }
    taken_addresses = {
        str(exit_vars.get("security_interserver_peer_ipv4", "")),
        str(entry_vars.get("front_public_ipv4", "")),
        *(address for name, address in exit_addresses.items() if name != slot.name),
    }
    if new_ipv4 in taken_addresses:
        fail("Этот адрес уже занят другим сервером каскада: новому EXIT нужен отдельный сервер")
    same_address = new_ipv4 == old_ipv4
    if same_address and not prompt_bool(
        f"Адрес совпадает с нынешним {slot.by}. Сервер переустановлен начисто", False
    ):
        print(f"{slot.who[:1].upper()}{slot.who[1:]} не заменён: inventory и серверы не изменены.")
        raise SystemExit(0)
    if same_address and on_entry and quarantined_addresses([new_ipv4]):
        fail(
            f"Адрес {new_ipv4} в карантине: ENTRY сам отклоняет соединения с ним, и войти на новый сервер "
            "не сможет. Снимите карантин: exit-path quarantine off, затем повторите команду. Ничего не "
            "изменено."
        )
    new_user = spare["user"] if spare else prompt("Пользователь SSH нового EXIT", "root")
    new_port = spare["port"] if spare else prompt_port("Текущий SSH-порт нового EXIT", 22)
    managed_port = spare["managed_port"] if spare else prompt_port(
        "Новый управляемый SSH-порт нового EXIT", int(current.get("ssh_listen_port", 56777))
    )
    if managed_port < 1024:
        fail("Управляемый SSH-порт нового EXIT должен находиться в диапазоне 1024–65535")
    new_password, new_key = "", None
    if not spare:
        show_control_key_hint(ssh_public)
        new_password = prompt_secret(
            "Пароль SSH нового EXIT (ввод скрыт; Enter - вход по SSH-ключу): "
        )
        new_key = None if new_password else ask_login_key()

    # Имя запасного транспорта должно указывать на новый адрес: его сверяет и
    # наблюдатель. Проверяется до любых изменений, чтобы запись можно было исправить.
    tls_enabled = bool(all_vars.get("transit_tls_enabled"))
    tls_name = ""
    tls_record_pending = False
    if tls_enabled and int(all_vars.get("transit_tls_port", 443)) in {new_port, managed_port}:
        fail(
            f"Порт SSH нового EXIT совпадает с TCP-портом запасного транспорта "
            f"({all_vars.get('transit_tls_port', 443)}): сторож транспорта закрыл бы SSH. "
            "Выберите другой управляемый SSH-порт."
        )
    # Порт запасного транспорта сверен выше; здесь - порт проверки адреса сервера.
    port_problem = exit_ssh_port_problem({**all_vars, **exit_vars}, new_port, managed_port, "нового EXIT")
    if port_problem:
        fail(port_problem)
    if tls_enabled:
        present_name = str(current.get("transit_tls_server_name") or "")
        # У сервера запаса имя своё либо его переведёт ключ API провайдера DNS.
        known_name = str((spare or {}).get("tls_name") or "") or (
            present_name if spare and dns_api_status(state_root) is not None else ""
        )
        tls_name = (known_name or prompt(
            f"Имя запасного транспорта для нового EXIT ({new_ipv4})", present_name or None,
        )).strip().lower().rstrip(".")
        if not _TRANSIT_TLS_NAME_RE.match(tls_name):
            fail("Имя запасного транспорта должно быть доменным именем вида st-4k7m2x.example.com")
        other_names = {
            values.get("transit_tls_server_name")
            for name, values in exit_hosts.items()
            if name != slot.host and isinstance(values, dict)
        }
        if tls_name in other_names:
            fail("Каждому EXIT нужно своё имя запасного транспорта: адреса у серверов разные")
        # С ключом API провайдера DNS запись меняет установщик, но позже: после
        # входа на новый сервер и его проверок, последним шагом перед записью
        # inventory. Без ключа запись меняет владелец, и команда останавливается.
        if dns_api_status(state_root) is None:
            resolved = resolve_single_public_ipv4(tls_name, "Имя запасного транспорта")
            if resolved != new_ipv4:
                fail(
                    f"Имя {tls_name} указывает на {resolved}, а адрес нового EXIT - {new_ipv4}. "
                    "Исправьте A-запись (без проксирования) и повторите команду."
                )
        elif current_public_ipv4(tls_name) != new_ipv4:
            tls_record_pending = True
            print(
                f"Имя {tls_name} ещё не указывает на новый EXIT ({new_ipv4}): A-запись будет "
                "изменена через API провайдера DNS перед записью inventory."
            )

    if on_entry and not spare:
        confirm_standby_route(new_ipv4, new_port, f"новый {slot.who}")
    elif not on_entry:
        print("Маршрут от ENTRY до нового сервера не проверен: установщик запущен не на ENTRY.")
    old_ports = {
        int(current.get(key) or 22)
        for key in ("ansible_port", "ssh_listen_port", "security_previous_ssh_port")
    }
    if same_address:
        # Переустановленный сервер предъявит новый ключ узла: прежняя запись о нём
        # не дала бы подключиться.
        # Сервер могли записать и по имени: подключение ниже идёт по введённому
        # адресу, и прежняя запись под именем остановила бы его так же.
        for known_host in sorted({new_ipv4, new_host}):
            forget_ssh_host(known_host, old_ports | {new_port, managed_port})
    new_user, new_password = new_server_login(
        new_host, new_user, new_port, new_password, ssh_public, ssh_private, f"новый {slot.who}",
        new_key,
    )
    automation_source_ipv4 = remote_observed_ssh_source_ipv4(
        new_host, new_user, new_port, ssh_private
    )
    if not automation_source_ipv4:
        fail("Новый EXIT не подтвердил исходный IPv4 управляющего SSH-сеанса")
    require_exit_address_usable(new_host, new_user, new_port, ssh_private, f"новый {slot.who}")
    if tls_record_pending and not dns_point(
        state_root, vault_password, tls_name, new_ipv4, "Имя запасного транспорта"
    ):
        fail(
            f"Имя {tls_name} не указывает на адрес нового EXIT ({new_ipv4}). "
            "Исправьте A-запись (без проксирования) и повторите команду. Inventory и серверы не изменены."
        )

    # До этой строки inventory и Vault не менялись: отказ на любом шаге выше
    # оставляет каскад как был.
    vault = read_production_vault(production, vault_password)
    transit_private = awg_private_key()
    exit_private = awg_private_key()
    transit_psk = awg_psk()
    entry_peer = {
        "name": "entry",
        "public_key": awg_public_key(transit_private),
        "allowed_ips": [entry_tunnel_address],
        "preshared_key": transit_psk,
    }
    if reserve:
        become_key = f"vault_exit_{slot.name}_become_password"
        vault_updates: dict[str, object] = {
            f"vault_awg_entry_{slot.name}_exit_private_key": transit_private,
            f"vault_awg_entry_{slot.name}_exit_peer_public_key": awg_public_key(exit_private),
            f"vault_awg_entry_{slot.name}_exit_entry_public_key": awg_public_key(transit_private),
            f"vault_awg_entry_{slot.name}_exit_psk": transit_psk,
            f"vault_awg_{slot.name}_exit_private_key": exit_private,
            f"vault_awg_{slot.name}_header_protection_key": awg_private_key(),
            f"vault_{slot.name}_exit_peers": [entry_peer],
        }
    else:
        become_key = "vault_exit_become_password"
        vault_updates = {
            "vault_awg_entry_exit_private_key": transit_private,
            "vault_awg_entry_exit_peer_public_key": awg_public_key(exit_private),
            "vault_awg_entry_exit_entry_public_key": awg_public_key(transit_private),
            "vault_awg_entry_exit_psk": transit_psk,
            "vault_awg_exit_private_key": exit_private,
            "vault_awg3_header_protection_key": awg_private_key(),
            "vault_exit_peers": [entry_peer],
        }
    # Ключи обмена долями хранилища у нового сервера свои: их создаёт следующий
    # шаг deploy для хоста, у которого их нет.
    for key in ("vault_runtime_exchange_private_keys", "vault_runtime_exchange_public_keys"):
        if isinstance(vault.get(key), dict) and slot.host in vault[key]:
            vault_updates[key] = {
                host: value for host, value in vault[key].items() if host != slot.host
            }
    if tls_enabled:
        material = dict(vault.get(TRANSIT_TLS_VAULT_KEY) or {})
        material[slot.host] = transit_material(tls_name, all_vars)
        vault_updates[TRANSIT_TLS_VAULT_KEY] = material
    # Пароль sudo нужен только пользователю не root, у которого sudo его спрашивает.
    keep_become = new_user != "root" and bool(new_password)
    if keep_become:
        vault_updates[become_key] = new_password
    # Профиль новый, но S4 прежний: S4 добавляется к каждому пакету данных и входит
    # в расчёт MTU, а MTU каскада один на все пути и записан в клиентских конфигах.
    # Профиль считается до первой записи: его проверка может остановить команду.
    profile = standby_transit_profile(entry_vars.get("entry_awg1_obfuscation"))
    # Vault и файлы inventory готовятся в памяти и встают на место вместе. Раньше
    # они писались по очереди: обрыв после записи Vault оставлял ключи нового
    # сервера при прежнем inventory и без отметки замены.
    writes = InventoryWrites()
    writes.vault(
        production,
        vault_password,
        vault_updates,
        remove=() if keep_become else (become_key,),
    )

    endpoint_key = prefix + "endpoint" if reserve else "entry_exit_endpoint"
    endpoint_port = str(entry_vars.get(endpoint_key) or "").rpartition(":")[2]
    if not endpoint_port.isdigit():
        endpoint_port = str(int(exit_vars.get("exit_awg_listen_port", 443)))
    if reserve:
        entry_vars.update(
            {
                prefix + "public_ipv4": new_ipv4,
                prefix + "endpoint": f"{new_ipv4}:{endpoint_port}",
                prefix + "obfuscation": profile,
            }
        )
        writes.yaml_write(entry_path, entry_vars)
        # У резервного и третьего EXIT профиль и адрес записаны у самого сервера:
        # общие значения группы относятся к основному.
        current.update(
            {
                "exit_awg_obfuscation": profile,
                "awg3_transit_obfuscation": profile,
                "runtime_secrets_advertise_ipv4": new_ipv4,
            }
        )
    else:
        entry_vars.update(
            {
                "security_interserver_peer_ipv4": new_ipv4,
                "entry_exit_endpoint": f"{new_ipv4}:{endpoint_port}",
                "awg3_peer_endpoint_host": new_ipv4,
                "entry_awg1_obfuscation": profile,
                "awg3_transit_obfuscation": profile,
            }
        )
        writes.yaml_write(entry_path, entry_vars)
        exit_vars.update(
            {
                "exit_awg_obfuscation": profile,
                "awg3_transit_obfuscation": profile,
                "runtime_secrets_advertise_ipv4": new_ipv4,
            }
        )
        writes.yaml_write(exit_path, exit_vars)
        if "runtime_secrets_advertise_ipv4" in current:
            current["runtime_secrets_advertise_ipv4"] = new_ipv4

    current.update(
        {
            # Адрес, а не имя: по нему остальные серверы ограничивают выдачу своей
            # доли ключа (from= в authorized_keys).
            "ansible_host": new_ipv4,
            "ansible_user": new_user,
            "ansible_port": new_port,
            "ansible_become": True,
            "ansible_ssh_private_key_file": str(ssh_private),
            "ssh_listen_port": managed_port,
            "security_allow_ssh_port_change": new_port != managed_port,
            "security_automation_source_ipv4": automation_source_ipv4,
        }
    )
    for stale in ("ansible_become_method", "ansible_become_password", "security_previous_ssh_port"):
        current.pop(stale, None)
    if keep_become:
        current["ansible_become_password"] = "{{ " + become_key + " }}"
    if tls_enabled:
        current["transit_tls_server_name"] = tls_name
    writes.yaml_write(hosts_path, hosts_document)

    # Новый сервер проходит тот же двухшаговый переход SSH, что и при установке.
    if all_vars.get("security_finalize_admin_access") is not False:
        all_vars["security_finalize_admin_access"] = False
        writes.yaml_write(all_path, all_vars)
    # Когда файлы начинают вставать на место, каскад переходит на новый сервер:
    # запись DNS, изменённая выше, остаётся за ним, чем бы ни кончился запуск.
    writes.apply(keep_dns_changes)

    if not same_address:
        forget_ssh_host(old_address, old_ports)
    if state_root is not None:
        remember_replacement(
            state_root, production, schema=1, slot=slot.name, host=slot.host, skip=skipped,
            started=cascade_state.stamp(),
        )
        if spare:
            left = [item for item in spare_exits(state_root) if item["address"] != spare["address"]]
            store_spare_exits(production, state_root, left)
            print(f"Сервер {spare['address']} взят из запаса; осталось: {len(left)}.")
    print(
        f"Production inventory обновлён: {slot.who} заменён ({old_address} → {new_ipv4}); "
        "новый сервер будет установлен текущим deploy."
    )
    return True


def _front_replacement_state_root() -> Path:
    return Path.home() / ".local" / "share" / "awg-iac" / "production" / "front-replacement"


# Реестр пользователей действующего FRONT - имя, UUID и режим каждого устройства.
# Раньше установщик читал его под именем шлюза без пароля, и ради этого форма
# vless-user backup оставалась открытой: реестр получал тот, у кого есть один
# SSH-ключ администратора. Теперь реестр читается под именем шлюза с паролем.
# Пароль sudo уходит стандартным вводом ssh, как при проверке пароля на первом
# входе (SUDO_PASSWORD_CHECK_COMMAND): терминал для этого не нужен. С ключом -k
# sudo читает пароль сам и при запомненном входе: до программы он не доходит.
FRONT_USERS_PASSWORD_COMMAND = (
    "env LC_ALL=C sudo -k -S -p '' /usr/local/libexec/kalimera-admin-password vless-user backup"
)
# Прежний вызов. У сервера выпуска до 3.11.0 имени шлюза с паролем нет, а под
# этим именем шлюз прежних выпусков выполняет любую форму vless-user.
FRONT_USERS_OPEN_COMMAND = "sudo -n /usr/local/libexec/kalimera-admin-command vless-user backup"
_VAULT_REFERENCE_RE = re.compile(r"\{\{\s*(vault_[A-Za-z0-9_]+)\s*\}\}")


def front_sudo_password(host_vars: dict[str, object], production: Path, vault_password: Path) -> str:
    """Пароль sudo пользователя, которым установщик входит на этот FRONT; пусто - его нет.

    Берётся то значение Vault, с которым на этом сервере выполняет sudo Ansible
    (ansible_become_password): у рабочего администратора это пароль kalimera, до
    перехода на него - пароль первоначального пользователя. Пароль другой учётной
    записи серверу не предлагается: отказ sudo считается неудачной попыткой входа.
    """
    reference = _VAULT_REFERENCE_RE.fullmatch(str(host_vars.get("ansible_become_password") or "").strip())
    if reference is None:
        return ""
    try:
        document = yaml.safe_load(
            vault_cipher(vault_password).decrypt((production / "group_vars" / "all" / "vault.yml").read_bytes())
        )
    except Exception:  # noqa: BLE001 - Vault не открылся: реестр читается прежним способом
        return ""
    value = document.get(reference.group(1)) if isinstance(document, dict) else None
    return value if isinstance(value, str) else ""


def front_users_refusal(result: subprocess.CompletedProcess, user: str) -> tuple[str, str]:
    """Почему сервер не отдал реестр под именем шлюза с паролем: вид отказа и пояснение.

    Вид «wrong» - sudo не принял пароль; пустой вид - причина неизвестна. Пояснение
    есть и тогда: с пустым пояснением отказ замены не называл ни сервер, ни то,
    что реестр запрашивался двумя способами.
    Ответ сервера не печатается: по нему только выбирается одна из известных причин.
    """
    lowered = ((result.stdout or "") + (result.stderr or "")).lower()
    if any(marker in lowered for marker in ("incorrect password", "try again", "no password was provided")):
        return "wrong", f"пароль sudo пользователя {user} из Vault не подошёл"
    if "command not found" in lowered:
        return "absent", "имени шлюза с паролем на сервере нет (выпуск до 3.11.0)"
    if any(marker in lowered for marker in ("is not in the sudoers file", "is not allowed to", "may not run sudo")):
        return "denied", f"sudo не разрешает пользователю {user} имя шлюза с паролем"
    if any(marker in lowered for marker in ("a terminal is required", "must have a tty", "no tty present")):
        return "terminal", "sudo на сервере требует терминал"
    return "", "под именем шлюза с паролем сервер реестр не отдал"


def _read_front_users_over_ssh(
    host_vars: dict[str, object],
    production: Path,
    vault_password: Path,
    refused: list[str] | None = None,
) -> dict[str, object]:
    """Прочитать реестр пользователей действующего FRONT.

    refused - список, куда попадает пояснение, если sudo сервера не принял пароль
    из Vault: тот же пароль вызывающий больше этому серверу не предлагает.
    """
    host = str(host_vars.get("ansible_host", ""))
    user = str(host_vars.get("ansible_user", "kalimera"))
    port = int(host_vars.get("ansible_port", 22))
    identity = str(
        host_vars.get(
            "ansible_ssh_private_key_file",
            Path.home() / ".ssh" / "awg-iac-production",
        )
    )
    ssh = [
        require_command("ssh"),
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=15",
        "-o", "ConnectionAttempts=1",
        "-o", "StrictHostKeyChecking=yes",
        "-i", identity,
        "-p", str(port),
        f"{user}@{host}",
    ]
    password = front_sudo_password(host_vars, production, vault_password)
    reason = "" if password else "пароля sudo этого сервера в Vault нет"
    result: subprocess.CompletedProcess | None = None
    if password:
        # Попытка с паролем ровно одна, без повтора: каждый отказ sudo сервер
        # считает неудачным входом, а несколько подряд блокируют учётную запись.
        result = subprocess.run(
            [*ssh, FRONT_USERS_PASSWORD_COMMAND],
            input=password + "\n",
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            kind, reason = front_users_refusal(result, user)
            if kind == "wrong" and refused is not None:
                refused.append(reason)
    # Сервер прежнего выпуска, сервер без пароля в Vault и пароль, который не
    # подошёл: реестр читается прежним вызовом. Заменяемый FRONT мог давно не
    # обновляться, и замену это останавливать не должно. Код 255 - ssh сам не
    # вошёл на сервер: прежний вызов идёт тем же входом и кончился бы так же.
    if result is None or result.returncode not in (0, 255):
        result = subprocess.run(
            [*ssh, FRONT_USERS_OPEN_COMMAND],
            text=True,
            capture_output=True,
            check=False,
        )
        if result.returncode == 0:
            print(
                f"Прежний FRONT ({host}): {reason}. "
                "Реестр пользователей прочитан прежним способом, без пароля sudo."
            )
    if result.returncode not in (0, 255) and reason:
        fail(
            f"Не удалось получить реестр пользователей со старого FRONT ({host}): {reason}, а прежним "
            "способом, без пароля sudo, сервер реестр не отдал. Замена остановлена до изменения inventory. "
            "Новый FRONT ставится и без прежнего сервера, из копии на ENTRY: "
            "kalimera-deploy --resume --restore-front"
        )
    if result.returncode != 0:
        fail(
            "Не удалось получить зашифрованный реестр пользователей со старого "
            "FRONT. Замена остановлена до изменения inventory. Если прежний FRONT погиб, "
            "поставьте новый из копии на ENTRY: kalimera-deploy --resume --restore-front"
        )
    try:
        state = json.loads(result.stdout)
    except ValueError:
        fail("Старый FRONT вернул некорректный реестр VLESS-пользователей")
    if (
        not isinstance(state, dict)
        or state.get("schema") != 1
        or not isinstance(state.get("users"), list)
        or not state["users"]
    ):
        fail("Реестр VLESS-пользователей старого FRONT не прошёл проверку")
    users_state = checked_front_users_state(state)
    # От старого FRONT берётся только реестр. Ключи ссылок подписки, свои списки
    # «напрямую» устройств и резервные каскады не переносятся: заменяют обычно
    # сервер, которому перестали доверять. Молча ссылки при этом не пропадают.
    links = state.get("subscriptions")
    if isinstance(links, int) and not isinstance(links, bool) and links > 0:
        print(
            f"На прежнем FRONT выданы ссылки подписки: {links}. На новый сервер они не переносятся, как и свои "
            "списки «напрямую» устройств и резервные каскады. После замены на новом FRONT выдайте ссылки "
            "заново (vless-user subscription ИМЯ) и повторите свои правки (vless-user direct ИМЯ, vless-user auto)."
        )
    return users_state


FRONT_USER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")


def checked_front_users_state(state: dict[str, object]) -> dict[str, object]:
    """Реестр пользователей FRONT, собранный заново из проверенных полей.

    Ответ старого FRONT попадает в Vault, а Ansible вычисляет строки Vault как
    шаблон. Заменяют обычно как раз сервер, которому перестали доверять, поэтому
    от него берутся только имя, UUID и режим в том виде, в каком их принимает
    сама команда vless-user; всё остальное отбрасывается.
    """
    users: list[dict[str, str]] = []
    seen_names: set[str] = set()
    seen_ids: set[str] = set()
    for record in state.get("users") or []:
        if not isinstance(record, dict):
            fail("Реестр VLESS-пользователей старого FRONT повреждён")
        name = record.get("name")
        mode = record.get("mode")
        if not isinstance(name, str) or not FRONT_USER_NAME_RE.fullmatch(name):
            fail("Реестр VLESS-пользователей старого FRONT содержит некорректное имя")
        try:
            identifier = str(uuid.UUID(str(record.get("id"))))
        except ValueError:
            fail(f"Реестр VLESS-пользователей старого FRONT: некорректный UUID у {name}")
        if mode not in ("direct", "cdn"):
            fail(f"Реестр VLESS-пользователей старого FRONT: некорректный режим у {name}")
        if name in seen_names or identifier in seen_ids:
            fail("Реестр VLESS-пользователей старого FRONT содержит дубликат")
        seen_names.add(name)
        seen_ids.add(identifier)
        users.append({"name": name, "id": identifier, "mode": str(mode)})
    if not users:
        fail("Реестр VLESS-пользователей старого FRONT пуст")
    return {"schema": 1, "users": users}


FRONT_VLESS_PAIR_VALUE_RE = re.compile(r"^[A-Za-z0-9._=-]{16,8192}$")
FRONT_VLESS_PAIR_VAULT_KEY = "vault_front_vless_encryption_pair"


def checked_front_vless_pair(decryption: str, encryption: str) -> dict[str, str] | None:
    """Пара VLESS Encryption, если обе строки имеют ожидаемый вид; иначе None.

    Значения попадают в Vault и на новый сервер. Набор символов - тот, которым
    Xray записывает пару: в нём нет ни пробелов, ни фигурных скобок.
    """
    pair = {"decryption": decryption.strip(), "encryption": encryption.strip()}
    if all(FRONT_VLESS_PAIR_VALUE_RE.fullmatch(value) for value in pair.values()):
        return pair
    return None


def volatile_directory() -> str | None:
    """Где создавать временные каталоги для секретов с других серверов.

    На управляющем узле это /run (память): /tmp лежит на диске, и файл с ключами
    FRONT, даже удалённый через секунду, оставался бы в его свободных блоках.
    Без прав root (тесты, запуск с рабочей станции) - каталог по умолчанию.
    """
    return "/run" if os.geteuid() == 0 and os.path.isdir("/run") else None


def read_front_vless_encryption_pair(production: Path, vault_password: Path) -> dict[str, str] | None:
    """Прочитать пару VLESS Encryption действующего FRONT перед его заменой.

    Строка encryption из пары записана в каждом выданном VLESS-профиле. Новый
    FRONT, который создал бы свою пару, перестал бы принимать все прежние
    профили, в том числе идущие через CDN. None означает, что пару получить не
    удалось: замена продолжается, но профили придётся выдать заново.
    """
    repo = Path(__file__).resolve().parents[2]
    playbook = repo / "playbooks" / "read-front-vless-encryption.yml"
    ansible_playbook = shutil.which("ansible-playbook")
    if not ansible_playbook or not playbook.is_file():
        return None
    with tempfile.TemporaryDirectory(prefix="kalimera-front-pair-", dir=volatile_directory()) as directory:
        os.chmod(directory, 0o700)
        try:
            result = subprocess.run(
                [
                    ansible_playbook,
                    "-i", str(production / "hosts.yml"),
                    str(playbook),
                    "--vault-password-file", str(vault_password),
                    "-e", json.dumps({"front_vless_pair_output_dir": directory}),
                ],
                cwd=repo,
                check=False,
                capture_output=True,
                text=True,
                timeout=300,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0:
            return None
        try:
            decryption = (Path(directory) / "decryption").read_text(encoding="utf-8")
            encryption = (Path(directory) / "encryption").read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return None
    return checked_front_vless_pair(decryption, encryption)


def prepare_front_replacement(production: Path, vault_password: Path) -> bool:
    """Подготовить новый FRONT, сохранив рабочий CDN-путь до commit."""
    hosts_path = production / "hosts.yml"
    entry_path = production / "group_vars" / "entry.yml"
    front_path = production / "group_vars" / "front.yml"
    vault_path = production / "group_vars" / "all" / "vault.yml"
    if not all(path.is_file() for path in (hosts_path, entry_path, front_path, vault_path)):
        fail("Для замены FRONT нужен полный production inventory")

    hosts_document = load_yaml(hosts_path)
    front_hosts = (
        hosts_document.get("all", {})
        .get("children", {})
        .get("front", {})
        .get("hosts", {})
    )
    if not isinstance(front_hosts, dict) or len(front_hosts) != 1:
        fail("Безопасная замена требует ровно один действующий FRONT")
    front_vars = load_yaml(front_path)
    if front_vars.get("front_replacement_state", "active") == "restored":
        fail(
            "FRONT восстановлен на новом сервере, и CDN ещё не дошёл до него. Выполните "
            "kalimera-deploy --resume: когда CDN ходит на новый сервер, состояние возвращается "
            "к обычному, и замену можно готовить"
        )
    if front_vars.get("front_replacement_state", "active") != "active":
        fail("Замена FRONT уже подготовлена; используйте commit или rollback")

    old_name, old_host_vars = next(iter(front_hosts.items()))
    if not isinstance(old_host_vars, dict):
        fail("Некорректные параметры действующего FRONT")
    old_public_ipv4 = resolve_single_public_ipv4(
        str(old_host_vars.get("ansible_host", "")), "Адрес действующего FRONT"
    )
    password_refused: list[str] = []
    users_state = _read_front_users_over_ssh(old_host_vars, production, vault_password, password_refused)
    vless_pair: dict[str, str] | None = None
    if bool(front_vars.get("front_vless_encryption_enabled", True)):
        # Пару читает Ansible с тем же паролем sudo из Vault. Пароль, который
        # сервер только что не принял, второй раз ему не предлагается.
        if not password_refused:
            vless_pair = read_front_vless_encryption_pair(production, vault_password)
        if vless_pair:
            print(
                "Пара VLESS Encryption действующего FRONT прочитана: выданные "
                "VLESS-профили продолжат работать на новом сервере."
            )
        else:
            print(
                "Пару VLESS Encryption действующего FRONT прочитать не удалось: новый "
                "сервер создаст свою, и все VLESS-профили нужно будет выдать заново "
                "(vless-user export ИМЯ)."
            )
    # Своё окно активного опроса канала через бакет на новый сервер не переносится,
    # как и остальное, кроме реестра: молча оно при этом не пропадает.
    bucket_window = front_bucket_window_in_copy(_front_replacement_state_root().parent, vault_password)
    if bucket_window is not None:
        print(
            "На прежнем FRONT окно активного опроса канала через бакет задано командой: "
            f"{bucket_window} с (по копии состояния FRONT на ENTRY). На новый сервер оно не переносится: "
            f"после замены задайте его заново (vless-user bucket window {bucket_window})."
        )

    ui_panel(
        "БЕЗОПАСНАЯ ЗАМЕНА FRONT",
        [
            "Старый FRONT и его UFW-доступ сохраняются до отдельного commit.",
            "Домен CDN, XHTTP path, UUID пользователей и backend ENTRY не меняются.",
            "Для нового FRONT нужен новый origin-домен с готовой A-записью.",
        ],
        "cyan",
    )
    new_host = prompt("IP-адрес или DNS-имя нового FRONT")
    require_public_endpoint(new_host, "Адрес нового FRONT")
    new_public_ipv4 = resolve_single_public_ipv4(new_host, "Адрес нового FRONT")
    if new_public_ipv4 == old_public_ipv4:
        fail("Новый FRONT должен иметь другой публичный IPv4")
    new_user = prompt("Пользователь SSH нового FRONT", "root")
    new_port = prompt_port("Текущий SSH-порт нового FRONT", 22)
    managed_port = prompt_port(
        "Новый управляемый SSH-порт нового FRONT",
        int(old_host_vars.get("ssh_listen_port", 56777)),
    )
    if managed_port < 1024:
        fail("Управляемый SSH-порт FRONT должен быть не ниже 1024")
    show_control_key_hint(Path.home() / ".ssh" / "awg-iac-production.pub")
    password = prompt_secret("Пароль SSH нового FRONT (ввод скрыт; Enter - вход по SSH-ключу): ")
    # Пустой пароль - вход по ключу: своим файлом ключа либо управляющим ключом каскада.
    login_key = None if password else ask_login_key()
    new_origin = prompt("Новый origin-домен (A-запись уже указывает на новый FRONT)")
    if not _DOMAIN_RE.match(new_origin or ""):
        fail("Origin-домен нового FRONT должен быть корректным DNS-именем")
    certbot_email = prompt(
        "E-mail Certbot",
        str(front_vars.get("front_certbot_email", "")),
    )
    if not _EMAIL_RE.match(certbot_email or ""):
        fail("Некорректный e-mail для Certbot")

    ssh_private = Path.home() / ".ssh" / "awg-iac-production"
    ssh_public = Path(str(ssh_private) + ".pub")
    if not ssh_private.is_file() or not ssh_public.is_file():
        fail("Не найден управляющий SSH-ключ awg-iac-production")
    new_user, password = new_server_login(
        new_host, new_user, new_port, password, ssh_public, ssh_private, "Новый FRONT сервер", login_key
    )
    source_ipv4 = remote_observed_ssh_source_ipv4(
        new_host, new_user, new_port, ssh_private
    )
    if not source_ipv4:
        fail("Новый FRONT не подтвердил исходный IPv4 управляющего SSH-сеанса")
    # Пароль sudo нужен только пользователю не root, у которого sudo его спрашивает:
    # после входа по ключу он бывает пуст.
    keep_become = new_user != "root" and bool(password)

    backup_root = _front_replacement_state_root()
    backup_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup_dir = backup_root / secrets.token_hex(8)
    backup_dir.mkdir(mode=0o700)
    for source in (hosts_path, entry_path, front_path, vault_path):
        target = backup_dir / source.name
        secure_write(target, source.read_bytes())
    # Маркер мог остаться от попытки, прерванной до изменения inventory: он
    # заменяется, иначе повторный запуск падал бы на существующем файле.
    restore_file(
        backup_root / "current.json",
        json.dumps({"backup": str(backup_dir)}, ensure_ascii=False).encode("utf-8"),
    )

    vault_secret = vault_password.read_bytes().rstrip(b"\r\n")
    vault_lib = VaultLib([("default", VaultSecret(vault_secret))])
    try:
        vault_document = yaml.safe_load(vault_lib.decrypt(vault_path.read_bytes()))
    except Exception as error:
        fail(f"Не удалось открыть Vault для замены FRONT: {type(error).__name__}")
    if not isinstance(vault_document, dict):
        fail("Production Vault должен содержать словарь переменных")
    vault_document["vault_front_vless_users"] = users_state
    if vless_pair:
        vault_document[FRONT_VLESS_PAIR_VAULT_KEY] = vless_pair
    else:
        # Пара прежней замены относится к другому серверу: с ней новый FRONT
        # получил бы ключ, которого нет в выданных профилях.
        vault_document.pop(FRONT_VLESS_PAIR_VAULT_KEY, None)
    if keep_become:
        vault_document["vault_front_become_password"] = password
    # Vault и три файла inventory встают на место вместе: подготовка, прерванная
    # между записями, оставляла inventory с двумя разными FRONT сразу.
    writes = InventoryWrites()
    writes.data(
        vault_path,
        vault_lib.encrypt(yaml.safe_dump(vault_document, sort_keys=False).encode("utf-8")),
    )

    entry_vars = load_yaml(entry_path)
    entry_vars.update(
        {
            "front_public_ipv4": new_public_ipv4,
            "front_previous_public_ipv4": old_public_ipv4,
            "front_replacement_state": "prepared",
        }
    )
    writes.yaml_write(entry_path, entry_vars)

    modes = front_vars.get("front_access_modes", ["direct"])
    front_vars.update(
        {
            "front_active_id": f"front-{secrets.token_hex(3)}",
            "front_replacement_state": "prepared",
            "front_previous_public_ipv4": old_public_ipv4,
            "front_previous_origin_domain": front_vars.get("front_origin_domain", ""),
            "front_origin_domain": new_origin,
            "front_direct_domain": new_origin,
            "front_client_domain": (
                str(front_vars.get("front_cdn_domain", ""))
                if modes == ["cdn"]
                else new_origin
            ),
            "front_certbot_email": certbot_email,
        }
    )
    writes.yaml_write(front_path, front_vars)

    replacement_host_vars: dict[str, object] = {
        "ansible_host": new_host,
        "ansible_user": new_user,
        "ansible_port": new_port,
        "ansible_become": True,
        "ansible_ssh_private_key_file": str(ssh_private),
        "ssh_listen_port": managed_port,
        "security_allow_ssh_port_change": new_port != managed_port,
        "security_automation_source_ipv4": source_ipv4,
    }
    if keep_become:
        replacement_host_vars["ansible_become_password"] = "{{ vault_front_become_password }}"
    hosts_document["all"]["children"]["front"]["hosts"] = {
        old_name: replacement_host_vars
    }
    writes.yaml_write(hosts_path, hosts_document)
    writes.apply()
    print(
        "Новый FRONT подготовлен в inventory. Старый FRONT останется разрешён "
        "на ENTRY до --commit-front-replacement."
    )
    return True


# Что подготовка замены FRONT записывает в inventory и Vault, кроме самого сервера
# в hosts.yml. Откат возвращает только эти значения. Раньше он возвращал четыре
# файла целиком из копии: всё, что другие команды записали в них после подготовки
# (новый EXIT, Telegram, учётные записи), пропадало, а group_vars/all/main.yml и
# exit.yml оставались новыми.
FRONT_REPLACEMENT_ENTRY_KEYS = (
    "front_public_ipv4",
    "front_previous_public_ipv4",
    "front_replacement_state",
)
FRONT_REPLACEMENT_FRONT_KEYS = (
    "front_active_id",
    "front_replacement_state",
    "front_previous_public_ipv4",
    "front_previous_origin_domain",
    "front_origin_domain",
    "front_direct_domain",
    "front_client_domain",
    "front_certbot_email",
)
FRONT_REPLACEMENT_VAULT_KEYS = (
    "vault_front_vless_users",
    FRONT_VLESS_PAIR_VAULT_KEY,
    "vault_front_become_password",
)


def front_matches_replacement_copy(
    backup_dir: Path, hosts_document: dict, entry_vars: dict, front_vars: dict
) -> bool:
    """Стоят ли в inventory значения прежнего FRONT из копии: возвращать уже нечего.

    Так выглядит откат, который выполнила прежняя версия установщика: она
    возвращала файлы целиком и отметку rolled_back в маркер не ставила. Копия,
    которая не читается, совпадением не считается.
    """
    try:
        saved_hosts = yaml.safe_load((backup_dir / "hosts.yml").read_text(encoding="utf-8"))
        saved_entry = yaml.safe_load((backup_dir / "entry.yml").read_text(encoding="utf-8"))
        saved_front = yaml.safe_load((backup_dir / "front.yml").read_text(encoding="utf-8"))
        saved_front_hosts = saved_hosts["all"]["children"]["front"]["hosts"]
        front_hosts = hosts_document["all"]["children"]["front"]["hosts"]
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError):
        return False
    if not isinstance(saved_entry, dict) or not isinstance(saved_front, dict):
        return False
    if not isinstance(saved_front_hosts, dict) or not saved_front_hosts or front_hosts != saved_front_hosts:
        return False
    absent = object()
    return all(
        document.get(key, absent) == saved.get(key, absent)
        for document, saved, keys in (
            (entry_vars, saved_entry, FRONT_REPLACEMENT_ENTRY_KEYS),
            (front_vars, saved_front, FRONT_REPLACEMENT_FRONT_KEYS),
        )
        for key in keys
    )


def rollback_front_replacement(production: Path, vault_password: Path) -> bool:
    marker = _front_replacement_state_root() / "current.json"
    if not marker.is_file():
        fail("Резервная копия незавершённой замены FRONT не найдена")
    try:
        record = json.loads(marker.read_text(encoding="utf-8"))
        backup_dir = Path(record["backup"])
    except (OSError, ValueError, KeyError, TypeError):
        fail("Повреждён маркер резервной копии FRONT")
    hosts_path = production / "hosts.yml"
    entry_path = production / "group_vars" / "entry.yml"
    front_path = production / "group_vars" / "front.yml"
    if not all(path.is_file() for path in (hosts_path, entry_path, front_path)):
        fail("Для отката замены FRONT нужен полный production inventory")
    front_vars = load_yaml(front_path)
    # Откат возможен только из состояния prepared. Маркер остаётся и от подготовки,
    # прерванной до записи в inventory, и от commit, оборванного до конца: по нему
    # откат возвращал в inventory и Vault FRONT того дня, когда бы его ни запустили.
    state = str(front_vars.get("front_replacement_state", "active"))
    if state != "prepared":
        if record.get("rolled_back"):
            # Повтор команды: прошлый запуск вернул значения, но его deploy не дошёл
            # до конца. Маркер удалит этот запуск после проверки.
            print(
                "Inventory прежнего FRONT уже восстановлен прошлым запуском; deploy "
                "повторно применит его состояние."
            )
            return True
        # Откат прежней версии установщика возвращал файлы целиком и отметку в маркер
        # не ставил. Если его deploy не прошёл, повтор команды после обновления
        # отказывал: «откатывать нечего», хотя значения уже возвращены, и маркер оставался.
        if front_matches_replacement_copy(
            backup_dir, load_yaml(hosts_path), load_yaml(entry_path), front_vars
        ):
            print(
                "В inventory уже стоят значения прежнего FRONT из копии: возвращать нечего; "
                "deploy повторно применит его состояние."
            )
            return True
        fail(
            f"Замена FRONT сейчас не подготовлена (состояние: {state}): откатывать нечего. "
            "Значения прежнего FRONT из копии не возвращены. Нынешний inventory применяет "
            "обычный kalimera-deploy --resume"
        )
    # Сначала проверяется вся копия: частично восстановленный inventory описывал бы
    # два разных FRONT сразу.
    for name in ("hosts.yml", "entry.yml", "front.yml", "vault.yml"):
        if not (backup_dir / name).is_file():
            fail("Резервная копия FRONT неполна")
    saved_front_hosts = (
        load_yaml(backup_dir / "hosts.yml").get("all", {}).get("children", {}).get("front", {}).get("hosts")
    )
    if not isinstance(saved_front_hosts, dict) or not saved_front_hosts:
        fail("Резервная копия FRONT неполна")
    saved_entry = load_yaml(backup_dir / "entry.yml")
    saved_front = load_yaml(backup_dir / "front.yml")
    try:
        saved_vault = yaml.safe_load(vault_cipher(vault_password).decrypt((backup_dir / "vault.yml").read_bytes()))
    except Exception as error:
        fail(f"Не удалось открыть Vault из резервной копии FRONT: {type(error).__name__}")
    if not isinstance(saved_vault, dict):
        fail("Резервная копия FRONT неполна")

    hosts_document = load_yaml(hosts_path)
    try:
        hosts_document["all"]["children"]["front"]["hosts"] = saved_front_hosts
    except (KeyError, TypeError):
        fail("В inventory нет группы front: возвращать прежний FRONT некуда")
    entry_vars = load_yaml(entry_path)
    for document, saved, keys in (
        (entry_vars, saved_entry, FRONT_REPLACEMENT_ENTRY_KEYS),
        (front_vars, saved_front, FRONT_REPLACEMENT_FRONT_KEYS),
    ):
        for key in keys:
            if key in saved:
                document[key] = saved[key]
            else:
                document.pop(key, None)
    writes = InventoryWrites()
    writes.vault(
        production,
        vault_password,
        {key: saved_vault[key] for key in FRONT_REPLACEMENT_VAULT_KEYS if key in saved_vault},
        remove=tuple(key for key in FRONT_REPLACEMENT_VAULT_KEYS if key not in saved_vault),
    )
    writes.yaml_write(hosts_path, hosts_document)
    writes.yaml_write(entry_path, entry_vars)
    # Отметка в маркере - для повтора команды после отката. front.yml с состоянием
    # замены встаёт на место последним: откат, прерванный раньше, повторяется целиком.
    writes.data(
        marker,
        json.dumps({"backup": str(backup_dir), "rolled_back": True}, ensure_ascii=False).encode("utf-8"),
    )
    writes.yaml_write(front_path, front_vars)
    writes.apply()
    print(
        "Inventory прежнего FRONT восстановлен; deploy повторно применит его "
        "состояние. Маркер отката будет удалён только после успешной проверки."
    )
    return True


def commit_front_replacement(production: Path) -> None:
    entry_path = production / "group_vars" / "entry.yml"
    front_path = production / "group_vars" / "front.yml"
    entry_vars = load_yaml(entry_path)
    front_vars = load_yaml(front_path)
    if front_vars.get("front_replacement_state") != "prepared":
        fail("Подготовленная замена FRONT не найдена")
    if not prompt_bool(
        "Новая VLESS-сессия через новый FRONT успешно проверена",
        False,
    ):
        fail("Commit отменён; старый FRONT остаётся разрешён на ENTRY")
    if "cdn" in front_vars.get("front_access_modes", []):
        if not prompt_bool(
            "CDN origin переключён на новый FRONT и клиентская сессия проверена",
            False,
        ):
            fail("Commit отменён; старый FRONT остаётся разрешён на ENTRY")
    previous = str(entry_vars.get("front_previous_public_ipv4", ""))
    entry_vars["front_replacement_state"] = "active"
    front_vars["front_replacement_state"] = "active"
    yaml_write(entry_path, entry_vars)
    yaml_write(front_path, front_vars)
    # Старый адрес пока сохраняется в inventory, чтобы роль security могла
    # удалить точное временное правило UFW. После успешного deploy поля будут
    # удалены окончательно.
    if not previous:
        fail("В inventory отсутствует IPv4 прежнего FRONT")


def finish_front_replacement(production: Path) -> None:
    entry_path = production / "group_vars" / "entry.yml"
    front_path = production / "group_vars" / "front.yml"
    entry_vars = load_yaml(entry_path)
    front_vars = load_yaml(front_path)
    previous_ipv4 = str(entry_vars.get("front_previous_public_ipv4", "")).strip()
    previous_origin = str(front_vars.get("front_previous_origin_domain", "")).strip()
    for document in (entry_vars, front_vars):
        document.pop("front_previous_public_ipv4", None)
        document.pop("front_previous_origin_domain", None)
    yaml_write(entry_path, entry_vars)
    yaml_write(front_path, front_vars)
    marker = _front_replacement_state_root() / "current.json"
    marker.unlink(missing_ok=True)
    print("Замена FRONT подтверждена; временный доступ прежнего FRONT удалён.")
    if previous_ipv4:
        previous_label = previous_ipv4
        if previous_origin:
            previous_label = f"{previous_origin} ({previous_ipv4})"
        print(
            f"Старый FRONT {previous_label} больше не входит в каскад. "
            "Выключите или переустановите его после контрольной проверки нового FRONT."
        )


# Ansible вычисляет как шаблон Jinja любое строковое значение inventory и Vault,
# в котором есть такая последовательность: и то, что ввёл человек, и то, что
# вернул сервер. Введённая строка с ней выполнилась бы на управляющем узле от
# root, а настоящий пароль с ней ломал бы deploy непонятной ошибкой.
TEMPLATE_MARKERS = ("{{", "{%", "{#")


def template_marker_problem(value: object) -> str:
    """Почему значение нельзя сохранить в inventory или Vault; пустая строка - можно."""
    if isinstance(value, str) and any(marker in value for marker in TEMPLATE_MARKERS):
        return (
            "значение не может содержать {{, {% или {#: "
            "Ansible принимает их за начало шаблона"
        )
    return ""


def answer_input(text: str) -> str | None:
    """input() вопроса; None - ответить некому: связь с терминалом deploy оборвалась.

    В защищённой фазе deploy stdin после обрыва ведёт в /dev/null, и вопрос не
    должен ни ждать, ни принять ответ по умолчанию за владельца. До неё EOF
    обрабатывается как раньше.
    """
    if SESSION.detached:
        return None
    try:
        return input(text)
    except EOFError:
        if SESSION.protected:
            return None
        raise


def unanswered(label: str) -> str:
    if SESSION.detached and SESSION.detach_reason:
        # Терминал на месте, но не принимал вывод: SSH завис или вывод остановлен.
        reason = f"{SESSION.detach_reason} - завис SSH или вывод остановлен клавишами Ctrl+S"
    elif SESSION.detached:
        reason = "связь с терминалом, из которого запущен deploy, оборвалась"
    else:
        # Терминал на месте, но ввод закончился: stdin закрыт или нажато Ctrl+D.
        reason = "ввод закончился (stdin закрыт или нажато Ctrl+D)"
    return f"Вопрос «{label}» остался без ответа: {reason}"


def prompt(label: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default is not None else ""
    marker = styled("◆", "cyan")
    while True:
        answered = answer_input(f"{marker} {label}{styled(suffix, 'dim')}: ")
        if answered is None:
            fail(f"{unanswered(label)}. Deploy остановлен; повторите команду из терминала")
        value = answered.strip()
        problem = template_marker_problem(value)
        if not problem:
            return value or (default or "")
        print(f"Не подходит: {problem}.")


def prompt_secret(label: str) -> str:
    """Скрытый ввод значения, которое попадёт в Vault."""
    while True:
        if SESSION.detached:
            fail(f"{unanswered(label.strip().rstrip(':'))}. Deploy остановлен; повторите команду из терминала")
        value = getpass.getpass(label)
        problem = template_marker_problem(value)
        if not problem:
            return value
        print(
            f"Не подходит: {problem}. Если это пароль сервера или прокси, "
            "смените его и повторите ввод."
        )


def prompt_bool(label: str, default: bool = True) -> bool:
    marker = "Y/n" if default else "y/N"
    while True:
        answered = answer_input(f"{styled('◆', 'cyan')} {label}{styled(f' [{marker}]', 'dim')}: ")
        if answered is None:
            # Без владельца принимается только «нет»: так вопрос ничего не меняет.
            # Вопрос, где по умолчанию «да», останавливает deploy.
            if default:
                fail(f"{unanswered(label)}. Deploy остановлен: ответ «да» без владельца не принимается")
            print(f"{unanswered(label)}; принят ответ «нет».")
            return False
        value = answered.strip().lower()
        if not value:
            return default
        if value in {"y", "yes", "д", "да"}:
            return True
        if value in {"n", "no", "н", "нет"}:
            return False


def prompt_port(label: str, default: int) -> int:
    while True:
        value = prompt(label, str(default))
        try:
            port = int(value)
        except ValueError:
            continue
        if 1 <= port <= 65535:
            return port


def prompt_admin_public_key() -> str:
    allowed_prefixes = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-")
    while True:
        answered = answer_input("Административный публичный SSH-ключ (одна строка): ")
        if answered is None:
            fail(f"{unanswered('Административный публичный SSH-ключ')}. Deploy остановлен; повторите команду из терминала")
        value = answered.strip()
        fields = value.split()
        if len(fields) < 2 or not fields[0].startswith(allowed_prefixes):
            print("Введите публичный ключ OpenSSH, например ssh-ed25519 AAAA...")
            continue
        try:
            decoded = base64.b64decode(fields[1], validate=True)
        except (ValueError, binascii.Error):
            print("Данные публичного SSH-ключа не являются корректным base64.")
            continue
        if len(decoded) < 16:
            print("Данные публичного SSH-ключа слишком короткие.")
            continue
        return value


def generate_account_password(length: int = 30) -> str:
    """Создать пароль без неоднозначных символов, гарантируя все классы знаков."""
    if length < 25:
        raise ValueError("Пароль учётной записи должен содержать не менее 25 символов")
    lower = "abcdefghijkmnopqrstuvwxyz"
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    digits = "23456789"
    special = "!@#$%^&*_-+="
    chooser = secrets.SystemRandom()
    characters = [
        chooser.choice(lower),
        chooser.choice(upper),
        chooser.choice(digits),
        chooser.choice(special),
    ]
    alphabet = lower + upper + digits + special
    characters.extend(chooser.choice(alphabet) for _ in range(length - len(characters)))
    chooser.shuffle(characters)
    return "".join(characters)


def hash_account_password(password: str) -> str:
    """Получить совместимый SHA-512 crypt-хеш, не передавая пароль в argv."""
    result = subprocess.run(
        [require_command("openssl"), "passwd", "-6", "-stdin"],
        input=password + "\n",
        text=True,
        capture_output=True,
        check=False,
    )
    password_hash = result.stdout.strip()
    if result.returncode != 0 or not password_hash.startswith("$6$"):
        fail("Не удалось безопасно сформировать хеш пароля учётной записи")
    return password_hash


# Пароли показываются один раз и только в терминале: в журнал deploy они не пишутся.
ACCOUNT_PASSWORDS_HELD = (
    "Пароли учётных записей не показаны: связь с терминалом оборвалась, а в журнал "
    "deploy они не пишутся. Следующий kalimera-deploy --resume покажет их один раз: "
    "пароль kalimera прежний, root получит новый."
)


def show_generated_account_passwords(passwords: dict[str, str]) -> bool:
    """Показать пароли один раз. False - не показаны: терминала deploy уже нет."""
    if SESSION.detached:
        return False
    # Только в терминал: если связь оборвётся посреди показа, оставшиеся строки
    # пропадут, а не уйдут в журнал deploy.
    with SESSION.terminal_only():
        ui_panel(
            "ПАРОЛИ УЧЁТНЫХ ЗАПИСЕЙ · ПОКАЗЫВАЮТСЯ ОДИН РАЗ",
            [
                "Сохраните значения сейчас в менеджере паролей.",
                "SSH использует ключи; эти пароли предназначены для sudo и аварийной консоли.",
                "",
                *[f"{label}: {value}" for label, value in passwords.items()],
                "",
                "В inventory сохраняются только необратимые хеши; повторный показ невозможен.",
            ],
            "yellow",
        )
    # Связь оборвалась во время показа: владелец мог их не увидеть.
    return not SESSION.detached


def require_public_endpoint(value: str, label: str) -> None:
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(value, None, socket.AF_INET)}
    except socket.gaierror as error:
        fail(f"Не удалось разрешить {label} в IPv4: {error}")
    if not addresses or not all(ipaddress.ip_address(address).is_global for address in addresses):
        fail(f"{label} должен разрешаться только в публичные IPv4-адреса")


def resolve_single_public_ipv4(value: str, label: str) -> str:
    """Получить единственный постоянный публичный IPv4 для правила межсерверного UFW."""
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(value, None, socket.AF_INET)}
    except socket.gaierror as error:
        fail(f"Не удалось разрешить {label} в IPv4: {error}")
    if len(addresses) != 1:
        fail(f"{label} должен разрешаться ровно в один постоянный публичный IPv4-адрес")
    address = addresses.pop()
    if not ipaddress.ip_address(address).is_global:
        fail(f"{label} должен быть публичным IPv4-адресом")
    return address


def probe_reality_dest(host: str, port: int = 443, attempts: int = 3) -> bool:
    """Проверить, что dest-сайт REALITY стабильно отвечает TLS 1.3 одним
    и тем же сертификатом - та же логика (три пробы), что применяется
    сервером при deploy и в reality-dest-switch."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    fingerprints: set[str] = set()
    for _ in range(attempts):
        try:
            with socket.create_connection((host, port), timeout=8) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                    if tls_sock.version() != "TLSv1.3":
                        return False
                    der = tls_sock.getpeercert(binary_form=True)
                    if not der:
                        return False
                    fingerprints.add(hashlib.sha256(der).hexdigest())
        except (OSError, ssl.SSLError):
            return False
    return len(fingerprints) == 1


def detect_local_public_ipv4(route_target: str) -> str:
    """Определить публичный IPv4 локального интерфейса по реальному маршруту.

    Для локальной установки Ansible должен продолжать использовать loopback,
    однако клиентам и EXIT нужен внешний адрес ENTRY. Источник маршрута до EXIT
    точнее имени интерфейса и работает с любым его названием. Если VPS находится
    за NAT и на интерфейсе нет публичного адреса, автоматическое значение не
    подставляется: установщик попросит указать опубликованный адрес явно.
    """
    targets: list[str] = []
    try:
        targets.extend(
            sorted(
                {
                    item[4][0]
                    for item in socket.getaddrinfo(
                        route_target, None, socket.AF_INET, socket.SOCK_DGRAM
                    )
                }
            )
        )
    except socket.gaierror:
        pass
    targets.append("1.1.1.1")

    for target in targets:
        connection = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            connection.connect((target, 443))
            candidate = str(connection.getsockname()[0])
        except OSError:
            continue
        finally:
            connection.close()
        try:
            if ipaddress.ip_address(candidate).is_global:
                return candidate
        except ValueError:
            continue
    return ""


def detect_local_ssh_port() -> int:
    sshd = shutil.which("sshd")
    if not sshd:
        return 22
    result = subprocess.run(
        [sshd, "-T"], text=True, capture_output=True, check=False
    )
    for line in result.stdout.splitlines():
        if line.startswith("port "):
            try:
                return int(line.split()[1])
            except (IndexError, ValueError):
                break
    return 22


def require_command(name: str) -> str:
    path = shutil.which(name)
    if not path:
        fail(f"Отсутствует обязательная команда управляющего окружения: {name}")
    return path


def run(argv: list[str], *, env: dict[str, str] | None = None, timeout: float | None = None) -> None:
    # Срок передаётся, только когда он задан: subprocess.TimeoutExpired обрабатывает
    # тот, кто его задал. Остальные вызовы идут без срока, как раньше.
    limit = {} if timeout is None else {"timeout": timeout}
    try:
        # В защищённой фазе deploy программа идёт в своём сеансе, её вывод
        # передаёт установщик (SESSION.run); до неё это обычный subprocess.run.
        SESSION.run(argv, check=True, env=env, **limit)
    except subprocess.CalledProcessError:
        fail(f"Команда завершилась с ошибкой; секретные данные не показаны: {argv[0]}")


def cleanup_deployment(repo: Path, hosts: Path, vault_password: Path) -> None:
    """Вернуть APT timers и UFW даже после ошибки или Ctrl+C."""
    ansible_playbook = shutil.which("ansible-playbook")
    if not ansible_playbook or not hosts.is_file() or not vault_password.is_file():
        return
    try:
        hosts_document = load_yaml(hosts)
        all_vars_path = hosts.parent / "group_vars" / "all" / "main.yml"
        all_vars = load_yaml(all_vars_path) if all_vars_path.is_file() else {}
        recover_saved_admin_access(
            hosts_document,
            hosts,
            str(all_vars.get("security_admin_user", "kalimera")),
            bool(all_vars.get("security_finalize_admin_access", False)),
        )
    except (KeyError, OSError, TypeError, ValueError, yaml.YAMLError):
        # Cleanup остаётся best-effort даже для частично записанного inventory.
        pass
    argv = [
        ansible_playbook,
        "-i",
        str(hosts),
        str(repo / "playbooks" / "cleanup.yml"),
        "--vault-password-file",
        str(vault_password),
        *deferred_arguments(),
    ]
    try:
        # Очистка идёт и из atexit, после main(): обрыв SSH её тоже не прерывает.
        with SESSION.shielded():
            if not run_quiet_step(argv, "завершение: таймеры обновлений Ubuntu и отметки deploy"):
                SESSION.run(argv, check=False)
    except OSError:
        # Аварийная очистка не должна скрывать исходную ошибку установки.
        return


def awg_private_key() -> str:
    raw = bytearray(os.urandom(32))
    raw[0] &= 248
    raw[31] &= 127
    raw[31] |= 64
    return base64.b64encode(bytes(raw)).decode("ascii")


def awg_public_key(private_value: str) -> str:
    private = X25519PrivateKey.from_private_bytes(base64.b64decode(private_value))
    public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return base64.b64encode(public).decode("ascii")


def awg_psk() -> str:
    return base64.b64encode(os.urandom(32)).decode("ascii")


def ssh_exchange_keypair() -> tuple[str, str]:
    """Создать отдельную Ed25519 identity только для обмена долями."""
    private = Ed25519PrivateKey.generate()
    private_value = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    ).decode("ascii")
    public_value = private.public_key().public_bytes(
        serialization.Encoding.OpenSSH,
        serialization.PublicFormat.OpenSSH,
    ).decode("ascii")
    return private_value, f"{public_value} kalimerawg-share-exchange"


def split_runtime_secret(
    secret_hex: str, *, threshold: int = 2, total: int = 5
) -> list[str]:
    """Разделить 256-битный KEK штатной Ubuntu-реализацией Shamir SSS."""
    if not re.fullmatch(r"[0-9a-f]{64}", secret_hex):
        fail("Ключ runtime-пакета должен быть 256-битным hex-значением")
    if not (2 <= threshold <= total <= 16):
        fail("Допустимо от 2 до 16 долей, threshold не может превышать total")
    command = require_command("ssss-split")
    result = subprocess.run(
        [
            command,
            "-t",
            str(threshold),
            "-n",
            str(total),
            "-s",
            "256",
            "-x",
            "-Q",
            "-w",
            "kalimerawgruntimev1",
        ],
        input=secret_hex + "\n",
        text=True,
        capture_output=True,
        check=False,
    )
    shares = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    if result.returncode != 0 or len(shares) != total:
        fail("Не удалось создать пороговые доли; секретные данные не показаны")
    if len(set(shares)) != total or any(
        not re.fullmatch(r"kalimerawgruntimev1-[1-9][0-9]*-[0-9a-f]+", share)
        for share in shares
    ):
        fail("ssss-split вернул неожиданный формат долей")
    return shares


# Поле ssss для 256-битного секрета: GF(2^256) по многочлену
# x^256 + x^10 + x^5 + x^2 + 1. При пороге 2 ssss-split строит f(x) = x^2 + c1*x + c0,
# доля номер i - это f(i). Двух долей хватает, чтобы досчитать любую другую: так к
# набору добавляются доли для новых серверов, а ключ, выданные доли и аварийная
# копия владельца остаются прежними.
SSSS_FIELD_BITS = 256
SSSS_FIELD_MODULUS = (1 << 256) | (1 << 10) | (1 << 5) | (1 << 2) | 1
RUNTIME_SHARE_RE = re.compile(r"(kalimerawgruntimev1)-([1-9][0-9]*)-([0-9a-f]+)")


def ssss_multiply(left: int, right: int) -> int:
    product = 0
    while right:
        if right & 1:
            product ^= left
        right >>= 1
        left <<= 1
        if left >> SSSS_FIELD_BITS:
            left ^= SSSS_FIELD_MODULUS
    return product


def ssss_inverse(value: int) -> int:
    # value^(2^256 - 2): обратный элемент в поле из 2^256 элементов.
    result, power = 1, (1 << SSSS_FIELD_BITS) - 2
    while power:
        if power & 1:
            result = ssss_multiply(result, value)
        value = ssss_multiply(value, value)
        power >>= 1
    return result


def ssss_share_at(first: tuple[int, int], second: tuple[int, int], index: int) -> int:
    """Значение доли номер index по двум долям того же набора (порог 2)."""
    (x1, y1), (x2, y2) = first, second
    # f(x) - x^2 - прямая: она проходит через обе известные точки.
    line1 = y1 ^ ssss_multiply(x1, x1)
    line2 = y2 ^ ssss_multiply(x2, x2)
    denominator = ssss_inverse(x1 ^ x2)
    line = ssss_multiply(line1, ssss_multiply(index ^ x2, denominator)) ^ ssss_multiply(
        line2, ssss_multiply(index ^ x1, denominator)
    )
    return line ^ ssss_multiply(index, index)


def runtime_shares_combine_to(first: str, second: str, key_sha256: str) -> bool:
    """Открывают ли две доли ключ с этой контрольной суммой (настоящий ssss-combine)."""
    command = require_command("ssss-combine")
    result = subprocess.run(
        [command, "-t", "2", "-x", "-Q"],
        input=f"{first}\n{second}\n",
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        return False
    for candidate in re.findall(
        r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", (result.stdout + "\n" + result.stderr).lower()
    ):
        if hashlib.sha256(bytes.fromhex(candidate)).hexdigest() == key_sha256:
            return True
    return False


def extend_runtime_shares(shares: list[str], total: int, key_sha256: object) -> list[str]:
    """Досчитать доли с номерами len(shares)+1..total на той же прямой.

    Прежние доли не меняются. Каждая новая доля проверяется настоящим
    ssss-combine: вместе с долей ENTRY она должна открыть тот же ключ.
    """
    if not (len(shares) < total <= 16):
        fail("Допустимо не больше 16 долей ключа хранилища")
    parsed = []
    for position, share in enumerate(shares, start=1):
        match = RUNTIME_SHARE_RE.fullmatch(str(share))
        if not match or int(match.group(2)) != position:
            fail("Доли ключа хранилища повреждены: новую долю досчитать нельзя")
        parsed.append((int(match.group(2)), int(match.group(3), 16), len(match.group(3))))
    first, second = parsed[0][:2], parsed[1][:2]
    # Все прежние доли должны лежать на одной прямой - иначе досчитанная доля
    # не подойдёт к части серверов.
    if any(ssss_share_at(first, second, index) != value for index, value, _width in parsed):
        fail("Доли ключа хранилища не согласованы между собой: новую долю досчитать нельзя")
    if not isinstance(key_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", key_sha256):
        fail("В хранилище нет контрольной суммы ключа: новую долю досчитать нельзя")
    width = parsed[0][2]
    extended = list(shares)
    for index in range(len(shares) + 1, total + 1):
        value = ssss_share_at(first, second, index)
        share = f"kalimerawgruntimev1-{index}-{value:0{width}x}"
        if not runtime_shares_combine_to(share, shares[0], key_sha256):
            fail("Досчитанная доля ключа хранилища не прошла проверку ssss-combine; inventory не изменён")
        extended.append(share)
    return extended


def runtime_secrets_advertise_address(host_values: dict, host: str) -> str:
    """Адрес, с которого сервер запрашивает доли ключа у остальных.

    По нему остальные серверы ограничивают выдачу доли (from= в authorized_keys),
    а sshd сверяет from= с адресом подключения, имён он не разрешает. Сервер,
    записанный в inventory по имени, раньше получал сюда имя и после перезагрузки
    не мог открыть хранилище секретов. Имя заменяется адресом; уже записанный
    адрес не трогается.
    """
    candidate = str(host_values.get("ansible_host", host))
    current = str(host_values.get("runtime_secrets_advertise_ipv4", ""))
    for value in (candidate, current):
        try:
            return str(ipaddress.IPv4Address(value))
        except ValueError:
            continue
    try:
        return resolve_single_public_ipv4(candidate, f"Адрес сервера {host}")
    except SystemExit:
        # Имя сейчас не разрешается: значение остаётся прежним, deploy сообщит
        # о недоступном сервере сам.
        return current or candidate


def ensure_runtime_secret_material(production: Path, vault_password: Path) -> bool:
    """Добавить 2-of-5 материал существующему inventory без вывода секретов."""
    vault_path = production / "group_vars" / "all" / "vault.yml"
    all_path = production / "group_vars" / "all" / "main.yml"
    entry_path = production / "group_vars" / "entry.yml"
    exit_path = production / "group_vars" / "exit.yml"
    front_path = production / "group_vars" / "front.yml"
    hosts_path = production / "hosts.yml"
    if not all(
        path.is_file()
        for path in (vault_path, all_path, entry_path, exit_path, hosts_path)
    ):
        fail("Production inventory неполон для включения runtime-защиты")

    vault_secret = vault_password.read_bytes().rstrip(b"\r\n")
    vault_lib = VaultLib([("default", VaultSecret(vault_secret))])
    try:
        document = yaml.safe_load(vault_lib.decrypt(vault_path.read_bytes()))
    except Exception as error:
        fail(f"Не удалось расшифровать production Vault: {type(error).__name__}")
    if not isinstance(document, dict):
        fail("Production Vault должен содержать словарь переменных")

    hosts_document = load_yaml(hosts_path)
    children = hosts_document.get("all", {}).get("children", {})
    entry_hosts = children.get("entry", {}).get("hosts", {})
    exit_hosts = children.get("exit", {}).get("hosts", {})
    front_hosts = children.get("front", {}).get("hosts", {})
    if not isinstance(entry_hosts, dict) or len(entry_hosts) != 1:
        fail("Пороговое хранилище требует ровно один ENTRY сервер")
    if not isinstance(exit_hosts, dict) or not exit_hosts:
        fail("Пороговое хранилище требует хотя бы один EXIT сервер")
    if not isinstance(front_hosts, dict):
        front_hosts = {}
    active_hosts = list(entry_hosts) + list(exit_hosts) + list(front_hosts)

    changed = False
    shares = document.get("vault_runtime_secret_shares")
    if not isinstance(shares, list) or len(shares) < 3:
        total_shares = max(5, len(active_hosts) + 2)
        if total_shares > 16:
            fail("Слишком много держателей для поддерживаемого набора Shamir-долей")
        data_key = secrets.token_hex(32)
        shares = split_runtime_secret(
            data_key, threshold=2, total=total_shares
        )
        document["vault_runtime_secret_key_sha256"] = hashlib.sha256(
            bytes.fromhex(data_key)
        ).hexdigest()
        document["vault_runtime_secret_shares"] = shares
        changed = True
    # Аварийная копия владельца серверам не выдаётся. Это последняя доля набора
    # на момент его создания (пятая из пяти); номер записан в хранилище, когда к
    # набору досчитывались доли.
    owner_index = document.get("vault_runtime_secret_owner_share_index")
    if not isinstance(owner_index, int) or not 1 <= owner_index <= len(shares):
        owner_index = len(shares)
    # Пятому серверу (третий EXIT рядом с FRONT) доли не хватает: она досчитывается
    # на той же прямой, выданные доли и копия владельца остаются прежними.
    if len(active_hosts) > len(shares) - 1:
        shares = extend_runtime_shares(
            shares, len(active_hosts) + 1, document.get("vault_runtime_secret_key_sha256")
        )
        document["vault_runtime_secret_shares"] = shares
        document["vault_runtime_secret_owner_share_index"] = owner_index
        changed = True

    exchange_private = document.get("vault_runtime_exchange_private_keys")
    exchange_public = document.get("vault_runtime_exchange_public_keys")
    if not isinstance(exchange_private, dict) or not isinstance(exchange_public, dict):
        exchange_private = {}
        exchange_public = {}
    for host in active_hosts:
        if not exchange_private.get(host) or not exchange_public.get(host):
            private_value, public_value = ssh_exchange_keypair()
            exchange_private[host] = private_value
            exchange_public[host] = public_value
            changed = True
    stale_hosts = (set(exchange_private) | set(exchange_public)) - set(active_hosts)
    for stale_host in stale_hosts:
        exchange_private.pop(stale_host, None)
        exchange_public.pop(stale_host, None)
        changed = True
    document["vault_runtime_exchange_private_keys"] = exchange_private
    document["vault_runtime_exchange_public_keys"] = exchange_public

    all_vars = load_yaml(all_path)
    expected_all = {
        "runtime_secrets_enabled": True,
        "runtime_secrets_threshold": 2,
        "runtime_secrets_total_shares": len(shares),
        "runtime_secrets_runtime_root": "/run/kalimera-secrets",
        "runtime_secrets_state_root": "/var/lib/kalimera-secrets",
        "runtime_secrets_config_root": "/etc/kalimera-secrets",
        "runtime_secrets_peer_timeout_seconds": 7,
        "runtime_secrets_unlock_timeout_seconds": 180,
        "runtime_secrets_service_name": "kalimera-secrets-unlock.service",
        "runtime_secrets_ctl_path": "/usr/local/sbin/kalimera-secretctl",
    }
    if not all_vars.get("runtime_secrets_cluster_id"):
        expected_all["runtime_secrets_cluster_id"] = secrets.token_hex(16)
    for key, value in expected_all.items():
        if all_vars.get(key) != value:
            all_vars[key] = value
            changed = True

    local_controller = any(
        isinstance(values, dict)
        and values.get("ansible_connection") == "local"
        for values in entry_hosts.values()
    )

    # Доля сервера не меняется при добавлении нового: сервер, подключённый позже
    # (резервный EXIT), получает первую свободную, а не сдвигает остальные.
    def host_values_of(host: str) -> dict:
        host_group = (
            entry_hosts
            if host in entry_hosts
            else exit_hosts
            if host in exit_hosts
            else front_hosts
        )
        values = host_group[host]
        if not isinstance(values, dict):
            values = {}
            host_group[host] = values
        return values

    assigned_indices: dict[str, int] = {}
    for host in active_hosts:
        current_index = host_values_of(host).get("runtime_secrets_share_index")
        if (
            isinstance(current_index, int)
            and 1 <= current_index <= len(shares)
            and current_index != owner_index
            and current_index not in assigned_indices.values()
        ):
            assigned_indices[host] = current_index
    free_indices = [
        index
        for index in range(1, len(shares) + 1)
        if index != owner_index and index not in assigned_indices.values()
    ]
    for host in active_hosts:
        if host not in assigned_indices:
            assigned_indices[host] = free_indices.pop(0)

    for host in active_hosts:
        share_index = assigned_indices[host]
        host_values = host_values_of(host)
        if host_values.get("runtime_secrets_share_index") != share_index:
            host_values["runtime_secrets_share_index"] = share_index
            changed = True
        if host in exit_hosts or host in front_hosts:
            advertise_ipv4 = runtime_secrets_advertise_address(host_values, host)
            if host_values.get("runtime_secrets_advertise_ipv4") != advertise_ipv4:
                host_values["runtime_secrets_advertise_ipv4"] = advertise_ipv4
                changed = True

    existing_entry_vars = load_yaml(entry_path)
    existing_exit_vars = load_yaml(exit_path)
    all_runtime_peers = (
        "{{ ((groups['entry'] | default([])) + "
        "(groups['exit'] | default([])) + (groups['front'] | default([]))) "
        "| reject('equalto', inventory_hostname) | list }}"
    )
    group_runtime_values: list[tuple[Path, int, str]] = [
        (entry_path, 1, all_runtime_peers),
        (
            exit_path,
            2,
            all_runtime_peers,
        ),
    ]
    if front_hosts:
        group_runtime_values.append((front_path, 3, all_runtime_peers))
    # Файлы групп, hosts.yml, общие переменные и Vault встают на место вместе:
    # доли ключа хранилища в Vault и их номера в inventory не расходятся.
    writes = InventoryWrites()
    for path, index, peers in group_runtime_values:
        values = load_yaml(path)
        if values.get("runtime_secrets_share_index") != index:
            values["runtime_secrets_share_index"] = index
            changed = True
        if values.get("runtime_secrets_peer_inventory_hosts") != peers:
            values["runtime_secrets_peer_inventory_hosts"] = peers
            changed = True
        advertise = None
        if index == 1:
            advertise = existing_exit_vars.get("security_interserver_peer_ipv4")
        elif index == 2:
            advertise = existing_entry_vars.get("security_interserver_peer_ipv4")
        if not advertise:
            advertise = (
                "{{ entry_public_endpoint | default(ansible_host) }}"
                if index == 1
                else "{{ ansible_host }}"
            )
        if values.get("runtime_secrets_advertise_ipv4") != advertise:
            values["runtime_secrets_advertise_ipv4"] = advertise
            changed = True
        if index == 1 and local_controller:
            controller_values = {
                "runtime_secrets_controller_vault_password_path": str(vault_password),
                "runtime_secrets_controller_ssh_private_key_path": str(
                    Path.home() / ".ssh" / "awg-iac-production"
                ),
                "runtime_secrets_controller_client_state_path": str(
                    Path.home()
                    / ".local"
                    / "share"
                    / "awg-iac"
                    / "production"
                    / "clients"
                ),
            }
            for key, value in controller_values.items():
                if values.get(key) != value:
                    values[key] = value
                    changed = True
        writes.yaml_write(path, values)

    if changed:
        writes.yaml_write(hosts_path, hosts_document)
        writes.yaml_write(all_path, all_vars)
        plaintext = yaml.safe_dump(document, sort_keys=False).encode("utf-8")
        writes.data(vault_path, vault_lib.encrypt(plaintext))
    writes.apply()
    if changed:
        print(
            "Production inventory обновлён: пороговое хранение runtime-секретов 2-of-"
            f"{len(document['vault_runtime_secret_shares'])}."
        )
    return changed


def ensure_admin_account_material(
    production: Path,
    vault_password: Path,
    repo: Path,
    *,
    pending_passwords: dict[str, str] | None = None,
    regenerate_undelivered: bool = False,
) -> bool:
    """Подготовить рабочие учётные записи без рассинхронизации sudo на resume."""
    vault_path = production / "group_vars" / "all" / "vault.yml"
    all_path = production / "group_vars" / "all" / "main.yml"
    hosts_path = production / "hosts.yml"
    if not all(path.is_file() for path in (vault_path, all_path, hosts_path)):
        fail("Production inventory неполон для создания рабочего администратора")

    vault_secret = vault_password.read_bytes().rstrip(b"\r\n")
    vault_lib = VaultLib([("default", VaultSecret(vault_secret))])
    try:
        vault_document = yaml.safe_load(vault_lib.decrypt(vault_path.read_bytes()))
    except Exception as error:
        fail(f"Не удалось расшифровать production Vault: {type(error).__name__}")
    if not isinstance(vault_document, dict):
        fail("Production Vault должен содержать словарь переменных")

    all_vars = load_yaml(all_path)
    hosts_document = load_yaml(hosts_path)
    children = hosts_document.get("all", {}).get("children", {})
    front_hosts = children.get("front", {}).get("hosts", {})
    has_front = isinstance(front_hosts, dict) and bool(front_hosts)
    passwords_delivered = all_vars.get("security_account_passwords_delivered")
    redeliver_undelivered = bool(
        regenerate_undelivered and passwords_delivered is False
    )
    required: list[tuple[str, str | None, str]] = [
        (
            "vault_entry_kalimera_password_hash",
            "vault_entry_kalimera_password",
            "ENTRY · kalimera",
        ),
        ("vault_entry_root_password_hash", None, "ENTRY · root"),
        (
            "vault_exit_kalimera_password_hash",
            "vault_exit_kalimera_password",
            "EXIT · kalimera",
        ),
        ("vault_exit_root_password_hash", None, "EXIT · root"),
    ]
    if has_front:
        required.extend(
            [
                (
                    "vault_front_kalimera_password_hash",
                    "vault_front_kalimera_password",
                    "FRONT · kalimera",
                ),
                ("vault_front_root_password_hash", None, "FRONT · root"),
            ]
        )
    passwords_for_delivery: dict[str, str] = {}
    vault_changed = False
    admin_material_changed = False
    for hash_key, automation_password_key, label in required:
        missing_hash = not str(vault_document.get(hash_key, "")).startswith("$6$")
        automation_password = (
            str(vault_document.get(automation_password_key, ""))
            if automation_password_key
            else ""
        )
        if automation_password_key and automation_password:
            if missing_hash:
                vault_document[hash_key] = hash_account_password(
                    automation_password
                )
                vault_changed = True
            if redeliver_undelivered:
                passwords_for_delivery[label] = automation_password
            continue

        needs_password = bool(
            missing_hash
            or (automation_password_key and not automation_password)
            or (redeliver_undelivered and automation_password_key is None)
        )
        if needs_password:
            password = generate_account_password()
            passwords_for_delivery[label] = password
            vault_document[hash_key] = hash_account_password(password)
            vault_changed = True
            if automation_password_key:
                vault_document[automation_password_key] = password
                admin_material_changed = True

    changed = vault_changed
    transition_required = admin_material_changed or not bool(
        all_vars.get("security_manage_admin_account", False)
    )
    admin_keys = all_vars.get("security_admin_authorized_keys", [])
    if not isinstance(admin_keys, list) or not any(
        isinstance(key, str) and key.strip() for key in admin_keys
    ):
        all_vars["security_admin_authorized_keys"] = [prompt_admin_public_key()]
        transition_required = True
        changed = True
    expected_all = {
        "security_manage_admin_account": True,
        "security_admin_user": "kalimera",
        "security_controller_repo_path": str(repo),
        "security_require_admin_authorized_key": True,
    }
    if passwords_for_delivery and passwords_delivered is not False:
        expected_all["security_account_passwords_delivered"] = False
    if transition_required:
        expected_all["security_finalize_admin_access"] = False
    for key, value in expected_all.items():
        if all_vars.get(key) != value:
            all_vars[key] = value
            changed = True

    host_mappings: list[tuple[object, str, str]] = [
        (
            children.get("entry", {}).get("hosts", {}),
            "{{ vault_entry_kalimera_password_hash }}",
            "{{ vault_entry_root_password_hash }}",
        ),
        (
            children.get("exit", {}).get("hosts", {}),
            "{{ vault_exit_kalimera_password_hash }}",
            "{{ vault_exit_root_password_hash }}",
        ),
    ]
    if has_front:
        host_mappings.append(
            (
                front_hosts,
                "{{ vault_front_kalimera_password_hash }}",
                "{{ vault_front_root_password_hash }}",
            )
        )
    exit_group_hosts = children.get("exit", {}).get("hosts", {})
    for hosts, admin_hash, root_hash in host_mappings:
        # Роль exit допускает резервный и третий EXIT. Учётные записи у них те же,
        # что у основного: рабочий вход везде только по ключу.
        allowed_count = (1, 2, 3) if hosts is exit_group_hosts else (1,)
        if not isinstance(hosts, dict) or len(hosts) not in allowed_count:
            fail("Для миграции учётных записей требуется по одному хосту каждой активной роли")
        for values in hosts.values():
            if not isinstance(values, dict):
                fail("Некорректные host variables production inventory")
            for key, value in (
                ("security_admin_password_hash", admin_hash),
                ("security_root_password_hash", root_hash),
            ):
                if values.get(key) != value:
                    values[key] = value
                    changed = True

    if changed:
        # Три файла встают на место вместе: признак «пароли не выданы» и сами
        # хэши паролей в Vault не расходятся.
        writes = InventoryWrites()
        writes.yaml_write(all_path, all_vars)
        writes.yaml_write(hosts_path, hosts_document)
        plaintext = yaml.safe_dump(vault_document, sort_keys=False).encode("utf-8")
        writes.data(vault_path, vault_lib.encrypt(plaintext))
        writes.apply()
    if passwords_for_delivery:
        if pending_passwords is None:
            show_generated_account_passwords(passwords_for_delivery)
        else:
            pending_passwords.update(passwords_for_delivery)
        passwords_for_delivery.clear()
    return changed


@installer_bookkeeping
def mark_account_passwords_delivered(production: Path) -> None:
    """Запомнить только факт одноразового показа, не сохраняя сами пароли."""
    all_path = production / "group_vars" / "all" / "main.yml"
    values = load_yaml(all_path)
    if values.get("security_account_passwords_delivered") is not True:
        values["security_account_passwords_delivered"] = True
        yaml_write(all_path, values)


def remove_bootstrap_become_passwords(
    production: Path, vault_password: Path
) -> bool:
    """Удалить только пароли первоначальных SSH-пользователей.

    Пароли ``kalimera`` остаются исключительно внутри Ansible Vault: они нужны
    для ``sudo`` при повторном deploy, но не выводятся после первого показа.
    """
    vault_path = production / "group_vars" / "all" / "vault.yml"
    if not vault_path.is_file() or not vault_password.is_file():
        fail("Production Vault недоступен для удаления bootstrap-паролей")
    vault_secret = vault_password.read_bytes().rstrip(b"\r\n")
    vault_lib = VaultLib([("default", VaultSecret(vault_secret))])
    try:
        document = yaml.safe_load(vault_lib.decrypt(vault_path.read_bytes()))
    except Exception as error:
        fail(f"Не удалось расшифровать production Vault: {type(error).__name__}")
    if not isinstance(document, dict):
        fail("Production Vault должен содержать словарь переменных")
    changed = False
    for key in (
        "vault_entry_become_password",
        "vault_exit_become_password",
        "vault_front_become_password",
        # Резервный EXIT после перехода работает под kalimera с паролем основного
        # EXIT: пароль его первоначального пользователя больше не нужен.
        "vault_exit_standby_become_password",
        "vault_exit_third_become_password",
    ):
        if key in document:
            del document[key]
            changed = True
    if not changed:
        return False
    plaintext = yaml.safe_dump(document, sort_keys=False).encode("utf-8")
    temporary = vault_path.with_name(f".{vault_path.name}.{secrets.token_hex(8)}.tmp")
    try:
        secure_write(temporary, vault_lib.encrypt(plaintext))
        os.replace(temporary, vault_path)
        vault_path.chmod(0o600)
    finally:
        temporary.unlink(missing_ok=True)
    return True


AWG_CLIENT_PROFILES = {
    "performance": {
        "jc": (4, 4), "jmin": (64, 64), "jmax": (80, 96),
    },
    "balanced": {
        "jc": (5, 7), "jmin": (64, 96), "jmax": (128, 384),
    },
    "masking": {
        "jc": (8, 10), "jmin": (96, 192), "jmax": (384, 1024),
    },
    "mobile": {
        "jc": (5, 5), "jmin": (10, 10), "jmax": (50, 50),
    },
    "old": {
        "jc": (4, 6), "jmin": (64, 64), "jmax": (80, 96),
    },
}

# Mobile/AWG3+ поднимается kernel-модулем через awg-quick, как и остальные
# клиентские интерфейсы; имя интерфейса задано ролью entry (awg-mobile).
MOBILE_SERVICE_NAME = "awg-quick@awg-mobile.service"

# Рандомизация размера выключена: с ней mobile терял 5% пакетов, без неё 0%
# (подробно - roles/awg3_mobile/defaults/main.yml).
#
# Верхние границы RekeyAfterTime и PersistentKeepalive равны значениям обычного
# WireGuard (120 и 25): их сумма - наибольший возраст рукопожатия на
# простаивающем соединении, и он должен оставаться меньше срока жизни ключа
# обычного WireGuard (180). Подробно - в roles/awg3_mobile/defaults/main.yml.
AWG3_MOBILE_FEATURE_DEFAULTS = {
    "content_padding_addition": "0",
    "rekey_after_time": "100-120",
    "rekey_timeout": "5-8",
    "reject_after_time": "180-240",
    "keepalive_timeout": "10-15",
    "max_handshake_attempts": "18-24",
    "persistent_keepalive": "20-25",
    "random_trailers": False,
    "disable_cookies": False,
}

# Значения этих же полей, которые получали установки до исправления. Обычный
# --resume заменяет в inventory только их: значение, заданное владельцем
# вручную, остаётся.
AWG3_MOBILE_FORMER_TIMERS = {
    "awg3_mobile_rekey_after_time": ("120-180", "rekey_after_time"),
    "awg3_mobile_persistent_keepalive": ("22-30", "persistent_keepalive"),
}

AWG_QUIC_INITIAL_SIZE = 1200
AWG_CPS_RANDOM_TAG_MAX = 1000
AWG_MINIMUM_OUTER_PMTU = 1280

# Границы размера коротких CPS-подписей I2-I5 общего профиля: пара диапазонов
# на ключ, из которых на каждый вызов разыгрываются нижняя и верхняя граница.
# Сами границы тоже случайны намеренно - репозиторий публичный, и постоянные
# литералы делали бы структуру профиля одинаковой во всех установках.
# Единственный источник правды: тесты читают эту же таблицу. Закреплённый в
# тесте отдельной копией предел уже успел устареть молча и отбраковывал 7%
# честных профилей, роняя CI на пустом месте.
AWG_SHORT_SIGNATURE_BOUNDS: dict[str, tuple[tuple[int, int], tuple[int, int]]] = {
    "i2": ((80, 110), (170, 220)),
    "i3": ((50, 75), (140, 180)),
    "i4": ((35, 55), (110, 145)),
    "i5": ((22, 40), (80, 110)),
}


def random_between(bounds: tuple[int, int]) -> int:
    lower, upper = bounds
    return lower + secrets.randbelow(upper - lower + 1)


def awg_random_bytes_tags(size: int) -> str:
    """Описать случайные байты тегами CPS, каждый не длиннее 1000 байт."""
    if size < 1:
        fail("Размер случайного поля CPS должен быть положительным")
    tags = []
    remaining = size
    while remaining:
        chunk = min(remaining, AWG_CPS_RANDOM_TAG_MAX)
        tags.append(f"<r {chunk}>")
        remaining -= chunk
    return "".join(tags)


def normalize_awg_cps_signature(signature: str) -> str:
    """Разбить устаревшие теги <r N> с N > 1000 без изменения длины пакета."""

    def replace(match: re.Match[str]) -> str:
        size = int(match.group(1))
        if size <= AWG_CPS_RANDOM_TAG_MAX:
            return match.group(0)
        return awg_random_bytes_tags(size)

    return re.sub(r"<r ([0-9]+)>", replace, signature)


def awg_cps_signature_size(signature: str) -> int:
    """Проверить CPS-синтаксис и вернуть точный размер сформированного пакета."""
    if not signature:
        return 0
    tags = re.findall(r"<(r [0-9]+|b 0x[0-9A-Fa-f]+)>", signature)
    if "".join(f"<{tag}>" for tag in tags) != signature:
        fail("AWG-профиль содержит неподдерживаемый CPS-тег")
    size = 0
    for tag in tags:
        kind, value = tag.split(maxsplit=1)
        if kind == "r":
            random_size = int(value)
            if not 1 <= random_size <= AWG_CPS_RANDOM_TAG_MAX:
                fail("Размер случайного CPS-тега AWG должен быть от 1 до 1000")
            size += random_size
        else:
            hexadecimal = value[2:]
            if len(hexadecimal) == 0 or len(hexadecimal) % 2:
                fail("Hex-значение CPS-тега AWG должно содержать целые байты")
            size += len(hexadecimal) // 2
    return size


def validate_awg_obfuscation(
    profile: dict[str, object], outer_pmtu: int = AWG_MINIMUM_OUTER_PMTU
) -> None:
    """Отклонить профиль, который нарушает инварианты AWG или безопасный PMTU."""
    required = {
        "jc", "jmin", "jmax", "s1", "s2", "s3", "s4",
        "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5",
    }
    if set(profile) != required:
        fail("AWG-профиль содержит неполный или неизвестный набор параметров")

    jc, jmin, jmax = (int(profile[name]) for name in ("jc", "jmin", "jmax"))
    if not (1 <= jc <= 128 and 0 <= jmin <= jmax and jmax + 28 <= outer_pmtu):
        fail("Jc/Jmin/Jmax AWG не согласованы с безопасным PMTU")

    s1, s2, s3, s4 = (int(profile[name]) for name in ("s1", "s2", "s3", "s4"))
    if any(value < 0 or value > 65535 for value in (s1, s2, s3, s4)):
        fail("S1-S4 AWG выходят за допустимый диапазон")
    if s1 + 56 == s2 or (s3 > 0 and s2 + 28 == s3):
        fail("S-параметры AWG создают коллизию размеров служебных сообщений")

    header_intervals: list[tuple[int, int]] = []
    for name in ("h1", "h2", "h3", "h4"):
        raw = str(profile[name])
        match = re.fullmatch(r"([0-9]+)(?:-([0-9]+))?", raw)
        if match is None:
            fail(f"{name.upper()} AWG имеет неверный формат")
        start = int(match.group(1))
        end = int(match.group(2) or start)
        if not 1 <= start <= end <= 2_147_483_647:
            fail(f"{name.upper()} AWG выходит за допустимый диапазон")
        if any(start <= previous_end and previous_start <= end
               for previous_start, previous_end in header_intervals):
            fail("H1-H4 AWG пересекаются")
        header_intervals.append((start, end))

    for name in ("i1", "i2", "i3", "i4", "i5"):
        packet_size = awg_cps_signature_size(str(profile[name]))
        if packet_size and packet_size + 28 > outer_pmtu:
            fail(f"{name.upper()} AWG превышает минимальный внешний PMTU")


def awg_quic_initial_signature(target_size: int = AWG_QUIC_INITIAL_SIZE) -> str:
    """Создать индивидуальный QUIC Initial-подобный I1 заданного размера.

    Размер по умолчанию (1200 байт) используется общим профилем
    (`awg_server_obfuscation`, KeeneticOS/mobile/transit до переопределения).
    Явный `target_size` позволяет профилям с большим запасом MTU (например,
    межсерверному AWG3+) использовать более крупный I1 без изменения этого
    общего значения для остальных профилей.

    Доступные upstream-теги AWG не умеют вычислять QUIC AEAD, поэтому пакет не
    выдаётся за полноценное QUIC-соединение. При этом его открытая структура
    соответствует длинному заголовку QUIC v1: версия, случайные DCID/SCID,
    token length, корректная QUIC varint-длина и packet number выбранной длины.
    Случайные поля и заполнение создаются заново при каждой отправке.
    """
    packet_number_size = random_between((1, 4))
    first_byte = 0xC0 | (packet_number_size - 1)
    dcid_size = random_between((8, 20))
    scid_size = random_between((8, 20))
    fixed_size = 10 + dcid_size + scid_size
    protected_size = target_size - fixed_size
    if not 64 <= protected_size < 16384:
        fail("Не удалось сформировать безопасный размер QUIC-подобной AWG-сигнатуры")
    encoded_length = 0x4000 | protected_size
    return (
        f"<b 0x{first_byte:02x}00000001{dcid_size:02x}>"
        f"{awg_random_bytes_tags(dcid_size)}"
        f"<b 0x{scid_size:02x}>"
        f"{awg_random_bytes_tags(scid_size)}"
        f"<b 0x00{encoded_length:04x}>"
        f"{awg_random_bytes_tags(protected_size)}"
    )


def awg_quic_short_signature(size_bounds: tuple[int, int]) -> str:
    """Создать дополнительный пакет с формой короткого заголовка QUIC."""
    packet_size = random_between(size_bounds)
    first_byte = 0x40 | secrets.randbelow(0x20)
    return f"<b 0x{first_byte:02x}><r {packet_size - 1}>"


# Имена для I1 в форме ответа DNS: только крупные российские сервисы. Таких
# имён нет в списках, по которым фильтр сверяет запросы.
AWG_DNS_SIGNATURE_NAMES = (
    "yandex.ru", "ya.ru", "mail.ru", "vk.com", "vk.ru", "ok.ru", "dzen.ru",
    "rambler.ru", "ozon.ru", "wildberries.ru", "avito.ru", "kinopoisk.ru",
    "rutube.ru", "gosuslugi.ru", "mos.ru", "sberbank.ru", "tbank.ru",
    "alfabank.ru", "vtb.ru", "2gis.ru", "hh.ru", "rbc.ru", "ria.ru", "tass.ru",
    "kp.ru", "gazeta.ru", "mts.ru", "megafon.ru", "beeline.ru", "rt.ru",
    "pochta.ru", "rzd.ru", "aeroflot.ru", "cdek.ru", "dns-shop.ru", "mvideo.ru",
    "citilink.ru", "lamoda.ru", "sportmaster.ru", "ivi.ru", "litres.ru",
    "drom.ru", "auto.ru", "cian.ru", "tutu.ru", "pikabu.ru", "sports.ru",
    "kaspersky.ru", "consultant.ru", "championat.com",
)
AWG_DNS_SIGNATURE_PREFIXES = ("www", "m", "api", "static", "cdn", "id", "img")
# Первые октеты адресов в ответе: обычные маршрутизируемые сети европейского
# реестра, без служебных и частных диапазонов.
AWG_DNS_SIGNATURE_FIRST_OCTETS = (
    5, 31, 37, 46, 62, 77, 78, 79, 80, 81, 82, 83, 84, 85, 87, 88, 89, 90, 91,
    92, 93, 94, 95, 109, 176, 178, 185, 188, 193, 194, 195, 212, 213, 217,
)
AWG_DNS_SIGNATURE_MAX_SIZE = 96


def awg_dns_response_signature() -> str:
    """Создать I1 в форме ответа DNS с адресами российского сервиса.

    Так выглядит I1 официального приложения AmneziaVPN: два случайных байта
    номера запроса и ответ с одной записью A, всего 44 байта. Там он один на все
    установки. Здесь имя, число записей, срок жизни и сеть адресов выбираются
    при создании профиля, а номер запроса и последний октет каждого адреса
    меняются при каждой отправке.

    Пакет нужен межсерверному каналу вместо QUIC-подобного I1. Тот подходит под
    правило, которым в 2022 году блокировали весь QUIC за границу: UDP, первый
    пакет не короче 1001 байта, версия QUIC 1. Ответ DNS короче ста байт, а байты
    на месте версии QUIC в нём никогда не равны 00000001 (второй из них - 0x81).
    """
    name = AWG_DNS_SIGNATURE_NAMES[secrets.randbelow(len(AWG_DNS_SIGNATURE_NAMES))]
    if secrets.randbelow(2):
        prefix = AWG_DNS_SIGNATURE_PREFIXES[secrets.randbelow(len(AWG_DNS_SIGNATURE_PREFIXES))]
        name = f"{prefix}.{name}"
    answers = random_between((1, 3))
    question = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in name.split(".")
    ) + b"\x00\x00\x01\x00\x01"
    # Флаги 0x8180: ответ рекурсивного резолвера без ошибки; один вопрос.
    header = b"\x81\x80\x00\x01" + answers.to_bytes(2, "big") + b"\x00\x00\x00\x00"
    ttl = random_between((20, 600)).to_bytes(4, "big")
    network = bytes([
        AWG_DNS_SIGNATURE_FIRST_OCTETS[secrets.randbelow(len(AWG_DNS_SIGNATURE_FIRST_OCTETS))],
        secrets.randbelow(256),
        secrets.randbelow(256),
    ])
    # Запись A: указатель на имя из вопроса, тип, класс, срок жизни, длина 4.
    record = b"\xc0\x0c\x00\x01\x00\x01" + ttl + b"\x00\x04" + network
    parts = ["<r 2>"]
    fixed = header + question
    for _ in range(answers):
        parts.append(f"<b 0x{(fixed + record).hex()}><r 1>")
        fixed = b""
    signature = "".join(parts)
    if awg_cps_signature_size(signature) > AWG_DNS_SIGNATURE_MAX_SIZE:
        fail("Не удалось сформировать I1 в форме ответа DNS допустимого размера")
    return signature


def awg_signature_kind(signature: object) -> str:
    """Вид I1 профиля: dns, quic или other (включая пустой)."""
    text = str(signature or "")
    if re.match(r"<r 2><b 0x8[15]800001", text):
        return "dns"
    if re.match(r"<b 0xc[0-3]00000001", text):
        return "quic"
    return "other"


def awg_message_padding() -> tuple[int, int, int]:
    """Создать S1-S3 без совпадения размеров служебных сообщений AWG."""
    s1 = random_between((16, 64))
    s2 = random_between((16, 64))
    while s1 + 56 == s2:
        s2 = random_between((16, 64))
    s3 = random_between((16, 64))
    while s2 + 28 == s3:
        s3 = random_between((16, 64))
    return s1, s2, s3


def awg_random_header_ranges() -> list[str]:
    """Создать 4 непересекающихся диапазона H1-H4 со случайной шириной сетки.

    Раньше сетка была всегда одна и та же: ровно 4 диапазона по ровно
    500 000 000 каждый, с одних и тех же стартовых смещений при абсолютно
    любом вызове - сама эта структура (не только числа внутри неё)
    одинакова для любой установки этого (публичного) репозитория. Здесь
    ширина каждого слота выбирается заново при каждом вызове. Непересечение
    гарантируется тем, что курсор продвигается на всю зарезервированную
    ширину слота, а не только на использованную его часть - поэтому не
    может нарушиться независимо от того, какая ширина выпала. Худший случай
    (стартовый отступ 100 000 000 + 4 слота по 400 000 000) даёт максимум
    около 1.7 млрд - с явным запасом внутри допустимых для H1-H4
    [1, 2 147 483 647].
    """
    cursor = 1 + secrets.randbelow(100_000_000)
    ranges = []
    for _ in range(4):
        width = random_between((150_000_000, 400_000_000))
        offset = secrets.randbelow(int(width * 0.4) + 1)
        span = random_between((max(1, int(width * 0.1)), int(width * 0.4)))
        start = cursor + offset
        end = start + span
        ranges.append(f"{start}-{end}")
        cursor += width
    secrets.SystemRandom().shuffle(ranges)
    return ranges


def awg_short_signature_size_bounds(key: str) -> tuple[int, int]:
    """Разыграть границы размера короткой CPS-подписи I2-I5."""
    low, high = AWG_SHORT_SIGNATURE_BOUNDS[key]
    return random_between(low), random_between(high)


def awg_server_obfuscation() -> dict[str, object]:
    """Создать постоянный профиль AWG2 для KeeneticOS 5.1.x."""
    header_ranges = awg_random_header_ranges()
    s1, s2, s3 = awg_message_padding()
    result = {
        "jc": random_between((4, 8)),
        "jmin": random_between((48, 80)),
        "jmax": random_between((150, 230)),
        "s1": s1,
        "s2": s2,
        "s3": s3,
        # HeaderProtectionKey в AWG 3+ требует S1-S4 не меньше 12.
        # Единый нижний предел позволяет безопасно использовать профиль и
        # для клиентского AWG2, и как основу межсерверного AWG3.
        "s4": random_between((12, 32)),
        "h1": header_ranges[0],
        "h2": header_ranges[1],
        "h3": header_ranges[2],
        "h4": header_ranges[3],
        # Ответ DNS, а не QUIC-подобный пакет: см. awg_dns_response_signature.
        "i1": awg_dns_response_signature(),
        "i2": awg_quic_short_signature(awg_short_signature_size_bounds("i2")),
        "i3": awg_quic_short_signature(awg_short_signature_size_bounds("i3")),
        "i4": awg_quic_short_signature(awg_short_signature_size_bounds("i4")),
        "i5": awg_quic_short_signature(awg_short_signature_size_bounds("i5")),
    }
    validate_awg_obfuscation(result)
    return result


def awg_legacy_server_obfuscation() -> dict[str, object]:
    """Создать базовый ASC-профиль с одиночными H для KeeneticOS до 5.1."""
    headers = secrets.SystemRandom().sample(range(5, 2_147_483_648), 4)
    s1, s2, _ = awg_message_padding()
    result = {
        "jc": random_between((3, 6)),
        "jmin": random_between((48, 80)),
        "jmax": random_between((90, 130)),
        "s1": s1,
        "s2": s2,
        "s3": 0,
        "s4": 0,
        "h1": headers[0],
        "h2": headers[1],
        "h3": headers[2],
        "h4": headers[3],
        "i1": "",
        "i2": "",
        "i3": "",
        "i4": "",
        "i5": "",
    }
    validate_awg_obfuscation(result)
    return result


AWG_HEADER_KEYS = ("h1", "h2", "h3", "h4")


def awg_single_headers() -> dict[str, int]:
    """Четыре разных одиночных значения H1-H4 для профиля с HeaderProtectionKey.

    Диапазоны здесь вредны. При RandomTrailers приёмник (и модуль ядра, и
    amneziawg-go) принимает за сообщение рукопожатия любой пакет не короче
    ожидаемого и сверяет четыре байта по смещению S1, S2, S3 с диапазонами H1,
    H2, H3. У пакета данных эти байты случайны, поэтому он отбрасывается с
    вероятностью (|H1| + |H2| + |H3|) / 2^32: при диапазонах шириной в десятки
    миллионов это около 3% пакетов в каждую сторону (измерено на amneziawg-go).
    С одиночными значениями вероятность - три из 2^32.

    Маскировку диапазон при этом не усиливает: с HeaderProtectionKey весь
    заголовок шифруется потоком с отдельной затравкой в каждом пакете, и поле
    типа на проводе случайно при любой ширине диапазона. Значения 1-4 не
    выдаются: это номера сообщений обычного WireGuard.
    """
    values = secrets.SystemRandom().sample(range(5, 2_147_483_648), 4)
    return dict(zip(AWG_HEADER_KEYS, values))


def awg_headers_are_single(profile: object) -> bool:
    """Все H1-H4 профиля - одиночные значения, а не диапазоны."""
    return isinstance(profile, dict) and all(
        re.fullmatch(r"[0-9]+", str(profile.get(key, ""))) for key in AWG_HEADER_KEYS
    )


def awg_mobile_awg3_obfuscation() -> dict[str, object]:
    """Создать полный профиль маскировки mobile/AWG3+ для AWG 3.1."""
    result = awg_server_obfuscation()
    result.update({
        "jc": random_between((3, 7)),
        "jmin": random_between((6, 14)),
        "jmax": random_between((35, 70)),
        **awg_single_headers(),
    })
    validate_awg_obfuscation(result)
    if any(int(result[key]) < 12 for key in ("s1", "s2", "s3", "s4")):
        fail("Mobile/AWG3+ требует S1-S4 не меньше 12")
    if any(not str(result[f"i{index}"]) for index in range(1, 6)):
        fail("Mobile/AWG3+ требует полный набор I1-I5")
    return result


def awg_mobile_awg3_profile_is_complete(value: object) -> bool:
    """Проверить полноту сохранённого профиля без вывода его значений."""
    if not isinstance(value, dict):
        return False
    required = (
        "jc", "jmin", "jmax", "s1", "s2", "s3", "s4",
        "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5",
    )
    if any(key not in value for key in required):
        return False
    try:
        if any(int(value[key]) < 12 for key in ("s1", "s2", "s3", "s4")):
            return False
    except (TypeError, ValueError):
        return False
    return all(str(value[f"i{index}"]).strip() for index in range(1, 6))


def awg3_transit_obfuscation() -> dict[str, object]:
    """Создать профиль обфускации межсерверного AWG3+ (ENTRY-EXIT).

    Jc/Jmin/Jmax и границы I2-I5 переопределены относительно общего
    `awg_server_obfuscation()` в сторону большей энтропии/размера: это
    длинный высоконагруженный туннель без клиентского MTU-ограничения
    (в отличие от KeeneticOS/mobile), а сами эти поля - junk и
    handshake-смежные пакеты, а не поле, применяемое к каждому
    транспортному пакету, поэтому увеличение почти не стоит пропускной
    способности (см. docs/awg3.md). I1 наследуется от общего профиля: короткий
    пакет в форме ответа DNS, см. awg_dns_response_signature.
    """
    result = awg_server_obfuscation()
    result.update({
        "jc": random_between((8, 16)),
        "jmin": random_between((48, 80)),
        "jmax": random_between((384, 640)),
        "i2": awg_quic_short_signature(
            (random_between((80, 112)), random_between((340, 430)))
        ),
        "i3": awg_quic_short_signature(
            (random_between((50, 78)), random_between((280, 360)))
        ),
        "i4": awg_quic_short_signature(
            (random_between((38, 58)), random_between((220, 290)))
        ),
        "i5": awg_quic_short_signature(
            (random_between((25, 40)), random_between((160, 220)))
        ),
        # Канал всегда идёт с HeaderProtectionKey: диапазоны H ему не нужны.
        **awg_single_headers(),
    })
    validate_awg_obfuscation(result)
    return result


# Маскировка размеров пакетов: значения, с которыми её выпускает официальное
# приложение AmneziaVPN. Дополнение задаётся вместе с хвостами намеренно: при
# ненулевом дополнении пакеты данных получают только его (10-100 байт), а хвосты
# достаются сообщениям рукопожатия. Хвосты без дополнения растягивают каждый
# пакет данных до случайного размера и увеличивают трафик малых пакетов в 2-4 раза.
SIZE_MASKING_PADDING = "10-100"
SIZE_MASKING_TRANSIT_VALUES = {
    "awg3_content_padding_addition": SIZE_MASKING_PADDING,
    "awg3_random_trailers": True,
    "awg3_disable_cookies": True,
}
SIZE_MASKING_MOBILE_VALUES = {
    "awg3_mobile_content_padding_addition": SIZE_MASKING_PADDING,
    "awg3_mobile_random_trailers": True,
    "awg3_mobile_disable_cookies": True,
}
SIZE_MASKING_ENTRY_TRANSIT_KEYS = ("entry_awg1_obfuscation", "awg3_transit_obfuscation")
SIZE_MASKING_EXIT_TRANSIT_KEYS = ("exit_awg_obfuscation", "awg3_transit_obfuscation")


def install_mobile_features(size_masking: bool) -> dict[str, object]:
    """Поля профиля mobile/AWG3+ для чистой установки.

    С маскировкой размеров значения те же, что записывает команда
    --enable-size-masking. Профили канала и mobile новой установки уже создаются
    с одиночными H1-H4 (awg_single_headers), поэтому менять их, как на работающем
    каскаде, не нужно: потерь от хвостов нет с первого пакета.
    """
    features = dict(AWG3_MOBILE_FEATURE_DEFAULTS)
    if size_masking:
        for key, value in SIZE_MASKING_MOBILE_VALUES.items():
            features[key.removeprefix("awg3_mobile_")] = value
    return features


def awg_profile_with_single_headers(profile: dict, headers: dict[str, int]) -> dict:
    """Тот же профиль с одиночными H1-H4; остальные поля не меняются."""
    result = {**profile, **headers}
    validate_awg_obfuscation(result)
    return result


def size_masking_state(production: Path) -> dict[str, bool]:
    """Что из маскировки размеров включено в inventory: канал до EXIT и mobile."""
    all_vars = load_yaml(production / "group_vars" / "all" / "main.yml")
    entry_vars = load_yaml(production / "group_vars" / "entry.yml")
    return {
        "transit": bool(all_vars.get("awg3_random_trailers", False)),
        "mobile": bool(entry_vars.get("awg3_mobile_random_trailers", False)),
    }


def set_size_masking(production: Path, enabled: bool) -> bool:
    """Включить или выключить маскировку размеров пакетов AmneziaWG 3.1.

    Касается только профилей с HeaderProtectionKey: канала ENTRY-EXIT (оба EXIT)
    и клиентского mobile/AWG3+. При включении их H1-H4 заменяются одиночными
    значениями: с прежними диапазонами хвосты давали около 3% потерь (см.
    awg_single_headers). Остальные поля профилей, ключи и клиенты обычного
    AmneziaWG и KeeneticOS не меняются. Хвосты обязаны совпадать на обеих
    сторонах, поэтому клиентов mobile/AWG3+ после команды выпускают заново.
    """
    all_path = production / "group_vars" / "all" / "main.yml"
    entry_path = production / "group_vars" / "entry.yml"
    exit_path = production / "group_vars" / "exit.yml"
    hosts_path = production / "hosts.yml"
    if not all(path.is_file() for path in (all_path, entry_path, exit_path, hosts_path)):
        fail("Для настройки маскировки размеров нужен production inventory")
    all_vars, entry_vars, exit_vars = load_yaml(all_path), load_yaml(entry_path), load_yaml(exit_path)
    hosts_document = load_yaml(hosts_path)
    has_mobile = isinstance(entry_vars.get("entry_mobile_awg_obfuscation"), dict)
    # entry_mobile_client_enabled - признак времени установки: после передачи
    # первого клиента команде vpn-user он сброшен, хотя клиенты у профиля есть.
    # Предупреждение о перевыпуске поэтому зависит от наличия профиля, а не от
    # этого признака: лишняя строка безвредна, пропущенная оставляет клиентов
    # без связи без объяснения.
    mobile_in_use = has_mobile and bool(
        entry_vars.get("entry_mobile_client_enabled", False)
        or entry_vars.get("entry_mobile_client_available", False)
    )
    state = size_masking_state(production)
    active = state["transit"] and (state["mobile"] or not has_mobile)
    if enabled and active:
        print("Маскировка размеров пакетов уже включена.")
        return False
    if not enabled and not state["transit"] and not state["mobile"]:
        print("Маскировка размеров пакетов уже выключена.")
        return False

    lines = (
        [
            "Канал ENTRY-EXIT и профиль mobile/AWG3+ получат дополнение размера",
            f"пакетов ({SIZE_MASKING_PADDING} байт), случайные хвосты служебных сообщений и",
            "молчание в ответ на повторённые рукопожатия. H1-H4 этих профилей станут",
            "одиночными значениями: с диапазонами хвосты давали около 3% потерь.",
        ]
        if enabled
        else [
            "Канал ENTRY-EXIT и профиль mobile/AWG3+ вернутся к пакетам без",
            "дополнения размера и хвостов. H1-H4 остаются как есть.",
        ]
    )
    lines.append("Во время обновления зарубежный трафик прервётся на несколько минут.")
    if mobile_in_use:
        lines.append("Клиентов mobile/AWG3+ после обновления нужно выпустить заново.")
    lines.append("Клиенты обычного AmneziaWG, KeeneticOS и VLESS не затрагиваются.")
    ui_panel("МАСКИРОВКА РАЗМЕРОВ ПАКЕТОВ AMNEZIAWG", lines, "cyan")
    if not prompt_bool("Продолжить", False):
        fail("Маскировка размеров пакетов не изменена")

    # Все файлы команды встают на место вместе: с новыми H1-H4 только у EXIT
    # туннели не прошли бы рукопожатие после ближайшего deploy.
    writes = InventoryWrites()
    if not enabled:
        for key, value in SIZE_MASKING_TRANSIT_VALUES.items():
            all_vars[key] = "0" if isinstance(value, str) else False
        if has_mobile:
            for key, value in SIZE_MASKING_MOBILE_VALUES.items():
                entry_vars[key] = "0" if isinstance(value, str) else False
        writes.yaml_write(all_path, all_vars)
        writes.yaml_write(entry_path, entry_vars)
        writes.apply()
        inventory_updated("Production inventory обновлён: маскировка размеров пакетов выключена.")
        return True

    # Канал до основного EXIT: одни и те же H на обеих сторонах.
    entry_keys = [key for key in SIZE_MASKING_ENTRY_TRANSIT_KEYS if isinstance(entry_vars.get(key), dict)]
    exit_keys = [key for key in SIZE_MASKING_EXIT_TRANSIT_KEYS if isinstance(exit_vars.get(key), dict)]
    if not entry_keys or not exit_keys:
        fail("В inventory нет профиля канала ENTRY-EXIT: маскировку размеров включить нельзя")
    headers = awg_single_headers()
    for key in entry_keys:
        entry_vars[key] = awg_profile_with_single_headers(entry_vars[key], headers)
    for key in exit_keys:
        exit_vars[key] = awg_profile_with_single_headers(exit_vars[key], headers)

    # Канал до резервного EXIT: свой набор H, тоже общий для двух сторон.
    if standby_exit_configured(hosts_document):
        standby = hosts_document["all"]["children"]["exit"]["hosts"][STANDBY_EXIT_HOST]
        if not isinstance(standby, dict) or not isinstance(standby.get("exit_awg_obfuscation"), dict) \
                or not isinstance(entry_vars.get("entry_standby_exit_obfuscation"), dict):
            fail("В inventory нет профиля канала до резервного EXIT: выполните kalimera-deploy --resume")
        standby_headers = awg_single_headers()
        for key in SIZE_MASKING_EXIT_TRANSIT_KEYS:
            if isinstance(standby.get(key), dict):
                standby[key] = awg_profile_with_single_headers(standby[key], standby_headers)
        entry_vars["entry_standby_exit_obfuscation"] = awg_profile_with_single_headers(
            entry_vars["entry_standby_exit_obfuscation"], standby_headers
        )

    # Канал до третьего EXIT: свой набор H.
    if third_exit_configured(hosts_document):
        third = hosts_document["all"]["children"]["exit"]["hosts"][THIRD_EXIT_HOST]
        if not isinstance(third, dict) or not isinstance(third.get("exit_awg_obfuscation"), dict) \
                or not isinstance(entry_vars.get("entry_third_exit_obfuscation"), dict):
            fail("В inventory нет профиля канала до третьего EXIT: выполните kalimera-deploy --resume")
        third_headers = awg_single_headers()
        for key in SIZE_MASKING_EXIT_TRANSIT_KEYS:
            if isinstance(third.get(key), dict):
                third[key] = awg_profile_with_single_headers(third[key], third_headers)
        entry_vars["entry_third_exit_obfuscation"] = awg_profile_with_single_headers(
            entry_vars["entry_third_exit_obfuscation"], third_headers
        )

    if has_mobile:
        entry_vars["entry_mobile_awg_obfuscation"] = awg_profile_with_single_headers(
            entry_vars["entry_mobile_awg_obfuscation"], awg_single_headers()
        )
        entry_vars.update(SIZE_MASKING_MOBILE_VALUES)
    all_vars.update(SIZE_MASKING_TRANSIT_VALUES)

    writes.yaml_write(hosts_path, hosts_document)
    writes.yaml_write(exit_path, exit_vars)
    writes.yaml_write(entry_path, entry_vars)
    writes.yaml_write(all_path, all_vars)
    writes.apply()
    inventory_updated("Production inventory обновлён: маскировка размеров пакетов включена.")
    return True


def awg_signature(kind: str) -> str:
    """Новый I1 заданного вида: dns или quic."""
    if kind == "dns":
        return awg_dns_response_signature()
    if kind == "quic":
        return awg_quic_initial_signature(random_between((1200, 1252)))
    fail(f"Неизвестный вид I1: {kind}")


# Клиентские профили с I1. У профиля KeeneticOS до 5.1 пакетов I1-I5 нет.
SIGNATURE_CLIENT_KEYS = {
    "clients": "entry_awg0_obfuscation",
    "mobile": "entry_mobile_awg_obfuscation",
}


def awg_profile_with_signature(profile: dict, signature: str) -> dict:
    """Тот же профиль с другим I1; остальные поля не меняются."""
    result = {**profile, "i1": signature}
    validate_awg_obfuscation(result)
    return result


def signature_state(production: Path) -> dict[str, str]:
    """Вид I1 по inventory: пути до EXIT (primary, standby, third) и клиентские профили.

    Профиль без I1 в состояние не входит: у него нечего менять.
    """
    entry_vars = load_yaml(production / "group_vars" / "entry.yml")
    state: dict[str, str] = {}
    for key in SIZE_MASKING_ENTRY_TRANSIT_KEYS:
        if isinstance(entry_vars.get(key), dict):
            state["primary"] = awg_signature_kind(entry_vars[key].get("i1"))
            break
    if isinstance(entry_vars.get("entry_standby_exit_obfuscation"), dict):
        state["standby"] = awg_signature_kind(entry_vars["entry_standby_exit_obfuscation"].get("i1"))
    if isinstance(entry_vars.get("entry_third_exit_obfuscation"), dict):
        state["third"] = awg_signature_kind(entry_vars["entry_third_exit_obfuscation"].get("i1"))
    for name, key in SIGNATURE_CLIENT_KEYS.items():
        profile = entry_vars.get(key)
        if isinstance(profile, dict) and str(profile.get("i1") or ""):
            state[name] = awg_signature_kind(profile["i1"])
    return state


def set_dns_signature(production: Path, dns: bool) -> bool:
    """Сменить вид I1 во всех профилях: ответ DNS или QUIC-подобный пакет.

    I1 - пакет-приманка перед каждым рукопожатием. Его формирует отправитель, а
    приёмник отбрасывает. Поэтому остальные поля профилей и ключи не меняются,
    стороны не обязаны получить новый I1 одновременно, а выданные клиентские
    конфиги продолжают работать: устройство переходит на новый I1, когда на нём
    заменяют конфиг. Меняются канал до каждого EXIT и клиентские профили
    обычного AmneziaWG/KeeneticOS 5.1 и mobile/AWG3+. Профиль, у которого I1 уже
    нужного вида, не трогается.
    """
    entry_path = production / "group_vars" / "entry.yml"
    exit_path = production / "group_vars" / "exit.yml"
    hosts_path = production / "hosts.yml"
    if not all(path.is_file() for path in (entry_path, exit_path, hosts_path)):
        fail("Для смены I1 нужен production inventory")
    entry_vars, exit_vars = load_yaml(entry_path), load_yaml(exit_path)
    hosts_document = load_yaml(hosts_path)
    kind = "dns" if dns else "quic"
    title = "ответ DNS" if dns else "QUIC-подобный пакет"

    entry_keys = [key for key in SIZE_MASKING_ENTRY_TRANSIT_KEYS if isinstance(entry_vars.get(key), dict)]
    exit_keys = [key for key in SIZE_MASKING_EXIT_TRANSIT_KEYS if isinstance(exit_vars.get(key), dict)]
    if not entry_keys or not exit_keys:
        fail("В inventory нет профиля канала ENTRY-EXIT: I1 сменить нельзя")
    standby = None
    if standby_exit_configured(hosts_document):
        standby = hosts_document["all"]["children"]["exit"]["hosts"][STANDBY_EXIT_HOST]
        if not isinstance(standby, dict) or not isinstance(standby.get("exit_awg_obfuscation"), dict) \
                or not isinstance(entry_vars.get("entry_standby_exit_obfuscation"), dict):
            fail("В inventory нет профиля канала до резервного EXIT: выполните kalimera-deploy --resume")

    state = signature_state(production)
    pending = {name for name, value in state.items() if value != kind}
    if not pending:
        print(f"I1 всех профилей уже имеет вид «{title}».")
        return False
    transit_pending = bool(pending & {"primary", "standby", "third"})
    clients_pending = bool(pending & set(SIGNATURE_CLIENT_KEYS))

    lines = (
        [
            "Первый пакет перед рукопожатием станет коротким пакетом в форме ответа",
            "DNS. Прежний пакет в форме QUIC версии 1 длиннее 1200 байт: на канале",
            "до EXIT он подходит под правило, которым в 2022 году блокировали весь",
            "QUIC за границу, а фильтр, который расшифровывает QUIC, отличает его от",
            "настоящего.",
        ]
        if dns
        else [
            "Первый пакет перед рукопожатием снова станет пакетом в форме QUIC",
            "версии 1 длиной 1200-1252 байта.",
        ]
    )
    lines.append("Остальные поля профилей и ключи не меняются.")
    if transit_pending:
        lines.append("Туннель до EXIT перезапустится, зарубежный трафик на это время прервётся.")
    if clients_pending:
        lines.extend([
            "Клиентские интерфейсы перезапустятся, клиенты подключатся заново сами.",
            "Выданные конфиги продолжают работать. Чтобы устройство перешло на новый",
            "первый пакет, выдайте его конфиг заново: vpn-user export ИМЯ.",
        ])
    lines.append("VLESS не затрагивается.")
    ui_panel("ПЕРВЫЙ ПАКЕТ ПЕРЕД РУКОПОЖАТИЕМ", lines, "cyan")
    if not prompt_bool("Продолжить", False):
        fail("I1 не изменён")

    # Обе стороны канала получают один I1: профиль в inventory общий.
    if "primary" in pending:
        primary_signature = awg_signature(kind)
        for key in entry_keys:
            entry_vars[key] = awg_profile_with_signature(entry_vars[key], primary_signature)
        for key in exit_keys:
            exit_vars[key] = awg_profile_with_signature(exit_vars[key], primary_signature)
    if standby is not None and "standby" in pending:
        standby_signature = awg_signature(kind)
        for key in SIZE_MASKING_EXIT_TRANSIT_KEYS:
            if isinstance(standby.get(key), dict):
                standby[key] = awg_profile_with_signature(standby[key], standby_signature)
        entry_vars["entry_standby_exit_obfuscation"] = awg_profile_with_signature(
            entry_vars["entry_standby_exit_obfuscation"], standby_signature
        )
    if "third" in pending and third_exit_configured(hosts_document):
        third = hosts_document["all"]["children"]["exit"]["hosts"][THIRD_EXIT_HOST]
        if not isinstance(third, dict) or not isinstance(entry_vars.get("entry_third_exit_obfuscation"), dict):
            fail("В inventory нет профиля канала до третьего EXIT: выполните kalimera-deploy --resume")
        third_signature = awg_signature(kind)
        for key in SIZE_MASKING_EXIT_TRANSIT_KEYS:
            if isinstance(third.get(key), dict):
                third[key] = awg_profile_with_signature(third[key], third_signature)
        entry_vars["entry_third_exit_obfuscation"] = awg_profile_with_signature(
            entry_vars["entry_third_exit_obfuscation"], third_signature
        )
    for name, key in SIGNATURE_CLIENT_KEYS.items():
        if name in pending:
            entry_vars[key] = awg_profile_with_signature(entry_vars[key], awg_signature(kind))

    writes = InventoryWrites()
    writes.yaml_write(hosts_path, hosts_document)
    writes.yaml_write(exit_path, exit_vars)
    writes.yaml_write(entry_path, entry_vars)
    writes.apply()
    inventory_updated(f"Production inventory обновлён: I1 - {title}.")
    return True


def client_config_signature_profile(text: str) -> str | None:
    """К какому клиентскому профилю относится сохранённый конфиг.

    Отличие видно по самим полям: у mobile/AWG3+ есть ключ защиты заголовка, у
    профиля KeeneticOS до 5.1 нет S3 и пакетов I1-I5.
    """
    if "HeaderProtectionKey" in text:
        return SIGNATURE_CLIENT_KEYS["mobile"]
    if "S3 = " not in text:
        return None
    return SIGNATURE_CLIENT_KEYS["clients"]


def update_saved_client_configs_signature(clients_dir: Path, entry_vars: dict) -> None:
    """Привести I1-I5 сохранённых клиентских конфигов к текущему профилю сервера.

    Эти пакеты формирует клиент и сервер их не сверяет, поэтому конфиг с
    прежними продолжает работать. Но выданный заново конфиг должен нести те
    пакеты, которые сейчас задаёт профиль: иначе смена I1 не дошла бы до
    клиента, чей конфиг хранится на управляющем узле.
    """
    if not clients_dir.is_dir():
        return
    for config in clients_dir.glob("*.conf"):
        text = config.read_text(encoding="utf-8")
        profile = entry_vars.get(client_config_signature_profile(text) or "")
        if not isinstance(profile, dict):
            continue
        lines = text.splitlines()
        changed = False
        for index, line in enumerate(lines):
            match = re.match(r"^(I[1-5])\s*=\s*(.*)$", line)
            if match is None:
                continue
            current = str(profile.get(match.group(1).lower()) or "")
            if current and current != match.group(2):
                lines[index] = f"{match.group(1)} = {current}"
                changed = True
        if not changed:
            continue
        temporary = config.with_name(f".{config.name}.{secrets.token_hex(8)}.tmp")
        secure_write(temporary, ("\n".join(lines) + "\n").encode())
        os.replace(temporary, config)
        config.chmod(0o600)


def awg_client_obfuscation(
    profile_name: str, server_profile: dict[str, object]
) -> dict[str, object]:
    profile = AWG_CLIENT_PROFILES[profile_name]
    result = {
        "jc": random_between(profile["jc"]),
        "jmin": random_between(profile["jmin"]),
        "jmax": random_between(profile["jmax"]),
    }
    for key in (
        "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4",
        "i1", "i2", "i3", "i4", "i5",
    ):
        result[key] = server_profile[key]
    validate_awg_obfuscation(result)
    return result


def secure_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def yaml_write(path: Path, value: object) -> None:
    """Записать YAML целиком либо оставить прежний файл.

    Запись поверх файла сначала обрезает его: при нехватке места или прерывании
    inventory оставался обрезанным и читался без ошибки, уже с другими
    значениями. Новый файл пишется рядом и заменяет прежний одним переименованием.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    data = yaml.safe_dump(value, sort_keys=False).encode("utf-8")
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    try:
        secure_write(temporary, data)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
    path.chmod(0o600)


class InventoryWrites:
    """Записи одной команды в inventory и Vault: все файлы вместе.

    Команда писала файлы по очереди, каждый своей записью. Обрыв SSH, Ctrl+C или
    нехватка места между двумя записями оставляли inventory изменённым наполовину:
    например, новые H1-H4 у всех EXIT и прежние у ENTRY, с которыми ни один
    туннель не проходит рукопожатие. Здесь содержимое всех файлов готовится в
    памяти, пишется во временные файлы рядом, и только когда записаны все, они
    встают на место переименованиями подряд. Ошибка до этого шага оставляет
    каждый файл прежним.
    """

    def __init__(self) -> None:
        self.contents: dict[Path, bytes] = {}

    def yaml_write(self, path: Path, value: object) -> None:
        """То же содержимое, что пишет yaml_write, но запись откладывается до apply."""
        self.contents[path] = yaml.safe_dump(value, sort_keys=False).encode("utf-8")

    def data(self, path: Path, content: bytes) -> None:
        self.contents[path] = content

    def vault(
        self,
        production: Path,
        vault_password: Path,
        updates: dict[str, object] | None = None,
        remove: tuple[str, ...] = (),
    ) -> bool:
        """То же, что update_production_vault, но запись откладывается до apply."""
        vault_path = production / "group_vars" / "all" / "vault.yml"
        encrypted = updated_production_vault(
            production, vault_password, updates, remove, self.contents.get(vault_path)
        )
        if encrypted is None:
            return False
        self.contents[vault_path] = encrypted
        return True

    def apply(self, before_replace: Callable[[], None] | None = None) -> None:
        """Записать подготовленное: временные файлы, затем переименования подряд.

        before_replace вызывается, когда все временные файлы записаны, перед первым
        переименованием: с этого места команда уже меняет inventory.
        """
        staged: list[tuple[Path, Path]] = []
        try:
            for path, content in self.contents.items():
                path.parent.mkdir(parents=True, exist_ok=True)
                temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
                staged.append((temporary, path))
                secure_write(temporary, content)
            if before_replace is not None:
                before_replace()
            # Переименования мгновенны. Обрыв SSH, остановка и Ctrl+C на это время
            # откладываются: между двумя файлами команда не прерывается.
            mask = None
            if hasattr(signal, "pthread_sigmask"):
                mask = signal.pthread_sigmask(
                    signal.SIG_BLOCK, {signal.SIGHUP, signal.SIGINT, signal.SIGTERM}
                )
            try:
                for temporary, path in staged:
                    os.replace(temporary, path)
            finally:
                if mask is not None:
                    signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        finally:
            for temporary, _path in staged:
                temporary.unlink(missing_ok=True)
        self.contents.clear()


def load_yaml(path: Path) -> dict:
    value = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        fail(f"Ожидалась структура YAML mapping: {path}")
    return value


def update_client_config_mtu(
    config: Path, result: Path, client_mode: str | bool
) -> None:
    """Атомарно записать согласованный MTU в готовый клиентский конфиг."""
    values = load_yaml(result)
    if client_mode is True or client_mode == "legacy":
        key = "legacy_client_mtu"
    elif client_mode == "mobile":
        key = "mobile_client_mtu"
    else:
        key = "client_mtu"
    mtu = int(values[key])
    if not 576 <= mtu <= 1420:
        fail("Получен недопустимый результат автоматического согласования MTU")
    lines = config.read_text(encoding="utf-8").splitlines()
    replaced = False
    for index, line in enumerate(lines):
        if line.startswith("MTU = "):
            lines[index] = f"MTU = {mtu}"
            replaced = True
            break
    if not replaced:
        fail("В клиентской конфигурации не найден параметр MTU")
    temporary = config.with_name(f".{config.name}.{secrets.token_hex(8)}.tmp")
    secure_write(temporary, ("\n".join(lines) + "\n").encode())
    os.replace(temporary, config)
    config.chmod(0o600)


def update_saved_client_configs_mtu(clients_dir: Path, result: Path) -> None:
    """Согласовать MTU всех локально сохранённых конфигов после resume."""
    if not clients_dir.is_dir() or not result.is_file():
        return
    for config in clients_dir.glob("*.conf"):
        text = config.read_text(encoding="utf-8")
        update_client_config_mtu(config, result, "S3 = " not in text)


def seal_local_controller_state(production: Path) -> None:
    """Сохранить в зашифрованный runtime-пакет правки после последнего seal.

    На локальном ENTRY каталог клиентов управляющего компьютера лежит в tmpfs
    runtime-секретов. Согласованный MTU записывается в него уже после playbook,
    который делает последний seal, поэтому без повторного seal перезагрузка
    ENTRY вернула бы в сохранённый конфиг прежний MTU.
    """
    entry_path = production / "group_vars" / "entry.yml"
    if not entry_path.is_file():
        return
    entry_vars = load_yaml(entry_path)
    if not entry_vars.get("runtime_secrets_controller_client_state_path"):
        return
    all_path = production / "group_vars" / "all" / "main.yml"
    all_vars = load_yaml(all_path) if all_path.is_file() else {}
    secretctl = str(
        all_vars.get("runtime_secrets_ctl_path") or "/usr/local/sbin/kalimera-secretctl"
    )
    try:
        SESSION.run([secretctl, "seal"], check=True, stdout=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError):
        fail(
            "Не удалось сохранить согласованный MTU клиентских конфигов в "
            "зашифрованный пакет; выполните на ENTRY 'sudo kalimera-secretctl seal'"
        )


def update_saved_client_configs_cps(clients_dir: Path) -> None:
    """Атомарно исправить превышающие 1000 байт CPS-теги сохранённых клиентов."""
    if not clients_dir.is_dir():
        return
    for config in clients_dir.glob("*.conf"):
        lines = config.read_text(encoding="utf-8").splitlines()
        changed = False
        for index, line in enumerate(lines):
            match = re.match(r"^(I[1-5]\s*=\s*)(.*)$", line)
            if match is None:
                continue
            normalized = normalize_awg_cps_signature(match.group(2))
            if normalized != match.group(2):
                lines[index] = f"{match.group(1)}{normalized}"
                changed = True
        if not changed:
            continue
        temporary = config.with_name(f".{config.name}.{secrets.token_hex(8)}.tmp")
        secure_write(temporary, ("\n".join(lines) + "\n").encode())
        os.replace(temporary, config)
        config.chmod(0o600)


@installer_bookkeeping
def pin_resolved_awg_packages(all_vars_path: Path, lock_path: Path) -> None:
    """Сохранить первый разрешённый набор PPA-пакетов для повторных запусков."""
    mapping = {
        "amneziawg": "amneziawg",
        "amneziawg-dkms": "amneziawg_dkms",
        "amneziawg-tools": "amneziawg_tools",
    }
    resolved: dict[str, str] = {}
    for line in lock_path.read_text(encoding="utf-8").splitlines():
        package, separator, version = line.partition("=")
        if separator and package in mapping and version:
            resolved[mapping[package]] = version
    if set(resolved) != set(mapping.values()):
        fail("Получен неполный список закреплённых версий AmneziaWG")
    variables = load_yaml(all_vars_path)
    variables["awg_package_version_mode"] = "pinned"
    variables["awg_package_versions"] = resolved
    yaml_write(all_vars_path, variables)


# --update-components создаёт заново профили маскировки клиентских интерфейсов
# ENTRY (prepare_component_update): S1-S4 и H1-H4 сервера меняются, и ни один
# выданный конфиг AmneziaWG больше не подключается. Об этом говорила только
# документация: ни справка ключа, ни экран перед запуском, ни итог. Владелец
# узнавал о последствии от пользователей. Команда vpn-user export тут не
# помогает: в сохранённом конфиге она обновляет только I1-I5, таймеры, MTU и Endpoint.
COMPONENT_UPDATE_CLIENTS = (
    "'vpn-user list', затем для каждого 'vpn-user delete ИМЯ --yes' и 'vpn-user ИМЯ ПРОФИЛЬ'; "
    "конфиг на устройстве заменяется новым ('vpn-user export ИМЯ' выдаст конфиг с прежними S1-S4 и H1-H4)"
)
COMPONENT_UPDATE_WARNING = (
    "Обновление компонентов создаёт заново профили маскировки клиентских интерфейсов ENTRY. "
    "После него перестанут подключаться все выданные конфиги AmneziaWG: обычные, KeeneticOS и "
    "mobile/AWG3+. Каждого клиента нужно будет создать заново: " + COMPONENT_UPDATE_CLIENTS + ". "
    "Без смены профилей пакеты AmneziaWG обновляет 'kalimera-deploy --resume --update-amneziawg', "
    "sing-box - 'kalimera-deploy --resume --update-sing-box'."
)
COMPONENT_UPDATE_RESULT = (
    "Компоненты каскада обновлены транзакционно и успешно проверены. Профили маскировки "
    "клиентских интерфейсов ENTRY созданы заново: выданные раньше конфиги AmneziaWG (обычные, "
    "KeeneticOS и mobile/AWG3+) больше не подключаются. Создайте каждого клиента заново: "
    + COMPONENT_UPDATE_CLIENTS + "."
)


def prepare_component_update(repo: Path, production: Path) -> None:
    """Выбрать новые AWG-пакеты и проверенный manifest остальных компонентов."""
    all_vars_path = production / "group_vars" / "all" / "main.yml"
    entry_vars_path = production / "group_vars" / "entry.yml"
    exit_vars_path = production / "group_vars" / "exit.yml"
    stable_entry_path = repo / "inventory" / "example" / "group_vars" / "entry.yml"
    awg3_defaults_path = repo / "roles" / "awg3_transit" / "defaults" / "main.yml"
    variables = load_yaml(all_vars_path)
    entry_variables = load_yaml(entry_vars_path)
    exit_variables = load_yaml(exit_vars_path)
    stable_entry = load_yaml(stable_entry_path)
    awg3_defaults = load_yaml(awg3_defaults_path)

    variables["awg_package_version_mode"] = "candidate"
    variables.pop("awg_package_versions", None)
    for key in ("entry_sing_box_version", "entry_sing_box_packages"):
        if key not in stable_entry:
            fail(f"Проверенный manifest компонентов не содержит {key}")
        entry_variables[key] = stable_entry[key]
    for key in AWG3_COMPONENT_KEYS:
        if key not in awg3_defaults:
            fail(f"Проверенный manifest AWG3 не содержит {key}")
        variables[key] = awg3_defaults[key]
    # Профиль обфускации межсерверного канала - как и версии пакетов выше,
    # часть проверенного manifest этого выпуска репозитория, а не только
    # первичной установки. Пересоздаётся заново (свежие Jc/Jmin/Jmax/S1-S4/
    # H1-H4/I1-I5 - см. awg3_transit_obfuscation()) и записывается
    # одинаково на ENTRY и EXIT, иначе стороны разойдутся и handshake
    # перестанет собираться.
    #
    # На kernel-движке (он стоит по умолчанию) ENTRY строит канал из
    # entry_awg1_obfuscation, а EXIT - из exit_awg_obfuscation. Раньше второй
    # ключ здесь не менялся: после обновления S1-S4/H1-H4 сторон расходились,
    # рукопожатие не собиралось, и обновление каждый раз откатывалось.
    # S4 и вид I1 остаются прежними (standby_transit_profile): S4 входит в
    # расчёт MTU каскада, и на него же опирается профиль резервного EXIT.
    transit_obfuscation = standby_transit_profile(entry_variables.get("entry_awg1_obfuscation"))
    entry_variables["awg3_transit_obfuscation"] = transit_obfuscation
    exit_variables["awg3_transit_obfuscation"] = transit_obfuscation
    exit_variables["exit_awg_obfuscation"] = transit_obfuscation
    # Остальные четыре профиля обфускации (общий/Keenetic 5.1.x, запасной
    # awg1 - тот же transit_obfuscation, что и выше, используется только
    # когда userspace AWG3+ выключен, легаси-Keenetic до 5.1, mobile/AWG3+)
    # живут только на ENTRY и тоже никогда не обновлялись после первой
    # установки - тот же класс проблемы, что уже был у transit до этой
    # сессии, чинится тем же способом.
    entry_variables["entry_awg0_obfuscation"] = awg_server_obfuscation()
    entry_variables["entry_awg1_obfuscation"] = transit_obfuscation
    entry_variables["entry_legacy_awg_obfuscation"] = awg_legacy_server_obfuscation()
    entry_variables["entry_mobile_awg_obfuscation"] = awg_mobile_awg3_obfuscation()
    yaml_write(all_vars_path, variables)
    yaml_write(entry_vars_path, entry_variables)
    yaml_write(exit_vars_path, exit_variables)


def require_amneziawg_ppa(repo: Path) -> None:
    """Не начинать обновление пакетов AmneziaWG, пока Launchpad недоступен.

    Без PPA транзакция упала бы уже на скачивании пакетов, а откат и
    сообщения об ошибке выглядели бы так, будто серверы пострадали. Проверка
    до любых изменений даёт понятный ответ: повторить позже.
    """
    defaults = load_yaml(repo / "roles" / "amneziawg" / "defaults" / "main.yml")
    url = f"{str(defaults['amneziawg_ppa_uri']).rstrip('/')}/dists/noble/InRelease"
    try:
        _http_get(url)
    except OSError as error:
        fail(
            "PPA AmneziaWG на Launchpad (ppa.launchpadcontent.net) сейчас "
            f"недоступен ({error}). Серверы не изменены; повторите обновление позже."
        )


def prepare_amneziawg_update(production: Path) -> None:
    """Разрешить новые пакеты AmneziaWG, не трогая профили обфускации.

    В отличие от --update-components здесь не перевыпускаются профили
    клиентов и межсерверного канала и не меняются sing-box/AWG3: обновляются
    только пакеты AmneziaWG, поэтому клиентские конфиги продолжают работать.
    """
    all_vars_path = production / "group_vars" / "all" / "main.yml"
    variables = load_yaml(all_vars_path)
    variables["awg_package_version_mode"] = "candidate"
    variables.pop("awg_package_versions", None)
    yaml_write(all_vars_path, variables)


SING_BOX_COMPONENT_KEYS = ("entry_sing_box_version", "entry_sing_box_packages")
_PLAIN_VERSION_RE = re.compile(r"^\d+(?:\.\d+){1,3}$")


def sing_box_manifest(repo: Path) -> dict[str, object]:
    """Версия и пакеты sing-box, проверенные в этом выпуске KalimeraWG."""
    stable = load_yaml(repo / "inventory" / "example" / "group_vars" / "entry.yml")
    for key in SING_BOX_COMPONENT_KEYS:
        if key not in stable:
            fail(f"Проверенный manifest компонентов не содержит {key}")
    version = str(stable["entry_sing_box_version"])
    if not _PLAIN_VERSION_RE.match(version):
        fail(f"Проверенный manifest содержит неподходящую версию sing-box: {version}")
    return {key: stable[key] for key in SING_BOX_COMPONENT_KEYS}


def pending_sing_box_update(repo: Path, production: Path) -> dict[str, object] | None:
    """Версия sing-box этого выпуска, если она новее закреплённой на каскаде.

    В отличие от Xray-core версия берётся не с GitHub, а из выпуска KalimeraWG:
    новая ветка sing-box меняет поведение конфигурации, и ставится только та,
    с которой шаблоны проекта проверены. Версию новее проверенной, которую
    владелец закрепил сам, команда не понижает.
    """
    entry_path = production / "group_vars" / "entry.yml"
    if not entry_path.is_file():
        fail("Для обновления sing-box нужен production inventory")
    current = str(load_yaml(entry_path).get("entry_sing_box_version") or "")
    manifest = sing_box_manifest(repo)
    target = str(manifest["entry_sing_box_version"])
    if _PLAIN_VERSION_RE.match(current) and _version_key(current) >= _version_key(target):
        return None
    return {**manifest, "previous_version": current or "не задана"}


def apply_sing_box_release(production: Path, release: dict[str, object]) -> None:
    """Закрепить версию sing-box в inventory; профили и ключи не меняются."""
    entry_path = production / "group_vars" / "entry.yml"
    entry_vars = load_yaml(entry_path)
    for key in SING_BOX_COMPONENT_KEYS:
        entry_vars[key] = release[key]
    yaml_write(entry_path, entry_vars)


def sing_box_update_notice(repo: Path, production: Path) -> str:
    """Строка для владельца, когда выпуск проверен с более новым sing-box."""
    try:
        pending = pending_sing_box_update(repo, production)
    except SystemExit:
        return ""
    if pending is None:
        return ""
    return (
        f"В этом выпуске проверен sing-box {pending['entry_sing_box_version']}, на каскаде "
        f"закреплён {pending['previous_version']}. Обновить с проверкой и откатом: "
        "kalimera-deploy --resume --update-sing-box"
    )


XRAY_RELEASES_API = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
XRAY_DOWNLOAD_PREFIX = "https://github.com/XTLS/Xray-core/releases/download/"
XRAY_ASSETS = {"x86_64": "Xray-linux-64.zip", "aarch64": "Xray-linux-arm64-v8a.zip"}
XRAY_OVERRIDE_KEYS = ("front_xray_version", "front_xray_packages")
_XRAY_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _version_key(tag: str) -> tuple[int, ...]:
    return tuple(int(part) for part in tag.lstrip("v").split("."))


def _http_get(url: str, *, accept: str = "application/octet-stream") -> bytes:
    # User-Agent без названия проекта: GitHub и Launchpad получали бы связку «адрес
    # контроллера - название средства». API GitHub требует только, чтобы он был.
    request = urllib.request.Request(url, headers={"User-Agent": "curl/8.5.0", "Accept": accept})
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
        return response.read()


def latest_xray_release() -> dict[str, object]:
    """Последний стабильный выпуск Xray-core и SHA256 архивов для FRONT.

    Контрольная сумма берётся из поля digest, которое GitHub вычисляет сам,
    а если его нет - из опубликованного рядом файла .dgst. Архив затем
    скачивает Ansible на FRONT и сверяет с этой суммой.
    """
    try:
        release = json.loads(
            _http_get(XRAY_RELEASES_API, accept="application/vnd.github+json")
        )
    except (OSError, ValueError) as error:
        fail(f"Не удалось получить сведения о выпуске Xray-core с GitHub: {error}")
    tag = str(release.get("tag_name", ""))
    if not _XRAY_TAG_RE.match(tag) or release.get("prerelease") or release.get("draft"):
        fail(f"GitHub вернул неподходящий выпуск Xray-core: {tag or 'без тега'}")
    assets = {
        str(asset.get("name")): asset
        for asset in release.get("assets", [])
        if isinstance(asset, dict)
    }
    packages: dict[str, dict[str, str]] = {}
    for architecture, name in XRAY_ASSETS.items():
        asset = assets.get(name)
        url = str(asset.get("browser_download_url", "")) if asset else ""
        if not url.startswith(XRAY_DOWNLOAD_PREFIX + tag + "/"):
            fail(f"В выпуске Xray-core {tag} нет архива {name}")
        digest = str(asset.get("digest") or "")
        checksum = digest.removeprefix("sha256:")
        if not _SHA256_RE.match(checksum):
            try:
                text = _http_get(url + ".dgst").decode("utf-8", "replace")
            except OSError as error:
                fail(f"Не удалось получить контрольную сумму {name}: {error}")
            found = re.search(r"SHA2-256=\s*([0-9a-f]{64})", text)
            checksum = found.group(1) if found else ""
        if not _SHA256_RE.match(checksum):
            fail(f"Для {name} в выпуске {tag} не найдена SHA256")
        packages[architecture] = {"url": url, "checksum": f"sha256:{checksum}"}
    return {"front_xray_version": tag, "front_xray_packages": packages}


def default_xray_version(repo: Path) -> str:
    defaults = load_yaml(repo / "roles" / "front" / "defaults" / "main.yml")
    return str(defaults["front_xray_version"])


def drop_stale_xray_override(repo: Path, production: Path) -> None:
    """Убрать версию Xray, закреплённую --update-xray, когда выпуск её догнал.

    Иначе однажды записанная в inventory версия навсегда перекрыла бы более
    новую, проверенную в следующем выпуске KalimeraWG.
    """
    front_path = production / "group_vars" / "front.yml"
    if not front_path.is_file():
        return
    front_vars = load_yaml(front_path)
    override = front_vars.get("front_xray_version")
    if not isinstance(override, str) or not _XRAY_TAG_RE.match(override):
        return
    if _version_key(default_xray_version(repo)) >= _version_key(override):
        for key in XRAY_OVERRIDE_KEYS:
            front_vars.pop(key, None)
        yaml_write(front_path, front_vars)


def newer_xray_release(repo: Path, production: Path) -> dict[str, object] | None:
    """Выпуск Xray новее применённого на FRONT либо None, если обновлять нечего."""
    front_path = production / "group_vars" / "front.yml"
    if not front_path.is_file():
        fail("FRONT не установлен: обновлять Xray-core негде")
    current = load_yaml(front_path).get("front_xray_version") or default_xray_version(repo)
    release = latest_xray_release()
    if _version_key(str(release["front_xray_version"])) <= _version_key(str(current)):
        return None
    release["previous_version"] = current
    return release


def apply_xray_release(production: Path, release: dict[str, object]) -> None:
    front_path = production / "group_vars" / "front.yml"
    front_vars = load_yaml(front_path)
    for key in XRAY_OVERRIDE_KEYS:
        front_vars[key] = release[key]
    yaml_write(front_path, front_vars)


# Легенды маскировки XHTTP: имя cookie сессии и формат её значения взяты из
# настроек по умолчанию настоящих фреймворков, чтобы id выглядел так же, как
# у реального приложения (у одного cookie на сайте длина id постоянна):
#   PHP:     PHPSESSID, 32 hex (session.sid_length 32, sid_bits_per_character 4);
#   Tomcat:  JSESSIONID, 32 HEX (sessionIdLength 16 байт, верхний регистр);
#   Django:  sessionid, 32 символа [a-z0-9] (get_random_string(32, ...)).
# Ключ паддинга - cookie CSRF-токена, обычный для того же фреймворка.
# Таблицы - предопределённые имена Xray-core (splithttp.PredefinedTable).
FRONT_DISGUISE_LEGENDS: tuple[dict[str, object], ...] = (
    {"cookie": "PHPSESSID", "table": "hex", "length": 32,
     "padding": ("csrf_token", "XSRF-TOKEN")},
    {"cookie": "JSESSIONID", "table": "HEX", "length": 32,
     "padding": ("XSRF-TOKEN", "_csrf")},
    {"cookie": "sessionid", "table": "base36", "length": 32,
     "padding": ("csrftoken",)},
)
# Имена заголовков аплинка (Xray добавляет к имени -0, -1, ...): только
# латиница, цифры и дефис - nginx молча выбрасывает имена с подчёркиванием,
# CDN передаёт произвольные X-...; длина как у прежнего X-Client-State, чтобы
# не менялся проверенный бюджет заголовков CDN.
FRONT_UPLINK_HEADER_NAMES: tuple[str, ...] = (
    "X-Client-State",
    "X-Request-State",
    "X-Session-State",
    "X-Sync-State",
    "X-App-State",
    "X-Client-Context",
    "X-Request-Context",
    "X-Page-State",
)
FRONT_DISGUISE_KEYS = (
    "front_xhttp_disguise_session_cookie",
    "front_xhttp_disguise_session_table",
    "front_xhttp_disguise_session_length",
    "front_xhttp_disguise_padding_key",
    "front_xhttp_uplink_data_key",
)


def new_front_disguise(current: dict[str, object] | None = None) -> dict[str, object]:
    """Собственный набор имён маскировки XHTTP для установки FRONT.

    Общие для многих установок имена (прежние PHPESSID/mc_token/X-Client-State)
    становятся приметой, по которой CDN или WAF может выделить такой трафик.
    current - действующий набор: новый обязан отличаться от него хотя бы
    именем cookie сессии или заголовка аплинка.
    """
    while True:
        legend = FRONT_DISGUISE_LEGENDS[secrets.randbelow(len(FRONT_DISGUISE_LEGENDS))]
        padding = legend["padding"]
        assert isinstance(padding, tuple)
        disguise: dict[str, object] = {
            "front_xhttp_disguise_session_cookie": legend["cookie"],
            "front_xhttp_disguise_session_table": legend["table"],
            "front_xhttp_disguise_session_length": legend["length"],
            "front_xhttp_disguise_padding_key": padding[secrets.randbelow(len(padding))],
            "front_xhttp_uplink_data_key": FRONT_UPLINK_HEADER_NAMES[
                secrets.randbelow(len(FRONT_UPLINK_HEADER_NAMES))
            ],
        }
        if not current or any(
            disguise[key] != current.get(key)
            for key in ("front_xhttp_disguise_session_cookie", "front_xhttp_uplink_data_key")
        ):
            return disguise


def current_front_disguise(repo: Path, front_vars: dict[str, object]) -> dict[str, object]:
    """Действующий набор: значения inventory поверх значений роли по умолчанию."""
    defaults = load_yaml(repo / "roles" / "front" / "defaults" / "main.yml")
    return {key: front_vars.get(key, defaults.get(key)) for key in FRONT_DISGUISE_KEYS}


def prepare_front_disguise_rotation(repo: Path, production: Path) -> dict[str, object]:
    """Записать в front.yml новый набор имён маскировки; вернуть прежний."""
    front_path = production / "group_vars" / "front.yml"
    if not front_path.is_file():
        fail("FRONT не установлен: менять маскировку XHTTP негде")
    front_vars = load_yaml(front_path)
    if not front_vars.get("front_xhttp_disguise_enabled", True):
        fail("Маскировка XHTTP на FRONT выключена: менять нечего")
    previous = current_front_disguise(repo, front_vars)
    front_vars.update(new_front_disguise(previous))
    yaml_write(front_path, front_vars)
    return previous


def restore_file(path: Path, content: bytes | None) -> None:
    """Атомарно восстановить файл транзакции либо удалить созданный файл."""
    if content is None:
        path.unlink(missing_ok=True)
        return
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.rollback")
    secure_write(temporary, content)
    os.replace(temporary, path)


def bootstrap_key(
    host: str,
    user: str,
    port: int,
    password: str,
    public_key: Path,
    server_label: str,
) -> str:
    candidate = password
    argv = [
        require_command("sshpass"),
        "-e",
        require_command("ssh-copy-id"),
        "-i",
        str(public_key),
        "-p",
        str(port),
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ConnectionAttempts=1",
        "-o",
        "ServerAliveInterval=5",
        "-o",
        "ServerAliveCountMax=2",
        f"{user}@{host}",
    ]
    for attempt in range(1, 4):
        print(f"{server_label}: установка ключа для {user}@{host}:{port} (попытка {attempt}/3)...")
        environment = os.environ.copy()
        environment["SSHPASS"] = candidate
        try:
            result = subprocess.run(argv, check=False, env=environment, timeout=45)
        except subprocess.TimeoutExpired:
            print(
                f"{server_label} не ответил за 45 секунд. Проверьте доступность "
                f"TCP/{port} с управляющего сервера, UFW, Fail2Ban и firewall хостинга."
            )
            if attempt < 3:
                print(f"{server_label}: повтор подключения без повторного запроса пароля.")
                continue
            break
        if result.returncode == 0:
            print(f"{server_label}: вход по установленному ключу подготовлен.")
            return candidate
        if attempt < 3:
            print(
                f"{server_label} отклонил подключение. Проверьте текущий SSH-порт, "
                "пользователя и разрешение входа по паролю."
            )
            candidate = prompt_secret(
                f"Повторите пароль SSH {server_label} (ввод скрыт): "
            )
            if not candidate:
                fail(f"Пароль SSH {server_label} не может быть пустым")
    fail(
        f"Не удалось установить SSH-ключ на {server_label} ({user}@{host}:{port}). "
        "Проверьте доступ обычной командой ssh и настройку PasswordAuthentication на сервере. "
        "Если сервер пускает только по ключу, повторите команду и на вопрос о пароле нажмите Enter."
    )


def require_root_for_local_entry(repo: Path) -> None:
    """Остановить мастер сразу, если ENTRY ставится на этой машине не от root.

    Иначе об этом сказал бы только install_local_key: после всех вопросов
    мастера. С удалённым ENTRY установщик работает и от обычного пользователя.
    """
    if os.geteuid() != 0:
        fail(
            "ENTRY сервер на этой машине устанавливается от root, а установщик запущен обычным "
            f"пользователем. Запустите его так: sudo -H {shlex.quote(str(repo / 'deploy'))}"
        )


def install_local_key(user: str, public_key: Path) -> None:
    if os.geteuid() != 0:
        fail("Локальную установку ENTRY сервера необходимо запускать от root")
    account = pwd.getpwnam(user)
    ssh_dir = Path(account.pw_dir) / ".ssh"
    ssh_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    ssh_dir.chmod(0o700)
    authorized = ssh_dir / "authorized_keys"
    line = public_key.read_text(encoding="utf-8").strip()
    existing = authorized.read_text(encoding="utf-8") if authorized.exists() else ""
    if line not in existing.splitlines():
        with authorized.open("a", encoding="utf-8") as handle:
            # Файл без перевода строки в конце: ключ склеился бы с последним
            # ключом, и не работал бы ни тот, ни другой.
            if existing and not existing.endswith("\n"):
                handle.write("\n")
            handle.write(line + "\n")
    os.chown(ssh_dir, account.pw_uid, account.pw_gid)
    os.chown(authorized, account.pw_uid, account.pw_gid)
    authorized.chmod(0o600)


def check_ssh(host: str, user: str, port: int, private_key: Path) -> None:
    try:
        run(
            [
                require_command("ssh"),
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                "ConnectTimeout=10",
                "-o",
                "ConnectionAttempts=1",
                *SSH_ALIVE_OPTIONS,
                "-i",
                str(private_key),
                "-p",
                str(port),
                f"{user}@{host}",
                "true",
            ],
            timeout=SSH_CHECK_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        fail(
            f"Вход по SSH на {user}@{host}:{port} не ответил за {SSH_CHECK_TIMEOUT} с: соединение "
            "открылось и замерло. Проверьте сервер и связь с ним, затем повторите kalimera-deploy --resume"
        )


def ssh_host_key_name(host: str, port: int) -> str:
    """Имя, под которым ключ узла сервера записан в known_hosts."""
    return host if int(port) == 22 else f"[{host}]:{int(port)}"


def tunnel_ssh_options(host: str, port: int, tunnel_address: str) -> list[str]:
    """Параметры ssh для входа по адресу внутри туннеля.

    Соединение идёт на адрес туннеля, а ключ узла сверяется с тем, что записан
    для публичного адреса: это тот же сервер, и чужой под этим адресом не пройдёт.
    """
    if not tunnel_address:
        return []
    return ["-o", f"HostName={tunnel_address}", "-o", f"HostKeyAlias={ssh_host_key_name(host, port)}"]


def ssh_connection_works(
    host: str,
    user: str,
    port: int,
    private_key: Path,
    tunnel_address: str = "",
    reply: list[str] | None = None,
    only_this_key: bool = False,
) -> bool:
    """Проверить управляющий SSH без вывода диагностики и изменения сервера.

    reply - список, куда складывается ответ ssh и сервера: по нему вызывающий
    называет причину отказа. Без него ответ отбрасывается.

    only_this_key - серверу предлагается только названный ключ (IdentitiesOnly).
    Без этого ssh сначала предлагает ключи из ssh-agent: на новом сервере вход
    удался бы ключом владельца из агента, и управляющий ключ, которого на
    сервере нет, был бы принят за работающий.
    """
    stream = subprocess.DEVNULL if reply is None else subprocess.PIPE
    decoding = {} if reply is None else {"text": True, "encoding": "utf-8", "errors": "replace"}
    try:
        result = SESSION.run(
            [
                require_command("ssh"),
                "-o",
                "BatchMode=yes",
                *(("-o", "IdentitiesOnly=yes") if only_this_key else ()),
                "-o",
                # Через туннель ключ узла уже должен быть записан: новый не принимается.
                "StrictHostKeyChecking=yes" if tunnel_address else "StrictHostKeyChecking=accept-new",
                "-o",
                "ConnectTimeout=10",
                "-o",
                "ConnectionAttempts=1",
                *SSH_ALIVE_OPTIONS,
                *tunnel_ssh_options(host, port, tunnel_address),
                "-i",
                str(private_key),
                "-p",
                str(port),
                f"{user}@{host}",
                "true",
            ],
            check=False,
            stdout=stream,
            stderr=stream,
            timeout=SSH_CHECK_TIMEOUT,
            **decoding,
        )
    except subprocess.TimeoutExpired:
        # Сервер, вход на который замер, для запуска то же, что сервер без ответа.
        return False
    if reply is not None:
        reply.append((result.stdout or "") + (result.stderr or ""))
    return result.returncode == 0


def ssh_volume_check(
    host: str,
    user: str,
    port: int,
    private_key: Path,
    tunnel_address: str = "",
    size: int = ADDRESS_CHECK_BYTES,
) -> tuple[int, int]:
    """Сколько байт прошло по SSH от сервера и к серверу; в каждую сторону запрошено size.

    Сервер не меняется: он отдаёт нули и считает полученные байты. Соединение,
    которое замерло, ssh закрывает сам через 15 секунд тишины.
    """
    base = [
        require_command("ssh"), "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes" if tunnel_address else "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=10", "-o", "ConnectionAttempts=1",
        "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3",
        *tunnel_ssh_options(host, port, tunnel_address),
        "-i", str(private_key), "-p", str(port), f"{user}@{host}",
    ]
    received = sent = 0
    try:
        result = subprocess.run(
            [*base, f"head -c {int(size)} /dev/zero"], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=ADDRESS_CHECK_TIMEOUT, check=False,
        )
        received = len(result.stdout)
    except subprocess.TimeoutExpired as error:
        received = len(error.stdout or b"")
    except OSError:
        pass
    try:
        result = subprocess.run(
            [*base, "wc -c"], input=b"\0" * int(size),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=ADDRESS_CHECK_TIMEOUT, check=False,
        )
        counted = result.stdout.decode("ascii", "replace").strip()
        sent = int(counted) if counted.isdigit() else 0
    except (subprocess.TimeoutExpired, OSError):
        pass
    return received, sent


def volume_problem(received: int, sent: int, size: int = ADDRESS_CHECK_BYTES) -> str:
    """Что не прошло по объёму; пусто - объём проходит в обе стороны."""
    parts = []
    if received < size:
        parts.append(f"от сервера пришло {received} из {size} байт")
    if sent < size:
        parts.append(f"сервер получил {sent} из {size} байт")
    return "; ".join(parts)


def require_exit_address_usable(host: str, user: str, port: int, private_key: Path, label: str) -> None:
    """Остановить ввод нового EXIT, если к его адресу не проходит объём.

    Вызывается после первого входа на сервер и до первой записи в inventory:
    отказ оставляет каскад как был.
    """
    if not ADDRESS_CHECK_ENABLED:
        return
    print(f"Проверка адреса: {label} - объём по SSH в обе стороны...")
    problem = volume_problem(*ssh_volume_check(host, user, port, private_key))
    if not problem:
        print(f"Адрес {label} пропускает объём в обе стороны.")
        return
    fail(
        f"К адресу {host} ({label}) соединение открывается, но объём не проходит: {problem}. "
        "Так выглядит заморозка TCP к сети хостера или адрес, закрытый ещё с прежнего владельца: "
        "по такому адресу не пройдут ни deploy, ни запасной транспорт туннеля. Возьмите другой "
        "адрес или другого хостера (как проверить сеть хостера заранее: docs/standby-exit.md). "
        "Ввести сервер несмотря на это: добавьте ключ --no-address-check. Ничего не изменено."
    )


def remote_observed_ssh_source_ipv4(
    host: str,
    user: str,
    port: int,
    private_key: Path,
) -> str:
    """Получить реальный source IPv4 так, как его видит удалённый sshd.

    Значение интерфейса управляющей VPS может отличаться от адреса после SNAT.
    Ограничивать ключ ``from=`` безопасно только фактически наблюдаемым адресом.
    """
    try:
        result = subprocess.run(
            [
                require_command("ssh"),
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                "ConnectTimeout=10",
                "-o",
                "ConnectionAttempts=1",
                *SSH_ALIVE_OPTIONS,
                "-i",
                str(private_key),
                "-p",
                str(port),
                f"{user}@{host}",
                "printf '%s\\n' \"$SSH_CONNECTION\"",
            ],
            check=False,
            text=True,
            capture_output=True,
            timeout=SSH_CHECK_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        # Адрес не получен: вызывающий останавливает запуск, как при отказе ssh.
        return ""
    if result.returncode != 0:
        return ""
    fields = result.stdout.strip().split()
    if len(fields) != 4:
        return ""
    candidate = fields[0]
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return ""
    return candidate if isinstance(address, ipaddress.IPv4Address) and address.is_global else ""


def deferrable_host(group: str, variables: dict) -> bool:
    """Можно ли применить конфигурацию каскада без этого сервера.

    Без FRONT и без резервного EXIT основной путь трафика цел. ENTRY и основной
    EXIT - два его конца: без любого из них запуск не имеет смысла.
    """
    return group == "front" or (group == "exit" and variables.get("exit_standby") is True)


def exit_tunnel_addresses(production: Path, hosts_document: dict) -> dict[str, str]:
    """Адрес каждого EXIT внутри туннеля, как его видит ENTRY: {имя сервера: адрес}.

    Пусто, если запасной путь управления выключен (security_tunnel_management_enabled)
    или адрес туннеля в настройках ENTRY не задан.
    """
    exit_hosts = hosts_document.get("all", {}).get("children", {}).get("exit", {}).get("hosts", {})
    if not isinstance(exit_hosts, dict):
        return {}
    entry_path = production / "group_vars" / "entry.yml"
    all_path = production / "group_vars" / "all" / "main.yml"
    entry_vars = load_yaml(entry_path) if entry_path.is_file() else {}
    all_vars = load_yaml(all_path) if all_path.is_file() else {}
    found: dict[str, str] = {}
    keys = (
        "awg3_peer_tunnel_address",
        "entry_standby_exit_peer_tunnel_address",
        "entry_third_exit_peer_tunnel_address",
    )
    for name, key in zip(list(exit_hosts)[:3], keys):
        variables = exit_hosts[name] if isinstance(exit_hosts[name], dict) else {}
        enabled = variables.get(
            "security_tunnel_management_enabled", all_vars.get("security_tunnel_management_enabled", True)
        )
        if str(enabled).strip().lower() in ("false", "no", "0", "off"):
            continue
        address = str(entry_vars.get(key) or "").strip()
        if re.fullmatch(r"[0-9]{1,3}(\.[0-9]{1,3}){3}", address):
            found[str(name)] = address
    return found


def open_resting_tunnels() -> None:
    """Открыть туннель пути, который отдыхает в холодном резерве: иначе адрес внутри него не ответит."""
    if not EXIT_PATH_SCRIPT.is_file():
        return
    try:
        subprocess.run(
            [str(EXIT_PATH_SCRIPT), "check", "--hold", "180"], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def keep_resting_tunnels_open() -> None:
    """Держать открытым туннель пути в холодном резерве, пока идёт запуск через туннель.

    Во время применения туннели держит открытыми сам переключатель путей, но
    проверки после него (verify, очистка, резервная копия) идут уже без этой
    отметки: туннель пути, который не несёт трафик, закрылся бы посреди запуска.
    """
    if not EXIT_PATH_SCRIPT.is_file():
        return

    def refresh() -> None:
        while True:
            time.sleep(TUNNEL_HOLD_REFRESH_SECONDS)
            open_resting_tunnels()

    threading.Thread(target=refresh, name="kalimera-tunnel-hold", daemon=True).start()


def refuse_operations_with_tunnel(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """С ключом --via-tunnel выполняется только обычное применение; отказ до первой записи.

    Любая операция сначала записывает свои изменения в inventory и Vault. Если
    бы запуск через туннель отказал после этого, изменения остались бы
    неприменёнными, и следующий запуск через туннель отказывал бы уже из-за них.
    """
    others = sorted(
        action.option_strings[0]
        for action in parser._actions  # noqa: SLF001 - перечень параметров запуска
        if action.option_strings
        and action.dest not in VIA_TUNNEL_PLAIN_ARGUMENTS
        and getattr(args, action.dest, None) not in (None, False)
        and getattr(args, action.dest, None) != action.default
    )
    if others:
        fail(
            "С ключом --via-tunnel выполняется только обычное применение (kalimera-deploy --resume "
            "--via-tunnel): " + ", ".join(others) + " меняет inventory, а через туннель применяется "
            "только то, что уже применено целиком. Выполните операцию, когда публичный адрес EXIT "
            "ответит по SSH. Ничего не изменено."
        )


def forget_tunnel_config_deferral() -> None:
    """Снять отметку прошлого запуска: новую ставят роли, если конфигурация туннеля отложена и в этом."""
    try:
        TUNNEL_CONFIG_DEFERRED.unlink(missing_ok=True)
    except OSError:
        pass


def tunnel_config_deferred_notice() -> str:
    """Что сказать после запуска через туннель, если конфигурация туннеля изменилась и не применена.

    В отметке - что отложено: entry:ИНТЕРФЕЙС (роль ENTRY) и exit:СЕРВЕР (роль EXIT).
    """
    try:
        tokens = TUNNEL_CONFIG_DEFERRED.read_text(encoding="utf-8").split()
    except OSError:
        return ""
    sides = []
    for prefix, title in (("entry:", "на ENTRY"), ("exit:", "на EXIT")):
        names = sorted({token[len(prefix):] for token in tokens if token.startswith(prefix) and token != prefix})
        if names:
            sides.append(f"{title}: {', '.join(names[:4])}")
    if not sides:
        return ""
    return (
        "Конфигурация туннеля до EXIT в этом выпуске изменилась, но не установлена (" + "; ".join(sides) + "): "
        "этим EXIT управляли через сам туннель, и его перезапуск оборвал бы управление. "
        "Туннель работает на прежней конфигурации. Она применится обычным kalimera-deploy --resume, "
        "когда публичный адрес EXIT ответит по SSH."
    )


def write_tunnel_ssh_config(hosts_document: dict) -> None:
    """Направить Ansible на адреса внутри туннеля для серверов из TUNNEL_HOSTS.

    Inventory не меняется: ansible_host остаётся публичным адресом, по которому
    роли настраивают серверы. Меняется только то, куда ssh открывает соединение
    (HostName) и под каким именем сверяет ключ узла (HostKeyAlias). Настройка
    действует на этот запуск через ANSIBLE_SSH_ARGS; остальные параметры ssh -
    те же, что в ansible.cfg.
    """
    exit_hosts = hosts_document["all"]["children"]["exit"]["hosts"]
    lines: list[str] = []
    for name, address in TUNNEL_HOSTS.items():
        variables = exit_hosts[name]
        host, port = str(variables["ansible_host"]), int(variables["ansible_port"])
        lines += [f"Host {host}", f"    HostName {address}", f"    HostKeyAlias {ssh_host_key_name(host, port)}"]
    TUNNEL_SSH_CONFIG.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(TUNNEL_SSH_CONFIG, 0o600)
    os.environ["ANSIBLE_SSH_ARGS"] = (
        f"-F {TUNNEL_SSH_CONFIG} -o ControlMaster=auto -o ControlPersist=60s "
        "-o ServerAliveInterval=15 -o ServerAliveCountMax=4"
    )


# --- Запуск, остановленный проверкой доступа по SSH ---
#
# Проверка доступа идёт после записей в inventory: миграции нового выпуска и
# команды включения функций пишут раньше неё. Запуск, который она остановила, до
# серверов не дошёл, а inventory уже отличается от применённого. Проверка при
# этом сама называет ключ --skip-unreachable или --via-tunnel, но запуск с ним
# отказывал: «в inventory есть изменения, которые ещё не применены целиком».
# Поэтому остановленный запуск запоминает на контроллере отпечаток inventory,
# каким он его оставил. Запуск с ключом принимает такой inventory наравне с
# применённым: в нём нет ничего, кроме записей этого остановленного запуска.

STOPPED_RUN_NAME = "stopped-run.json"


def stopped_run_inventory(state_root: Path | None, plain_only: bool = False) -> str:
    """Отпечаток inventory, каким его оставил запуск, остановленный проверкой доступа.

    Пусто - отметки нет. plain_only - только отметка запуска без команд: через
    туннель применяется лишь то, что применил бы обычный kalimera-deploy --resume.
    """
    if state_root is None:
        return ""
    record = cascade_state.load_json(state_root / STOPPED_RUN_NAME) or {}
    if plain_only and record.get("plain") is not True:
        return ""
    return str(record.get("inventory") or "")


def forget_stopped_run(state_root: Path) -> None:
    """Запуск применён целиком: отметка остановленного запуска больше не нужна."""
    with contextlib.suppress(OSError):
        (state_root / STOPPED_RUN_NAME).unlink(missing_ok=True)


def replacement_goes_on_without(
    state_root: Path, production: Path, silent: list[str], current: str, refreshed: bool
) -> bool:
    """Примет ли запуск с ключом --skip-unreachable inventory прерванной замены сервера.

    Условия те же, что в require_deferral_allowed. Без них проверка доступа после
    прерванной замены EXIT или восстановления FRONT говорила, что без сервера
    конфигурация не применится, а запуск с ключом её применял: владелец в аварии
    не узнавал о выходе, который у него был.

    silent - серверы, которые не ответили: новый сервер замены пропустить нельзя.
    refreshed - этот запуск при выходе запишет в отметку о замене нынешний
    inventory (refreshes_replacement); иначе отметка должна уже совпадать с ним.
    """
    replacement = pending_replacement(state_root)
    if not replacement or replacement.get("host") in silent:
        return False
    if not (cascade_state.applied_revision(state_root) or {}).get("inventory"):
        return False
    if not refreshed and replacement.get("inventory") != current:
        return False
    # Переход SSH другого сервера замена не покрывает.
    children = load_yaml(production / "hosts.yml").get("all", {}).get("children", {})
    return not any(
        isinstance(variables, dict)
        and variables.get("security_allow_ssh_port_change", False)
        and name != replacement.get("host")
        for group in ("entry", "exit", "front")
        for name, variables in (children.get(group, {}).get("hosts", {}) or {}).items()
    )


def remember_stopped_run(
    state_root: Path,
    production: Path,
    inventory_at_start: str,
    deferrable: bool,
    plain: bool,
    silent: list[str] | None = None,
    replacement_refreshed: bool = False,
) -> tuple[bool, bool]:
    """Запомнить inventory, каким его оставил запуск, остановленный проверкой доступа.

    Отметка ставится, только если до запуска inventory был применён целиком либо
    оставлен таким же остановленным запуском: изменения прежней, прерванной
    операции применёнными не становятся. deferrable - в запуске нет операции,
    которая без сервера не выполняется (DEFERRAL_BLOCKING_FLAGS, замена сервера,
    команда обслуживания): её записи без сервера по-прежнему не применяются.

    Возвращает, примут ли нынешний inventory запуск с ключом --skip-unreachable и
    запуск через туннель: по этому ответу проверка доступа называет ключ или
    говорит, почему он не поможет. Запуск с ключом --skip-unreachable принимает и
    inventory прерванной замены сервера (silent, replacement_refreshed - для
    replacement_goes_on_without); отметка остановленного запуска для неё не нужна.
    """
    try:
        applied = cascade_state.inventory_is_applied(state_root, inventory_at_start)
        continued = bool(inventory_at_start) and inventory_at_start == stopped_run_inventory(state_root)
        current = cascade_state.inventory_digest(production)
        if deferrable and (applied or continued):
            if not applied:
                # Запуск поверх остановленного: без команд он, только если без команд оба.
                plain = plain and bool(stopped_run_inventory(state_root, plain_only=True))
            record = {"schema": 1, "inventory": current, "plain": bool(plain)}
            cascade_state.write_private(
                state_root / STOPPED_RUN_NAME, json.dumps(record, ensure_ascii=False, indent=2) + "\n"
            )
        # Те же условия, что проверят сторожа следующего запуска.
        settled = cascade_state.inventory_is_applied(state_root, current)
        replaced = replacement_goes_on_without(
            state_root, production, silent or [], current, replacement_refreshed
        )
        return (
            settled or replaced or current == stopped_run_inventory(state_root),
            settled or current == stopped_run_inventory(state_root, plain_only=True),
        )
    except Exception:  # noqa: BLE001 - отметка не должна менять причину остановки
        return True, True


def require_tunnel_allowed(
    args: argparse.Namespace,
    restoring: bool,
    hosts_document: dict,
    all_vars: dict,
    state_root: Path,
    inventory_at_start: str,
    production: Path | None = None,
) -> None:
    """Остановить запуск через туннель, если он может оставить EXIT без управления.

    Через туннель применяется только то, что самого туннеля не касается. Поэтому
    запрещены операции, которые меняют ключи, версии и состав серверов (любую
    операцию с этим ключом отклоняет ещё refuse_operations_with_tunnel, до первой
    записи), и запуск поверх inventory с неприменёнными изменениями: среди них
    могут быть новые ключи туннеля. Конфигурацию туннеля, которую меняет сам
    выпуск, роли ENTRY и EXIT в таком запуске не устанавливают.
    """
    names = ", ".join(sorted(TUNNEL_HOSTS))
    if not controller_runs_on_entry(hosts_document):
        fail("Ключ --via-tunnel работает только на ENTRY: адрес EXIT внутри туннеля виден только с него.")
    # Userspace-движок межсерверного канала ведёт конфигурацию туннеля отдельной
    # ролью: в ней отложения конфигурации нет, и запуск мог бы перезапустить туннель.
    for name in ("entry.yml", "exit.yml"):
        group_path = (production / "group_vars" / name) if production is not None else None
        if group_path is not None and group_path.is_file() and load_yaml(group_path).get("awg3_transit_enabled", False):
            fail(
                "Запуск через туннель работает только с kernel-модулем AmneziaWG. Межсерверный канал "
                "этого каскада на userspace-движке: его конфигурация туннеля в таком запуске не "
                "откладывается. Ничего не изменено."
            )
    blocking = [flag for flag, attribute in DEFERRAL_BLOCKING_FLAGS if getattr(args, attribute, False)]
    if restoring:
        blocking.append("--restore-entry")
    if blocking:
        fail(
            f"EXIT управляется через туннель ({names}): операция " + ", ".join(blocking) + " не "
            "выполняется - она меняет ключи, версии или состав серверов и может оборвать туннель, "
            "через который идёт управление. Ключ --via-tunnel годится только для обычного "
            "kalimera-deploy --resume. Ничего не изменено."
        )
    if ssh_transition_pending(hosts_document, all_vars):
        fail(
            f"EXIT управляется через туннель ({names}), а на серверах не завершён переход SSH: его "
            "этап меняет порт и ключи входа. Завершите его по публичному адресу. Ничего не изменено."
        )
    # Запуск без команд, остановленный проверкой доступа, записал только то, что
    # записал бы и этот запуск (миграции выпуска): такой inventory принимается.
    stopped = bool(inventory_at_start) and inventory_at_start == stopped_run_inventory(state_root, plain_only=True)
    if not cascade_state.inventory_is_applied(state_root, inventory_at_start) and not stopped:
        fail(
            f"EXIT управляется через туннель ({names}), а в inventory есть изменения, которые ещё не "
            "применены целиком (что это было: kalimera-deploy --journal). Среди них могут быть "
            "новые ключи туннеля: их применение оборвало бы управление. Ничего не изменено."
        )


def announce_tunnel_hosts() -> None:
    names = ", ".join(f"{name} ({address})" for name, address in sorted(TUNNEL_HOSTS.items()))
    print(
        f"Публичный адрес по SSH не отвечает, управление идёт через туннель: {names}. "
        "Конфигурация самого туннеля и общий MTU в этом запуске не меняются; если выпуск "
        "меняет конфигурацию туннеля, она будет отложена до запуска по публичному адресу."
    )
    cascade_state.OPERATION.note(f"через туннель: {', '.join(sorted(TUNNEL_HOSTS))}")


def verify_saved_inventory_access(
    hosts_document: dict,
    allow_deferred: bool = False,
    tunnel_addresses: dict[str, str] | None = None,
    allow_tunnel: bool = False,
    stopped: Callable[[list[str]], tuple[bool, bool]] | None = None,
) -> list[str]:
    """Не запускать resume и cleanup через уже недоступную учётную запись.

    Возвращает имена серверов, которые запуск пропустит. Список непуст только
    с allow_deferred (--skip-unreachable) и только если не ответили одни лишь
    резервный EXIT и FRONT; во всех остальных случаях запуск останавливается.

    tunnel_addresses - адреса EXIT внутри туннеля. EXIT, который не ответил по
    публичному адресу, проверяется по адресу внутри туннеля: с allow_tunnel
    (--via-tunnel) он записывается в TUNNEL_HOSTS и остаётся в запуске, без
    него запуск останавливается и называет этот ключ.

    stopped вызывается перед остановкой запуска: запуск запоминает, каким он
    оставил inventory, и отвечает, сработают ли после этого ключи
    --skip-unreachable и --via-tunnel (remember_stopped_run). Раньше ключ
    назывался всегда, и запуск с ним отказывал из-за записей этого же запуска.
    Вызов получает имена серверов, которые пропустил бы запуск с ключом: от них
    зависит, продолжится ли без сервера прерванная замена.
    """
    inaccessible: list[str] = []
    deferred: list[str] = []
    through_tunnel: list[str] = []
    resting_opened = False
    required_missing = False
    asked = 0
    silent_addresses: list[str] = []
    children = hosts_document["all"]["children"]
    for group in ("entry", "exit", "front"):
        for name, variables in children.get(group, {}).get("hosts", {}).items():
            if variables.get("ansible_connection") == "local":
                continue
            asked += 1
            private_key = Path(str(variables["ansible_ssh_private_key_file"]))
            answers = ssh_connection_works(
                str(variables["ansible_host"]),
                str(variables["ansible_user"]),
                int(variables["ansible_port"]),
                private_key,
            )
            frozen = ""
            if answers and group == "exit" and ADDRESS_CHECK_ENABLED:
                # Короткая команда прошла. Deploy передаёт по SSH мегабайты: если
                # соединение замирает после первых килобайт, он повис бы посреди работы.
                frozen = volume_problem(*ssh_volume_check(
                    str(variables["ansible_host"]),
                    str(variables["ansible_user"]),
                    int(variables["ansible_port"]),
                    private_key,
                ))
            if not answers or frozen:
                # Запасной путь: тот же сервер по адресу внутри туннеля.
                tunnel_address = (tunnel_addresses or {}).get(str(name), "") if group == "exit" else ""
                if tunnel_address:
                    if not resting_opened:
                        open_resting_tunnels()
                        resting_opened = True
                    if ssh_connection_works(
                        str(variables["ansible_host"]),
                        str(variables["ansible_user"]),
                        int(variables["ansible_port"]),
                        private_key,
                        tunnel_address,
                    ):
                        if allow_tunnel:
                            TUNNEL_HOSTS[str(name)] = tunnel_address
                            continue
                        through_tunnel.append(str(name))
                if not answers:
                    silent_addresses.append(str(variables["ansible_host"]))
                inaccessible.append(
                    f"{name}: {variables['ansible_user']}@{variables['ansible_host']}:"
                    f"{variables['ansible_port']}"
                    + (f" - отвечает, но объём не проходит ({frozen}): так выглядит заморозка TCP "
                       "к сети хостера; проверку отключает ключ --no-address-check" if frozen else "")
                )
                if deferrable_host(group, variables):
                    deferred.append(str(name))
                else:
                    required_missing = True
    if inaccessible and allow_deferred and not required_missing:
        return deferred
    if inaccessible:
        # Ключ называется, только если запуск с ним примет нынешний inventory.
        skip_works, tunnel_works = stopped(deferred) if stopped is not None else (True, True)
        hint = ""
        if deferred and not required_missing and skip_works:
            hint = (
                " Либо примените конфигурацию без этого сервера: "
                "kalimera-deploy --resume --skip-unreachable - он останется на прежней "
                "ревизии и получит нынешнюю при следующем запуске."
            )
        elif deferred and not required_missing:
            hint = (
                " Без этого сервера конфигурация сейчас не применится: запуск с ключом "
                "--skip-unreachable идёт только поверх inventory, применённого ко всем серверам "
                "целиком, а сейчас это не так (что применялось: kalimera-deploy --journal)."
            )
        elif allow_deferred:
            hint = (
                " Ключ --skip-unreachable пропускает только резервный EXIT и FRONT: без "
                "ENTRY или основного EXIT применять нечего."
            )
        if through_tunnel and tunnel_works:
            hint += (
                " По адресу внутри туннеля отвечает: " + ", ".join(through_tunnel) + ". Применить "
                "конфигурацию через туннель: kalimera-deploy --resume --via-tunnel (конфигурация "
                "самого туннеля при этом не меняется)."
            )
        elif through_tunnel:
            hint += (
                " По адресу внутри туннеля отвечает: " + ", ".join(through_tunnel) + ". Но запуск через "
                "туннель (--via-tunnel) идёт только поверх inventory, применённого целиком, а сейчас это "
                "не так: он откажет. Неприменённое применит обычный запуск, когда публичный адрес EXIT "
                "ответит по SSH."
            )
        # Один сервер молчит из-за себя, все сразу - скорее из-за ENTRY: с нового
        # адреса его не пускает ни один.
        if asked > 1 and len(silent_addresses) == asked and not through_tunnel and controller_runs_on_entry(
            hosts_document
        ):
            hint += (
                "\nНе ответил ни один сервер каскада. Если облако сменило публичный адрес ENTRY, причина в "
                "этом: войдите на каждый сервер со своего компьютера и выполните entry-address allow "
                f"НОВЫЙ_АДРЕС, затем на ENTRY - {ENTRY_MOVE_COMMAND}. Если адрес прежний, проверьте сеть "
                "самого ENTRY."
            )
        resting = quarantine_note(silent_addresses)
        fail(
            "Сохранённый управляющий SSH-канал недоступен:\n  - "
            + "\n  - ".join(inaccessible)
            + (f"\n{resting}" if resting else "")
            + "\nAnsible и аварийная очистка не запускались. "
            "Восстановите служебный ключ через консоль хостинга либо "
            "административный вход kalimera, затем повторите './deploy --resume'."
            + hint
        )
    return []


def deferred_limit() -> str:
    """Шаблон --limit для Ansible: все серверы, кроме отложенных."""
    return ":".join(["all", *(f"!{name}" for name in DEFERRED_HOSTS)])


def deferred_arguments() -> list[str]:
    """Аргументы ansible-playbook: запуск без отложенных серверов и с EXIT, управляемым через туннель."""
    arguments: list[str] = []
    if DEFERRED_HOSTS:
        arguments += [
            "--limit", deferred_limit(), "-e", json.dumps({"kalimera_deferred_hosts": list(DEFERRED_HOSTS)})
        ]
    if TUNNEL_HOSTS:
        # Роли ENTRY и EXIT останавливают запуск, если конфигурация туннеля до
        # такого сервера изменилась: её применение оборвало бы управление.
        arguments += ["-e", json.dumps({"kalimera_tunnel_managed_hosts": sorted(TUNNEL_HOSTS)})]
    return arguments


def recover_saved_admin_access(
    hosts_document: dict,
    hosts_path: Path,
    admin_user: str = "kalimera",
    root_login_finalized: bool = False,
) -> list[str]:
    """Исправить inventory, если root уже закрыт, а kalimera доступен.

    Финальная SSH-политика может успеть примениться непосредственно перед
    прерыванием deploy. Тогда новый сеанс root уже запрещён, хотя inventory
    ещё содержит промежуточного пользователя root. Менять канал можно только
    после отдельной успешной проверки того же ключа как ``kalimera``.
    """
    recovered: list[str] = []
    children = hosts_document["all"]["children"]
    for group in ("entry", "exit", "front"):
        for name, variables in children.get(group, {}).get("hosts", {}).items():
            if variables.get("ansible_connection") == "local":
                continue
            private_key_value = variables.get("ansible_ssh_private_key_file")
            host_value = variables.get("ansible_host")
            port_value = variables.get("ansible_port")
            if not private_key_value or not host_value or port_value is None:
                continue
            private_key = Path(str(private_key_value))
            host = str(host_value)
            current_user = str(variables.get("ansible_user", admin_user))
            current_port = int(port_value)
            current_login_expected = not (
                root_login_finalized and current_user == "root"
            )
            if current_login_expected and ssh_connection_works(
                host, current_user, current_port, private_key
            ):
                continue

            candidate_ports = [current_port]
            managed_port = int(variables.get("ssh_listen_port", current_port))
            if managed_port not in candidate_ports:
                candidate_ports.append(managed_port)
            recovered_port = next(
                (
                    port
                    for port in candidate_ports
                    if ssh_connection_works(host, admin_user, port, private_key)
                ),
                None,
            )
            if recovered_port is None:
                continue

            variables["ansible_user"] = admin_user
            variables["ansible_port"] = recovered_port
            variables["ansible_become"] = True
            variables["ansible_become_method"] = "sudo"
            variables["ansible_become_password"] = (
                "{{ vault_" + group + "_kalimera_password }}"
            )
            if recovered_port != current_port:
                variables["security_previous_ssh_port"] = current_port
                variables["security_allow_ssh_port_change"] = False
            recovered.append(name)

    if recovered:
        yaml_write(hosts_path, hosts_document)
        print(
            "Production inventory восстановлен через подтверждённый SSH-доступ "
            f"{admin_user}: " + ", ".join(recovered) + "."
        )
    return recovered


def refresh_saved_automation_sources(hosts_document: dict, hosts_path: Path) -> bool:
    """Актуализировать ``from=`` по уже проверенному управляющему SSH-сеансу."""
    changed = False
    observed_values: set[str] = set()
    children = hosts_document["all"]["children"]
    for group in ("entry", "exit", "front"):
        for name, variables in children.get(group, {}).get("hosts", {}).items():
            if variables.get("ansible_connection") == "local" or name in DEFERRED_HOSTS:
                continue
            # Сеанс через туннель приходит с адреса ENTRY внутри туннеля. Записать
            # его в inventory вместо публичного нельзя: сервер ограничил бы им и
            # ключи, и сам туннель. Остаётся сохранённый адрес.
            if name in TUNNEL_HOSTS:
                continue
            observed = remote_observed_ssh_source_ipv4(
                str(variables["ansible_host"]),
                str(variables["ansible_user"]),
                int(variables["ansible_port"]),
                Path(str(variables["ansible_ssh_private_key_file"])),
            )
            if not observed:
                fail(
                    f"{name} не подтвердил исходный IPv4 проверенного SSH-сеанса. "
                    "Конфигурация не изменялась."
                )
            observed_values.add(observed)
            saved = str(variables.get("security_automation_source_ipv4") or "")
            if entry_moved_unnoticed(hosts_path.parent, saved, observed):
                # Записать новый адрес только ключам мало: туннель и Xray на FRONT
                # остались бы с прежним, и запуск упал бы на последней проверке.
                fail(
                    f"Адрес ENTRY сменился: {name} видит его с {observed}, а в inventory {saved}. "
                    f"Переведите каскад на новый адрес: {ENTRY_MOVE_COMMAND}. Серверы не изменены."
                )
            if saved != observed:
                variables["security_automation_source_ipv4"] = observed
                changed = True
    if changed:
        yaml_write(hosts_path, hosts_document)
        print(
            "Production inventory обновлён: фактический IPv4 служебного SSH - "
            + ", ".join(sorted(observed_values))
            + "."
        )
    return changed


def require_operator_ssh_confirmation() -> None:
    print("\nПеред удалением старого SSH-порта откройте отдельный терминал на своём компьютере.")
    print("Проверьте вход пользователем kalimera по вашему закрытому ключу на всех активных серверах через новые SSH-порты.")
    print("Не подтверждайте этап, пока все независимые SSH-сеансы не открылись.")
    if not prompt_bool("Вход kalimera по административному ключу проверен на всех серверах", False):
        fail("Установка безопасно остановлена: старые SSH-порты сохранены, Fail2Ban не включён")


def show_front_deploy_state(production: Path) -> None:
    """Показать оператору выбранную топологию FRONT до изменения серверов."""
    hosts_path = production / "hosts.yml"
    front_path = production / "group_vars" / "front.yml"
    if not hosts_path.is_file():
        return
    hosts = load_yaml(hosts_path)
    front_hosts = (
        hosts.get("all", {})
        .get("children", {})
        .get("front", {})
        .get("hosts", {})
    )
    if not isinstance(front_hosts, dict) or not front_hosts:
        ui_panel(
            "FRONT И CDN",
            [
                "FRONT: не включён",
                "CDN: не используется",
                "Пользовательский VLESS: отсутствует",
            ],
            "yellow",
        )
        return
    front_vars = load_yaml(front_path) if front_path.is_file() else {}
    modes = front_vars.get("front_access_modes", ["direct"])
    mode_text = ", ".join(str(mode) for mode in modes)
    cdn_state = str(front_vars.get("front_cdn_state", "not_configured"))
    ui_panel(
        "FRONT И CDN",
        [
            f"FRONT: включён ({front_vars.get('front_active_id', 'front-1')})",
            f"Режимы доступа: {mode_text}",
            f"CDN: {cdn_state}",
            "VLESS: только через FRONT; прямой inbound ENTRY отключён",
        ],
        "cyan",
    )


def show_deployment_summary(production: Path) -> None:
    hosts = load_yaml(production / "hosts.yml")
    all_vars = load_yaml(production / "group_vars" / "all" / "main.yml")
    entry_vars = load_yaml(production / "group_vars" / "entry.yml")
    exit_vars = load_yaml(production / "group_vars" / "exit.yml")
    front_path = production / "group_vars" / "front.yml"
    front_vars = load_yaml(front_path) if front_path.is_file() else {}
    children = hosts["all"]["children"]
    entry = children["entry"]["hosts"]["entry-managed"]
    exit_node = children["exit"]["hosts"]["exit-managed"]
    front_nodes = children.get("front", {}).get("hosts", {})
    entry_public = str(entry_vars.get("entry_public_endpoint", entry["ansible_host"]))
    exit_public = str(exit_node["ansible_host"])
    proxy_enabled = bool(entry_vars.get("entry_ru_proxy_enabled", False))
    dot_items = entry_vars.get("entry_dot_upstreams", [])
    dot_summary = ", ".join(
        f"{item['address']} (TLS: {item['tls_name']})" for item in dot_items
    )
    doh_summary = (
        f"{entry_vars.get('entry_dns_doh_server')}"
        f"{entry_vars.get('entry_dns_doh_path')} "
        f"(TLS: {entry_vars.get('entry_dns_doh_tls_name')})"
    )
    clients_dir = Path.home() / ".local" / "share" / "awg-iac" / "production" / "clients"
    mtu_file = clients_dir.parent / "mtu.yml"
    client_files = sorted(clients_dir.glob("*.conf")) if clients_dir.is_dir() else []
    admin_user = str(all_vars.get("security_admin_user", "kalimera"))
    # Внешний порт профиля открыт, только пока у профиля есть клиенты: какие порты
    # открыты сейчас, показывает vpn-user list на ENTRY.
    port_note = "открыт, пока у профиля есть клиенты"

    access_rows: list[tuple[str, object]] = [
        (
            "SSH ENTRY",
            f"{admin_user}@{entry_public}:{entry['ansible_port']}",
        ),
        (
            "SSH EXIT",
            f"{admin_user}@{exit_public}:{exit_node['ansible_port']}",
        ),
        (
            "VPN-клиенты",
            f"{entry_public}:{entry_vars.get('entry_awg0_listen_port')}/UDP; {port_note}",
        ),
    ]
    if front_nodes:
        front_name, front_node = next(iter(front_nodes.items()))
        access_rows.append(
            (
                "SSH FRONT",
                f"{admin_user}@{front_node['ansible_host']}:{front_node['ansible_port']}",
            )
        )
        front_modes = ", ".join(front_vars.get("front_access_modes", ["direct"]))
        access_rows.append(
            (
                "VLESS FRONT",
                f"{front_modes}; CDN: {front_vars.get('front_cdn_state', 'not_configured')}",
            )
        )
    if entry_vars.get("entry_legacy_client_available", False):
        access_rows.append(
            (
                "Старые клиенты",
                f"{entry_public}:{entry_vars.get('entry_legacy_client_listen_port')}/UDP; "
                f"{port_note}",
            )
        )
    if entry_vars.get("entry_mobile_client_available", False):
        access_rows.append(
            (
                "Мобильные клиенты",
                f"{entry_public}:{entry_vars.get('entry_mobile_client_listen_port')}/UDP; "
                f"AWG 3.1; {port_note}",
            )
        )

    transit_label = (
        "AWG 3+ userspace"
        if entry_vars.get("awg3_transit_enabled", False)
        else "AmneziaWG kernel"
    )
    access_rows.append(
        (
            "Канал ENTRY–EXIT",
            f"{entry_vars.get('entry_exit_endpoint')} · {transit_label}",
        )
    )
    standby_node = children["exit"]["hosts"].get(STANDBY_EXIT_HOST)
    if isinstance(standby_node, dict):
        access_rows.insert(
            2,
            (
                "SSH резервного EXIT",
                f"{admin_user}@{standby_node['ansible_host']}:{standby_node['ansible_port']}",
            ),
        )
        access_rows.append(
            (
                "Канал до резервного EXIT",
                f"{entry_vars.get('entry_standby_exit_endpoint')} · {transit_label}",
            )
        )
    third_node = children["exit"]["hosts"].get(THIRD_EXIT_HOST)
    if isinstance(third_node, dict):
        access_rows.insert(
            3,
            (
                "SSH третьего EXIT",
                f"{admin_user}@{third_node['ansible_host']}:{third_node['ansible_port']}",
            ),
        )
        access_rows.append(
            (
                "Канал до третьего EXIT",
                f"{entry_vars.get('entry_third_exit_endpoint')} · {transit_label}",
            )
        )

    # Что включено сверх базового каскада. У выключенного назван флаг, которым оно
    # включается: значение короткое, чтобы перенос строки не разорвал флаг.
    masking = size_masking_state(production)
    signatures = set(signature_state(production).values())
    resilience_rows: list[tuple[str, object]] = [
        (
            "Резервный EXIT",
            f"{standby_node['ansible_host']}; учётные записи как на основном EXIT"
            if isinstance(standby_node, dict)
            else "нет · --enable-standby-exit",
        ),
        (
            "Третий EXIT",
            f"{third_node['ansible_host']}; учётные записи как на основном EXIT"
            if isinstance(third_node, dict)
            else ("нет · --enable-third-exit" if isinstance(standby_node, dict) else "нет"),
        ),
        (
            "Запасной транспорт",
            f"TLS по TCP/{all_vars.get('transit_tls_port', 443)}; закрыт, пока работает прямой"
            if all_vars.get("transit_tls_enabled")
            else "нет · --enable-fallback-transport",
        ),
        (
            "Третий транспорт",
            f"SSH по TCP/{all_vars.get('transit_ssh_port', TRANSIT_SSH_PORT)}; пробуется последним"
            if all_vars.get("transit_ssh_enabled")
            else ("нет · --enable-ssh-transport" if all_vars.get("transit_tls_enabled") else "нет"),
        ),
        (
            "Уход с теряющего пути",
            "включён" if entry_vars.get(LOSS_SWITCH_KEY) else "нет · --enable-loss-switch",
        ),
        (
            "Выбор пути",
            "самый быстрый и устойчивый"
            if entry_vars.get(FASTEST_PATH_KEY)
            else "обычный путь и резерв · --enable-fastest-path",
        ),
        (
            "Холодный резерв",
            (
                "только kernel-движок туннеля ENTRY-EXIT"
                if entry_vars.get("awg3_transit_enabled", False)
                else "туннель до EXIT без трафика закрыт между проверками"
                if cold_standby_wanted(all_vars)
                else "выключен · --enable-cold-standby"
            )
            if isinstance(standby_node, dict)
            else "нет · действует вместе с резервным EXIT",
        ),
        (
            "Маскировка размеров",
            "канал ENTRY–EXIT и mobile/AWG3+"
            if masking["transit"] and masking["mobile"]
            else "канал ENTRY–EXIT"
            if masking["transit"]
            else "нет · --enable-size-masking",
        ),
    ]
    if "quic" in signatures:
        resilience_rows.append(("Первый пакет I1", "QUIC-подобный · --enable-dns-signature"))
    elif signatures == {"dns"}:
        resilience_rows.append(("Первый пакет I1", "ответ DNS, свой у этой установки"))
    resilience_rows.append(
        (
            "Обратная проверка",
            (
                "EXIT, который не слышит ENTRY, отправляет ему запросы; итог: exit-path status"
                if all_vars.get(REVERSE_PROBE_KEY)
                else "нет · --enable-reverse-probe"
            )
            if isinstance(standby_node, dict)
            else "нет · нужен резервный EXIT",
        )
    )
    if proxy_enabled:
        resilience_rows.append(
            (
                "Автонастройка SOAX",
                "постоянная сессия с отступлением по шагам; состояние: soax-auto status"
                if entry_vars.get(SOAX_AUTO_KEY)
                else "нет · --enable-soax-auto",
            )
        )
        resilience_rows.append(
            (
                "Обход отказов SOAX",
                "сайт, которому SOAX отказывает, идёт напрямую с ENTRY; список: ru-proxy refused"
                if entry_vars.get(PROXY_REFUSAL_FALLBACK_KEY, True)
                else "нет · --enable-proxy-refusal-fallback",
            )
        )
    exit_warp_on = bool(all_vars.get(EXIT_WARP_KEY, False))
    resilience_rows.append(
        (
            "Выход через WARP",
            "на каждом EXIT; пока WARP неисправен, трафик идёт напрямую"
            if exit_warp_on
            else "нет · --enable-exit-warp",
        )
    )
    if exit_warp_on and all_vars.get(ZERO_TRUST_KEY, False):
        resilience_rows.append(
            (
                "Zero Trust для WARP",
                f"WireGuard через организацию {all_vars.get(ZERO_TRUST_TEAM_KEY, '')}; запасной - MASQUE",
            )
        )

    architecture_rows: list[tuple[str, object]] = [
        (
            "Основной маршрут",
            "VPN-клиент → ENTRY → EXIT → Cloudflare WARP → Интернет"
            if exit_warp_on
            else "VPN-клиент → ENTRY → EXIT → Интернет",
        ),
    ]
    if front_nodes:
        architecture_rows.append(
            (
                "VLESS-маршрут",
                "клиент → FRONT → отдельный REALITY backend ENTRY → EXIT/RU",
            )
        )
    proxy_selected = proxy_enabled and entry_vars.get("entry_ru_proxy_scope", "all") == "selected"
    if proxy_selected:
        # Область selected: через прокси идут только списки proxy-domain и
        # proxy-address, российские сети выходят напрямую с ENTRY.
        architecture_rows.extend(
            [
                ("RU-трафик", "VPN-клиент → WAN ENTRY → Интернет"),
                ("Через RU-прокси", "только списки proxy-domain и proxy-address → SOCKS5/TUN"),
                (
                    "RU DNS",
                    "российский DoT напрямую с ENTRY, включая имена proxy-domain",
                ),
            ]
        )
    elif proxy_enabled:
        architecture_rows.extend(
            [
                ("RU-трафик", "VPN-клиент → ENTRY → SOCKS5/TUN → Интернет"),
                ("RU DNS", f"DoH через прокси: {doh_summary}"),
            ]
        )
    else:
        # Без RU-прокси российские имена разрешает российский DoT прямо с ENTRY
        # (roles/entry_dns, entry_dns_ru_dot_enabled включён по умолчанию).
        ru_dot_items = entry_vars.get("entry_dns_ru_dot_upstreams") or []
        if not entry_vars.get("entry_dns_ru_dot_enabled", True):
            ru_dns_summary = "основной резолвер ENTRY по DoT"
        elif ru_dot_items:
            ru_dns_summary = "DoT напрямую с ENTRY: " + ", ".join(
                f"{item['address']} (TLS: {item['tls_name']})" for item in ru_dot_items
            )
        else:
            ru_dns_summary = "Yandex DoT напрямую с ENTRY"
        architecture_rows.extend(
            [
                ("RU-трафик", "VPN-клиент → WAN ENTRY → Интернет"),
                ("RU DNS", ru_dns_summary),
            ]
        )
    if all_vars.get("entry_dns_default_via_exit"):
        architecture_rows.append(
            ("Зарубежный DNS", "резолвер EXIT внутри туннеля; с ENTRY наружу запросы не уходят")
        )
    else:
        architecture_rows.append(
            ("Основной DNS", f"Unbound DoT: {dot_summary or 'не настроен'}")
        )
        resilience_rows.append(("Зарубежный DNS", "с ENTRY по DoT · --enable-dns-via-exit"))
    if any("--enable-" in str(value) for _label, value in resilience_rows):
        resilience_rows.append(("Включить", "kalimera-deploy --resume ФЛАГ"))

    security_rows = [
        (
            "UFW ENTRY",
            f"TCP/{entry['ansible_port']} SSH; "
            f"UDP/{entry_vars.get('entry_awg0_listen_port')} клиенты; "
            f"UDP/{entry_vars.get('entry_mobile_client_listen_port')} mobile/AWG3+ при включении; "
            f"UDP/{entry_vars.get('security_interserver_listen_port')} только от "
            f"{entry_vars.get('security_interserver_peer_ipv4')}",
        ),
        (
            "UFW EXIT",
            f"TCP/{exit_node['ansible_port']} SSH; "
            f"UDP/{exit_vars.get('security_interserver_listen_port')} только от "
            f"{exit_vars.get('security_interserver_peer_ipv4')}",
        ),
        (
            "Доступ SSH",
            f"только {admin_user}; root SSH отключён; автоматизация через sudo + Vault",
        ),
        ("Fail2Ban", "включён после подтверждения нового SSH-доступа"),
    ]
    if front_nodes:
        front_node = next(iter(front_nodes.values()))
        security_rows.append(
            (
                "UFW FRONT",
                f"TCP/{front_node['ansible_port']} SSH; TCP/80 ACME; TCP/443 VLESS",
            )
        )

    mtu_rows: list[tuple[str, object]] = []
    if entry_vars.get("awg3_transit_enabled", False):
        if mtu_file.is_file():
            mtu = load_yaml(mtu_file)
            mtu_rows.extend(
                [
                    ("Внешний PMTU", mtu.get("shared_outer_pmtu")),
                    ("MTU AWG 3+", mtu.get("transit_mtu")),
                    ("MTU клиентов", mtu.get("client_mtu")),
                    ("MTU old-клиентов", mtu.get("legacy_client_mtu")),
                    ("MTU mobile-клиентов", mtu.get("mobile_client_mtu")),
                ]
            )
        else:
            mtu_rows.append(
                ("MTU", "будет автоматически измерен в обоих направлениях")
            )

    file_rows: list[tuple[str, object]] = [
        ("Inventory", production),
        (
            "Пароль Vault",
            Path.home() / ".config" / "awg-iac" / "production-vault.pass",
        ),
    ]
    for path in client_files:
        file_rows.append(
            (
                f"Клиент {path.stem}",
                f"{path} · права {stat.S_IMODE(path.stat().st_mode):04o}",
            )
        )
    # Клиент, созданный установщиком, - обычный клиент vpn-user: его конфиг лежит
    # на ENTRY и выдаётся той же командой, что и у остальных.
    file_rows.append(("Конфиги клиентов", "на ENTRY: vpn-user list · vpn-user export ИМЯ"))

    print()
    ui_panel(
        "KALIMERAWG · ИТОГОВАЯ КОНФИГУРАЦИЯ",
        [
            "Установка завершена. Ниже показаны только безопасные данные.",
            "Закрытые ключи, PSK и содержимое клиентских конфигураций не выводятся.",
            "Одноразовые пароли следуют отдельным блоком после этой сводки.",
        ],
        "green",
    )
    ui_rows("ПОДКЛЮЧЕНИЯ", access_rows, "cyan")
    ui_rows("СХЕМА РАБОТЫ И DNS", architecture_rows, "magenta")
    ui_rows("УСТОЙЧИВОСТЬ К БЛОКИРОВКАМ", resilience_rows, "cyan")
    if mtu_rows:
        ui_rows("АВТОМАТИЧЕСКИ СОГЛАСОВАННЫЙ MTU", mtu_rows, "blue")
    ui_rows("ЗАЩИТА ВНЕШНИХ ИНТЕРФЕЙСОВ", security_rows, "yellow")
    ui_rows("ГОТОВЫЕ ФАЙЛЫ", file_rows, "green")
    ui_panel(
        "КОМАНДЫ ENTRY СЕРВЕРА",
        [
            "Состояние:  awg-health · server-audit · dns-status",
            "Клиенты:    vpn-user list/export/delete · vpn-user ИМЯ ПРОФИЛЬ · awg-old · awg-mobile",
            "Маршруты:   ru-domain · se-domain · entry-domain · ru-direct-ports",
            "Прокси/DNS: ru-proxy · ru-proxy-set · proxy-domain · proxy-address · dot-switch · doh-switch",
            "Система:    maintenance · update-all · f2b-reset",
            "Обновления: kalimera-updates · --update-amneziawg · --update-xray · --update-sing-box",
        ]
        + (
            ["Пути EXIT:  exit-path status · drill · transport-drill · speed"]
            if isinstance(standby_node, dict)
            else []
        ),
        "blue",
    )
    ui_panel(
        "КОМАНДЫ EXIT СЕРВЕРА",
        [
            "awg-health · server-audit · maintenance · update-all · обновление компонентов с управляющей машины · f2b-reset",
        ],
        "blue",
    )
    ui_panel(
        "СЛЕДУЮЩИЕ ШАГИ",
        [
            "1. Откройте новое SSH-соединение ко всем серверам из блока «ПОДКЛЮЧЕНИЯ».",
            "2. Выдайте конфиг первого клиента на ENTRY (vpn-user export ИМЯ) и импортируйте его в AmneziaWG.",
            "   Клиенты остальных устройств: vpn-user ИМЯ ПРОФИЛЬ. Порт профиля открыт, только пока у него есть клиенты.",
            "3. Проверьте handshake клиента и выполните awg-health --strict.",
            "Подсказки: kalimera-help · точный синтаксис: <команда> --help.",
        ],
        "green",
    )


# Счёт хода deploy: проценты и время до конца (scripts/lib/deploy_progress.py).
# Заводится перед первым запуском ansible-playbook и действует до конца процесса.
DEPLOY_PROGRESS: deploy_progress.DeployProgress | None = None

CLEAN_INSTALL_STAGES = [
    "audit.yml",
    "install:site.yml",
    "apply:site.yml",
    "verify.yml",
    "finalize-monitoring.yml",
    "verify.yml",
]
RESUME_STAGES = ["apply:site.yml", "verify.yml", "finalize-monitoring.yml", "verify.yml"]


def start_deploy_progress(stages: list[str], state_root: Path, hosts_path: Path) -> None:
    """Начать счёт хода deploy: план этапов и журнал времени прошлого deploy.

    Группы inventory передаются плагину, чтобы задачи play без серверов (FRONT в
    каскаде без FRONT) не входили в оценку. Ошибка здесь deploy не останавливает:
    без счёта он идёт как раньше.
    """
    global DEPLOY_PROGRESS
    try:
        children = load_yaml(hosts_path).get("all", {}).get("children", {})
        groups = [
            name for name, group in children.items()
            if isinstance(group, dict) and group.get("hosts")
        ]
        DEPLOY_PROGRESS = deploy_progress.DeployProgress(
            stages, state_root / deploy_progress.PROFILE_NAME, groups=groups
        )
        # Экран хода прячет курсор. Если установщик завершится посреди шага
        # (ошибка, Ctrl+C), терминал должен получить его обратно.
        atexit.register(release_progress_footer)
    except (OSError, AttributeError, TypeError, ValueError, yaml.YAMLError):
        DEPLOY_PROGRESS = None


def _raise_keyboard_interrupt(_number: int, _frame: object) -> None:
    raise KeyboardInterrupt


def deploy_marker_path(production: Path | None) -> Path:
    """Отметка идущего deploy на ENTRY: kalimera_deploy_marker_path из inventory, если
    его там переопределили, иначе путь по умолчанию роли health."""
    if production is not None:
        for name in ("all/main.yml", "entry.yml"):
            path = production / "group_vars" / name
            try:
                document = yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else None
            except (OSError, UnicodeDecodeError, yaml.YAMLError):
                document = None
            value = document.get("kalimera_deploy_marker_path") if isinstance(document, dict) else None
            if isinstance(value, str) and value.startswith("/") and "{{" not in value:
                return Path(value)
    return deploy_detach.DEPLOY_MARKER


def begin_protected_phase(production: Path | None = None) -> None:
    """Ответы получены, inventory записан: дальше deploy меняет серверы.

    С этого места обрыв SSH не прерывает deploy, а отсоединяет его: установщик
    доводит работу до конца, его вывод идёт в журнал, а ход и итог показывает
    kalimera-deploy --attach. Ansible-playbook и другие долгие программы идут в
    собственном сеансе; Ctrl+C и SIGTERM им передаёт установщик, и прерывание
    идёт прежним путём (возврат inventory, аварийная очистка). Вызывается после
    start_deploy_progress: экрану хода нужен тот же надзор.
    """
    tracker = DEPLOY_PROGRESS
    if tracker is not None:
        tracker.supervisor = SESSION
    SESSION.marker_path = deploy_marker_path(production)
    SESSION.enter_protected(
        lambda: DEPLOY_PROGRESS.log_path if DEPLOY_PROGRESS is not None else None
    )
    if stdin_is_terminal() and deploy_detach.over_ssh():
        print(deploy_detach.HINT)


def release_progress_footer() -> None:
    """Вернуть терминалу курсор при любом выходе из установщика."""
    tracker = DEPLOY_PROGRESS
    if tracker is not None:
        tracker.release_view()


def finish_deploy_progress() -> None:
    """Сообщить, сколько занял deploy, и закончить счёт."""
    global DEPLOY_PROGRESS
    tracker, DEPLOY_PROGRESS = DEPLOY_PROGRESS, None
    if tracker is not None:
        tracker.release_view()
    if tracker is not None and tracker.active and tracker.runs:
        print(tracker.summary())
        if tracker.log_path is not None:
            print(f"Полный вывод Ansible: {tracker.log_path} (в памяти, до перезагрузки сервера).")


def run_quiet_step(argv: list[str], title: str) -> bool:
    """Служебный запуск ansible-playbook после шагов deploy: на экране одна строка.

    Вывод Ansible идёт в журнал deploy, как у шагов. Раньше завершающая очистка
    печатала свои задачи прямо в терминал и уносила экран deploy вверх. False -
    экрана нет (вывод идёт не в терминал): вызывающий запускает команду как раньше.
    После обрыва связи с терминалом шаг тоже идёт в журнал, а итог печатается
    строкой без перерисовки.
    """
    if not SESSION.detached and not deploy_progress.live_view_supported(sys.stdout):
        return False
    tracker = DEPLOY_PROGRESS
    log_path = tracker.log_path if tracker is not None else None
    if log_path is None:
        log_path = SESSION.log_path
    if log_path is None:
        directory = deploy_progress.log_directory()
        log_path = deploy_progress.new_log_file(directory) if directory is not None else None
    if log_path is None:
        return False
    ui = kalimera_ui()
    painter = None if SESSION.detached else deploy_progress.LivePainter(sys.stdout)
    supervised = SESSION.protected
    SESSION.update(stage=title, percent=None, task="")
    started = time.monotonic()
    env = {**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORCE_COLOR": "0"}
    try:
        with open(log_path, "ab") as log:
            log.write(f"\n=== {title} ===\n".encode("utf-8"))
            log.flush()
            if supervised:
                process = SESSION.start(argv, env=env, stdout=log)
            else:
                process = subprocess.Popen(argv, env=env, stdout=log, stderr=subprocess.STDOUT)
            try:
                while process.poll() is None:
                    if painter is not None and SESSION.detached:
                        painter.cursor_hidden = False
                        painter = None
                        ui = kalimera_ui()
                    if painter is not None:
                        clock = deploy_progress.format_clock(time.monotonic() - started)
                        painter.paint([f"  {ui.paint('▶', 'title')} {ui.fit(title, ui.width - 12)} {ui.paint(clock, 'muted')}"])
                    if supervised:
                        SESSION.tick()
                    time.sleep(deploy_progress.VIEW_INTERVAL_SECONDS)
            except BaseException:
                if supervised:
                    SESSION.stop_child(process)
                raise
        took = deploy_progress.format_duration(time.monotonic() - started)
        if painter is not None and SESSION.detached:
            painter.cursor_hidden = False
            painter = None
            ui = kalimera_ui()
        # Итог шага остаётся на экране: он переносится, а не обрезается.
        if process.returncode == 0:
            chunks = ui.wrap(f"{title} · {took}", ui.width - 4)
            lines = [f"  {ui.paint('✓', 'OK')} {chunks[0]}"] + ["    " + chunk for chunk in chunks[1:]]
        else:
            lines = [
                "  " + ui.paint(chunk, "WARN") for chunk in ui.wrap(f"! {title}: не выполнено", ui.width - 2)
            ] + ["  " + ui.paint(chunk, "muted") for chunk in ui.wrap(f"Журнал: {log_path}", ui.width - 2)]
        if painter is not None:
            painter.paint(lines)
        else:
            for line in lines:
                print(line)
    finally:
        if painter is not None:
            painter.release()
    return True


class FinalReport:
    """Итог deploy одной рамкой внизу экрана.

    После последнего шага установщик печатает несколько отдельных сообщений:
    копия состояния контроллера, сколько занял deploy, где журнал, что именно
    сделано. В терминале они собираются и выводятся рамкой в общем стиле. Без
    терминала сообщения печатаются как раньше, строка за строкой.
    """

    # Итог с любой из этих отметок - жёлтый. Вторая строка добавлена позже: без неё
    # рамка оставалась зелёной при пропущенном сервере, отложенной конфигурации
    # туннеля, ключе API провайдера DNS, который не прошёл проверку, и когда копия
    # контроллера не создаётся вовсе. «Не создаётся» без уточнения отметкой не
    # служит: так сказано и в итоге подключения EXIT («отдельный пароль не создаётся»).
    TROUBLE = (
        "не обновлена", "не сохранена", "не создана", "не выполнено",
        "пропущен", "не установлена", "не прошёл проверку", "не проверен", "копия контроллера не создаётся",
    )

    def __init__(self) -> None:
        self.buffer: io.StringIO | None = None
        self.stream = None
        self.lines: list[str] | None = None
        # Без терминала сообщения печатаются строками, как раньше, а их копия
        # нужна файлу состояния deploy: kalimera-deploy --attach показывает итог.
        self.copy: io.StringIO | None = None
        self.plain: list[str] | None = None

    @classmethod
    def status_of(cls, lines: list[str]) -> str:
        return "WARN" if any(mark in line for line in lines for mark in cls.TROUBLE) else "OK"

    def begin(self) -> None:
        if self.buffer is not None or self.copy is not None:
            return
        if not color_output_enabled():
            if SESSION.protected:
                self.stream = sys.stdout
                self.copy = io.StringIO()
                sys.stdout = deploy_detach.Tee(self.stream, self.copy)
                atexit.register(self.restore)
            return
        self.stream = sys.stdout
        self.buffer = io.StringIO()
        sys.stdout = self.buffer
        # Установщик может остановиться до итога: терминал получает свой вывод обратно.
        atexit.register(self.restore)

    def restore(self) -> None:
        """Вернуть вывод в терминал; собранное, но не показанное печатается как есть."""
        self.stop()
        lines, self.lines = self.lines, None
        atexit.unregister(self.restore)
        if lines:
            SESSION.set_report("", self.status_of(lines), lines)
        for line in lines or []:
            print(line)

    def stop(self) -> bool:
        """Закончить сбор: дальнейший вывод идёт в терминал. False - сбор не вёлся."""
        copy, self.copy = self.copy, None
        if copy is not None:
            if isinstance(sys.stdout, deploy_detach.Tee) and sys.stdout.copy is copy:
                sys.stdout = self.stream
            atexit.unregister(self.restore)
            self.plain = [line.strip() for line in copy.getvalue().splitlines() if line.strip()]
            SESSION.set_report("", self.status_of(self.plain), self.plain)
            return False
        buffer, self.buffer = self.buffer, None
        if buffer is None:
            return self.lines is not None
        if sys.stdout is buffer:
            sys.stdout = self.stream
        self.lines = [line.strip() for line in buffer.getvalue().splitlines() if line.strip()]
        return True

    def emit(self, title: str) -> bool:
        """Показать рамку с собранными сообщениями: она последняя на экране."""
        lines, self.lines = self.lines, None
        plain, self.plain = self.plain, None
        if lines is None:
            if plain is not None:
                SESSION.set_report(title, self.status_of(plain), plain)
            return False
        atexit.unregister(self.restore)
        status = self.status_of(lines)
        SESSION.set_report(title, status, lines)
        ui = kalimera_ui()
        ui.out([""] + ui.box(status, title, lines))
        return True

    def add(self, line: str) -> None:
        """Дописать строку в итог после stop(): в рамку, в файл состояния deploy или,
        если итог не собирался, просто напечатать."""
        if self.lines is not None:
            self.lines.append(line)
            return
        if self.plain is not None:
            self.plain.append(line)
        print(line)

    def show(self, title: str) -> bool:
        """Закончить сбор и сразу показать рамку. False - сбор не вёлся."""
        if not self.stop():
            # Без терминала рамки нет; заголовок итога всё равно идёт в файл состояния.
            self.emit(title)
            return False
        return self.emit(title)


DEPLOY_FINAL = FinalReport()


def run_playbook(argv: list[str], kind: str) -> None:
    """Запустить ansible-playbook как этап deploy.

    Если счёт хода ведётся, запуск получает окружение с включённым плагином. В
    терминале шаг показывается экраном хода: шаги, текущая задача, серверы,
    последние изменения, процент и время; вывод Ansible при этом идёт в журнал.
    Без терминала плагин печатает проценты строками в потоке вывода.
    """
    tracker = DEPLOY_PROGRESS
    if tracker is None or not tracker.active:
        run(argv)
        return
    started = time.monotonic()
    finished = False
    try:
        code: int | None = None
        # После обрыва связи шаг тоже идёт через run_stage, но без экрана: вывод
        # Ansible - в журнал, ход шага - в файл состояния deploy.
        if deploy_progress.live_view_supported(sys.stdout) or SESSION.detached:
            code = tracker.run_stage(argv, kind, dict(os.environ), sys.stdout)
        if code is None:
            env = tracker.environment(dict(os.environ), kind)
            SESSION.update(stage=env.get(deploy_progress.ENV_LABEL, ""), percent=None, task="")
            run(argv, env=env)
        elif code != 0:
            fail(
                "Шаг deploy завершился с ошибкой; секретные данные не показаны. "
                f"Полный вывод Ansible: {tracker.log_path}"
            )
        finished = True
    except SystemExit:
        tracker.end(time.monotonic() - started, ok=False)
        raise
    finally:
        if finished:
            tracker.end(time.monotonic() - started)
        tracker.release_view()


def ansible(
    repo: Path,
    inventory: Path,
    vault_password: Path,
    playbook: str,
    extra_vars: dict[str, object] | None = None,
) -> None:
    argv = [
            require_command("ansible-playbook"),
            "-i",
            str(inventory),
            str(repo / playbook),
            "--vault-password-file",
            str(vault_password),
            "-e",
            "awg_adoption_mode=apply",
        ]
    for key, value in (extra_vars or {}).items():
        rendered = str(value).lower() if isinstance(value, bool) else str(value)
        argv.extend(["-e", f"{key}={rendered}"])
    argv.extend(deferred_arguments())
    argv.extend(front_restore_arguments())
    # Полное применение получает ревизию конфигурации: серверы записывают её в
    # начале и в конце site.yml (scripts/lib/cascade_state.py). Ревизия считается
    # перед каждым запуском: установщик мог изменить inventory в этом же прогоне.
    revision = cascade_state.OPERATION.revision() if playbook == "playbooks/site.yml" else None
    if revision is not None:
        for key, value in cascade_state.extra_vars(revision, cascade_state.OPERATION.run).items():
            argv.extend(["-e", f"{key}={value}"])
    run_playbook(argv, deploy_progress.stage_kind(playbook, extra_vars))
    if revision is not None:
        cascade_state.OPERATION.site_applied(revision)


# Операции, которые меняют сам отложенный сервер или общие с ним ключи: без
# него они оставили бы каскад с разными ключами на двух концах связи.
DEFERRAL_BLOCKING_FLAGS = (
    ("--update-components", "update_components"), ("--update-amneziawg", "update_amneziawg"),
    ("--update-xray", "update_xray"), ("--update-sing-box", "update_sing_box"),
    ("--rotate-front-disguise", "rotate_front_disguise"), ("--replace-front", "replace_front"),
    ("--commit-front-replacement", "commit_front_replacement"),
    ("--rollback-front-replacement", "rollback_front_replacement"), ("--replace-exit", "replace_exit"),
    ("--enable-standby-exit", "enable_standby_exit"), ("--disable-standby-exit", "disable_standby_exit"),
    ("--enable-third-exit", "enable_third_exit"), ("--disable-third-exit", "disable_third_exit"),
    ("--enable-front", "enable_front"), ("--enable-mobile", "enable_mobile"),
)


# Замена EXIT выполняется и без сервера, который не отвечает по SSH: она создаёт
# ключи только туннеля между ENTRY и новым сервером, общих с пропущенным сервером
# ключей не меняет, а сам заменяемый сервер пропустить нельзя - он новый и обязан
# отвечать. Иначе два погибших сервера не давали бы заменить ни один из них.
# Через туннель (--via-tunnel) замена по-прежнему не выполняется.
DEFERRAL_ALLOWED_FLAGS = frozenset({"--replace-exit"})


def refuse_blocking_flags(args: argparse.Namespace, restoring: bool, subject: str) -> None:
    blocking = [
        flag for flag, attribute in DEFERRAL_BLOCKING_FLAGS
        if getattr(args, attribute, False) and flag not in DEFERRAL_ALLOWED_FLAGS
    ]
    if restoring:
        blocking.append("--restore-entry")
    if blocking:
        fail(
            subject + " " + ", ".join(blocking) + " не выполняется: она меняет сам пропускаемый "
            "сервер или общие с ним ключи и версии. Верните сервер на связь и повторите команду "
            "без --skip-unreachable; ключ годится для обычного kalimera-deploy --resume и для "
            "включения и выключения функций. Ничего не изменено."
        )


def require_deferral_allowed(
    args: argparse.Namespace,
    restoring: bool,
    hosts_document: dict,
    all_vars: dict,
    state_root: Path,
    inventory_at_start: str,
) -> None:
    """Остановить запуск с отложенным сервером, если без него он небезопасен.

    Мало проверить ключи этой команды: изменения могли остаться в inventory от
    прежней операции - прерванной или остановленной из-за того же сервера
    (замена EXIT уже записала новые ключи туннеля). Поэтому запуск без сервера
    разрешён, только если inventory до этого запуска совпадал с последним
    применённым целиком, и только когда переход SSH на серверах завершён: его
    первый этап выключает Fail2Ban и ждёт входа на каждый сервер.
    """
    names = ", ".join(DEFERRED_HOSTS)
    refuse_blocking_flags(args, restoring, f"Не отвечает по SSH: {names}. Без этого сервера операция")
    # Замена EXIT или восстановление FRONT, начатые этим запуском или оставшиеся
    # от прерванного: новый сервер проходит переход SSH, а изменения в inventory
    # ещё не применены. И то и другое - сама замена, а не чужая незавершённая
    # операция.
    replacement = pending_replacement(state_root)
    if replacement and replacement.get("host") in DEFERRED_HOSTS:
        again = (
            "kalimera-deploy --resume --restore-front"
            if replacement.get("slot") == "front"
            else "kalimera-deploy --resume --replace-exit"
        )
        fail(
            f"Не отвечает по SSH: {names}. Это новый сервер, который ставится этой заменой: "
            "без него её не закончить. Проверьте сервер и повторите kalimera-deploy --resume "
            f"либо поставьте другой: {again}."
        )
    children = hosts_document.get("all", {}).get("children", {})
    foreign_transition = [
        name
        for group in ("entry", "exit", "front")
        for name, variables in (children.get(group, {}).get("hosts", {}) or {}).items()
        if isinstance(variables, dict)
        and variables.get("security_allow_ssh_port_change", False)
        and name != (replacement or {}).get("host")
    ]
    if ssh_transition_pending(hosts_document, all_vars) and (not replacement or foreign_transition):
        fail(
            f"Не отвечает по SSH: {names}. На серверах не завершён переход SSH (новый сервер или "
            "прерванная установка): его этап проверяет вход на каждый сервер, пропустить "
            "сервер нельзя. Верните сервер на связь и выполните kalimera-deploy --resume."
        )
    applied = cascade_state.applied_revision(state_root) or {}
    if not applied.get("inventory"):
        fail(
            f"Не отвечает по SSH: {names}. Контроллер ещё не записал, какая конфигурация применена "
            "ко всем серверам: это делает первый полный kalimera-deploy --resume с этим выпуском. "
            "До него пропускать сервер нельзя: неизвестно, что на нём стоит."
        )
    # Прерванная замена: inventory до этого запуска - тот, каким его оставил запуск
    # с заменой, то есть в нём нет ничего, кроме неё.
    continued = bool(replacement) and replacement.get("inventory") == inventory_at_start
    # Запуск, остановленный проверкой доступа, оставил в inventory записи команды,
    # которая и с ключом --skip-unreachable выполняется: проверка сама назвала этот
    # ключ, и запуск с ним применяет их так же, как применила бы сама команда.
    stopped = bool(inventory_at_start) and inventory_at_start == stopped_run_inventory(state_root)
    # Применённым считается и inventory, каким его оставил прошлый запуск после
    # последнего site.yml: свои отметки установщик дописывает уже после применения.
    if not cascade_state.inventory_is_applied(state_root, inventory_at_start) and not continued and not stopped:
        fail(
            f"Не отвечает по SSH: {names}. В inventory есть изменения, которые ещё не применены "
            "целиком (прерванная или остановленная операция; что это было: kalimera-deploy "
            "--journal). Среди них могут быть общие с этим сервером ключи, поэтому без него они "
            "не применяются. Верните сервер на связь и выполните kalimera-deploy --resume."
        )


def require_consented_deferral(state_root: Path, skip_by_flag: bool) -> None:
    """Остановить запуск, который пропустил бы сервер, о котором владельца не спрашивали.

    Без ключа --skip-unreachable сервер пропускается только с согласия, данного в
    вопросе замены, и оно относится к серверам, названным в этом вопросе (они
    записаны в отметке о замене). Если к началу применения замолчал ещё один,
    запуск без него молча не идёт. Новый сервер к этому времени уже записан в
    inventory, поэтому продолжает замену обычная команда с ключом.
    """
    if not DEFERRED_HOSTS or skip_by_flag:
        return
    agreed = set((pending_replacement(state_root) or {}).get("skip") or [])
    unasked = [name for name in DEFERRED_HOSTS if name not in agreed]
    if unasked:
        fail(
            f"Не отвечает по SSH ещё один сервер: {', '.join(unasked)}. Согласие продолжать без "
            "сервера относилось к другому. Новый сервер уже записан в inventory; продолжить без "
            "всех, кто не отвечает: kalimera-deploy --resume --skip-unreachable"
        )


def announce_deferred_hosts() -> None:
    """Сказать оператору, что запуск идёт без сервера, и записать это в журнал."""
    names = ", ".join(DEFERRED_HOSTS)
    message = (
        f"Сервер не отвечает по SSH и пропущен: {names}. Остальные серверы получают "
        "нынешнюю конфигурацию. Пропущенный остаётся на прежней ревизии; если в этом "
        "запуске меняются общие с ним параметры, связь с ним заработает только после его "
        "обновления. Когда он вернётся: kalimera-deploy --resume. До тех пор cascade-check "
        "показывает, что его ревизия не сверена или отстаёт."
    )
    print(message)
    cascade_state.OPERATION.note(f"отложен: {names}")


def incomplete_deploy(deferred_notice: str) -> tuple[str, list[str]]:
    """Чего запуск не сделал: заголовок итога и его строки. Пустой заголовок - запуск полный.

    Объявление о пропущенном сервере печатается до экрана хода, а строка об
    отложенной конфигурации туннеля печаталась до начала итога: в рамку и в
    kalimera-deploy --attach они не попадали. Итог такого запуска говорил «каскад
    настроен и проверен», и по нему нельзя было понять, что сервер остался на
    прежней ревизии и нужен ещё один запуск.
    """
    parts: list[str] = []
    lines: list[str] = []
    if DEFERRED_HOSTS:
        names = ", ".join(DEFERRED_HOSTS)
        parts.append(f"без {names}")
        lines.append(
            f"Сервер пропущен и остался на прежней ревизии: {names}. Когда он ответит по SSH, "
            "выполните kalimera-deploy --resume."
        )
    if deferred_notice:
        parts.append("конфигурация туннеля отложена")
        lines.append(deferred_notice)
    return ("deploy завершён не полностью: " + "; ".join(parts) if parts else ""), lines


def operation_journal_enabled(production: Path) -> bool:
    """Ведётся ли журнал операций: выключатель kalimera_operation_journal в group_vars/all."""
    path = production / "group_vars" / "all" / "main.yml"
    if not path.is_file():
        return True
    try:
        value = load_yaml(path).get("kalimera_operation_journal", True)
    except (OSError, ValueError, AttributeError, yaml.YAMLError):
        return True
    return value is not False


def mtu_raise_notice(mtu_result: Path) -> str:
    """Строка о том, что путь между серверами позволяет MTU больше действующего; иначе пусто."""
    try:
        values = yaml.safe_load(mtu_result.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return ""
    if not isinstance(values, dict):
        return ""
    try:
        measured = int(values.get("measured_transit_mtu") or 0)
        applied = int(values.get("transit_mtu") or 0)
    except (TypeError, ValueError):
        return ""
    if applied <= 0 or measured <= applied:
        return ""
    return (
        f"Путь между серверами сейчас позволяет MTU {measured}, действует {applied}: сам MTU вверх не "
        "меняется, чтобы не перезапускать интерфейсы AmneziaWG без нужды. Поднять: "
        "kalimera-deploy --resume --raise-mtu"
    )


def show_operation_journal(state_root: Path) -> None:
    """kalimera-deploy --journal: ревизия каскада, история inventory и операции."""
    lines = cascade_state.journal_lines(state_root)
    ui = deploy_progress.KalimeraUi()
    if not ui.fancy:
        print("\n".join(lines))
        return
    out = ui.header("журнал операций", "контроллер")
    applied = cascade_state.applied_revision(state_root)
    saved = cascade_state.history(state_root)
    out += ui.section("РЕВИЗИЯ КАСКАДА")
    if applied:
        out += ui.rows([
            ("Ревизия", str(applied.get("id", "")), "OK"),
            ("Версия проекта", str(applied.get("version", "")) or "неизвестна", ""),
            ("Применена", str(applied.get("applied", "")), ""),
            ("История inventory", f"копий: {len(saved)}"
             + (f" · {Path(saved[-1]['path']).parent}" if saved else ""), ""),
        ])
    else:
        out += ui.note("OFF", "ещё не записана: её запишет первый полный deploy")
    items = cascade_state.operations(cascade_state.read_journal(state_root))[-20:]
    out += ui.section("ОПЕРАЦИИ", "последние внизу")
    if not items:
        out += ui.note("OFF", "операций в журнале нет")
    marks = {"ok": "OK", "failed": "FAIL", "interrupted": "WARN", "": "WARN"}
    for item in items:
        outcome = cascade_state.OUTCOMES.get(item["outcome"], item["outcome"])
        parts = [item["started"] or "?", outcome]
        if item["seconds"] is not None:
            parts.append(f"{item['seconds'] // 60} мин {item['seconds'] % 60} с")
        if item["after"] and item["after"] != item["before"]:
            parts.append(f"ревизия {item['before'] or 'нет'} -> {item['after']}")
        out += ui.note(marks.get(item["outcome"], "INFO"), " · ".join(parts))
        out += ["      " + ui.paint(" ".join(item["arguments"]) or "(без аргументов)", "strong")]
        if item["message"]:
            out += ["      " + ui.paint("причина: " + item["message"], "muted")]
        for note in item["notes"]:
            out += ["      " + ui.paint(note, "muted")]
    ui.out(out)


def ssh_transition_pending(hosts_document: dict, all_vars: dict) -> bool:
    """Предстоит ли первый этап установки: смена SSH-порта или переход на kalimera."""
    children = hosts_document.get("all", {}).get("children", {})
    port_change = any(
        isinstance(variables, dict) and variables.get("security_allow_ssh_port_change", False)
        for group in ("entry", "exit", "front")
        for variables in (children.get(group, {}).get("hosts", {}) or {}).values()
    )
    return port_change or bool(
        all_vars.get("security_manage_admin_account", False)
        and not all_vars.get("security_finalize_admin_access", False)
    )


def complete_ssh_transition(
    repo: Path,
    hosts_path: Path,
    vault_password: Path,
    hosts_document: dict,
    mtu_result: Path,
    awg_package_lock: Path,
) -> bool:
    children = hosts_document["all"]["children"]
    managed_hosts = tuple(
        (group, name)
        for group in ("entry", "exit", "front")
        for name in children.get(group, {}).get("hosts", {})
    )
    transitioning = []
    for group, name in managed_hosts:
        variables = children[group]["hosts"][name]
        if variables.get("security_allow_ssh_port_change", False):
            transitioning.append((group, name, variables))

    all_vars_path = hosts_path.parent / "group_vars" / "all" / "main.yml"
    all_vars = load_yaml(all_vars_path)
    admin_transition_pending = bool(
        all_vars.get("security_manage_admin_account", False)
        and not all_vars.get("security_finalize_admin_access", False)
    )

    if not transitioning and not admin_transition_pending:
        return False

    print("Продолжается переход SSH: временно работают старый и новый порты...")
    ansible(
        repo,
        hosts_path,
        vault_password,
        "playbooks/site.yml",
        {
            "awg_enable_fail2ban": False,
            "awg_health_run_during_deploy": False,
            "awg_telegram_monitor_start_immediately": False,
            "awg_prepare_apt": True,
            "awg_restore_apt": False,
            "awg_mtu_controller_result_path": str(mtu_result),
            "awg_package_controller_lock_path": str(awg_package_lock),
        },
    )

    transitioning_names = {name for _group, name, _variables in transitioning}
    admin_user = str(all_vars.get("security_admin_user", "kalimera"))
    for group, name in managed_hosts:
        # Сервер, пропущенный в этом запуске (замена EXIT без сервера, который не
        # отвечает), в переходе не участвовал: вход на нём прежний, и запись о
        # нём в inventory не меняется.
        if name in DEFERRED_HOSTS:
            continue
        variables = children[group]["hosts"][name]
        local_connection = variables.get("ansible_connection") == "local"
        if (admin_transition_pending or name in transitioning_names) and not local_connection:
            check_ssh(
                str(variables["ansible_host"]),
                admin_user,
                int(variables["ssh_listen_port"]),
                Path(str(variables["ansible_ssh_private_key_file"])),
            )
        elif (admin_transition_pending or name in transitioning_names) and local_connection:
            print(
                f"{name}: локальный Ansible-канал уже проверен; "
                "SSH root через loopback не используется."
            )
        if name in transitioning_names:
            current = int(variables["ansible_port"])
            variables["ansible_port"] = int(variables["ssh_listen_port"])
            variables["security_allow_ssh_port_change"] = False
            variables["security_previous_ssh_port"] = current
        if all_vars.get("security_manage_admin_account", False):
            variables["ansible_user"] = admin_user
            variables["ansible_become"] = True
            variables["ansible_become_method"] = "sudo"
            variables["ansible_become_password"] = (
                "{{ vault_" + group + "_kalimera_password }}"
            )

    require_operator_ssh_confirmation()
    all_vars["security_finalize_admin_access"] = True
    yaml_write(all_vars_path, all_vars)
    yaml_write(hosts_path, hosts_document)
    if all_vars.get("security_manage_admin_account", False):
        remove_bootstrap_become_passwords(hosts_path.parent, vault_password)
    return True


CASCADE_CHECK_PATH = Path("/usr/local/sbin/cascade-check")
CASCADE_VERIFY_UNIT = "kalimera-cascade-verify"
CASCADE_VERIFY_SCRIPT = Path("/usr/local/libexec/kalimera-cascade-verify")
CASCADE_VERIFY_DIR = Path("/var/lib/kalimera/cascade-reboot")
DEFAULT_MAINTENANCE_CALENDAR = "*-*-* 05:20:00"
MAINTENANCE_TIME_RE = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]")


def maintenance_calendar(time_value: str, zone: str) -> str:
    """Календарное выражение systemd для ночного обслуживания в часовом поясе zone."""
    if not MAINTENANCE_TIME_RE.fullmatch(time_value):
        fail(f"Время указывается как ЧЧ:ММ, например 02:20; получено: {time_value!r}")
    try:
        zoneinfo.ZoneInfo(zone)
    except (KeyError, ValueError):
        fail(f"Неизвестный часовой пояс: {zone!r}; например Asia/Manila или Europe/Moscow")
    return f"*-*-* {time_value}:00 {zone}"


def maintenance_show(production: Path) -> str:
    all_vars_path = production / "group_vars" / "all" / "main.yml"
    if not all_vars_path.is_file():
        fail("Не найдены групповые переменные production inventory")
    value = load_yaml(all_vars_path).get("awg_maintenance_calendar", DEFAULT_MAINTENANCE_CALENDAR)
    return str(value)


def set_maintenance_calendar(production: Path, calendar: str) -> str:
    """Записать время обслуживания в групповые переменные и вернуть прежнее значение."""
    all_vars_path = production / "group_vars" / "all" / "main.yml"
    if not all_vars_path.is_file():
        fail("Не найдены групповые переменные production inventory")
    all_vars = load_yaml(all_vars_path)
    previous = str(all_vars.get("awg_maintenance_calendar", DEFAULT_MAINTENANCE_CALENDAR))
    all_vars["awg_maintenance_calendar"] = calendar
    yaml_write(all_vars_path, all_vars)
    return previous


def cascade_reboot_plan(hosts_document: dict) -> list[str]:
    """Порядок перезагрузки: FRONT, затем EXIT, затем ENTRY.

    ENTRY идёт последним: его перезагрузка обрывает этот процесс, поэтому после
    неё проверку выполняет отдельный юнит systemd.
    """
    children = hosts_document["all"]["children"]
    order: list[str] = []
    if (children.get("front") or {}).get("hosts"):
        order.append("front")
    exit_hosts = (children.get("exit") or {}).get("hosts") or {}
    if len(exit_hosts) > 1:
        # С резервным EXIT серверы группы перезагружаются по одному: сначала
        # резервный, затем основной. Пока один из них загружается, зарубежный
        # трафик идёт через другой.
        standby = [
            name for name, values in exit_hosts.items()
            if isinstance(values, dict) and values.get("exit_standby")
        ]
        order.extend(standby + [name for name in exit_hosts if name not in standby])
    elif exit_hosts:
        order.append("exit")
    return [*order, "entry"]


# Сколько ждать cascade-check после перезагрузки сервера; столько же ждёт
# read_cascade_rows. Без срока зависшая проверка оставляла cascade-reboot и
# еженедельное окно ждать бессрочно: каскад перезагружен наполовину, блокировка
# deploy занята, пока процесс не снимут вручную.
CASCADE_CHECK_TIMEOUT_SECONDS = 900


def run_cascade_check() -> subprocess.CompletedProcess[str]:
    if not CASCADE_CHECK_PATH.is_file():
        fail("cascade-check не установлен на ENTRY; сначала выполните kalimera-deploy --resume")
    try:
        return subprocess.run(
            [str(CASCADE_CHECK_PATH)], capture_output=True, text=True, check=False,
            timeout=CASCADE_CHECK_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        # Проверка, которая не ответила, - отказ проверки (код 1), а не повод ждать
        # дальше. Признак timed_out отличает её от проверки, которая нашла ошибки.
        result = subprocess.CompletedProcess(
            [str(CASCADE_CHECK_PATH)],
            1,
            f"FAIL cascade-check не завершился за {CASCADE_CHECK_TIMEOUT_SECONDS} с: проверка зависла\n",
            "",
        )
        result.timed_out = True
        return result


def cascade_check_ok(result: subprocess.CompletedProcess[str]) -> bool:
    """Код 0 - OK, 3 - WARN (каскад работает). Код 1 - FAIL."""
    return result.returncode in (0, 3)


def cascade_problems(output: str) -> list[str]:
    """Строки FAIL и WARN из отчёта cascade-check."""
    return [line.strip() for line in output.splitlines() if re.match(r"\s*(FAIL|WARN)\s", line)]


def wait_for_cascade(attempts: int = 12, delay_seconds: int = 30) -> bool:
    """Дождаться, пока каскад полностью отвечает: туннели после загрузки поднимаются не сразу.

    При неудаче выводит строки FAIL и WARN, чтобы ошибки были видны в терминале.
    """
    result = None
    for attempt in range(1, attempts + 1):
        result = run_cascade_check()
        if cascade_check_ok(result):
            print(f"cascade-check после перезагрузки: код {result.returncode} (попытка {attempt})")
            return True
        # Зависшая проверка не повторяется: каждая попытка держала бы блокировку
        # deploy ещё на весь срок.
        if getattr(result, "timed_out", False) is True:
            break
        if attempt < attempts:
            time.sleep(delay_seconds)
    problems = cascade_problems(result.stdout) if result is not None else []
    print("cascade-check после перезагрузки нашёл ошибки:")
    for line in problems or ["FAIL отчёт cascade-check не прочитан"]:
        print(f"  {line}")
    return False


def cascade_verify_script() -> str:
    return textwrap.dedent(
        f"""\
        #!/bin/sh
        # Создано cascade-reboot: проверка каскада после перезагрузки ENTRY.
        set -u
        sleep 120
        mkdir -p {CASCADE_VERIFY_DIR}
        # Туннели и хранилище секретов поднимаются не сразу: проверка повторяется,
        # пока не пройдёт, но не дольше десяти минут.
        deadline=$(( $(date +%s) + 600 ))
        while :; do
            {CASCADE_CHECK_PATH} > {CASCADE_VERIFY_DIR}/last-verify.tmp 2>&1
            rc=$?
            if [ "$rc" -eq 0 ] || [ "$rc" -eq 3 ] || [ "$(date +%s)" -ge "$deadline" ]; then
                break
            fi
            sleep 30
        done
        {{
            cat {CASCADE_VERIFY_DIR}/last-verify.tmp
            echo "rc=$rc"
        }} > {CASCADE_VERIFY_DIR}/last-verify.txt
        rm -f {CASCADE_VERIFY_DIR}/last-verify.tmp
        # Перезагрузку начала автоматика: она сообщает итог, а после неудачи
        # останавливается до команды cascade-reboot auto on.
        if [ -e {AUTO_PENDING_FILE} ]; then
            rm -f {AUTO_PENDING_FILE}
            now="$(date -u '+%Y-%m-%d %H:%M UTC')"
            if [ "$rc" -eq 0 ] || [ "$rc" -eq 3 ]; then
                printf '%s\\n' "$now: выполнена, каскад исправен" > {AUTO_STATUS_FILE}
                {TELEGRAM_NOTIFIER_PATH} --notify "AWG ENTRY: автоматическая перезагрузка каскада завершена; каскад исправен" >/dev/null 2>&1 || true
            else
                reason="после перезагрузки ENTRY каскад не прошёл проверку: cascade-check"
                printf '%s\\n' "$now: $reason" > {AUTO_BLOCK_FILE}
                printf '%s\\n' "$now: остановлена - $reason" > {AUTO_STATUS_FILE}
                {TELEGRAM_NOTIFIER_PATH} --notify "AWG ENTRY: автоматическая перезагрузка каскада остановлена
        $reason
        Возобновить после устранения причины: cascade-reboot auto on" >/dev/null 2>&1 || true
            fi
        fi
        systemctl disable {CASCADE_VERIFY_UNIT}.service >/dev/null 2>&1 || true
        exit 0
        """
    )


def cascade_verify_unit() -> str:
    return textwrap.dedent(
        f"""\
        [Unit]
        Description=Проверка каскада KalimeraWG после перезагрузки ENTRY
        Wants=network-online.target
        After=network-online.target

        [Service]
        Type=oneshot
        # По умолчанию systemd снимает oneshot через 90 с, а проверка после загрузки
        # ждёт 120 с и повторяется до десяти минут: без этого она всегда обрывалась
        # до записи результата.
        TimeoutStartSec=1800
        ExecStart={CASCADE_VERIFY_SCRIPT}

        [Install]
        WantedBy=multi-user.target
        """
    )


def schedule_entry_reboot() -> None:
    """Запланировать перезагрузку ENTRY; при загрузке он сам проверит каскад."""
    CASCADE_VERIFY_SCRIPT.parent.mkdir(parents=True, exist_ok=True)
    CASCADE_VERIFY_SCRIPT.write_text(cascade_verify_script(), encoding="utf-8")
    CASCADE_VERIFY_SCRIPT.chmod(0o755)
    unit_path = Path("/etc/systemd/system") / f"{CASCADE_VERIFY_UNIT}.service"
    unit_path.write_text(cascade_verify_unit(), encoding="utf-8")
    unit_path.chmod(0o644)
    (CASCADE_VERIFY_DIR / "last-verify.txt").unlink(missing_ok=True)
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", f"{CASCADE_VERIFY_UNIT}.service"])
    run(
        [
            "systemd-run",
            "--on-active=15",
            f"--unit=kalimera-cascade-reboot-{int(time.time())}",
            "/bin/systemctl",
            "reboot",
        ]
    )


BOOT_ID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# Больше, чем Ansible сам может прождать: соединение до 30 секунд (timeout в
# ansible.cfg) и приглашение sudo до 32. При 60 команду на нагруженном сервере
# обрывали раньше, чем Ansible успевал ответить, и перезагрузка считалась не
# назначенной, хотя сервер мог её уже принять.
ADHOC_TIMEOUT_SECONDS = 90


def ansible_adhoc(
    repo: Path,
    hosts_path: Path,
    vault_password: Path,
    group: str,
    module: str,
    module_args: str,
    *,
    become: bool = False,
    oneline: bool = True,
    timeout: int = ADHOC_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[str] | None:
    """Короткая команда Ansible на группе с ограничением по времени.

    Модуль reboot ждёт сервер внутри Ansible и мог зависнуть без сообщения. Здесь
    каждый вызов ограничен по времени: при отсутствии ответа возвращается None.
    oneline=False оставляет вывод команды построчным, с табуляциями как есть.
    """
    argv = [
        require_command("ansible"),
        "-i",
        str(hosts_path),
        group,
        "-m",
        module,
        "-a",
        module_args,
        "--vault-password-file",
        str(vault_password),
    ]
    if oneline:
        argv.insert(4, "-o")
    if become:
        argv.append("-b")
    try:
        return SESSION.run(
            argv,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
            cwd=str(repo),
        )
    except subprocess.TimeoutExpired:
        return None


def read_boot_id(repo: Path, hosts_path: Path, vault_password: Path, group: str) -> str | None:
    """Идентификатор текущей загрузки сервера; он меняется после каждой перезагрузки."""
    result = ansible_adhoc(
        repo, hosts_path, vault_password, group, "command", "cat /proc/sys/kernel/random/boot_id"
    )
    if result is None:
        return None
    output = result.stdout + result.stderr
    if "Permission denied" in output:
        # Повторять неверный ключ нельзя: каждая неудачная попытка идёт в Fail2Ban,
        # и сервер блокирует ENTRY сам.
        fail(
            f"{group} отклонил ключ ENTRY (Permission denied). Остановлено, чтобы не получить "
            "бан Fail2Ban. Проверьте адрес ENTRY в правилах доступа этого сервера."
        )
    if result.returncode != 0:
        return None
    match = BOOT_ID_RE.search(result.stdout)
    return match.group(0) if match else None


def schedule_host_reboot(repo: Path, hosts_path: Path, vault_password: Path, group: str) -> bool:
    if group == "entry":
        fail("ENTRY перезагружается отдельным шагом, а не через Ansible")
    result = ansible_adhoc(
        repo,
        hosts_path,
        vault_password,
        group,
        "command",
        "systemd-run --on-active=3 /bin/systemctl reboot",
        become=True,
    )
    return result is not None and result.returncode == 0


def wait_for_host_reboot(
    repo: Path,
    hosts_path: Path,
    vault_password: Path,
    group: str,
    previous_boot_id: str,
    *,
    attempts: int = 20,
    delay_seconds: int = 20,
) -> bool:
    """Дождаться новой загрузки: сервер должен сменить boot_id, а не просто ответить."""
    time.sleep(30)
    for attempt in range(1, attempts + 1):
        current = read_boot_id(repo, hosts_path, vault_password, group)
        if current is not None and current != previous_boot_id:
            print(f"{group}: сервер загрузился заново (попытка {attempt})")
            return True
        time.sleep(delay_seconds)
    return False


LIST_SEAL_PENDING = Path("/run/kalimera-lists.seal-pending")
# Сколько ждать kalimera-secretctl seal перед перезагрузкой каскада. Без срока
# зависшее сохранение держало cascade-reboot и блокировку deploy бессрочно.
LIST_SEAL_TIMEOUT_SECONDS = 300


def save_pending_list_changes(production: Path) -> bool:
    """Сохранить в зашифрованный пакет изменения списков, которые в него не попали.

    Команды ru-domain, proxy-domain, proxy-address и ru-direct-ports оставляют
    отметку, если не смогли обновить пакет. Списки лежат в tmpfs, и после
    перезагрузки ENTRY такие изменения пропали бы.
    """
    if not LIST_SEAL_PENDING.exists():
        return True
    all_path = production / "group_vars" / "all" / "main.yml"
    all_vars = load_yaml(all_path) if all_path.is_file() else {}
    secretctl = str(
        all_vars.get("runtime_secrets_ctl_path") or "/usr/local/sbin/kalimera-secretctl"
    )
    try:
        result = subprocess.run(
            [secretctl, "seal"], check=False, stdout=subprocess.DEVNULL, timeout=LIST_SEAL_TIMEOUT_SECONDS
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def status_line(level: str, text: str) -> None:
    """Строка проверки: OK зелёным, FAIL красным (цвет только в терминале)."""
    colours = {"OK": "\033[1;32m", "FAIL": "\033[1;31m"}
    prefix = f"{level:<4} "
    if sys.stdout.isatty() and level in colours:
        prefix = f"{colours[level]}{level:<4}\033[0m "
    print(prefix + text)


REBOOT_GUARD_PATH = Path("/usr/local/sbin/kalimera-reboot-guard")
TELEGRAM_NOTIFIER_PATH = Path("/usr/local/sbin/awg-telegram-monitor")
# Подготовка к перезагрузке может собирать модуль AmneziaWG под новое ядро.
GUARD_TIMEOUT_SECONDS = 900
GUARD_ROW_RE = re.compile(r"^(NEED|OK|FAIL|WAIT|HOLD)\t([^\t]*)(?:\t(.*))?$")
# Короткая команда Ansible дописывает своё сообщение об отказе к выводу программы
# без перевода строки, и оно приклеивается к последней строке ответа. Предохранители
# завершаются с кодом 1 или 3 при каждом FAIL, WAIT и HOLD: текст Ansible попадал в
# причину отказа перезагрузки и в Telegram, сразу за подсказкой с командой. Первый
# текст печатает ansible-core с 2.19, второй - до неё.
ADHOC_FAILURE_TEXTS = ("The command exited with a non-zero return code.", "non-zero return code")
# Состояние автоматической перезагрузки. Каталог постоянный: отметки должны
# пережить перезагрузку ENTRY, которой автоматика и управляет.
AUTO_BLOCK_FILE = CASCADE_VERIFY_DIR / "auto-blocked"
AUTO_OFF_FILE = CASCADE_VERIFY_DIR / "auto-off"
AUTO_LAST_FILE = CASCADE_VERIFY_DIR / "auto-last"
AUTO_PENDING_FILE = CASCADE_VERIFY_DIR / "auto-pending"
AUTO_STATUS_FILE = CASCADE_VERIFY_DIR / "auto-status"
WEEKLY_TIMER = "kalimera-weekly.timer"
# Блокировку deploy при запуске еженедельного окна могла держать короткая резервная
# копия контроллера (её таймер стоит рядом, со случайной задержкой): перед
# перезагрузкой окно ждёт её столько секунд, а не откладывает перезагрузку на неделю.
WEEKLY_LOCK_WAIT_SECONDS = 300.0
DEFAULT_AUTO_REBOOT_INTERVAL_DAYS = 6
GUARD_WAIT_ATTEMPTS = 20
GUARD_WAIT_SECONDS = 120
SERVER_NAMES = {
    "entry": "ENTRY",
    "exit": "EXIT",
    "front": "FRONT",
    # С резервным EXIT серверы группы exit перезагружаются по именам хостов.
    "exit-managed": "EXIT",
    "exit-standby-managed": "EXIT резервный",
    "exit-third-managed": "EXIT третий",
}


class GuardReport(NamedTuple):
    """Ответ kalimera-reboot-guard одного сервера.

    rows - строки (статус, проверка, подробности): FAIL - сервер может не
    подняться, WAIT - идёт установка пакетов или deploy, HOLD - правило только
    для автоматической перезагрузки.
    """

    group: str
    answered: bool
    need: bool = False
    need_reason: str = ""
    rows: tuple[tuple[str, str, str], ...] = ()

    def problems(self, *statuses: str) -> list[str]:
        return [
            f"{label}: {detail}" if detail else label
            for status, label, detail in self.rows
            if status in statuses
        ]


def parse_guard_output(group: str, output: str) -> GuardReport:
    """Разобрать вывод kalimera-reboot-guard; посторонние строки Ansible пропускаются."""
    rows: list[tuple[str, str, str]] = []
    need: bool | None = None
    need_reason = ""
    text = output.rstrip("\r\n")
    for suffix in ADHOC_FAILURE_TEXTS:
        if text.endswith(suffix):
            text = text[: -len(suffix)]
            break
    for line in text.splitlines():
        match = GUARD_ROW_RE.match(line)
        if not match:
            continue
        status, label, detail = match.group(1), match.group(2), match.group(3) or ""
        if status == "NEED":
            need = label == "yes"
            need_reason = detail
        else:
            rows.append((status, label, detail))
    if need is None:
        # Без строки NEED это не ответ предохранителей: программа не установлена
        # или сервер не выполнил команду.
        return GuardReport(group, answered=False)
    return GuardReport(group, True, need, need_reason, tuple(rows))


def run_reboot_guard(
    repo: Path, hosts_path: Path, vault_password: Path, group: str, mode: str
) -> GuardReport:
    """Предохранители перезагрузки на сервере group: check или prepare."""
    if group == "entry":
        if not REBOOT_GUARD_PATH.is_file():
            return GuardReport(group, answered=False)
        try:
            result = subprocess.run(
                [str(REBOOT_GUARD_PATH), mode],
                capture_output=True,
                text=True,
                check=False,
                timeout=GUARD_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.TimeoutExpired):
            return GuardReport(group, answered=False)
        return parse_guard_output(group, result.stdout)
    result = ansible_adhoc(
        repo,
        hosts_path,
        vault_password,
        group,
        "command",
        f"{REBOOT_GUARD_PATH} {mode}",
        become=True,
        oneline=False,
        timeout=GUARD_TIMEOUT_SECONDS,
    )
    if result is None:
        return GuardReport(group, answered=False)
    return parse_guard_output(group, result.stdout)


def guard_blockers(report: GuardReport, *, automatic: bool) -> list[str]:
    """Причины, по которым сервер нельзя перезагружать.

    Правила HOLD (свежее ядро, недавняя загрузка) относятся только к
    автоматической перезагрузке: человек, запустивший её сам, уже принял решение.
    """
    if not report.answered:
        return ["предохранители перезагрузки не ответили; на ENTRY: kalimera-deploy --resume"]
    if automatic:
        return report.problems("FAIL", "WAIT", "HOLD")
    return report.problems("FAIL", "WAIT")


def utc_now_text() -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())


def telegram_notify(text: str) -> bool:
    """Отправить готовое сообщение через Telegram-монитор сервера; False - не доставлено."""
    if not TELEGRAM_NOTIFIER_PATH.is_file():
        return False
    try:
        result = subprocess.run(
            [str(TELEGRAM_NOTIFIER_PATH), "--notify", text],
            capture_output=True,
            text=True,
            check=False,
            timeout=90,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


# Увод трафика перед перезагрузкой EXIT. Без него трафик уходит на второй EXIT,
# только когда переключатель путей заметит отказ: полминуты без зарубежного
# трафика. С ним это одно запланированное переключение. Срок отметки работ - с
# запасом на загрузку сервера и проверку каскада; если cascade-reboot оборвётся,
# отметка перестанет действовать сама.
EXIT_PATH_COMMAND = Path("/usr/local/sbin/exit-path")
REBOOT_DRAIN_MINUTES = 30
REBOOT_DRAIN_TIMEOUT_SECONDS = 240


def reboot_drain_enabled(production: Path) -> bool:
    """Уводить ли трафик с EXIT перед его перезагрузкой (cascade_reboot_drain_enabled)."""
    all_path = production / "group_vars" / "all" / "main.yml"
    try:
        document = yaml.safe_load(all_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return True
    value = document.get("cascade_reboot_drain_enabled", True) if isinstance(document, dict) else True
    return value if isinstance(value, bool) else str(value).strip().lower() not in ("false", "no", "0", "off")


def reboot_exit_path(hosts_document: dict, group: str) -> str:
    """Путь переключателя для сервера из плана перезагрузки: primary, standby или third.

    Пусто - сервер не EXIT либо EXIT в каскаде один: уводить трафик некуда.
    """
    children = (hosts_document.get("all") or {}).get("children") or {}
    exit_hosts = (children.get("exit") or {}).get("hosts") or {}
    if len(exit_hosts) < 2 or group not in exit_hosts:
        return ""
    values = exit_hosts[group]
    if not isinstance(values, dict) or not values.get("exit_standby"):
        return "primary"
    return "third" if values.get("exit_path_name") == "third" else "standby"


def exit_path_answer(arguments: list[str]) -> tuple[int, str]:
    """Код и последняя строка ответа exit-path; код 127 - программы нет или она не ответила."""
    try:
        result = subprocess.run(
            [str(EXIT_PATH_COMMAND), *arguments],
            capture_output=True,
            text=True,
            check=False,
            timeout=REBOOT_DRAIN_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return 127, type(error).__name__
    lines = [line.strip() for line in (result.stdout + "\n" + result.stderr).splitlines() if line.strip()]
    return result.returncode, lines[-1] if lines else ""


MAINTENANCE_COMMAND = Path("/usr/local/sbin/cascade-maintenance")


def json_answer(argv: list[str], timeout: int = 60) -> dict | None:
    """Ответ программы в JSON; None - программы нет, она не ответила или ответ не разобран."""
    try:
        result = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=timeout)
        document = json.loads(result.stdout) if result.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    return document if isinstance(document, dict) else None


def exit_path_works() -> str:
    """Путь, с сервера которого трафик уведён отметкой работ (exit-path works); пусто - отметки нет."""
    if not EXIT_PATH_COMMAND.is_file():
        return ""
    works = (json_answer([str(EXIT_PATH_COMMAND), "status", "--json"]) or {}).get("works")
    path = works.get("path") if isinstance(works, dict) else ""
    return {"primary": "основной EXIT", "standby": "резервный EXIT", "third": "третий EXIT"}.get(str(path), "")


def works_in_progress() -> str:
    """Где идут плановые работы: сервер по записи cascade-maintenance либо по отметке переключателя путей.

    Перезагрузка каскада во время работ опасна: работы на одном EXIT означают,
    что весь зарубежный трафик идёт через второй, и его перезагрузка остановила
    бы трафик. Пусто - работ нет (или узнать о них нечем).
    """
    if MAINTENANCE_COMMAND.is_file():
        document = json_answer([str(MAINTENANCE_COMMAND), "status", "--json"]) or {}
        works, local = document.get("works"), document.get("local")
        if isinstance(works, dict) and not works.get("expired"):
            return str(works.get("title") or works.get("server") or "сервер каскада")
        if isinstance(local, dict) and local.get("active") is True:
            return "ENTRY"
    return exit_path_works()


def drain_exit_before_reboot(path: str) -> bool:
    """Увести трафик с пути EXIT, который сейчас перезагрузится; True - отметка поставлена.

    Отказ не останавливает перезагрузку: трафик тогда перейдёт сам, как раньше.
    """
    if not path or not EXIT_PATH_COMMAND.is_file():
        return False
    # Отметку плановых работ, которую поставил оператор, перезагрузка не трогает:
    # повторная команда изменила бы её срок, а снятие после перезагрузки вернуло
    # бы трафик на сервер, где работы ещё идут.
    marked = exit_path_works()
    if marked:
        print(f"  отметка плановых работ уже стоит ({marked}): перезагрузка её не меняет")
        return False
    code, answer = exit_path_answer(["works", path, "--minutes", str(REBOOT_DRAIN_MINUTES)])
    if code == 0:
        print(f"  выбор пути: {answer}")
        return True
    print(
        f"  трафик заранее не уведён ({answer or f'код {code}'}): он перейдёт на второй EXIT сам, "
        "когда переключатель путей заметит отказ"
    )
    return False


def restore_path_after_reboot() -> None:
    """Снять отметку работ после перезагрузки EXIT: выбор пути возвращается к обычным правилам."""
    code, answer = exit_path_answer(["works", "off"])
    print(f"  выбор пути: {answer or f'код {code}'}")


def run_cascade_reboot(
    repo: Path, production: Path, vault_password: Path, *, confirmed: bool, force: bool = False
) -> None:
    hosts_path = production / "hosts.yml"
    vault_path = production / "group_vars" / "all" / "vault.yml"
    if not hosts_path.is_file() or not vault_path.is_file() or not vault_password.is_file():
        fail("Не найден production inventory или внешний пароль Ansible Vault")
    hosts_document = load_yaml(hosts_path)
    drain = reboot_drain_enabled(production)
    plan = cascade_reboot_plan(hosts_document)
    print("Порядок перезагрузки: " + " → ".join(plan))
    # Полная проверка каскада здесь не нужна: ошибка может быть как раз той
    # причиной, по которой перезагрузка нужна. До первого шага проверяется только,
    # что каждый перезагружаемый сервер отвечает по SSH: иначе его не перезагрузить
    # и не дождаться возврата.
    boot_ids: dict[str, str] = {}
    unreachable: list[str] = []
    for group in plan[:-1]:
        boot_id = read_boot_id(repo, hosts_path, vault_password, group)
        if boot_id is None:
            status_line("FAIL", f"{group}: SSH не отвечает")
            unreachable.append(group)
        else:
            status_line("OK", f"{group}: SSH отвечает, загрузка {boot_id[:8]}")
            boot_ids[group] = boot_id
    status_line("OK", "entry: локальный узел, перезагрузится последним")
    maintenance = subprocess.run(
        ["systemctl", "is-active", "--quiet", "awg-maintenance.service"], check=False
    )
    if maintenance.returncode == 0:
        status_line("FAIL", "ночное обслуживание выполняется сейчас")
        fail("Повторите позже, когда обслуживание завершится.")
    status_line("OK", "ночное обслуживание не выполняется")
    # Плановые работы: сервер под работами выключен или перенастраивается, а
    # трафик, возможно, идёт через единственный оставшийся EXIT.
    busy = works_in_progress()
    if busy:
        status_line("FAIL", f"идут плановые работы: {busy}")
        if not force:
            fail(
                "Перезагрузка не начата: во время плановых работ каскад не перезагружается. Закончите "
                "работы (cascade-maintenance finish; увод трафика, поставленный командой exit-path works, "
                "снимает exit-path works off) или дождитесь конца их срока. Перезагрузить несмотря на это: "
                "cascade-reboot --yes --force"
            )
    else:
        status_line("OK", "плановые работы не идут")
    if LIST_SEAL_PENDING.exists():
        if not save_pending_list_changes(production):
            status_line("FAIL", "изменения списков не сохранены в зашифрованном пакете")
            fail(
                "Перезагрузка не начата: после неё списки доменов, адресов и портов на ENTRY "
                "вернулись бы к прежнему состоянию. Проверьте связь с EXIT и FRONT "
                "(cascade-check) и выполните: sudo kalimera-secretctl seal"
            )
        status_line("OK", "изменения списков сохранены в зашифрованном пакете")
    if unreachable:
        fail(
            f"Перезагрузка не начата: не отвечают {', '.join(unreachable)}. Ничего не перезагружено. "
            "Возможные причины: Fail2Ban или ограничение частоты UFW блокируют ENTRY, либо устарел "
            "адрес ENTRY в правилах доступа. На этом сервере проверьте: "
            "sudo fail2ban-client status sshd; sudo ufw status numbered"
        )
    # Предохранители: сервер не перезагружается, если может не подняться после
    # этого (ядро установлено не целиком, нет модуля AmneziaWG, не откроется
    # хранилище секретов) или если на нём идёт установка пакетов.
    unsafe: list[str] = []
    for group in plan:
        report = run_reboot_guard(repo, hosts_path, vault_password, group, "check")
        problems = guard_blockers(report, automatic=False)
        for problem in problems:
            status_line("FAIL", f"{group}: {problem}")
        if problems:
            unsafe.append(group)
            continue
        need = "перезагрузка требуется" if report.need else "перезагрузка не требуется"
        status_line("OK", f"{group}: предохранители пройдены, {need}")
        for note in report.problems("HOLD"):
            print(f"     {group}: автоматическая перезагрузка отложена - {note}")
    if unsafe and not force:
        fail(
            f"Перезагрузка не начата: {', '.join(unsafe)} может не подняться после неё "
            "(причины выше). Ничего не перезагружено. Перезагрузить несмотря на это: "
            "cascade-reboot --yes --force"
        )
    if not confirmed:
        status_line("OK", "перезагрузка возможна: все серверы отвечают")
        print("Перезагрузка не выполнена. Для запуска выполните: cascade-reboot --yes")
        return
    for group in plan[:-1]:
        print(f"Перезагрузка: {group}")
        boot_before = boot_ids[group]
        # Перед самой перезагрузкой: модуль AmneziaWG собирается под новое ядро,
        # секреты сохраняются в зашифрованный пакет, проверка повторяется.
        problems = guard_blockers(
            run_reboot_guard(repo, hosts_path, vault_password, group, "prepare"), automatic=False
        )
        if problems and not force:
            fail(
                f"{group} не перезагружен: подготовка не пройдена ({'; '.join(problems)}). "
                "Остальные серверы не перезагружались."
            )
        # EXIT, через который идёт трафик: трафик уводится на второй EXIT заранее.
        drained = drain and drain_exit_before_reboot(reboot_exit_path(hosts_document, group))
        if not schedule_host_reboot(repo, hosts_path, vault_password, group):
            if drained:
                restore_path_after_reboot()
            fail(
                f"Не удалось запланировать перезагрузку {group}. Остальные серверы не перезагружались."
            )
        # Сервер не вернулся или каскад не прошёл проверку: отметка работ остаётся
        # до конца своего срока, и трафик на этот сервер пока не возвращается.
        if not wait_for_host_reboot(repo, hosts_path, vault_password, group, boot_before):
            fail(
                f"{group} не вернулся после перезагрузки за отведённое время. Остальные "
                "серверы не перезагружались. Проверьте сервер"
            )
        print(f"{group}: проверяю каскад после перезагрузки...")
        if wait_for_cascade():
            if drained:
                restore_path_after_reboot()
            continue
        if not force:
            fail(
                f"После перезагрузки {group} каскад не прошёл проверку (ошибки выше). Остальные "
                "серверы не перезагружались. Чтобы продолжить несмотря на ошибки: cascade-reboot --yes --force"
            )
        print(f"ВНИМАНИЕ: после {group} остались ошибки (выше). Продолжаю, потому что указан --force")
    problems = guard_blockers(
        run_reboot_guard(repo, hosts_path, vault_password, "entry", "prepare"), automatic=False
    )
    if problems and not force:
        fail(f"ENTRY не перезагружен: подготовка не пройдена ({'; '.join(problems)}).")
    print("ENTRY перезагрузится через 15 секунд. Результат проверки после загрузки: cascade-reboot status")
    schedule_entry_reboot()


class AutoRebootSettings(NamedTuple):
    enabled: bool = True
    min_interval_days: int = DEFAULT_AUTO_REBOOT_INTERVAL_DAYS


def auto_reboot_settings(production: Path) -> AutoRebootSettings:
    all_path = production / "group_vars" / "all" / "main.yml"
    all_vars = load_yaml(all_path) if all_path.is_file() else {}
    try:
        interval = int(all_vars.get("awg_auto_reboot_min_interval_days", DEFAULT_AUTO_REBOOT_INTERVAL_DAYS))
    except (TypeError, ValueError):
        interval = DEFAULT_AUTO_REBOOT_INTERVAL_DAYS
    return AutoRebootSettings(
        enabled=bool(all_vars.get("awg_auto_reboot_enabled", True)), min_interval_days=max(interval, 0)
    )


class AutoRebootDecision(NamedTuple):
    """Решение автоматики: reboot, none (не требуется), deferred, blocked или disabled."""

    action: str
    reason: str = ""
    groups: tuple[str, ...] = ()

    def line(self) -> str:
        names = ", ".join(SERVER_NAMES.get(group, group) for group in self.groups)
        if self.action == "reboot":
            return f"выполняется сейчас: {names}" + (f" ({self.reason})" if self.reason else "")
        if self.action == "none":
            return "не требуется"
        if self.action == "blocked":
            return f"остановлена после неудачи - {self.reason}; возобновить: cascade-reboot auto on"
        if self.action == "disabled":
            return self.reason
        return f"требуется, отложена - {self.reason}"


def read_cascade_rows() -> tuple[int, list[tuple[str, ...]]]:
    """Строки cascade-check --tsv: (сегмент, статус, проверка, значение, рекомендация, мс)."""
    if not CASCADE_CHECK_PATH.is_file():
        return 1, []
    try:
        result = subprocess.run(
            [str(CASCADE_CHECK_PATH), "--tsv"], capture_output=True, text=True, check=False, timeout=900
        )
    except (OSError, subprocess.TimeoutExpired):
        return 1, []
    rows = [tuple(line.split("\t")) for line in result.stdout.splitlines() if line.count("\t") == 5]
    return result.returncode, rows


def cascade_failures(rows: list[tuple[str, ...]]) -> list[str]:
    return [
        f"{seg}: {label}" + (f": {value}" if value else "")
        for seg, status, label, value, _hint, _ms in rows
        if status == "FAIL"
    ]


CASCADE_CONFIRM_ATTEMPTS = 3
CASCADE_CONFIRM_SECONDS = 90


def read_confirmed_cascade_rows() -> tuple[int, list[tuple[str, ...]]]:
    """Отчёт cascade-check, в котором ошибка подтверждена повторными запусками.

    Одна проверка может не пройти разово (потерянный ответ DNS через прокси). По
    единственному запуску автоматика отложила бы перезагрузку на неделю, а
    сводка сообщила бы «работа каскада нарушена» при исправном каскаде.
    """
    code, rows = read_cascade_rows()
    for _ in range(CASCADE_CONFIRM_ATTEMPTS - 1):
        if rows and not cascade_failures(rows):
            break
        time.sleep(CASCADE_CONFIRM_SECONDS)
        code, rows = read_cascade_rows()
    return code, rows


def write_auto_state(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text.rstrip("\n") + "\n", encoding="utf-8")
    path.chmod(0o600)


def decide_auto_reboot(
    repo: Path,
    hosts_path: Path,
    vault_password: Path,
    plan: list[str],
    settings: AutoRebootSettings,
    cascade_rows: list[tuple[str, ...]],
    *,
    now: float | None = None,
) -> AutoRebootDecision:
    """Нужна ли автоматическая перезагрузка и можно ли выполнить её сейчас.

    Перезагрузка начинается, только если на каждом перезагружаемом сервере
    пройдены все предохранители и в отчёте cascade-check нет ошибок: исправный
    каскад не должен стать неисправным из-за планового обновления.
    """
    now = time.time() if now is None else now
    if not settings.enabled:
        return AutoRebootDecision("disabled", "автоматическая перезагрузка выключена в настройках каскада")
    if AUTO_OFF_FILE.exists():
        return AutoRebootDecision("disabled", "автоматическая перезагрузка выключена командой cascade-reboot auto off")
    if AUTO_BLOCK_FILE.exists():
        reason = AUTO_BLOCK_FILE.read_text(encoding="utf-8").strip().splitlines()
        return AutoRebootDecision("blocked", reason[0] if reason else "причина не записана")
    # Плановые работы на любом сервере каскада: перезагрузка ждёт их конца.
    busy = works_in_progress()
    if busy:
        return AutoRebootDecision("deferred", f"идут плановые работы: {busy}")

    reports: dict[str, GuardReport] = {}
    for attempt in range(1, GUARD_WAIT_ATTEMPTS + 1):
        reports = {
            group: run_reboot_guard(repo, hosts_path, vault_password, group, "check") for group in plan
        }
        waiting = any(report.problems("WAIT") for report in reports.values())
        if not waiting or attempt == GUARD_WAIT_ATTEMPTS:
            break
        # Идёт ночное обслуживание или обновление списков пакетов: это минуты.
        time.sleep(GUARD_WAIT_SECONDS)

    silent = [SERVER_NAMES.get(group, group) for group in plan if not reports[group].answered]
    if silent:
        return AutoRebootDecision("deferred", f"предохранители не ответили: {', '.join(silent)}")
    needed = tuple(group for group in plan if reports[group].need)
    if not needed:
        return AutoRebootDecision("none")
    try:
        last = float(AUTO_LAST_FILE.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        last = 0.0
    days_since = (now - last) / 86400
    if last > 0 and 0 <= days_since < settings.min_interval_days:
        return AutoRebootDecision(
            "deferred",
            f"предыдущая автоматическая перезагрузка была {int(days_since)} дн. назад, "
            f"интервал {settings.min_interval_days} дн.",
            needed,
        )
    blockers = [
        f"{SERVER_NAMES.get(group, group)}: {problem}"
        for group in needed
        for problem in guard_blockers(reports[group], automatic=True)
    ]
    if blockers:
        return AutoRebootDecision("deferred", "; ".join(blockers), needed)
    # Пустой отчёт - не «ошибок нет»: cascade-check не ответил или упал до
    # вывода. Перезагружать серверы, не зная состояния каскада, нельзя.
    if not cascade_rows:
        return AutoRebootDecision("deferred", "отчёт cascade-check не получен", needed)
    failures = cascade_failures(cascade_rows)
    if failures:
        return AutoRebootDecision(
            "deferred", "в отчёте cascade-check есть ошибки: " + "; ".join(failures[:4]), needed
        )
    reasons = sorted({reports[group].need_reason for group in needed if reports[group].need_reason})
    return AutoRebootDecision("reboot", "; ".join(reasons)[:200], needed)


def weekly_digest(rows: list[tuple[str, ...]], reboot_line: str) -> str:
    """Еженедельная сводка для Telegram по строкам cascade-check.

    Сводка приходит и тогда, когда всё исправно: молчание исправного каскада
    иначе не отличить от сломанной доставки уведомлений.
    """
    counts = {"OK": 0, "WARN": 0, "FAIL": 0}
    problems: list[str] = []
    healing: list[str] = []
    updates: list[str] = []
    for seg, status, label, value, _hint, _ms in rows:
        if status in counts:
            counts[status] += 1
        if label.startswith("самовосстановление: "):
            text = label.removeprefix("самовосстановление: ")
            if status != "OK" and value:
                text += f" - {value}"
            healing.append(f"  {seg}: {text}")
        elif label.startswith("обновление компонента: "):
            text = label.removeprefix("обновление компонента: ") + (f" → {value}" if value else "")
            if text not in updates:
                updates.append(text)
        elif status in ("WARN", "FAIL"):
            problems.append(f"  {status} {seg}: {label}" + (f": {value}" if value else ""))
    if not rows:
        verdict = "отчёт cascade-check не получен"
    elif counts["FAIL"]:
        verdict = "работа каскада нарушена"
    elif counts["WARN"]:
        verdict = "каскад работает, есть замечания"
    else:
        verdict = "все проверки пройдены"
    lines = [
        "AWG ENTRY: еженедельная сводка каскада",
        f"Состояние: {verdict} (OK {counts['OK']} · WARN {counts['WARN']} · FAIL {counts['FAIL']})",
    ]
    lines += problems[:8]
    if len(problems) > 8:
        lines.append(f"  … и ещё замечаний: {len(problems) - 8}; подробности: cascade-check")
    lines.append("Самовосстановление:")
    lines += healing or ["  сведений нет"]
    lines.append("Обновления компонентов: " + ("нет" if not updates else ""))
    lines += [f"  {text}" for text in updates]
    lines.append(f"Перезагрузка: {reboot_line}")
    return "\n".join(lines)


def block_auto_reboot(reason: str) -> None:
    """Остановить автоматическую перезагрузку до команды cascade-reboot auto on.

    После неудачи автоматика не повторяет попытку сама: сервер, не вернувшийся
    после перезагрузки, требует человека, а повтор мог бы вывести из строя и
    остальные серверы.
    """
    write_auto_state(AUTO_BLOCK_FILE, f"{utc_now_text()}: {reason}")
    write_auto_state(AUTO_STATUS_FILE, f"{utc_now_text()}: остановлена - {reason}")
    telegram_notify(
        "AWG ENTRY: автоматическая перезагрузка каскада остановлена\n"
        f"{reason}\n"
        "Остальные серверы не перезагружались. Возобновить после устранения причины: "
        "cascade-reboot auto on"
    )
    print(f"Автоматическая перезагрузка остановлена: {reason}")


def execute_auto_reboot(
    repo: Path, hosts_path: Path, vault_password: Path, groups: tuple[str, ...]
) -> None:
    """Перезагрузить серверы по одному; остановиться на первой неудаче."""
    write_auto_state(AUTO_LAST_FILE, str(int(time.time())))
    done: list[str] = []
    drain = reboot_drain_enabled(hosts_path.parent)
    try:
        hosts_document = load_yaml(hosts_path)
    except (OSError, yaml.YAMLError, SystemExit):
        hosts_document = {}
    for group in groups:
        name = SERVER_NAMES.get(group, group)
        problems = guard_blockers(
            run_reboot_guard(repo, hosts_path, vault_password, group, "prepare"), automatic=True
        )
        if problems:
            # Сервер ещё не тронут: это отсрочка, а не неудача перезагрузки.
            reason = f"{name}: подготовка не пройдена - {'; '.join(problems)}"
            write_auto_state(AUTO_STATUS_FILE, f"{utc_now_text()}: отложена - {reason}")
            telegram_notify(
                "AWG ENTRY: автоматическая перезагрузка каскада отложена\n"
                f"{reason}\n"
                + (f"Перезагружены: {', '.join(done)}." if done else "Ни один сервер не перезагружался.")
            )
            print(f"Автоматическая перезагрузка отложена: {reason}")
            return
        if group == "entry":
            write_auto_state(AUTO_PENDING_FILE, utc_now_text())
            print("ENTRY перезагрузится через 15 секунд; итог придёт после проверки каскада.")
            schedule_entry_reboot()
            return
        boot_before = read_boot_id(repo, hosts_path, vault_password, group)
        if boot_before is None:
            block_auto_reboot(f"{name} перестал отвечать перед перезагрузкой")
            return
        # EXIT, через который идёт трафик: трафик уводится на второй EXIT заранее.
        drained = drain and drain_exit_before_reboot(reboot_exit_path(hosts_document, group))
        if not schedule_host_reboot(repo, hosts_path, vault_password, group):
            if drained:
                restore_path_after_reboot()
            block_auto_reboot(f"не удалось запланировать перезагрузку {name}")
            return
        # При неудаче отметка работ остаётся до конца своего срока: трафик на
        # сервер, который не вернулся или не прошёл проверку, пока не возвращается.
        if not wait_for_host_reboot(repo, hosts_path, vault_password, group, boot_before):
            block_auto_reboot(f"{name} не вернулся после перезагрузки")
            return
        if not wait_for_cascade():
            block_auto_reboot(f"после перезагрузки {name} каскад не прошёл проверку: cascade-check")
            return
        if drained:
            restore_path_after_reboot()
        done.append(name)
    write_auto_state(AUTO_STATUS_FILE, f"{utc_now_text()}: выполнена ({', '.join(done)}), каскад исправен")
    telegram_notify(
        f"AWG ENTRY: автоматическая перезагрузка каскада завершена ({', '.join(done)}); каскад исправен"
    )


def run_cascade_weekly(
    repo: Path, production: Path, vault_password: Path, *,
    deploy_busy: bool | str | Callable[[], str] = False,
) -> None:
    """Еженедельное окно ENTRY: сводка в Telegram и перезагрузка, если она нужна.

    deploy_busy - блокировка deploy занята: True, что идёт («резервная копия
    контроллера») или функция, которая перед перезагрузкой пробует занять
    блокировку снова и возвращает, что идёт ("" - блокировка теперь наша).
    """
    hosts_path = production / "hosts.yml"
    vault_path = production / "group_vars" / "all" / "vault.yml"
    if not hosts_path.is_file() or not vault_path.is_file() or not vault_password.is_file():
        fail("Не найден production inventory или внешний пароль Ansible Vault")
    plan = cascade_reboot_plan(load_yaml(hosts_path))
    settings = auto_reboot_settings(production)
    _code, rows = read_confirmed_cascade_rows()
    try:
        decision = decide_auto_reboot(repo, hosts_path, vault_password, plan, settings, rows)
    except SystemExit as error:
        decision = AutoRebootDecision("deferred", f"проверка серверов прервана: {error}")
    if decision.action == "reboot" and deploy_busy:
        # Идёт kalimera-deploy (возможно, уже без терминала): перезагрузка посреди
        # него оставила бы серверы настроенными наполовину. Короткий запуск
        # (резервная копия контроллера) мог уже закончиться: блокировка
        # проверяется снова.
        busy = deploy_busy() if callable(deploy_busy) else deploy_busy
        if busy:
            activity = busy if isinstance(busy, str) else "kalimera-deploy"
            decision = AutoRebootDecision("deferred", f"идёт {activity}", decision.groups)
    print(f"Перезагрузка: {decision.line()}")
    if decision.action != "blocked":
        write_auto_state(AUTO_STATUS_FILE, f"{utc_now_text()}: {decision.line()}")
    telegram_notify(weekly_digest(rows, decision.line()))
    if decision.action != "reboot":
        return
    try:
        execute_auto_reboot(repo, hosts_path, vault_password, decision.groups)
    except SystemExit as error:
        # Прервано посреди перезагрузки: состояние неизвестно, повторять нельзя.
        block_auto_reboot(f"перезагрузка прервана: {error}")


def set_auto_reboot(enabled: bool) -> None:
    """cascade-reboot auto on|off: включить автоматику (и снять остановку) или выключить."""
    CASCADE_VERIFY_DIR.mkdir(parents=True, exist_ok=True)
    if enabled:
        AUTO_OFF_FILE.unlink(missing_ok=True)
        AUTO_BLOCK_FILE.unlink(missing_ok=True)
        write_auto_state(AUTO_STATUS_FILE, f"{utc_now_text()}: включена командой cascade-reboot auto on")
        print("Автоматическая перезагрузка каскада включена. Состояние: cascade-reboot status")
    else:
        write_auto_state(AUTO_OFF_FILE, utc_now_text())
        print("Автоматическая перезагрузка каскада выключена. Включить: cascade-reboot auto on")


def auto_reboot_status_lines(production: Path) -> list[str]:
    settings = auto_reboot_settings(production)
    if not settings.enabled:
        state = "выключена в настройках каскада (awg_auto_reboot_enabled: false)"
    elif AUTO_OFF_FILE.exists():
        state = "выключена командой cascade-reboot auto off; включить: cascade-reboot auto on"
    elif AUTO_BLOCK_FILE.exists():
        reason = AUTO_BLOCK_FILE.read_text(encoding="utf-8").strip()
        state = f"остановлена после неудачи - {reason}; возобновить: cascade-reboot auto on"
    else:
        state = "включена"
    lines = [f"Автоматическая перезагрузка: {state}"]
    if AUTO_STATUS_FILE.is_file():
        lines.append(f"Последнее решение: {AUTO_STATUS_FILE.read_text(encoding='utf-8').strip()}")
    window = timer_property("NextElapseUSecRealtime")
    if window:
        # Время показано в часовом поясе сервера, расписание - в поясе ночного
        # обслуживания: «воскресенье 03:50 Asia/Manila» - это ещё суббота по UTC.
        schedule = re.search(r"OnCalendar=(.*?)\s*;", timer_property("TimersCalendar"))
        lines.append(
            f"Следующее еженедельное окно: {window}"
            + (f" (расписание: {schedule.group(1)})" if schedule else "")
        )
    return lines


def timer_property(name: str) -> str:
    try:
        return subprocess.run(
            ["systemctl", "show", WEEKLY_TIMER, "-p", name, "--value"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()
    except OSError:
        return ""


def last_verify_lines(report: Path) -> list[str]:
    """Итог проверки после последней перезагрузки ENTRY в несколько строк.

    Раньше команда печатала отчёт cascade-check целиком: сотни строк, за которыми
    не было видно состояния автоматики.
    """
    text = report.read_text(encoding="utf-8")
    when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(report.stat().st_mtime))
    code = re.search(r"^rc=(\d+)\s*$", text, flags=re.MULTILINE)
    if code is None:
        verdict = "итог не записан"
    elif code.group(1) == "0":
        verdict = "каскад исправен"
    elif code.group(1) == "3":
        verdict = "каскад работает, есть замечания"
    else:
        verdict = "каскад не прошёл проверку"
    lines = [f"Проверка после последней перезагрузки ENTRY ({when}): {verdict}"]
    lines += [f"  {problem}" for problem in cascade_problems(text)[:12]]
    lines.append(f"Полный отчёт: sudo cat {report}")
    return lines


def cascade_reboot_status(production: Path | None = None) -> None:
    if production is not None:
        for line in auto_reboot_status_lines(production):
            print(line)
    report = CASCADE_VERIFY_DIR / "last-verify.txt"
    if not report.is_file():
        # Модуль проверки включён от перезагрузки ENTRY до записи результата.
        pending = subprocess.run(
            ["systemctl", "is-enabled", "--quiet", f"{CASCADE_VERIFY_UNIT}.service"], check=False
        )
        if pending.returncode == 0:
            print("Проверка после перезагрузки ENTRY ещё идёт: повторите cascade-reboot status через несколько минут.")
        else:
            print("Проверки после перезагрузки ENTRY нет: каскад ещё не перезагружался командой cascade-reboot.")
        return
    for line in last_verify_lines(report):
        print(line)


# Резервная копия контроллера. ENTRY - единственное место, где лежат inventory,
# пароль Vault, ключ оркестратора и состояние клиентов: после потери сервера
# каскад пришлось бы ставить заново и перевыпускать всех клиентов. Зашифрованная
# копия хранится на EXIT и FRONT; ключ восстановления знают ENTRY и владелец.
CONTROLLER_BACKUP_DIR = Path("/var/lib/kalimera/controller-backup")
CONTROLLER_BACKUP_NAME = "controller.kbk"
CONTROLLER_BACKUP_STATUS = CONTROLLER_BACKUP_DIR / "status"
# Ключ лежит в каталоге, который целиком входит в зашифрованное хранилище
# секретов ENTRY: на диске в открытом виде его нет.
CONTROLLER_BACKUP_KEY = Path("/etc/awg/controller-backup.key")
CONTROLLER_BACKUP_PEERS = ("exit", "front")
# Неизменившаяся копия отправляется заново раз в столько секунд: так обнаруживается
# сервер, на котором файл пропал.
CONTROLLER_BACKUP_REFRESH_SECONDS = 6 * 86400
# Файл для отправки на серверы собирается в tmpfs и удаляется сразу после отправки.
CONTROLLER_BACKUP_STAGING_DIR = Path("/run")
CONTROLLER_BACKUP_PUSH_TIMEOUT_SECONDS = 300
RUNTIME_SECRETS_CONFIG = Path("/etc/kalimera-secrets/config.json")
SECRETCTL_PATH = Path("/usr/local/sbin/kalimera-secretctl")
# Канал команд FRONT и EXIT с ENTRY (роль cascade_check).
REMOTE_COMMAND_PATH = Path("/usr/local/libexec/kalimera-remote")


def local_controller(hosts_document: dict) -> bool:
    """ENTRY сам управляет каскадом: установщик работает на нём."""
    hosts = hosts_document.get("all", {}).get("children", {}).get("entry", {}).get("hosts", {})
    return any(
        isinstance(values, dict) and values.get("ansible_connection") == "local"
        for values in hosts.values()
    )


def read_runtime_secrets_config() -> dict | None:
    try:
        config = json.loads(RUNTIME_SECRETS_CONFIG.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return config if isinstance(config, dict) else None


def closed_store_hint(vault_password: Path) -> str:
    """Что делать, если пароль Vault лежит в закрытом хранилище секретов ENTRY; иначе пусто.

    На ENTRY, который сам управляет каскадом, пароль Vault - ссылка в хранилище в
    памяти. После перезагрузки хранилище открывает служба; если она не сработала
    (другие серверы не ответили) или ещё не установлена (первая установка
    прервана сразу после переноса секретов в хранилище), ссылка никуда не ведёт.
    Установщик отвечал на это «Не найден production inventory или внешний пароль
    Ansible Vault», хотя пароль цел и лежит в зашифрованном пакете.
    """
    config = read_runtime_secrets_config()
    if config is None or not vault_password.is_symlink() or vault_password.exists():
        return ""
    runtime_root = Path(str(config.get("runtime_root", "")))
    try:
        target = Path(os.readlink(vault_password))
    except OSError:
        return ""
    if not runtime_root.is_absolute() or not target.is_relative_to(runtime_root):
        return ""
    if (runtime_root / ".unlocked").is_file():
        return ""
    return (
        "Пароль Ansible Vault лежит в хранилище секретов ENTRY, а хранилище закрыто: после "
        "перезагрузки оно не открылось. Пароль не потерян, он в зашифрованном пакете на этом "
        "сервере. Откройте хранилище: sudo kalimera-secretctl unlock (нужен ответ ещё одного "
        "сервера каскада) - и повторите kalimera-deploy --resume"
    )


def controller_recovery_key(*, create: bool) -> bytes | None:
    """Ключ восстановления из хранилища секретов ENTRY; create - создать, если его нет."""
    try:
        return controller_backup.parse_recovery_key(CONTROLLER_BACKUP_KEY.read_text(encoding="ascii"))
    except controller_backup.BackupError:
        fail(
            f"Ключ восстановления в {CONTROLLER_BACKUP_KEY} повреждён. Удалите файл: "
            "следующая копия создаст новый ключ, и его нужно будет сохранить заново"
        )
    except (OSError, UnicodeError):
        pass
    if not create:
        return None
    if not CONTROLLER_BACKUP_KEY.parent.is_dir():
        fail(f"Каталог {CONTROLLER_BACKUP_KEY.parent} отсутствует: сначала выполните kalimera-deploy --resume")
    key = controller_backup.new_recovery_key()
    secure_write(CONTROLLER_BACKUP_KEY, (controller_backup.format_recovery_key(key) + "\n").encode("ascii"))
    # Каталог лежит в tmpfs. Без сохранения пакета ключ пропал бы при перезагрузке
    # ENTRY, а копии, зашифрованные им, стало бы нечем открыть.
    sealed = SESSION.run([str(SECRETCTL_PATH), "seal"], check=False, capture_output=True, text=True)
    if sealed.returncode != 0:
        CONTROLLER_BACKUP_KEY.unlink(missing_ok=True)
        fail(
            "Новый ключ восстановления не сохранён в зашифрованный пакет: второй сервер "
            "не отдал долю ключа. Повторите, когда каскад будет на связи"
        )
    print(
        "Создан ключ восстановления контроллера. Покажите его командой "
        "'controller-backup key' и сохраните вне серверов каскада: без него копию не открыть."
    )
    return key


# --- Копия состояния FRONT на ENTRY и восстановление FRONT на новом сервере ---
#
# На FRONT есть состояние, которого нет в inventory: его создаёт и меняет сам
# сервер. Это реестр VLESS-пользователей, ключи ссылок подписки, правки списка
# «напрямую», резервные каскады, наборы профилей, отметки о выпуске, пара VLESS
# Encryption и каталог Let's Encrypt. Раньше оно жило только на FRONT, и погибший
# сервер нельзя было заменить вовсе: команда замены сначала читает реестр с
# прежнего сервера. Теперь установщик забирает это состояние после каждого
# применения и вместе с ежедневной копией контроллера, проверяет и хранит в
# каталоге состояния контроллера зашифрованным паролем Vault. В inventory копия не
# входит, поэтому ревизия конфигурации от неё не зависит, а в копию состояния
# контроллера (controller-backup) она попадает вместе с остальным каталогом.

FRONT_STATE_DIRNAME = "front-state"
FRONT_STATE_FILENAME = "state.vault"
FRONT_STATE_STATUS_NAME = "status.json"
# Предыдущая копия: та, что была до последнего изменения состояния на сервере.
FRONT_STATE_PREVIOUS_FILENAME = "state.previous.vault"
FRONT_STATE_PREVIOUS_STATUS_NAME = "status.previous.json"
# Те же имена, что в front_state_files роли front.
FRONT_STATE_FILES = (
    "users.json",
    "subscriptions.json",
    "direct.json",
    "reserves.json",
    "profile-sets.json",
    "exports.json",
    "announce.json",
    "bucket-window.json",
    "domains.json",
)
FRONT_STATE_MAX_BYTES = 32 * 1024 * 1024
# Каталог Let's Encrypt одного домена - несколько десятков объектов; предел
# защищает контроллер от архива, собранного, чтобы занять его надолго.
FRONT_STATE_MAX_MEMBERS = 4096
# Каталог Let's Encrypt: что из него переносится на новый сервер (rebuild_letsencrypt).
LETSENCRYPT_ACME_HOST = "acme-v02.api.letsencrypt.org"
LETSENCRYPT_KINDS = ("cert", "chain", "fullchain", "privkey")
LETSENCRYPT_FILE_MAX_BYTES = 256 * 1024
# Строка для cascade-check: когда копия сверена с FRONT и что в ней. Секретов нет.
FRONT_STATE_REPORT_NAME = "front-state"
# Каталог с разложенной копией, из которого её берёт роль front в этом запуске.
FRONT_RESTORE_DIR: Path | None = None
# Сколько ждать, пока CDN начнёт ходить на новый адрес origin-домена.
FRONT_CDN_WAIT_SECONDS = 300
FRONT_CDN_WAIT_STEP_SECONDS = 20
# Сертификат из копии переносится на новый сервер, если действует дольше этого.
FRONT_CERTIFICATE_MIN_VALID_SECONDS = 86400


class FrontStateEmpty(ValueError):
    """На FRONT нет VLESS-пользователей: копировать нечего."""


class FrontState(NamedTuple):
    """Проверенное содержимое копии состояния FRONT."""

    files: dict[str, bytes]
    pair: dict[str, str] | None
    letsencrypt: bytes | None
    digest: str
    users: int
    links: int
    # Почему каталог сертификатов из копии не переносится; пусто - переносится
    # либо его не было на сервере.
    certificate_note: str = ""


def checked_renewal_config(text: str, origin: str) -> tuple[str, str]:
    """Настройки продления Certbot, собранные заново из известных строк: (текст, учётная запись).

    Certbot выполняет от root команды, записанные в этом файле (pre_hook,
    post_hook, renew_hook и другие). Поэтому на новый сервер идут только строки,
    которые Certbot сам пишет при получении сертификата способом webroot, с
    путями и значениями роли front. ValueError называет строку, которой
    установщик не ждёт: тогда сертификат не переносится вовсе.
    """
    name = re.escape(origin)
    known = (
        r"version = [0-9][0-9A-Za-z.+~-]{0,31}",
        rf"archive_dir = /etc/letsencrypt/archive/{name}",
        rf"(cert|privkey|chain|fullchain) = /etc/letsencrypt/live/{name}/\1\.pem",
        r"\[renewalparams\]",
        r"account = [0-9a-f]{32}",
        r"authenticator = webroot",
        r"webroot_path = /var/www/html,?",
        rf"server = https://{re.escape(LETSENCRYPT_ACME_HOST)}/directory",
        r"key_type = (ecdsa|rsa)",
        r"elliptic_curve = secp(256|384)r1",
        r"rsa_key_size = [0-9]{4,5}",
        r"\[\[webroot_map\]\]",
        rf"{name} = /var/www/html",
    )
    lines: list[str] = []
    account = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not any(re.fullmatch(pattern, line) for pattern in known):
            shown = "".join(char if char.isprintable() else " " for char in line.split("=")[0].strip())[:40]
            raise ValueError(f"в настройках продления есть строка, которой установщик не ждёт ({shown})")
        if line.startswith("account = "):
            account = line[len("account = "):]
        lines.append(line)
    for required in ("[renewalparams]", "authenticator = webroot", f"archive_dir = /etc/letsencrypt/archive/{origin}"):
        if required not in lines:
            raise ValueError("настройки продления неполны")
    if not account:
        raise ValueError("в настройках продления нет учётной записи Let's Encrypt")
    return "\n".join(lines) + "\n", account


def rebuild_letsencrypt(data: bytes, origin: str) -> bytes:
    """Собрать каталог Let's Encrypt заново из проверенных частей архива с FRONT.

    Архив пришёл с сервера, а его содержимое root развернёт на новом сервере,
    где Certbot будет раз за разом читать этот каталог. Поэтому сам архив на
    новый сервер не идёт. Из него берутся только: действующий выпуск
    сертификата origin-домена (сертификаты и закрытый ключ разбираются и
    записываются заново), настройки продления из известных строк и три файла
    учётной записи Let's Encrypt (JSON). Каталоги, ссылки live -> archive, права
    и владельцы создаются здесь. Всё остальное - команды renewal-hooks, cli.ini,
    чужие сертификаты, ссылки и особые файлы - в новый архив не попадает.

    ValueError называет причину, по которой сертификат не переносится: тогда
    новый сервер получает новый сертификат, как при первой установке.
    """
    import datetime
    import tarfile

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    if not re.fullmatch(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?", origin):
        raise ValueError("origin-домен неизвестен")
    name = re.escape(origin)
    wanted = re.compile(
        rf"archive/{name}/(cert|chain|fullchain|privkey)[0-9]{{1,4}}\.pem"
        rf"|renewal/{name}\.conf"
        rf"|accounts/{re.escape(LETSENCRYPT_ACME_HOST)}/directory/[0-9a-f]{{32}}/(meta|private_key|regr)\.json"
    )
    files: dict[str, bytes] = {}
    links: dict[str, str] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as bundle:
            for count, member in enumerate(bundle, start=1):
                if count > FRONT_STATE_MAX_MEMBERS:
                    raise ValueError("объектов в архиве больше допустимого")
                path = "/".join(part for part in member.name.split("/") if part not in ("", "."))
                if member.issym():
                    links[path] = member.linkname
                elif member.isreg() and member.size <= LETSENCRYPT_FILE_MAX_BYTES and wanted.fullmatch(path):
                    handle = bundle.extractfile(member)
                    files[path] = handle.read() if handle is not None else b""
    except (tarfile.TarError, OSError, EOFError) as error:
        raise ValueError(f"архив не читается ({type(error).__name__})") from error

    # Действующий выпуск: на него указывают все четыре ссылки live.
    numbers = set()
    for kind in LETSENCRYPT_KINDS:
        target = links.get(f"live/{origin}/{kind}.pem", "")
        match = re.fullmatch(rf"\.\./\.\./archive/{name}/{kind}([0-9]{{1,4}})\.pem", target)
        if not match:
            raise ValueError(f"нет ссылки live/{origin}/{kind}.pem на файл выпуска")
        numbers.add(int(match.group(1)))
    if len(numbers) != 1:
        raise ValueError("ссылки сертификата указывают на разные выпуски")
    number = numbers.pop()

    issue = {kind: files.get(f"archive/{origin}/{kind}{number}.pem") for kind in LETSENCRYPT_KINDS}
    if any(value is None for value in issue.values()):
        raise ValueError("в архиве нет файла действующего выпуска сертификата")
    parts: dict[str, bytes] = {}
    shape = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    try:
        for kind in ("cert", "chain", "fullchain"):
            certificates = x509.load_pem_x509_certificates(issue[kind])
            if kind == "cert":
                leaf = certificates[0]
            parts[kind] = b"".join(item.public_bytes(serialization.Encoding.PEM) for item in certificates)
        key = serialization.load_pem_private_key(issue["privkey"], password=None)
        parts["privkey"] = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        key_matches = key.public_key().public_bytes(*shape) == leaf.public_key().public_bytes(*shape)
        names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        covered = names.get_values_for_type(x509.DNSName)
        moment = getattr(leaf, "not_valid_before_utc", None)
        if moment is None:
            moment = leaf.not_valid_before.replace(tzinfo=datetime.timezone.utc)
        issued = int(moment.timestamp())
    except Exception as error:  # noqa: BLE001 - любой отказ разбора значит одно: файл не тот, за кого себя выдаёт
        raise ValueError(f"сертификат или ключ не разбирается ({type(error).__name__})") from error
    if not key_matches:
        raise ValueError("закрытый ключ не подходит к сертификату")
    if origin not in covered:
        raise ValueError("сертификат выпущен не на origin-домен")

    renewal_raw = files.get(f"renewal/{origin}.conf")
    if renewal_raw is None:
        raise ValueError("в архиве нет настроек продления сертификата")
    try:
        renewal, account = checked_renewal_config(renewal_raw.decode("utf-8"), origin)
    except UnicodeDecodeError as error:
        raise ValueError("настройки продления не читаются") from error
    account_dir = f"accounts/{LETSENCRYPT_ACME_HOST}/directory/{account}"
    account_files: dict[str, bytes] = {}
    for item in ("meta", "private_key", "regr"):
        try:
            document = json.loads(files[f"{account_dir}/{item}.json"].decode("utf-8"))
        except KeyError as error:
            raise ValueError("в архиве нет учётной записи Let's Encrypt из настроек продления") from error
        except (ValueError, UnicodeDecodeError, RecursionError) as error:
            raise ValueError(f"файл учётной записи {item}.json не разбирается") from error
        if not isinstance(document, dict):
            raise ValueError(f"файл учётной записи {item}.json имеет неожиданный вид")
        account_files[item] = json.dumps(document, ensure_ascii=False).encode("utf-8")

    # Новый архив: каталоги, права и владельцы - как их создаёт сам Certbot.
    # Время объектов - время выпуска сертификата: один и тот же каталог даёт один
    # и тот же архив, и отпечаток копии не меняется без причины.
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.GNU_FORMAT) as bundle:

        def entry(path: str, mode: int, data: bytes | None = None, target: str = "") -> None:
            item = tarfile.TarInfo(path)
            item.mode, item.mtime, item.uid, item.gid, item.uname, item.gname = mode, issued, 0, 0, "root", "root"
            if target:
                item.type, item.linkname = tarfile.SYMTYPE, target
                bundle.addfile(item)
            elif data is None:
                item.type = tarfile.DIRTYPE
                bundle.addfile(item)
            else:
                item.size = len(data)
                bundle.addfile(item, io.BytesIO(data))

        prefix = ""
        for part in account_dir.split("/"):
            prefix = f"{prefix}/{part}".lstrip("/")
            entry(prefix, 0o700)
        entry(f"{account_dir}/meta.json", 0o644, account_files["meta"])
        entry(f"{account_dir}/private_key.json", 0o400, account_files["private_key"])
        entry(f"{account_dir}/regr.json", 0o644, account_files["regr"])
        entry("archive", 0o700)
        entry(f"archive/{origin}", 0o755)
        for kind in LETSENCRYPT_KINDS:
            entry(f"archive/{origin}/{kind}{number}.pem", 0o600 if kind == "privkey" else 0o644, parts[kind])
        entry("live", 0o700)
        entry(f"live/{origin}", 0o755)
        for kind in LETSENCRYPT_KINDS:
            entry(f"live/{origin}/{kind}.pem", 0o777, target=f"../../archive/{origin}/{kind}{number}.pem")
        entry("renewal", 0o755)
        entry(f"renewal/{origin}.conf", 0o644, renewal.encode("utf-8"))
    return stream.getvalue()


def parse_front_state(archive: bytes, origin: str) -> FrontState:
    """Разобрать и проверить архив состояния FRONT; ValueError называет причину отказа.

    Архив пришёл с сервера, а его содержимое попадёт на новый сервер. Поэтому
    берутся только ожидаемые файлы, реестр пользователей собирается заново из
    проверенных полей, остальные файлы состояния обязаны быть словарями JSON, а
    каталог Let's Encrypt собирается заново из проверенных частей
    (rebuild_letsencrypt). Если каталог сертификатов проверку не прошёл, копия
    всё равно принимается, но без него: причина записана в certificate_note.
    """
    import tarfile

    if len(archive) > FRONT_STATE_MAX_BYTES:
        raise ValueError("архив больше допустимого размера")
    files: dict[str, bytes] = {}
    pair_text: dict[str, str] = {}
    letsencrypt: bytes | None = None
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
            for count, member in enumerate(bundle, start=1):
                if count > FRONT_STATE_MAX_MEMBERS:
                    raise ValueError("объектов больше допустимого")
                name = "/".join(part for part in member.name.split("/") if part not in ("", "."))
                if name in ("", "state", "pair"):
                    if not member.isdir():
                        raise ValueError(f"неожиданный объект {member.name}")
                    continue
                if not member.isreg() or member.size > FRONT_STATE_MAX_BYTES:
                    raise ValueError(f"неожиданный объект {member.name}")
                handle = bundle.extractfile(member)
                data = handle.read() if handle is not None else b""
                if name.startswith("state/") and name[len("state/"):] in FRONT_STATE_FILES:
                    files[name[len("state/"):]] = data
                elif name in ("pair/decryption", "pair/encryption"):
                    pair_text[name[len("pair/"):]] = data.decode("utf-8")
                elif name == "letsencrypt.tar":
                    letsencrypt = data
                else:
                    raise ValueError(f"неожиданный файл {member.name}")
    except (tarfile.TarError, OSError, EOFError, UnicodeDecodeError) as error:
        raise ValueError(f"архив не читается ({type(error).__name__})") from error

    documents: dict[str, dict] = {}
    for name, data in files.items():
        try:
            document = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError) as error:
            raise ValueError(f"файл {name} не разбирается") from error
        if not isinstance(document, dict):
            raise ValueError(f"файл {name} не является словарём JSON")
        documents[name] = document
    if "users.json" not in documents:
        raise ValueError("в архиве нет реестра VLESS-пользователей")
    if documents["users.json"].get("users") in (None, [], {}):
        raise FrontStateEmpty("на сервере нет VLESS-пользователей")
    try:
        users_state = checked_front_users_state(documents["users.json"])
    except SystemExit as error:
        raise ValueError(str(error)) from error
    except Exception as error:  # noqa: BLE001 - реестр с сервера может иметь любой вид
        raise ValueError(f"реестр VLESS-пользователей имеет неожиданный вид ({type(error).__name__})") from error
    files["users.json"] = (json.dumps(users_state, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    pair: dict[str, str] | None = None
    if pair_text:
        pair = checked_front_vless_pair(pair_text.get("decryption", ""), pair_text.get("encryption", ""))
        if pair is None:
            raise ValueError("пара VLESS Encryption неполна или имеет неожиданный вид")
    certificate_note = ""
    if letsencrypt is not None:
        try:
            letsencrypt = rebuild_letsencrypt(letsencrypt, origin)
        except ValueError as error:
            letsencrypt, certificate_note = None, str(error)

    names = {record["name"] for record in users_state["users"]}
    tokens = documents.get("subscriptions.json", {}).get("tokens")
    links = len(names & set(tokens)) if isinstance(tokens, dict) else 0
    digest = hashlib.sha256()
    parts = dict(files)
    if pair:
        parts.update({f"pair/{key}": value.encode("utf-8") for key, value in pair.items()})
    if letsencrypt is not None:
        parts["letsencrypt.tar"] = letsencrypt
    for name in sorted(parts):
        digest.update(name.encode("utf-8") + b"\0" + hashlib.sha256(parts[name]).digest())
    return FrontState(files, pair, letsencrypt, digest.hexdigest(), len(names), links, certificate_note)


def front_certificate_expiry(letsencrypt: bytes, origin: str) -> float | None:
    """Когда истекает сертификат origin-домена из архива каталога Let's Encrypt.

    Время Unix; None - сертификата в архиве нет или он не читается.
    """
    import datetime
    import posixpath
    import tarfile

    from cryptography import x509

    try:
        with tarfile.open(fileobj=io.BytesIO(letsencrypt), mode="r:") as bundle:
            members = {posixpath.normpath(member.name): member for member in bundle}
            name = posixpath.normpath(f"live/{origin}/fullchain.pem")
            data = b""
            # live/ИМЯ/fullchain.pem - ссылка на файл в archive/.
            for _step in range(4):
                member = members.get(name)
                if member is None:
                    return None
                if member.issym():
                    name = posixpath.normpath(posixpath.join(posixpath.dirname(name), member.linkname))
                    continue
                handle = bundle.extractfile(member)
                data = handle.read() if handle is not None else b""
                break
        certificate = x509.load_pem_x509_certificate(data)
    except (tarfile.TarError, OSError, EOFError, ValueError):
        return None
    expiry = getattr(certificate, "not_valid_after_utc", None)
    if expiry is None:
        expiry = certificate.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    return expiry.timestamp()


def front_certificate_note(state: FrontState, origin: str) -> tuple[bool, str]:
    """Годится ли сертификат из копии новому серверу и что сказать о нём владельцу.

    Сертификат, который истёк или истекает в ближайшие сутки, на новый сервер не
    переносится: роль front получит новый так же, как при первой установке.
    Иначе новый сервер начал бы работу с сертификатом, которому CDN не поверит.
    """
    if state.letsencrypt is None and state.certificate_note:
        return False, f"сертификат не переносится ({state.certificate_note}), новый сервер получит новый"
    if state.letsencrypt is None:
        return False, "сертификата нет, новый сервер получит новый"
    expiry = front_certificate_expiry(state.letsencrypt, origin)
    if expiry is None:
        return False, "сертификат не читается, новый сервер получит новый"
    day = time.strftime("%Y-%m-%d", time.gmtime(expiry))
    if expiry - time.time() < FRONT_CERTIFICATE_MIN_VALID_SECONDS:
        return False, f"сертификат истёк или истекает {day}, новый сервер получит новый"
    return True, f"сертификат действует до {day}"


def front_state_location(state_root: Path, previous: bool = False) -> tuple[Path, Path]:
    """Файл копии состояния FRONT и сведения о ней; previous - предыдущая копия."""
    directory = state_root / FRONT_STATE_DIRNAME
    if previous:
        return directory / FRONT_STATE_PREVIOUS_FILENAME, directory / FRONT_STATE_PREVIOUS_STATUS_NAME
    return directory / FRONT_STATE_FILENAME, directory / FRONT_STATE_STATUS_NAME


def front_state_status(state_root: Path, previous: bool = False) -> dict | None:
    """Сведения о копии состояния FRONT без секретов; None - копии нет."""
    archive_path, status_path = front_state_location(state_root, previous)
    status = cascade_state.load_json(status_path)
    return status if status and archive_path.is_file() else None


def vault_cipher(vault_password: Path) -> VaultLib:
    return VaultLib([("default", VaultSecret(vault_password.read_bytes().rstrip(b"\r\n")))])


def note_front_state_checked(status: dict) -> None:
    """Записать для cascade-check, что копия только что сверена с FRONT."""
    line = "\t".join(
        (
            str(int(time.time())),
            utc_now_text(),
            str(status.get("users", 0)),
            str(status.get("links", 0)),
            str(status.get("digest", "")),
        )
    )
    try:
        CONTROLLER_BACKUP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        report = CONTROLLER_BACKUP_DIR / FRONT_STATE_REPORT_NAME
        temporary = report.with_name(f".{report.name}.tmp")
        temporary.write_text(line + "\n", encoding="utf-8")
        temporary.chmod(0o600)
        os.replace(temporary, report)
    except OSError:
        # Каталог отчётов есть только на управляющем ENTRY: без него копия всё
        # равно сохранена, cascade-check о ней просто не знает.
        pass


def save_front_state(
    state_root: Path, vault_password: Path, archive: bytes, state: FrontState, origin: str, address: str
) -> dict:
    """Сохранить копию зашифрованной и записать сведения о ней.

    Прежняя копия не стирается, а остаётся рядом как предыдущая: если сервер
    прислал состояние, в котором пользователей уже нет, вчерашняя копия ещё цела.
    """
    archive_path, status_path = front_state_location(state_root)
    previous_archive, previous_status = front_state_location(state_root, previous=True)
    encrypted = vault_cipher(vault_password).encrypt(base64.b64encode(archive))
    status = {
        "schema": 1,
        "saved": utc_now_text(),
        "digest": state.digest,
        "users": state.users,
        "links": state.links,
        "pair": state.pair is not None,
        "certificate": state.letsencrypt is not None,
        "origin": origin,
        "address": address,
    }
    # Новая копия сначала целиком пишется рядом и только потом встаёт на место
    # прежней. Раньше прежняя убиралась до записи новой: когда на ENTRY кончалось
    # место, текущей копии не оставалось вовсе.
    new_archive = archive_path.with_name(archive_path.name + ".new")
    new_status = status_path.with_name(status_path.name + ".new")
    try:
        cascade_state.write_private(new_archive, encrypted.decode("ascii"))
        cascade_state.write_private(new_status, json.dumps(status, ensure_ascii=False, indent=2) + "\n")
        if archive_path.is_file() and status_path.is_file():
            with contextlib.suppress(OSError):
                os.replace(archive_path, previous_archive)
                os.replace(status_path, previous_status)
        os.replace(new_archive, archive_path)
        os.replace(new_status, status_path)
    finally:
        for leftover in (new_archive, new_status):
            with contextlib.suppress(OSError):
                leftover.unlink()
    return status


def load_front_state(state_root: Path, vault_password: Path, previous: bool = False) -> FrontState:
    """Открыть и проверить сохранённую копию; ValueError называет причину отказа."""
    archive_path, status_path = front_state_location(state_root, previous)
    try:
        archive = base64.b64decode(vault_cipher(vault_password).decrypt(archive_path.read_bytes()), validate=True)
    except Exception as error:  # noqa: BLE001 - любая ошибка чтения и расшифровки значит одно: копии нет
        raise ValueError(f"файл копии не открывается ({type(error).__name__})") from error
    # Origin-домен - из сведений о копии: их пишет контроллер, а не сервер.
    origin = str((cascade_state.load_json(status_path) or {}).get("origin") or "")
    try:
        return parse_front_state(archive, origin)
    except ValueError:
        raise
    except Exception as error:  # noqa: BLE001 - содержимое копии пришло с сервера
        raise ValueError(f"копия не прошла проверку ({type(error).__name__})") from error


def front_bucket_window_in_copy(state_root: Path, vault_password: Path) -> int | None:
    """Своё окно активного опроса канала через бакет по копии состояния FRONT; None - его там нет.

    Окно владелец задаёт командой vless-user bucket window, и на FRONT оно лежит
    отдельной записью, которая входит в копию состояния. Копии может не быть
    вовсе, а запись в ней пришла с сервера: берётся только целое число в тех
    пределах, которые принимает сама команда.
    """
    try:
        record = json.loads(load_front_state(state_root, vault_password).files["bucket-window.json"])
    except Exception:  # noqa: BLE001 - копии нет либо записи в ней нет: напоминать не о чем
        return None
    value = record.get("eager_seconds") if isinstance(record, dict) and record.get("schema") == 1 else None
    if isinstance(value, int) and not isinstance(value, bool) and 2 <= value <= 300:
        return value
    return None


def use_previous_front_state(state_root: Path) -> None:
    """Поставить предыдущую копию состояния FRONT на место текущей.

    Текущую копию читают роль front и повтор прерванного запуска. Предыдущая
    остаётся рядом: до следующей копии с сервера она единственная целая.
    """
    locations = zip(front_state_location(state_root), front_state_location(state_root, previous=True))
    for current, previous in locations:
        cascade_state.write_private(current, previous.read_text(encoding="utf-8"))


def fetch_front_state(repo: Path, production: Path, vault_password: Path) -> bytes | None:
    """Забрать архив состояния с действующего FRONT; None - сервер не ответил или архив не собран."""
    playbook = repo / "playbooks" / "read-front-state.yml"
    ansible_playbook = shutil.which("ansible-playbook")
    if not ansible_playbook or not playbook.is_file():
        return None
    # Архив приходит незашифрованным (ключ сертификата, пара VLESS Encryption, ключи
    # ссылок подписки): на диск управляющего узла он попадать не должен.
    with tempfile.TemporaryDirectory(prefix="kalimera-front-state-", dir=volatile_directory()) as directory:
        os.chmod(directory, 0o700)
        # Как и остальные долгие программы deploy, идёт под присмотром сеанса:
        # обрыв терминала её не роняет.
        try:
            result = SESSION.run(
                [
                    ansible_playbook,
                    "-i", str(production / "hosts.yml"),
                    str(playbook),
                    "--vault-password-file", str(vault_password),
                    "-e", json.dumps({"front_state_output_dir": directory}),
                ],
                cwd=repo,
                check=False,
                capture_output=True,
                text=True,
                timeout=300,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0:
            return None
        fetched = Path(directory) / "front-state.tgz"
        try:
            # Размер сверяется до чтения: архив собрал сервер, а читает его контроллер.
            if fetched.stat().st_size > FRONT_STATE_MAX_BYTES:
                return None
            return fetched.read_bytes()
        except OSError:
            return None


def configured_front(production: Path) -> tuple[str, dict, dict] | None:
    """Имя FRONT в inventory, переменные сервера и группы; None - FRONT в каскаде нет."""
    hosts_path = production / "hosts.yml"
    front_path = production / "group_vars" / "front.yml"
    if not hosts_path.is_file() or not front_path.is_file():
        return None
    front_hosts = (
        load_yaml(hosts_path).get("all", {}).get("children", {}).get("front", {}).get("hosts", {})
    )
    if not isinstance(front_hosts, dict) or len(front_hosts) != 1:
        return None
    name, variables = next(iter(front_hosts.items()))
    front_vars = load_yaml(front_path)
    if not isinstance(variables, dict) or not front_vars.get("front_relay_enabled", front_vars.get("front_enabled")):
        return None
    return str(name), variables, front_vars


def copy_front_state(repo: Path, production: Path, vault_password: Path, state_root: Path) -> bool | None:
    """Обновить копию состояния FRONT на контроллере.

    None - FRONT в каскаде нет; True - копия сверена с сервером; False - сервер не
    ответил или прислал то, что не прошло проверку: прежняя копия остаётся.
    """
    front = configured_front(production)
    if front is None:
        return None
    name, variables, front_vars = front
    if name in DEFERRED_HOSTS:
        print("Копия состояния FRONT не обновлена: сервер пропущен в этом запуске. Прежняя копия сохранена.")
        return False
    archive = fetch_front_state(repo, production, vault_password)
    if archive is None:
        print(
            "Копия состояния FRONT не обновлена: сервер не ответил или не отдал архив. "
            "Прежняя копия сохранена; повторить: controller-backup"
        )
        return False
    origin = str(front_vars.get("front_origin_domain") or "")
    status = front_state_status(state_root)
    try:
        previous_users = int((status or {}).get("users") or 0)
    except (TypeError, ValueError):
        previous_users = 0
    try:
        state = parse_front_state(archive, origin)
    except FrontStateEmpty:
        if status is None:
            # Сервер без пользователей: копировать нечего, и это не неисправность.
            print("На FRONT нет VLESS-пользователей: копия состояния не нужна.")
            note_front_state_checked({"users": 0, "links": 0, "digest": ""})
            return True
        print(
            f"Копия состояния FRONT не обновлена: на сервере нет VLESS-пользователей, а в копии их "
            f"{previous_users}. Прежняя копия сохранена: если пользователей удалили не вы, не "
            "восстанавливайте FRONT, пока не разберётесь."
        )
        return False
    except ValueError as error:
        print(f"Копия состояния FRONT не обновлена: {error}. Прежняя копия сохранена.")
        return False
    except Exception as error:  # noqa: BLE001 - содержимое с сервера не должно останавливать контроллер
        print(
            f"Копия состояния FRONT не обновлена: архив не прошёл проверку ({type(error).__name__}). "
            "Прежняя копия сохранена."
        )
        return False
    certificate = (
        "есть" if state.letsencrypt is not None
        else f"не переносится ({state.certificate_note})" if state.certificate_note
        else "не найден"
    )
    # Тот же состав: файл копии не переписывается, иначе копия состояния
    # контроллера менялась бы каждый день без причины.
    if status is None or status.get("digest") != state.digest:
        status = save_front_state(
            state_root,
            vault_password,
            archive,
            state,
            origin,
            str(variables.get("ansible_host") or ""),
        )
        print(
            f"Копия состояния FRONT обновлена: пользователей {state.users}, ссылок подписки "
            f"{state.links}, сертификат {certificate}."
        )
        if state.users < previous_users:
            print(
                f"Пользователей стало меньше: было {previous_users}. Прежняя копия оставлена рядом "
                f"({FRONT_STATE_PREVIOUS_FILENAME}) до следующего изменения состояния."
            )
    else:
        print("Копия состояния FRONT актуальна: состояние не менялось.")
        if state.certificate_note:
            print(f"Сертификат из копии не переносится: {state.certificate_note}.")
    note_front_state_checked(status)
    return True


def unpack_front_state(state: FrontState, directory: Path) -> None:
    """Разложить копию в каталог, из которого её возьмёт роль front."""
    for part in ("state", "pair"):
        (directory / part).mkdir(mode=0o700)
    for name, data in state.files.items():
        secure_write(directory / "state" / name, data)
    for key, value in (state.pair or {}).items():
        secure_write(directory / "pair" / key, (value + "\n").encode("utf-8"))
    if state.letsencrypt is not None:
        secure_write(directory / "letsencrypt.tar", state.letsencrypt)


def prepare_front_restore_dir(state_root: Path, vault_password: Path) -> bool:
    """Разложить копию состояния FRONT для роли front на время этого запуска.

    Каталог создаётся в /run (память) и удаляется при выходе. Его путь получает
    каждый запуск Ansible этого прогона (front_restore_arguments).
    """
    global FRONT_RESTORE_DIR
    if FRONT_RESTORE_DIR is not None:
        return True
    status = front_state_status(state_root)
    if status is None:
        return False
    state = load_front_state(state_root, vault_password)
    usable, note = front_certificate_note(state, str(status.get("origin") or ""))
    if not usable:
        if state.letsencrypt is not None:
            print(f"Копия состояния FRONT: {note}.")
        state = state._replace(letsencrypt=None)
    directory = Path(tempfile.mkdtemp(prefix="kalimera-front-restore-", dir=volatile_directory()))
    os.chmod(directory, 0o700)
    atexit.register(shutil.rmtree, str(directory), True)
    unpack_front_state(state, directory)
    FRONT_RESTORE_DIR = directory
    return True


def front_restore_arguments() -> list[str]:
    """Аргументы ansible-playbook: откуда роль front берёт состояние прежнего сервера."""
    if FRONT_RESTORE_DIR is None:
        return []
    return ["-e", json.dumps({"front_restore_state_dir": str(FRONT_RESTORE_DIR)})]


def wait_for_address_record(
    name: str, ipv4: str, what: str, change: Callable[[], bool] | None = None
) -> None:
    """Дождаться, пока A-запись имени укажет на новый адрес.

    change меняет запись сам (через API провайдера DNS) и возвращает True, если
    получилось: тогда ждать нечего. Иначе запись меняет владелец. В inventory
    ничего не изменено, пока функция не вернула управление: отказ оставляет
    каскад как был.
    """
    while True:
        try:
            current = resolve_single_public_ipv4(name, what)
        except SystemExit:
            current = ""
        if current == ipv4:
            print(f"{what}: {name} указывает на {ipv4}.")
            return
        if change is not None:
            attempt, change = change, None
            if attempt():
                return
        print(
            f"{what}: {name} сейчас указывает на {current or 'неизвестный адрес'}, а новый сервер - "
            f"{ipv4}. Смените A-запись на {ipv4} (без проксирования, срок хранения 1-5 минут). "
            "Прежнее значение резолвер может помнить ещё несколько минут."
        )
        answer = prompt("Enter - проверить снова, «-» - остановиться, ничего не меняя", "")
        if answer.strip() == "-":
            print("Восстановление остановлено: inventory и серверы не изменены.")
            raise SystemExit(0)


@undoing_dns_changes
def restore_front(
    production: Path,
    vault_password: Path,
    repo: Path,
    state_root: Path,
    inventory_at_start: str = "",
    skip_allowed: bool = False,
) -> bool:
    """Поставить FRONT на новый сервер из копии на ENTRY (docs/front-relay.md).

    Для сервера, который погиб: прежний FRONT не нужен. Origin-домен остаётся тот
    же, меняется только его A-запись, поэтому CDN, VLESS-профили, ссылки подписки
    и списки «напрямую» остаются прежними. Сам сервер ставит обычный deploy,
    который идёт следом, и берёт состояние из копии (роль front). Пока работает
    прежний сервер, безопаснее --replace-front: он держит оба сервера до проверки.
    """
    hosts_path = production / "hosts.yml"
    all_path = production / "group_vars" / "all" / "main.yml"
    entry_path = production / "group_vars" / "entry.yml"
    exit_path = production / "group_vars" / "exit.yml"
    front_path = production / "group_vars" / "front.yml"
    if not all(path.is_file() for path in (hosts_path, all_path, entry_path, exit_path)):
        fail("Для восстановления FRONT нужен установленный production inventory")
    if not vault_password.is_file():
        fail("Для восстановления FRONT нужен пароль Ansible Vault")
    front = configured_front(production)
    if front is None:
        fail(
            "В каскаде нет FRONT: восстанавливать нечего. Подключить FRONT: "
            "kalimera-deploy --resume --enable-front"
        )
    name, _variables, front_vars = front
    if front_vars.get("front_replacement_state", "active") == "prepared":
        fail(
            "Идёт безопасная замена FRONT: завершите её (--commit-front-replacement) или "
            "отмените (--rollback-front-replacement), затем повторите команду"
        )
    hosts_document = load_yaml(hosts_path)
    current = hosts_document["all"]["children"]["front"]["hosts"][name]
    entry_vars = load_yaml(entry_path)
    exit_vars = load_yaml(exit_path)
    all_vars = load_yaml(all_path)
    origin = str(front_vars.get("front_origin_domain") or "")
    old_address = str(current.get("ansible_host") or "")
    old_ipv4 = str(entry_vars.get("front_public_ipv4") or old_address)

    # Прежний сервер ещё отвечает: копия снимается заново, с нынешним состоянием.
    if ssh_connection_works(
        old_address,
        str(current.get("ansible_user") or "kalimera"),
        int(current.get("ansible_port") or 22),
        Path(str(current.get("ansible_ssh_private_key_file") or "")),
    ):
        print("Прежний FRONT отвечает по SSH: копия его состояния обновляется перед восстановлением...")
        copy_front_state(repo, production, vault_password, state_root)
    status = front_state_status(state_root)
    state: FrontState | None = None
    unreadable = ""
    if status is not None:
        try:
            state = load_front_state(state_root, vault_password)
        except ValueError as error:
            unreadable = str(error)
    # Последней копии нет или она не открывается, а рядом лежит целая предыдущая:
    # так бывает, когда запись новой копии оборвалась. Раньше команда в этом случае
    # сообщала, что копии нет, и предлагала ставить FRONT с новыми пользователями.
    from_previous = False
    if state is None:
        previous_status = front_state_status(state_root, previous=True)
        if previous_status is not None:
            try:
                state = load_front_state(state_root, vault_password, previous=True)
                status, from_previous = previous_status, True
            except ValueError as error:
                unreadable = unreadable or str(error)
    if state is None and unreadable:
        fail(
            f"Копия состояния FRONT на этом ENTRY не открывается: {unreadable}. Восстановить "
            "пользователей и ссылки из неё нельзя. Ничего не изменено."
        )

    skipped = servers_skipped_by_replacement(hosts_document, all_vars, name, state_root, inventory_at_start)

    lines = [
        f"Новый сервер занимает место FRONT. Домен {origin} остаётся прежним:",
        "меняется только его A-запись. Настройки CDN не меняются.",
    ]
    if from_previous:
        lines += [
            f"Последняя копия состояния FRONT {'не открывается' if unreadable else 'не найдена'}: берётся",
            "предыдущая. То, что изменилось на сервере после неё, в неё не вошло.",
        ]
    if state is not None:
        lines += [
            f"Копия состояния от {status.get('saved', '')}: пользователей {state.users}, ссылок",
            f"подписки {state.links}; {front_certificate_note(state, origin)[1]}.",
            "VLESS-профили, ссылки подписки, списки «напрямую» и резервные каскады",
            "устройств остаются прежними: выдавать их заново не нужно.",
        ]
    else:
        lines += [
            "Копии состояния FRONT на этом ENTRY нет. Новый сервер получит новых",
            "пользователей и новую пару VLESS Encryption: все VLESS-профили и ссылки",
            "подписки придётся выдать заново.",
        ]
    lines += [
        "Пока новый сервер ставится, VLESS этого каскада не работает; AmneziaWG не",
        "затронут, профиль AUTO сам уходит на резервный каскад.",
    ]
    if skipped:
        lines += [
            f"Не отвечает по SSH и в запуске не участвует: {', '.join(skipped)}. Он останется",
            "на прежней ревизии; замените его следующей командой либо, когда он",
            "вернётся, выполните kalimera-deploy --resume.",
        ]
    lines += [
        f"Прежний сервер ({old_address}) не изменяется и может быть уже недоступен.",
        "ENTRY перестанет принимать его соединения. Если сервер ещё существует,",
        "удалите его у хостера: на нём остаются ключи пользователей и сертификат.",
    ]
    ui_panel("ВОССТАНОВЛЕНИЕ FRONT НА НОВОМ СЕРВЕРЕ", lines, "cyan")
    if not prompt_bool("Восстановить FRONT на новом сервере", False):
        print("FRONT не восстановлен: inventory и серверы не изменены.")
        raise SystemExit(0)
    if state is None and not prompt_bool("Копии состояния нет. Установить FRONT с новыми пользователями", False):
        print("FRONT не восстановлен: inventory и серверы не изменены.")
        raise SystemExit(0)
    if skipped and not skip_allowed and not prompt_bool(
        f"Продолжить без сервера, который не отвечает ({', '.join(skipped)})", False
    ):
        print("FRONT не восстановлен: inventory и серверы не изменены.")
        raise SystemExit(0)

    ssh_private = Path.home() / ".ssh" / "awg-iac-production"
    ssh_public = Path(str(ssh_private) + ".pub")
    if not ssh_private.is_file() or not ssh_public.is_file():
        fail("Не найден управляющий SSH-ключ awg-iac-production")

    new_host = prompt("IP-адрес или DNS-имя нового FRONT")
    if not new_host:
        fail("Необходимо указать адрес нового FRONT")
    require_public_endpoint(new_host, "Адрес нового FRONT")
    new_ipv4 = resolve_single_public_ipv4(new_host, "Адрес нового FRONT")
    taken_addresses = {
        str(exit_vars.get("security_interserver_peer_ipv4", "")),
        str(entry_vars.get("security_interserver_peer_ipv4", "")),
        str(entry_vars.get("entry_standby_exit_public_ipv4", "")),
        str(entry_vars.get("entry_third_exit_public_ipv4", "")),
    }
    if new_ipv4 in taken_addresses:
        fail("Этот адрес уже занят другим сервером каскада: FRONT нужен отдельный сервер")
    same_address = new_ipv4 == old_ipv4
    if same_address and not prompt_bool(
        "Адрес совпадает с прежним FRONT. Сервер переустановлен начисто", False
    ):
        print("FRONT не восстановлен: inventory и серверы не изменены.")
        raise SystemExit(0)
    new_user = prompt("Пользователь SSH нового FRONT", "root")
    new_port = prompt_port("Текущий SSH-порт нового FRONT", 22)
    managed_port = prompt_port(
        "Новый управляемый SSH-порт нового FRONT", int(current.get("ssh_listen_port", 56777))
    )
    if managed_port < 1024:
        fail("Управляемый SSH-порт нового FRONT должен находиться в диапазоне 1024–65535")
    show_control_key_hint(ssh_public)
    new_password = prompt_secret(
        "Пароль SSH нового FRONT (ввод скрыт; Enter - вход по SSH-ключу): "
    )
    new_key = None if new_password else ask_login_key()

    old_ports = {
        int(current.get(key) or 22)
        for key in ("ansible_port", "ssh_listen_port", "security_previous_ssh_port")
    }
    if same_address:
        for known_host in sorted({new_ipv4, new_host}):
            forget_ssh_host(known_host, old_ports | {new_port, managed_port})
    new_user, new_password = new_server_login(
        new_host, new_user, new_port, new_password, ssh_public, ssh_private, "новый FRONT", new_key
    )
    automation_source_ipv4 = remote_observed_ssh_source_ipv4(new_host, new_user, new_port, ssh_private)
    if not automation_source_ipv4:
        fail("Новый FRONT не подтвердил исходный IPv4 управляющего SSH-сеанса")
    # Сертификат выпущен на origin-домен, и CDN ходит к серверу по этому имени:
    # запись должна указывать на новый сервер до его установки. С ключом API
    # провайдера DNS её меняет установщик, без ключа или при отказе провайдера -
    # владелец. Установка идёт по адресу сервера и от резолвера не зависит.
    if not same_address:
        wait_for_address_record(
            origin,
            new_ipv4,
            "Origin-домен FRONT",
            lambda: dns_point(state_root, vault_password, origin, new_ipv4, "Origin-домен FRONT"),
        )

    # До этой строки inventory и Vault не менялись: отказ на любом шаге выше
    # оставляет каскад как был.
    if from_previous:
        use_previous_front_state(state_root)
    vault = read_production_vault(production, vault_password)
    vault_updates: dict[str, object] = {}
    # Ключи обмена долями хранилища у нового сервера свои: их создаёт следующий
    # шаг deploy для хоста, у которого их нет.
    for key in ("vault_runtime_exchange_private_keys", "vault_runtime_exchange_public_keys"):
        if isinstance(vault.get(key), dict) and name in vault[key]:
            vault_updates[key] = {host: value for host, value in vault[key].items() if host != name}
    keep_become = new_user != "root" and bool(new_password)
    if keep_become:
        vault_updates["vault_front_become_password"] = new_password
    # Дальше идут записи в Vault и inventory: каскад переходит на новый сервер, и
    # запись DNS, изменённая выше, остаётся за ним, чем бы ни кончился запуск.
    keep_dns_changes()
    # Значения прежней замены (--replace-front) к этому серверу не относятся:
    # состояние берётся из копии, а не из Vault.
    update_production_vault(
        production,
        vault_password,
        vault_updates,
        remove=("vault_front_vless_users", FRONT_VLESS_PAIR_VAULT_KEY)
        + (() if keep_become else ("vault_front_become_password",)),
    )

    entry_vars.update({"front_public_ipv4": new_ipv4, "front_replacement_state": "restored"})
    # Адреса прежних серверов: по ним роль security убирает их правила UFW на
    # ENTRY. Список, а не одно значение: восстановление, начатое на одном новом
    # сервере и повторённое на другом, иначе оставило бы на ENTRY правило самого
    # первого адреса. При том же адресе убирать нечего.
    retired = [str(item) for item in entry_vars.get("front_retired_public_ipv4s") or [] if item]
    for address in (str(entry_vars.get("front_previous_public_ipv4") or ""), old_ipv4):
        if address and address not in retired:
            retired.append(address)
    retired = [address for address in retired if address != new_ipv4]
    if retired:
        entry_vars["front_retired_public_ipv4s"] = retired
    else:
        entry_vars.pop("front_retired_public_ipv4s", None)
    if same_address:
        entry_vars.pop("front_previous_public_ipv4", None)
    else:
        entry_vars["front_previous_public_ipv4"] = old_ipv4
    yaml_write(entry_path, entry_vars)
    front_vars.update(
        {"front_active_id": f"front-{secrets.token_hex(3)}", "front_replacement_state": "restored"}
    )
    for stale in ("front_previous_public_ipv4", "front_previous_origin_domain"):
        front_vars.pop(stale, None)
    yaml_write(front_path, front_vars)

    current.update(
        {
            "ansible_host": new_ipv4,
            "ansible_user": new_user,
            "ansible_port": new_port,
            "ansible_become": True,
            "ansible_ssh_private_key_file": str(ssh_private),
            "ssh_listen_port": managed_port,
            "security_allow_ssh_port_change": new_port != managed_port,
            "security_automation_source_ipv4": automation_source_ipv4,
        }
    )
    for stale in ("ansible_become_method", "ansible_become_password", "security_previous_ssh_port"):
        current.pop(stale, None)
    if keep_become:
        current["ansible_become_password"] = "{{ vault_front_become_password }}"
    if "runtime_secrets_advertise_ipv4" in current:
        current["runtime_secrets_advertise_ipv4"] = new_ipv4
    yaml_write(hosts_path, hosts_document)

    # Новый сервер проходит тот же двухшаговый переход SSH, что и при установке.
    if all_vars.get("security_finalize_admin_access") is not False:
        all_vars["security_finalize_admin_access"] = False
        yaml_write(all_path, all_vars)

    if not same_address:
        forget_ssh_host(old_address, old_ports)
    remember_replacement(
        state_root, production, schema=1, slot="front", host=name, skip=skipped,
        started=cascade_state.stamp(),
    )
    print(
        f"Production inventory обновлён: FRONT восстанавливается на новом сервере "
        f"({old_address} → {new_ipv4}); он будет установлен текущим deploy."
    )
    return True


def front_restored(production: Path) -> bool:
    """Записано ли в inventory, что FRONT восстановлен и ждёт подтверждения пути через CDN."""
    front_path = production / "group_vars" / "front.yml"
    return front_path.is_file() and load_yaml(front_path).get("front_replacement_state") == "restored"


def front_restore_unfinished(state_root: Path | None) -> bool:
    """Начато ли восстановление FRONT, применение которого ещё не дошло до конца.

    Отметку ставит restore_front и снимает запуск, применивший её целиком. Пока
    она есть, состояние «восстанавливается» менять нельзя: по нему роль front
    берёт пользователей и сертификат из копии.
    """
    return (pending_replacement(state_root) or {}).get("slot") == "front"


def http_status(url: str, timeout: float = 10.0, address: str = "") -> int | None:
    """Код ответа на GET по HTTPS; None - ответа нет. Перенаправления не выполняются.

    address - адрес, с которым устанавливается соединение вместо того, на который
    указывает имя: сертификат при этом проверяется по имени. Так запрос попадает
    на названный сервер, что бы ни помнил резолвер.
    """
    import http.client

    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    if parsed.scheme != "https" or not host:
        return None
    connection = http.client.HTTPSConnection(host, parsed.port or 443, timeout=timeout)
    try:
        if address:
            raw = socket.create_connection((address, parsed.port or 443), timeout=timeout)
            connection.sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
        connection.request("GET", parsed.path or "/", headers={"Connection": "close"})
        return int(connection.getresponse().status)
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def cdn_reaches_front(front_vars: dict, address: str = "") -> bool | None:
    """Ходит ли CDN на нынешний FRONT.

    Один и тот же запрос на путь XHTTP уходит через CDN и напрямую на сервер:
    по имени origin-домена, но на адрес address, если он назван. Путь не
    кэшируется, поэтому совпавший ответ значит, что CDN доходит до сервера,
    который отвечает так же; ответ 5xx от CDN при исправном сервере - что он ещё
    ходит по прежнему адресу. None - сам FRONT не ответил, сравнить не с чем.
    """
    origin = str(front_vars.get("front_origin_domain") or "")
    cdn = str(front_vars.get("front_cdn_domain") or "")
    path = str(front_vars.get("front_xhttp_path") or "/")
    direct = http_status(f"https://{origin}{path}", address=address)
    if direct is None or direct >= 500:
        return None
    return http_status(f"https://{cdn}{path}") == direct


def activate_restored_front(production: Path) -> None:
    """Вернуть FRONT к обычному состоянию: путь через CDN снова обязательная проверка."""
    entry_path = production / "group_vars" / "entry.yml"
    front_path = production / "group_vars" / "front.yml"
    entry_vars = load_yaml(entry_path)
    front_vars = load_yaml(front_path)
    entry_vars["front_replacement_state"] = "active"
    front_vars["front_replacement_state"] = "active"
    for document in (entry_vars, front_vars):
        document.pop("front_previous_public_ipv4", None)
        document.pop("front_retired_public_ipv4s", None)
    yaml_write(entry_path, entry_vars)
    yaml_write(front_path, front_vars)


def settle_restored_front(production: Path, wait_seconds: int = 0) -> bool:
    """Если CDN уже ходит на восстановленный FRONT, вернуть его к обычному состоянию.

    Возвращает True, когда inventory изменён: проверку через CDN на самом сервере
    обновит следующее применение. Для FRONT без CDN ждать нечего.
    """
    if not front_restored(production):
        return False
    front_vars = load_yaml(production / "group_vars" / "front.yml")
    if "cdn" in (front_vars.get("front_access_modes") or []):
        # Прямой запрос идёт на адрес нового сервера: резолвер этого узла может ещё
        # помнить прежний адрес origin-домена.
        entry_path = production / "group_vars" / "entry.yml"
        address = str((load_yaml(entry_path) if entry_path.is_file() else {}).get("front_public_ipv4") or "")
        deadline = time.monotonic() + wait_seconds
        if wait_seconds:
            print(f"Проверка: CDN ходит на новый FRONT (до {wait_seconds // 60} минут)...")
        while True:
            reached = cdn_reaches_front(front_vars, address)
            if reached or time.monotonic() >= deadline:
                break
            time.sleep(FRONT_CDN_WAIT_STEP_SECONDS)
        if reached is None:
            # Сам FRONT не ответил: восстановление ещё не закончено либо сервер
            # недоступен. О пути через CDN сказать нечего.
            if wait_seconds:
                print(
                    f"Новый FRONT не отвечает по HTTPS ({address or 'адрес неизвестен'}, имя "
                    f"{front_vars.get('front_origin_domain')}): путь через CDN сверить не с чем. "
                    "Проверьте сервер и выполните kalimera-deploy --resume."
                )
            return False
        if not reached:
            print(
                "CDN ещё не дошёл до нового FRONT: он ходит по прежнему адресу origin-домена "
                f"{front_vars.get('front_origin_domain')} либо источник в ресурсе CDN задан адресом, "
                "а не именем. Прямой доступ к FRONT работает; путь через CDN awg-health показывает "
                "как замечание. Когда CDN обновит адрес, выполните kalimera-deploy --resume: "
                "проверка через CDN вернётся к обычной."
            )
            return False
    activate_restored_front(production)
    print("FRONT восстановлен: состояние возвращено к обычному, проверка через CDN снова обязательна.")
    return True


def finish_front_restore(
    repo: Path, production: Path, hosts_path: Path, vault_password: Path, variables: dict[str, object]
) -> None:
    """Последний шаг восстановления FRONT, когда полное применение и проверки прошли.

    Когда CDN дошёл до нового сервера, состояние возвращается к обычному, и
    проверка через CDN на самом сервере снова становится обязательной. Если CDN ещё
    ходит по прежнему адресу, запуск на этом заканчивается: путь через CDN остаётся
    замечанием awg-health.

    Смена состояния касается только FRONT (на ENTRY «restored» и «active» дают одно
    и то же), и её применяет front.yml. Поэтому после него inventory считается
    применённым целиком: иначе запуск без недоступного сервера (--skip-unreachable)
    и через туннель (--via-tunnel) отказывал бы до следующего полного deploy.
    """
    if not front_restored(production):
        return
    with cascade_state.OPERATION.bookkeeping():
        if settle_restored_front(production, FRONT_CDN_WAIT_SECONDS):
            ansible(repo, hosts_path, vault_password, "playbooks/front.yml", variables)
            ansible(repo, hosts_path, vault_password, "playbooks/verify.yml")


# --- Ключ API провайдера DNS: A-записи имён каскада меняет установщик ---
#
# Когда новый сервер занимает место прежнего, имя, по которому к нему ходят,
# должно указать на новый адрес: origin-домен FRONT (по нему к серверу идёт CDN)
# и имя запасного транспорта EXIT (его сверяет наблюдатель). Без ключа API запись
# меняет владелец в панели провайдера, и восстановление ждёт его. С ключом
# установщик меняет запись сам, а если команда после этого не дошла до записи
# inventory - возвращает прежнее значение.
#
# Ключ лежит в каталоге состояния контроллера зашифрованным паролем Vault, как
# копия состояния FRONT. В inventory он не входит: ревизия конфигурации от него не
# зависит, и сохранить ключ можно без применения. На серверы ключ не попадает.

DNS_API_DIRNAME = "dns-api"
DNS_API_TOKEN_NAME = "token.vault"
DNS_API_STATUS_NAME = "status.json"
# Строка для cascade-check: когда ключ проверен и что показала проверка.
DNS_API_REPORT_NAME = "dns-api"
# Как назван в списках имён тот, на который указывает запасной профиль AmneziaWG.
NAMED_PROFILE_TITLE = "имя запасного профиля AmneziaWG"


class DnsChange(NamedTuple):
    """Запись, изменённая командой, которая ещё не записала inventory."""

    client: object
    zone: str
    previous: dns_api.Record | None
    current: dns_api.Record


# Изменения записей с начала команды замены или восстановления сервера.
DNS_CHANGES: list[DnsChange] = []


def dns_api_location(state_root: Path) -> tuple[Path, Path]:
    directory = state_root / DNS_API_DIRNAME
    return directory / DNS_API_TOKEN_NAME, directory / DNS_API_STATUS_NAME


def dns_api_status(state_root: Path | None) -> dict | None:
    """Сведения о сохранённом ключе API без самого ключа; None - ключа нет."""
    if state_root is None:
        return None
    token_path, status_path = dns_api_location(state_root)
    status = cascade_state.load_json(status_path)
    return status if status and token_path.is_file() else None


def dns_client(token: str) -> dns_api.Cloudflare:
    """Клиент API провайдера DNS. Отдельная функция: тесты подменяют её стендом."""
    return dns_api.Cloudflare(token)


def load_dns_token(state_root: Path, vault_password: Path) -> str:
    """Открыть сохранённый ключ API; ValueError называет причину отказа."""
    token_path, _status_path = dns_api_location(state_root)
    try:
        return vault_cipher(vault_password).decrypt(token_path.read_bytes()).decode("utf-8").strip()
    except Exception as error:  # noqa: BLE001 - любая ошибка чтения и расшифровки значит одно: ключа нет
        raise ValueError(f"файл ключа не открывается ({type(error).__name__})") from error


def save_dns_api(state_root: Path, vault_password: Path, token: str, status: dict) -> None:
    token_path, status_path = dns_api_location(state_root)
    encrypted = vault_cipher(vault_password).encrypt(token.encode("utf-8"))
    cascade_state.write_private(token_path, encrypted.decode("ascii"))
    cascade_state.write_private(status_path, json.dumps(status, ensure_ascii=False, indent=2) + "\n")


def cascade_dns_names(production: Path) -> list[tuple[str, str, str]]:
    """Имена каскада, которые должны указывать на свои серверы: (имя, что это, адрес сервера).

    Это имена, которые меняются вместе с адресом сервера: origin-домен FRONT, имена
    запасного транспорта EXIT и имя запасного профиля AmneziaWG на ENTRY. CDN-домен
    указывает на провайдера CDN и при замене сервера не меняется.
    """
    names: list[tuple[str, str, str]] = []
    hosts_path = production / "hosts.yml"
    all_path = production / "group_vars" / "all" / "main.yml"
    if not hosts_path.is_file():
        return names
    children = load_yaml(hosts_path).get("all", {}).get("children", {})
    front = configured_front(production)
    if front is not None:
        _name, variables, front_vars = front
        origin = str(front_vars.get("front_origin_domain") or "").strip().lower()
        if origin:
            names.append((origin, "origin-домен FRONT", str(variables.get("ansible_host") or "")))
    all_vars = load_yaml(all_path) if all_path.is_file() else {}
    if all_vars.get("transit_tls_enabled"):
        exit_hosts = children.get("exit", {}).get("hosts", {})
        for host, variables in exit_hosts.items() if isinstance(exit_hosts, dict) else []:
            if not isinstance(variables, dict):
                continue
            name = str(variables.get("transit_tls_server_name") or "").strip().lower()
            if not name:
                continue
            slot = next((item for item in EXIT_SLOTS if item.host == host), None)
            title = f"имя запасного транспорта, {slot.who if slot else host}"
            names.append((name, title, str(variables.get("ansible_host") or "")))
    entry_path = production / "group_vars" / "entry.yml"
    entry_vars = load_yaml(entry_path) if entry_path.is_file() else {}
    named = str(entry_vars.get(NAMED_PROFILE_KEY) or "").strip().lower()
    if named:
        names.append((named, NAMED_PROFILE_TITLE, entry_public_address(production)))
    return names


def dns_known_zone(status: dict, name: str) -> str | None:
    """Идентификатор зоны имени по сохранённым сведениям, без обращения к провайдеру."""
    known = status.get("names")
    if isinstance(known, dict) and dns_api.valid_identifier(str(known.get(name) or "")):
        return str(known[name])
    zones = status.get("zones")
    best = ""
    for zone_name in zones if isinstance(zones, dict) else {}:
        if (name == zone_name or name.endswith(f".{zone_name}")) and len(zone_name) > len(best):
            best = zone_name
    if best and dns_api.valid_identifier(str(zones[best])):
        return str(zones[best])
    return None


def remember_dns_zone(state_root: Path, status: dict, name: str, zone: str) -> None:
    """Записать зону имени, запись которого ключ уже сменил: --dns-api называет его управляемым."""
    names = status.get("names") if isinstance(status.get("names"), dict) else {}
    if names.get(name) == zone:
        return
    status["names"] = {**names, name: zone}
    with contextlib.suppress(OSError):
        cascade_state.write_private(
            dns_api_location(state_root)[1], json.dumps(status, ensure_ascii=False, indent=2) + "\n"
        )


def dns_zone_for(client: object, status: dict, name: str) -> str | None:
    """Идентификатор зоны имени: из сохранённых сведений, а для нового имени - поиском."""
    known = dns_known_zone(status, name)
    if known is not None:
        return known
    try:
        found = client.zone_of(name)
    except dns_api.DnsApiError:
        return None
    return found[0] if found else None


def dns_point(state_root: Path | None, vault_password: Path, name: str, ipv4: str, what: str) -> bool:
    """Направить имя на адрес через API провайдера DNS.

    False - ключа нет либо провайдер отказал: причина названа, запись остаётся
    владельцу. Изменение запоминается в DNS_CHANGES, чтобы команда, которая не
    дошла до записи inventory, вернула прежнее значение.
    """
    status = dns_api_status(state_root)
    if status is None or state_root is None:
        return False
    try:
        client = dns_client(load_dns_token(state_root, vault_password))
        zone = dns_zone_for(client, status, name)
        if zone is None:
            print(
                f"{what}: зона имени {name} ключу API провайдера DNS не видна. Запись меняется вручную; "
                "обновить сведения о ключе: kalimera-deploy --dns-api set"
            )
            return False
        previous, current = client.point(zone, name, ipv4)
    except dns_api.DnsWriteUnconfirmed as error:
        # Запись отправлена, ответа нет: она могла измениться. Изменение учтено,
        # чтобы команда, которая остановится, вернула прежнее значение.
        DNS_CHANGES.append(DnsChange(client, zone, error.previous, error.wanted))
        print(
            f"{what}: провайдер DNS не подтвердил изменение записи {name}: {error}. Изменилась ли "
            "запись, неизвестно. Если команда остановится, установщик вернёт прежнее значение."
        )
        return False
    except (dns_api.DnsApiError, ValueError) as error:
        print(f"{what}: запись {name} через API провайдера DNS не изменена: {error}. Запись меняется вручную.")
        return False
    remember_dns_zone(state_root, status, name, zone)
    if previous is not None and previous == current:
        print(f"{what}: A-запись {name} уже указывает на {ipv4}.")
        return True
    DNS_CHANGES.append(DnsChange(client, zone, previous, current))
    before = previous.content if previous is not None else "записи не было"
    print(
        f"{what}: A-запись {name} изменена через API провайдера DNS ({before} → {ipv4}, срок "
        f"хранения {current.seconds} с). Резолверы могут помнить прежний адрес до "
        f"{previous.seconds if previous is not None else current.seconds} с."
    )
    return True


def keep_dns_changes() -> None:
    """Записи DNS, изменённые командой, остаются: дальше команда пишет inventory.

    После этой строки каскад описан уже с новым сервером, пусть запись и
    оборвётся на середине. Вернуть A-запись к прежнему серверу значило бы
    разойтись с inventory.
    """
    DNS_CHANGES.clear()


def undo_dns_changes() -> None:
    """Вернуть записи, изменённые командой, которая не дошла до записи inventory."""
    while DNS_CHANGES:
        change = DNS_CHANGES.pop()
        name = change.current.name
        if change.previous is None:
            print(
                f"A-запись {name} создана этой командой и оставлена: если она не нужна, удалите её "
                "у провайдера DNS."
            )
            continue
        try:
            change.client.put_back(change.zone, change.previous)
        except dns_api.DnsApiError as error:
            print(
                f"A-запись {name} НЕ возвращена к {change.previous.content}: {error}. Верните её "
                "у провайдера DNS вручную."
            )
        else:
            print(f"A-запись {name} возвращена к прежнему значению ({change.previous.content}).")


@contextlib.contextmanager
def dns_changes_follow_the_command() -> Iterator[None]:
    """Записи DNS, изменённые командой, остаются, только если команда записала inventory.

    Команда замены или восстановления сервера меняет запись последним шагом
    перед записью inventory. Если она после этого остановилась, каскад остался
    на прежнем сервере, и запись возвращается к нему.
    """
    DNS_CHANGES.clear()
    try:
        yield
    except BaseException:
        undo_dns_changes()
        raise
    finally:
        DNS_CHANGES.clear()


def current_public_ipv4(name: str) -> str:
    """На какой адрес указывает имя сейчас; пустая строка - имя не разрешается в один публичный адрес."""
    try:
        return resolve_single_public_ipv4(name, name)
    except SystemExit:
        return ""


def note_dns_api_checked(state: str, matched: int, total: int, expires_on: str, note: str) -> None:
    """Записать для cascade-check итог проверки ключа API провайдера DNS."""
    line = "\t".join(
        (str(int(time.time())), utc_now_text(), state, str(matched), str(total), expires_on or "-", note or "-")
    )
    try:
        CONTROLLER_BACKUP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        report = CONTROLLER_BACKUP_DIR / DNS_API_REPORT_NAME
        temporary = report.with_name(f".{report.name}.tmp")
        temporary.write_text(line.replace("\n", " ") + "\n", encoding="utf-8")
        temporary.chmod(0o600)
        os.replace(temporary, report)
    except OSError:
        # Каталог отчётов есть только на управляющем ENTRY.
        pass


def dns_api_rows(client: object, status: dict, names: list[tuple[str, str, str]]) -> list[dict]:
    """Что провайдер хранит для каждого имени каскада.

    Строка: имя, что это, адрес сервера, зона, записи и причина, по которой имя
    установщику недоступно (пустая - доступно).
    """
    rows: list[dict] = []
    for name, what, address in names:
        row = {"name": name, "what": what, "address": address, "zone": "", "records": [], "problem": ""}
        zone = dns_zone_for(client, status, name)
        if zone is None:
            row["problem"] = "зона ключу не видна"
        else:
            row["zone"] = zone
            try:
                row["records"] = client.a_records(zone, name)
            except dns_api.DnsApiError as error:
                row["problem"] = str(error)
        rows.append(row)
    return rows


def dns_row_text(row: dict) -> str:
    """Строка о имени каскада для владельца."""
    records = row["records"]
    if row["problem"]:
        state = f"недоступно: {row['problem']}"
    elif not records:
        state = "A-записи нет: установщик создаст её при замене сервера"
    elif len(records) > 1:
        state = f"несколько A-записей ({', '.join(record.content for record in records)}): оставьте одну"
    elif records[0].proxied:
        state = "запись проксируется провайдером: выключите проксирование"
    elif row["address"] and records[0].content != row["address"]:
        state = f"указывает на {records[0].content}, а сервер - {row['address']}"
    else:
        state = f"указывает на {records[0].content}, срок хранения {records[0].seconds} с"
    return f"{row['name']} ({row['what']}): {state}"


def dns_row_ready(row: dict) -> bool:
    """Сможет ли установщик сменить адрес этого имени."""
    records = row["records"]
    return not row["problem"] and len(records) <= 1 and not (records and records[0].proxied)


def dns_row_matches(row: dict) -> bool:
    records = row["records"]
    return dns_row_ready(row) and len(records) == 1 and (not row["address"] or records[0].content == row["address"])


def dns_api_set(production: Path, vault_password: Path, state_root: Path) -> None:
    """Сохранить ключ API провайдера DNS (kalimera-deploy --dns-api set)."""
    if not vault_password.is_file():
        fail("Для сохранения ключа API нужен пароль Ansible Vault")
    names = cascade_dns_names(production)
    if not names:
        fail(
            "В каскаде нет имён, которые меняются вместе с адресом сервера: FRONT не подключён, запасной "
            "транспорт и запасной профиль с именем выключены. Ключ API не нужен."
        )
    ui_panel(
        "КЛЮЧ API ПРОВАЙДЕРА DNS (CLOUDFLARE)",
        [
            "С ключом установщик сам меняет A-записи, когда новый сервер занимает",
            "место прежнего: " + ", ".join(name for name, _what, _address in names) + ".",
            "Создайте ключ в Cloudflare: My Profile → API Tokens → Create Token →",
            "шаблон «Edit zone DNS». Ограничьте его зонами этих имён (Zone Resources)",
            "и адресом этого сервера (Client IP Address Filtering): других прав и",
            "других адресов ключу не нужно. Глобальный ключ учётной записи не подходит.",
            "Ключ хранится на этом ENTRY зашифрованным паролем Vault и входит в копию",
            "состояния контроллера. На остальные серверы он не попадает.",
        ],
        "cyan",
    )
    token = prompt_secret("Ключ API Cloudflare (ввод скрыт): ").strip()
    try:
        client = dns_client(token)
    except dns_api.DnsApiError as error:
        fail(f"Ключ API не принят: {error}. Ничего не сохранено.")
    token_state = client.token_state() or {}
    if token_state.get("status") and token_state["status"] != "active":
        fail(f"Провайдер DNS сообщает, что ключ не действует ({token_state['status']}). Ничего не сохранено.")

    status: dict = {"schema": 1, "provider": "cloudflare", "zones": {}, "names": {}}
    for name, _what, _address in names:
        if dns_known_zone(status, name) is not None:
            continue
        try:
            found = client.zone_of(name)
        except dns_api.DnsApiError as error:
            # Ключу с одним правом на DNS зоны провайдер может не показать список
            # зон: тогда идентификатор зоны называет владелец.
            print(f"Зона имени {name} по имени не найдена: {error}.")
            found = None
        if found:
            status["zones"][found[1]] = found[0]
            continue
        zone_id = prompt(
            f"Zone ID зоны, в которой лежит {name} (страница зоны в Cloudflare, блок API; Enter - пропустить)",
            "",
        ).strip().lower()
        if not zone_id:
            continue
        if not dns_api.valid_identifier(zone_id):
            fail("Zone ID состоит из 32 шестнадцатеричных знаков. Ничего не сохранено.")
        status["names"][name] = zone_id

    rows = dns_api_rows(client, status, names)
    for row in rows:
        if dns_row_ready(row) and row["zone"]:
            status["names"][row["name"]] = row["zone"]
    ready = [row for row in rows if dns_row_ready(row)]
    print("Имена каскада у провайдера DNS:")
    for row in rows:
        print(f"  {dns_row_text(row)}")
    if not ready:
        fail("Ключ не даёт доступа ни к одному имени каскада. Ничего не сохранено.")

    # Чтение записей не показывает права на запись. Оно проверяется записью тех же
    # значений в одну из записей: содержимое записи не меняется.
    probe = next((row for row in ready if row["records"]), None)
    if probe is not None:
        try:
            client.put_back(probe["zone"], probe["records"][0])
        except dns_api.DnsApiError as error:
            if error.denied:
                fail(f"Ключ читает записи, но не может их изменять: {error}. Ничего не сохранено.")
            # Отказ не о правах ключа (например, провайдер не принял запись без
            # изменений): право записи покажет первая замена сервера.
            print(f"Право изменять записи не проверено: {error}.")
        else:
            print(f"Право изменять записи проверено на {probe['name']}: запись переписана теми же значениями.")

    slow = [row for row in ready if row["records"] and row["records"][0].seconds > dns_api.MAX_KEPT_TTL_SECONDS]
    if slow and prompt_bool(
        "Срок хранения записей "
        + ", ".join(row["name"] for row in slow)
        + f" больше пяти минут. Снизить до {dns_api.MIN_TTL_SECONDS} секунд сейчас",
        True,
    ):
        for row in slow:
            try:
                client.point(row["zone"], row["name"], row["records"][0].content)
            except dns_api.DnsApiError as error:
                print(f"Срок хранения {row['name']} не изменён: {error}.")
            else:
                print(f"Срок хранения {row['name']}: {dns_api.MIN_TTL_SECONDS} с.")

    status.update({"saved": utc_now_text(), "expires_on": str(token_state.get("expires_on") or "")})
    save_dns_api(state_root, vault_password, token, status)
    matched = sum(1 for row in rows if dns_row_matches(row))
    skipped = [row["name"] for row in rows if not dns_row_ready(row)]
    note_dns_api_checked(
        "ok" if not skipped else "partial", matched, len(rows), status["expires_on"], ", ".join(skipped)
    )
    print(
        f"Ключ API провайдера DNS сохранён: установщик меняет записи {len(ready)} из {len(rows)} имён каскада."
        + (f" Срок действия ключа: до {status['expires_on']}." if status["expires_on"] else "")
    )
    if skipped:
        print(f"Вручную остаются: {', '.join(skipped)}.")


def dns_api_check(production: Path, vault_password: Path, state_root: Path, quiet: bool = False) -> bool | None:
    """Проверить сохранённый ключ и записи имён каскада; None - ключа нет.

    Ничего не изменяет у провайдера. Итог читает cascade-check.
    """
    status = dns_api_status(state_root)
    if status is None:
        if not quiet:
            print("Ключ API провайдера DNS не сохранён. Сохранить: kalimera-deploy --dns-api set")
        return None
    names = cascade_dns_names(production)
    try:
        client = dns_client(load_dns_token(state_root, vault_password))
        token_state = client.token_state() or {}
        rows = dns_api_rows(client, status, names)
    except (dns_api.DnsApiError, ValueError) as error:
        note_dns_api_checked("fail", 0, len(names), str(status.get("expires_on") or ""), str(error))
        print(f"Ключ API провайдера DNS не прошёл проверку: {error}.")
        return False
    expires_on = str(token_state.get("expires_on") or status.get("expires_on") or "")
    inactive = bool(token_state.get("status")) and token_state["status"] != "active"
    broken = [row["name"] for row in rows if not dns_row_ready(row)]
    matched = sum(1 for row in rows if dns_row_matches(row))
    if not quiet:
        print("Имена каскада у провайдера DNS:")
        for row in rows:
            print(f"  {dns_row_text(row)}")
    if inactive or (rows and len(broken) == len(rows)):
        reason = f"ключ не действует ({token_state.get('status')})" if inactive else "; ".join(
            sorted({row["problem"] or "запись недоступна" for row in rows})
        )
        note_dns_api_checked("fail", matched, len(rows), expires_on, reason)
        print(f"Ключ API провайдера DNS не прошёл проверку: {reason}.")
        return False
    note_dns_api_checked("partial" if broken else "ok", matched, len(rows), expires_on, ", ".join(broken))
    print(
        f"Ключ API провайдера DNS действует: записи {len(rows) - len(broken)} из {len(rows)} имён каскада "
        "установщик может менять."
        + (f" Срок действия ключа: до {expires_on}." if expires_on else "")
    )
    return True


def dns_api_remove(state_root: Path) -> None:
    """Удалить сохранённый ключ API провайдера DNS (kalimera-deploy --dns-api remove)."""
    token_path, status_path = dns_api_location(state_root)
    existed = token_path.is_file() or status_path.is_file()
    for path in (token_path, status_path, CONTROLLER_BACKUP_DIR / DNS_API_REPORT_NAME):
        with contextlib.suppress(OSError):
            path.unlink()
    with contextlib.suppress(OSError):
        token_path.parent.rmdir()
    if existed:
        print(
            "Ключ API провайдера DNS удалён с этого ENTRY. В прежних копиях состояния контроллера он "
            "остаётся: отзовите ключ у провайдера, если он больше не нужен."
        )
    else:
        print("Ключ API провайдера DNS не был сохранён.")


def dns_api_show(production: Path, state_root: Path) -> None:
    """Показать, сохранён ли ключ и какие имена он обслуживает (kalimera-deploy --dns-api)."""
    status = dns_api_status(state_root)
    names = cascade_dns_names(production)
    if status is None:
        lines = ["Ключ API провайдера DNS не сохранён: A-записи при замене сервера меняет владелец."]
        if names:
            lines.append("Имена каскада: " + ", ".join(name for name, _what, _address in names) + ".")
        lines.append("Сохранить ключ: kalimera-deploy --dns-api set")
        ui_panel("КЛЮЧ API ПРОВАЙДЕРА DNS", lines, "cyan")
        return
    managed = status.get("names") if isinstance(status.get("names"), dict) else {}
    lines = [
        f"Ключ сохранён {status.get('saved', '')}; провайдер: Cloudflare."
        + (f" Действует до {status['expires_on']}." if status.get("expires_on") else ""),
    ]
    for name, what, _address in names:
        lines.append(f"{name} ({what}): " + ("меняет установщик" if name in managed else "меняется вручную"))
    lines.append("Проверить ключ и записи: kalimera-deploy --dns-api check")
    lines.append("Заменить ключ: kalimera-deploy --dns-api set; удалить: kalimera-deploy --dns-api remove")
    ui_panel("КЛЮЧ API ПРОВАЙДЕРА DNS", lines, "cyan")


# --- Смена публичного адреса ENTRY (docs/operations.md, «Облако сменило адрес ENTRY») ---
#
# Облако меняет адрес целиком: прежний пропадает сразу. Допустить новый на EXIT и
# FRONT может только владелец (entry-address allow), потому что ENTRY туда уже не
# пускают. Остальное делает команда --entry-move: узнаёт новый адрес у серверов, а
# не со слов, меняет A-записи, inventory и настройки серверов. Сама она не
# запускается: адрес меняет владелец, и он же решает, когда переводить каскад.
# --entry-move-check ничего не меняет: это проверка готовности до смены адреса.

ENTRY_MOVE_COMMAND = "kalimera-deploy --resume --entry-move"
ENTRY_HOST_KEY = Path("/etc/ssh/ssh_host_ed25519_key.pub")
# Копия контроллера обновляется раз в сутки и после каждого deploy.
ENTRY_MOVE_BACKUP_HOURS = 48
# Имена, по которым видно, работает ли на ENTRY зарубежный DNS: то же имя, что
# проверяет начало site.yml, и адрес API провайдера DNS.
DNS_PROBE_NAME = "archive.ubuntu.com"
DNS_API_HOST = str(urllib.parse.urlsplit(dns_api.API_ROOT).hostname)
# Сколько ждать DNS после возврата туннеля: попыток и секунд между ними.
MOVED_DNS_ATTEMPTS = 12
MOVED_DNS_PAUSE_SECONDS = 5


def moved_entry(state_root: Path | None) -> dict | None:
    """Смена адреса ENTRY, которая ещё не применена целиком: прежние адреса и новый."""
    moved = (pending_replacement(state_root) or {}).get("moved")
    if not isinstance(moved, dict) or not moved.get("new"):
        return None
    return {"old": [str(item) for item in moved.get("old") or []], "new": str(moved["new"])}


def managed_servers(hosts_document: dict) -> list[tuple[str, str, dict]]:
    """EXIT и FRONT, на которые ENTRY входит по SSH: (группа, имя, переменные)."""
    children = hosts_document.get("all", {}).get("children", {})
    found = []
    for group in ("exit", "front"):
        hosts = children.get(group, {}).get("hosts", {})
        for name, variables in (hosts.items() if isinstance(hosts, dict) else []):
            if isinstance(variables, dict) and variables.get("ansible_connection") != "local":
                found.append((group, str(name), variables))
    return found


def server_title(group: str, name: str, variables: dict) -> str:
    slot = next((item for item in EXIT_SLOTS if item.host == name), None)
    who = "FRONT" if group == "front" else slot.who if slot else name
    return f"{who} ({variables.get('ansible_host')})"


def server_login(variables: dict) -> tuple[str, str, int, Path]:
    return (
        str(variables.get("ansible_host") or ""), str(variables.get("ansible_user") or "kalimera"),
        int(variables.get("ansible_port") or 22), Path(str(variables.get("ansible_ssh_private_key_file") or "")),
    )


def server_answer(variables: dict, command: str) -> str:
    """Вывод короткой команды на сервере; пустая строка - команда не прошла."""
    host, user, port, key = server_login(variables)
    try:
        result = SESSION.run(
            [
                require_command("ssh"), "-n", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
                "-o", "ConnectTimeout=10", "-o", "ConnectionAttempts=1", *SSH_ALIVE_OPTIONS,
                "-i", str(key), "-p", str(port), f"{user}@{host}", command,
            ],
            check=False, text=True, capture_output=True, timeout=SSH_CHECK_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def entry_ssh_port(hosts_document: dict) -> int:
    hosts = hosts_document.get("all", {}).get("children", {}).get("entry", {}).get("hosts", {})
    variables = next(iter(hosts.values()), None) if isinstance(hosts, dict) else None
    variables = variables if isinstance(variables, dict) else {}
    return int(variables.get("ssh_listen_port") or variables.get("ansible_port") or 22)


def entry_reachable_at(address: str, port: int, variables: dict) -> bool:
    """Открывается ли SSH этого ENTRY по адресу: спрашивается сервер каскада.

    Адрес, с которого ENTRY выходит, и адрес, по которому на него приходят, - не
    одно и то же: без своего публичного адреса сервер выходит через общий шлюз
    облака, и клиенты по такому адресу до него не дойдут.
    """
    return server_answer(
        variables,
        f"timeout 8 bash -c 'exec 3<>/dev/tcp/{address}/{port} && IFS= read -r -t 5 line <&3 "
        "&& printf %s \"$line\"'",
    ).startswith("SSH-")


def require_controller_on_entry(hosts_document: dict) -> None:
    if not controller_runs_on_entry(hosts_document):
        fail(
            "Каскадом управляют с отдельной машины, а не с ENTRY: новый адрес ENTRY её доступа к "
            "серверам не меняет, и команда его не узнает. Что делать в этом случае - docs/operations.md, "
            "«Облако сменило адрес ENTRY». Ничего не изменено."
        )


def entry_names(production: Path) -> list[tuple[str, str]]:
    """Имена, которые указывают на ENTRY: (имя, что это)."""
    entry_path = production / "group_vars" / "entry.yml"
    entry_vars = load_yaml(entry_path) if entry_path.is_file() else {}
    names = []
    named = str(entry_vars.get(NAMED_PROFILE_KEY) or "").strip().lower()
    if named:
        names.append((named, NAMED_PROFILE_TITLE))
    # Адрес для клиентов может быть записан именем: по нему подключаются и клиенты,
    # и Xray на FRONT.
    endpoint = str(entry_vars.get("entry_public_endpoint") or "").strip().lower()
    if endpoint and not re.fullmatch(r"[0-9.]+", endpoint) and endpoint != named:
        names.append((endpoint, "имя ENTRY в профилях AmneziaWG"))
    return names


def with_new_address(value: object, old: list[str], new: str) -> object:
    """То же значение inventory, в котором прежние адреса ENTRY заменены новым."""
    if isinstance(value, dict):
        return {key: with_new_address(item, old, new) for key, item in value.items()}
    if isinstance(value, list):
        return [with_new_address(item, old, new) for item in value]
    if isinstance(value, str):
        for address in old:
            value = re.sub(rf"(?<![0-9.]){re.escape(address)}(?![0-9]|\.[0-9])", new, value)
    return value


def move_client_endpoints(clients_dir: Path, old: list[str], new: str) -> None:
    """Новый адрес ENTRY в сохранённых конфигах клиентов, созданных установщиком."""
    if not clients_dir.is_dir():
        return
    pattern = re.compile(
        rf"(?m)^(Endpoint\s*=\s*)(?:{'|'.join(re.escape(item) for item in old)})(?=:[0-9]+\s*$)"
    )
    for config in sorted(clients_dir.glob("*.conf")):
        text = config.read_text(encoding="utf-8")
        moved = pattern.sub(rf"\g<1>{new}", text)
        if moved == text:
            continue
        temporary = config.with_name(f".{config.name}.{secrets.token_hex(8)}.tmp")
        secure_write(temporary, moved.encode("utf-8"))
        os.replace(temporary, config)


def entry_resolves(name: str, attempts: int = 1) -> bool:
    """Находится ли имя на этом сервере; attempts - сколько раз спросить с паузой.

    Зарубежный DNS через EXIT идёт по туннелю, а он закрыт, пока EXIT не знает
    нового адреса ENTRY: до возврата туннеля не найдётся ни одно зарубежное имя.
    """
    for attempt in range(attempts):
        if attempt:
            time.sleep(MOVED_DNS_PAUSE_SECONDS)
        with contextlib.suppress(OSError, UnicodeError):
            if socket.getaddrinfo(name, None, socket.AF_INET):
                return True
    return False


def key_filter_hint(address: str) -> str:
    return (
        "Если ключ API ограничен по IP, провайдер отказал из-за нового адреса ENTRY: впишите "
        f"{address} в список разрешённых адресов ключа (у Cloudflare - Client IP Address Filtering)."
    )


def settle_moved_name(state_root: Path, vault_password: Path, name: str, title: str, address: str) -> None:
    """Направить имя на новый адрес ENTRY: ключом API либо руками владельца.

    Отказ провайдера смену адреса не останавливает: без имени каскад работает, и
    запись можно изменить позже. Что она прежняя, скажут итог и cascade-check.
    """
    with_key = dns_api_status(state_root) is not None
    if not entry_resolves(DNS_API_HOST if with_key else DNS_PROBE_NAME):
        print(
            f"{title}: зарубежные имена на ENTRY сейчас не находятся. Обычно причина в том, что DNS идёт "
            "через туннель, а EXIT ещё не знает нового адреса ENTRY."
        )
        print(
            f"Запись {name} → {address} установщик изменит сам, когда вернёт туннель."
            if with_key else
            f"Измените A-запись сами: {name} → {address}, без проксирования. Проверить её можно будет, "
            "когда вернётся туннель: если она не готова, об этом скажет итог."
        )
        return
    if dns_point(state_root, vault_password, name, address, title):
        return
    if with_key:
        print(key_filter_hint(address))
    print(f"Измените A-запись сами: {name} → {address}, без проксирования.")
    while True:
        answer = prompt("Enter - запись изменена, проверить; «+» - изменю позже, продолжить", "").strip()
        if answer == "+":
            return
        problem = named_record_problem(name, address)
        if not problem:
            print(f"Имя {name} указывает на ENTRY ({address}).")
            return
        print(f"Имя {name} не готово: {problem}.")


def finish_names_after_move(production: Path, state_root: Path, vault_password: Path, address: str) -> None:
    """Изменить A-записи, которые до возврата туннеля изменить было нельзя.

    Идёт уже во время применения: вопросов не задаёт и запуск не останавливает.
    Что запись не готова, скажет итог (entry_move_report).
    """
    names = entry_names(production)
    if not names or dns_api_status(state_root) is None or not entry_resolves(DNS_API_HOST, MOVED_DNS_ATTEMPTS):
        return
    for name, title in names:
        if named_record_problem(name, address) and not dns_point(state_root, vault_password, name, address, title):
            print(key_filter_hint(address))
    keep_dns_changes()


def moved_inventory(production: Path, old: list[str], new: str) -> InventoryWrites:
    """Записи во все файлы inventory, где ещё стоит прежний адрес ENTRY."""
    writes = InventoryWrites()
    for path in cascade_state.inventory_files(production):
        if path.suffix not in (".yml", ".yaml") or path.name == "vault.yml":
            continue
        document = load_yaml(path)
        updated = with_new_address(document, old, new)
        if updated != document:
            writes.yaml_write(path, updated)
    return writes


def finish_moved_inventory(production: Path, state_root: Path) -> bool:
    """Дописать inventory, если смену адреса оборвало между записями файлов.

    Отметка о смене ставится раньше записи. Если процесс погиб посреди неё, часть
    файлов осталась с прежним адресом: EXIT открыл бы туннель ему, а не новому.
    True - inventory изменён.
    """
    moved = moved_entry(state_root)
    if moved is None or not moved["old"]:
        return False
    move_client_endpoints(state_root / "clients", moved["old"], moved["new"])
    writes = moved_inventory(production, moved["old"], moved["new"])
    if not writes.contents:
        return False
    writes.apply()
    remember_replacement(state_root, production)
    print(f"Запись нового адреса ENTRY ({moved['new']}) в inventory была прервана: закончена.")
    return True


def refused_entry(
    silent: list[tuple[str, str, dict]], new: str, current: str
) -> str:
    """Почему смена адреса не начинается: серверы, которые не пускают ENTRY."""
    lines = [f"  {server_title(group, name, variables)}" for group, name, variables in silent]
    resting = quarantine_note([str(variables.get("ansible_host") or "") for _group, _name, variables in silent])
    servers = "\n".join([*lines, *([resting] if resting else [])])
    if new and new == current:
        return (
            f"Адрес ENTRY прежний ({current}): с него отвечают остальные серверы. Не отвечает:\n{servers}\n"
            "Дело не в адресе ENTRY: проверьте сам сервер. Ничего не изменено."
        )
    commands = "\n".join(
        f"  ssh -p {variables.get('ansible_port') or 22} {variables.get('ansible_user') or 'kalimera'}@"
        f"{variables.get('ansible_host')}" for _group, _name, variables in silent
    )
    return (
        f"ENTRY не пускают:\n{servers}\nВойдите на каждый со своего компьютера своим ключом:\n{commands}\n"
        f"и выполните: entry-address allow {new or 'НОВЫЙ_АДРЕС'}\n"
        + ("" if new else "Новый адрес ENTRY - в панели облака. ")
        + f"Затем повторите {ENTRY_MOVE_COMMAND}. Ничего не изменено."
        + (
            " Если сервер погиб и это не основной EXIT, добавьте ключ --skip-unreachable."
            if any(deferrable_host(group, variables) for group, _name, variables in silent) else ""
        )
    )


def move_entry_address(
    production: Path, vault_password: Path, state_root: Path, inventory_at_start: str = "",
    skip_allowed: bool = False,
) -> None:
    """Перевести каскад на новый публичный адрес ENTRY.

    Новый адрес - тот, с которого EXIT и FRONT видят ENTRY сейчас. Сначала
    меняются A-записи: по ним телефоны с запасным профилем возвращаются первыми.
    Затем inventory; серверы настраивает этот же запуск. Прерванную смену
    заканчивает и простой kalimera-deploy --resume: отметка о ней остаётся до
    полного применения.
    """
    hosts_document = load_yaml(production / "hosts.yml")
    require_controller_on_entry(hosts_document)
    current = entry_public_address(production)
    if not current:
        fail("В inventory нет публичного IPv4-адреса ENTRY: менять нечего")
    servers = managed_servers(hosts_document)
    print("Спрашиваю EXIT и FRONT, с какого адреса к ним приходит ENTRY...")
    seen = {name: remote_observed_ssh_source_ipv4(*server_login(variables)) for _group, name, variables in servers}
    addresses = sorted({address for address in seen.values() if address})
    if len(addresses) > 1:
        fail(
            "Серверы видят ENTRY с разных адресов: "
            + ", ".join(
                f"{server_title(group, name, variables)} - {seen[name]}"
                for group, name, variables in servers if seen[name]
            )
            + ". Каскаду нужен один: закрепите за ENTRY один публичный адрес. Ничего не изменено."
        )
    new = addresses[0] if addresses else ""
    moved = moved_entry(state_root)
    silent = [item for item in servers if not seen[item[1]]]
    required = [item for item in silent if not (skip_allowed and deferrable_host(item[0], item[2]))]
    if required:
        fail(refused_entry(silent, new, current))
    # Записи обычного запуска, остановленного из-за этого же сервера, и команды
    # --domains смене адреса не мешают, как и замене EXIT.
    stopped = bool(inventory_at_start) and inventory_at_start == stopped_run_inventory(state_root, plain_only=True)
    if silent and not stopped and not cascade_state.inventory_is_applied(state_root, inventory_at_start) and (
        pending_replacement(state_root) or {}
    ).get("inventory") != inventory_at_start:
        # После записи нового адреса чужие изменения сошли бы за часть его смены и
        # применились бы без этого сервера.
        fail(
            "Не отвечает по SSH: " + ", ".join(server_title(*item) for item in silent)
            + ". В inventory есть изменения, которые ещё не применены целиком (что это было: "
            "kalimera-deploy --journal). Смена адреса без сервера возможна только поверх inventory, "
            "применённого целиком. Верните сервер на связь и повторите команду. Ничего не изменено."
        )
    names = entry_names(production)
    if new == current:
        waiting = [(name, title) for name, title in names if named_record_problem(name, new)]
        if moved is None and not waiting:
            print(f"Адрес ENTRY не менялся: серверы видят его с {current}, как в inventory. Ничего не изменено.")
            raise SystemExit(0)
        print(
            f"Новый адрес {new} уже записан в inventory: продолжаю прерванную смену." if moved else
            f"Адрес ENTRY не менялся ({current}), но на него указывают не все имена: проверяю записи DNS."
        )
        for name, title in waiting:
            settle_moved_name(state_root, vault_password, name, title, new)
        keep_dns_changes()
        if moved is None:
            print("Inventory и серверы не изменены.")
            raise SystemExit(0)
        return
    answering = next(variables for _group, name, variables in servers if seen[name])
    port = entry_ssh_port(hosts_document)
    reachable = entry_reachable_at(new, port, answering)
    ui_panel("НОВЫЙ АДРЕС ENTRY", [
        f"{current} → {new}: с этого адреса ENTRY сейчас приходит на EXIT и FRONT.",
        f"Соединения на новый адрес до ENTRY доходят: SSH (порт {port}) отвечает."
        if reachable else
        f"Соединение с сервера каскада на {new}, порт {port}, до ENTRY не дошло. Либо это общий адрес "
        "облака только для исходящих, и клиенты по нему не подключатся, либо SSH закрыт в панели облака.",
        "Сверьте адрес с панелью облака: он должен быть закреплён за этим сервером (статический).",
        "Дальше: A-записи имён ENTRY, inventory, порты туннеля на EXIT, адрес ENTRY в Xray на FRONT, "
        "затем полное применение. После него прежний адрес нигде не допущен.",
    ], "cyan" if reachable else "yellow")
    if not prompt_bool("Перевести каскад на этот адрес", reachable):
        print("Каскад не переведён: inventory, записи DNS и серверы не изменены.")
        raise SystemExit(0)
    for name, title in names:
        settle_moved_name(state_root, vault_password, name, title, new)

    # Адрес мог смениться дважды до полного применения: прежние помнятся все.
    old = [item for item in dict.fromkeys([*(moved or {}).get("old", []), current]) if item != new]
    writes = moved_inventory(production, old, new)
    record: dict[str, object] = {"moved": {"old": old, "new": new}}
    if pending_replacement(state_root) is None:
        entry_hosts = hosts_document["all"]["children"]["entry"]["hosts"]
        record.update(
            schema=1, slot="entry", host=str(next(iter(entry_hosts))), skip=[], started=cascade_state.stamp()
        )

    def before_replace() -> None:
        # Отметка раньше inventory: оборванную запись закончит повтор команды.
        remember_replacement(state_root, production, **record)
        keep_dns_changes()

    writes.apply(before_replace)
    remember_replacement(state_root, production, **record)
    move_client_endpoints(state_root / "clients", old, new)
    inventory_updated(f"Production inventory обновлён: адрес ENTRY {current} → {new}.")


def restore_links_after_move(repo: Path, hosts_path: Path, vault_password: Path, moved: dict) -> None:
    """Вернуть связь по новому адресу до полного применения (playbooks/entry-move.yml).

    Полное применение доходит до EXIT и FRONT последними, а без этого шага каскад
    всё это время стоит. Всё, что он меняет, полное применение делает тоже, поэтому
    его ошибка запуск обычно не останавливает. Исключение - зарубежный DNS через
    EXIT: без туннеля имена на ENTRY не находятся, и полное применение остановилось
    бы на проверке DNS, не дойдя до EXIT.
    """
    for attempt in (1, 2):
        try:
            ansible(
                repo, hosts_path, vault_password, "playbooks/entry-move.yml",
                {"entry_move_previous": ",".join(moved["old"])},
            )
            return
        except SystemExit:
            if attempt == 1:
                print("Вернуть связь по новому адресу не удалось, повторяю этот шаг один раз.")
    if not entry_resolves(DNS_PROBE_NAME, MOVED_DNS_ATTEMPTS):
        fail(
            "Вернуть связь по новому адресу не удалось: причина - в ошибке выше. Зарубежные имена на ENTRY "
            "при этом не находятся, поэтому полное применение не начато: оно остановилось бы на проверке "
            f"DNS. Новый адрес записан; устраните причину и повторите {ENTRY_MOVE_COMMAND}"
        )
    print(
        "Быстро вернуть связь по новому адресу не удалось. Продолжаю: то же самое сделает полное "
        "применение, связь появится позже."
    )


def entry_moved_unnoticed(production: Path, saved: str, observed: str) -> bool:
    """Сменился ли адрес ENTRY, о чём inventory ещё не знает.

    Отдельный адрес для исходящих, который отличался от адреса для клиентов и
    раньше, - не смена адреса.
    """
    address = entry_public_address(production)
    return bool(address) and saved == address and observed != address


def old_entry_address_left(
    repo: Path, hosts_path: Path, vault_password: Path, old: list[str]
) -> list[tuple[str, list[str]]]:
    """Где на серверах ещё встречается прежний адрес ENTRY: (сервер, места).

    UFW хранит копии правил после каждого сброса, а редакторы - прежние файлы:
    это не действующие настройки, и они пропускаются.
    """
    patterns = " ".join(f"-e {shlex.quote(item)}" for item in old)
    command = (
        f"LC_ALL=C ufw status 2>/dev/null | grep -qwF {patterns} && echo 'правила UFW'; "
        f"grep -rIlwF {patterns} --exclude='*.rules.[0-9]*' --exclude='*~' --exclude='*.bak' "
        "/etc /usr/local/etc /usr/local/sbin /usr/local/libexec /home/*/.ssh/authorized_keys "
        "/root/.ssh/authorized_keys 2>/dev/null; true"
    )
    found = []
    children = load_yaml(hosts_path).get("all", {}).get("children", {})
    for group in ("entry", "exit", "front"):
        hosts = children.get(group, {}).get("hosts", {})
        for name in hosts if isinstance(hosts, dict) else []:
            if name in DEFERRED_HOSTS:
                continue
            result = ansible_adhoc(
                repo, hosts_path, vault_password, str(name), "shell", command, become=True, oneline=False
            )
            if result is None or result.returncode != 0:
                found.append((str(name), ["проверить не удалось"]))
                continue
            places = [line for line in result.stdout.splitlines() if line.startswith(("/", "правила UFW"))]
            if places:
                found.append((str(name), sorted(set(places))))
    return found


def entry_move_report(production: Path, moved: dict, left: list[tuple[str, list[str]]]) -> list[str]:
    """Строки итога после смены адреса ENTRY: что осталось сделать владельцу."""
    new = moved["new"]
    lines = [f"Каскад переведён на новый адрес ENTRY: {', '.join(moved['old'])} → {new}."]
    for name, title in entry_names(production):
        problem = named_record_problem(name, new)
        if problem:
            lines.append(f"A-запись {name} ({title}) не готова: {problem}. Проверить и исправить: {ENTRY_MOVE_COMMAND}")
    if any(title == NAMED_PROFILE_TITLE for _name, title in entry_names(production)):
        lines.append(
            "Запасной профиль с именем: выключите и снова включите его на каждом устройстве, чтобы оно "
            "спросило новый адрес."
        )
    lines.append(
        "В выданных профилях AmneziaWG с адресом стоит прежний: выпустите их заново - vpn-user list, "
        "затем vpn-user export ИМЯ. Ключи те же. VLESS-профили и ссылки подписки не меняются."
    )
    if DEFERRED_HOSTS:
        lines.append(
            f"Пропущенный сервер ({', '.join(DEFERRED_HOSTS)}) знает прежний адрес. Когда он вернётся, "
            f"выполните на нём entry-address allow {new}, затем на ENTRY - kalimera-deploy --resume."
        )
    for name, places in left:
        lines.append(f"Прежний адрес ENTRY ещё записан на {name}: {', '.join(places)}.")
    return lines


def entry_move_readiness(
    production: Path, vault_password: Path, state_root: Path
) -> list[tuple[str, str]]:
    """Готов ли каскад к смене адреса ENTRY: (OK, WARN или FAIL, пояснение)."""
    rows: list[tuple[str, str]] = []
    hosts_document = load_yaml(production / "hosts.yml")
    address = entry_public_address(production)
    digest = cascade_state.inventory_digest(production)
    if pending_replacement(state_root) or not cascade_state.inventory_is_applied(state_root, digest):
        rows.append(("FAIL", "Конфигурация применена не целиком: сначала выполните kalimera-deploy --resume"))
    else:
        rows.append(("OK", "Конфигурация применена на всех серверах целиком"))
    for group, name, variables in managed_servers(hosts_document):
        title = server_title(group, name, variables)
        observed = remote_observed_ssh_source_ipv4(*server_login(variables))
        if not observed and quarantined_addresses([str(variables.get("ansible_host") or "")]):
            rows.append(("FAIL", f"{title}: адрес в карантине, ENTRY к нему не обращается. Вернуть: exit-path quarantine off"))
        elif not observed:
            rows.append(("FAIL", f"{title}: не пускает ENTRY по SSH"))
        elif observed != address:
            rows.append(("FAIL", f"{title}: видит ENTRY с {observed}, а в inventory {address}"))
        elif not server_answer(variables, "test -e /usr/local/sbin/entry-address && echo есть"):
            rows.append(("FAIL", f"{title}: нет команды entry-address, выполните kalimera-deploy --resume"))
        else:
            rows.append(("OK", f"{title}: отвечает, команда entry-address установлена"))
    copy = read_controller_backup_status()
    try:
        age = (time.time() - int(copy.get("epoch") or 0)) / 3600
    except ValueError:
        age = ENTRY_MOVE_BACKUP_HOURS + 1
    if not copy.get("stored") or age > ENTRY_MOVE_BACKUP_HOURS:
        rows.append(("FAIL", "Свежей копии состояния ENTRY на других серверах нет: controller-backup"))
    elif copy.get("failed"):
        rows.append(("WARN", f"Копия состояния ENTRY есть не везде, не сохранена на: {copy['failed']}"))
    else:
        rows.append(("OK", f"Копия состояния ENTRY сохранена: {copy['stored']} ({copy.get('time')})"))
    names = entry_names(production)
    if not any(title == NAMED_PROFILE_TITLE for _name, title in names):
        rows.append((
            "WARN",
            "Запасной профиль с именем выключен: после смены адреса AmneziaWG не подключится ни у кого, "
            "пока вы не передадите каждому новый профиль. Включить заранее: "
            "kalimera-deploy --resume --enable-named-profile",
        ))
    for name, title in names:
        problem = named_record_problem(name, address)
        rows.append(("FAIL", f"{title}, {name}: {problem}") if problem else ("OK", f"{title}: {name} указывает на ENTRY"))
    if names and dns_api_status(state_root) is None:
        rows.append(("WARN", "Ключа API провайдера DNS нет: A-запись вы меняете сами (kalimera-deploy --dns-api set)"))
    elif names:
        works = dns_api_check(production, vault_password, state_root, quiet=True)
        rows.append(
            ("OK", "Ключ API провайдера DNS действует. Если он ограничен по IP, новый адрес нужно вписать в его фильтр")
            if works else ("WARN", "Ключ API провайдера DNS не прошёл проверку: A-запись придётся менять руками")
        )
    return rows


def entry_move_questions(production: Path) -> list[str]:
    """О чём знает только владелец; каждый ответ должен быть «да»."""
    questions = [
        "Вы входили своим ключом со своего компьютера на FRONT, каждый EXIT и ENTRY, когда VPN этого "
        "каскада выключен",
        "Пароли sudo всех серверов у вас под рукой, не на ENTRY",
        "Аварийная доля №5 и ключ восстановления контроллера записаны не на серверах",
    ]
    if any(title == NAMED_PROFILE_TITLE for _name, title in entry_names(production)):
        questions.append("Запасной профиль с именем уже стоит на устройствах, хотя бы на вашем")
    return questions


def entry_move_memo(production: Path) -> list[str]:
    """Порядок смены адреса с адресами и портами этого каскада: он нужен вне ENTRY."""
    hosts_document = load_yaml(production / "hosts.yml")
    servers = sorted(managed_servers(hosts_document), key=lambda item: item[0] != "front")
    lines = [
        "1. В панели облака смените адрес ENTRY и сразу закрепите новый (статический). Дальше НОВЫЙ - "
        "этот адрес.",
        "2. Со своего компьютера, своим ключом, по порядку; на каждом выполните entry-address allow НОВЫЙ:",
    ]
    for group, name, variables in servers:
        host, user, port, _key = server_login(variables)
        who = server_title(group, name, variables).partition(" (")[0]
        lines.append(f"   ssh -p {port} {user}@{host}   - {who}")
    hosts = hosts_document["all"]["children"]["entry"]["hosts"]
    admin = str(load_yaml(production / "group_vars" / "all" / "main.yml").get("security_admin_user") or "kalimera")
    lines.append(f"3. Войдите на ENTRY: ssh -p {entry_ssh_port(hosts_document)} {admin}@НОВЫЙ")
    fingerprint = ""
    if hosts and ENTRY_HOST_KEY.is_file():
        result = SESSION.run(
            [require_command("ssh-keygen"), "-l", "-f", str(ENTRY_HOST_KEY)],
            check=False, text=True, capture_output=True,
        )
        fingerprint = next((word for word in result.stdout.split() if word.startswith("SHA256:")), "")
    if fingerprint:
        lines.append(f"   ключ сервера при входе должен быть {fingerprint}")
    lines += [
        "4. Если ENTRY перезагружался: kalimera-secretctl status. Хранилище открывается само за "
        "несколько минут после шага 2.",
        f"5. На ENTRY: {ENTRY_MOVE_COMMAND}",
    ]
    if entry_names(production):
        lines.append("   Если ключ API Cloudflare ограничен по IP, до этого впишите НОВЫЙ в его фильтр.")
    return lines


def entry_move_check(production: Path, vault_password: Path, state_root: Path) -> bool:
    """Проверить готовность к смене адреса ENTRY и показать порядок (--entry-move-check).

    Ничего не меняет. False - менять адрес рано.
    """
    require_controller_on_entry(load_yaml(production / "hosts.yml"))
    print("Проверяю готовность к смене адреса ENTRY...")
    rows = entry_move_readiness(production, vault_password, state_root)
    ui = kalimera_ui()
    ui.out(ui.section("ГОТОВНОСТЬ К СМЕНЕ АДРЕСА ENTRY"))
    for status, text in rows:
        ui.out(ui.note(status, text))
    if any(status == "FAIL" for status, _text in rows):
        print("Адрес ENTRY пока не меняйте: сначала исправьте отмеченное.")
        return False
    ui_panel("ПОРЯДОК СМЕНЫ АДРЕСА: СОХРАНИТЕ ЕГО НЕ НА ENTRY", entry_move_memo(production), "cyan")
    for question in entry_move_questions(production):
        if not prompt_bool(question, False):
            print("Адрес ENTRY пока не меняйте: сначала сделайте это.")
            return False
    print("Каскад готов: адрес ENTRY можно менять. Проверка действует сейчас; перед сменой повторите её.")
    return True


def controller_backup_sources(
    production: Path, state_root: Path, runtime_root: Path, ssh_private_key: Path
) -> list[controller_backup.Source]:
    sources = [controller_backup.Source(production, controller_backup.INVENTORY_DIR)]
    for child in sorted(runtime_root.iterdir()):
        if child.name != ".unlocked":
            sources.append(
                controller_backup.Source(child, f"{controller_backup.RUNTIME_DIR}/{child.name}")
            )
    if state_root.is_dir():
        for child in sorted(state_root.iterdir()):
            # Каталог клиентов на управляющем ENTRY - ссылка в хранилище секретов:
            # он уже вошёл в копию оттуда.
            if child.is_symlink() or child.name.startswith("."):
                continue
            sources.append(
                controller_backup.Source(child, f"{controller_backup.STATE_DIR}/{child.name}")
            )
    public_key = ssh_private_key.with_name(ssh_private_key.name + ".pub")
    if public_key.is_file() and not public_key.is_symlink():
        sources.append(
            controller_backup.Source(public_key, f"{controller_backup.SSH_DIR}/{public_key.name}")
        )
    return sources


CONTROLLER_BACKUP_STATUS_FIELDS = ("epoch", "time", "digest", "stored", "failed", "pushed")


def read_controller_backup_status() -> dict[str, str]:
    """Итог последней копии: когда проверена, что в ней, где сохранена."""
    try:
        fields = CONTROLLER_BACKUP_STATUS.read_text(encoding="utf-8").splitlines()[0].split("\t")
    except (OSError, IndexError):
        return {}
    if len(fields) != len(CONTROLLER_BACKUP_STATUS_FIELDS):
        return {}
    return dict(zip(CONTROLLER_BACKUP_STATUS_FIELDS, fields))


def write_controller_backup_status(
    digest: str, stored: list[str], failed: list[str], pushed: int
) -> None:
    CONTROLLER_BACKUP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    line = "\t".join(
        (str(int(time.time())), utc_now_text(), digest, ",".join(stored), ",".join(failed), str(pushed))
    )
    temporary = CONTROLLER_BACKUP_STATUS.with_name(f".{CONTROLLER_BACKUP_STATUS.name}.tmp")
    temporary.write_text(line + "\n", encoding="utf-8")
    temporary.chmod(0o600)
    os.replace(temporary, CONTROLLER_BACKUP_STATUS)


def push_controller_backup(
    repo: Path, hosts_path: Path, vault_password: Path, document: bytes, groups: list[str]
) -> tuple[list[str], list[str]]:
    """Сохранить файл копии на серверах; возвращает (где сохранён, где нет)."""
    stored: list[str] = []
    failed: list[str] = []
    staging = CONTROLLER_BACKUP_STAGING_DIR / f"kalimera-controller-backup.{secrets.token_hex(6)}"
    secure_write(staging, document)
    try:
        for group in groups:
            result = ansible_adhoc(
                repo,
                hosts_path,
                vault_password,
                group,
                "ansible.builtin.copy",
                f"src={staging} dest={CONTROLLER_BACKUP_DIR / CONTROLLER_BACKUP_NAME} "
                "owner=root group=root mode=0600",
                become=True,
                # Файл в несколько мегабайт по каналу за границу идёт дольше команды.
                timeout=CONTROLLER_BACKUP_PUSH_TIMEOUT_SECONDS,
            )
            if result is not None and result.returncode == 0:
                stored.append(group)
            else:
                failed.append(group)
    finally:
        staging.unlink(missing_ok=True)
    return stored, failed


def run_controller_backup(
    repo: Path, production: Path, vault_password: Path, *, force: bool = False
) -> bool:
    """Создать копию состояния контроллера и сохранить её на EXIT и FRONT."""
    hosts_path = production / "hosts.yml"
    hosts_document = load_yaml(hosts_path)
    # Копия состояния FRONT снимается первой: она лежит в каталоге состояния
    # контроллера и входит в его копию ниже. Её сбой копию контроллера не отменяет.
    controller_state = Path.home() / ".local" / "share" / "awg-iac" / "production"
    # Обе сверки работают с чужими данными (архив с сервера, ответы провайдера):
    # что бы в них ни оказалось, копия состояния контроллера создаётся.
    try:
        copy_front_state(repo, production, vault_password, controller_state)
    except (Exception, SystemExit) as front_error:  # noqa: BLE001
        print(f"Копия состояния FRONT не обновлена: {front_error or type(front_error).__name__}")
    # Ключ API провайдера DNS проверяется здесь же: после каждого применения и раз
    # в сутки. Итог читает cascade-check; без сохранённого ключа проверять нечего.
    try:
        dns_api_check(production, vault_password, controller_state, quiet=True)
    except (Exception, SystemExit) as dns_error:  # noqa: BLE001
        print(f"Ключ API провайдера DNS не проверен: {dns_error or type(dns_error).__name__}")
    if not local_controller(hosts_document):
        print(
            "Резервная копия контроллера создаётся, когда ENTRY сам управляет каскадом. "
            "Здесь управляющий компьютер отдельный: сохраните каталог inventory/production "
            "и пароль Ansible Vault сами."
        )
        return False
    config = read_runtime_secrets_config()
    if config is None:
        print("Хранилище секретов на ENTRY не настроено: резервная копия контроллера не создаётся.")
        return False
    runtime_root = Path(str(config.get("runtime_root", "")))
    cluster_id = str(config.get("cluster_id", ""))
    if not (runtime_root / ".unlocked").is_file():
        fail(
            "Хранилище секретов ENTRY закрыто: копировать нечего. "
            "Состояние: sudo kalimera-secretctl status"
        )
    children = hosts_document["all"]["children"]
    groups = [group for group in CONTROLLER_BACKUP_PEERS if children.get(group, {}).get("hosts")]
    key = controller_recovery_key(create=True)
    assert key is not None
    state_root = Path.home() / ".local" / "share" / "awg-iac" / "production"
    ssh_private_key = Path.home() / ".ssh" / "awg-iac-production"
    release = (repo / "VERSION").read_text(encoding="utf-8").strip()
    created = utc_now_text()
    manifest = {
        "created": created,
        "created_epoch": int(time.time()),
        "release": release,
        "cluster_id": cluster_id,
        "hostname": socket.gethostname(),
        "mappings": [
            {"source": str(mapping["source"]), "target": str(mapping["target"])}
            for mapping in config.get("mappings", [])
            if isinstance(mapping, dict) and mapping.get("source") and mapping.get("target")
        ],
    }
    try:
        plaintext, digest = controller_backup.build_archive(
            manifest,
            controller_backup_sources(production, state_root, runtime_root, ssh_private_key),
        )
    except (controller_backup.BackupError, OSError) as error:
        fail(f"Резервная копия контроллера не собрана: {error}")
    previous = read_controller_backup_status()
    now = int(time.time())
    unchanged = (
        previous.get("digest") == digest
        and not previous.get("failed")
        and set(filter(None, previous.get("stored", "").split(","))) == set(groups)
        and previous.get("pushed", "").isdigit()
        and now - int(previous["pushed"]) < CONTROLLER_BACKUP_REFRESH_SECONDS
    )
    if unchanged and not force:
        write_controller_backup_status(digest, groups, [], int(previous["pushed"]))
        print("Резервная копия контроллера актуальна: состояние не менялось.")
        return True
    document = controller_backup.encrypt(plaintext, key, cluster_id, created, release)
    stored, failed = push_controller_backup(repo, hosts_path, vault_password, document, groups)
    write_controller_backup_status(digest, stored, failed, now if stored else 0)
    names = lambda items: ", ".join(item.upper() for item in items)  # noqa: E731
    if stored:
        print(f"Резервная копия контроллера сохранена: {names(stored)}.")
    if failed:
        print(
            f"Резервная копия контроллера не сохранена: {names(failed)}. "
            "Проверьте связь с сервером и повторите: controller-backup"
        )
    return bool(stored) and not failed


def show_controller_backup_key() -> None:
    """Показать ключ восстановления владельцу: без него копия бесполезна."""
    key = controller_recovery_key(create=True)
    assert key is not None
    print("Ключ восстановления контроллера:")
    print()
    print(f"  {controller_backup.format_recovery_key(key)}")
    print()
    print(
        "Сохраните его вне серверов каскада, например в менеджере паролей. Копия "
        "состояния контроллера лежит на EXIT и FRONT зашифрованной этим ключом; после "
        "потери ENTRY каскад восстанавливается командой ./deploy --restore-entry ФАЙЛ "
        "на новом сервере, и она спросит этот ключ. Без ключа копию не открыть никому."
    )


def restore_entry(
    repo: Path, production: Path, vault_password: Path, capsule: Path, key_file: Path | None
) -> None:
    """Разложить состояние контроллера из копии на новом ENTRY."""
    if os.geteuid() != 0:
        fail("Восстановление ENTRY выполняется от root на новом сервере")
    if production.exists():
        fail(
            "inventory/production уже существует: восстановление выполняется на чистом "
            "сервере. Если состояние уже восстановлено, продолжайте './deploy --resume'"
        )
    try:
        document = capsule.read_bytes()
    except OSError as error:
        fail(f"Файл копии не читается: {error}")
    state_root = Path.home() / ".local" / "share" / "awg-iac" / "production"
    ssh_private_key = Path.home() / ".ssh" / "awg-iac-production"
    # Распаковка идёт в tmpfs: на диск попадает только уже разложенное состояние.
    work = Path(tempfile.mkdtemp(prefix="kalimera-restore.", dir=str(CONTROLLER_BACKUP_STAGING_DIR)))
    try:
        header = controller_backup.read_header(document)
        print(
            f"Копия контроллера от {header.get('created', '?')}, "
            f"выпуск KalimeraWG {header.get('release', '?')}."
        )
        if key_file is not None:
            key_text = key_file.read_text(encoding="utf-8")
        else:
            key_text = getpass.getpass("Ключ восстановления (ввод не отображается): ")
        plaintext = controller_backup.decrypt(document, controller_backup.parse_recovery_key(key_text))
        manifest = controller_backup.extract(plaintext, work / "content")
        release = (repo / "VERSION").read_text(encoding="utf-8").strip()
        if str(manifest.get("release", "")) != release:
            print(
                f"Копия создана выпуском {manifest.get('release', '?')}, а здесь выпуск {release}. "
                "Надёжнее восстанавливать тем же выпуском: git switch --detach vВЕРСИЯ."
            )
            if not prompt_bool("Продолжить этим выпуском", False):
                fail("Восстановление остановлено: состояние сервера не менялось")
        restored = controller_backup.restore_layout(
            work / "content",
            manifest,
            controller_backup.RestorePaths(production, vault_password, ssh_private_key, state_root),
        )
    except (controller_backup.BackupError, OSError) as error:
        fail(f"Восстановление не выполнено: {error}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("Восстановлено из копии: " + ", ".join(restored) + ".")


def require_restored_access(hosts_document: dict) -> None:
    """После восстановления: EXIT и FRONT должны принимать ключ оркестратора отсюда."""
    refused: list[str] = []
    children = hosts_document["all"]["children"]
    for group in ("exit", "front"):
        for name, variables in children.get(group, {}).get("hosts", {}).items():
            if not ssh_connection_works(
                str(variables["ansible_host"]),
                str(variables["ansible_user"]),
                int(variables["ansible_port"]),
                Path(str(variables["ansible_ssh_private_key_file"])),
            ):
                refused.append(f"{name} ({variables['ansible_host']})")
    if refused:
        fail(
            "Серверы не принимают ключ оркестратора с этого сервера: "
            + ", ".join(refused)
            + ".\nEXIT и FRONT разрешают его только с прежнего публичного адреса ENTRY. "
            "Назначьте новому серверу прежний адрес (зарезервированный IP в панели "
            "облака) и выполните './deploy --resume'. Состояние контроллера уже "
            "восстановлено: повторять --restore-entry не нужно."
        )


# Функции каскада, которые включаются и выключаются на работающем каскаде: как
# функция названа в списке перед deploy.
FEATURE_TITLES = {
    "standby-exit": "резервный EXIT",
    "third-exit": "третий EXIT",
    "fallback-transport": "запасной транспорт туннеля",
    "ssh-transport": "третий транспорт туннеля (SSH)",
    "loss-switch": "уход с теряющего пути",
    "fastest-path": "выбор самого быстрого пути",
    "cold-standby": "холодный резерв",
    "reverse-probe": "обратная проверка",
    "size-masking": "маскировка размеров пакетов",
    "dns-signature": "первый пакет I1 в форме ответа DNS",
    "dns-via-exit": "зарубежный DNS через резолвер EXIT",
    "exit-warp": "выход через WARP",
    "warp-zero-trust": "Zero Trust для WARP",
    "ru-proxy": "RU-прокси",
    "soax-auto": "автонастройка SOAX",
    "proxy-refusal-fallback": "обход отказов SOAX",
    "telegram": "Telegram-уведомления",
    "front-site": "сайт в корне FRONT",
    "spare-cdn": "запасной CDN",
    "bucket-channel": "аварийный канал через бакет",
    "named-profile": "запасной профиль AmneziaWG с именем",
}
# Функции, которые работают только с резервным EXIT.
FEATURES_NEEDING_STANDBY_EXIT = (
    "third-exit", "fallback-transport", "ssh-transport", "loss-switch", "fastest-path", "cold-standby",
    "reverse-probe",
)


class FeatureSwitch(NamedTuple):
    """Команда --enable-... или --disable-..., которая меняет одну функцию каскада.

    apply получает inventory и пароль Vault, задаёт вопросы функции и записывает
    её в inventory; True - inventory изменён.
    """

    flag: str
    apply: Callable[[Path, Path], bool]

    @property
    def enable(self) -> bool:
        return self.flag.startswith("--enable-")

    @property
    def feature(self) -> str:
        return self.flag.split("-", 3)[3]

    @property
    def title(self) -> str:
        return FEATURE_TITLES[self.feature]

    @property
    def attribute(self) -> str:
        """Имя признака этой команды в разобранных аргументах запуска."""
        return self.flag[2:].replace("-", "_")


# Порядок общего запуска нескольких функций: в нём задаются вопросы и в нём же
# изменения попадают в inventory. Сначала выключается то, что работает только с
# резервным EXIT, затем он сам; после его включения включается то, чему он
# нужен. Маскировка размеров и вид I1 идут после резервного EXIT: они меняют
# профиль и его туннеля.
FEATURE_SWITCHES: tuple[FeatureSwitch, ...] = (
    FeatureSwitch("--disable-reverse-probe", lambda production, _vault: set_reverse_probe(production, False)),
    FeatureSwitch("--disable-cold-standby", lambda production, _vault: set_cold_standby(production, False)),
    FeatureSwitch("--disable-loss-switch", lambda production, _vault: set_loss_switch(production, False)),
    FeatureSwitch("--disable-fastest-path", lambda production, _vault: set_fastest_path(production, False)),
    FeatureSwitch("--disable-ssh-transport", lambda production, vault: disable_ssh_transport(production, vault)),
    FeatureSwitch(
        "--disable-fallback-transport",
        lambda production, vault: disable_fallback_transport(production, vault),
    ),
    # Третий EXIT отключается раньше резервного и подключается после него.
    FeatureSwitch("--disable-third-exit", lambda production, vault: disable_third_exit(production, vault)),
    FeatureSwitch("--disable-standby-exit", lambda production, vault: disable_standby_exit(production, vault)),
    FeatureSwitch("--enable-standby-exit", lambda production, vault: enable_standby_exit(production, vault)),
    FeatureSwitch("--enable-third-exit", lambda production, vault: enable_third_exit(production, vault)),
    FeatureSwitch(
        "--enable-fallback-transport",
        lambda production, vault: enable_fallback_transport(production, vault),
    ),
    # После запасного транспорта: третий пользуется его сторожем и ключами.
    FeatureSwitch("--enable-ssh-transport", lambda production, vault: enable_ssh_transport(production, vault)),
    FeatureSwitch("--enable-loss-switch", lambda production, _vault: set_loss_switch(production, True)),
    FeatureSwitch("--enable-fastest-path", lambda production, _vault: set_fastest_path(production, True)),
    FeatureSwitch("--enable-cold-standby", lambda production, _vault: set_cold_standby(production, True)),
    FeatureSwitch("--enable-reverse-probe", lambda production, _vault: set_reverse_probe(production, True)),
    FeatureSwitch("--enable-size-masking", lambda production, _vault: set_size_masking(production, True)),
    FeatureSwitch("--disable-size-masking", lambda production, _vault: set_size_masking(production, False)),
    FeatureSwitch("--enable-dns-signature", lambda production, _vault: set_dns_signature(production, True)),
    FeatureSwitch("--disable-dns-signature", lambda production, _vault: set_dns_signature(production, False)),
    FeatureSwitch("--enable-dns-via-exit", lambda production, _vault: set_dns_via_exit(production, True)),
    FeatureSwitch("--disable-dns-via-exit", lambda production, _vault: set_dns_via_exit(production, False)),
    FeatureSwitch("--enable-exit-warp", lambda production, _vault: enable_exit_warp(production)),
    FeatureSwitch("--disable-exit-warp", lambda production, _vault: set_exit_warp(production, False)),
    # После выхода через WARP: Zero Trust проверяет, что он включён, и видит
    # выход, включённый этим же запуском.
    FeatureSwitch(
        "--enable-warp-zero-trust", lambda production, vault: enable_warp_zero_trust(production, vault),
    ),
    FeatureSwitch(
        "--disable-warp-zero-trust", lambda production, vault: disable_warp_zero_trust(production, vault),
    ),
    # Telegram - до RU-прокси и SOAX: включение автонастройки SOAX спрашивает,
    # сообщать ли этому каскаду о балансе, только если сообщения уже включены.
    # При обратном порядке вопрос в общем запуске пропускался.
    FeatureSwitch("--enable-telegram", lambda production, vault: enable_telegram_monitor(production, vault)),
    FeatureSwitch("--disable-telegram", lambda production, vault: disable_telegram_monitor(production, vault)),
    FeatureSwitch("--enable-ru-proxy", lambda production, vault: enable_ru_proxy(production, vault)),
    # После RU-прокси: автонастройка SOAX проверяет, что он включён, и видит
    # прокси, включённый в этом же запуске.
    FeatureSwitch("--enable-soax-auto", lambda production, vault: enable_soax_auto(production, vault)),
    FeatureSwitch("--disable-soax-auto", lambda production, _vault: disable_soax_auto(production)),
    FeatureSwitch(
        "--enable-proxy-refusal-fallback",
        lambda production, _vault: set_proxy_refusal_fallback(production, True),
    ),
    FeatureSwitch(
        "--disable-proxy-refusal-fallback",
        lambda production, _vault: set_proxy_refusal_fallback(production, False),
    ),
    FeatureSwitch("--disable-ru-proxy", lambda production, _vault: disable_ru_proxy(production)),
    FeatureSwitch("--enable-front-site", lambda production, _vault: enable_front_site(production)),
    FeatureSwitch("--disable-front-site", lambda production, _vault: disable_front_site(production)),
    FeatureSwitch("--enable-spare-cdn", lambda production, _vault: enable_spare_cdn(production)),
    FeatureSwitch("--disable-spare-cdn", lambda production, _vault: disable_spare_cdn(production)),
    FeatureSwitch(
        "--enable-bucket-channel", lambda production, vault: enable_bucket_channel(production, vault),
    ),
    FeatureSwitch(
        "--disable-bucket-channel", lambda production, vault: disable_bucket_channel(production, vault),
    ),
    FeatureSwitch(
        "--enable-named-profile", lambda production, vault: enable_named_profile(production, vault),
    ),
    FeatureSwitch("--disable-named-profile", lambda production, _vault: disable_named_profile(production)),
)


def feature_switch_conflict(flags: list[str]) -> str:
    """Почему названные команды нельзя выполнить одним запуском; пустая строка - можно.

    Проверяется до первого вопроса: команды, которые противоречат друг другу,
    не должны дойти до ввода адресов и паролей.
    """
    chosen = set(flags)
    for feature in FEATURE_TITLES:
        if {f"--enable-{feature}", f"--disable-{feature}"} <= chosen:
            return f"--enable-{feature} и --disable-{feature} нельзя указывать вместе"
    for feature in ("soax-auto", "proxy-refusal-fallback"):
        if {f"--enable-{feature}", "--disable-ru-proxy"} <= chosen:
            return (
                f"--disable-ru-proxy и --enable-{feature} нельзя указывать вместе: "
                f"{FEATURE_TITLES[feature]} работает только с RU-прокси. Уберите одну из команд"
            )
    if {"--enable-warp-zero-trust", "--disable-exit-warp"} <= chosen:
        return (
            "--disable-exit-warp и --enable-warp-zero-trust нельзя указывать вместе: Zero Trust - "
            "учётная запись WireGuard выхода через WARP. Уберите одну из команд"
        )
    if {"--enable-ssh-transport", "--disable-fallback-transport"} <= chosen:
        return (
            "--disable-fallback-transport и --enable-ssh-transport нельзя указывать вместе: транспорт "
            "внутри SSH включается только вместе с запасным транспортом внутри TLS. Уберите одну из команд"
        )
    if "--disable-standby-exit" in chosen:
        for feature in FEATURES_NEEDING_STANDBY_EXIT:
            if f"--enable-{feature}" in chosen:
                return (
                    f"--disable-standby-exit и --enable-{feature} нельзя указывать вместе: "
                    f"{FEATURE_TITLES[feature]} работает только с резервным EXIT. Уберите одну "
                    "из команд"
                )
    return ""


def feature_switch_summary(changed: list[FeatureSwitch], unchanged: list[FeatureSwitch]) -> str:
    """Что изменит deploy общего запуска: названия функций, а не имена команд."""
    parts: list[str] = []
    for label, enable in (("будет включено", True), ("будет выключено", False)):
        titles = [switch.title for switch in changed if switch.enable == enable]
        if titles:
            parts.append(f"{label}: {', '.join(titles)}")
    if not parts:
        return (
            "Изменений нет: названные функции уже в нужном состоянии. Deploy применит "
            "текущую конфигурацию заново."
        )
    text = "; ".join(parts)
    text = text[0].upper() + text[1:] + "."
    if unchanged:
        text += " Уже в нужном состоянии: " + ", ".join(switch.title for switch in unchanged) + "."
    return text + " Все изменения применит один deploy."


class StagedWriteError(Exception):
    """Запись inventory прервана, и часть уже заменённых файлов вернуть не удалось."""

    def __init__(self, unrestored: list[Path]) -> None:
        super().__init__(", ".join(str(path) for path in unrestored))
        self.unrestored = unrestored


def write_staged_inventory(staged: Path, production: Path) -> list[Path]:
    """Перенести изменённые файлы копии inventory в production inventory.

    Каждый файл заменяется одним переименованием. Если запись прервана, уже
    заменённые файлы возвращаются к прежнему содержимому: inventory не остаётся
    изменённым наполовину. Возвращать пробуют каждый файл, даже если какой-то не
    вернулся; такие файлы перечисляет StagedWriteError. Возвращает заменённые файлы.
    """
    previous: dict[Path, tuple[bytes | None, int]] = {}
    try:
        for source in sorted(staged.rglob("*")):
            if source.is_symlink() or not source.is_file():
                continue
            target = production / source.relative_to(staged)
            content = source.read_bytes()
            before = target.read_bytes() if target.is_file() else None
            if before == content:
                continue
            previous[target] = (
                before,
                stat.S_IMODE(target.stat().st_mode) if before is not None else 0o600,
            )
            target.parent.mkdir(parents=True, exist_ok=True)
            restore_file(target, content)
            target.chmod(stat.S_IMODE(source.stat().st_mode))
    except BaseException as error:
        unrestored: list[Path] = []
        for target, (content, mode) in previous.items():
            try:
                restore_file(target, content)
                if content is not None:
                    target.chmod(mode)
            except OSError:
                unrestored.append(target)
        if unrestored:
            raise StagedWriteError(unrestored) from error
        raise
    return list(previous)


def apply_feature_switches(
    production: Path, vault_password: Path, state_root: Path, flags: list[str]
) -> list[FeatureSwitch]:
    """Включить и выключить несколько функций каскада одним запуском.

    Каждую функцию ведёт та же программа, что и её отдельную команду, со всеми
    её проверками и вопросами. Но работает она с копией inventory: настоящий
    inventory заменяется один раз, когда получен ответ на последний вопрос.
    Отказ на любом подтверждении, ошибка в ответе и Ctrl+C оставляют его таким,
    каким он был перед первым вопросом. Функция, от которой зависят другие, идёт
    раньше них, поэтому проверка «нужен резервный EXIT» видит сервер, названный
    в этом же запуске. Ключ на новый резервный EXIT ставится после вопросов и до
    записи. Возвращает команды в порядке применения; deploy запускает вызывающий,
    один раз.
    """
    global STAGED_RUN
    switches = [switch for switch in FEATURE_SWITCHES if switch.flag in flags]
    ui = kalimera_ui()
    print(
        f"Функций в этом запуске: {len(switches)}. Сначала задаются вопросы по каждой из "
        "них, затем изменения записываются в inventory и выполняется один deploy. Пока "
        "не получен ответ на последний вопрос, inventory и серверы остаются прежними."
    )
    state_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Копия, оставшаяся от запуска, который оборвало выключение сервера.
    for stale in state_root.glob("feature-switches-*"):
        with contextlib.suppress(OSError):
            if time.time() - stale.stat().st_mtime > 86400:
                shutil.rmtree(stale, ignore_errors=True)
    workspace = Path(tempfile.mkdtemp(prefix="feature-switches-", dir=state_root))
    staged = workspace / "production"
    run = StagedRun()
    changed: list[FeatureSwitch] = []
    unchanged: list[FeatureSwitch] = []
    stopped_note = (
        "Запуск остановлен до записи: ни одна из названных функций не включена и не "
        "выключена, их изменения в inventory не записаны, серверы не менялись."
    )
    # Обрыв SSH и остановка процесса идут тем же путём, что Ctrl+C: копия удаляется.
    handlers: dict[int, object] = {}
    for interrupting in (signal.SIGHUP, signal.SIGTERM):
        with contextlib.suppress(OSError, ValueError):
            handlers[interrupting] = signal.signal(interrupting, _raise_keyboard_interrupt)
    try:
        shutil.copytree(production, staged, symlinks=True)
        STAGED_RUN = run
        try:
            for number, switch in enumerate(switches, start=1):
                action = "включение" if switch.enable else "выключение"
                heading = f"{number} из {len(switches)} · {action}: {switch.title}"
                print()
                print(f"  {ui.paint('▶', 'title')} {ui.paint(heading, 'strong')}")
                (changed if switch.apply(staged, vault_password) else unchanged).append(switch)
            if run.standby is not None:
                stopped_note = (
                    "Запуск остановлен до записи: ни одна из названных функций не включена "
                    "и не выключена, их изменения в inventory не записаны. На новый "
                    f"резервный EXIT ({run.standby.ipv4}) мог быть поставлен управляющий "
                    "SSH-ключ; больше на этом сервере ничего не изменено."
                )
                print()
                finish_staged_standby_exit(staged, vault_password, run.standby)
            if run.third is not None:
                stopped_note = (
                    "Запуск остановлен до записи: ни одна из названных функций не включена "
                    "и не выключена, их изменения в inventory не записаны. На новый "
                    f"третий EXIT ({run.third.ipv4}) мог быть поставлен управляющий "
                    "SSH-ключ; больше на этом сервере ничего не изменено."
                )
                print()
                finish_staged_third_exit(staged, vault_password, run.third)
        except SystemExit as stopped:
            if isinstance(stopped.code, str):
                raise SystemExit(f"{stopped.code}\n{run.stop_note(stopped_note)}") from None
            print(run.stop_note(stopped_note))
            raise
        except BaseException:
            # При обрыве SSH терминала уже нет: печать не должна заслонить причину.
            with contextlib.suppress(OSError, ValueError):
                print("\n" + run.stop_note(stopped_note))
            raise
        finally:
            STAGED_RUN = None
        try:
            write_staged_inventory(staged, production)
        except StagedWriteError as error:
            with contextlib.suppress(OSError, ValueError):
                print(
                    "\nЗапись в inventory прервана, и эти файлы вернуть к прежнему содержимому "
                    "не удалось: " + ", ".join(str(path) for path in error.unrestored) + ". "
                    "Inventory изменён наполовину. Не запускайте kalimera-deploy --resume, пока "
                    "эти файлы не исправлены: deploy применил бы несогласованные настройки. "
                    "Чаще всего причина - закончилось место на диске ENTRY (df -h)."
                    + (" " + run.stop_note("")).rstrip()
                )
            raise
        except BaseException:
            with contextlib.suppress(OSError, ValueError):
                print(
                    "\nЗапись в inventory прервана: уже заменённые файлы возвращены к "
                    "прежнему содержимому, функции не включены и не выключены."
                    + (" " + run.stop_note("")).rstrip()
                )
            raise
    finally:
        shutil.rmtree(workspace, ignore_errors=True)
        for interrupting, handler in handlers.items():
            with contextlib.suppress(OSError, ValueError, TypeError):
                signal.signal(interrupting, handler)
    for action_after_write, arguments in run.actions:
        action_after_write(*arguments)
    for note in run.notes:
        print(note)
    print(feature_switch_summary(changed, unchanged))
    return switches


def single_switch_arguments(switch: FeatureSwitch) -> argparse.Namespace:
    """Аргументы запуска, в котором названа одна эта команда: для итога после deploy."""
    values = {known.attribute: False for known in FEATURE_SWITCHES}
    values["replace_exit"] = False
    values[switch.attribute] = True
    return argparse.Namespace(**values)


def replaced_exit_summary(name: str) -> str:
    """Итог замены EXIT: названо то место, которое заменили.

    Раньше итог всегда говорил «Основной EXIT заменён» - и после замены
    резервного или третьего сервера, с советом ждать возврата трафика на
    основной, которого замена не касалась.
    """
    slot = next((item for item in EXIT_SLOTS if item.name == name), EXIT_SLOTS[0])
    title = slot.who[0].upper() + slot.who[1:]
    common = (
        "Туннель до нового сервера работает с новыми ключами; клиентские конфиги не изменились. "
    )
    tail = (
        "Прежний сервер удалите у хостера: на нём остались прежние ключи туннеля, его "
        "доля ключа хранилища и копия состояния контроллера."
    )
    if slot.name == "primary":
        middle = (
            "Если трафик шёл через резервный EXIT, он вернётся на основной сам через 15 минут; если "
            "путь был закреплён командой exit-path use, верните автоматику: exit-path auto. "
        )
    else:
        drill = "exit-path drill" if slot.name == "standby" else f"exit-path drill {slot.name}"
        middle = (
            f"Путь через {slot.who} снова в резерве: его состояние - exit-path status, учебное "
            f"переключение - {drill}. "
        )
    return f"{title} заменён, каскад проверен. " + common + middle + tail


def report_feature_completion(runs: list[argparse.Namespace]) -> bool:
    """Сообщить после deploy итог каждой команды, которая меняла функции каскада.

    runs - аргументы запуска. В общем запуске нескольких функций это по одному
    набору на команду, в порядке применения: итог получает каждая. False - таких
    команд в запуске не было.
    """
    reported = False
    for args in runs:
        if args.enable_standby_exit:
            # Пароли показываются один раз при установке и здесь не появляются:
            # без этой строки владелец искал бы отдельный пароль нового сервера.
            print(
                "Резервный EXIT подключён, каскад проверен. Учётные записи на нём те же, "
                "что на основном EXIT: вход kalimera по тому же SSH-ключу, пароль sudo тот "
                "же, отдельный пароль не создаётся. Состояние путей: exit-path status; "
                "учебное переключение: exit-path drill."
            )
        elif args.disable_standby_exit:
            print(
                "Резервный EXIT отключён, каскад проверен. Зарубежный трафик идёт только "
                "через основной EXIT. Отключённый сервер удалите у хостера или "
                "переустановите на нём систему."
            )
        elif getattr(args, "enable_third_exit", False):
            print(
                "Третий EXIT подключён, каскад проверен. Учётные записи на нём те же, что на "
                "основном EXIT. Переключатель путей знает три пути: exit-path status; "
                "учебное переключение на третий: exit-path drill third."
            )
        elif getattr(args, "disable_third_exit", False):
            print(
                "Третий EXIT отключён, каскад проверен. Зарубежный трафик идёт через основной "
                "и резервный EXIT. Отключённый сервер удалите у хостера."
            )
        elif args.replace_exit:
            print(replaced_exit_summary(REPLACED_EXIT_SLOT or str(args.replace_exit)))
        elif args.enable_fallback_transport:
            print(
                "Запасной транспорт туннеля установлен, каскад проверен. Сейчас туннель "
                "идёт прямым транспортом: запасной не слушает и закрыт, пока прямой "
                "работает. Состояние на ENTRY: exit-path status; на EXIT: transport-guard "
                "status. Описание и проверка: docs/fallback-transport.md."
            )
        elif args.disable_fallback_transport:
            print(
                "Запасной транспорт туннеля выключен, каскад проверен. На EXIT остался "
                "один прямой транспорт."
            )
        elif args.enable_ssh_transport:
            print(
                "Третий транспорт туннеля (SSH) установлен, каскад проверен. Он закрыт и пробуется, "
                "только если не проходят ни UDP, ни TLS. Проверка на резервном пути: exit-path "
                "transport-drill --transport ssh. Описание: docs/fallback-transport.md."
            )
        elif args.disable_ssh_transport:
            print("Третий транспорт туннеля (SSH) выключен, каскад проверен.")
        elif args.enable_front_site:
            print(
                "Сайт в корне FRONT включён, каскад проверен. Откройте в браузере "
                "origin-домен FRONT и домен CDN: оба должны показать главную страницу. "
                "Если CDN ещё отвечает 404, он отдаёт прежний ответ из своего кэша: "
                "очистите кэш ресурса в панели CDN. Проверка: cascade-check. Описание: "
                "docs/front-relay.md."
            )
        elif args.disable_front_site:
            print(
                "Сайт в корне FRONT выключен, каскад проверен. На всё, кроме пути VLESS, "
                "FRONT снова отвечает 404."
            )
        elif args.enable_spare_cdn:
            print(
                "Запасной CDN подключён, каскад проверен. Подписки пересобраны: профиль -SPARE "
                "появится на устройствах при обновлении подписки. Проверка пакета через запасной "
                "CDN (если он входит в AUTO): awg-health на FRONT, строка «аплинк packet-up через "
                "запасной CDN». Описание: docs/front-relay.md."
            )
        elif args.disable_spare_cdn:
            print(
                "Запасной CDN отключён, каскад проверен. Его профили исчезнут с устройств при "
                "обновлении подписки."
            )
        elif args.enable_bucket_channel:
            print(
                "Аварийный канал через бакет установлен, каскад проверен. Канал в холодном резерве: "
                "служба на FRONT остановлена. Профиль -BUCKET появится на устройствах при обновлении "
                "подписки. Проверить бакет с FRONT: vless-user bucket check; включить канал: "
                "vless-user bucket on (с ENTRY: kalimera-on front vless-user bucket on); "
                "выключить: vless-user bucket off. Описание: docs/bucket-channel.md."
            )
        elif args.disable_bucket_channel:
            print(
                "Аварийный канал через бакет отключён, каскад проверен. Служба на FRONT снята, папка "
                "бакета очищена; профили -BUCKET исчезнут с устройств при обновлении подписки."
            )
        elif args.enable_named_profile:
            print(
                "Запасной профиль AmneziaWG с именем включён, каскад проверен. Выдайте его каждому "
                "устройству рядом с основным: vpn-user export ИМЯ --domain. Включают один из двух; "
                "запасной нужен, когда ENTRY сменит адрес. Описание: docs/operations.md."
            )
        elif args.disable_named_profile:
            print(
                "Запасной профиль AmneziaWG с именем выключен, каскад проверен. Профили с адресом "
                "работают как раньше."
            )
        elif args.enable_size_masking:
            print(
                "Маскировка размеров пакетов включена, каскад проверен. Клиентские конфиги "
                "mobile/AWG3+ теперь другие, прежние не подключатся. Создайте каждого такого "
                "клиента заново: vpn-user delete ИМЯ --yes, затем vpn-user ИМЯ mobile, и "
                "замените конфиг на устройстве. Клиенты обычного AmneziaWG, KeeneticOS и "
                "VLESS работают как раньше. Потери на канале: exit-path status. Описание: "
                "docs/awg3.md."
            )
        elif args.disable_size_masking:
            print(
                "Маскировка размеров пакетов выключена, каскад проверен. Клиентов mobile/AWG3+ "
                "создайте заново (vpn-user delete ИМЯ --yes, затем vpn-user ИМЯ mobile): "
                "прежние конфиги не подключатся."
            )
        elif args.enable_dns_signature:
            print(
                "I1 заменён пакетом в форме ответа DNS на канале до EXIT и в клиентских "
                "профилях, каскад проверен. Выданные клиентские конфиги работают как "
                "раньше, но шлют прежний первый пакет. Чтобы устройство перешло на "
                "новый, выдайте его конфиг заново (vpn-user export ИМЯ) и замените на "
                "устройстве; ключи и адрес прежние. На KeeneticOS достаточно заменить "
                "параметр I1 подключения. Состояние путей: exit-path status. Описание: "
                "docs/awg3.md."
            )
        elif args.disable_dns_signature:
            print(
                "QUIC-подобный I1 возвращён на канал до EXIT и в клиентские профили, "
                "каскад проверен. Выданные клиентские конфиги работают как раньше; "
                "конфиг, выданный заново (vpn-user export ИМЯ), несёт QUIC-подобный I1."
            )
        elif args.enable_exit_warp:
            print(
                "Выход через WARP установлен, каскад проверен. Трафик переходит на WARP не "
                "сразу: сторож на каждом EXIT сначала убеждается, что туннель до Cloudflare "
                "исправен. Если регистрация в Cloudflare не удалась, сервер остаётся на "
                "прямом выходе, а следующий kalimera-deploy --resume повторит её. "
                "Состояние на каждом EXIT: exit-warp status; по всему каскаду: "
                "cascade-check. Описание: docs/exit-warp.md."
            )
        elif args.enable_warp_zero_trust:
            print(
                "Zero Trust для WARP установлен, каскад проверен. WireGuard на каждом EXIT "
                "переходит на устройство организации, когда регистрация удалась; если нет, "
                "он работает на обычной регистрации WARP, а следующий kalimera-deploy --resume "
                "повторит её. Запасной протокол - MASQUE. Состояние на каждом EXIT: "
                "exit-warp status; выбрать учётную запись на сервере: exit-warp account. "
                "Описание: docs/exit-warp.md."
            )
        elif args.disable_warp_zero_trust:
            print(
                "Zero Trust для WARP выключен, каскад проверен. WireGuard на каждом EXIT "
                "работает на обычной регистрации WARP. Регистрация Zero Trust на серверах "
                "сохранена; устройства в организации удалите в Team & Resources > Devices."
            )
        elif args.enable_soax_auto:
            print(
                "Автонастройка SOAX установлена, каскад проверен. sing-box подключается к "
                "постоянной сессии SOAX, если deploy подтвердил вход в неё (иначе остаётся "
                "на прежнем входе RU-прокси, причина - в выводе deploy); при отказе прохода "
                "программа сама просит новый адрес и расширяет правила по шагам. Состояние: "
                "soax-auto status; места пакета: soax-auto locations. Описание: docs/soax-auto.md."
            )
        elif args.disable_soax_auto:
            print(
                "Автонастройка SOAX выключена, каскад проверен. sing-box снова подключается "
                "к SOAX с именем пользователя RU-прокси из Vault; сессия у SOAX сохранена."
            )
        elif args.disable_exit_warp:
            print(
                "Выход через WARP выключен, каскад проверен. Зарубежный трафик снова "
                "выходит с собственного адреса каждого EXIT. Регистрация WARP на серверах "
                "сохранена: повторное включение не регистрирует устройства заново."
            )
        elif (
            args.enable_ru_proxy
            or args.disable_ru_proxy
            or args.enable_telegram
            or args.disable_telegram
            or args.enable_dns_via_exit
            or args.disable_dns_via_exit
            or args.enable_loss_switch
            or args.disable_loss_switch
            or args.enable_fastest_path
            or args.disable_fastest_path
            or args.enable_cold_standby
            or args.disable_cold_standby
            or args.enable_reverse_probe
            or args.disable_reverse_probe
            or args.enable_proxy_refusal_fallback
            or args.disable_proxy_refusal_fallback
        ):
            # Итог называет то, что изменилось: общее "повторно применена" не говорило,
            # включилась ли функция.
            if args.enable_loss_switch:
                print(
                    "Уход с теряющего пути включён, каскад проверен. Трафик уйдёт на другой "
                    "EXIT, когда действующий путь устойчиво теряет пакеты, а второй чист; "
                    "внешний адрес клиентов при этом сменится. Состояние: exit-path status."
                )
            if args.disable_loss_switch:
                print(
                    "Уход с теряющего пути выключен, каскад проверен. Путь до EXIT меняется, "
                    "только когда перестал отвечать."
                )
            if args.enable_fastest_path:
                print(
                    "Выбор самого быстрого пути включён, каскад проверен. Трафик идёт по пути, "
                    "который отвечает быстрее и без потерь; при признаках деградации рядом "
                    "заранее измеряется следующий, и трафик переходит на него, если тот лучше. "
                    "Каждый переход обрывает соединения клиентов. Состояние: exit-path status; "
                    "вернуть постоянный путь: exit-path prefer primary."
                )
            if args.disable_fastest_path:
                print(
                    "Выбор самого быстрого пути выключен, каскад проверен. Трафик идёт по "
                    "обычному пути и возвращается на него после отказа."
                )
            if args.enable_cold_standby:
                print(
                    "Холодный резерв включён, каскад проверен. Туннель до EXIT, который не "
                    "несёт трафик, закрыт: о сервере сообщает сердцебиение, туннель "
                    "проверяется раз в несколько часов в случайное время. Состояние: "
                    "exit-path status; проверить туннель сейчас: exit-path check."
                )
            if args.disable_cold_standby:
                print(
                    "Холодный резерв выключен, каскад проверен. Туннели до обоих EXIT снова "
                    "работают постоянно."
                )
            if args.enable_reverse_probe:
                print(
                    "Обратная проверка включена, каскад проверен. EXIT, который перестал "
                    "слышать ENTRY, отправляет ему короткие запросы; дошли ли они и вернулись "
                    "ли ответы, показывает exit-path status на ENTRY, а что отправлено - "
                    "reverse-probe status на EXIT. Маршруты от этого не меняются. Описание: "
                    "docs/reverse-probe.md."
                )
            if args.disable_reverse_probe:
                print(
                    "Обратная проверка выключена, каскад проверен. Программа на каждом EXIT и "
                    "правила на ENTRY сняты; записи о прошлых отказах сохранены."
                )
            if args.enable_dns_via_exit:
                print(
                    "Зарубежные имена разрешает резолвер EXIT внутри туннеля, каскад проверен. "
                    "С ENTRY наружу запросы DNS о зарубежных узлах не уходят; российские "
                    "имена по-прежнему разрешает российский резолвер. Состояние: dns-status."
                )
            if args.disable_dns_via_exit:
                print(
                    "Зарубежные имена снова разрешают серверы DoT, запросы идут с ENTRY; "
                    "каскад проверен. Состояние: dns-status."
                )
            if args.enable_ru_proxy:
                print(
                    "RU-прокси включён, каскад проверен. Состояние: ru-proxy status; "
                    "адреса для прокси: proxy-domain add ДОМЕН, proxy-address add АДРЕС."
                )
            if args.disable_ru_proxy:
                print(
                    "RU-прокси выключен, каскад проверен. Российский трафик выходит "
                    "напрямую с ENTRY; списки proxy-domain и proxy-address сохранены."
                )
            if args.enable_proxy_refusal_fallback:
                print(
                    "Обход отказов SOAX включён, каскад проверен. Сайт, которому SOAX по своим "
                    "правилам отказывает, идёт напрямую с ENTRY. Список и состояние: ru-proxy "
                    "refused. Описание: docs/proxy-refusals.md."
                )
            if args.disable_proxy_refusal_fallback:
                print(
                    "Обход отказов SOAX выключен, каскад проверен. Сайты, которым SOAX отказывает, "
                    "снова идут в прокси; сохранённый список на ENTRY остаётся."
                )
            if args.enable_telegram:
                print(
                    "Telegram-уведомления включены, каскад проверен. Проверка доставки "
                    "на каждом сервере: telegram-test."
                )
            if args.disable_telegram:
                print("Telegram-уведомления выключены, каскад проверен.")
        else:
            continue
        reported = True
    return reported


def main() -> None:
    """Точка входа. Итог запуска записывается в файл состояния deploy (--attach)."""
    global ADDRESS_CHECK_ENABLED, REPLACED_EXIT_SLOT
    # Еженедельное окно запускает установщик без ./deploy: фильтр предупреждения
    # о ключах DSA получают все программы Ansible, которые он запустит.
    deploy_progress.quiet_ansible_dsa_warning(os.environ)
    # По той же причине граница сведений с серверов (inject_facts_as_vars) закрыта и
    # здесь, а не только в ./deploy: плейбуки, которые лишь читают состояние FRONT,
    # сами её не проверяют.
    os.environ["ANSIBLE_INJECT_FACT_VARS"] = "False"
    SESSION.reset()
    # Место заменённого EXIT относится только к запуску, который его заменил: итог
    # следующего запуска в том же процессе назвал бы место прежней замены.
    REPLACED_EXIT_SLOT = ""
    try:
        run_installer()
    except SystemExit as stopped:
        SESSION.set_outcome_from_exit(stopped)
        raise
    except KeyboardInterrupt:
        SESSION.set_outcome(130, "interrupted", "Deploy прерван: Ctrl+C или сигнал остановки.")
        raise
    except BaseException as error:
        SESSION.set_outcome(1, "failed", f"Внутренняя ошибка установщика: {type(error).__name__}")
        raise
    else:
        SESSION.set_outcome(0, "finished")
    finally:
        # Проверка адреса объёмом действует только внутри запуска, который её включил.
        ADDRESS_CHECK_ENABLED = False
        # Обрыв SSH и после main() (обработчики atexit: аварийная очистка, итог в
        # файле состояния) отсоединяет, а не убивает процесс.
        SESSION.leave_protected(until_exit=True)


def run_installer() -> None:
    configure_line_editing()
    # Копия ключа владельца без парольной фразы, если её оставил убитый запуск.
    remove_stale_login_key_copies()
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-root", required=True, type=Path)
    parser.add_argument(
        "--resume", action="store_true", help="продолжить или повторить существующую установку"
    )
    parser.add_argument(
        "--summary", action="store_true", help="показать безопасную итоговую конфигурацию"
    )
    parser.add_argument(
        "--attach",
        action="store_true",
        help=(
            "показать идущий deploy и следить за ним до конца (Ctrl+C - перестать "
            "следить, deploy продолжится), а если он уже закончился - его итог"
        ),
    )
    parser.add_argument(
        "--journal",
        action="store_true",
        help=(
            "показать журнал операций контроллера: запуски deploy, их итог и ревизию "
            "конфигурации каскада; ничего не меняет"
        ),
    )
    parser.add_argument(
        "--no-address-check",
        action="store_true",
        help=(
            "не проверять объёмом по SSH адрес EXIT: новый сервер при --enable-standby-exit и "
            "--replace-exit и публичный путь перед deploy"
        ),
    )
    parser.add_argument(
        "--via-tunnel",
        action="store_true",
        help=(
            "при --resume управлять EXIT через туннель, если его публичный адрес по SSH не "
            "отвечает, а туннель работает (бан адреса, заморозка TCP к сети хостера); "
            "конфигурация самого туннеля при этом не меняется"
        ),
    )
    parser.add_argument(
        "--skip-unreachable",
        action="store_true",
        help=(
            "при --resume не останавливаться, если по SSH не отвечает резервный EXIT "
            "или FRONT: такой сервер пропускается, остаётся на прежней ревизии и "
            "получает нынешнюю при следующем запуске"
        ),
    )
    parser.add_argument(
        "--raise-mtu",
        action="store_true",
        help=(
            "при --resume поднять общий MTU каскада до измеренного, если путь между серверами "
            "его позволяет; интерфейсы AmneziaWG при этом перезапускаются. Без ключа MTU сам "
            "меняется только вниз"
        ),
    )
    parser.add_argument(
        "--terminal-only",
        action="store_true",
        help="обновить только оформление терминала и справку без изменения каскада",
    )
    parser.add_argument(
        "--enable-mobile",
        action="store_true",
        help="при --resume безопасно добавить отсутствующий mobile AWG UDP/8443",
    )
    parser.add_argument(
        "--enable-front",
        action="store_true",
        help=(
            "при --resume добавить FRONT-релей (CDN-фронтированный VLESS+XHTTP) "
            "как отдельный хост - интерактивно запросит данные подключения"
        ),
    )
    parser.add_argument(
        "--enable-standby-exit",
        action="store_true",
        help=(
            "при --resume подключить резервный EXIT: второй зарубежный сервер, на который "
            "ENTRY сам переводит трафик при отказе основного; интерактивно запросит "
            "данные подключения, клиентские конфиги не меняются"
        ),
    )
    parser.add_argument(
        "--disable-standby-exit",
        action="store_true",
        help=(
            "при --resume отключить резервный EXIT: каскад возвращается к одному "
            "зарубежному серверу; сам отключённый сервер не изменяется"
        ),
    )
    parser.add_argument(
        "--enable-third-exit",
        action="store_true",
        help=(
            "при --resume подключить третий EXIT: ещё один резерв к каскаду с резервным EXIT; "
            "интерактивно запросит данные подключения, клиентские конфиги не меняются"
        ),
    )
    parser.add_argument(
        "--disable-third-exit",
        action="store_true",
        help=(
            "при --resume отключить третий EXIT: остаются основной и резервный; сам "
            "отключённый сервер не изменяется"
        ),
    )
    parser.add_argument(
        "--replace-exit",
        nargs="?",
        const=REPLACE_EXIT_ASK,
        default="",
        choices=(REPLACE_EXIT_ASK, *(slot.name for slot in EXIT_SLOTS)),
        metavar="primary|standby|third",
        help=(
            "при --resume заменить EXIT новым сервером, например когда прежний погиб или его "
            "адрес заблокирован: основной (primary), резервный (standby) или третий (third); "
            "без имени установщик спросит, какой. Новые ключи туннеля, клиентские конфиги не "
            "меняются, трафик всё это время идёт через другой EXIT. Если по SSH не отвечает "
            "ещё и резервный EXIT или FRONT, замена идёт без него"
        ),
    )
    parser.add_argument(
        "--from-spares",
        action="store_true",
        help=(
            "вместе с --replace-exit: взять первый годный сервер из запаса (--spares) и не "
            "задавать вопросов о нём"
        ),
    )
    parser.add_argument(
        "--enable-fallback-transport",
        action="store_true",
        help=(
            "при --resume включить запасной транспорт туннеля ENTRY - EXIT (TLS по TCP): "
            "спросит имя для каждого EXIT; одновременно открыт один транспорт"
        ),
    )
    parser.add_argument(
        "--disable-fallback-transport",
        action="store_true",
        help="при --resume выключить запасной транспорт туннеля ENTRY - EXIT",
    )
    parser.add_argument(
        "--enable-ssh-transport",
        action="store_true",
        help=(
            "при --resume включить третий транспорт туннеля ENTRY - EXIT (внутри SSH): "
            "пробуется последним, когда не проходят ни UDP, ни TLS"
        ),
    )
    parser.add_argument(
        "--disable-ssh-transport",
        action="store_true",
        help="при --resume выключить третий транспорт туннеля (SSH)",
    )
    parser.add_argument(
        "--enable-ru-proxy",
        action="store_true",
        help=(
            "при --resume включить RU-прокси (SOCKS5) на установленном каскаде или "
            "заменить его параметры; клиентские конфиги не меняются"
        ),
    )
    parser.add_argument(
        "--disable-ru-proxy",
        action="store_true",
        help="при --resume выключить RU-прокси: российский трафик выходит напрямую с ENTRY",
    )
    parser.add_argument(
        "--enable-telegram",
        action="store_true",
        help="при --resume включить Telegram-уведомления или заменить бота",
    )
    parser.add_argument(
        "--disable-telegram",
        action="store_true",
        help="при --resume выключить Telegram-уведомления и удалить токен из Vault",
    )
    parser.add_argument(
        "--enable-dns-via-exit",
        action="store_true",
        help=(
            "при --resume разрешать зарубежные имена резолвером EXIT внутри туннеля: с "
            "ENTRY наружу не уходит ни одного запроса DNS о зарубежных узлах"
        ),
    )
    parser.add_argument(
        "--disable-dns-via-exit",
        action="store_true",
        help="при --resume вернуть зарубежные имена на серверы DoT, запросы идут с ENTRY",
    )
    parser.add_argument(
        "--enable-exit-warp",
        action="store_true",
        help=(
            "при --resume направить зарубежный трафик каждого EXIT в интернет через "
            "Cloudflare WARP: сайты видят адрес Cloudflare, а не адрес сервера; пока WARP "
            "неисправен, трафик сам идёт напрямую; покажет условия и спросит согласие"
        ),
    )
    parser.add_argument(
        "--disable-exit-warp",
        action="store_true",
        help=(
            "при --resume выключить выход через WARP: трафик снова выходит с собственного "
            "адреса каждого EXIT, сторож и его правила снимаются"
        ),
    )
    parser.add_argument(
        "--enable-warp-zero-trust",
        action="store_true",
        help=(
            "при --resume перевести WireGuard выхода через WARP на устройство вашей организации "
            "Cloudflare Zero Trust (сервисный токен); запасной протокол - MASQUE на обычной "
            "регистрации; покажет условия и спросит токен"
        ),
    )
    parser.add_argument(
        "--disable-warp-zero-trust",
        action="store_true",
        help="при --resume вернуть WireGuard на обычную регистрацию WARP и удалить токен из Vault",
    )
    parser.add_argument(
        "--enable-soax-auto",
        action="store_true",
        help=(
            "при --resume держать у SOAX постоянную сессию с выбранными регионом, городом "
            "и оператором и при отказе отступать по шагам; нужен RU-прокси; спросит ключ "
            "API SOAX и покажет места пакета"
        ),
    )
    parser.add_argument(
        "--disable-soax-auto",
        action="store_true",
        help=(
            "при --resume выключить автонастройку SOAX: sing-box снова подключается с "
            "именем пользователя RU-прокси из Vault, выбранные значения сохраняются"
        ),
    )
    parser.add_argument(
        "--enable-loss-switch",
        action="store_true",
        help=(
            "при --resume уводить трафик с пути до EXIT, который отвечает, но устойчиво "
            "теряет пакеты, если другой путь чист; нужен резервный EXIT"
        ),
    )
    parser.add_argument(
        "--disable-loss-switch",
        action="store_true",
        help="при --resume менять путь до EXIT, только когда он перестал отвечать",
    )
    parser.add_argument(
        "--enable-fastest-path",
        action="store_true",
        help=(
            "при --resume вести трафик по самому быстрому и устойчивому пути до EXIT: при "
            "признаках деградации рядом заранее измеряется следующий путь; нужен резервный EXIT"
        ),
    )
    parser.add_argument(
        "--disable-fastest-path",
        action="store_true",
        help="при --resume вести трафик по обычному пути до EXIT, как раньше",
    )
    parser.add_argument(
        "--enable-reverse-probe",
        action="store_true",
        help=(
            "при --resume включить обратную проверку: EXIT, который перестал слышать "
            "ENTRY, отправляет ему короткие запросы по TCP и UDP, а переключатель путей "
            "записывает в отказ пути, дошли ли они и вернулись ли ответы; маршруты не "
            "меняются; нужен резервный EXIT"
        ),
    )
    parser.add_argument(
        "--disable-reverse-probe",
        action="store_true",
        help=(
            "при --resume выключить обратную проверку: программа на каждом EXIT и "
            "правила на ENTRY снимаются"
        ),
    )
    parser.add_argument(
        "--enable-proxy-refusal-fallback",
        action="store_true",
        help=(
            "при --resume снова включить обход отказов SOAX после --disable-proxy-refusal-fallback: "
            "сайт, которому SOAX по своим правилам отказывает, идёт напрямую с ENTRY. С RU-прокси "
            "обход действует сам"
        ),
    )
    parser.add_argument(
        "--disable-proxy-refusal-fallback",
        action="store_true",
        help=(
            "при --resume выключить обход отказов SOAX: сайты, которым SOAX отказывает, идут в "
            "прокси, как остальные"
        ),
    )
    parser.add_argument(
        "--enable-cold-standby",
        action="store_true",
        help=(
            "при --resume снова включить холодный резерв после --disable-cold-standby: "
            "туннель до EXIT, который не несёт трафик, закрыт, о сервере сообщает "
            "сердцебиение, туннель проверяется раз в несколько часов в случайное время. "
            "С резервным EXIT режим действует сам"
        ),
    )
    parser.add_argument(
        "--disable-cold-standby",
        action="store_true",
        help="при --resume выключить холодный резерв: туннели до обоих EXIT открыты постоянно",
    )
    parser.add_argument(
        "--enable-size-masking",
        action="store_true",
        help=(
            "при --resume включить маскировку размеров пакетов AmneziaWG 3.1 на канале "
            "ENTRY-EXIT и в профиле mobile/AWG3+; клиентов mobile/AWG3+ после этого "
            "выпускают заново"
        ),
    )
    parser.add_argument(
        "--disable-size-masking",
        action="store_true",
        help="при --resume выключить маскировку размеров пакетов AmneziaWG 3.1",
    )
    parser.add_argument(
        "--enable-dns-signature",
        action="store_true",
        help=(
            "при --resume заменить первый пакет I1 коротким пакетом в форме ответа DNS "
            "на канале ENTRY-EXIT и в клиентских профилях; ключи не меняются, выданные "
            "клиентские конфиги продолжают работать"
        ),
    )
    parser.add_argument(
        "--disable-dns-signature",
        action="store_true",
        help="при --resume вернуть QUIC-подобный I1 на канал ENTRY-EXIT и в клиентские профили",
    )
    parser.add_argument(
        "--enable-front-site",
        action="store_true",
        help=(
            "при --resume разместить в корне FRONT сайт вместо ответа 404: домен отвечает "
            "как обычный сайт, VLESS и клиентские профили не меняются"
        ),
    )
    parser.add_argument(
        "--disable-front-site",
        action="store_true",
        help="при --resume убрать сайт из корня FRONT: на всё, кроме пути VLESS, ответ 404",
    )
    parser.add_argument(
        "--enable-spare-cdn",
        action="store_true",
        help=(
            "при --resume подключить к FRONT запасной CDN: ещё один ресурс CDN с тем же источником; "
            "его домен попадает в профили -SPARE и, по выбору, в -AUTO либо остаётся в холодном резерве"
        ),
    )
    parser.add_argument(
        "--disable-spare-cdn",
        action="store_true",
        help="при --resume отключить запасной CDN: его домены уходят из клиентских профилей",
    )
    parser.add_argument(
        "--enable-bucket-channel",
        action="store_true",
        help=(
            "при --resume подключить аварийный канал VLESS через бакет S3 (Xray XDRIVE): спросит адрес "
            "хранилища, бакет и ключ; канал остаётся в холодном резерве, включает его vless-user bucket on"
        ),
    )
    parser.add_argument(
        "--disable-bucket-channel",
        action="store_true",
        help="при --resume отключить аварийный канал через бакет: служба на FRONT снимается, ключ удаляется",
    )
    parser.add_argument(
        "--enable-named-profile",
        action="store_true",
        help=(
            "при --resume включить запасной профиль AmneziaWG, в котором вместо адреса ENTRY стоит имя: "
            "спросит домен и создаст или попросит создать A-запись; профиль выдаёт vpn-user export ИМЯ "
            "--domain; выданные конфиги не меняются"
        ),
    )
    parser.add_argument(
        "--disable-named-profile",
        action="store_true",
        help="при --resume выключить запасной профиль AmneziaWG с именем",
    )
    parser.add_argument(
        "--replace-front",
        action="store_true",
        help="при --resume подготовить новый FRONT без отключения прежнего",
    )
    parser.add_argument(
        "--restore-front",
        action="store_true",
        help=(
            "при --resume поставить FRONT на новый сервер, когда прежний погиб: домен остаётся "
            "прежним, пользователи, ссылки подписки и сертификат берутся из копии на ENTRY; "
            "CDN и клиентские профили не меняются"
        ),
    )
    parser.add_argument(
        "--entry-move",
        action="store_true",
        help=(
            "при --resume перевести каскад на новый публичный адрес ENTRY, когда облако его сменило: "
            "адрес узнаётся у EXIT и FRONT, меняются A-записи, inventory и настройки серверов; до этого "
            "на EXIT и FRONT нужен entry-address allow АДРЕС"
        ),
    )
    parser.add_argument(
        "--entry-move-check",
        action="store_true",
        help="проверить, готов ли каскад к смене адреса ENTRY, и показать порядок; ничего не меняет",
    )
    parser.add_argument(
        "--commit-front-replacement",
        action="store_true",
        help="подтвердить проверенный новый FRONT и удалить доступ прежнего",
    )
    parser.add_argument(
        "--rollback-front-replacement",
        action="store_true",
        help="восстановить inventory прежнего FRONT из защищённой копии",
    )
    parser.add_argument(
        "--update-components",
        action="store_true",
        help=(
            "при --resume транзакционно обновить пакеты AmneziaWG и применить "
            "проверенные версии sing-box/AWG3 из текущего выпуска KalimeraWG; профили "
            "маскировки клиентских интерфейсов создаются заново: все выданные конфиги "
            "AmneziaWG перестанут подключаться, клиентов создают заново (только пакеты "
            "обновляет --update-amneziawg)"
        ),
    )
    parser.add_argument(
        "--update-amneziawg",
        action="store_true",
        help=(
            "при --resume транзакционно обновить только пакеты AmneziaWG на "
            "ENTRY и EXIT; клиентские конфиги не меняются"
        ),
    )
    parser.add_argument(
        "--update-xray",
        action="store_true",
        help=(
            "при --resume установить на FRONT последний стабильный выпуск "
            "Xray-core с проверкой через CDN и автоматическим откатом"
        ),
    )
    parser.add_argument(
        "--update-sing-box",
        action="store_true",
        help=(
            "при --resume установить версию sing-box, проверенную в этом выпуске "
            "KalimeraWG, на ENTRY и на EXIT с запасным транспортом; при ошибке "
            "проверки возвращается прежняя, клиентские конфиги не меняются"
        ),
    )
    parser.add_argument(
        "--rotate-front-disguise",
        action="store_true",
        help=(
            "при --resume заменить имена маскировки XHTTP на FRONT собственным "
            "случайным набором; все VLESS-профили нужно выпустить заново"
        ),
    )
    parser.add_argument(
        "--maintenance-time",
        metavar="ЧЧ:ММ",
        help="время ночного обслуживания в часовом поясе --maintenance-zone; применяется обычным --resume",
    )
    parser.add_argument(
        "--maintenance-zone", metavar="ЗОНА", help="часовой пояс, например Asia/Manila"
    )
    parser.add_argument(
        "--maintenance-show", action="store_true", help="показать время ночного обслуживания"
    )
    parser.add_argument(
        "--cascade-reboot",
        action="store_true",
        help="перезагрузить FRONT, EXIT и ENTRY по очереди с проверкой каскада",
    )
    parser.add_argument(
        "--cascade-reboot-status",
        action="store_true",
        help="показать результат проверки после перезагрузки ENTRY",
    )
    parser.add_argument(
        "--cascade-reboot-auto",
        choices=("on", "off"),
        help="включить автоматическую перезагрузку каскада (и снять остановку после неудачи) или выключить",
    )
    parser.add_argument(
        "--cascade-weekly",
        action="store_true",
        help="еженедельное окно: сводка в Telegram и автоматическая перезагрузка, если она нужна",
    )
    parser.add_argument(
        "--yes", action="store_true", help="подтвердить перезагрузку для --cascade-reboot"
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="продолжать перезагрузку, даже если проверка после шага нашла ошибки (ошибки выводятся)",
    )
    parser.add_argument(
        "--controller-backup",
        action="store_true",
        help="создать зашифрованную копию состояния контроллера и сохранить её на EXIT и FRONT",
    )
    parser.add_argument(
        "--controller-backup-key",
        action="store_true",
        help="показать ключ восстановления контроллера",
    )
    parser.add_argument(
        "--dns-api",
        nargs="?",
        const="show",
        default="",
        choices=("show", "set", "check", "remove"),
        metavar="ДЕЙСТВИЕ",
        help=(
            "ключ API провайдера DNS (Cloudflare): с ним установщик сам меняет A-записи при замене "
            "сервера. Без действия - показать состояние; set - сохранить ключ, check - проверить, "
            "remove - удалить"
        ),
    )
    parser.add_argument(
        "--domains",
        nargs="*",
        default=None,
        metavar="ДЕЙСТВИЕ",
        help=(
            "запас доменов CDN на случай блокировки. Без действия или list - показать; add ДОМЕН - "
            "проверить и поставить в очередь, check - проверить все, remove ДОМЕН - убрать"
        ),
    )
    parser.add_argument(
        "--spares",
        nargs="*",
        default=None,
        metavar="ДЕЙСТВИЕ",
        help=(
            "запас серверов EXIT на случай блокировки. Без действия или list - показать; add [АДРЕС] - "
            "проверить и принять, check - проверить все, remove АДРЕС - убрать"
        ),
    )
    parser.add_argument(
        "--restore-entry",
        metavar="ФАЙЛ",
        type=Path,
        help="на новом сервере: восстановить ENTRY из копии состояния контроллера",
    )
    parser.add_argument(
        "--recovery-key-file",
        metavar="ФАЙЛ",
        type=Path,
        help="файл с ключом восстановления для --restore-entry; без него ключ запрашивается",
    )
    args = parser.parse_args()
    # Ключ --skip-unreachable дал сам владелец; иначе пропуск сервера возможен
    # только с согласия в вопросе замены, и только тех, кто в нём назван.
    skip_by_flag = bool(args.skip_unreachable)
    if args.attach:
        named = deploy_detach.argument_names(sys.argv[1:])
        if named != ["--attach"]:
            parser.error("--attach выполняется отдельно: kalimera-deploy --attach")
        # Обычно ./deploy запускает --attach сам, без пакетов управляющего окружения.
        raise SystemExit(deploy_detach.main(["--attach"]))
    if args.journal:
        if deploy_detach.argument_names(sys.argv[1:]) != ["--journal"]:
            parser.error("--journal выполняется отдельно: kalimera-deploy --journal")
        show_operation_journal(Path.home() / ".local" / "share" / "awg-iac" / "production")
        return
    if args.raise_mtu and not args.resume:
        parser.error("--raise-mtu работает только вместе с --resume")
    update_flags = [
        name
        for name, value in (
            ("--update-components", args.update_components),
            ("--update-amneziawg", args.update_amneziawg),
            ("--update-xray", args.update_xray),
            ("--update-sing-box", args.update_sing_box),
            ("--rotate-front-disguise", args.rotate_front_disguise),
        )
        if value
    ]
    if update_flags and not args.resume:
        parser.error(f"{update_flags[0]} используется только вместе с --resume")
    if len(update_flags) > 1:
        parser.error("выберите только одно обновление за запуск")
    if (
        args.update_amneziawg
        or args.update_xray
        or args.update_sing_box
        or args.rotate_front_disguise
    ) and any(
        (
            args.enable_front,
            args.replace_front,
            args.commit_front_replacement,
            args.rollback_front_replacement,
        )
    ):
        parser.error(f"{update_flags[0]} нельзя объединять с операциями FRONT")
    feature_flags = [
        name
        for name, value in (
            ("--enable-ru-proxy", args.enable_ru_proxy),
            ("--disable-ru-proxy", args.disable_ru_proxy),
            ("--enable-telegram", args.enable_telegram),
            ("--disable-telegram", args.disable_telegram),
            ("--enable-dns-via-exit", args.enable_dns_via_exit),
            ("--disable-dns-via-exit", args.disable_dns_via_exit),
            ("--enable-loss-switch", args.enable_loss_switch),
            ("--disable-loss-switch", args.disable_loss_switch),
            ("--enable-fastest-path", args.enable_fastest_path),
            ("--disable-fastest-path", args.disable_fastest_path),
            ("--enable-cold-standby", args.enable_cold_standby),
            ("--disable-cold-standby", args.disable_cold_standby),
            ("--enable-reverse-probe", args.enable_reverse_probe),
            ("--disable-reverse-probe", args.disable_reverse_probe),
            ("--enable-proxy-refusal-fallback", args.enable_proxy_refusal_fallback),
            ("--disable-proxy-refusal-fallback", args.disable_proxy_refusal_fallback),
        )
        if value
    ]
    if feature_flags and not args.resume:
        parser.error(f"{feature_flags[0]} используется только вместе с --resume")
    if args.enable_dns_via_exit and args.disable_dns_via_exit:
        parser.error("--enable-dns-via-exit и --disable-dns-via-exit нельзя указывать вместе")
    if args.enable_loss_switch and args.disable_loss_switch:
        parser.error("--enable-loss-switch и --disable-loss-switch нельзя указывать вместе")
    if args.enable_fastest_path and args.disable_fastest_path:
        parser.error("--enable-fastest-path и --disable-fastest-path нельзя указывать вместе")
    if args.enable_cold_standby and args.disable_cold_standby:
        parser.error("--enable-cold-standby и --disable-cold-standby нельзя указывать вместе")
    if args.enable_reverse_probe and args.disable_reverse_probe:
        parser.error("--enable-reverse-probe и --disable-reverse-probe нельзя указывать вместе")
    if args.enable_proxy_refusal_fallback and args.disable_proxy_refusal_fallback:
        parser.error(
            "--enable-proxy-refusal-fallback и --disable-proxy-refusal-fallback нельзя указывать вместе"
        )
    if args.enable_ru_proxy and args.disable_ru_proxy:
        parser.error("--enable-ru-proxy и --disable-ru-proxy нельзя указывать вместе")
    if args.enable_telegram and args.disable_telegram:
        parser.error("--enable-telegram и --disable-telegram нельзя указывать вместе")
    if feature_flags and (
        update_flags
        or args.enable_front
        or args.replace_front
        or args.commit_front_replacement
        or args.rollback_front_replacement
    ):
        parser.error(
            f"{feature_flags[0]} нельзя объединять с обновлениями компонентов и операциями FRONT"
        )
    if args.enable_mobile and not args.resume:
        parser.error("--enable-mobile используется только вместе с --resume")
    if args.enable_front and not args.resume:
        parser.error("--enable-front используется только вместе с --resume")
    if (args.replace_front or args.commit_front_replacement or args.rollback_front_replacement) and not args.resume:
        parser.error("операции замены FRONT используются только вместе с --resume")
    if sum(
        bool(value)
        for value in (
            args.enable_front,
            args.replace_front,
            args.commit_front_replacement,
            args.rollback_front_replacement,
        )
    ) > 1:
        parser.error("выберите только одну операцию FRONT")
    if args.update_components and not args.resume:
        parser.error("--update-components используется только вместе с --resume")
    if args.update_components and any(
        (
            args.enable_front,
            args.replace_front,
            args.commit_front_replacement,
            args.rollback_front_replacement,
        )
    ):
        parser.error("--update-components нельзя объединять с операциями FRONT")
    if args.terminal_only and (
        args.resume
        or args.summary
        or args.enable_mobile
        or args.enable_front
        or args.replace_front
        or args.commit_front_replacement
        or args.rollback_front_replacement
        or update_flags
        or feature_flags
    ):
        parser.error("--terminal-only нельзя объединять с другими режимами deploy")
    repo = args.repo_root.resolve()
    production = repo / "inventory" / "production"
    state_root = Path.home() / ".local" / "share" / "awg-iac" / "production"
    # Inventory, каким он был до этого запуска: по нему запуск с отложенным
    # сервером узнаёт об изменениях, которые остались от прежней операции.
    inventory_at_start = cascade_state.inventory_digest(production)
    if args.via_tunnel:
        if not args.resume:
            parser.error("--via-tunnel работает только вместе с --resume")
        refuse_operations_with_tunnel(parser, args)
    global ADDRESS_CHECK_ENABLED
    ADDRESS_CHECK_ENABLED = not args.no_address_check
    if args.skip_unreachable:
        # Отказ до первой записи в inventory и Vault: операция, которая без
        # сервера не выполняется, не должна оставить после себя изменений.
        if not args.resume:
            parser.error("--skip-unreachable работает только вместе с --resume")
        refuse_blocking_flags(args, bool(args.restore_entry), "С ключом --skip-unreachable операция")
    mtu_result = state_root / "mtu.yml"
    awg_package_lock = state_root / "amneziawg-package-lock.txt"
    vault_password = Path.home() / ".config" / "awg-iac" / "production-vault.pass"
    maintenance_requested = bool(args.maintenance_time or args.maintenance_zone)
    reboot_requested = bool(args.cascade_reboot or args.cascade_reboot_status)
    service_commands = [
        maintenance_requested,
        args.maintenance_show,
        args.cascade_reboot,
        args.cascade_reboot_status,
        args.cascade_reboot_auto,
        args.cascade_weekly,
        args.controller_backup,
        args.controller_backup_key,
        args.entry_move_check,
        bool(args.dns_api),
        args.domains is not None,
        args.spares is not None,
    ]
    if args.from_spares and not args.replace_exit:
        parser.error("--from-spares работает только вместе с --replace-exit")
    if args.spares is not None:
        words = args.spares or ["list"]
        allowed = {"list": (1,), "check": (1,), "add": (1, 2), "remove": (2,)}
        if len(words) not in allowed.get(words[0], ()):
            parser.error("--spares: без слов или list, check, add [АДРЕС], remove АДРЕС")
    if args.domains is not None:
        words = args.domains or ["list"]
        allowed = {"list": (1,), "check": (1,), "add": (1, 2), "remove": (2,)}
        if len(words) not in allowed.get(words[0], ()):
            parser.error("--domains: без слов или list, check, add [ДОМЕН], remove ДОМЕН")
    if args.recovery_key_file and not args.restore_entry:
        parser.error("--recovery-key-file используется только вместе с --restore-entry")
    if args.restore_entry and (
        any(service_commands)
        or args.resume
        or args.summary
        or args.terminal_only
        or update_flags
        or feature_flags
        or args.enable_mobile
        or args.enable_front
        or args.replace_front
        or args.commit_front_replacement
        or args.rollback_front_replacement
    ):
        parser.error("--restore-entry выполняется отдельно, на новом сервере")
    if args.yes and not args.cascade_reboot:
        parser.error("--yes используется только вместе с --cascade-reboot")
    if args.force and not (args.cascade_reboot and args.yes):
        parser.error("--force используется только вместе с --cascade-reboot --yes")
    if maintenance_requested and not (args.maintenance_time and args.maintenance_zone):
        parser.error("--maintenance-time и --maintenance-zone указываются вместе")
    if sum(bool(value) for value in service_commands) > 1:
        parser.error("выберите одну команду обслуживания за запуск")
    if any(service_commands) and (
        args.resume
        or args.summary
        or args.terminal_only
        or update_flags
        or feature_flags
        or args.enable_mobile
        or args.enable_front
        or args.replace_front
        or args.commit_front_replacement
        or args.rollback_front_replacement
    ):
        parser.error("команды обслуживания нельзя объединять с другими режимами deploy")
    # Команды, которые спрашивают данные или подтверждение. Как и feature_flags,
    # они включают и выключают функции каскада, и несколько таких команд
    # выполняются одним запуском: вопросы по каждой, одна запись в inventory, один
    # deploy (apply_feature_switches).
    asking_flags = [
        name
        for name, value in (
            ("--enable-standby-exit", args.enable_standby_exit),
            ("--disable-standby-exit", args.disable_standby_exit),
            ("--enable-third-exit", args.enable_third_exit),
            ("--disable-third-exit", args.disable_third_exit),
            ("--enable-fallback-transport", args.enable_fallback_transport),
            ("--disable-fallback-transport", args.disable_fallback_transport),
            ("--enable-ssh-transport", args.enable_ssh_transport),
            ("--disable-ssh-transport", args.disable_ssh_transport),
            ("--enable-front-site", args.enable_front_site),
            ("--disable-front-site", args.disable_front_site),
            ("--enable-spare-cdn", args.enable_spare_cdn),
            ("--disable-spare-cdn", args.disable_spare_cdn),
            ("--enable-bucket-channel", args.enable_bucket_channel),
            ("--disable-bucket-channel", args.disable_bucket_channel),
            ("--enable-named-profile", args.enable_named_profile),
            ("--disable-named-profile", args.disable_named_profile),
            ("--enable-size-masking", args.enable_size_masking),
            ("--disable-size-masking", args.disable_size_masking),
            ("--enable-dns-signature", args.enable_dns_signature),
            ("--disable-dns-signature", args.disable_dns_signature),
            ("--enable-exit-warp", args.enable_exit_warp),
            ("--disable-exit-warp", args.disable_exit_warp),
            ("--enable-warp-zero-trust", args.enable_warp_zero_trust),
            ("--disable-warp-zero-trust", args.disable_warp_zero_trust),
            ("--enable-soax-auto", args.enable_soax_auto),
            ("--disable-soax-auto", args.disable_soax_auto),
        )
        if value
    ]
    switch_flags = feature_flags + asking_flags
    # Замена EXIT выполняется отдельным запуском: она ставит новый сервер на место
    # прежнего и заново создаёт ключи и профиль его туннеля, а функции каскада
    # читают и меняют эти же значения.
    alone_flags = [
        name
        for name, value in (
            ("--replace-exit", args.replace_exit),
            ("--restore-front", args.restore_front),
            ("--entry-move", args.entry_move),
        )
        if value
    ]
    # Остальные режимы, которые не объединяются с включением и выключением
    # функций: у обновлений и операций FRONT свой порядок шагов и свой откат
    # inventory, --enable-mobile создаёт профиль и ключи после общих шагов запуска,
    # остальные команды deploy не выполняют.
    separate_modes = update_flags + [
        name
        for name, value in (
            ("--enable-front", args.enable_front),
            ("--replace-front", args.replace_front),
            ("--commit-front-replacement", args.commit_front_replacement),
            ("--rollback-front-replacement", args.rollback_front_replacement),
            ("--enable-mobile", args.enable_mobile),
            ("--summary", args.summary),
            ("--terminal-only", args.terminal_only),
            ("--restore-entry", args.restore_entry),
            ("команда обслуживания", any(service_commands)),
        )
        if value
    ]
    if alone_flags and (not args.resume or separate_modes or switch_flags or len(alone_flags) > 1):
        parser.error(
            f"{alone_flags[0]} выполняется отдельным запуском: "
            f"kalimera-deploy --resume {alone_flags[0]}. Команда "
            + ("переводит каскад на новый адрес ENTRY" if args.entry_move else "ставит новый сервер на место прежнего")
            + ", поэтому с другими командами не объединяется"
        )
    if asking_flags and not args.resume:
        parser.error(f"{asking_flags[0]} используется только вместе с --resume")
    if switch_flags and separate_modes:
        parser.error(
            f"{separate_modes[0]} выполняется отдельным запуском, без {switch_flags[0]}: "
            "у этой команды свой порядок шагов. Одним запуском объединяются только "
            "команды --enable-... и --disable-... функций каскада"
        )
    switch_conflict = feature_switch_conflict(switch_flags)
    if switch_conflict:
        parser.error(switch_conflict)
    # Режимы, которые меняют серверы, идут по одному: второй deploy, пока идёт
    # первый (с терминалом или уже без него), отказывается и называет --attach.
    read_only = (
        args.summary
        or args.maintenance_show
        or args.cascade_reboot_status
        or args.cascade_reboot_auto
        or args.controller_backup_key
        # Ключ API провайдера DNS лежит вне inventory и серверов не касается:
        # его сохранение не ждёт идущий deploy и не мешает ему.
        or args.dns_api
        or args.entry_move_check
        or (args.domains is not None and args.domains[:1] not in (["add"], ["remove"]))
        or (args.spares is not None and args.spares[:1] not in (["add"], ["remove"]))
    )
    # Перезагрузка каскада, еженедельное окно и резервная копия контроллера тоже
    # не идут одновременно с deploy, но файл состояния deploy (--attach) не трогают.
    # Список запасных доменов лежит в inventory: идущий deploy его читает.
    lock_only = (
        args.cascade_reboot or args.cascade_weekly or args.controller_backup
        or (args.domains is not None and not read_only)
        or (args.spares is not None and not read_only)
    )
    lock_holder = (
        "domains" if args.domains is not None
        else "spares" if args.spares is not None
        else "cascade-reboot" if args.cascade_reboot
        else "cascade-weekly" if args.cascade_weekly
        else "controller-backup"
    )
    deploy_busy = ""
    if lock_only:
        deploy_busy = SESSION.acquire(sys.argv[1:], record=False, holder=lock_holder) or ""
        if deploy_busy and (args.cascade_reboot or args.domains is not None or args.spares is not None):
            fail(deploy_busy)
    elif not read_only:
        busy = SESSION.acquire(sys.argv[1:])
        if busy:
            fail(busy)
    # Журнал операций: запись о начале; итог запишет cascade_state.run_recorded.
    # Ежедневная копия контроллера в журнал не идёт: это не действие оператора.
    if (
        not read_only and not args.controller_backup and not args.restore_entry
        and not (lock_only and deploy_busy)
    ):
        cascade_state.OPERATION.begin(
            sys.argv[1:], repo, production, state_root, enabled=operation_journal_enabled(production)
        )
    if any(service_commands) and not (production / "hosts.yml").is_file():
        fail(
            "Не найден production inventory: установка не дошла до его создания. "
            "Запустите её заново без --resume: ./deploy"
        )
    if args.maintenance_show:
        print(f"Время ночного обслуживания: {maintenance_show(production)}")
        return
    if maintenance_requested:
        calendar = maintenance_calendar(args.maintenance_time, args.maintenance_zone)
        previous = set_maintenance_calendar(production, calendar)
        print(f"Время ночного обслуживания: {previous} → {calendar}")
        print("Применяю обычный деплой, чтобы таймер получил новое время...")
        args.resume = True
    if args.cascade_reboot:
        run_cascade_reboot(
            repo, production, vault_password, confirmed=args.yes, force=args.force
        )
        return
    if args.cascade_reboot_status:
        cascade_reboot_status(production)
        return
    if args.cascade_reboot_auto:
        set_auto_reboot(args.cascade_reboot_auto == "on")
        return
    if args.cascade_weekly:
        def retry_lock() -> str:
            if SESSION.acquire(sys.argv[1:], record=False, holder=lock_holder, wait=WEEKLY_LOCK_WAIT_SECONDS):
                return deploy_detach.holder_activity(SESSION.busy_holder)
            return ""

        busy = retry_lock if deploy_busy else False
        run_cascade_weekly(repo, production, vault_password, deploy_busy=busy)
        return
    if args.controller_backup:
        if deploy_busy:
            # Копия посреди deploy могла бы взять inventory, записанный наполовину;
            # deploy сам сохраняет копию в конце.
            print(f"Резервная копия контроллера не сохранена: {deploy_busy}")
            raise SystemExit(1)
        if not run_controller_backup(repo, production, vault_password):
            raise SystemExit(1)
        return
    if args.controller_backup_key:
        show_controller_backup_key()
        return
    if args.dns_api:
        if args.dns_api == "set":
            dns_api_set(production, vault_password, state_root)
        elif args.dns_api == "check":
            if dns_api_check(production, vault_password, state_root) is False:
                raise SystemExit(1)
        elif args.dns_api == "remove":
            dns_api_remove(state_root)
        else:
            dns_api_show(production, state_root)
        return
    if args.entry_move_check:
        if not entry_move_check(production, vault_password, state_root):
            raise SystemExit(1)
        return
    if args.domains is not None:
        if not run_domains_command(production, args.domains, state_root):
            raise SystemExit(1)
        return
    if args.spares is not None:
        if not run_spares_command(production, state_root, args.spares):
            raise SystemExit(1)
        return
    restoring = False
    if args.restore_entry:
        restore_entry(repo, production, vault_password, args.restore_entry, args.recovery_key_file)
        # Журнал восстановлен вместе с каталогом состояния: запись о начале - после него.
        cascade_state.OPERATION.begin(
            sys.argv[1:], repo, production, state_root, enabled=operation_journal_enabled(production)
        )
        print("Применяю восстановленную конфигурацию к новому ENTRY...")
        args.resume = True
        restoring = True
    if args.summary:
        if not (production / "hosts.yml").is_file() or not (
            production / "group_vars" / "entry.yml"
        ).is_file():
            fail("Сформированный production inventory не найден")
        show_deployment_summary(production)
        return
    if args.terminal_only:
        hosts_path = production / "hosts.yml"
        vault_path = production / "group_vars" / "all" / "vault.yml"
        if not hosts_path.is_file() or not vault_path.is_file() or not vault_password.is_file():
            fail("Не найден production inventory или внешний пароль Ansible Vault")
        start_deploy_progress(["terminal.yml"], state_root, hosts_path)
        begin_protected_phase(production)
        ansible(repo, hosts_path, vault_password, "playbooks/terminal.yml")
        DEPLOY_FINAL.begin()
        finish_deploy_progress()
        print(
            "Терминальный интерфейс всех активных серверов обновлён без изменения SSH, "
            "AWG, UFW, DNS и маршрутизации."
        )
        DEPLOY_FINAL.show("deploy завершён")
        return
    if args.resume:
        hosts_path = production / "hosts.yml"
        vault_path = production / "group_vars" / "all" / "vault.yml"
        all_vars_path = production / "group_vars" / "all" / "main.yml"
        if not hosts_path.is_file() or not vault_path.is_file() or not vault_password.is_file():
            fail(
                closed_store_hint(vault_password)
                or "Не найден production inventory или внешний пароль Ansible Vault"
            )
        if not all_vars_path.is_file():
            fail("Не найдены групповые переменные production inventory")
        migrate_production_inventory(production)
        repair_standby_exit_inventory(production)
        # Запуск с --update-xray запись прежней версии не удаляет: по ней команда
        # видит, что на FRONT версия старше выпуска на GitHub, и к ней же
        # возвращает откат. Без записи команда сравнивала бы выпуск с версией,
        # закреплённой в коде, и отвечала «обновлять нечего», а откат ставил бы
        # версию, которой на FRONT не было.
        if not args.update_xray:
            drop_stale_xray_override(repo, production)
        if finish_moved_inventory(production, state_root):
            inventory_at_start = cascade_state.inventory_digest(production)
        settle_replacement(state_root, load_yaml(hosts_path), load_yaml(all_vars_path), inventory_at_start)
        # Запуск мог остановиться посреди замены сервера: при выходе запоминается,
        # каким он оставил inventory (refresh_replacement). Но только сама замена и
        # её простое продолжение: изменения другой команды за замену не сходят.
        replacement_refreshed = False
        if refreshes_replacement(
            bool(alone_flags), bool(switch_flags or separate_modes), state_root, inventory_at_start
        ):
            atexit.register(refresh_replacement, state_root, production)
            replacement_refreshed = True
        # FRONT восстановлен из копии, а CDN в тот раз ещё ходил по прежнему адресу.
        # Если теперь он дошёл до нового сервера, состояние возвращается к обычному,
        # и этот запуск обновит проверку через CDN на самом сервере. Но только
        # когда применение, начатое восстановлением, дошло до конца: пока оно не
        # закончено, на новом сервере может не быть ничего, и роль front ещё должна
        # взять состояние из копии (иначе она создала бы новых пользователей).
        if not args.restore_front and not front_restore_unfinished(state_root):
            settle_restored_front(production)
            settle_replaced_domains(production)
        if args.update_components or args.update_amneziawg:
            require_amneziawg_ppa(repo)
        if args.update_components:
            # До первой записи и до изменения серверов: что станет с клиентами.
            print(COMPONENT_UPDATE_WARNING)
        xray_release: dict[str, object] | None = None
        xray_record_note = ""
        if args.update_xray:
            xray_release = newer_xray_release(repo, production)
            if xray_release is None:
                print(
                    "Xray-core на FRONT уже последней стабильной версии; "
                    "обновлять нечего."
                )
                return
            print(
                f"Будет установлен Xray-core {xray_release['front_xray_version']} "
                f"вместо {xray_release['previous_version']}."
            )
            # Запись версии старше закреплённой держится только до запуска без
            # --update-xray: он её удаляет и ставит закреплённую версию без отката.
            # Если обновление не пройдёт и запись вернётся в inventory, обычный
            # kalimera-deploy --resume прежнюю версию уже не вернёт: об этом
            # владельцу говорится вместе с итогом отката.
            pinned_xray = default_xray_version(repo)
            if _version_key(pinned_xray) > _version_key(str(xray_release["previous_version"])):
                xray_record_note = (
                    f"Xray-core {xray_release['previous_version']} старше версии {pinned_xray}, "
                    "закреплённой в этом выпуске KalimeraWG: запуск без --update-xray удалит его "
                    f"запись из inventory и поставит {pinned_xray} без отката. Повторить обновление "
                    "с откатом: kalimera-deploy --resume --update-xray"
                )
        sing_box_release: dict[str, object] | None = None
        if args.update_sing_box:
            sing_box_release = pending_sing_box_update(repo, production)
            if sing_box_release is None:
                print(
                    "sing-box на каскаде уже той версии, что проверена в этом выпуске "
                    "KalimeraWG; обновлять нечего."
                )
                return
            print(
                f"Будет установлен sing-box {sing_box_release['entry_sing_box_version']} "
                f"вместо {sing_box_release['previous_version']}: на ENTRY и на каждом EXIT "
                "с запасным транспортом. Службы RU-прокси, VLESS и действующего запасного "
                "транспорта перезапустятся."
            )
        if args.rotate_front_disguise:
            if not (production / "group_vars" / "front.yml").is_file():
                fail("FRONT не установлен: менять маскировку XHTTP негде")
            print(
                "Имена маскировки XHTTP на FRONT будут заменены. Все выданные "
                "VLESS-профили этого каскада перестанут подключаться, пока их не "
                "выпустят заново командой 'vless-user export ИМЯ' (и 'vless-user "
                "auto' для профилей с резервом)."
            )
            if not prompt_bool("Продолжить", False):
                print("Маскировка не изменена.")
                return
        ensure_mobile_awg3_vault_material(production, vault_password)
        # Клиент, созданный установщиком, передаётся команде vpn-user: после deploy
        # его можно выдать заново и удалить, как любого другого.
        adopt_inventory_clients(production, vault_password, state_root / "clients")
        if args.rollback_front_replacement:
            rollback_front_replacement(production, vault_password)
        if args.enable_front:
            enable_front_profile(production, vault_password)
        # Несколько функций одним запуском: все вопросы, одна запись в inventory и
        # один deploy ниже. Одна команда идёт прежним путём, своим обработчиком.
        completion_runs: list[argparse.Namespace] = []
        if len(switch_flags) > 1:
            for switch in apply_feature_switches(
                production, vault_password, state_root, switch_flags
            ):
                # Функция уже записана в inventory: её обработчик ниже не
                # повторяется, а итог после deploy печатается по каждой команде.
                completion_runs.append(single_switch_arguments(switch))
                setattr(args, switch.attribute, False)
        if args.disable_third_exit:
            disable_third_exit(production, vault_password)
        if args.enable_standby_exit:
            enable_standby_exit(production, vault_password)
        if args.disable_standby_exit:
            disable_standby_exit(production, vault_password)
        if args.enable_third_exit:
            enable_third_exit(production, vault_password)
        if args.replace_exit:
            replace_exit(
                production, vault_password, choose_exit_to_replace(production, args.replace_exit),
                state_root, inventory_at_start, args.skip_unreachable, args.from_spares,
            )
            # Владелец согласился заменить EXIT без сервера, который не отвечает по
            # SSH: остаток запуска идёт так же, как с ключом --skip-unreachable.
            if (pending_replacement(state_root) or {}).get("skip"):
                args.skip_unreachable = True
        if args.entry_move:
            move_entry_address(
                production, vault_password, state_root, inventory_at_start, args.skip_unreachable
            )
        if args.enable_fallback_transport:
            enable_fallback_transport(production, vault_password)
        if args.disable_fallback_transport:
            disable_fallback_transport(production, vault_password)
        if args.enable_ssh_transport:
            enable_ssh_transport(production, vault_password)
        if args.disable_ssh_transport:
            disable_ssh_transport(production, vault_password)
        if args.enable_front_site:
            enable_front_site(production)
        if args.disable_front_site:
            disable_front_site(production)
        if args.enable_spare_cdn:
            enable_spare_cdn(production)
        if args.disable_spare_cdn:
            disable_spare_cdn(production)
        if args.enable_bucket_channel:
            enable_bucket_channel(production, vault_password)
        if args.disable_bucket_channel:
            disable_bucket_channel(production, vault_password)
        if args.enable_named_profile:
            enable_named_profile(production, vault_password)
        if args.disable_named_profile:
            disable_named_profile(production)
        if args.enable_size_masking:
            set_size_masking(production, True)
        if args.disable_size_masking:
            set_size_masking(production, False)
        if args.enable_dns_signature:
            set_dns_signature(production, True)
        if args.disable_dns_signature:
            set_dns_signature(production, False)
        if args.enable_exit_warp:
            enable_exit_warp(production)
        if args.disable_exit_warp:
            set_exit_warp(production, False)
        if args.enable_warp_zero_trust:
            enable_warp_zero_trust(production, vault_password)
        if args.disable_warp_zero_trust:
            disable_warp_zero_trust(production, vault_password)
        if args.enable_soax_auto:
            enable_soax_auto(production, vault_password)
        if args.disable_soax_auto:
            disable_soax_auto(production)
        if args.replace_front:
            prepare_front_replacement(production, vault_password)
        if args.restore_front:
            restore_front(
                production, vault_password, repo, state_root, inventory_at_start, args.skip_unreachable
            )
            if (pending_replacement(state_root) or {}).get("skip"):
                args.skip_unreachable = True
        # Восстановление FRONT, начатое этим запуском или прерванное раньше: роль
        # front берёт состояние прежнего сервера из копии на этом контроллере.
        if front_restored(production):
            try:
                prepare_front_restore_dir(state_root, vault_password)
            except ValueError as front_error:
                fail(f"Копия состояния FRONT не открывается: {front_error}")
        show_front_deploy_state(production)
        ensure_runtime_secret_material(production, vault_password)
        pending_account_passwords: dict[str, str] = {}
        ensure_admin_account_material(
            production,
            vault_password,
            repo,
            pending_passwords=pending_account_passwords,
            regenerate_undelivered=True,
        )
        if args.enable_mobile:
            enable_mobile_profile(production, vault_password)
        # Дополнительные функции включаются на работающем каскаде: меняются только
        # inventory и Vault, а серверы настраивает обычный прогон ниже. Ключи и
        # клиентские конфиги при этом не пересоздаются.
        if args.enable_ru_proxy:
            enable_ru_proxy(production, vault_password)
        if args.disable_ru_proxy:
            disable_ru_proxy(production)
        if args.enable_telegram:
            enable_telegram_monitor(production, vault_password)
        if args.disable_telegram:
            disable_telegram_monitor(production, vault_password)
        if args.enable_dns_via_exit:
            set_dns_via_exit(production, True)
        if args.disable_dns_via_exit:
            set_dns_via_exit(production, False)
        if args.enable_loss_switch:
            set_loss_switch(production, True)
        if args.disable_loss_switch:
            set_loss_switch(production, False)
        if args.enable_fastest_path:
            set_fastest_path(production, True)
        if args.disable_fastest_path:
            set_fastest_path(production, False)
        if args.enable_cold_standby:
            set_cold_standby(production, True)
        if args.disable_cold_standby:
            set_cold_standby(production, False)
        if args.enable_reverse_probe:
            set_reverse_probe(production, True)
        if args.disable_reverse_probe:
            set_reverse_probe(production, False)
        if args.enable_proxy_refusal_fallback:
            set_proxy_refusal_fallback(production, True)
        if args.disable_proxy_refusal_fallback:
            set_proxy_refusal_fallback(production, False)
        update_saved_client_configs_cps(state_root / "clients")
        signature_entry_path = production / "group_vars" / "entry.yml"
        if signature_entry_path.is_file():
            update_saved_client_configs_signature(
                state_root / "clients", load_yaml(signature_entry_path)
            )
        # Обновление пакетов AmneziaWG: полный набор компонентов или только сами
        # пакеты. В обоих случаях нужна транзакция пакетов с откатом.
        package_update = args.update_components or args.update_amneziawg
        transactional = (
            package_update
            or args.update_xray
            or args.update_sing_box
            or args.rotate_front_disguise
        )
        all_vars = load_yaml(all_vars_path)
        if (
            all_vars.get("awg_package_version_mode") == "candidate"
            and awg_package_lock.is_file()
            and not package_update
        ):
            pin_resolved_awg_packages(all_vars_path, awg_package_lock)
            all_vars = load_yaml(all_vars_path)
        if not all_vars.get("security_admin_authorized_keys"):
            print("Перед отключением входа по паролю требуется административный публичный SSH-ключ.")
            all_vars["security_admin_authorized_keys"] = [prompt_admin_public_key()]
            yaml_write(all_vars_path, all_vars)
        if not all_vars.get("security_require_admin_authorized_key"):
            all_vars["security_require_admin_authorized_key"] = True
            yaml_write(all_vars_path, all_vars)
        hosts_document = load_yaml(hosts_path)
        if restoring:
            require_restored_access(hosts_document)
        recover_saved_admin_access(
            hosts_document,
            hosts_path,
            str(all_vars.get("security_admin_user", "kalimera")),
            bool(all_vars.get("security_finalize_admin_access", False)),
        )
        TUNNEL_HOSTS.clear()
        # Если проверка доступа остановит запуск, он запомнит inventory, каким его
        # оставил, и названный проверкой ключ сработает. Но только когда в запуске
        # нет операции, которая без сервера не выполняется: её записи ждут сервера.
        deferrable_run = not (separate_modes or alone_flags) and not (
            set(switch_flags) & {flag for flag, _attribute in DEFERRAL_BLOCKING_FLAGS}
        )
        DEFERRED_HOSTS[:] = verify_saved_inventory_access(
            hosts_document,
            args.skip_unreachable,
            exit_tunnel_addresses(production, hosts_document),
            args.via_tunnel,
            lambda silent: remember_stopped_run(
                state_root, production, inventory_at_start, deferrable_run, not switch_flags,
                silent, replacement_refreshed,
            ),
        )
        require_consented_deferral(state_root, skip_by_flag)
        if TUNNEL_HOSTS:
            require_tunnel_allowed(
                args, restoring, hosts_document, all_vars, state_root, inventory_at_start, production
            )
            write_tunnel_ssh_config(hosts_document)
            forget_tunnel_config_deferral()
            keep_resting_tunnels_open()
            announce_tunnel_hosts()
        if DEFERRED_HOSTS:
            require_deferral_allowed(
                args, restoring, hosts_document, all_vars, state_root, inventory_at_start
            )
            announce_deferred_hosts()
        refresh_saved_automation_sources(hosts_document, hosts_path)
        if transactional:
            transitioning = [
                variables
                for group in ("entry", "exit", "front")
                if group in hosts_document["all"]["children"]
                for variables in hosts_document["all"]["children"][group]["hosts"].values()
                if variables.get("security_allow_ssh_port_change", False)
            ]
            if transitioning:
                fail(
                    "Сначала завершите обычный './deploy --resume' для перехода SSH, "
                    "затем отдельно запустите обновление компонентов"
                )
        cleanup_callback = lambda: cleanup_deployment(repo, hosts_path, vault_password)
        atexit.register(cleanup_callback)
        # Первый этап (установка серверов) идёт, только пока переход SSH не завершён:
        # после чистой установки, прерванной до подтверждения, или с новым сервером.
        moved = moved_entry(state_root)
        start_deploy_progress(
            (["entry-move.yml"] if moved else [])
            + (
                ["install:site.yml"]
                if ssh_transition_pending(hosts_document, load_yaml(all_vars_path))
                else []
            )
            + RESUME_STAGES,
            state_root,
            hosts_path,
        )
        begin_protected_phase(production)
        if moved:
            restore_links_after_move(repo, hosts_path, vault_password, moved)
            finish_names_after_move(production, state_root, vault_password, moved["new"])
        transition_completed = complete_ssh_transition(
            repo,
            hosts_path,
            vault_password,
            hosts_document,
            mtu_result,
            awg_package_lock,
        )
        if awg_package_lock.is_file() and not package_update:
            pin_resolved_awg_packages(all_vars_path, awg_package_lock)
        component_backup: dict[Path, bytes | None] = {}
        # Остановка (SIGTERM) идёт тем же путём, что Ctrl+C, и возвращает inventory
        # ниже. Обрыв SSH (SIGHUP) deploy не прерывает: с begin_protected_phase он
        # продолжается без терминала (deploy_detach).
        if package_update:
            entry_vars_path = production / "group_vars" / "entry.yml"
            exit_vars_path = production / "group_vars" / "exit.yml"
            for path in (all_vars_path, entry_vars_path, exit_vars_path, awg_package_lock):
                component_backup[path] = path.read_bytes() if path.is_file() else None
            if args.update_components:
                prepare_component_update(repo, production)
            else:
                prepare_amneziawg_update(production)
        if xray_release is not None:
            front_vars_path = production / "group_vars" / "front.yml"
            component_backup[front_vars_path] = front_vars_path.read_bytes()
            apply_xray_release(production, xray_release)
        if sing_box_release is not None:
            sing_box_vars_path = production / "group_vars" / "entry.yml"
            component_backup[sing_box_vars_path] = sing_box_vars_path.read_bytes()
            apply_sing_box_release(production, sing_box_release)
        if args.rotate_front_disguise:
            front_vars_path = production / "group_vars" / "front.yml"
            component_backup[front_vars_path] = front_vars_path.read_bytes()
            prepare_front_disguise_rotation(repo, production)
        final_variables = {
            "awg_enable_fail2ban": True,
            "awg_health_run_during_deploy": False,
            "awg_telegram_monitor_start_immediately": False,
            "awg_mtu_controller_result_path": str(mtu_result),
            "awg_package_controller_lock_path": str(awg_package_lock),
        }
        if transactional:
            # Роль front на работавшем FRONT принимает молчащий CDN за предупреждение
            # и идёт дальше, а проверка в конце deploy считает CDN обязательным.
            # Обновление с автоматическим откатом при молчащем CDN применялось бы и
            # тут же откатывалось, с двумя перезапусками службы. Здесь проверка CDN
            # обязательна, как раньше: роль останавливается до изменений на FRONT.
            final_variables["front_cdn_check_required"] = True
        if package_update:
            final_variables["awg_package_refresh"] = True
            final_variables["awg_package_transaction_id"] = secrets.token_hex(12)
        if args.raise_mtu:
            # Без ключа общий MTU сам меняется только вниз (playbooks/site.yml).
            final_variables["awg_mtu_raise"] = True
        if transition_completed:
            final_variables.update({"awg_prepare_apt": False, "awg_restore_apt": True})
        try:
            try:
                ansible(
                    repo, hosts_path, vault_password, "playbooks/site.yml", final_variables
                )
            except SystemExit:
                # Финальный прогон site.yml включает и отключение root
                # (security_finalize_admin_access), и более поздние задачи,
                # которым снова нужен SSH (например, Shamir-play). Если один
                # из хостов успел перейти на kalimera именно в этом прогоне,
                # а inventory на диске ещё содержит устаревший root, задача
                # падает с "Permission denied (publickey)" даже при полностью
                # исправном состоянии серверов. Проверяем это по-настоящему
                # (реальное SSH-подключение внутри recover_saved_admin_access),
                # а не считаем совпадением - и повторяем прогон один раз, если
                # восстановление действительно что-то исправило.
                hosts_document = load_yaml(hosts_path)
                all_vars_current = load_yaml(all_vars_path)
                recovered = recover_saved_admin_access(
                    hosts_document,
                    hosts_path,
                    str(all_vars_current.get("security_admin_user", "kalimera")),
                    bool(all_vars_current.get("security_finalize_admin_access", False)),
                )
                if not recovered:
                    raise
                print(
                    "SSH-доступ подтверждён по kalimera после перехода: "
                    + ", ".join(recovered)
                    + ". Повторяю финальный прогон без вмешательства оператора."
                )
                ansible(
                    repo, hosts_path, vault_password, "playbooks/site.yml", final_variables
                )
            if awg_package_lock.is_file():
                pin_resolved_awg_packages(all_vars_path, awg_package_lock)
            ansible(repo, hosts_path, vault_password, "playbooks/verify.yml")
            ansible(repo, hosts_path, vault_password, "playbooks/finalize-monitoring.yml")
            ansible(repo, hosts_path, vault_password, "playbooks/verify.yml")
            if args.commit_front_replacement:
                commit_front_replacement(production)
                try:
                    ansible(
                        repo,
                        hosts_path,
                        vault_password,
                        "playbooks/entry.yml",
                        final_variables,
                    )
                    ansible(repo, hosts_path, vault_password, "playbooks/verify.yml")
                except SystemExit:
                    entry_vars = load_yaml(production / "group_vars" / "entry.yml")
                    front_vars = load_yaml(production / "group_vars" / "front.yml")
                    entry_vars["front_replacement_state"] = "prepared"
                    front_vars["front_replacement_state"] = "prepared"
                    yaml_write(production / "group_vars" / "entry.yml", entry_vars)
                    yaml_write(production / "group_vars" / "front.yml", front_vars)
                    try:
                        ansible(
                            repo,
                            hosts_path,
                            vault_password,
                            "playbooks/entry.yml",
                            final_variables,
                        )
                    except SystemExit:
                        pass
                    fail(
                        "Commit замены FRONT не прошёл проверку; прежний FRONT "
                        "повторно разрешён на ENTRY"
                    )
                finish_front_replacement(production)
            finish_front_restore(repo, production, hosts_path, vault_password, final_variables)
        except KeyboardInterrupt:
            # Ctrl+C или обрыв SSH посреди транзакционного обновления. Откат на
            # серверах здесь не запускается: связи с оператором может уже не быть.
            # Но inventory возвращается к прежним версиям: иначе новая версия
            # осталась бы записанной без проверки, а повтор команды отвечал бы
            # «уже обновлено».
            if transactional:
                for path, content in component_backup.items():
                    restore_file(path, content)
                with contextlib.suppress(OSError, ValueError):
                    print(
                        "\nОбновление прервано. Прежние версии возвращены в inventory; "
                        "серверы могли остаться обновлёнными частично. "
                        + (
                            xray_record_note
                            or "Чтобы привести их к прежнему состоянию, выполните: kalimera-deploy --resume"
                        )
                    )
            raise
        except SystemExit as update_error:
            if not transactional:
                raise
            if package_update:
                rollback_target = "ENTRY и EXIT..."
            elif args.rotate_front_disguise:
                rollback_target = "прежней маскировки XHTTP на FRONT..."
            elif args.update_sing_box:
                rollback_target = "sing-box на ENTRY и EXIT..."
            else:
                rollback_target = "Xray-core на FRONT..."
            print(
                "Обновление не прошло проверку. Выполняется автоматический откат "
                + rollback_target
            )
            for path, content in component_backup.items():
                restore_file(path, content)
            rollback_variables = dict(final_variables)
            # Откат молчащий CDN не останавливает: прежнее состояние FRONT должно
            # вернуться и тогда, когда CDN перестал отвечать уже после обновления.
            rollback_variables["front_cdn_check_required"] = False
            if package_update:
                rollback_variables["awg_package_refresh"] = False
                rollback_variables["awg_package_rollback"] = True
            try:
                ansible(
                    repo,
                    hosts_path,
                    vault_password,
                    "playbooks/site.yml",
                    rollback_variables,
                )
                ansible(repo, hosts_path, vault_password, "playbooks/verify.yml")
            except SystemExit:
                if args.rotate_front_disguise:
                    fail(
                        "Смена маскировки XHTTP и автоматический откат завершились "
                        "ошибкой. Прежние имена возвращены в inventory; повторите "
                        "'kalimera-deploy --resume'"
                    )
                if args.update_sing_box:
                    fail(
                        "Обновление sing-box и автоматический откат завершились "
                        "ошибкой. Прежняя версия возвращена в inventory; повторите "
                        "'kalimera-deploy --resume'"
                    )
                if not package_update:
                    fail(
                        "Обновление Xray-core и автоматический откат завершились "
                        "ошибкой. Прежняя версия возвращена в inventory"
                        + (f". {xray_record_note}" if xray_record_note else "; повторите 'kalimera-deploy --resume'")
                    )
                fail(
                    "Обновление и автоматический откат завершились ошибкой. "
                    "Не перезагружайте серверы; используйте сохранённые пакеты в "
                    "/var/cache/awg-iac/component-rollback и повторите deploy с "
                    "закреплённым inventory"
                )
            for path, content in component_backup.items():
                restore_file(path, content)
            cleanup_deployment(repo, hosts_path, vault_password)
            atexit.unregister(cleanup_callback)
            fail(
                f"{update_error}\nПредыдущая рабочая версия компонентов восстановлена."
                + (f" {xray_record_note}" if xray_record_note else "")
            )
        update_saved_client_configs_mtu(state_root / "clients", mtu_result)
        mtu_notice = mtu_raise_notice(mtu_result)
        # С пропущенным резервным EXIT ключ --raise-mtu не поможет: путь до него
        # не измерен, и общий MTU в таком запуске не поднимается.
        if mtu_notice and not DEFERRED_HOSTS and not TUNNEL_HOSTS:
            print(mtu_notice)
        # Строка об отложенной конфигурации туннеля печатается ниже, в итоге.
        deferred_notice = ""
        if TUNNEL_HOSTS:
            deferred_notice = tunnel_config_deferred_notice()
            if deferred_notice:
                cascade_state.OPERATION.note("конфигурация туннеля отложена")
        # Deploy прошёл: клиент установки уже записан на ENTRY как клиент vpn-user.
        finish_initial_clients(production, vault_password, state_root / "clients")
        seal_local_controller_state(production)
        cleanup_deployment(repo, hosts_path, vault_password)
        atexit.unregister(cleanup_callback)
        old_address_left = (
            old_entry_address_left(repo, hosts_path, vault_password, moved["old"]) if moved else []
        )
        # Замена сервера применена целиком: её отметка больше не нужна.
        forget_replacement(state_root)
        forget_stopped_run(state_root)
        DEPLOY_FINAL.begin()
        # Чего запуск не сделал - первыми строками итога и в его заголовке.
        incomplete_title, incomplete_lines = incomplete_deploy(deferred_notice)
        for line in incomplete_lines:
            print(line)
        settle_spare_exits(production, state_root)
        # Копия состояния контроллера обновляется после каждого применения. Её
        # неудача не отменяет успешный deploy: о ней сообщит cascade-check.
        try:
            run_controller_backup(repo, production, vault_password)
        except SystemExit as backup_error:
            print(f"Резервная копия контроллера не обновлена: {backup_error}")
        finish_deploy_progress()
        if args.rollback_front_replacement:
            (_front_replacement_state_root() / "current.json").unlink(missing_ok=True)
            print("Откат FRONT применён и проверен; маркер восстановления удалён.")
        if args.update_components:
            print(COMPONENT_UPDATE_RESULT)
        elif args.update_amneziawg:
            print(
                "Пакеты AmneziaWG на ENTRY и EXIT обновлены и проверены; "
                "клиентские конфиги не изменились."
            )
        elif xray_release is not None:
            print(
                f"Xray-core {xray_release['front_xray_version']} установлен на FRONT "
                "и проверен через CDN; клиентские профили не изменились."
            )
        elif sing_box_release is not None:
            print(
                f"sing-box {sing_box_release['entry_sing_box_version']} установлен и "
                "проверен; клиентские конфиги и профили не изменились. Проверить "
                "запасной транспорт на новой версии: exit-path transport-drill standby."
            )
        elif args.rotate_front_disguise:
            print(
                "Маскировка XHTTP на FRONT заменена и проверена через CDN. Выпустите "
                "заново все VLESS-профили этого каскада на FRONT: 'vless-user list', "
                "затем 'vless-user export ИМЯ' для каждого; профили с резервом - "
                "'vless-user auto ИМЯ ФАЙЛ_РЕЗЕРВА'. Старые профили больше не "
                "подключаются."
            )
        elif args.replace_front:
            print(
                "Новый FRONT применён. Для каждого direct-пользователя повторно "
                "выполните 'vless-user export ИМЯ' на новом FRONT и импортируйте "
                "JSON с новым origin-доменом. Затем проверьте direct/CDN VLESS-сессию, "
                "переключите CDN origin и выполните "
                "'kalimera-deploy --resume --commit-front-replacement'."
            )
        elif not report_feature_completion(completion_runs or [args]) and not moved:
            print("Существующая конфигурация повторно применена и успешно проверена.")
        if moved:
            for line in entry_move_report(production, moved, old_address_left):
                print(line)
        if not (args.update_sing_box or args.update_components):
            notice = sing_box_update_notice(repo, production)
            if notice:
                print(notice)
        # Итог - последним на экране: после сводки конфигурации и паролей.
        DEPLOY_FINAL.stop()
        show_deployment_summary(production)
        if pending_account_passwords:
            # Не показанные пароли не отмечаются выданными: их покажет следующий
            # запуск, а итог (и kalimera-deploy --attach) говорит почему.
            if show_generated_account_passwords(pending_account_passwords):
                mark_account_passwords_delivered(production)
            else:
                DEPLOY_FINAL.add(ACCOUNT_PASSWORDS_HELD)
            pending_account_passwords.clear()
        DEPLOY_FINAL.emit(incomplete_title or "deploy завершён: каскад настроен и проверен")
        return
    if production.exists():
        fail(
            "inventory/production уже существует; используйте './deploy --resume' "
            "для продолжения существующей установки"
        )

    for command in (
        "ansible-playbook",
        "ansible-inventory",
        "ssh",
        "ssh-copy-id",
        "ssh-keygen",
        "sshpass",
        "openssl",
        "ssss-split",
        "ssss-combine",
    ):
        require_command(command)

    show_installer_banner()

    ui_section(
        1,
        "СЕРВЕРЫ",
        "Укажите, где находятся ENTRY и EXIT и как подключаться к ним сейчас.",
    )
    local_entry = prompt_bool("Установить ENTRY сервер на этой машине", False)
    if local_entry:
        require_root_for_local_entry(repo)
    entry_host = "127.0.0.1" if local_entry else prompt("IP-адрес или DNS-имя ENTRY сервера")
    exit_host = prompt("IP-адрес или DNS-имя EXIT сервера")
    if not entry_host or not exit_host:
        fail("Необходимо указать адреса ENTRY сервера и EXIT сервера")
    if not local_entry:
        require_public_endpoint(entry_host, "Адрес удалённого ENTRY сервера")
    require_public_endpoint(exit_host, "Адрес EXIT сервера")

    front_enabled = prompt_bool(
        "Добавить отдельный FRONT для VLESS-доступа", False
    )
    front_host = ""
    if front_enabled:
        front_host = prompt("IP-адрес или DNS-имя FRONT сервера")
        require_public_endpoint(front_host, "Адрес FRONT сервера")

    entry_user = prompt("Пользователь SSH ENTRY сервера", "root")
    exit_user = prompt("Пользователь SSH EXIT сервера", "root")
    front_user = prompt("Пользователь SSH FRONT сервера", "root") if front_enabled else ""
    if local_entry and entry_user != "root":
        fail("Локальная установка ENTRY сервера должна выполняться от root")
    entry_current_port = prompt_port(
        "Текущий SSH-порт ENTRY сервера", detect_local_ssh_port() if local_entry else 22
    )
    exit_current_port = prompt_port("Текущий SSH-порт EXIT сервера", 22)
    front_current_port = (
        prompt_port("Текущий SSH-порт FRONT сервера", 22) if front_enabled else 22
    )

    ui_section(
        2,
        "ПОРТЫ",
        "Новые SSH-порты проверяются до закрытия старых; AWG использует UDP.",
    )
    entry_new_port = prompt_port("Новый управляемый SSH-порт ENTRY сервера", 56777)
    exit_new_port = prompt_port("Новый управляемый SSH-порт EXIT сервера", 56777)
    front_new_port = (
        prompt_port("Новый управляемый SSH-порт FRONT сервера", 56777)
        if front_enabled
        else 56777
    )
    if min(entry_new_port, exit_new_port, front_new_port) < 1024:
        fail("Управляемые SSH-порты должны находиться в диапазоне 1024–65535")
    # С портом проверки адреса сервера вместо порта SSH первый же deploy
    # остановился бы на проверке роли security, уже с записанным inventory.
    exit_port_problem = exit_ssh_port_problem({}, exit_current_port, exit_new_port, "EXIT сервера")
    if exit_port_problem:
        fail(exit_port_problem)
    client_awg_port = prompt_port("UDP-порт AWG для VPN-клиентов ENTRY сервера", 443)
    transit_awg_port = prompt_port(
        "Публичный UDP-порт межсерверного AWG на EXIT сервере",
        443,
    )
    legacy_awg_port = prompt_port(
        "UDP-порт для старых клиентов KeeneticOS 4.3.x",
        39744,
    )
    mobile_awg_port = prompt_port(
        "UDP-порт мобильного AWG 3.1",
        8443,
    )
    if client_awg_port == legacy_awg_port:
        fail("Основной и совместимый клиентские UDP-порты AWG на ENTRY должны различаться")
    # Межсерверный интерфейс на ENTRY не может делить сокет с клиентскими - у
    # каждого интерфейса свой ListenPort, независимо от того, поднимает его
    # kernel-модуль или запасной userspace-движок. Публичным портом каскада
    # остаётся UDP/443 на EXIT, а локальный порт межсерверного канала на ENTRY
    # выбирается отдельно и фильтруется по IP EXIT.
    entry_transit_listen_port = 39745
    while entry_transit_listen_port in {client_awg_port, legacy_awg_port}:
        entry_transit_listen_port += 1
    if entry_transit_listen_port > 65535:
        fail("Не удалось автоматически выбрать локальный UDP-порт AWG3 на ENTRY")
    if mobile_awg_port in {
        client_awg_port, legacy_awg_port, entry_transit_listen_port,
    }:
        fail("UDP-порт мобильного AWG должен отличаться от других портов AWG на ENTRY")

    ui_section(
        3,
        "БЕЗОПАСНЫЙ ДОСТУП",
        "Пароль или SSH-ключ сервера нужны для первого входа; постоянный вход останется по вашему ключу.",
    )
    # Управляющая пара ключей каскада создаётся до вопросов о входе: её открытую
    # часть показывает подсказка для хостера, который пускает только по ключу.
    ssh_private = Path.home() / ".ssh" / "awg-iac-production"
    ssh_public = Path(str(ssh_private) + ".pub")
    ensure_control_key(ssh_private)
    show_control_key_hint(ssh_public)
    # Пустой пароль - вход по ключу: своим файлом ключа либо управляющим ключом каскада.
    entry_password = ""
    entry_key: LoginKey | None = None
    if not local_entry:
        entry_password = prompt_secret("Пароль SSH ENTRY сервера (ввод скрыт; Enter - вход по SSH-ключу): ")
        entry_key = None if entry_password else ask_login_key()
    exit_password = prompt_secret("Пароль SSH EXIT сервера (ввод скрыт; Enter - вход по SSH-ключу): ")
    exit_key = None if exit_password else ask_login_key()
    front_password = ""
    front_key: LoginKey | None = None
    if front_enabled:
        front_password = prompt_secret("Пароль SSH FRONT сервера (ввод скрыт; Enter - вход по SSH-ключу): ")
        front_key = None if front_password else ask_login_key()
    # При входе по ключу пароля SSH нет: нужен ли sudo пароль, выясняется на самом
    # сервере после входа, и вопрос о том же пароле не задаётся.
    entry_by_key = not local_entry and not entry_password
    exit_by_key = not exit_password
    front_by_key = front_enabled and not front_password

    print("Вставьте ПУБЛИЧНЫЙ ключ с вашего компьютера. Никогда не вставляйте закрытый ключ.")
    admin_public_key = prompt_admin_public_key()

    entry_sudo = entry_user != "root" and not entry_by_key and prompt_bool(
        "Для sudo на ENTRY сервере используется тот же пароль", True
    )
    exit_sudo = exit_user != "root" and not exit_by_key and prompt_bool(
        "Для sudo на EXIT сервере используется тот же пароль", True
    )
    front_sudo = front_enabled and front_user != "root" and not front_by_key and prompt_bool(
        "Для sudo на FRONT сервере используется тот же пароль", True
    )

    ui_section(
        4,
        "МАРШРУТИЗАЦИЯ RU-ТРАФИКА",
        "Прямой маршрут работает без прокси; SOAX и SOCKS5 получают TUN и fail-open.",
    )
    ui_panel(
        "ВЫБОР МАРШРУТА",
        [
            "1 · напрямую через ENTRY сервер",
            "2 · через SOAX SOCKS5",
            "3 · через другой SOCKS5-прокси",
        ],
        "cyan",
    )
    proxy_choice = prompt("Выберите режим", "1")
    if proxy_choice not in {"1", "2", "3"}:
        fail("Выбран неподдерживаемый режим RU-трафика")
    proxy_enabled = proxy_choice != "1"
    proxy_host = ""
    proxy_port = 0
    proxy_username = ""
    proxy_password = ""
    expected_proxy_ip = ""
    proxy_scope = "all"
    if proxy_enabled:
        proxy_host = prompt(
            "Адрес SOCKS5-прокси", "proxy.soax.com" if proxy_choice == "2" else None
        ).strip()
        # Те же проверки, что у --enable-ru-proxy: пустой или ошибочный адрес
        # раньше принимался, и российский трафик молча шёл мимо прокси.
        if not _PROXY_HOST_RE.fullmatch(proxy_host):
            fail("Адрес SOCKS5-прокси должен быть доменным именем или IPv4-адресом")
        proxy_port = prompt_port("Порт SOCKS5-прокси", 1337 if proxy_choice == "2" else 1080)
        proxy_username = prompt_secret("Имя пользователя SOCKS5, если требуется (ввод скрыт): ")
        proxy_password = prompt_secret("Пароль SOCKS5, если требуется (ввод скрыт): ")
        if bool(proxy_username) != bool(proxy_password):
            fail("Имя пользователя и пароль SOCKS5 должны быть указаны вместе либо оба оставлены пустыми")
        expected_proxy_ip = prompt(
            "Ожидаемый внешний IPv4 прокси; пусто - определить автоматически", ""
        ).strip()
        if expected_proxy_ip:
            try:
                expected_proxy_ip = str(ipaddress.IPv4Address(expected_proxy_ip))
            except ValueError:
                fail("Ожидаемый внешний адрес прокси должен быть IPv4-адресом")
        proxy_scope = prompt_proxy_scope("all")

    reality_fallback_enabled = front_enabled
    reality_fallback_dest = "yandex.ru"
    # yandex.ru первым - RU-правдоподобный, собственная инфраструктура
    # Yandex (не CDN), стабильно проходит preflight-проверку сертификата на
    # живом каскаде. www.microsoft.com исключён - отдаётся через Akamai
    # (сторонний CDN), что на практике повышало долю сорванных
    # REALITY-хендшейков. www.debian.org сюда намеренно не включён -
    # резолвится в несколько IP (DNS round-robin) и не проходит
    # preflight-проверку стабильности сертификата.
    reality_candidates = [
        "yandex.ru", "vk.ru", "vk.com", "kinopoisk.ru",
        "market.yandex.ru", "maps.yandex.ru", "music.yandex.ru",
        "dzen.ru", "tinkoff.ru",
    ]
    front_origin_domain = ""
    front_certbot_email = ""
    front_access_modes: list[str] = []
    front_cdn_state = "not_configured"
    front_direct_domain = ""
    front_cdn_domain = ""
    front_site: dict[str, object] = {}
    if front_enabled:
        ui_panel(
            "FRONT И СЛУЖЕБНЫЙ REALITY BACKEND",
            [
                "VLESS доступен только через отдельный FRONT.",
                "Прямого пользовательского VLESS-inbound на ENTRY не будет.",
                "RU-прокси и backend FRONT работают разными службами.",
            ],
            "cyan",
        )
        front_origin_domain = prompt(
            "Origin-домен FRONT (A-запись указывает на FRONT)"
        )
        if not _DOMAIN_RE.match(front_origin_domain or ""):
            fail("Origin-домен FRONT должен быть корректным DNS-именем")
        front_certbot_email = prompt("E-mail для Let's Encrypt/Certbot")
        if not _EMAIL_RE.match(front_certbot_email or ""):
            fail("Некорректный e-mail для Certbot")
        ui_panel(
            "РЕЖИМ ДОСТУПА FRONT",
            [
                "1 · прямой TLS+XHTTP через FRONT без CDN",
                "2 · TLS+XHTTP только через готовый CDN",
                "3 · прямой доступ и готовый CDN одновременно",
            ],
            "cyan",
        )
        front_choice = prompt("Выберите режим FRONT", "1")
        front_mode_map = {
            "1": ["direct"],
            "2": ["cdn"],
            "3": ["direct", "cdn"],
        }
        if front_choice not in front_mode_map:
            fail("Выбран неподдерживаемый режим FRONT")
        front_access_modes = front_mode_map[front_choice]
        if "direct" in front_access_modes:
            front_direct_domain = front_origin_domain
            print(f"Домен прямого доступа FRONT: {front_origin_domain}")
        if "cdn" in front_access_modes:
            if not prompt_bool("CDN-ресурс уже создан и готов", False):
                fail(
                    "Для чистой установки выберите direct, если CDN ещё не готов. "
                    "CDN можно подключить отдельным обновлением inventory."
                )
            front_cdn_domain = prompt("Публичный домен готового CDN-ресурса")
            if not _DOMAIN_RE.match(front_cdn_domain or ""):
                fail("Публичный домен CDN должен быть корректным")
            front_cdn_state = "ready"

        # Сайт в корне домена: без него FRONT отвечает 404 на всё, кроме пути VLESS.
        if prompt_bool("Разместить в корне домена сайт вместо ответа 404", True):
            front_site = ask_front_site()

        print("Проверка кандидатов маскировочного dest-сайта (TLS 1.3, три пробы)...")
        results = {host: probe_reality_dest(host) for host in reality_candidates}
        ui_panel(
            "КАНДИДАТЫ DEST-САЙТА REALITY",
            [
                f"{index} · {host} [{'OK' if results[host] else 'FAIL'}]"
                for index, host in enumerate(reality_candidates, start=1)
            ] + ["0 · указать свой домен"],
            "cyan",
        )
        dest_choice = prompt("Номер кандидата или 0 для своего домена", "1")
        if dest_choice == "0":
            reality_fallback_dest = prompt("Домен маскировочного сайта")
        elif dest_choice.isdigit() and 1 <= int(dest_choice) <= len(reality_candidates):
            reality_fallback_dest = reality_candidates[int(dest_choice) - 1]
        else:
            fail("Выбран неподдерживаемый вариант dest-сайта REALITY")
        if not results.get(reality_fallback_dest, probe_reality_dest(reality_fallback_dest)):
            fail(
                f"dest-сайт {reality_fallback_dest} не прошёл проверку TLS 1.3 - "
                "выберите другой"
            )
        print(f"dest-сайт {reality_fallback_dest} проверен.")

    ui_section(
        5,
        "DNS И МОНИТОРИНГ",
        "По умолчанию: два DoT-сервера (162.254.86.13 и 185.95.218.43) и Yandex DoH для RU-доменов через прокси.",
    )
    telegram_enabled = prompt_bool("Включить мониторинг через Telegram", False)
    telegram_token = ""
    telegram_chat = ""
    if telegram_enabled:
        telegram_token, telegram_chat = prompt_telegram_credentials()

    dot_upstreams = [
        {"address": "162.254.86.13", "tls_name": "vno01.dnscry.pt"},
        {"address": "185.95.218.43", "tls_name": "dns.digitale-gesellschaft.ch"},
    ]
    if not prompt_bool("Использовать два DNS-over-TLS по умолчанию (Литва и Швейцария)", True):
        dot_pairs = [item.strip() for item in prompt("Серверы DoT в виде IP:TLS-имя через запятую").split(",") if item.strip()]
        if not dot_pairs:
            fail("Укажите хотя бы один DoT-сервер в виде IP:TLS-имя")
        dot_upstreams = []
        for pair in dot_pairs:
            address, separator, tls_name = pair.partition(":")
            if not separator or not tls_name:
                fail(f"DoT-сервер должен быть в виде IP:TLS-имя: {pair}")
            try:
                ipaddress.IPv4Address(address)
            except ValueError:
                fail(f"Адрес DoT должен быть IPv4: {address}")
            if not re.fullmatch(r"[A-Za-z0-9.-]+", tls_name):
                fail(f"Некорректное TLS-имя DoT: {tls_name}")
            dot_upstreams.append({"address": address, "tls_name": tls_name})

    doh_server = "77.88.8.8"
    doh_tls_name = "common.dot.dns.yandex.net"
    doh_path = "/dns-query"
    if not prompt_bool("Использовать Yandex DNS-over-HTTPS для RU-доменов", True):
        doh_server = prompt("IPv4-адрес DoH-сервера")
        doh_tls_name = prompt("TLS-имя DoH-сервера")
        doh_path = prompt("HTTP-путь DoH", "/dns-query")
        try:
            ipaddress.IPv4Address(doh_server)
        except ValueError:
            fail("Собственный DoH-сервер должен иметь IPv4-адрес")
        if not doh_tls_name or not doh_path.startswith("/"):
            fail("Для собственного DoH нужны TLS-имя и абсолютный HTTP-путь")

    exit_endpoint = prompt("Публичный адрес AWG EXIT сервера", exit_host)
    require_public_endpoint(exit_endpoint, "AWG endpoint EXIT сервера")
    exit_public_ipv4 = resolve_single_public_ipv4(exit_endpoint, "AWG endpoint EXIT сервера")
    entry_public_default = (
        detect_local_public_ipv4(exit_host) if local_entry else entry_host
    )
    if local_entry and entry_public_default:
        print(
            "Автоматически определён внешний IPv4 интерфейса ENTRY: "
            f"{entry_public_default}"
        )
    entry_public_endpoint = prompt(
        "Публичный адрес AWG ENTRY сервера", entry_public_default
    )
    require_public_endpoint(entry_public_endpoint, "AWG endpoint ENTRY сервера")
    entry_public_ipv4 = resolve_single_public_ipv4(
        entry_public_endpoint, "AWG endpoint ENTRY сервера"
    )
    front_public_ipv4 = (
        resolve_single_public_ipv4(front_host, "Адрес FRONT сервера")
        if front_enabled
        else ""
    )
    ui_section(
        6,
        "УСТОЙЧИВОСТЬ К БЛОКИРОВКАМ",
        "Резервный EXIT, запасной транспорт и маскировка ставятся этим же запуском.",
    )
    resilience = ask_install_resilience(
        exit_host,
        {exit_current_port, exit_new_port},
        {entry_public_ipv4, exit_public_ipv4, front_public_ipv4} - {""},
        local_entry,
        exit_new_port,
    )
    ui_section(
        7,
        "ПЕРВЫЙ VPN-КЛИЕНТ",
        "Конфигурация будет создана автоматически и сохранена с правами 0600.",
    )
    client_name = prompt("Имя первого VPN-пользователя", "vpn-user")
    # Тот же образец, что у команды vpn-user: isalnum() пропускал кириллицу, а
    # запись клиента с таким именем получалась пустой и ломала каждый deploy.
    if not _CLIENT_NAME_RE.fullmatch(client_name):
        fail(
            "Имя VPN-пользователя может содержать только латинские буквы, цифры, "
            "дефис и подчёркивание"
        )
    ui_panel(
        "ПРОФИЛЬ МАСКИРОВКИ",
        [
            "1 · максимальная производительность",
            "2 · сбалансированный",
            "3 · максимальная маскировка",
            "4 · mobile/AWG3+: полный профиль AWG 3.1 и отдельный UDP/8443",
            "5 · KeeneticOS 4.3.x: базовый ASC и отдельный интерфейс",
        ],
        "magenta",
    )
    profile_choice = prompt("Выберите профиль", "2")
    profile_names = {
        "1": "performance", "2": "balanced", "3": "masking",
        "4": "mobile", "5": "old",
    }
    if profile_choice not in profile_names:
        fail("Выбран неподдерживаемый профиль маскировки")
    client_profile_name = profile_names[profile_choice]
    client_subnet_text = prompt("Подсеть AWG-клиентов", "10.66.0.0/24")
    legacy_client_subnet_text = prompt(
        "Подсеть старых AWG-клиентов KeeneticOS 4.3.x", "10.67.0.0/24"
    )
    mobile_client_subnet_text = prompt(
        "Подсеть клиентов mobile/AWG3+", "10.68.0.0/24"
    )
    transit_subnet_text = prompt("Подсеть AWG между ENTRY сервером и EXIT сервером", "10.77.0.0/24")
    try:
        client_subnet = ipaddress.ip_network(client_subnet_text, strict=True)
        legacy_client_subnet = ipaddress.ip_network(legacy_client_subnet_text, strict=True)
        mobile_client_subnet = ipaddress.ip_network(mobile_client_subnet_text, strict=True)
        transit_subnet = ipaddress.ip_network(transit_subnet_text, strict=True)
        networks = (
            client_subnet, legacy_client_subnet, mobile_client_subnet,
            transit_subnet,
        )
        if any(
            networks[left].overlaps(networks[right])
            for left in range(len(networks))
            for right in range(left + 1, len(networks))
        ):
            fail("Подсети основных, старых, мобильных клиентов и ENTRY–EXIT не должны пересекаться")
        client_hosts = client_subnet.hosts()
        entry_client_ip = next(client_hosts)
        modern_initial_client_ip = next(client_hosts)
        legacy_hosts = legacy_client_subnet.hosts()
        entry_legacy_client_ip = next(legacy_hosts)
        legacy_initial_client_ip = next(legacy_hosts)
        mobile_hosts = mobile_client_subnet.hosts()
        entry_mobile_client_ip = next(mobile_hosts)
        mobile_initial_client_ip = next(mobile_hosts)
        transit_hosts = transit_subnet.hosts()
        exit_transit_ip = next(transit_hosts)
        entry_transit_ip = next(transit_hosts)
    except (ValueError, StopIteration):
        fail("Подсети AWG должны быть корректными IPv4-сетями минимум с двумя доступными адресами")

    config_root = Path.home() / ".config" / "awg-iac"
    vault_password = config_root / "production-vault.pass"
    client_config = state_root / "clients" / f"{client_name}.conf"

    if client_config.exists():
        fail("Отказ от перезаписи существующих защищённых данных VPN-клиента")
    staging = repo / "work" / f"production-{secrets.token_hex(8)}"
    config_staging = state_root / f".{client_name}-{secrets.token_hex(8)}.conf.tmp"

    def cleanup_staging() -> None:
        if staging.exists():
            shutil.rmtree(staging)
        if not production.exists():
            config_staging.unlink(missing_ok=True)

    atexit.register(cleanup_staging)

    # Управляющая пара ключей уже создана: перед вопросами о входе на серверы.
    if not vault_password.exists():
        secure_write(vault_password, (secrets.token_urlsafe(48) + "\n").encode())
    if stat.S_IMODE(vault_password.stat().st_mode) & 0o077:
        fail("Права файла пароля Vault недостаточно строгие")

    print("Установка автоматически созданного публичного SSH-ключа...")
    # После входа по ключу пользователь - тот, под которым сервер принял вход, а
    # пароль - пароль sudo, выясненный на сервере: пусто, если sudo он не нужен.
    if local_entry:
        print("ENTRY сервер: локальная установка ключа без парольного SSH-подключения...")
        install_local_key(entry_user, ssh_public)
    else:
        entry_user, entry_password = new_server_login(
            entry_host,
            entry_user,
            entry_current_port,
            entry_password,
            ssh_public,
            ssh_private,
            "ENTRY сервер",
            entry_key,
        )
        if entry_by_key:
            entry_sudo = entry_user != "root" and bool(entry_password)
    exit_user, exit_password = new_server_login(
        exit_host,
        exit_user,
        exit_current_port,
        exit_password,
        ssh_public,
        ssh_private,
        "EXIT сервер",
        exit_key,
    )
    if exit_by_key:
        exit_sudo = exit_user != "root" and bool(exit_password)
    if front_enabled:
        front_user, front_password = new_server_login(
            front_host,
            front_user,
            front_current_port,
            front_password,
            ssh_public,
            ssh_private,
            "FRONT сервер",
            front_key,
        )
        if front_by_key:
            front_sudo = front_user != "root" and bool(front_password)
    if resilience.standby is not None:
        resilience = resilience._replace(
            standby=prepare_standby_exit_server(resilience.standby, ssh_public, ssh_private)
        )
    if resilience.third is not None:
        resilience = resilience._replace(
            third=prepare_standby_exit_server(resilience.third, ssh_public, ssh_private, "третий EXIT")
        )

    # Не полагаться на адрес локального интерфейса: при SNAT, floating IP или
    # сложной сети хостинга удалённый sshd может видеть другой source IPv4.
    exit_observed_source_ipv4 = remote_observed_ssh_source_ipv4(
        exit_host,
        exit_user,
        exit_current_port,
        ssh_private,
    )
    if not exit_observed_source_ipv4:
        fail(
            "EXIT сервер не подтвердил исходный IPv4 управляющего SSH-сеанса. "
            "Ограничение служебного ключа не применяется, чтобы не потерять доступ."
        )
    exit_automation_source_ipv4 = exit_observed_source_ipv4
    front_automation_source_ipv4 = ""
    if front_enabled:
        front_automation_source_ipv4 = remote_observed_ssh_source_ipv4(
            front_host,
            front_user,
            front_current_port,
            ssh_private,
        )
        if not front_automation_source_ipv4:
            fail(
                "FRONT сервер не подтвердил исходный IPv4 управляющего SSH-сеанса. "
                "Конфигурация не изменялась."
            )
    if local_entry:
        entry_automation_source_ipv4 = entry_public_ipv4
    else:
        entry_observed_source_ipv4 = remote_observed_ssh_source_ipv4(
            entry_host,
            entry_user,
            entry_current_port,
            ssh_private,
        )
        if not entry_observed_source_ipv4:
            fail(
                "ENTRY сервер не подтвердил исходный IPv4 управляющего SSH-сеанса. "
                "Ограничение служебного ключа не применяется, чтобы не потерять доступ."
            )
        entry_automation_source_ipv4 = entry_observed_source_ipv4
    observed_sources = {entry_automation_source_ipv4, exit_automation_source_ipv4}
    if front_automation_source_ipv4:
        observed_sources.add(front_automation_source_ipv4)
    if resilience.standby is not None:
        observed_sources.add(resilience.standby.automation_source_ipv4)
    if resilience.third is not None:
        observed_sources.add(resilience.third.automation_source_ipv4)
    print(
        "Фактический IPv4 управляющего SSH подтверждён серверами: "
        + ", ".join(sorted(observed_sources))
    )

    staging.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(repo / "inventory" / "example", staging)
    all_vars_path = staging / "group_vars" / "all" / "main.yml"
    entry_vars_path = staging / "group_vars" / "entry.yml"
    exit_vars_path = staging / "group_vars" / "exit.yml"
    front_vars_path = staging / "group_vars" / "front.yml"
    all_vars = load_yaml(all_vars_path)
    entry_vars = load_yaml(entry_vars_path)
    exit_vars = load_yaml(exit_vars_path)
    front_vars: dict[str, object] = {}
    client_mode = (
        "legacy" if client_profile_name == "old"
        else "mobile" if client_profile_name == "mobile"
        else "modern"
    )
    client_server_obfuscation = awg_server_obfuscation()
    legacy_server_obfuscation = awg_legacy_server_obfuscation()
    mobile_server_obfuscation = awg_mobile_awg3_obfuscation()
    initial_server_obfuscation = (
        legacy_server_obfuscation if client_mode == "legacy"
        else mobile_server_obfuscation if client_mode == "mobile"
        else client_server_obfuscation
    )
    initial_client_ip = (
        legacy_initial_client_ip if client_mode == "legacy"
        else mobile_initial_client_ip if client_mode == "mobile"
        else modern_initial_client_ip
    )
    transit_obfuscation = awg3_transit_obfuscation()
    initial_client_obfuscation = awg_client_obfuscation(
        client_profile_name, initial_server_obfuscation
    )
    mobile_features = install_mobile_features(resilience.size_masking)

    account_passwords = {
        "ENTRY · kalimera": generate_account_password(),
        "ENTRY · root": generate_account_password(),
        "EXIT · kalimera": generate_account_password(),
        "EXIT · root": generate_account_password(),
    }
    if front_enabled:
        account_passwords.update(
            {
                "FRONT · kalimera": generate_account_password(),
                "FRONT · root": generate_account_password(),
            }
        )
    account_password_hashes = {
        label: hash_account_password(password)
        for label, password in account_passwords.items()
    }

    for key in ("ansible_user", "ansible_port", "ssh_listen_port"):
        all_vars.pop(key, None)
    all_vars.update(
        {
            "awg_adoption_mode": "apply",
            "awg_package_version_mode": "candidate",
            "security_manage_ssh": True,
            "security_manage_admin_account": True,
            "security_admin_user": "kalimera",
            "security_finalize_admin_access": False,
            "security_controller_repo_path": str(repo),
            "security_admin_authorized_keys": [admin_public_key],
            "security_require_admin_authorized_key": True,
            "security_account_passwords_delivered": False,
            "awg_interserver_entry_address": f"{entry_transit_ip}/32",
            "awg_telegram_monitor_enabled": telegram_enabled,
            "runtime_secrets_enabled": True,
            "runtime_secrets_threshold": 2,
            "runtime_secrets_total_shares": 5,
            "runtime_secrets_cluster_id": secrets.token_hex(16),
            "runtime_secrets_unlock_timeout_seconds": 180,
        }
    )
    if resilience.size_masking:
        all_vars.update(SIZE_MASKING_TRANSIT_VALUES)
    entry_vars.update(
        {
            "entry_wan_interface": "auto",
            "entry_client_address": f"{entry_client_ip}/{client_subnet.prefixlen}",
            "entry_client_listen_address": str(entry_client_ip),
            "entry_client_subnet": str(client_subnet),
            "entry_exit_tunnel_address": f"{entry_transit_ip}/32",
            "entry_exit_endpoint": f"{exit_endpoint}:{transit_awg_port}",
            "entry_exit_interface": "awg3",
            "entry_public_endpoint": entry_public_endpoint,
            "entry_awg0_listen_port": client_awg_port,
            "security_interserver_peer_ipv4": exit_public_ipv4,
            "security_interserver_listen_port": entry_transit_listen_port,
            "entry_awg0_mtu": 1380,
            "entry_awg_client_mtu": 1380,
            "entry_awg0_obfuscation": client_server_obfuscation,
            "entry_manage_awg_configs": True,
            "entry_awg1_obfuscation": transit_obfuscation,
            "entry_awg_client_default_profile": client_profile_name,
            "entry_awg_client_mode": "modern",
            "entry_legacy_client_available": True,
            "entry_legacy_client_enabled": client_mode == "legacy",
            "entry_legacy_client_interface": "awg-old",
            "entry_legacy_client_address": f"{entry_legacy_client_ip}/{legacy_client_subnet.prefixlen}",
            "entry_legacy_client_listen_address": str(entry_legacy_client_ip),
            "entry_legacy_client_subnet": str(legacy_client_subnet),
            "entry_legacy_client_listen_port": legacy_awg_port,
            "entry_legacy_awg_obfuscation": legacy_server_obfuscation,
            "entry_mobile_client_available": True,
            "entry_mobile_client_enabled": client_mode == "mobile",
            "entry_mobile_client_interface": "awg-mobile",
            "entry_mobile_client_address": f"{entry_mobile_client_ip}/{mobile_client_subnet.prefixlen}",
            "entry_mobile_client_listen_address": str(entry_mobile_client_ip),
            "entry_mobile_client_subnet": str(mobile_client_subnet),
            "entry_mobile_client_listen_port": mobile_awg_port,
            "entry_mobile_legacy_public_port": 53,
            "entry_mobile_legacy_internal_port": 39746,
            "entry_mobile_client_mtu": 1380,
            "entry_mobile_awg_obfuscation": mobile_server_obfuscation,
            "entry_mobile_service_name": MOBILE_SERVICE_NAME,
            "entry_mobile_profile_generation": "awg3.1",
            "awg3_mobile_content_padding_addition": mobile_features["content_padding_addition"],
            "awg3_mobile_rekey_after_time": mobile_features["rekey_after_time"],
            "awg3_mobile_rekey_timeout": mobile_features["rekey_timeout"],
            "awg3_mobile_reject_after_time": mobile_features["reject_after_time"],
            "awg3_mobile_keepalive_timeout": mobile_features["keepalive_timeout"],
            "awg3_mobile_max_handshake_attempts": mobile_features["max_handshake_attempts"],
            "awg3_mobile_persistent_keepalive": mobile_features["persistent_keepalive"],
            "awg3_mobile_random_trailers": mobile_features["random_trailers"],
            "awg3_mobile_disable_cookies": mobile_features["disable_cookies"],
            # Межсерверный канал поднимает kernel-модуль AmneziaWG, а не
            # отдельный userspace-движок: на одном и том же канале userspace
            # терял 6.4-7.8% пакетов против 0.85% у kernel-модуля, и именно это
            # выражалось в медленном зарубежном трафике. Полный набор полей 3.1
            # kernel принимает (проверено реальными awg setconf/showconf).
            # Запасной userspace-путь остаётся доступен через
            # scripts/toggle-transit-engine.py для хостов, где DKMS не собирается.
            "awg3_transit_enabled": False,
            "awg3_transit_interface": "awg3",
            "awg3_transit_listen_port": entry_transit_listen_port,
            "awg3_transit_address": f"{entry_transit_ip}/32",
            "awg3_peer_endpoint_host": exit_endpoint,
            "awg3_peer_endpoint_port": transit_awg_port,
            "awg3_peer_tunnel_address": str(exit_transit_ip),
            "awg3_transit_private_key": "{{ vault_awg_entry_exit_private_key }}",
            "awg3_transit_peer_public_key": "{{ vault_awg_entry_exit_peer_public_key }}",
            "awg3_transit_allowed_ips": ["0.0.0.0/0"],
            "awg3_transit_obfuscation": transit_obfuscation,
            "entry_ru_proxy_enabled": proxy_enabled,
            "entry_proxy_server": proxy_host or "127.0.0.1",
            "entry_proxy_port": proxy_port or 1080,
            "entry_ru_proxy_expected_ip": expected_proxy_ip,
            "entry_ru_proxy_scope": proxy_scope,
            "reality_fallback_enabled": reality_fallback_enabled,
            "reality_fallback_dest": reality_fallback_dest,
            "front_enabled": front_enabled,
            "front_relay_enabled": front_enabled,
            "front_backend_enabled": front_enabled,
            "reality_fallback_direct_client_enabled": False,
            "front_public_ipv4": front_public_ipv4,
            "entry_dot_upstreams": dot_upstreams,
            "entry_dns_doh_server": doh_server,
            "entry_dns_doh_tls_name": doh_tls_name,
            "entry_dns_doh_path": doh_path,
            "runtime_secrets_share_index": 1,
            "runtime_secrets_peer_inventory_hosts": (
                "{{ ((groups['exit'] | default([])) + "
                "(groups['front'] | default([]))) | list }}"
            ),
            "runtime_secrets_advertise_ipv4": entry_public_ipv4,
        }
    )
    if local_entry:
        entry_vars["runtime_secrets_controller_vault_password_path"] = str(
            vault_password
        )
        entry_vars["runtime_secrets_controller_ssh_private_key_path"] = str(
            ssh_private
        )
        entry_vars["runtime_secrets_controller_client_state_path"] = str(
            state_root / "clients"
        )
    exit_vars.update(
        {
            "exit_wan_interface": "auto",
            "exit_awg_interface": "awg3",
            "exit_awg_listen_port": transit_awg_port,
            "security_interserver_peer_ipv4": entry_public_ipv4,
            "security_interserver_listen_port": transit_awg_port,
            "exit_awg_address": f"{exit_transit_ip}/{transit_subnet.prefixlen}",
            "exit_awg_subnet": str(transit_subnet),
            "exit_awg_obfuscation": transit_obfuscation,
            # Стороны транзита обязаны быть на одном движке - см. комментарий у
            # ENTRY выше и таблицу движков в scripts/toggle-transit-engine.py.
            # При kernel-модуле конфиг межсерверного интерфейса пишет роль exit,
            # поэтому exit_manage_awg_config включён; при userspace его писала бы
            # роль awg3_transit, и флаг был бы выключен.
            "exit_manage_awg_config": True,
            "exit_peer_migration_policy": "explicit",
            "awg3_transit_enabled": False,
            "awg3_transit_interface": "awg3",
            "awg3_transit_listen_port": transit_awg_port,
            "awg3_transit_address": f"{exit_transit_ip}/{transit_subnet.prefixlen}",
            "awg3_peer_endpoint_host": entry_public_endpoint,
            "awg3_peer_endpoint_port": entry_transit_listen_port,
            "awg3_peer_tunnel_address": str(entry_transit_ip),
            "awg3_transit_private_key": "{{ vault_awg_exit_private_key }}",
            "awg3_transit_peer_public_key": "{{ vault_awg_entry_exit_entry_public_key }}",
            "awg3_transit_allowed_ips": [f"{entry_transit_ip}/32"],
            "awg3_transit_obfuscation": transit_obfuscation,
            "runtime_secrets_share_index": 2,
            "runtime_secrets_peer_inventory_hosts": (
                "{{ (groups['entry'] | default([])) + "
                "(groups['exit'] | default([]) | reject('equalto', inventory_hostname) | list) + "
                "(groups['front'] | default([])) }}"
            ),
            "runtime_secrets_advertise_ipv4": exit_public_ipv4,
        }
    )
    yaml_write(all_vars_path, all_vars)
    yaml_write(entry_vars_path, entry_vars)
    yaml_write(exit_vars_path, exit_vars)
    if front_enabled:
        front_vars.update(
            {
                "awg_node_role": "front",
                "front_enabled": True,
                "front_relay_enabled": True,
                "front_active_id": "front-1",
                "front_replacement_state": "active",
                "front_access_modes": front_access_modes,
                "front_cdn_state": front_cdn_state,
                "front_origin_domain": front_origin_domain,
                "front_direct_domain": front_direct_domain,
                "front_cdn_domain": front_cdn_domain,
                "front_client_domain": (
                    front_cdn_domain
                    if front_access_modes == ["cdn"]
                    else front_direct_domain
                ),
                "front_certbot_email": front_certbot_email,
                "front_xhttp_path": "/" + secrets.token_urlsafe(9),
                **new_front_disguise(),
                **front_site,
                "front_subscription_enabled": False,
                "front_vless_encryption_enabled": True,
                "front_xhttp_disguise_enabled": True,
                "awg3_transit_enabled": False,
                "runtime_secrets_share_index": 3,
                "runtime_secrets_peer_inventory_hosts": (
                    "{{ (groups['entry'] | default([])) + "
                    "(groups['exit'] | default([])) }}"
                ),
                "runtime_secrets_advertise_ipv4": front_public_ipv4,
            }
        )
        yaml_write(front_vars_path, front_vars)

    host_vars = {
        "entry-managed": {
            "ansible_host": entry_host,
            "ansible_user": entry_user,
            "ansible_port": entry_current_port,
            "ansible_become": True,
            "ansible_ssh_private_key_file": str(ssh_private),
            "ssh_listen_port": entry_new_port,
            "security_allow_ssh_port_change": entry_current_port != entry_new_port,
            "security_automation_source_ipv4": entry_automation_source_ipv4,
            "security_admin_password_hash": "{{ vault_entry_kalimera_password_hash }}",
            "security_root_password_hash": "{{ vault_entry_root_password_hash }}",
            "runtime_secrets_share_index": 1,
        },
        "exit-managed": {
            "ansible_host": exit_host,
            "ansible_user": exit_user,
            "ansible_port": exit_current_port,
            "ansible_become": True,
            "ansible_ssh_private_key_file": str(ssh_private),
            "ssh_listen_port": exit_new_port,
            "security_allow_ssh_port_change": exit_current_port != exit_new_port,
            "security_automation_source_ipv4": exit_automation_source_ipv4,
            "security_admin_password_hash": "{{ vault_exit_kalimera_password_hash }}",
            "security_root_password_hash": "{{ vault_exit_root_password_hash }}",
            "runtime_secrets_share_index": 2,
        },
    }
    if front_enabled:
        host_vars["front-managed"] = {
            "ansible_host": front_host,
            "ansible_user": front_user,
            "ansible_port": front_current_port,
            "ansible_become": True,
            "ansible_ssh_private_key_file": str(ssh_private),
            "ssh_listen_port": front_new_port,
            "security_allow_ssh_port_change": front_current_port != front_new_port,
            "security_automation_source_ipv4": front_automation_source_ipv4,
            "security_admin_password_hash": "{{ vault_front_kalimera_password_hash }}",
            "security_root_password_hash": "{{ vault_front_root_password_hash }}",
            "runtime_secrets_share_index": 3,
        }
    if local_entry:
        host_vars["entry-managed"]["ansible_connection"] = "local"
        host_vars["entry-managed"]["ansible_python_interpreter"] = "/usr/bin/python3"
    if entry_sudo:
        host_vars["entry-managed"]["ansible_become_password"] = "{{ vault_entry_become_password }}"
    if exit_sudo:
        host_vars["exit-managed"]["ansible_become_password"] = "{{ vault_exit_become_password }}"
    if front_sudo:
        host_vars["front-managed"]["ansible_become_password"] = "{{ vault_front_become_password }}"

    hosts_document = {
        "all": {
            "children": {
                "entry": {"hosts": {"entry-managed": host_vars["entry-managed"]}},
                "exit": {"hosts": {"exit-managed": host_vars["exit-managed"]}},
            }
        }
    }
    if front_enabled:
        hosts_document["all"]["children"]["front"] = {
            "hosts": {"front-managed": host_vars["front-managed"]}
        }
    hosts_path = staging / "hosts.yml"
    yaml_write(hosts_path, hosts_document)

    entry_private = awg_private_key()
    legacy_entry_private = awg_private_key()
    mobile_entry_private = awg_private_key()
    mobile_header_protection_key = awg_private_key()
    transit_private = awg_private_key()
    exit_private = awg_private_key()
    transit_psk = awg_psk()
    client_private = awg_private_key()
    client_psk = awg_psk()
    runtime_secret_key = secrets.token_hex(32)
    runtime_secret_shares = split_runtime_secret(
        runtime_secret_key, threshold=2, total=5
    )
    entry_exchange_private, entry_exchange_public = ssh_exchange_keypair()
    exit_exchange_private, exit_exchange_public = ssh_exchange_keypair()
    if front_enabled:
        front_exchange_private, front_exchange_public = ssh_exchange_keypair()
    vault_document: dict[str, object] = {
        "vault_entry_kalimera_password": account_passwords["ENTRY · kalimera"],
        "vault_entry_kalimera_password_hash": account_password_hashes["ENTRY · kalimera"],
        "vault_entry_root_password_hash": account_password_hashes["ENTRY · root"],
        "vault_exit_kalimera_password": account_passwords["EXIT · kalimera"],
        "vault_exit_kalimera_password_hash": account_password_hashes["EXIT · kalimera"],
        "vault_exit_root_password_hash": account_password_hashes["EXIT · root"],
        "vault_awg_entry_private_key": entry_private,
        "vault_awg_entry_legacy_private_key": legacy_entry_private,
        "vault_awg_entry_mobile_private_key": mobile_entry_private,
        "vault_awg_entry_mobile_header_protection_key": mobile_header_protection_key,
        "vault_awg_entry_exit_private_key": transit_private,
        "vault_awg_entry_exit_peer_public_key": awg_public_key(exit_private),
        "vault_awg_exit_private_key": exit_private,
        "vault_awg_entry_exit_psk": transit_psk,
        "vault_awg3_header_protection_key": awg_private_key(),
        "vault_awg_entry_exit_entry_public_key": awg_public_key(transit_private),
        "vault_proxy_username": proxy_username,
        "vault_proxy_password": proxy_password,
        # Первый клиент не входит в списки пиров inventory: deploy один раз создаёт
        # его на ENTRY как клиента vpn-user, после чего запись из Vault убирается.
        # Его можно выдать заново и удалить, как любого другого.
        "vault_entry_client_peers": [],
        "vault_entry_legacy_client_peers": [],
        "vault_entry_mobile_client_peers": [],
        INITIAL_CLIENTS_VAULT_KEY: [
            initial_client_record(
                {
                    "name": client_name,
                    "public_key": awg_public_key(client_private),
                    "allowed_ips": [f"{initial_client_ip}/32"],
                    "preshared_key": client_psk,
                },
                {"modern": "main"}.get(client_mode, client_mode),
                client_profile_name,
                client_config,
            )
        ],
        "vault_exit_peers": [
            {
                "name": "entry",
                "public_key": awg_public_key(transit_private),
                "allowed_ips": [f"{entry_transit_ip}/32"],
                "preshared_key": transit_psk,
            }
        ],
        "vault_runtime_secret_key_sha256": hashlib.sha256(
            bytes.fromhex(runtime_secret_key)
        ).hexdigest(),
        "vault_runtime_secret_shares": runtime_secret_shares,
        "vault_runtime_exchange_private_keys": {
            "entry-managed": entry_exchange_private,
            "exit-managed": exit_exchange_private,
        },
        "vault_runtime_exchange_public_keys": {
            "entry-managed": entry_exchange_public,
            "exit-managed": exit_exchange_public,
        },
    }
    if front_enabled:
        vault_document.update(
            {
                "vault_front_kalimera_password": account_passwords["FRONT · kalimera"],
                "vault_front_kalimera_password_hash": account_password_hashes["FRONT · kalimera"],
                "vault_front_root_password_hash": account_password_hashes["FRONT · root"],
            }
        )
        vault_document["vault_runtime_exchange_private_keys"][
            "front-managed"
        ] = front_exchange_private
        vault_document["vault_runtime_exchange_public_keys"][
            "front-managed"
        ] = front_exchange_public
    if entry_sudo:
        vault_document["vault_entry_become_password"] = entry_password
    if exit_sudo:
        vault_document["vault_exit_become_password"] = exit_password
    if front_sudo:
        vault_document["vault_front_become_password"] = front_password
    if telegram_enabled:
        vault_document["vault_telegram_bot_token"] = telegram_token
        vault_document["vault_telegram_chat_id"] = telegram_chat

    vault_secret = vault_password.read_bytes().rstrip(b"\r\n")
    plaintext = yaml.safe_dump(vault_document, sort_keys=False).encode()
    encrypted = VaultLib([("default", VaultSecret(vault_secret))]).encrypt(plaintext)
    secure_write(staging / "group_vars" / "all" / "vault.yml", encrypted)
    del account_password_hashes
    obfuscation = initial_client_obfuscation
    client_server_private = (
        legacy_entry_private if client_mode == "legacy" else entry_private
    )
    if client_mode == "mobile":
        client_server_private = mobile_entry_private
    client_dns_address = (
        entry_legacy_client_ip if client_mode == "legacy" else entry_client_ip
    )
    if client_mode == "mobile":
        client_dns_address = entry_mobile_client_ip
    client_address_prefix = (
        legacy_client_subnet.prefixlen
        if client_mode == "legacy"
        else mobile_client_subnet.prefixlen
        if client_mode == "mobile"
        else client_subnet.prefixlen
    )
    client_endpoint_port = (
        legacy_awg_port if client_mode == "legacy"
        else mobile_awg_port if client_mode == "mobile"
        else client_awg_port
    )
    modern_padding = ""
    modern_signatures = ""
    if client_mode in {"modern", "mobile"}:
        modern_padding = f"S3 = {obfuscation['s3']}\nS4 = {obfuscation['s4']}\n"
    if client_mode == "modern":
        modern_signatures = (
            f"I1 = {obfuscation['i1']}\nI2 = {obfuscation['i2']}\n"
            f"I3 = {obfuscation['i3']}\nI4 = {obfuscation['i4']}\n"
            f"I5 = {obfuscation['i5']}\n"
        )
    elif client_mode == "mobile":
        modern_signatures = (
            f"I1 = {obfuscation['i1']}\nI2 = {obfuscation['i2']}\n"
            f"I3 = {obfuscation['i3']}\nI4 = {obfuscation['i4']}\n"
            f"I5 = {obfuscation['i5']}\n"
        )
    mobile_awg3_fields = ""
    persistent_keepalive = "25"
    if client_mode == "mobile":
        mobile_awg3_fields = (
            f"HeaderProtectionKey = {mobile_header_protection_key}\n"
            f"ContentPaddingAddition = {mobile_features['content_padding_addition']}\n"
            f"RekeyAfterTime = {mobile_features['rekey_after_time']}\n"
            f"RekeyTimeout = {mobile_features['rekey_timeout']}\n"
            f"RejectAfterTime = {mobile_features['reject_after_time']}\n"
            f"KeepaliveTimeout = {mobile_features['keepalive_timeout']}\n"
            f"MaxHandshakeAttempts = {mobile_features['max_handshake_attempts']}\n"
            "RandomTrailers = "
            f"{'on' if mobile_features['random_trailers'] else 'off'}\n"
            "DisableCookies = "
            f"{'on' if mobile_features['disable_cookies'] else 'off'}\n"
        )
        persistent_keepalive = str(
            mobile_features["persistent_keepalive"]
        )
    client_config_text = (
        "[Interface]\n"
        f"PrivateKey = {client_private}\n"
        f"Address = {initial_client_ip}/{client_address_prefix}\n"
        f"DNS = {client_dns_address}\n"
        f"MTU = {1280 if client_mode == 'legacy' else 1380}\n"
        f"Jc = {obfuscation['jc']}\nJmin = {obfuscation['jmin']}\nJmax = {obfuscation['jmax']}\n"
        f"S1 = {obfuscation['s1']}\nS2 = {obfuscation['s2']}\n"
        f"{modern_padding}"
        f"H1 = {obfuscation['h1']}\nH2 = {obfuscation['h2']}\nH3 = {obfuscation['h3']}\nH4 = {obfuscation['h4']}\n"
        f"{modern_signatures}"
        f"{mobile_awg3_fields}\n"
        "[Peer]\n"
        f"PublicKey = {awg_public_key(client_server_private)}\n"
        f"PresharedKey = {client_psk}\n"
        f"Endpoint = {entry_public_endpoint}:{client_endpoint_port}\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n"
        f"PersistentKeepalive = {persistent_keepalive}\n"
    )
    secure_write(config_staging, client_config_text.encode())

    # Резервный EXIT, запасной транспорт и остальное выбранное в мастере
    # дописывается, пока inventory ещё не стал production: ошибка здесь не
    # оставляет после себя половину установки.
    # Сообщения этих функций рассчитаны на работающий каскад («inventory обновлён»):
    # здесь их заменяет одна строка ниже. Вопросов они не задают: ответы уже есть.
    with contextlib.redirect_stdout(io.StringIO()):
        apply_install_resilience(staging, vault_password, repo, resilience, account_passwords)
    extras = install_resilience_summary(resilience)
    print(
        f"Вместе с каскадом ставится: {extras}."
        if extras
        else "Ставится базовый каскад без дополнительных функций."
    )

    production.parent.mkdir(parents=True, exist_ok=True)
    os.replace(staging, production)
    client_config.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.replace(config_staging, client_config)
    hosts_path = production / "hosts.yml"
    atexit.unregister(cleanup_staging)
    cleanup_callback = lambda: cleanup_deployment(repo, hosts_path, vault_password)
    atexit.register(cleanup_callback)

    show_front_deploy_state(production)

    start_deploy_progress(CLEAN_INSTALL_STAGES, state_root, hosts_path)
    begin_protected_phase(production)
    ui_step(
        "ПРЕДВАРИТЕЛЬНЫЙ АУДИТ",
        "Проверяем Ubuntu, сеть и доступ без изменения конфигурации серверов.",
    )
    run_playbook(
        [
            require_command("ansible-playbook"),
            "-i",
            str(hosts_path),
            str(repo / "playbooks" / "audit.yml"),
            "--vault-password-file",
            str(vault_password),
        ],
        "audit.yml",
    )
    ui_step(
        "ЭТАП 1 · БЕЗОПАСНЫЙ ПЕРЕХОД SSH",
        "Старый и новый SSH-порты временно работают одновременно; Fail2Ban остановлен.",
    )
    ansible(
        repo,
        hosts_path,
        vault_password,
        "playbooks/site.yml",
        {
            "awg_enable_fail2ban": False,
            "awg_health_run_during_deploy": False,
            "awg_telegram_monitor_start_immediately": False,
            "awg_prepare_apt": True,
            "awg_restore_apt": False,
            "awg_mtu_controller_result_path": str(mtu_result),
            "awg_package_controller_lock_path": str(awg_package_lock),
        },
    )
    pin_resolved_awg_packages(
        production / "group_vars" / "all" / "main.yml", awg_package_lock
    )

    # Хосты читаются из inventory на диске, а не из значений мастера: резервный
    # EXIT и его настройки дописаны туда после сборки основного набора серверов.
    hosts_document = load_yaml(hosts_path)
    managed_hosts = [
        (group, variables)
        for group in ("entry", "exit", "front")
        for variables in hosts_document["all"]["children"].get(group, {}).get("hosts", {}).values()
    ]
    for _group, variables in managed_hosts:
        if variables.get("ansible_connection") == "local":
            print(
                "ENTRY сервер: локальный Ansible-канал проверен; "
                "SSH root через 127.0.0.1 не используется."
            )
            continue
        check_ssh(
            str(variables["ansible_host"]),
            "kalimera",
            int(variables["ssh_listen_port"]),
            ssh_private,
        )
    require_operator_ssh_confirmation()

    all_vars = load_yaml(production / "group_vars" / "all" / "main.yml")
    all_vars["security_finalize_admin_access"] = True
    yaml_write(production / "group_vars" / "all" / "main.yml", all_vars)

    # Резервный EXIT входит в группу exit: рабочая учётная запись и пароль sudo у
    # него те же, что у основного.
    for group, variables in managed_hosts:
        current = int(variables["ansible_port"])
        variables["ansible_user"] = "kalimera"
        variables["ansible_become"] = True
        variables["ansible_become_method"] = "sudo"
        variables["ansible_become_password"] = "{{ vault_" + group + "_kalimera_password }}"
        variables["ansible_port"] = int(variables["ssh_listen_port"])
        variables["security_allow_ssh_port_change"] = False
        variables["security_previous_ssh_port"] = current
    yaml_write(hosts_path, hosts_document)
    remove_bootstrap_become_passwords(production, vault_password)

    ui_step(
        "ЭТАП 2 · ФИНАЛЬНАЯ ПОЛИТИКА",
        "Закрываем старые порты, включаем Fail2Ban и запускаем строгую проверку.",
    )
    ansible(
        repo,
        hosts_path,
        vault_password,
        "playbooks/site.yml",
        {
            "awg_enable_fail2ban": True,
            "awg_health_run_during_deploy": False,
            "awg_telegram_monitor_start_immediately": False,
            "awg_prepare_apt": False,
            "awg_restore_apt": True,
            "awg_mtu_controller_result_path": str(mtu_result),
            "awg_package_controller_lock_path": str(awg_package_lock),
        },
    )
    ansible(repo, hosts_path, vault_password, "playbooks/verify.yml")
    ansible(repo, hosts_path, vault_password, "playbooks/finalize-monitoring.yml")
    ansible(repo, hosts_path, vault_password, "playbooks/verify.yml")
    update_client_config_mtu(client_config, mtu_result, client_mode)
    # Первый клиент уже записан на ENTRY как клиент vpn-user: запись о нём в Vault
    # больше не нужна, а на ENTRY-контроллере лишняя и вторая копия его конфига.
    finish_initial_clients(production, vault_password, state_root / "clients")
    seal_local_controller_state(production)
    cleanup_deployment(repo, hosts_path, vault_password)
    atexit.unregister(cleanup_callback)
    DEPLOY_FINAL.begin()
    try:
        run_controller_backup(repo, production, vault_password)
    except SystemExit as backup_error:
        print(f"Резервная копия контроллера не создана: {backup_error}")

    finish_deploy_progress()
    collected = DEPLOY_FINAL.stop()
    if not collected:
        ui_success("Все активные серверы настроены, проверены и готовы к работе.")
    show_deployment_summary(production)
    if show_generated_account_passwords(account_passwords):
        mark_account_passwords_delivered(production)
    else:
        DEPLOY_FINAL.add(ACCOUNT_PASSWORDS_HELD)
    account_passwords.clear()
    # Итог - последним на экране: после сводки конфигурации и паролей.
    DEPLOY_FINAL.emit("установка завершена: все активные серверы настроены, проверены и готовы к работе")


if __name__ == "__main__":
    cascade_state.run_recorded(main)
