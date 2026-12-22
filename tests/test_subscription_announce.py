"""Объявление подписки: текст, который приложение показывает под её названием.

Требование владельца: показывать в Happ объявление, как у других подписок; дать
начальный текст (пресет) и возможность заменить его произвольным либо вернуть.

Happ берёт объявление из заголовка ответа announce (до 200 знаков, текстом или в
base64). Заголовки подписки собирает шаблон nginx при deploy, поэтому объявление
вынесено в отдельный файл, который записывает vless-user и подключает nginx:
текст меняется командой за секунды. Здесь проверяются правила текста, выбор
владельца и его хранение, файл для nginx и откат при отказе nginx, шаблон nginx,
формы канала с ENTRY, меню и задачи роли. На настоящем nginx - что конфигурация
принимается без файла объявления и что устройство получает заголовок, из
которого читается тот же текст.
"""

from __future__ import annotations

import base64
import http.server
import json
import os
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import test_front_site as site  # noqa: E402
import test_front_xhttp_uplink as uplink  # noqa: E402
import test_kalimera_menu as menu  # noqa: E402
import test_kalimera_remote as remote  # noqa: E402
import test_vless_batch as batch  # noqa: E402
import test_vless_subscription as subscription  # noqa: E402

ROOT = Path(__file__).parents[1]
TASKS = ROOT / "roles" / "front" / "tasks" / "main.yml"
INCLUDE = "/etc/nginx/snippets/kalimera-subscription-announce.conf"
MASK = "/etc/nginx/snippets/kalimera-subscription-announce[.]conf"
PRESET = ("Основные конфиги - MAIN, RESERVE\n"
          "\u26a0\ufe0f Аварийный конфиг - BUCKET (Low speed)\n"
          "Подключение к резервному конфигу может занять до 30 секунд.")
OWN = "Работы на сервере до 18:00\n\U0001F1ED\U0001F1F0 BUCKET - только в аварии"


def header_text(include: Path) -> str | None:
    """Текст, который nginx отдаст по файлу объявления; None - заголовка в файле нет."""
    lines = [line for line in include.read_text(encoding="utf-8").splitlines() if not line.startswith("#")]
    if not lines:
        return None
    assert len(lines) == 1, lines
    prefix, suffix = 'add_header announce "base64:', '";'
    assert lines[0].startswith(prefix) and lines[0].endswith(suffix), lines[0]
    return base64.b64decode(lines[0][len(prefix):-len(suffix)], validate=True).decode("utf-8")


class TextTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ns = subscription.direct.manager()
        self.clean = self.ns["clean_announce"]

    def test_preset_is_the_text_the_owner_asked_for(self) -> None:
        self.assertEqual(uplink.load_defaults()["front_tunnel_subscription_announce"], PRESET)
        self.assertEqual(self.ns["ANNOUNCE_PRESET"], PRESET)
        self.assertEqual(self.ns["announce_preset"](), PRESET)
        self.assertLessEqual(len(PRESET), self.ns["ANNOUNCE_MAX_CHARS"])
        self.assertEqual(self.ns["ANNOUNCE_MAX_CHARS"], 200)

    def test_lines_are_kept_and_edges_are_trimmed(self) -> None:
        self.assertEqual(self.clean("\r\n  \nпервая  \r\n\tвторая\t\n\nчетвёртая\n\n"), "первая\n вторая\n\nчетвёртая")
        self.assertEqual(self.clean(OWN), OWN)
        self.assertEqual(self.clean("x" * 200), "x" * 200)

    def test_refused_texts_say_why(self) -> None:
        for bad, reason in (("", "пуст"), (" \n\t\n", "пуст"), ("x" * 201, "201 знаков"),
                            ("звонок\x07", "управляющие знаки"), ("escape\x1b[31m", "управляющие знаки"),
                            ("nel\x85x", "управляющие знаки"), ("\ud83c", "управляющие знаки"),
                            (None, "не разобран"), (["a"], "не разобран")):
            with self.subTest(text=bad):
                with self.assertRaises(ValueError) as caught:
                    self.clean(bad)
                self.assertIn(reason, str(caught.exception))

    def test_template_carries_any_text_into_the_program(self) -> None:
        # Текст из inventory встаёт в программу строкой JSON: эмодзи за пределами
        # основной плоскости Юникода (флаг - два таких знака) остаются знаками.
        def preset(value: object) -> str:
            rendered = uplink.render(uplink.MANAGER_TEMPLATE,
                                     uplink.context(front_tunnel_subscription_announce=value))
            namespace: dict = {"__name__": "vless_user_announce_under_test"}
            exec(compile(rendered, "vless-user", "exec"), namespace)
            return namespace["announce_preset"]()

        self.assertEqual(preset(OWN + "\n"), OWN)
        self.assertEqual(preset('кавычки " и \\ и {{ скобки }}'), 'кавычки " и \\ и {{ скобки }}')
        # Пустое значение YAML и негодный текст - пресета нет, объявление не отдаётся.
        for empty in ("", None, False, "x" * 201):
            with self.subTest(preset=empty):
                self.assertEqual(preset(empty), "")

    def test_header_file_holds_only_base64(self) -> None:
        build = self.ns["announce_include"]
        text = build(OWN).decode("utf-8")
        lines = text.splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith("# "))
        self.assertRegex(lines[1], r'^add_header announce "base64:[A-Za-z0-9+/]+={0,2}";$')
        # Без текста - одно пояснение: nginx заголовка не отдаёт.
        self.assertEqual(len(build("").decode("utf-8").splitlines()), 1)
        self.assertNotIn("add_header", build("").decode("utf-8"))


@unittest.skipIf(os.name == "nt", "нужны исполняемые подставные nginx и systemctl")
class CommandTests(batch.Cascade):
    def setUp(self) -> None:
        super().setUp()
        self.state = self.root / "subscription-announce.json"
        self.include = self.root / "snippets" / "kalimera-subscription-announce.conf"
        self.include.parent.mkdir()
        self.log = self.root / "calls.log"
        self.flags = self.root / "flags"
        self.flags.mkdir()
        nginx = self.root / "nginx"
        nginx.write_text(
            "#!/bin/sh\n"
            f"echo nginx \"$@\" >> '{self.log}'\n"
            f"if [ -e '{self.flags}/refuse' ]; then\n"
            "    echo 'nginx: [emerg] unknown directive \"broken\" in /etc/nginx/nginx.conf:7' >&2\n"
            "    exit 1\n"
            "fi\n", encoding="utf-8")
        systemctl = self.root / "systemctl"
        systemctl.write_text(
            "#!/bin/sh\n"
            f"echo systemctl \"$@\" >> '{self.log}'\n"
            f"if [ \"$1\" = is-active ] && [ -e '{self.flags}/stopped' ]; then exit 3; fi\n"
            f"if [ \"$1\" = reload ] && [ -e '{self.flags}/no-reload' ]; then exit 1; fi\n", encoding="utf-8")
        for path in (nginx, systemctl):
            path.chmod(path.stat().st_mode | stat.S_IXUSR)
        self.ns.update(ANNOUNCE_FILE=self.state, ANNOUNCE_INCLUDE=self.include, NGINX=str(nginx),
                       SYSTEMCTL=str(systemctl))

    def calls(self) -> list:
        lines = self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []
        self.log.unlink(missing_ok=True)
        return lines

    def announce(self, *arguments: str, **options: object) -> tuple:
        return self.run_main("announce", *arguments, **options)

    def shown(self) -> dict:
        code, out, err = self.announce()
        self.assertEqual(code, 0, err)
        lines = out.splitlines()
        return {"mode": lines[0].split("\t")[1], "chars": int(lines[1].split("\t")[1]),
                "text": "\n".join(line.split("\t", 1)[1] for line in lines[2:])}

    def test_preset_is_served_until_the_owner_chooses(self) -> None:
        # Deploy записывает файл для nginx по выбору владельца; выбора нет - пресет.
        code, out, err = self.announce("apply")
        self.assertEqual((code, out.strip()), (0, "changed"), err)
        self.assertEqual(header_text(self.include), PRESET)
        self.assertEqual(self.announce("apply")[1].strip(), "unchanged")
        # Deploy сам проверяет и перечитывает nginx: служебное действие их не трогает.
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.shown(), {"mode": "preset", "chars": len(PRESET), "text": PRESET})
        self.assertFalse(self.state.exists())

    def test_own_text_in_one_line_and_back_to_the_preset(self) -> None:
        self.announce("apply")
        code, _out, err = self.announce("set", "Работы", "до", "18:00\\nBUCKET", "-", "только", "в", "аварии")
        self.assertEqual(code, 0, err)
        own = "Работы до 18:00\nBUCKET - только в аварии"
        self.assertEqual(header_text(self.include), own)
        self.assertIn(f"свой текст, {len(own)} из 200 знаков", err)
        self.assertIn("при обновлении подписки: само раз в 1 ч при включённом подключении или вручную", err)
        # Конфигурация проверена до перечитывания; перечитывание - не перезапуск.
        self.assertEqual(self.calls(), ["nginx -t -q", "systemctl is-active --quiet nginx.service",
                                        "systemctl reload nginx.service"])
        self.assertEqual(json.loads(self.state.read_text(encoding="utf-8")),
                         {"schema": 1, "mode": "custom", "text": own})
        self.assertEqual(self.shown(), {"mode": "custom", "chars": len(own), "text": own})
        # Deploy выбор не сбрасывает.
        self.assertEqual(self.announce("apply")[1].strip(), "unchanged")
        self.assertEqual(header_text(self.include), own)
        code, _out, err = self.announce("preset")
        self.assertEqual(code, 0, err)
        self.assertEqual(header_text(self.include), PRESET)
        self.assertFalse(self.state.exists())
        self.assertIn("начальный текст", err)
        self.assertEqual(self.shown()["mode"], "preset")

    def test_own_text_in_several_lines_comes_from_stdin(self) -> None:
        code, _out, err = self.announce("set", stdin=(OWN + "\r\n\r\n").encode("utf-8"))
        self.assertEqual(code, 0, err)
        self.assertEqual(header_text(self.include), OWN)
        # В терминале команда говорит, как закончить ввод.
        tty = mock.Mock()
        tty.isatty.return_value = True
        tty.buffer.read.return_value = "вторая версия".encode("utf-8")
        hints: list = []
        with mock.patch.object(sys, "stdin", tty), \
                mock.patch.dict(self.ns, {"say": lambda status, text: hints.append(text)}):
            self.assertEqual(self.ns["read_announce_text"](), "вторая версия")
        self.assertEqual(len(hints), 1)
        self.assertIn("Ctrl+D", hints[0])

    def test_announcement_can_be_switched_off(self) -> None:
        self.announce("apply")
        code, _out, err = self.announce("off")
        self.assertEqual(code, 0, err)
        self.assertIsNone(header_text(self.include))
        self.assertEqual(json.loads(self.state.read_text(encoding="utf-8")), {"schema": 1, "mode": "off"})
        self.assertEqual(self.shown(), {"mode": "off", "chars": 0, "text": ""})
        self.assertEqual(self.announce("apply")[1].strip(), "unchanged")
        # Повтор ничего не меняет и nginx не трогает.
        self.calls()
        code, _out, err = self.announce("off")
        self.assertEqual((code, err.strip()), (0, "Изменений нет."))
        self.assertEqual(self.calls(), [])

    def test_refused_text_changes_nothing(self) -> None:
        self.announce("apply")
        self.calls()
        for arguments, options, reason in (
            (("set", "x" * 201), {}, "201 знаков"),
            (("set",), {"stdin": b""}, "текст пуст"),
            (("set",), {"stdin": b"\xff\xfe"}, "UTF-8"),
            (("set",), {"stdin": b"x" * 5000}, "слишком длинный"),
            (("set", "звонок\x07"), {}, "управляющие знаки"),
            (("preset", "лишнее"), {}, "vless-user announce set [ТЕКСТ]"),
            (("off", "лишнее"), {}, "vless-user announce set [ТЕКСТ]"),
        ):
            with self.subTest(arguments=arguments, options=options):
                code, _out, err = self.announce(*arguments, **options)
                self.assertEqual(code, 2, err)
                self.assertIn(reason, err)
                self.assertEqual(header_text(self.include), PRESET)
                self.assertFalse(self.state.exists())
                self.assertEqual(self.calls(), [])

    def test_configuration_nginx_refuses_is_not_left_behind(self) -> None:
        # С файлом, который nginx не принимает, сервер не поднялся бы после
        # перезагрузки: прежний файл и прежний выбор возвращаются.
        self.announce("set", "прежний", "текст")
        self.calls()
        (self.flags / "refuse").touch()
        code, _out, err = self.announce("set", "новый", "текст")
        self.assertEqual(code, 1, err)
        self.assertIn('nginx не принял конфигурацию с новым объявлением (nginx: [emerg] unknown directive "broken"',
                      err)
        self.assertIn("Ничего не изменено", err)
        self.assertEqual(header_text(self.include), "прежний текст")
        self.assertEqual(self.shown()["text"], "прежний текст")
        self.assertEqual(self.calls(), ["nginx -t -q"])
        # То же с первого изменения, когда файла ещё не было.
        self.include.unlink()
        self.state.unlink()
        self.assertEqual(self.announce("off")[0], 1)
        self.assertFalse(self.include.exists())
        self.assertFalse(self.state.exists())

    def test_stopped_nginx_is_said_plainly(self) -> None:
        for flag in ("stopped", "no-reload"):
            with self.subTest(flag=flag):
                (self.flags / flag).touch()
                code, _out, err = self.announce("set", "текст", flag)
                self.assertEqual(code, 0, err)
                self.assertIn("nginx сейчас не запущен или не перечитал конфигурацию", err)
                self.assertEqual(header_text(self.include), f"текст {flag}")
                (self.flags / flag).unlink()

    def test_header_from_the_inventory_is_not_changed_by_the_command(self) -> None:
        rendered = uplink.render(uplink.MANAGER_TEMPLATE, uplink.context(
            front_tunnel_subscription_headers={"Announce": "base64:0J/RgNC40LLQtdGC", "profile-title": "X"}))
        namespace: dict = {"__name__": "vless_user_announce_under_test"}
        exec(compile(rendered, "vless-user", "exec"), namespace)
        self.assertIs(namespace["ANNOUNCE_FIXED"], True)
        self.assertIs(self.ns["ANNOUNCE_FIXED"], False)
        self.ns.update(ANNOUNCE_FIXED=True, SUBSCRIPTION_HEADERS=namespace["SUBSCRIPTION_HEADERS"])
        for action in (("set", "текст"), ("preset",), ("off",)):
            with self.subTest(action=action):
                code, _out, err = self.announce(*action)
                self.assertEqual(code, 2, err)
                self.assertIn("front_tunnel_subscription_headers", err)
        self.assertEqual(self.shown()["mode"], "fixed")
        # Файл nginx не подключает, и заголовка в нём нет.
        self.assertEqual(self.announce("apply")[1].strip(), "changed")
        self.assertIsNone(header_text(self.include))
        self.assertEqual(self.calls(), [])

    def test_front_without_the_subscription_has_nowhere_to_show_it(self) -> None:
        self.settings_file.write_text(json.dumps(uplink.client_settings()), encoding="utf-8")
        code, _out, err = self.announce("set", "текст")
        self.assertEqual(code, 2, err)
        self.assertIn("Подписка на этом FRONT выключена", err)
        self.assertEqual(self.announce("apply")[1].strip(), "changed")
        self.assertIsNone(header_text(self.include))

    def test_broken_choice_falls_back_to_the_preset(self) -> None:
        for broken in ("не JSON", "[]", '{"schema": 2, "mode": "off"}', '{"schema": 1, "mode": "custom"}',
                       json.dumps({"schema": 1, "mode": "custom", "text": "x" * 201})):
            with self.subTest(state=broken):
                self.state.write_text(broken, encoding="utf-8")
                self.assertEqual(self.shown()["mode"], "preset")

    def test_terminal_screen_shows_the_text_and_the_commands(self) -> None:
        self.announce("set", stdin=OWN.encode("utf-8"))
        code, out, err = self.announce(style="fancy")
        self.assertEqual(code, 0, err)
        plain = re.sub(r"\x1b\[[0-9;]*m", "", out)
        self.assertIn("KalimeraWG · объявление подписки", plain.splitlines()[0])
        # Строки рамки переносятся по ширине терминала: сверяется текст без рамки и переносов.
        flat = " ".join(plain.replace("│", " ").split())
        for needle in ("свой текст", f"{len(OWN)} из 200 знаков", "Работы на сервере до 18:00", "ПРЕСЕТ",
                       "Основные конфиги - MAIN, RESERVE", "vless-user announce set ТЕКСТ",
                       "vless-user announce preset", "vless-user announce off"):
            self.assertIn(needle, flat)

    def test_choice_is_sealed_and_copied_to_entry(self) -> None:
        sealed: list = []
        self.ns["seal_runtime"] = lambda: sealed.append(True)
        self.announce("set", "текст")
        self.assertEqual(sealed, [True])
        self.announce("set", "текст")
        self.assertEqual(sealed, [True], "без изменений пакет не запечатывается заново")

        def failing() -> None:
            raise OSError("нет доли ключа")

        self.ns["seal_runtime"] = failing
        code, _out, err = self.announce("off")
        self.assertEqual(code, 0, err)
        self.assertIn("не сохранён в зашифрованном пакете", err)
        defaults = uplink.load_defaults()
        self.assertIn({"name": "announce.json", "path": "{{ front_tunnel_subscription_announce_path }}"},
                      defaults["front_state_files"])
        self.assertEqual(defaults["front_tunnel_subscription_announce_path"],
                         "{{ front_xray_state_dir }}/subscription-announce.json")
        self.assertEqual(defaults["front_tunnel_subscription_announce_include"], INCLUDE)


class NginxTemplateTests(unittest.TestCase):
    def render(self, **overrides: object) -> str:
        values = {"front_tunnel_subscription_active": True, "front_tunnel_subscription_listen_port": 8444,
                  "front_tunnel_subscription_dir": "/run/kalimera-front-subscription",
                  "front_tunnel_subscription_open_dir": "/run/kalimera-front-subscription-open",
                  "front_tunnel_subscription_gate_port": 8445,
                  "front_tunnel_subscription_headers": {"profile-title": "Kalimera PRO"}}
        with_site = overrides.pop("with_site", True)
        values.update(overrides)
        return site.nginx_config(with_site, **values)

    def test_both_subscription_blocks_include_the_file_by_mask(self) -> None:
        for with_site in (True, False):
            with self.subTest(site=with_site):
                text = self.render(with_site=with_site)
                # Имя с маской: подключение, под которое не подошёл ни один файл, не ошибка.
                self.assertEqual(text.count(f"        include {MASK};\n"), 2)
                self.assertNotIn(f"include {INCLUDE};", text)
                opened = text[text.index("location @kalimera_subscription_open {"):]
                self.assertIn(f"include {MASK};", opened[:opened.index("\n    }\n")])
                inner = text[text.index('location ~ "^/[A-Za-z0-9_-]{43}$" {'):]
                self.assertIn(f"include {MASK};", inner[:inner.index("\n    }\n")])
                self.assertNotIn("\n\n\n", text)
                self.assertNotIn("kalimera_subscription_announce", text)
        own = self.render(front_tunnel_subscription_announce_include="/etc/nginx/snippets/own-file.conf")
        self.assertEqual(own.count("include /etc/nginx/snippets/own-file[.]conf;"), 2)

    def test_header_from_the_inventory_wins(self) -> None:
        text = self.render(front_tunnel_subscription_headers={"Announce": "base64:0J/RgNC40LLQtdGC"})
        self.assertNotIn("include ", text)
        self.assertEqual(text.count('add_header Announce "base64:0J/RgNC40LLQtdGC";'), 2)

    def test_without_the_subscription_nothing_is_included(self) -> None:
        for with_site in (True, False):
            self.assertNotIn("announce", site.nginx_config(with_site))


class RoleTests(unittest.TestCase):
    TEXT = TASKS.read_text(encoding="utf-8")

    def test_file_is_built_before_the_configuration_that_includes_it(self) -> None:
        tasks = uplink.yaml.safe_load(self.TEXT)
        names = [task.get("name") for task in tasks]
        build = tasks[names.index("Сборка: файл объявления подписки для Nginx")]
        self.assertEqual(build["ansible.builtin.command"]["argv"][1:], ["announce", "apply"])
        self.assertEqual(build["notify"], "Перезагрузить Nginx FRONT")
        self.assertIn("'changed' in", build["changed_when"])
        position = names.index(build["name"])
        # vless-user к этому шагу установлен, а состояние прежнего FRONT уже возвращено из копии.
        self.assertLess(names.index("Синхронизация: пользователей с конфигурацией Xray-core"), position)
        self.assertLess(names.index("Восстановление: состояние VLESS из копии на ENTRY"), position)
        self.assertLess(position, names.index("Установка: полная конфигурация Nginx (с TLS-блоком)"))
        self.assertLess(position, names.index("Проверка синтаксиса Nginx с полной конфигурацией"))
        removal = tasks[names.index("Отключение: файл объявления подписки для Nginx")]
        self.assertEqual(removal["ansible.builtin.file"],
                         {"path": "{{ front_tunnel_subscription_announce_include }}", "state": "absent"})

    def test_role_refuses_values_that_would_reach_every_answer_or_break_the_header(self) -> None:
        include = re.search(r"front_tunnel_subscription_announce_include is match\('([^']+)'\)", self.TEXT).group(1)
        self.assertRegex(INCLUDE, include)
        # В conf.d и sites-enabled nginx подключает файлы сам: заголовок получили бы все ответы.
        for bad in ("/etc/nginx/conf.d/announce.conf", "/etc/nginx/sites-enabled/announce.conf",
                    "/etc/nginx/snippets/a*.conf", "/etc/nginx/snippets/../nginx.conf", "/tmp/announce.conf",
                    "/etc/nginx/snippets/announce"):
            with self.subTest(path=bad):
                self.assertIsNone(re.match(include, bad))
        # Знак $ совпадает и перед завершающим переводом строки (значение из блочного
        # скаляра YAML): такое имя отклоняет отдельное условие. Настоящий Ansible
        # это подтвердил: без него путь с переводом строки проходил.
        self.assertIsNotNone(re.match(include, INCLUDE + "\n"))
        block = self.TEXT[self.TEXT.index("[front_tunnel_subscription_announce_include | string,"):]
        self.assertIn("front_tunnel_subscription_announce_path | string]", block[:120])
        self.assertIn(r"| select('search', '[\r\n]') | list | length == 0", block[:200])
        for needle in (
            "(front_tunnel_subscription_announce | default('', true) | string | trim | length) <= 200",
            r"is not search('[\\x00-\\x09\\x0b-\\x1f\\x7f]')",
        ):
            self.assertIn(needle, self.TEXT)
        self.assertIn("Объявление подписки (front_tunnel_subscription_announce) - до", self.TEXT)

    def test_installer_keeps_the_choice_in_the_copy_of_the_front_state(self) -> None:
        deploy = (ROOT / "scripts" / "lib" / "interactive_deploy.py").read_text(encoding="utf-8")
        block = deploy[deploy.index("FRONT_STATE_FILES = ("):]
        self.assertIn('"announce.json",', block[:block.index(")")])


class ChannelTests(unittest.TestCase):
    def test_forms(self) -> None:
        classify = remote.program("front")["classify"]
        for argv in (["vless-user", "announce"], ["vless-user", "announce", "show"]):
            self.assertEqual(classify(argv), ("view", False), argv)
        for argv in (["vless-user", "announce", "preset"], ["vless-user", "announce", "off"],
                     ["vless-user", "announce", "set", "Работы", "до", "18:00\\nBUCKET", "\u26a0\ufe0f"],
                     ["vless-user", "announce", "set", "x" * 200]):
            self.assertEqual(classify(argv), ("admin", False), argv)
        # Текст в несколько строк идёт в stdin.
        self.assertEqual(classify(["vless-user", "announce", "set"]), ("admin", True))
        for argv in (["vless-user", "announce", "apply"], ["vless-user", "announce", "preset", "x"],
                     ["vless-user", "announce", "off", "--yes"], ["vless-user", "announce", "show", "x"],
                     ["vless-user", "announce", "set", "--help"], ["vless-user", "announce", "set", "текст", "-x"],
                     ["vless-user", "announce", "set", *(["слово"] * 61)],
                     ["vless-user", "announce", "set", "x" * 401]):
            self.assertIsNone(classify(argv), argv)
        text = remote.program_text("entry")
        self.assertIn("vless-user announce\n", text)
        self.assertIn("announce set [ТЕКСТ]|preset|off", text)


class MenuTests(unittest.TestCase):
    SECTION = "Конфиги по подписке"
    screen = menu.DeviceTests.screen

    def run_item(self, *path: str, answers: list) -> object:
        screen = self.screen("entry", [self.SECTION])
        screen.answers = menu.path_keys(screen.session, "Устройства", self.SECTION,
                                        "Объявление подписки в приложении", *path) + answers
        return screen.run()

    def test_view_goes_without_password_and_changes_with_it(self) -> None:
        screen = self.run_item("Что приложение показывает сейчас", answers=[""])
        self.assertEqual(screen.commands, [["kalimera-on", "front", "vless-user", "announce"]])
        self.assertNotIn(menu.PASSWORD, " ".join(map(" ".join, screen.runner.lines)))
        screen = self.run_item("Задать свой текст", answers=["Работы до 18:00\\nBUCKET только в аварии", ""])
        self.assertIn(["sudo", menu.PASSWORD, "kalimera-on", "front", "vless-user", "announce", "set", "Работы", "до",
                       "18:00\\nBUCKET", "только", "в", "аварии"], screen.runner.lines)
        screen = self.run_item("Вернуть начальный текст", answers=[""])
        self.assertIn(["sudo", menu.PASSWORD, "kalimera-on", "front", "vless-user", "announce", "preset"],
                      screen.runner.lines)
        screen = self.run_item("Убрать объявление", answers=[""])
        self.assertIn(["sudo", menu.PASSWORD, "kalimera-on", "front", "vless-user", "announce", "off"],
                      screen.runner.lines)

    def test_text_the_command_would_refuse_is_asked_again(self) -> None:
        screen = self.run_item("Задать свой текст", answers=["-x текст", "текст -x", "годный текст", ""])
        self.assertEqual(screen.text.count("Значение не подходит"), 2)
        self.assertIn(["sudo", menu.PASSWORD, "kalimera-on", "front", "vless-user", "announce", "set", "годный",
                       "текст"], screen.runner.lines)


@unittest.skipIf(os.name == "nt", "нужен nginx")
class RealNginxTests(site.RealNginxTests):
    """На настоящем nginx: конфигурация без файла объявления и заголовок, который получает устройство."""

    test_probe_sees_a_working_site = None
    test_xhttp_path_still_reaches_the_backend = None
    test_without_the_site_the_answer_is_the_old_404 = None
    test_alpn_offers_http2 = None

    def start_with_subscription(self, text: str | None) -> None:
        self.token = "K" * 43
        self.subscriptions = Path(tempfile.mkdtemp(dir=self.base))
        self.opened = Path(tempfile.mkdtemp(dir=self.base))
        for directory in (self.subscriptions, self.opened):
            (directory / self.token).write_text('[{"remarks": "MAIN"}]', encoding="utf-8")
        self.include = Path(tempfile.mkdtemp(dir=self.base)) / "kalimera-subscription-announce.conf"
        if text is not None:
            self.include.write_bytes(subscription.direct.manager()["announce_include"](text))

        class Gate(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - имя задано http.server
                self.send_response(204)
                self.end_headers()

            def log_message(self, *arguments: object) -> None:
                return

        gate_port = site.free_port()
        gate = http.server.ThreadingHTTPServer(("127.0.0.1", gate_port), Gate)
        threading.Thread(target=gate.serve_forever, daemon=True).start()
        self.addCleanup(gate.server_close)
        self.addCleanup(gate.shutdown)
        self.loopback = site.free_port()
        values = {"front_tunnel_subscription_active": True, "front_tunnel_subscription_listen_port": self.loopback,
                  "front_tunnel_subscription_dir": str(self.subscriptions),
                  "front_tunnel_subscription_open_dir": str(self.opened),
                  "front_tunnel_subscription_gate_port": gate_port,
                  "front_tunnel_subscription_headers": {"profile-title": "Kalimera PRO"},
                  "front_tunnel_subscription_announce_include": str(self.include)}
        original = site.nginx_config
        with mock.patch.object(site, "nginx_config", lambda with_site, **rest: original(with_site, **values, **rest)):
            self.public, _plain = self.start(site=True)

    def announced(self, port: int) -> str | None:
        status, headers, body = self.fetch(port, f"/{self.token}", headers={"User-Agent": "Happ/3.2.1"})
        self.assertEqual((status, json.loads(body)), (200, [{"remarks": "MAIN"}]))
        # Название подписки отдаётся как раньше, рядом с объявлением.
        self.assertEqual(headers["profile-title"], "base64:S2FsaW1lcmEgUFJP")
        value = headers.get("announce")
        if value is None:
            return None
        self.assertTrue(value.startswith("base64:"), value)
        return base64.b64decode(value[len("base64:"):], validate=True).decode("utf-8")

    def test_device_gets_the_text_from_both_servers(self) -> None:
        for text in (PRESET, OWN):
            with self.subTest(text=text):
                self.start_with_subscription(text)
                # Через туннель (сервер на 127.0.0.1) и по одноразово открытой ссылке.
                self.assertEqual(self.announced(self.loopback), text)
                self.assertEqual(self.announced(self.public), text)

    def listening(self, port: int) -> bool:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            return False

    def restart_with_master(self) -> Path:
        """Тот же сервер с главным процессом, как на FRONT; возвращает файл с его номером.

        Остальные тесты запускают nginx в одном процессе, а в этом режиме он после
        перечитывания конфигурации перестаёт отвечать (проверено на nginx 1.24).
        """
        pid_file = max(self.base.glob("*/nginx.pid"), key=lambda path: path.stat().st_mtime)
        work = pid_file.parent
        os.kill(int(pid_file.read_text(encoding="ascii").strip()), signal.SIGTERM)
        deadline = time.monotonic() + 15
        while self.listening(self.loopback) and time.monotonic() < deadline:
            time.sleep(0.1)
        config = work / "nginx.conf"
        text = config.read_text(encoding="utf-8")
        self.assertIn("master_process off;", text)
        config.write_text(text.replace("master_process off;", "master_process on;"), encoding="utf-8")
        process = subprocess.Popen([self.binary, "-p", str(work), "-c", str(config)], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        self.addCleanup(process.wait)
        self.addCleanup(process.terminate)
        while not (self.listening(self.loopback) and pid_file.is_file()) and time.monotonic() < deadline:
            self.assertIsNone(process.poll(), (work / "error.log").read_text(encoding="utf-8", errors="replace"))
            time.sleep(0.1)
        return pid_file

    def reload(self, pid_file: Path, expected: str | None) -> str | None:
        """Перечитать конфигурацию (то же, что systemctl reload nginx) и дождаться ответа новых процессов."""
        os.kill(int(pid_file.read_text(encoding="ascii").strip()), signal.SIGHUP)
        seen: object = self
        deadline = time.monotonic() + 15
        while seen != expected and time.monotonic() < deadline:
            time.sleep(0.1)
            try:
                seen = self.announced(self.loopback)
            except OSError:
                continue
        return seen

    def test_reloaded_nginx_serves_the_new_text(self) -> None:
        # Команда меняет файл и просит nginx перечитать конфигурацию: до этого
        # устройство получает прежний текст, после - новый, без перезапуска.
        self.start_with_subscription(PRESET)
        pid_file = self.restart_with_master()
        self.assertEqual(self.announced(self.loopback), PRESET)
        build = subscription.direct.manager()["announce_include"]
        self.include.write_bytes(build(OWN))
        self.assertEqual(self.announced(self.loopback), PRESET)
        self.assertEqual(self.reload(pid_file, OWN), OWN)
        self.assertEqual(self.announced(self.public), OWN)
        # «Без объявления»: в файле остаётся одно пояснение, заголовок пропадает.
        self.include.write_bytes(build(""))
        self.assertIsNone(self.reload(pid_file, None))
        # Файл удалён вовсе: nginx перечитывает конфигурацию и работает дальше.
        self.include.write_bytes(build(PRESET))
        self.assertEqual(self.reload(pid_file, PRESET), PRESET)
        self.include.unlink()
        self.assertIsNone(self.reload(pid_file, None))
        self.assertIsNone(self.announced(self.public))

    def test_without_the_file_nginx_starts_and_sends_no_announcement(self) -> None:
        # Файла нет (первый deploy новой версии до записи файла, удалённый файл):
        # start() проверяет конфигурацию nginx -t и запускает сервер.
        self.start_with_subscription(None)
        self.assertFalse(self.include.exists())
        self.assertIsNone(self.announced(self.loopback))
        self.assertIsNone(self.announced(self.public))

    def test_switched_off_announcement_sends_no_header(self) -> None:
        self.start_with_subscription("")
        self.assertTrue(self.include.exists())
        self.assertIsNone(self.announced(self.loopback))


if __name__ == "__main__":
    unittest.main()
