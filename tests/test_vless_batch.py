"""Несколько устройств одной командой и пакет резервов между каскадами: vless-user на FRONT.

Требование владельца: создавать и раздавать профили сразу нескольким
устройствам, а не по одному на каждом каскаде; на основном каскаде - подписка с
профилями AUTO, MAIN и RESERVE, на устройства без рабочего профиля - по ссылке.
Каскады остаются независимыми: пакет резервов владелец переносит копированием
текста (vless-user bundle на резервном каскаде, vless-user bundle-import на
основном), ключей между каскадами нет.

Здесь команды выполняются целиком, через main(): реестр, файлы подписок,
резервы и одноразовые ссылки лежат во временном каталоге, а перезапуск Xray
считается - сколько бы устройств ни было названо, он один.
"""

from __future__ import annotations

import base64
import contextlib
import http.server
import io
import json
import os
import sys
import tempfile
import threading
import types
import unittest
import uuid
import zlib
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import test_front_site as site  # noqa: E402
import test_front_xhttp_uplink as uplink  # noqa: E402
import test_kalimera_remote as remote  # noqa: E402
import test_vless_subscription as subscription  # noqa: E402

ORIGIN = subscription.ORIGIN
RESERVE_ORIGIN = "origin2.example.invalid"
RESERVE_EDGE = "edge2.example.invalid"


class Cascade(subscription.Case):
    """Один FRONT: реестр в файле и команды через main()."""

    def setUp(self) -> None:
        super().setUp()
        self.restarts = 0
        self.synced: list = []
        self.state_file = self.root / "vless-users.json"
        self.settings_file = self.root / "front-settings.json"
        self.save_users(self.users)
        self.settings_file.write_text(json.dumps(self.settings), encoding="utf-8")

        def restart() -> None:
            self.restarts += 1

        def sync(users: list) -> bool:
            self.synced.append([record["name"] for record in users])
            return True

        self.ns.update(USERS_FILE=self.state_file, SETTINGS_FILE=self.settings_file,
                       ACTIVE_CONFIG=self.root / "xray-active.json", LOCK_FILE=self.root / "vless-user.lock",
                       restart_xray=restart, sync_config=sync, persist_protected_state=lambda: None)

    def save_users(self, users: list) -> None:
        self.state_file.write_text(json.dumps({"schema": 1, "users": users}), encoding="utf-8")

    def names(self) -> list:
        return [record["name"] for record in json.loads(self.state_file.read_text(encoding="utf-8"))["users"]]

    def run_main(self, *argv: str, stdin: bytes = b"", tty: bool = False, style: str = "plain") -> tuple[int, str, str]:
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, encoding="utf-8", write_through=True)
        err = io.StringIO()
        if tty:
            fake_stdin = _TtyInput(io.StringIO(stdin.decode("utf-8")))
        else:
            fake_stdin = types.SimpleNamespace(isatty=lambda: False, buffer=io.BytesIO(stdin))
        with mock.patch.object(sys, "argv", ["vless-user", *argv]), mock.patch.object(sys, "stdin", fake_stdin), \
                mock.patch.object(os, "geteuid", return_value=0), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err), mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": style}):
            try:
                code = self.ns["main"]()
            except SystemExit as stop:
                code = stop.code
        out.flush()
        return code, raw.getvalue().decode("utf-8"), err.getvalue()

    def tokens(self) -> dict:
        return self.ns["load_tokens"]()

    def reserves(self) -> dict:
        return self.ns["load_stored_reserves"]()


class _TtyInput:
    """stdin терминала: построчное чтение, как при вставке блока."""

    def __init__(self, lines: io.StringIO) -> None:
        self.lines = lines
        self.read_lines = 0

    def isatty(self) -> bool:
        return True

    def fileno(self) -> int:
        return 0

    def __iter__(self):
        for line in self.lines:
            self.read_lines += 1
            yield line


def reserve_settings() -> dict:
    """Настройки FRONT резервного каскада: свои домены, тот же формат профилей."""
    return subscription.settings(front_direct_domain=RESERVE_ORIGIN, front_cdn_domain=RESERVE_EDGE,
                                 front_origin_domain=RESERVE_ORIGIN)


def block_document(block: str) -> dict:
    lines = block.strip().splitlines()
    return json.loads(zlib.decompress(base64.b64decode("".join(lines[1:-1]))))


class CreateTests(Cascade):
    def test_several_users_are_created_with_one_restart(self) -> None:
        code, out, err = self.run_main("create", "Mobile_phone", "Family_phone", "Panel")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.names(), ["phone", "tablet", "Mobile_phone", "Family_phone", "Panel"])
        self.assertEqual(self.restarts, 1)
        self.assertEqual(self.synced, [self.names()])
        # Другой программе - строки «имя<TAB>режим», как у list; JSON профилей нет.
        self.assertEqual(out.splitlines(), ["Mobile_phone\tcdn", "Family_phone\tcdn", "Panel\tcdn"])
        self.assertIn("Создано пользователей: 3", err)
        records = json.loads(self.state_file.read_text(encoding="utf-8"))["users"]
        self.assertEqual(len({record["id"] for record in records}), 5)

    def test_mode_is_the_last_word(self) -> None:
        code, out, err = self.run_main("create", "a1", "a2", "direct")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.splitlines(), ["a1\tdirect", "a2\tdirect"])

    def test_one_name_still_prints_the_profile(self) -> None:
        code, out, err = self.run_main("create", "laptop", "cdn")
        self.assertEqual(code, 0, err)
        profile = json.loads(out)
        self.assertEqual([item["tag"] for item in profile["outbounds"]][:1], ["proxy"])
        self.assertIn("Пользователь laptop создан", err)
        self.assertEqual(self.restarts, 1)

    def test_any_refusal_changes_nothing(self) -> None:
        before = self.state_file.read_bytes()
        for argv, message in ((("create", "new1", "phone", "tablet"), "Уже существуют: phone, tablet"),
                              (("create", "new1", "new1"), "названо дважды"),
                              (("create", "new1", "bad name"), "1-32 символа"),
                              (("create", *[f"d{index}" for index in range(51)]), "не больше 50")):
            with self.subTest(argv=argv[:4]):
                code, _out, err = self.run_main(*argv)
                self.assertEqual(code, 2)
                self.assertIn(message, err)
        self.assertEqual(self.state_file.read_bytes(), before)
        self.assertEqual(self.restarts, 0)

    def test_failed_profile_of_a_single_create_rolls_it_back(self) -> None:
        def broken(*_arguments: object, **_options: object) -> None:
            raise SystemExit(1)

        self.ns["print_export"] = broken
        before = self.state_file.read_bytes()
        code, _out, _err = self.run_main("create", "laptop")
        self.assertEqual(code, 1)
        self.assertEqual(self.state_file.read_bytes(), before)


    def test_word_like_a_mode_does_not_become_a_second_user(self) -> None:
        # Раньше второе слово было только режимом, и опечатка в нём давала отказ.
        before = self.state_file.read_bytes()
        for argv in (("create", "laptop", "CDN"), ("create", "laptop", "Direct"), ("create", "a1", "a2", "cnd"),
                     ("create", "a1", "drect"), ("create", "cdn", "a1"), ("create", "a1", "DIRECT", "cdn")):
            with self.subTest(argv=argv):
                code, _out, err = self.run_main(*argv)
                self.assertEqual(code, 2)
                self.assertIn("похоже на режим", err)
                self.assertIn("Ничего не изменено", err)
        self.assertEqual(self.state_file.read_bytes(), before)
        self.assertEqual(self.restarts, 0)
        # Имена, на режим не похожие, и одно слово - как раньше.
        code, out, err = self.run_main("create", "Dev", "Panel")
        self.assertEqual((code, out.splitlines()), (0, ["Dev\tcdn", "Panel\tcdn"]), err)
        code, _out, err = self.run_main("create", "CDN")
        self.assertEqual(code, 0, err)
        self.assertIn("CDN", self.names())

    def test_failed_report_of_a_batch_create_rolls_it_back(self) -> None:
        def broken(*_arguments: object) -> None:
            raise RuntimeError("отчёт")

        self.ns["created_report"] = broken
        before = self.state_file.read_bytes()
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(RuntimeError):
            self.run_main("create", "a1", "a2")
        self.assertEqual(self.state_file.read_bytes(), before)

    def test_single_name_keeps_its_old_messages(self) -> None:
        code, _out, err = self.run_main("create", "bad!")
        self.assertEqual(code, 2)
        self.assertIn("Имя: 1-32 символа", err)
        code, _out, err = self.run_main("subscription", "bad!")
        self.assertEqual(code, 2)
        self.assertIn("Пользователь bad! не найден", err)


class DeleteTests(Cascade):
    def setUp(self) -> None:
        super().setUp()
        extra = [{"name": name, "id": str(uuid.uuid4()), "mode": "cdn"} for name in ("Aux1", "Aux2", "Reserve")]
        self.users = self.users + extra
        self.save_users(self.users)

    def test_several_users_are_deleted_with_one_restart_and_forgotten(self) -> None:
        self.ns["save_tokens"]({"Aux1": "A" * 43, "phone": "B" * 43})
        code, out, err = self.run_main("delete", "Aux1", "Aux2", "Reserve", "--yes")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.names(), ["phone", "tablet"])
        self.assertEqual(self.restarts, 1)
        self.assertIn("Удалено пользователей: 3 (Aux1, Aux2, Reserve)", out)
        self.assertEqual(self.tokens(), {"phone": "B" * 43})

    def test_unknown_name_or_no_yes_or_everyone_deletes_nothing(self) -> None:
        before = self.state_file.read_bytes()
        cases = ((("delete", "Aux1", "ghost", "--yes"), "Не найдены: ghost. Ничего не удалено."),
                 (("delete", "Aux1", "Aux2"), "повторите команду с --yes"),
                 (("delete", "phone", "tablet", "Aux1", "Aux2", "Reserve", "--yes"), "Нельзя удалить всех"))
        for argv, message in cases:
            with self.subTest(argv=argv):
                code, _out, err = self.run_main(*argv)
                self.assertEqual(code, 2)
                self.assertIn(message, err)
        self.assertEqual(self.state_file.read_bytes(), before)
        self.assertEqual(self.restarts, 0)

    def test_many_names_are_forgotten_in_one_pass(self) -> None:
        self.ns["save_tokens"]({"Aux1": "A" * 43, "Aux2": "C" * 43, "phone": "B" * 43})
        saves: list = []
        rebuilds: list = []
        original_save, original_refresh = self.ns["save_tokens"], self.ns["refresh_subscriptions_quietly"]
        self.ns["save_tokens"] = lambda tokens: (saves.append(dict(tokens)), original_save(tokens))
        self.ns["refresh_subscriptions_quietly"] = lambda users, settings: (rebuilds.append(len(users)),
                                                                            original_refresh(users, settings))
        code, _out, err = self.run_main("delete", "Aux1", "Aux2", "Reserve", "--yes")
        self.assertEqual(code, 0, err)
        self.assertEqual(saves, [{"phone": "B" * 43}])
        self.assertEqual(rebuilds, [2])

    def test_single_delete_keeps_its_messages(self) -> None:
        code, out, _err = self.run_main("delete", "Aux1", "--yes")
        self.assertEqual((code, out.strip()), (0, "Пользователь Aux1 удалён"))
        code, _out, err = self.run_main("delete", "ghost", "--yes")
        self.assertEqual(code, 2)
        self.assertIn("Пользователь ghost не найден", err)


class SubscriptionTests(Cascade):
    def test_links_for_several_devices(self) -> None:
        code, out, err = self.run_main("subscription", "phone", "tablet")
        self.assertEqual(code, 0, err)
        tokens = self.tokens()
        self.assertEqual(sorted(tokens), ["phone", "tablet"])
        self.assertEqual(out.splitlines(), [f"phone\thttps://{ORIGIN}/{tokens['phone']}\t",
                                            f"tablet\thttps://{ORIGIN}/{tokens['tablet']}\t"])
        for token in tokens.values():
            self.assertTrue((self.sub / token).is_file())
        self.assertEqual(self.restarts, 0)

    def test_open_for_several_devices_and_a_downloaded_link_is_not_reopened(self) -> None:
        self.run_main("subscription", "phone", "--open", "2")
        token = self.tokens()["phone"]
        self.set_window(token, used_at=1_700_000_000, address="198.51.100.9")
        code, out, err = self.run_main("subscription", "phone", "tablet", "--open", "24")
        self.assertEqual(code, 0, err)
        rows = {line.split("\t")[0]: line.split("\t") for line in out.splitlines()}
        self.assertEqual(rows["phone"][2], "")
        self.assertTrue(rows["tablet"][2].isdigit())
        self.assertEqual(self.window(self.tokens()["tablet"])["used_at"], None)
        self.assertIn("Ссылка phone не открыта: уже скачана", err)
        # Скачанная ссылка осталась прежней: отметку о скачивании владелец видит сам.
        self.assertEqual(self.window(token)["address"], "198.51.100.9")

    def test_broken_record_of_one_device_does_not_stop_the_others(self) -> None:
        reserve = {"protocol": "vless", "tag": "kalimera-reserve-1",
                   "settings": {"address": "edge2.example.invalid", "port": 443, "id": str(uuid.UUID(int=7)),
                                "encryption": "none"},
                   "streamSettings": {"network": "xhttp", "sockopt": "не объект"}}
        self.ns["save_stored_reserves"]({"phone": [reserve]})
        code, _out, err = self.run_main("subscription", "phone", "tablet")
        self.assertEqual(code, 0, err)
        self.assertIn("Подписка phone не собрана", err)
        self.assertTrue((self.sub / self.tokens()["tablet"]).is_file())
        self.assertFalse((self.sub / self.tokens()["phone"]).exists())

    def test_unknown_device_changes_nothing(self) -> None:
        code, _out, err = self.run_main("subscription", "phone", "ghost", "--open")
        self.assertEqual(code, 2)
        self.assertIn("Не найдены: ghost", err)
        self.assertEqual(self.tokens(), {})

    def test_off_and_close_for_several(self) -> None:
        self.run_main("subscription", "phone", "tablet", "--open")
        code, _out, err = self.run_main("subscription", "phone", "tablet", "--close")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.open_files(), [])
        code, _out, err = self.run_main("subscription", "phone", "tablet", "--off")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.tokens(), {})


class TerminalScreenTests(Cascade):
    """В терминале - таблица и итог; ссылки печатаются целиком, без переноса."""

    def test_created_users_and_opened_links(self) -> None:
        code, out, err = self.run_main("create", "Mobile_phone", "Panel", style="fancy")
        self.assertEqual(code, 0, err)
        self.assertIn("новые пользователи VLESS", out)
        self.assertRegex(out, r"Mobile_phone\s+через CDN")
        self.assertIn("создано пользователей: 2, Xray перезапущен один раз", out)
        code, out, err = self.run_main("subscription", "phone", "Panel", "--open", "6", style="fancy")
        self.assertEqual(code, 0, err)
        tokens = self.tokens()
        for name in ("phone", "Panel"):
            self.assertIn(f"https://{ORIGIN}/{tokens[name]}", out)
        self.assertIn("ССЫЛКИ", out)
        self.assertIn("открыты на 6 ч для ОДНОГО скачивания каждая", out)
        self.assertRegex(out, r"Panel\s+MAIN\s+-\s+(\x1b\[[0-9;]*m)?до \d\d:\d\d по часам сервера")
        # Итог стоит последним: после него ничего не печатается.
        self.assertLess(out.index("ССЫЛКИ"), out.index("открыты на 6 ч"))


class BundleTests(Cascade):
    """Резервный каскад (VK у владельца): vless-user bundle."""

    def setUp(self) -> None:
        super().setUp()
        self.settings = reserve_settings()
        self.settings_file.write_text(json.dumps(self.settings), encoding="utf-8")

    def test_bundle_creates_missing_users_once_and_prints_one_block(self) -> None:
        code, out, err = self.run_main("bundle", "phone", "Mobile_phone", "Panel")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.names(), ["phone", "tablet", "Mobile_phone", "Panel"])
        self.assertEqual(self.restarts, 1)
        lines = out.strip().splitlines()
        self.assertEqual(lines[0], "-----BEGIN KALIMERA VLESS RESERVES-----")
        self.assertEqual(lines[-1], "-----END KALIMERA VLESS RESERVES-----")
        self.assertTrue(all(len(line) <= 64 for line in lines[1:-1]))
        document = block_document(out)
        self.assertEqual(sorted(document["profiles"]), ["Mobile_phone", "Panel", "phone"])
        self.assertEqual(document["from"], [RESERVE_EDGE])
        ids = {record["name"]: record["id"] for record in json.loads(self.state_file.read_text())["users"]}
        for name, outbound in document["profiles"].items():
            self.assertEqual(outbound["tag"], "proxy")
            self.assertEqual(outbound["settings"]["address"], RESERVE_EDGE)
            self.assertEqual(outbound["settings"]["id"], ids[name])
        self.assertIn("Созданы пользователи: Mobile_phone, Panel", err)
        self.assertIn("bundle-import", err)

    def test_bundle_of_existing_users_does_not_restart(self) -> None:
        code, _out, err = self.run_main("bundle", "phone", "tablet")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.restarts, 0)

    def test_user_with_a_disabled_mode_stops_the_bundle_before_creating_anyone(self) -> None:
        self.save_users([dict(self.users[0], mode="direct"), self.users[1]])
        self.settings["access_modes"] = ["cdn"]
        self.settings_file.write_text(json.dumps(self.settings), encoding="utf-8")
        code, _out, err = self.run_main("bundle", "phone", "Panel")
        self.assertEqual(code, 2)
        self.assertIn("выключен на FRONT", err)
        self.assertEqual(self.names(), ["phone", "tablet"])
        self.assertEqual(self.restarts, 0)


class ImportTests(Cascade):
    """Основной каскад (YA у владельца): vless-user bundle-import."""

    def bundle(self, *names: str) -> str:
        reserve = Cascade(methodName="run")
        reserve.setUp()
        self.addCleanup(reserve.doCleanups)
        reserve.settings = reserve_settings()
        reserve.settings_file.write_text(json.dumps(reserve.settings), encoding="utf-8")
        code, out, err = reserve.run_main("bundle", *names)
        self.assertEqual(code, 0, err)
        return out

    def test_import_creates_users_remembers_reserves_and_opens_links(self) -> None:
        block = self.bundle("phone", "Mobile_phone", "Panel")
        pasted = "скопировано из терминала VK:\n" + block + "\nvk$ \n"
        code, out, err = self.run_main("bundle-import", "--open", "24", stdin=pasted.encode("utf-8"))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.names(), ["phone", "tablet", "Mobile_phone", "Panel"])
        self.assertEqual(self.restarts, 1)
        reserves = self.reserves()
        self.assertEqual(sorted(reserves), ["Mobile_phone", "Panel", "phone"])
        for items in reserves.values():
            self.assertEqual([item["tag"] for item in items], ["kalimera-reserve-1"])
            self.assertEqual(items[0]["settings"]["address"], RESERVE_EDGE)
        tokens = self.tokens()
        rows = [line.split("\t") for line in out.splitlines()]
        self.assertEqual([row[0] for row in rows], ["phone", "Mobile_phone", "Panel"])
        for name, link, expires in rows:
            self.assertEqual(link, f"https://{ORIGIN}/{tokens[name]}")
            self.assertTrue(expires.isdigit())
            # Подписка: AUTO (этот каскад и резерв), MAIN, RESERVE.
            profiles = self.profiles(tokens[name])
            self.assertEqual(len(profiles), 3)
            self.assertEqual([profile["remarks"].rsplit("-", 1)[-1] for profile in profiles],
                             ["AUTO", "MAIN", "RESERVE"])
            self.assertEqual(self.window(tokens[name])["used_at"], None)
        self.assertIn("Созданы пользователи: Mobile_phone, Panel", err)
        # Резерв tablet не трогается: его в пакете нет.
        self.assertNotIn("tablet", reserves)

    def test_import_without_open_keeps_links_closed(self) -> None:
        code, out, err = self.run_main("bundle-import", stdin=self.bundle("phone").encode("utf-8"))
        self.assertEqual(code, 0, err)
        self.assertEqual(out.split("\t")[2].strip(), "")
        self.assertEqual(self.open_files(), [])
        self.assertEqual(self.restarts, 0)

    def test_second_import_replaces_the_reserve_and_says_so(self) -> None:
        block = self.bundle("phone").encode("utf-8")
        self.run_main("bundle-import", stdin=block)
        imported = self.reserves()["phone"]
        # Тот же пакет ещё раз: резерв тот же, и сообщения о замене нет.
        code, _out, err = self.run_main("bundle-import", stdin=block)
        self.assertEqual(code, 0, err)
        self.assertNotIn("заменены", err)
        stale = json.loads(json.dumps(imported))
        stale[0]["settings"]["id"] = str(uuid.UUID(int=99))
        self.ns["save_stored_reserves"]({"phone": stale + json.loads(json.dumps(imported))})
        code, _out, err = self.run_main("bundle-import", stdin=block)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.reserves()["phone"], imported)
        self.assertIn("Прежние резервы заменены резервом из пакета: phone", err)

    def test_damaged_or_foreign_block_changes_nothing(self) -> None:
        block = self.bundle("phone", "Panel")
        lines = block.strip().splitlines()
        damaged = "\n".join(lines[:2] + lines[3:]) if len(lines) > 3 else block.replace(lines[1][:4], "!!!!")
        own = Cascade(methodName="run")
        own.setUp()
        self.addCleanup(own.doCleanups)
        own_code, own_block, _ = own.run_main("bundle", "phone")
        self.assertEqual(own_code, 0)
        foreign = dict(block_document(block), kind="other")
        # За целым JSON - пробелы сверх предела распаковки: первый мегабайт
        # читается как JSON, но распакован блок не до конца.
        padded = json.dumps(block_document(block)).encode() + b" " * (2 * 1048576)
        cases = ((damaged, "повреждён при копировании"), ("нет блока", "Блок пакета не найден"),
                 (self.ns["encode_bundle"](foreign), "Это не пакет резервов"),
                 (lines[0] + "\n" + base64.b64encode(zlib.compress(padded, 9)).decode() + "\n" + lines[-1],
                  "повреждён при копировании"),
                 (own_block, "выдан этим же FRONT"))
        before = self.state_file.read_bytes()
        for text, message in cases:
            with self.subTest(message=message):
                code, _out, err = self.run_main("bundle-import", "--open", stdin=text.encode("utf-8"))
                self.assertEqual(code, 2)
                self.assertIn(message, err)
        self.assertEqual(self.state_file.read_bytes(), before)
        self.assertEqual(self.reserves(), {})
        self.assertEqual(self.tokens(), {})
        self.assertEqual(self.restarts, 0)

    def recoded(self, block: str, change: object) -> str:
        """Тот же пакет с изменённым профилем: так его мог бы составить кто-то другой."""
        document = block_document(block)
        for profile in document["profiles"].values():
            change(profile)
        return self.ns["encode_bundle"](document)

    def test_reserve_that_does_not_build_a_profile_is_refused_before_any_change(self) -> None:
        block = self.bundle("phone", "Panel")
        cases = (
            (self.recoded(block, lambda profile: profile["streamSettings"].update(sockopt="не объект")),
             "не собирается профиль"),
            (self.recoded(block, lambda profile: profile.update(padding="x" * 300000)), "слишком большой"),
            (self.recoded(block, lambda profile: profile["settings"].update(address="[edge](https://edge)")),
             "испорчен при копировании"),
        )
        for pasted, message in cases:
            with self.subTest(message=message):
                code, _out, err = self.run_main("bundle-import", "--open", stdin=pasted.encode("utf-8"))
                self.assertEqual(code, 2)
                self.assertIn(message, err)
                self.assertIn("Ничего не изменено", err)
        self.assertEqual(self.names(), ["phone", "tablet"])
        self.assertEqual(self.reserves(), {})
        self.assertEqual(self.tokens(), {})
        self.assertEqual(self.restarts, 0)

    def test_report_names_the_reserve_cascade_of_every_device(self) -> None:
        block = self.bundle("phone", "Panel")
        code, _out, err = self.run_main("bundle-import", stdin=block.encode("utf-8"))
        self.assertEqual(code, 0, err)
        self.assertIn(f"Резервный каскад в подписках этих устройств: {RESERVE_EDGE}; пакет выдан 0 мин назад.", err)
        code, out, err = self.run_main("subscription", "phone", "Panel", style="fancy")
        self.assertEqual(code, 0, err)
        self.assertRegex(out, rf"Panel\s+AUTO, MAIN, RESERVE\s+{RESERVE_EDGE}")

    def test_import_succeeds_when_every_link_was_already_downloaded(self) -> None:
        block = self.bundle("phone", "tablet").encode("utf-8")
        self.run_main("bundle-import", "--open", "2", stdin=block)
        for token in self.tokens().values():
            self.set_window(token, used_at=1_700_000_000, address="198.51.100.9")
        code, _out, err = self.run_main("bundle-import", "--open", "2", stdin=block)
        self.assertEqual(code, 0, err)
        self.assertIn("Ссылка phone не открыта: уже скачана", err)
        self.assertIn("Ссылка tablet не открыта: уже скачана", err)
        # А subscription, которая ничего не открыла, - неудача, как и раньше.
        code, _out, _err = self.run_main("subscription", "phone", "tablet", "--open", "2")
        self.assertEqual(code, 1)

    def test_rerun_after_a_partial_failure_completes_without_a_second_restart(self) -> None:
        block = self.bundle("phone", "Mobile_phone", "Panel").encode("utf-8")
        original = self.ns["links_for"]

        def broken(*_arguments: object) -> None:
            raise OSError("диск")

        self.ns["links_for"] = broken
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(OSError):
            self.run_main("bundle-import", "--open", "24", stdin=block)
        # Созданные пользователи и резервы остаются: повтор того же пакета доделывает остальное.
        self.assertEqual(self.names(), ["phone", "tablet", "Mobile_phone", "Panel"])
        self.assertEqual(sorted(self.reserves()), ["Mobile_phone", "Panel", "phone"])
        self.ns["links_for"] = original
        code, out, err = self.run_main("bundle-import", "--open", "24", stdin=block)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.restarts, 1)
        self.assertEqual(len(out.splitlines()), 3)
        self.assertNotIn("Созданы пользователи", err)

    def test_open_hours_are_checked_before_any_change(self) -> None:
        code, _out, err = self.run_main("bundle-import", "--open", "25", stdin=self.bundle("Panel").encode("utf-8"))
        self.assertEqual(code, 2)
        self.assertIn("от 1 до 24", err)
        self.assertEqual(self.names(), ["phone", "tablet"])

    def test_pasted_block_is_read_up_to_the_end_line(self) -> None:
        block = self.bundle("phone")
        fake = _TtyInput(io.StringIO(block + "этого уже не читаем\n"))
        err = io.StringIO()
        with mock.patch.object(sys, "stdin", fake), contextlib.redirect_stderr(err), \
                mock.patch.dict(os.environ, {"KALIMERA_REPORT_STYLE": "plain"}), mock.patch("termios.tcflush") as flush:
            text = self.ns["read_bundle_text"]()
        self.assertEqual(text, block)
        # Строка после END не прочитана, а остаток ввода терминала очищен:
        # оболочка не выполнит его после выхода команды.
        self.assertEqual(fake.read_lines, len(block.splitlines()))
        flush.assert_called_once()
        self.assertIn("от строки BEGIN до строки END", err.getvalue())


class PreviewRealNginxTests(site.RealNginxTests):
    """Одноразовая ссылка на настоящем nginx: превью мессенджера её не забирает.

    Мессенджер, получив ссылку, скачивает её со своего сервера раньше
    устройства. Такой запрос получает 404 до привратника, и единственное
    скачивание остаётся устройству.
    """

    # Проверки сайта уже идут в test_front_site: здесь только одноразовая ссылка.
    test_probe_sees_a_working_site = None
    test_xhttp_path_still_reaches_the_backend = None
    test_without_the_site_the_answer_is_the_old_404 = None
    test_alpn_offers_http2 = None

    def start_with_link(self) -> tuple:
        token = "T" * 43
        opened = Path(tempfile.mkdtemp(dir=self.base))
        (opened / token).write_text('[{"remarks": "MAIN"}]', encoding="utf-8")
        asked: list = []

        class Gate(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - имя задано http.server
                asked.append((self.path, self.headers.get("User-Agent")))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *arguments: object) -> None:
                return

        gate_port = site.free_port()
        gate = http.server.ThreadingHTTPServer(("127.0.0.1", gate_port), Gate)
        threading.Thread(target=gate.serve_forever, daemon=True).start()
        self.addCleanup(gate.server_close)
        self.addCleanup(gate.shutdown)
        original = site.nginx_config
        values = {"front_tunnel_subscription_active": True,
                  "front_tunnel_subscription_listen_port": site.free_port(),
                  "front_tunnel_subscription_dir": str(opened), "front_tunnel_subscription_open_dir": str(opened),
                  "front_tunnel_subscription_gate_port": gate_port,
                  "front_tunnel_subscription_headers": {"profile-title": "Kalimera PRO"}}
        with mock.patch.object(site, "nginx_config", lambda with_site, **rest: original(with_site, **values, **rest)):
            port, _plain = self.start(site=True)
        return port, token, asked

    def test_messenger_preview_gets_404_and_the_device_still_gets_the_link(self) -> None:
        port, token, asked = self.start_with_link()
        for agent in ("TelegramBot (like TwitterBot)", "WhatsApp/2.23.20.0", "facebookexternalhit/1.1 Facebot",
                      "vkShare; +http://vk.com/dev/Share", "Mozilla/5.0 (compatible; YandexBot/3.0)",
                      "Mozilla/5.0 (Windows NT 10.0) Discordbot/2.0", "Viber/20.0"):
            with self.subTest(agent=agent):
                status, _headers, _body = self.fetch(port, f"/{token}", headers={"User-Agent": agent})
                self.assertEqual(status, 404)
        self.assertEqual(asked, [], "привратник превью не видел: скачивание не израсходовано")
        status, headers, body = self.fetch(port, f"/{token}", headers={"User-Agent": "Happ/3.2.1/ios"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), [{"remarks": "MAIN"}])
        self.assertEqual(headers["profile-title"], "base64:S2FsaW1lcmEgUFJP")
        self.assertEqual(asked, [(f"/{token}", None)], "заголовки клиента до привратника не доходят")

    def test_client_apps_are_not_mistaken_for_previews(self) -> None:
        port, token, asked = self.start_with_link()
        clients = ("Happ/3.2.1/ios", "v2rayNG/1.9.16", "HiddifyNext/2.5.7 (android) like ClashMeta v2ray sing-box",
                   "Streisand/1.6.30", "SFA/1.11.0 (Android 14)", "SFI/1.11.0 (iOS 18.1)",
                   "ClashMetaForAndroid/2.11.1.Meta", "mihomo/1.18.10", "clash-verge/v2.0.3",
                   "Shadowrocket/2070 CFNetwork/1568.200.51 Darwin/24.1.0", "Karing/1.0.37.511",
                   "NekoBox/Android/1.3.4 (Prefer ClashMeta Format)", "v2RayTun/5.15.65", "FoXray/3.1",
                   "okhttp/4.12.0", "Dart/3.5 (dart:io)", "")
        for agent in clients:
            with self.subTest(agent=agent):
                status, _headers, _body = self.fetch(port, f"/{token}", headers={"User-Agent": agent})
                self.assertEqual(status, 200)
        self.assertEqual(len(asked), len(clients))


class ChannelTests(unittest.TestCase):
    """Канал с ENTRY: вставленный пакет кончается строкой END, Ctrl+D не нужен."""

    def test_pasted_block_stops_at_the_end_line(self) -> None:
        ns = remote.program("front")
        data = b"-----BEGIN KALIMERA VLESS RESERVES-----\nQUJD\n-----END KALIMERA VLESS RESERVES-----\nlater\n"
        fake = types.SimpleNamespace(buffer=io.BytesIO(data), isatty=lambda: True, fileno=lambda: 0)
        with mock.patch.object(sys, "stdin", fake), contextlib.redirect_stderr(io.StringIO()), \
                mock.patch("termios.tcflush") as flush:
            self.assertEqual(ns["read_pasted_block"](), data[:data.index(b"later")])
        self.assertEqual(fake.buffer.tell(), data.index(b"later"))
        flush.assert_called_once()


if __name__ == "__main__":
    unittest.main()
