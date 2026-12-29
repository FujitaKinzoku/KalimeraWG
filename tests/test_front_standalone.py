"""Отдельный запуск playbooks/front.yml: им заканчивается восстановление FRONT.

Когда CDN дошёл до нового сервера, установщик возвращает FRONT к обычному
состоянию и применяет front.yml без site.yml. Полный deploy держит в памяти
запуска сведения других серверов; отдельному запуску взять их было неоткуда:

- роль front останавливалась на проверке «ENTRY подготовлен для FRONT-релея»:
  ключ REALITY и UUID роль sing_box публикует только внутри site.yml;
- роль runtime_secrets записала бы known_hosts без ключей соседей: их собирает
  только отдельный play site.yml. FRONT не получил бы вторую долю ключа и не
  открыл бы хранилище секретов после перезагрузки.

Сценарий, задачи ролей и шаблоны настоящие, их выполняет Ansible на этом
компьютере. Подставные - владелец файлов, программы сервера и остальные роли.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

import yaml

import test_audit_medium_plays as plays_base
import test_front_restore as restore_base

ROOT = Path(__file__).parents[1]
deploy = restore_base.deploy
ENTRY_CHECK = "Проверка: ENTRY подготовлен для FRONT-релея"
ENTRY_READ = "Чтение параметров ENTRY, нужных FRONT-релею"
MATERIAL = {
    "public.key": "PUBLIC-KEY-OF-THE-STAND\n",
    "short_id": "0123abcd\n",
    "client_uuid": "11111111-1111-4111-8111-111111111111\n",
    "front_client_uuid": "22222222-2222-4222-8222-222222222222\n",
}


def cross_host_names(relative: str) -> set[str]:
    """Какие переменные ENTRY читает файл роли через hostvars."""
    text = (ROOT / relative).read_text(encoding="utf-8")
    return set(re.findall(r"hostvars\[groups\['entry'\]\[0\]\]\.([a-z0-9_]+)", text))


def published_facts(relative: str) -> set[str]:
    """Что задачи файла оставляют в памяти запуска."""
    names: set[str] = set()
    for item in plays_base.reliability_base.tasks_of(plays_base.document(relative)):
        names |= set(item.get("ansible.builtin.set_fact") or {})
    return names


class FrontStand(plays_base.StandCase):
    """front.yml целиком, кроме ролей: вместо них - названные задачи роли front."""

    def setUp(self) -> None:
        super().setUp()
        self.state = self.work / "reality"
        self.state.mkdir()
        for name, content in MATERIAL.items():
            (self.state / name).write_text(content, encoding="utf-8")
        self.override = self.work / "reality-dest.json"
        self.facts = self.work / "facts.json"
        self.entry = {
            "awg_node_role": "entry", "entry_public_endpoint": "198.51.100.10",
            "reality_fallback_enabled": True, "front_backend_enabled": True, "front_relay_enabled": True,
            "reality_fallback_dest": "mask.example", "reality_fallback_dest_port": 443,
        }
        self.write_inventory()

    def write_inventory(self) -> None:
        self.write_yaml("inventory.yml", {"all": {
            "vars": {"ansible_connection": "local", "ansible_python_interpreter": sys.executable},
            "children": {
                "entry": {"hosts": {"entry-main": None}, "vars": self.entry},
                "exit": {"hosts": {"exit-main": None}},
                "front": {"hosts": {"front-main": None}, "vars": {"awg_node_role": "front", "front_relay_enabled": True}},
            },
        }})

    def front(self, **values: object) -> int:
        """Выполнить front.yml; роль front - до чтения параметров ENTRY включительно."""
        integrity = self.tool("awg-managed-integrity", f'echo "integrity $1" >> {self.log}\n')
        secretctl = self.tool("kalimera-secretctl", f'echo "$1" >> {self.log}\necho changed\n')
        role = plays_base.stand(plays_base.top_tasks("roles/front/tasks/main.yml", ENTRY_CHECK, ENTRY_READ))
        names = list(role[1]["ansible.builtin.set_fact"])
        seen = {"name": "Что роль front узнала об ENTRY", "ansible.builtin.copy": {
            "dest": str(self.facts), "mode": "0600",
            "content": "{{ {" + ", ".join(f"'{name}': {name}" for name in names) + "} | to_json }}"}}
        mark = {"name": "Роли (подставные)", "ansible.builtin.shell":
                "if test -e {{ kalimera_deploy_marker_path }}; then echo roles-under-the-mark; "
                "else echo roles-without-the-mark; fi >> {{ stand_log }}"}
        result = []
        for play in copy.deepcopy(plays_base.document("playbooks/front.yml")):
            # Из подготовки остаётся отметка идущего deploy: остальному нужен сервер.
            play["pre_tasks"] = plays_base.stand([
                item for item in play.get("pre_tasks", []) if "kalimera_deploy_marker_path" in str(item)])
            if play["hosts"] == "front":
                play["tasks"] = [mark, *role, seen, plays_base.STOP]
                play["post_tasks"] = plays_base.stand(json.loads(
                    json.dumps(play["post_tasks"]).replace("/usr/local/sbin/awg-managed-integrity", integrity)))
                del play["roles"]
            result.append(play)
        variables = {
            "awg_adoption_mode": "apply", "runtime_secrets_enabled": True, "runtime_secrets_ctl_path": secretctl,
            "kalimera_deploy_marker_path": str(self.work / "deploy.active"),
            "reality_fallback_state_dir": str(self.state),
            "sing_box_reality_dest_override_path": str(self.override), **values,
        }
        with mock.patch.dict("os.environ", {"ANSIBLE_ROLES_PATH": str(ROOT / "roles")}):
            return self.run_book(self.write_yaml("front.yml", result), **variables)


class FrontPlaybookLearnsAboutEntryItself(FrontStand):
    """Без site.yml параметры REALITY читаются с ENTRY в том же запуске."""

    def test_front_gets_everything_it_needs_from_entry(self) -> None:
        self.assertEqual(self.front(), 0, self.output)
        seen = json.loads(self.facts.read_text(encoding="utf-8"))
        self.assertEqual(
            (seen["front_entry_address"], seen["front_entry_reality_dest"], int(seen["front_entry_reality_port"])),
            ("198.51.100.10", "mask.example", 443))
        self.assertEqual(
            (seen["front_entry_reality_public_key"], seen["front_entry_reality_short_id"],
             seen["front_entry_reality_client_uuid"], seen["front_entry_reality_front_client_uuid"]),
            tuple(value.strip() for value in MATERIAL.values()))

    def test_mask_changed_on_entry_is_kept(self) -> None:
        # reality-dest-switch после deploy: в inventory прежний сайт, на ENTRY - новый.
        self.override.write_text(json.dumps({"dest": "other.example", "dest_port": 8443}), encoding="utf-8")
        self.assertEqual(self.front(), 0, self.output)
        self.assertEqual(json.loads(self.facts.read_text(encoding="utf-8"))["front_entry_reality_dest"], "other.example")

    def test_entry_without_the_relay_is_named_before_any_change(self) -> None:
        self.entry["front_relay_enabled"] = False
        self.write_inventory()
        self.assertNotEqual(self.front(), 0)
        self.assertIn("примените deploy на entry перед front", " ".join(self.output.split()))
        self.assertFalse(self.facts.exists())

    def test_entry_that_was_never_deployed_is_named_without_secrets(self) -> None:
        # На ENTRY ещё нет файлов REALITY. Чтение скрывает свой вывод (no_log), и без
        # отдельной проверки причина отказа осталась бы неизвестной.
        (self.state / "public.key").unlink()
        self.assertNotEqual(self.front(), 0)
        output = " ".join(self.output.split())
        self.assertIn("На ENTRY нет ключей и идентификаторов REALITY", output)
        self.assertIn("kalimera-deploy --resume", output)
        for value in MATERIAL.values():
            self.assertNotIn(value.strip(), self.output)
        self.assertEqual(self.journal(), [], "FRONT не тронут")

    def test_plan_mode_does_not_touch_entry(self) -> None:
        (self.state / "public.key").unlink()
        self.front(awg_adoption_mode="audit")
        self.assertNotIn("На ENTRY нет ключей", self.output)

    def test_every_fact_the_role_takes_from_entry_is_published(self) -> None:
        # Новый параметр ENTRY, который роль front прочитает из памяти запуска, обязан
        # появиться и в чтении перед отдельным запуском.
        site = published_facts("roles/sing_box/tasks/main.yml")
        for relative in ("roles/front/tasks/main.yml", "roles/front/tasks/client-export-update.yml"):
            needed = cross_host_names(relative) & site
            self.assertGreater(len(needed), 5, relative)
            self.assertEqual(needed - published_facts("roles/sing_box/tasks/front-export-facts.yml"), set(), relative)


class FrontPlaybookKeepsTheStoreWhole(FrontStand):
    """Хранилище секретов: пакет обновляется, ключи соседей остаются на месте."""

    KNOWN = ("[198.51.100.10]:56777 ssh-ed25519 AAAAentry\n"
             "[203.0.113.20]:56777 ssh-ed25519 AAAAexit\n")

    def test_changes_are_sealed_under_the_deploy_mark(self) -> None:
        self.assertEqual(self.front(), 0, self.output)
        self.assertEqual(self.journal(), ["roles-under-the-mark", "seal", "integrity seal"], self.output)
        self.assertFalse((self.work / "deploy.active").exists(), "отметка снята последней задачей")

    def test_server_without_the_store_is_not_an_error(self) -> None:
        self.assertEqual(self.front(runtime_secrets_ctl_path=str(self.work / "absent")), 0, self.output)
        self.assertEqual(self.journal(), ["roles-under-the-mark", "integrity seal"], self.output)

    def test_stopped_run_names_what_clears_the_mark(self) -> None:
        self.assertNotEqual(self.front(stand_fail=True), 0)
        self.assertTrue((self.work / "deploy.active").exists())
        self.assertIn("playbooks/cleanup.yml", (ROOT / "playbooks/front.yml").read_text(encoding="utf-8"))

    def known_hosts(self, prepared: bool) -> str:
        """Что роль runtime_secrets записала бы в known_hosts FRONT; prepared - после play с ключами узлов."""
        path = self.work / "known_hosts"
        path.write_text(self.KNOWN, encoding="utf-8")
        task = plays_base.top_tasks("roles/runtime_secrets/tasks/main.yml",
                                    "Установка проверенных host keys держателей долей")[0]
        body = copy.deepcopy(task)
        for key in ("owner", "group"):
            body["ansible.builtin.template"].pop(key)
        body["ansible.builtin.template"]["src"] = str(ROOT / "roles/runtime_secrets/templates/known_hosts.j2")
        keys = {"name": "Ключи узлов", "hosts": "entry:exit", "gather_facts": False, "tasks": [{
            "name": "Ключ узла", "ansible.builtin.set_fact": {
                "runtime_secrets_ssh_host_public_key":
                    "{{ 'ssh-ed25519 AAAA' ~ ('entry' if 'entry' in inventory_hostname else 'exit') }}"}}]}
        book = self.write_yaml("known.yml", ([keys] if prepared else []) + [
            {"name": "FRONT", "hosts": "front", "gather_facts": False, "tasks": [body]}])
        inventory = yaml.safe_load((self.work / "inventory.yml").read_text(encoding="utf-8"))
        for group, host, address in (("entry", "entry-main", "198.51.100.10"), ("exit", "exit-main", "203.0.113.20")):
            inventory["all"]["children"][group]["hosts"][host] = {
                "runtime_secrets_advertise_ipv4": address, "ssh_listen_port": 56777}
        self.write_yaml("inventory.yml", inventory)
        self.assertEqual(self.run_book(book, runtime_secrets_known_hosts_path=str(path), runtime_secrets_enabled=True,
                                       runtime_secrets_peer_inventory_hosts=["entry-main", "exit-main"]), 0, self.output)
        path.chmod(0o600)
        return path.read_text(encoding="utf-8")

    def test_role_without_the_peer_keys_would_empty_known_hosts(self) -> None:
        # Почему роли runtime_secrets нет в отдельном запуске: шаблон знает ключ узла
        # только из памяти запуска.
        self.assertEqual(self.known_hosts(prepared=True), self.KNOWN)
        self.assertEqual(self.known_hosts(prepared=False).strip(), "")

    def test_no_playbook_applies_the_role_without_the_peer_keys(self) -> None:
        applied = 0
        for path in sorted((ROOT / "playbooks").glob("*.yml")):
            collected = False
            for play in yaml.safe_load(path.read_text(encoding="utf-8")) or []:
                if play.get("hosts") == "all" and "runtime_secrets_ssh_host_public_key" in str(play.get("tasks")):
                    collected = True
                if "runtime_secrets" in plays_base.play_roles(play):
                    applied += 1
                    self.assertTrue(collected, f"{path.name}: known_hosts остался бы без ключей соседей")
        self.assertEqual(applied, 1)


class RestoreEndsWithFrontPlaybook(restore_base.FrontCase):
    """Последний шаг установщика после восстановления FRONT."""

    def setUp(self) -> None:
        super().setUp()
        for path in (self.entry_path, self.front_path):
            document = deploy.load_yaml(path)
            document["front_replacement_state"] = "restored"
            deploy.yaml_write(path, document)
        entry = deploy.load_yaml(self.entry_path)
        entry["front_public_ipv4"] = restore_base.NEW
        deploy.yaml_write(self.entry_path, entry)
        self.operation = deploy.cascade_state.Operation()
        self.operation.begin(["--resume", "--restore-front"], ROOT, self.production, self.state_root)
        self.operation.site_applied(self.operation.revision())
        self.addCleanup(self.operation.finish, "ok")

    def finish(self, reached: bool | None, broken: str = "") -> list[tuple[str, dict | None]]:
        calls: list[tuple[str, dict | None]] = []

        def ansible(_repo, _hosts, _vault, playbook, variables=None) -> None:
            calls.append((playbook, variables))
            if playbook == broken:
                raise SystemExit("playbook остановился")

        with mock.patch.object(deploy, "ansible", ansible), \
                mock.patch.object(deploy, "cdn_reaches_front", lambda *_args: reached), \
                mock.patch.object(deploy, "FRONT_CDN_WAIT_SECONDS", 0), \
                mock.patch.object(deploy.cascade_state, "OPERATION", self.operation), \
                contextlib.redirect_stdout(io.StringIO()):
            deploy.finish_front_restore(ROOT, self.production, self.hosts_path, self.vault_password, {"ключ": "значение"})
        return calls

    def applied(self) -> bool:
        return deploy.cascade_state.inventory_is_applied(
            self.state_root, deploy.cascade_state.inventory_digest(self.production))

    def test_front_is_refreshed_and_the_cascade_stays_applied(self) -> None:
        self.assertEqual(self.finish(True), [
            ("playbooks/front.yml", {"ключ": "значение"}), ("playbooks/verify.yml", None)])
        self.assertFalse(deploy.front_restored(self.production))
        # Раньше inventory после этого шага считался неприменённым, и запуск без
        # недоступного сервера (--skip-unreachable) отказывал до следующего deploy.
        self.assertTrue(self.applied())

    def test_cdn_on_the_old_address_changes_nothing(self) -> None:
        self.assertEqual(self.finish(False), [])
        self.assertTrue(deploy.front_restored(self.production))
        self.assertTrue(self.applied())

    def test_usual_cascade_is_left_alone(self) -> None:
        for path in (self.entry_path, self.front_path):
            document = deploy.load_yaml(path)
            document["front_replacement_state"] = "active"
            deploy.yaml_write(path, document)
        self.assertEqual(self.finish(True), [])

    def test_front_that_was_not_refreshed_is_not_applied(self) -> None:
        with self.assertRaises(SystemExit):
            self.finish(True, broken="playbooks/front.yml")
        self.assertFalse(self.applied())

    def test_failed_check_of_the_cascade_is_not_applied(self) -> None:
        with self.assertRaises(SystemExit):
            self.finish(True, broken="playbooks/verify.yml")
        self.assertFalse(self.applied())


class FrontPlaybookIsWired(unittest.TestCase):
    def test_entry_is_read_before_front_is_changed(self) -> None:
        plays = plays_base.document("playbooks/front.yml")
        self.assertEqual([play["hosts"] for play in plays], ["entry", "front"])
        self.assertTrue(all(play["any_errors_fatal"] for play in plays))
        # На ENTRY - только чтение: ни ролей, ни других задач.
        self.assertNotIn("roles", plays[0])
        self.assertIn("front-export-facts.yml", str(plays[0]))


if __name__ == "__main__":
    unittest.main()
