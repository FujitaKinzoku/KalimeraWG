"""Допуск нового адреса ENTRY на EXIT и FRONT: команда entry-address.

Облако меняет публичный адрес ENTRY целиком: прежний пропадает сразу, а новый
виден только после смены. EXIT и FRONT принимают ключи ENTRY лишь с прежнего
адреса, поэтому новый допускает владелец своим ключом. Здесь проверяется, что
команда меняет только два ключа ENTRY, исключение Fail2Ban и правило SSH в UFW,
что повтор, отмена и неполный допуск безопасны и что deploy допуск не отменяет.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import jinja2
import yaml

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "roles" / "operations" / "templates" / "entry-address.py.j2"
PLAYBOOK = shutil.which("ansible-playbook")

OLD, NEW, NEXT = "8.8.8.8", "9.9.9.9", "1.1.1.1"
EXIT_ADDRESS, FRONT_ADDRESS, TUNNEL = "8.8.4.4", "149.112.112.112", "10.20.0.1"
MANAGEMENT, SHARE = "AAAAMANAGEMENTKEY", "AAAASHAREKEY"
OWNER_LINE = f'from="{OLD}" ssh-ed25519 AAAAOWNERKEY owner@{OLD}\n'
KEYS = (
    "# ключи администратора\n"
    + OWNER_LINE
    + f'from="{OLD},{TUNNEL}",no-agent-forwarding,no-pty ssh-ed25519 {MANAGEMENT} kalimera\n'
    + "# BEGIN KALIMERAWG RUNTIME SHARE EXCHANGE\n"
    + f'from="{EXIT_ADDRESS}",restrict,command="/usr/bin/sudo -n export get-share c" ssh-ed25519 AAAAPEER peer\n'
    + f'from="{OLD}",restrict,command="/usr/bin/sudo -n export get-share c" ssh-ed25519 {SHARE} entry\n'
    + "# END KALIMERAWG RUNTIME SHARE EXCHANGE\n"
)


def program_text(**overrides: object) -> str:
    """Шаблон команды, как его готовит роль operations на EXIT."""
    environment = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True, trim_blocks=True)
    environment.filters["bool"] = lambda value: value is True or str(value).lower() in ("true", "yes", "1")
    environment.filters["to_json"] = lambda value: json.dumps(value, ensure_ascii=False)
    files = {"/keys/orchestrator.pub": f"ssh-ed25519 {MANAGEMENT} kalimera"}
    values = {
        "awg_node_role": "exit", "ansible_port": 56777, "ssh_listen_port": 56777, "exit_wan_interface": "ens3",
        "ansible_ssh_private_key_file": "/keys/orchestrator", "runtime_secrets_enabled": True,
        "runtime_secrets_peer_inventory_hosts": ["entry", "front"],
        "vault_runtime_exchange_public_keys": {"entry": f"ssh-ed25519 {SHARE} kalimerawg-share-exchange"},
        "groups": {"entry": ["entry"], "exit": ["exit"], "front": ["front"]},
        "hostvars": {"entry": {"ansible_connection": "local", "ansible_host": OLD},
                     "exit": {"ansible_host": EXIT_ADDRESS}, "front": {"ansible_host": FRONT_ADDRESS}},
        "lookup": lambda _plugin, name, errors="strict": files.get(name),
    }
    values.update(overrides)
    return environment.from_string(TEMPLATE.read_text(encoding="utf-8")).render(**values)


def load(**overrides: object) -> dict:
    namespace: dict = {"__name__": "entry_address_under_test"}
    exec(compile(program_text(**overrides), "entry-address", "exec"), namespace)
    return namespace


@unittest.skipIf(os.name == "nt", "команда работает на серверах Linux")
class ProgramConfigTests(unittest.TestCase):
    def blobs(self, **overrides: object) -> list[str]:
        return [key["blob"] for key in load(**overrides)["CONFIG"]["keys"]]

    def test_both_entry_keys_are_known_when_entry_is_the_controller(self) -> None:
        self.assertEqual(self.blobs(), [MANAGEMENT, SHARE])

    def test_a_separate_controller_keeps_its_own_key(self) -> None:
        # Ключ управления закреплён за адресом контроллера, а он не менялся.
        hosts = {"entry": {"ansible_connection": "ssh", "ansible_host": OLD}, "exit": {}, "front": {}}
        self.assertEqual(self.blobs(hostvars=hosts), [SHARE])

    def test_missing_parts_do_not_break_the_program(self) -> None:
        self.assertEqual(self.blobs(runtime_secrets_enabled=False), [MANAGEMENT])
        self.assertEqual(self.blobs(ansible_ssh_private_key_file="/keys/absent"), [SHARE])
        self.assertEqual(self.blobs(runtime_secrets_peer_inventory_hosts=["front"]), [MANAGEMENT])
        self.assertEqual(self.blobs(groups={}, hostvars={}), [])

    def test_ssh_ports_are_listed_once(self) -> None:
        self.assertEqual(load()["CONFIG"]["ports"], [56777])
        self.assertEqual(load(ansible_port=22)["CONFIG"]["ports"], [22, 56777])


@unittest.skipIf(os.name == "nt", "команда работает на серверах Linux")
class CommandTests(unittest.TestCase):
    """Команда целиком; Fail2Ban и UFW подставные и записывают свои вызовы."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.keys = self.root / "authorized_keys"
        self.keys.write_text(KEYS, encoding="utf-8")
        self.keys.chmod(0o600)
        self.jail = self.root / "zz-awg-sshd.local"
        self.jail.write_text("[sshd]\n", encoding="utf-8")
        self.extra = self.root / "zzz-extra.local"
        self.state = self.root / "entry-address.json"
        self.log = self.root / "calls"
        self.rules = self.root / "ufw-rules"
        self.program = load()
        self.program["CONFIG"].update(
            authorized_keys=str(self.keys), state=str(self.state), jail=str(self.jail), jail_extra=str(self.extra),
            fail2ban_client=str(self.tool("fail2ban-client")), ufw=str(self.firewall()))
        self.program["FIREWALL_PAUSE"] = 0
        # От root тест выполняется только на стенде: пользователя kalimera здесь нет.
        self.program["as_admin"] = contextlib.nullcontext

    def tool(self, name: str, body: str = "") -> Path:
        path = self.root / name
        path.write_text(f'#!/bin/sh\necho "{name} $*" >>"{self.log}"\n{body}\n', encoding="utf-8")
        path.chmod(0o755)
        return path

    def firewall(self, before: str = "") -> Path:
        """Подставной UFW: хранит правила в файле в том виде, в каком их выводит ufw show added."""
        return self.tool("ufw", f"""rules="{self.rules}"
touch "$rules"
{before}
case "$*" in
"show added") cat "$rules" ;;
prepend*) shift; {{ echo "ufw $*"; cat "$rules"; }} >"$rules.new"; mv "$rules.new" "$rules" ;;
*delete*) shift 2; grep -vE "^ufw $*( comment |$)" "$rules" >"$rules.new"; mv "$rules.new" "$rules" ;;
esac""")

    def run_command(self, *arguments: str) -> tuple[int, str, str]:
        self.log.write_text("", encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        real = os.geteuid
        os.geteuid = lambda: 0
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = self.program["main"](list(arguments))
        finally:
            os.geteuid = real
        return code, out.getvalue(), err.getvalue()

    def calls(self) -> list[str]:
        return self.log.read_text(encoding="utf-8").splitlines()

    def text(self) -> str:
        return self.keys.read_text(encoding="utf-8")

    def assert_untouched(self) -> None:
        self.assertEqual(self.text(), KEYS)
        self.assertEqual(self.calls(), [])
        self.assertFalse(self.extra.exists())
        self.assertFalse(self.state.exists())

    def test_allow_adds_the_address_to_the_two_entry_keys_only(self) -> None:
        code, out, err = self.run_command("allow", NEW)
        self.assertEqual((code, err), (0, ""))
        expected = KEYS.replace(f'from="{OLD},{TUNNEL}",', f'from="{OLD},{TUNNEL},{NEW}",')
        expected = expected.replace(f'from="{OLD}",restrict', f'from="{OLD},{NEW}",restrict')
        self.assertEqual(self.text(), expected)
        self.assertIn(OWNER_LINE, self.text())
        self.assertEqual(self.keys.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(self.state.read_text(encoding="utf-8"))["address"], NEW)
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o600)
        self.assertIn(f"Итог: EXIT принимает ENTRY с {NEW}.", out)
        self.assertEqual(self.calls(), [
            "fail2ban-client -t", "fail2ban-client ping", f"fail2ban-client set sshd addignoreip {NEW}",
            f"fail2ban-client set sshd unbanip {NEW}",
            "ufw show added",
            f"ufw prepend allow in on ens3 proto tcp from {NEW} to any port 56777 comment "
            "Временный допуск нового адреса ENTRY",
            "ufw show added",
        ])
        self.assertIn(f"[sshd]\nignoreip = %(known/ignoreip)s {NEW}\n", self.extra.read_text(encoding="utf-8"))
        # Временных файлов рядом с ключами не остаётся.
        self.assertEqual([path.name for path in self.root.iterdir() if path.name.startswith(".")], [])

    def test_a_repeat_changes_nothing_more(self) -> None:
        self.run_command("allow", NEW)
        after = self.text()
        self.assertEqual(self.run_command("allow", NEW)[0], 0)
        self.assertEqual(self.text(), after)

    def test_a_second_address_replaces_the_temporary_one(self) -> None:
        self.run_command("allow", NEW)
        self.assertEqual(self.run_command("allow", NEXT)[0], 0)
        self.assertEqual(self.text().count(NEW), 0)
        self.assertIn(f'from="{OLD},{TUNNEL},{NEXT}"', self.text())
        self.assertIn(f"fail2ban-client set sshd delignoreip {NEW}", self.calls())
        self.assertIn(f"ufw --force delete allow in on ens3 proto tcp from {NEW} to any port 56777", self.calls())
        self.assertNotIn(NEW, self.extra.read_text(encoding="utf-8"))
        self.assertEqual(json.loads(self.state.read_text(encoding="utf-8"))["address"], NEXT)

    def test_a_replaced_address_is_remembered_until_it_is_gone(self) -> None:
        # UFW не убрал правило прежнего временного адреса: ни повтор, ни отмена не
        # должны о нём забыть.
        delete = f"ufw --force delete allow in on ens3 proto tcp from {NEW} to any port 56777"
        for finish in (("allow", NEXT), ("cancel",)):
            with self.subTest(finish=finish):
                self.firewall()
                self.run_command("allow", NEW)
                self.firewall('[ "$2" = delete ] && { echo busy >&2; exit 1; }')
                code, _out, err = self.run_command("allow", NEXT)
                self.assertEqual(code, 1)
                self.assertIn(f"UFW: правило для {NEW} не убрано: busy.", err)
                self.firewall()
                self.assertEqual(self.run_command(*finish)[0], 0)
                self.assertIn(delete, self.calls())
                self.run_command("cancel")
                self.assertEqual((self.text(), self.state.exists()), (KEYS, False))

    def test_an_interrupted_replacement_leaves_nothing_behind(self) -> None:
        self.run_command("allow", NEW)
        whole = self.program["change_fail2ban"]

        def interrupted(*_arguments: object) -> None:
            raise OSError("прервано")

        self.program["change_fail2ban"] = interrupted
        self.assertEqual(self.run_command("allow", NEXT)[0], 1)
        self.assertIn(NEW, self.text())
        self.program["change_fail2ban"] = whole
        self.assertEqual(self.run_command("allow", NEXT)[0], 0)
        self.assertNotIn(NEW, self.text())
        self.assertEqual(json.loads(self.state.read_text(encoding="utf-8"))["stale"], [])

    def test_cancel_returns_everything(self) -> None:
        self.run_command("allow", NEW)
        code, out, err = self.run_command("cancel")
        self.assertEqual((code, err), (0, ""))
        self.assertIn(f"временный допуск {NEW} отменён", out)
        self.assertEqual(self.text(), KEYS)
        self.assertFalse(self.extra.exists())
        self.assertFalse(self.state.exists())
        self.assertEqual(self.rules.read_text(encoding="utf-8"), "")
        self.assertEqual(self.calls(), [
            "ufw show added", f"ufw --force delete allow in on ens3 proto tcp from {NEW} to any port 56777",
            "ufw show added", "fail2ban-client ping", f"fail2ban-client set sshd delignoreip {NEW}"])
        self.assertIn("Временного допуска нет", self.run_command("cancel")[1])

    def test_cancel_never_locks_out_an_entry_that_has_moved(self) -> None:
        # deploy с нового адреса записал ключу управления только его, но до конца
        # не дошёл, и запись о допуске осталась.
        self.run_command("allow", NEW)
        moved = self.text().replace(f'from="{OLD},{TUNNEL},{NEW}"', f'from="{NEW},{TUNNEL}"')
        self.keys.write_text(moved, encoding="utf-8")
        code, _out, err = self.run_command("cancel")
        self.assertEqual(code, 1)
        self.assertIn(f"ENTRY уже переведён на {NEW}", err)
        self.assertEqual((self.text(), self.calls()), (moved, []))
        # Следующий allow, в том числе с опиской, тоже не отнимает у ENTRY этот адрес.
        code, out, _err = self.run_command("allow", NEXT)
        self.assertEqual(code, 0)
        self.assertIn(f"{NEW} остаётся: deploy уже записал ключу ENTRY этот адрес.", out)
        self.assertIn(f'from="{NEW},{TUNNEL},{NEXT}"', self.text())
        self.assertFalse(any("delete" in line or "delignoreip" in line for line in self.calls()))
        self.assertEqual(self.run_command("cancel")[0], 0)
        self.assertEqual(self.text(), moved)

    def test_the_current_address_needs_no_admission(self) -> None:
        code, out, _err = self.run_command("allow", OLD)
        self.assertEqual(code, 0)
        self.assertIn(f"EXIT уже принимает ключи ENTRY с {OLD}", out)
        self.assert_untouched()

    def test_wrong_addresses_change_nothing(self) -> None:
        for address in ("10.0.0.5", "127.0.0.1", "192.168.1.1", "100.64.0.1", "203.0.113.7", "224.0.0.1", "0.0.0.0",
                        "256.1.1.1", "9.9.9", "9.9.9.9/32", "2001:4860:4860::8888", "example.com", "",
                        EXIT_ADDRESS, FRONT_ADDRESS):
            with self.subTest(address=address):
                code, out, err = self.run_command("allow", address)
                self.assertEqual((code, out), (1, ""))
                self.assertTrue(err)
                self.assert_untouched()

    def test_a_server_without_entry_keys_is_left_alone(self) -> None:
        self.keys.write_text(OWNER_LINE, encoding="utf-8")
        code, _out, err = self.run_command("allow", NEW)
        self.assertEqual(code, 1)
        self.assertIn("нет ключей ENTRY", err)
        self.assertEqual((self.text(), self.calls(), self.state.exists()), (OWNER_LINE, [], False))

    def test_a_link_instead_of_the_key_file_is_refused(self) -> None:
        secret = self.root / "secret"
        secret.write_text(KEYS, encoding="utf-8")
        self.keys.unlink()
        self.keys.symlink_to(secret)
        self.assertEqual(self.run_command("allow", NEW)[0], 1)
        self.assertEqual(secret.read_text(encoding="utf-8"), KEYS)
        self.assertEqual(self.calls(), [])

    def test_a_failed_part_is_named_and_the_repeat_completes_it(self) -> None:
        self.firewall('[ "$1" = prepend ] && { echo "ERROR: problem running" >&2; exit 1; }')
        code, out, err = self.run_command("allow", NEW)
        self.assertEqual(code, 1)
        self.assertIn("UFW: правило не добавлено: problem running.", err)
        self.assertIn(f"повторите: entry-address allow {NEW}", err)
        self.assertNotIn("Итог", out)
        # Остальное сделано: ключи уже принимают новый адрес.
        self.assertEqual(self.text().count(NEW), 2)
        self.firewall()
        self.assertEqual(self.run_command("allow", NEW)[0], 0)
        self.assertTrue(any(line.startswith("ufw prepend") for line in self.calls()))
        self.firewall('echo "ERROR: You need to be root" >&2; exit 1')
        code, _out, err = self.run_command("allow", NEXT)
        self.assertEqual(code, 1)
        self.assertIn("UFW: правила не читаются: You need to be root.", err)

    def test_rules_lost_to_a_parallel_ufw_are_made_again(self) -> None:
        # ufw читает правила до блокировки: бан, поставленный Fail2Ban в ту же секунду,
        # записывает прежний набор поверх изменения.
        once = 'if [ {when} ] && [ ! -e "$rules.lost" ]; then : >"$rules.lost"; exit 0; fi'
        lost = self.root / "ufw-rules.lost"
        self.firewall(once.format(when='"$1" = prepend'))
        self.assertEqual(self.run_command("allow", NEW)[::2], (0, ""))
        self.assertTrue(lost.exists())
        self.assertIn(f"from {NEW} to any port 56777", self.rules.read_text(encoding="utf-8"))
        lost.unlink()
        self.firewall(once.format(when='"$2" = delete'))
        self.assertEqual(self.run_command("cancel")[::2], (0, ""))
        self.assertTrue(lost.exists())
        self.assertEqual(self.rules.read_text(encoding="utf-8"), "")

    def test_changes_that_never_stay_are_reported(self) -> None:
        self.firewall('[ "$1" = prepend ] && exit 0')
        code, out, err = self.run_command("allow", NEW)
        self.assertEqual(code, 1)
        self.assertIn("UFW: изменения не сохраняются", err)
        self.assertNotIn("Итог", out)
        self.assertEqual(sum(line.startswith("ufw prepend") for line in self.calls()), 5)

    def test_only_the_fail2ban_ban_of_the_new_address_is_lifted(self) -> None:
        # Правило бана вернулось после unbanip; запрет самого владельца не снимается.
        kept = [f"ufw reject from {NEXT} comment 'by Fail2Ban after 3 attempts against sshd'",
                "ufw limit in on ens3 to any port 56777 proto tcp comment 'Управляемый SSH'",
                f"ufw allow in on ens3 from {NEW} to any port 51820 proto udp", "ufw reject from 198.51.100.7"]
        ban = f"ufw reject from {NEW} to any comment 'by Fail2Ban after 3 attempts against sshd'"
        self.rules.write_text("\n".join([ban, *kept]) + "\n", encoding="utf-8")
        self.assertEqual(self.run_command("allow", NEW)[0], 0)
        rules = self.rules.read_text(encoding="utf-8").splitlines()
        self.assertEqual(rules[1:], kept)
        self.assertIn(f"allow in on ens3 proto tcp from {NEW} to any port 56777", rules[0])
        self.assertEqual(self.run_command("cancel")[0], 0)
        self.assertEqual(self.rules.read_text(encoding="utf-8").splitlines(), kept)

    def test_a_missing_share_key_is_reported(self) -> None:
        self.keys.write_text("".join(line for line in KEYS.splitlines(keepends=True) if SHARE not in line),
                             encoding="utf-8")
        code, out, err = self.run_command("allow", NEW)
        self.assertEqual(code, 1)
        self.assertIn("Ключ управления: принимается с", out)
        self.assertIn("Ключ выдачи доли хранилища: в", err)

    def test_settings_refused_by_fail2ban_do_not_stay(self) -> None:
        # Вывод настоящего Fail2Ban 1.0.2: причина стоит не в последней строке.
        self.tool("fail2ban-client", """[ "$1" = -t ] || exit 0
cat >&2 <<'END'
2026-12-28 17:08:32,870 fail2ban.configreader   [803]: WARNING 'allowipv6' not defined in 'Definition'
2026-12-28 17:08:32,870 fail2ban.jailreader     [803]: ERROR   Unable to read the filter 'nofilter'
2026-12-28 17:08:32,870 fail2ban.jailsreader    [803]: ERROR   Errors in jail 'sshd'.
2026-12-28 17:08:32,872 fail2ban                [803]: ERROR   ERROR: test configuration failed
END
exit 255""")
        code, _out, err = self.run_command("allow", NEW)
        self.assertEqual(code, 1)
        self.assertIn("Fail2Ban: проверка настроек не прошла: Unable to read the filter 'nofilter'. Исключение убрано", err)
        self.assertFalse(self.extra.exists())
        self.assertEqual(self.text().count(NEW), 2)

    def test_a_stopped_or_absent_fail2ban_does_not_stop_the_admission(self) -> None:
        self.tool("fail2ban-client", '[ "$1" = ping ] && exit 255; exit 0')
        code, out, _err = self.run_command("allow", NEW)
        self.assertEqual(code, 0)
        self.assertIn("исключение подействует с её запуском", out)
        self.assertTrue(self.extra.exists())
        self.run_command("cancel")
        self.jail.unlink()
        code, out, _err = self.run_command("allow", NEW)
        self.assertEqual(code, 0)
        self.assertIn("исключение не нужно", out)
        self.assertFalse(self.extra.exists())

    def test_a_lifted_ban_is_told_from_an_absent_one(self) -> None:
        self.assertIn("бана не было", self.run_command("allow", NEW)[1])
        self.tool("fail2ban-client", '[ "$3" = unbanip ] && echo 1; exit 0')
        self.assertIn("бан снят", self.run_command("allow", NEXT)[1])

    def test_a_key_open_to_any_address_is_not_narrowed(self) -> None:
        free = re.sub(r'from="[^"]*",(?=no-agent)', "", KEYS)
        self.keys.write_text(free, encoding="utf-8")
        self.assertIn("Ключ управления: адрес не ограничен", self.run_command("allow", NEW)[1])
        self.assertIn(f"no-agent-forwarding,no-pty ssh-ed25519 {MANAGEMENT}", self.text())
        self.assertNotIn(f'from="{NEW}"', self.text())

    def test_from_is_found_after_other_options(self) -> None:
        self.keys.write_text(f'no-pty,from="{OLD}" ssh-ed25519 {MANAGEMENT} k\nfrom="{OLD}" ssh-ed25519 {SHARE} e\n',
                             encoding="utf-8")
        self.assertEqual(self.run_command("allow", NEW)[0], 0)
        self.assertIn(f'no-pty,from="{OLD},{NEW}" ssh-ed25519 {MANAGEMENT} k\n', self.text())

    def test_status_names_the_addresses_and_changes_nothing(self) -> None:
        for arguments in ((), ("status",)):
            code, out, err = self.run_command(*arguments)
            self.assertEqual((code, err), (0, ""))
            self.assertIn(f"Ключ управления: принимается с {OLD}, {TUNNEL}\n", out)
            self.assertIn("Временный допуск: нет\n", out)
        self.assert_untouched()
        self.run_command("allow", NEW)
        self.assertRegex(self.run_command("status")[1], rf"Временный допуск: {re.escape(NEW)}, с 20\d\d-")

    def test_a_damaged_record_is_not_guessed(self) -> None:
        for damaged in ("{", "[]", "5", '{"address": "x", "since": 1}', f'{{"address": "{NEW}", "since": 1, "stale": 5}}'):
            self.state.write_text(damaged, encoding="utf-8")
            for arguments in (("allow", NEW), ("cancel",), ("status",)):
                code, _out, err = self.run_command(*arguments)
                self.assertEqual(code, 1, (damaged, arguments))
                self.assertIn("Запись о допуске повреждена", err)
        self.assertEqual(self.text(), KEYS)


class WiringTests(unittest.TestCase):
    def tasks(self, role: str) -> list[dict]:
        return yaml.safe_load((ROOT / "roles" / role / "tasks/main.yml").read_text(encoding="utf-8"))

    def test_installed_on_exit_and_front_and_watched_for_changes(self) -> None:
        task = next(item for item in self.tasks("operations")
                    if item.get("ansible.builtin.template", {}).get("src") == "entry-address.py.j2")
        self.assertEqual(task["when"], "awg_node_role | default('') in ['exit', 'front']")
        self.assertEqual(task["ansible.builtin.template"]["dest"], "/usr/local/sbin/entry-address")
        self.assertEqual(task["ansible.builtin.template"]["mode"], "0750")
        integrity = (ROOT / "roles/operations/templates/awg-managed-integrity.sh.j2").read_text(encoding="utf-8")
        self.assertIn("\n/usr/local/sbin/entry-address\n", integrity)

    def test_the_channel_from_entry_does_not_carry_it(self) -> None:
        # Команда нужна, когда ENTRY на сервер войти не может. Уровни форм в шлюзе
        # сверяет test_audit_owner_gateway.
        channel = (ROOT / "roles/cascade_check/templates/kalimera-remote.py.j2").read_text(encoding="utf-8")
        self.assertNotIn("entry-address", channel)

    def test_deploy_removes_the_temporary_files_before_the_restart(self) -> None:
        tasks = self.tasks("fail2ban")
        names = [task["name"] for task in tasks]
        clean = tasks[names.index("Снятие временного исключения нового адреса ENTRY")]
        record = tasks[names.index("Удаление записи о временном допуске нового адреса ENTRY")]
        self.assertEqual(clean["notify"], "Перезапустить итоговый Fail2Ban")
        self.assertLess(tasks.index(clean), names.index("Применение: защита Fail2Ban - этап 5"))
        # Запись убирается и при выключенном Fail2Ban, но службу она не трогает.
        self.assertFalse({"when", "notify"} & set(record))
        defaults = yaml.safe_load((ROOT / "roles/security/defaults/main.yml").read_text(encoding="utf-8"))
        config = load()["CONFIG"] if os.name != "nt" else {}
        for name, key, task in (("security_entry_address_fail2ban_path", "jail_extra", clean),
                                ("security_entry_address_state_path", "state", record)):
            self.assertIn(name, task["ansible.builtin.file"]["path"])
            self.assertIn(defaults[name], task["ansible.builtin.file"]["path"])
            if config:
                self.assertEqual(config[key], defaults[name])
        # Fail2Ban читает файлы по алфавиту: исключение должно идти после основного файла.
        self.assertGreater(Path(defaults["security_entry_address_fail2ban_path"]).name,
                           Path(defaults["security_fail2ban_file"]).name)


@unittest.skipIf(not PLAYBOOK or os.name == "nt", "нужен ansible-playbook на Linux")
class RealAnsibleTests(unittest.TestCase):
    """Настоящий Ansible: программа и строка ключа выдачи доли."""

    def deploy(self, observed: str, connection: str = "local", host: str = OLD) -> tuple[str, dict]:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        work = Path(directory.name)
        (work / "orchestrator.pub").write_text(f"ssh-ed25519 {MANAGEMENT} kalimera\n", encoding="utf-8")
        tasks = yaml.safe_load((ROOT / "roles/runtime_secrets/tasks/main.yml").read_text(encoding="utf-8"))
        share = next(task for task in tasks if task["name"].startswith("Разрешение только текущим peer-узлам"))
        block = share["ansible.builtin.blockinfile"]
        block["path"] = str(work / "authorized_keys")
        del block["owner"], block["group"], share["no_log"]
        program = {"name": "Программа", "ansible.builtin.template": {
            "src": str(TEMPLATE), "dest": str(work / "entry-address"), "mode": "0700"}}
        hosts = {
            "entry": {"hosts": {"entry": {"ansible_connection": connection, "ansible_host": host,
                                          "runtime_secrets_advertise_ipv4": OLD}}},
            "exit": {"hosts": {"exit": {"ansible_connection": "local", "ansible_host": EXIT_ADDRESS}}},
            "front": {"hosts": {"front": {"ansible_host": FRONT_ADDRESS}}},
        }
        variables = {
            "awg_node_role": "exit", "exit_wan_interface": "ens3", "ansible_port": 56777,
            "ansible_ssh_private_key_file": str(work / "orchestrator"), "security_automation_source_ipv4": observed,
            "runtime_secrets_enabled": True, "runtime_secrets_ssh_user": "kalimera",
            "runtime_secrets_peer_inventory_hosts": ["entry", "front"], "runtime_secrets_cluster_id": "cluster",
            "runtime_secrets_export_path": "/usr/local/sbin/share-export",
            "vault_runtime_exchange_public_keys": {
                "entry": f"ssh-ed25519 {SHARE} kalimerawg-share-exchange",
                "front": "ssh-ed25519 AAAAFRONT kalimerawg-share-exchange"},
        }
        (work / "inventory.yml").write_text(yaml.safe_dump({"all": {"children": hosts}}), encoding="utf-8")
        (work / "play.yml").write_text(yaml.safe_dump([{
            "name": "Стенд", "hosts": "exit", "gather_facts": False, "become": False, "vars": variables,
            "tasks": [share, program]}], allow_unicode=True), encoding="utf-8")
        env = {name: value for name, value in os.environ.items() if name != "ANSIBLE_INJECT_FACT_VARS"}
        env.update({"ANSIBLE_CONFIG": str(ROOT / "ansible.cfg"), "ANSIBLE_BECOME": "False",
                    "ANSIBLE_CACHE_PLUGIN": "memory", "ANSIBLE_LOCAL_TEMP": str(work / "tmp"), "ANSIBLE_NOCOLOR": "1"})
        run = subprocess.run([PLAYBOOK, "-i", str(work / "inventory.yml"), str(work / "play.yml")], cwd=work, env=env,
                             capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        namespace: dict = {"__name__": "entry_address_real"}
        exec(compile((work / "entry-address").read_text(encoding="utf-8"), "entry-address", "exec"), namespace)
        return (work / "authorized_keys").read_text(encoding="utf-8"), namespace["CONFIG"]

    def test_the_share_key_keeps_the_address_entry_came_from(self) -> None:
        # Облако сменило адрес, а в inventory ещё прежний: deploy не должен
        # вернуть ключ к адресу, с которого ENTRY больше не придёт.
        keys, config = self.deploy(observed=NEW)
        command = 'restrict,command="/usr/bin/sudo -n /usr/local/sbin/share-export get-share cluster"'
        self.assertEqual(keys, (
            "# BEGIN KALIMERAWG RUNTIME SHARE EXCHANGE\n"
            f'from="{OLD},{NEW}",{command} ssh-ed25519 {SHARE} kalimerawg-share-exchange-entry\n'
            f'from="{FRONT_ADDRESS}",{command} ssh-ed25519 AAAAFRONT kalimerawg-share-exchange-front\n'
            "# END KALIMERAWG RUNTIME SHARE EXCHANGE\n"))
        self.assertEqual([key["blob"] for key in config["keys"]], [MANAGEMENT, SHARE])
        self.assertEqual((config["servers"], config["ports"], config["interface"]),
                         ([EXIT_ADDRESS, FRONT_ADDRESS], [56777], "ens3"))

    def test_a_separate_controller_names_the_new_address_itself(self) -> None:
        # Наблюдаемый адрес - контроллера, ENTRY он не принадлежит.
        keys, _config = self.deploy(observed=NEXT, connection="ssh", host=NEW)
        self.assertIn(f'\nfrom="{OLD},{NEW}",restrict', keys)
        self.assertNotIn(NEXT, keys)

    def test_other_cascades_keep_one_address(self) -> None:
        for observed, connection in ((OLD, "local"), ("", "local"), (NEW, "ssh")):
            with self.subTest(observed=observed, connection=connection):
                keys, config = self.deploy(observed, connection)
                self.assertIn(f'\nfrom="{OLD}",restrict', keys)
                self.assertNotIn(NEW, keys)
                self.assertEqual(len(config["keys"]), 2 if connection == "local" else 1)


if __name__ == "__main__":
    unittest.main()
