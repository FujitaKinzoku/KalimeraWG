"""Карантин адреса EXIT: exit-path quarantine.

Требование владельца: заблокированный адрес неделю не получает от ENTRY ничего,
затем одна проба в сутки. По умолчанию переключатель только советует команду.
Проверки туннелей и адресов подставные, правила межсетевого экрана - те, что
переключатель передал бы iptables.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
from test_cold_standby import ColdCase  # noqa: E402
from test_fastest_path import FastColdCase  # noqa: E402
from test_path_diagnosis import STANDBY_ADDRESS  # noqa: E402
from test_standby_exit import PRIMARY, STANDBY, SelectorCase, deploy, selector  # noqa: E402

THIRD = selector.THIRD
HOUR, DAY = 3600, 86400


class QuarantineMixin:
    """Команда exit-path под часами теста."""

    def command(self, *words: str) -> tuple[int, str]:
        output = io.StringIO()
        with mock.patch.object(selector.time, "time", return_value=self.now), \
                mock.patch.object(selector.os, "geteuid", return_value=0, create=True), \
                mock.patch.object(selector.time, "sleep"), \
                mock.patch.object(selector, "load_config", return_value=self.cfg), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = selector.main(list(words))
        return code, output.getvalue()

    def rested(self) -> list[str]:
        return sorted(selector.read_quarantine(self.cfg))

    def active(self) -> str:
        return selector.read_state(self.cfg)["active"]


class QuarantineCase(QuarantineMixin, ColdCase):
    """Два пути, холодный резерв; резервный EXIT заблокирован и стоит в карантине."""

    def setUp(self) -> None:
        super().setUp()
        self.settle()

    def block(self, name: str = STANDBY) -> None:
        self.break_path(name)
        self.answers[(None, str(self.cfg.paths[name]["server_address"]))] = "silent"

    def start(self) -> None:
        self.block()
        code, text = self.command("quarantine", STANDBY)
        self.assertEqual(code, 0, text)
        self.probed.clear()
        self.probes.clear()

    def hours(self, count: float, step: int = 600) -> None:
        for _ in range(round(count * HOUR / step)):
            self.step(step)


class SilenceTests(QuarantineCase):
    def test_nothing_is_sent_to_the_address_for_a_week(self) -> None:
        self.start()
        self.hours(7 * 24 - 1)
        self.assertNotIn(STANDBY, self.probed)
        self.assertEqual([item for item in self.probes if item[1] == STANDBY_ADDRESS], [])
        self.assertTrue(self.entry()["cold"])
        self.assertEqual((self.active(), self.rested()), (PRIMARY, [STANDBY]))

    def test_firewall_refuses_everything_to_the_address(self) -> None:
        self.start()
        self.step()
        self.assertIn(["-d", STANDBY_ADDRESS, "-j", "REJECT", "--reject-with", "icmp-admin-prohibited"], self.closed[-1])
        self.command("quarantine", "off")
        self.steps(2)
        self.assertNotIn("REJECT", json.dumps(self.closed[-1]))

    def test_deploy_does_not_open_the_tunnel(self) -> None:
        self.start()
        Path(self.document["hold_file"]).touch()
        os.utime(self.document["hold_file"], (self.now, self.now))
        self.steps(30)
        self.assertNotIn(STANDBY, self.probed)

    def test_commands_that_need_the_tunnel_name_the_quarantine(self) -> None:
        self.start()
        for words in (("use", STANDBY), ("check", STANDBY), ("drill",), ("speed", STANDBY), ("transport-drill",)):
            with self.subTest(words=words):
                code, text = self.command(*words)
                self.assertEqual(code, 1)
                self.assertIn("резервный EXIT в карантине. Сначала: exit-path quarantine off", text)
        self.assertEqual(self.command("check")[0], 1)
        self.assertNotIn(STANDBY, self.probed)

    def test_silence_is_not_a_failure_for_the_health_check(self) -> None:
        self.start()
        self.step()
        self.assertIn(self.cfg.interface(STANDBY), (self.dir / "run" / "resting").read_text(encoding="utf-8").split())


    def test_quarantine_counts_without_the_cold_standby(self) -> None:
        self.start()
        self.step()
        state = selector.read_state(self.cfg)
        self.cfg.cold_standby = False
        selector.write_state(self.cfg, state)
        self.assertEqual((self.dir / "run" / "resting").read_text(encoding="utf-8").split(), [self.cfg.interface(STANDBY)])

    def test_prefer_names_the_quarantine(self) -> None:
        self.start()
        code, text = self.command("prefer", STANDBY)
        self.assertEqual(code, 0, text)
        self.assertIn("в карантине, ENTRY к нему не обращается. Снять карантин: exit-path quarantine off", text)
        self.assertNotIn("теряет пакеты", text)


class ProbeTests(QuarantineCase):
    def test_one_probe_a_day_after_the_week(self) -> None:
        self.start()
        self.hours(7 * 24 - 1)
        # Первая проба - ровно через неделю, следующие раз в сутки.
        self.assertEqual(self.bursts(STANDBY, 600), [HOUR])
        started = [self.now]
        for _ in range(4 * DAY // 60):
            self.probed.clear()
            self.step(60)
            if STANDBY in self.probed and (not started or self.now - started[-1] > HOUR):
                started.append(self.now)
        gaps = [second - first for first, second in zip(started, started[1:])]
        self.assertGreaterEqual(len(gaps), 3)
        self.assertTrue(all(19 * HOUR <= gap <= 28 * HOUR + 120 for gap in gaps), gaps)
        self.assertEqual(self.rested(), [STANDBY])

    def test_answer_ends_the_quarantine(self) -> None:
        self.start()
        self.hours(7 * 24 - 1)
        self.mend_path(STANDBY)
        self.answers.clear()
        self.notices.clear()
        for _ in range(12):
            self.step(600)
        self.assertEqual(self.rested(), [])
        self.assertIn("резервный EXIT: адрес снова отвечает, карантин снят через 7 сут.", self.notices)
        self.assertFalse(selector.read_quarantine(self.cfg) or self.cfg.quarantine_file.exists())
        # Дальше путь служит обычным холодным резервом.
        self.assertEqual(int(self.entry()["fail"]), 0)
        self.break_path(PRIMARY)
        self.assertEqual(self.steps(12)["active"], STANDBY)

    def test_command_returns_the_server_at_once(self) -> None:
        self.start()
        self.hours(2)
        self.mend_path(STANDBY)
        code, text = self.command("quarantine", "off")
        self.assertEqual(code, 0)
        self.assertIn("Карантин снят: резервный EXIT", text)
        self.steps(3)
        self.assertEqual(int(self.entry()["fail"]), 0)
        self.assertEqual(self.command("quarantine", "off")[1].strip(), "В карантине нет ни одного адреса: ничего не изменено.")

    def test_clock_that_ran_ahead_does_not_lengthen_the_week(self) -> None:
        self.start()
        self.cfg.quarantine_file.write_text(json.dumps({STANDBY: {
            "address": STANDBY_ADDRESS, "since": self.now + 400 * DAY, "due": self.now + 407 * DAY}}), encoding="utf-8")
        self.step()
        record = selector.read_quarantine(self.cfg)[STANDBY]
        self.assertEqual((record["since"], record["due"]), (self.now, self.now + 7 * DAY))


class SafetyTests(QuarantineCase):
    def test_path_with_the_traffic_is_refused(self) -> None:
        code, text = self.command("quarantine", PRIMARY)
        self.assertEqual((code, self.rested()), (1, []))
        self.assertIn("основной EXIT несёт трафик", text)

    def test_reserve_is_kept_while_the_active_path_is_silent(self) -> None:
        self.block()
        self.break_path(PRIMARY)
        self.step()
        code, text = self.command("quarantine", STANDBY)
        self.assertEqual((code, self.rested()), (1, []))
        self.assertIn("резерв сейчас нужен", text)

    def test_pinned_path_is_refused(self) -> None:
        self.command("use", STANDBY)
        self.assertIn("закреплён командой exit-path use", self.command("quarantine", STANDBY)[1])
        self.assertEqual(self.rested(), [])

    def test_last_server_is_tried_when_the_others_are_lost(self) -> None:
        self.start()
        self.hours(3)
        self.mend_path(STANDBY)
        self.break_path(PRIMARY)
        self.steps(12)
        self.assertEqual((self.active(), self.rested()), (STANDBY, []))

    def test_quarantine_goes_on_when_the_last_server_did_not_help(self) -> None:
        self.start()
        self.break_path(PRIMARY)
        self.steps(30)
        self.assertIn(STANDBY, self.probed)
        self.assertIn("карантин приостановлен", self.command("quarantine")[1])
        self.mend_path(PRIMARY)
        self.steps(5)
        self.probed.clear()
        self.steps(60)
        self.assertEqual((self.active(), self.rested()), (PRIMARY, [STANDBY]))
        self.assertNotIn(STANDBY, self.probed)

    def test_new_server_starts_without_the_quarantine(self) -> None:
        self.start()
        self.document["paths"][1]["server_address"] = "203.0.113.77"
        self.cfg = selector.Config(self.document)
        self.mend_path(STANDBY)
        self.hours(8, step=60)
        self.assertEqual(self.rested(), [])
        self.assertFalse(self.cfg.quarantine_file.exists())
        self.assertEqual(int(self.entry()["fail"]), 0)

    def test_quarantine_outlives_a_reboot(self) -> None:
        self.fail_over()
        self.answers[(None, "198.51.100.10")] = "silent"
        code, text = self.command("quarantine", PRIMARY)
        self.assertEqual(code, 0, text)
        self.assertEqual((self.dir / "lib" / "boot").read_text(encoding="utf-8").strip(), self.cfg.interface(STANDBY))
        (self.dir / "run" / "state.json").unlink()
        self.probed.clear()
        self.steps(30)
        self.assertEqual((self.active(), self.rested()), (STANDBY, [PRIMARY]))
        self.assertNotIn(PRIMARY, self.probed)

    def test_record_of_a_path_that_is_gone_is_removed(self) -> None:
        # Третий EXIT отключён, пока стоял в карантине: запись не ждёт его возвращения.
        self.start()
        records = json.loads(self.cfg.quarantine_file.read_text(encoding="utf-8"))
        records["third"] = {**records[STANDBY], "address": "198.51.100.77"}
        self.cfg.quarantine_file.write_text(json.dumps(records), encoding="utf-8")
        self.step()
        self.assertEqual(list(json.loads(self.cfg.quarantine_file.read_text(encoding="utf-8"))), [STANDBY])

    def test_role_removes_the_quarantine_with_the_standby_exit(self) -> None:
        text = (Path(__file__).parents[1] / "roles/entry_exit_path/tasks/main.yml").read_text(encoding="utf-8")
        removal = text[text.index("Удаление файлов отключённого переключателя путей EXIT"):]
        self.assertIn('"{{ entry_exit_path_mode_file | dirname }}/quarantine.json"', removal)

    def test_damaged_file_means_no_quarantine(self) -> None:
        for text in ("{", "[]", '{"standby": 5}', '{"standby": {"address": "203.0.113.1", "since": 1, "due": 2}}',
                     json.dumps({STANDBY: {"address": STANDBY_ADDRESS, "since": "1", "due": 2}})):
            self.cfg.quarantine_file.write_text(text, encoding="utf-8")
            self.assertEqual(self.rested(), [])
            self.step()
            self.assertFalse(self.cfg.quarantine_file.exists())


class ShownTests(QuarantineCase):
    def test_status_and_report_name_the_quarantine(self) -> None:
        self.start()
        self.hours(26)
        _code, text = self.command("status")
        self.assertRegex(text, r"резервный EXIT \(awg4\): карантин адреса, туннель закрыт\n"
                               r"  карантин: 26 ч, ENTRY к адресу не обращается; проба через 5 сут; снять: exit-path quarantine off")
        report = self.command("status", "--report")[1]
        self.assertRegex(report, r"WARN\tрезервный EXIT: карантин 26 ч, ENTRY к адресу не обращается")
        self.assertEqual(list(json.loads(self.command("status", "--json")[1])["quarantine"]), [STANDBY])
        self.assertRegex(self.command("quarantine")[1], r"^резервный EXIT: карантин 26 ч")
        self.assertIn("уже в карантине", self.command("quarantine", STANDBY)[1])

    def test_framed_status_names_it_too(self) -> None:
        self.start()
        self.step()
        ui = selector.KalimeraUi(fancy=True) if "fancy" in selector.KalimeraUi.__init__.__code__.co_varnames else None
        if ui is None:
            self.skipTest("рамочный вид проверяет test_status_screen")
        state = selector.read_state(self.cfg)
        selector.load_quarantine(self.cfg, state)
        self.assertIn("карантин адреса", "\n".join(selector.status_screen(self.cfg, state, "auto", self.now, ui)))


class AdviceTests(QuarantineCase):
    """Подтверждённая блокировка по адресу: в сообщении обе команды."""

    def cause(self) -> str:
        self.fail_over()
        self.answers[(None, str(self.cfg.paths[PRIMARY]["server_address"]))] = "silent"
        self.steps(60)
        found = [text for text in self.notices if "похоже на блокировку по адресу" in text]
        self.assertEqual(len(found), 1, self.notices)
        return found[0]

    def test_message_names_the_replacement_and_the_rest(self) -> None:
        text = self.cause()
        self.assertIn("Сервер нужно заменить: kalimera-deploy --resume --replace-exit primary. Пока замены нет, дайте "
                      "адресу отдых: exit-path quarantine primary", text)
        self.assertEqual(self.rested(), [])
        self.assertEqual(self.command("quarantine", PRIMARY)[0], 0)
        self.assertEqual(self.rested(), [PRIMARY])

    def test_ready_spare_is_named_in_the_command(self) -> None:
        (self.dir / "lib" / "spare-exits").write_text("2\n", encoding="ascii")
        self.assertIn("kalimera-deploy --resume --replace-exit primary --from-spares. Пока", self.cause())

    def test_spare_file_that_cannot_be_read_changes_nothing(self) -> None:
        for text in ("0\n", "", "два"):
            (self.dir / "lib" / "spare-exits").write_text(text, encoding="utf-8")
            self.assertEqual(selector.replace_advice(self.cfg, THIRD), "kalimera-deploy --resume --replace-exit third")


class PlainPathsTests(QuarantineMixin, SelectorCase):
    """Без холодного резерва: оба туннеля обычно открыты."""

    def setUp(self) -> None:
        super().setUp()
        for item, address in ((PRIMARY, "198.51.100.10"), (STANDBY, STANDBY_ADDRESS)):
            self.cfg.paths[item]["server_address"] = address
        self.now = 100_000
        self.probed: list[str] = []
        inner = selector.probe_path
        for name, replacement in {
            "probe_path": lambda cfg, name: (self.probed.append(name), inner(cfg, name))[1],
            "sync_transport_firewall": lambda _cfg, _state: True,
            "notify": lambda _cfg, _text: True,
            "ensure_keepalive": lambda *_arguments: None,
        }.items():
            patcher = mock.patch.object(selector, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def ticks(self, count: int, step: int = 10) -> None:
        for _ in range(count):
            self.now += step
            selector.tick(self.cfg, self.now)

    def test_rest_and_return(self) -> None:
        self.ticks(3)
        self.reach[STANDBY] = 0
        self.ticks(5)
        self.assertEqual(self.command("quarantine", STANDBY)[0], 0)
        self.probed.clear()
        self.ticks(6 * 24 * 7 - 6, step=600)
        self.assertNotIn(STANDBY, self.probed)
        self.assertIn(PRIMARY, self.probed)
        self.reach[STANDBY] = 3
        self.ticks(12, step=600)
        self.assertEqual(self.rested(), [])
        self.assertEqual(selector.read_state(self.cfg)["paths"][STANDBY]["fail"], 0)
        self.probed.clear()
        self.ticks(3)
        self.assertEqual(self.probed.count(STANDBY), 3)


class ThreePathsTests(QuarantineMixin, FastColdCase):
    """Самый быстрый путь и третий EXIT: в сравнениях карантин не участвует."""

    def setUp(self) -> None:
        super().setUp()
        self.settle()

    def break_path(self, name: str) -> None:
        self.passes[(name, "awg")] = self.passes[(name, "tls")] = False

    def test_other_reserve_goes_on_working(self) -> None:
        self.break_path(THIRD)
        self.assertEqual(self.command("quarantine", THIRD)[0], 0)
        self.probed.clear()
        for _ in range(2 * DAY // 600):
            self.step(600)
        self.assertNotIn(THIRD, self.probed)
        self.assertIn(STANDBY, self.probed)
        self.break_path(PRIMARY)
        self.assertEqual(self.steps(12)["active"], STANDBY)
        self.assertEqual(self.rested(), [THIRD])

    def test_two_addresses_can_rest_but_not_the_last(self) -> None:
        self.assertEqual(self.command("quarantine", THIRD)[0], 0)
        self.assertEqual(self.command("quarantine", STANDBY)[0], 0)
        self.assertEqual(self.command("quarantine", self.active())[0], 1)
        self.assertEqual(self.rested(), [STANDBY, THIRD])


class InstallerNoteTests(unittest.TestCase):
    """kalimera-deploy называет карантин, когда сервер из него не отвечает по SSH."""

    def note(self, text: str) -> str:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "quarantine.json"
            path.write_text(text, encoding="utf-8")
            output = io.StringIO()
            hosts = {"all": {"children": {"exit": {"hosts": {
                name: {"ansible_host": address, "ansible_ssh_private_key_file": "/key"}
                for name, address in (("standby", "203.0.113.5"), ("third", "203.0.113.6"))}}}}}
            with mock.patch.object(deploy, "EXIT_PATH_QUARANTINE", path), \
                    mock.patch.object(deploy, "EXIT_PATH_SCRIPT", path), \
                    mock.patch.object(deploy, "ssh_connection_works", return_value=False), \
                    contextlib.redirect_stdout(output):
                self.assertEqual(len(deploy.unreachable_servers(hosts, set())), 2)
                # Без переключателя путей запись о карантине ни о чём не говорит.
                with mock.patch.object(deploy, "EXIT_PATH_SCRIPT", path / "absent"):
                    self.assertEqual(deploy.quarantined_addresses(["203.0.113.6"]), [])
            return output.getvalue()

    def test_only_the_rested_address_is_named(self) -> None:
        self.assertEqual(self.note(json.dumps({"third": {"address": "203.0.113.6", "since": 1, "due": 2}})),
                         "Адрес 203.0.113.6 в карантине: ENTRY к нему не обращается. Вернуть: exit-path quarantine off\n")
        for text in ("{}", "{", "[]", '{"third": 1}'):
            self.assertEqual(self.note(text), "")


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "нужны права root: свой сетевой стек")
class RealFirewallTests(unittest.TestCase):
    """Правило в настоящем iptables: соединение с адресом отклоняется сразу."""

    def test_connection_to_the_address_is_refused_at_once(self) -> None:
        script = (
            "set -e; ip link set lo up; ip link add net0 type dummy; ip addr add 198.51.100.2/24 dev net0; "
            "ip link set net0 up; iptables -N rest; iptables -I OUTPUT 1 -j rest; "
            "iptables -A rest -d 198.51.100.6 -j REJECT --reject-with icmp-admin-prohibited; "
            "iptables -C rest -d 198.51.100.6 -j REJECT --reject-with icmp-admin-prohibited; "
            f"{sys.executable} - <<'EOF'\n"
            "import socket, time\n"
            "for host in ('198.51.100.6', '198.51.100.7'):\n"
            "    started = time.monotonic()\n"
            "    try:\n        socket.create_connection((host, 22), timeout=2.5)\n"
            "    except OSError as failure:\n"
            "        print(host, type(failure).__name__, failure.errno, round(time.monotonic() - started, 1))\n"
            "EOF\n"
        )
        result = subprocess.run(["unshare", "-n", "bash", "-c", script], capture_output=True, text=True, check=False)
        if result.returncode != 0:
            self.skipTest(result.stderr.strip()[:200])
        first, second = result.stdout.splitlines()
        self.assertRegex(first, r"^198\.51\.100\.6 OSError 113 [01]\.\d$")
        self.assertRegex(second, r"^198\.51\.100\.7 TimeoutError None 2\.\d$")


if __name__ == "__main__":
    unittest.main()
