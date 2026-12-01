"""Подкачка на диске выключается сама, когда серверу хватает памяти.

Через подкачку секреты из tmpfs и памяти служб попадают на постоянный диск.
Образ хостера может включать её сам. Программа kalimera-swap запускается при
deploy и при каждой загрузке; здесь она выполняется настоящим bash с подставными
/proc/meminfo, /proc/swaps, /etc/fstab и swapoff.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import jinja2
import yaml

ROOT = Path(__file__).parents[1]
OPERATIONS = ROOT / "roles" / "operations"
TEMPLATE = OPERATIONS / "templates" / "kalimera-swap.sh.j2"

FSTAB = (
    "# /etc/fstab: static file system information.\n"
    "UUID=1111-aaaa /               ext4    errors=remount-ro 0       1\n"
    "UUID=2222-bbbb /boot/efi       vfat    umask=0077      0       1\n"
    "/swapfile       none            swap    sw              0       0\n"
    "# UUID=3333-cccc none swap sw 0 0\n"
)
MARK = "# kalimera-swap-off: "
SWAP_HEADER = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"


class Host:
    """Сервер в каталоге: файлы /proc и /etc/fstab, подставные swapoff, swapon, systemctl."""

    def __init__(
        self,
        directory: str,
        *,
        ram_mb: int = 1960,
        available_mb: int = 1400,
        swaps: tuple[tuple[str, int, int], ...] = (("/swapfile", 1024, 80),),
        fstab: str = FSTAB,
        policy: str = "auto",
    ) -> None:
        if shutil.which("bash") is None or os.name == "nt":
            raise unittest.SkipTest("нужен bash на Linux")
        self.root = Path(directory)
        self.meminfo = self.root / "meminfo"
        self.swaps = self.root / "swaps"
        self.fstab = self.root / "fstab"
        self.calls = self.root / "calls"
        self.fail_flag = self.root / "swapoff-fails"
        self.meminfo.write_text(
            f"MemTotal:       {ram_mb * 1024} kB\n"
            f"MemFree:        {available_mb * 512} kB\n"
            f"MemAvailable:   {available_mb * 1024} kB\n",
            encoding="utf-8",
        )
        self.swaps.write_text(
            SWAP_HEADER
            + "".join(
                f"{name}\t\t\t\t{'partition' if name.startswith('/dev/') else 'file'}\t\t{size * 1024}\t\t{used * 1024}\t\t-2\n"
                for name, size, used in swaps
            ),
            encoding="utf-8",
        )
        self.fstab.write_text(fstab, encoding="utf-8")
        self.fstab.chmod(0o644)
        fakes = {
            # Настоящий swapoff убирает устройство из /proc/swaps.
            "swapoff": (
                f'echo "swapoff $*" >>{shlex.quote(str(self.calls))}\n'
                f"[[ ! -e {shlex.quote(str(self.fail_flag))} ]] || exit 1\n"
                f'grep -v -- "^$1[[:space:]]" {shlex.quote(str(self.swaps))} >{shlex.quote(str(self.swaps))}.new || true\n'
                f"mv {shlex.quote(str(self.swaps))}.new {shlex.quote(str(self.swaps))}\n"
            ),
            "swapon": f'echo "swapon $*" >>{shlex.quote(str(self.calls))}\n',
            "systemctl": f'echo "systemctl $*" >>{shlex.quote(str(self.calls))}\n',
        }
        for name, body in fakes.items():
            path = self.root / name
            path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
            path.chmod(0o755)
        self.script = self.root / "kalimera-swap"
        self.render(policy)

    def render(self, policy: str, **variables: object) -> None:
        env = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)  # noqa: S701
        env.filters["quote"] = shlex.quote
        self.script.write_text(
            env.from_string(TEMPLATE.read_text(encoding="utf-8")).render(
                awg_swap_policy=policy,
                awg_swap_meminfo_path=str(self.meminfo),
                awg_swap_swaps_path=str(self.swaps),
                awg_swap_fstab_path=str(self.fstab),
                awg_swap_swapoff_path=str(self.root / "swapoff"),
                awg_swap_swapon_path=str(self.root / "swapon"),
                awg_swap_systemctl_path=str(self.root / "systemctl"),
                **variables,
            ),
            encoding="utf-8",
        )

    def run(self, action: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["bash", str(self.script), action], capture_output=True, text=True)  # noqa: S603, S607

    def lines(self, action: str) -> list[str]:
        result = self.run(action)
        if result.returncode != 0:
            raise AssertionError(f"{action}: код {result.returncode}: {result.stderr}")
        return result.stdout.splitlines()

    def recorded(self) -> list[str]:
        return self.calls.read_text(encoding="utf-8").splitlines() if self.calls.exists() else []


class SwapPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = temporary.name

    def test_swap_is_switched_off_when_the_server_has_enough_memory(self) -> None:
        host = Host(self.directory)
        self.assertEqual(host.lines("status")[0], "pending")
        state, message = host.lines("apply")
        self.assertEqual(state, "state=off changed=yes")
        self.assertIn("подкачка на диске выключена (1024 МБ)", message)
        self.assertEqual(host.recorded(), ["swapoff /swapfile", "systemctl daemon-reload"])
        # Строка fstab отключена отметкой, остальные не тронуты; закомментированная
        # владельцем строка осталась как была.
        self.assertEqual(
            host.fstab.read_text(encoding="utf-8"),
            FSTAB.replace("/swapfile       none", MARK + "/swapfile       none"),
        )
        self.assertEqual(oct(host.fstab.stat().st_mode & 0o777), "0o644")
        self.assertEqual([item.name for item in host.root.iterdir() if "kalimera." in item.name], [])
        # Повторный запуск ничего не меняет.
        self.assertEqual(host.lines("apply")[0], "state=none changed=no")
        self.assertEqual(host.lines("status")[0], "none")
        self.assertEqual(len(host.recorded()), 2)

    def test_status_changes_nothing(self) -> None:
        host = Host(self.directory)
        state, message = host.lines("status")
        self.assertEqual(state, "pending")
        self.assertIn("памяти достаточно (1960 МБ), deploy выключит её сам", message)
        self.assertEqual(host.recorded(), [])
        self.assertEqual(host.fstab.read_text(encoding="utf-8"), FSTAB)

    def test_small_server_keeps_its_swap_and_says_why(self) -> None:
        host = Host(self.directory, ram_mb=470, available_mb=200)
        state, message = host.lines("apply")
        self.assertEqual(state, "state=kept-low-ram changed=no")
        self.assertIn("на сервере 470 МБ памяти, меньше 900 МБ, поэтому она оставлена", message)
        self.assertIn("секреты из памяти могут попасть на диск", message)
        self.assertEqual(host.recorded(), [])
        self.assertEqual(host.fstab.read_text(encoding="utf-8"), FSTAB)

    def test_busy_swap_is_left_until_memory_is_free(self) -> None:
        # Занятую подкачку некуда перенести: swapoff закончился бы нехваткой памяти.
        host = Host(self.directory, available_mb=500, swaps=(("/swapfile", 1024, 400),))
        state, message = host.lines("apply")
        self.assertEqual(state, "state=kept-busy changed=no")
        self.assertIn("выключить её сейчас нельзя", message)
        # Числа занятого места в тексте нет: они меняются от запуска к запуску.
        self.assertNotIn("400", message)
        self.assertEqual(host.recorded(), [])
        self.assertEqual(host.fstab.read_text(encoding="utf-8"), FSTAB)

    def test_owner_can_keep_the_swap(self) -> None:
        host = Host(self.directory, policy="keep")
        state, message = host.lines("apply")
        self.assertEqual(state, "state=kept-policy changed=no")
        self.assertIn("оставлена настройкой awg_swap_policy: keep", message)
        self.assertEqual(host.recorded(), [])

    def test_owner_can_switch_it_off_on_a_small_server(self) -> None:
        host = Host(self.directory, ram_mb=470, available_mb=400, policy="off")
        self.assertEqual(host.lines("apply")[0], "state=off changed=yes")
        self.assertIn("swapoff /swapfile", host.recorded())

    def test_lines_come_back_when_the_swap_is_kept_again(self) -> None:
        host = Host(self.directory)
        host.lines("apply")
        self.assertIn(MARK, host.fstab.read_text(encoding="utf-8"))
        # Серверу уменьшили память, подкачка включена заново.
        host.swaps.write_text(SWAP_HEADER + "/swapfile\t\t\t\tfile\t\t1048576\t\t0\t\t-2\n", encoding="utf-8")
        host.meminfo.write_text("MemTotal: 480000 kB\nMemAvailable: 300000 kB\n", encoding="utf-8")
        host.calls.unlink()
        self.assertEqual(host.lines("apply")[0], "state=kept-low-ram changed=yes")
        self.assertEqual(host.fstab.read_text(encoding="utf-8"), FSTAB)
        self.assertEqual(host.recorded(), ["systemctl daemon-reload", "swapon -a"])

    def test_swap_switched_off_by_hand_does_not_return_after_a_reboot(self) -> None:
        # Владелец выполнил swapoff -a, а строку в /etc/fstab не убрал.
        host = Host(self.directory, swaps=())
        state, message = host.lines("apply")
        self.assertEqual(state, "state=none changed=yes")
        self.assertIn("строк в /etc/fstab отключено: 1", message)
        self.assertIn(MARK + "/swapfile", host.fstab.read_text(encoding="utf-8"))
        self.assertEqual(host.recorded(), ["systemctl daemon-reload"])
        self.assertEqual(host.lines("apply")[0], "state=none changed=no")

    def test_fstab_is_left_alone_on_a_small_server_without_active_swap(self) -> None:
        host = Host(self.directory, ram_mb=470, available_mb=200, swaps=())
        self.assertEqual(host.lines("apply")[0], "state=none changed=no")
        self.assertEqual(host.fstab.read_text(encoding="utf-8"), FSTAB)

    def test_zram_is_not_disk_swap(self) -> None:
        host = Host(self.directory, swaps=(("/dev/zram0", 512, 100),), fstab=FSTAB.replace("/swapfile       none            swap    sw              0       0\n", ""))
        self.assertEqual(host.lines("status")[0], "none")
        self.assertEqual(host.lines("apply")[0], "state=none changed=no")
        self.assertEqual(host.recorded(), [])

    def test_every_disk_swap_is_switched_off_and_zram_is_kept(self) -> None:
        host = Host(self.directory, swaps=(("/dev/zram0", 512, 10), ("/dev/sda2", 2048, 0), ("/swapfile", 1024, 30)))
        self.assertEqual(host.lines("apply")[0], "state=off changed=yes")
        self.assertEqual(host.recorded()[:2], ["swapoff /dev/sda2", "swapoff /swapfile"])
        self.assertIn("/dev/zram0", host.swaps.read_text(encoding="utf-8"))

    def test_failed_swapoff_leaves_fstab_and_is_reported(self) -> None:
        host = Host(self.directory)
        host.fail_flag.write_text("", encoding="utf-8")
        result = host.run("apply")
        # Deploy из-за этого не останавливается: остаётся замечание server-audit.
        self.assertEqual(result.returncode, 0, result.stderr)
        state, message = result.stdout.splitlines()
        self.assertEqual(state, "state=kept-failed changed=no")
        self.assertIn("выключить не удалось (/swapfile)", message)
        self.assertEqual(host.fstab.read_text(encoding="utf-8"), FSTAB)

    def test_server_without_fstab_swap_line(self) -> None:
        # Раздел подкачки найден systemd по типу раздела: в fstab его нет.
        without = FSTAB.replace("/swapfile       none            swap    sw              0       0\n", "")
        host = Host(self.directory, swaps=(("/dev/sda3", 2048, 0),), fstab=without)
        state, message = host.lines("apply")
        self.assertEqual(state, "state=off changed=yes")
        self.assertIn("строк в /etc/fstab отключено: 0", message)
        self.assertEqual(host.fstab.read_text(encoding="utf-8"), without)
        self.assertEqual(host.recorded(), ["swapoff /dev/sda3"])

    def test_unknown_policy_and_action_are_refused(self) -> None:
        host = Host(self.directory, policy="maybe")
        result = host.run("apply")
        self.assertEqual(result.returncode, 2)
        self.assertIn("awg_swap_policy", result.stderr)
        host.render("auto")
        self.assertEqual(host.run("remove").returncode, 2)
        self.assertEqual(host.recorded(), [])


class WiringTests(unittest.TestCase):
    def test_defaults_switch_swap_off_only_with_enough_memory(self) -> None:
        defaults = yaml.safe_load((OPERATIONS / "defaults" / "main.yml").read_text(encoding="utf-8"))
        self.assertEqual(defaults["awg_swap_policy"], "auto")
        self.assertEqual(defaults["awg_swap_min_ram_mb"], 900)
        self.assertEqual(defaults["awg_swap_reserve_mb"], 200)

    def test_deploy_installs_and_runs_the_program(self) -> None:
        tasks = yaml.safe_load((OPERATIONS / "tasks" / "main.yml").read_text(encoding="utf-8"))
        names = [item["name"] for item in tasks]
        programs = next(item for item in tasks if item["name"] == "Установка: администрирование - этап 6")
        self.assertIn({"src": "kalimera-swap.sh.j2", "dest": "kalimera-swap"}, programs["loop"])
        units = next(item for item in tasks if item["name"] == "Установка: администрирование - этап 7")
        self.assertIn("kalimera-swap.service", units["loop"])
        enable = tasks[names.index("Включение проверки подкачки при загрузке")]
        self.assertIs(enable["ansible.builtin.systemd_service"]["enabled"], True)
        apply = tasks[names.index("Выключение подкачки на диске, когда памяти достаточно")]
        self.assertEqual(apply["ansible.builtin.command"]["argv"], ["/usr/local/sbin/kalimera-swap", "apply"])
        self.assertEqual(apply["changed_when"], "'changed=yes' in operations_swap_apply.stdout")
        # Программа и юнит ставятся раньше, чем запускаются.
        self.assertLess(names.index("Установка: администрирование - этап 7"), names.index("Включение проверки подкачки при загрузке"))
        self.assertLess(names.index("Включение проверки подкачки при загрузке"), names.index("Выключение подкачки на диске, когда памяти достаточно"))
        # Роль operations выполняется на ENTRY, EXIT и FRONT: условия по роли нет.
        self.assertNotIn("when", apply)

    def test_boot_unit_runs_before_the_secrets_are_opened(self) -> None:
        env = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined)  # noqa: S701
        env.filters["bool"] = bool
        template = env.from_string((OPERATIONS / "templates" / "kalimera-swap.service.j2").read_text(encoding="utf-8"))
        unit = template.render(runtime_secrets_enabled=True, runtime_secrets_service_name="kalimera-runtime-secrets.service")
        self.assertIn("After=swap.target\nBefore=kalimera-runtime-secrets.service\n", unit)
        self.assertIn("ExecStart=/usr/local/sbin/kalimera-swap apply\n", unit)
        self.assertIn("WantedBy=multi-user.target", unit)
        self.assertNotIn("Before=", template.render(runtime_secrets_enabled=False))

    def test_program_and_unit_are_under_integrity_control(self) -> None:
        manifest = (OPERATIONS / "templates" / "awg-managed-integrity.sh.j2").read_text(encoding="utf-8")
        self.assertIn("\n/usr/local/sbin/kalimera-swap\n/etc/systemd/system/kalimera-swap.service\n", manifest)

    def test_program_is_checked_by_shellcheck_in_ci(self) -> None:
        render = (ROOT / "tests" / "render-shell.yml").read_text(encoding="utf-8")
        self.assertIn("roles/operations/templates/kalimera-swap.sh.j2", render)


if __name__ == "__main__":
    unittest.main()
