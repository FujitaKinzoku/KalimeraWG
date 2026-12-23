"""Аудит 2026-12-22, решения владельца: администрирование сервера.

Каждый класс - одна находка аудита (номер в названии) и то, что было не так.

server-audit, монитор Telegram и vpn-user формируются из шаблонов роли и
выполняются в bash. Подставное только то, чему нужен сервер: команды системы
(ufw, sshd, systemctl и другие) отвечают как на исправном сервере и записывают
свои вызовы, каталоги /etc, /var, /root и /run ведут во временный каталог.
Задачи роли выполняет настоящий ansible-playbook, хранилище секретов -
настоящий kalimera-secretctl на временных путях.
"""

from __future__ import annotations

import copy
import json
import os
import re
import shlex
import shutil
import subprocess
import time
import unittest
from pathlib import Path

import yaml

import test_audit_medium_plays as plays_base
import test_audit_medium_secrets as secrets_base
import test_client_ports as ports_base
import test_command_messages as commands_base

ROOT = Path(__file__).parents[1]
TEMPLATES = ROOT / "roles" / "operations" / "templates"
DEFAULTS = ROOT / "roles" / "operations" / "defaults" / "main.yml"
TASKS = "roles/operations/tasks/main.yml"
EXAMPLE = ROOT / "inventory" / "example" / "group_vars" / "all" / "main.yml"
PROFILE_PARAMS = TEMPLATES / "client-profile.params.j2"
# Строка параметра маскировки в том виде, в каком она идёт в конфиг клиента.
PARAMETER_LINE = re.compile(r"(?m)^(?:S[1-4]|H[1-4]|I[1-5]|HeaderProtectionKey) = .*$")
MOBILE_KEY_CHECK = "ключ mobile/AWG3+ не записан в программах на диске"
PROFILE_PARAMS_CHECK = "параметры клиентских профилей для vpn-user на месте"
VAULT_CHECK = "пороговое хранилище runtime-секретов исправно"
STRICT_CHECK = "строгая проверка роли сервера"

# Подставная команда исправного сервера. Файл broken-ИМЯ в каталоге стенда
# делает ответ команды ИМЯ таким, с каким проверка аудита не проходит.
SYSTEM_TOOL = r"""#!/usr/bin/env bash
state=STATE_DIRECTORY
name="$(basename "$0")"
printf '%s %s\n' "$name" "$*" >>"$state/calls.log"
broken=false
[[ ! -e "$state/broken-$name" ]] || broken=true
case "$name" in
    df) if [[ "$broken" == true ]]; then printf 'Use%%\n 95%%\n'; else printf 'Use%%\n 42%%\n'; fi ;;
    ufw)
        if [[ "$broken" == true ]]; then
            echo 'Status: inactive'
        else
            printf 'Status: active\nLogging: off\n'
        fi
        ;;
    fail2ban-client) [[ "$*" != 'get sshd maxretry' ]] || echo 3 ;;
    sshd) cat "$state/sshd.txt" ;;
    systemd-analyze)
        case "$*" in
            *journald.conf) printf 'Storage=volatile\nForwardToSyslog=no\n' ;;
            *coredump.conf) printf 'Storage=none\nProcessSizeMax=0\n' ;;
        esac
        ;;
    gpg) echo 'fpr:::::::::75C9DD72C799870E310542E24166F2C257290828:' ;;
    id) echo 'kalimera sudo' ;;
    passwd) echo "$2 P 2026-01-01 0 99999 7 -1" ;;
    systemctl)
        case "$*" in
            'is-active --quiet fail2ban.service') ;;
            'is-active --quiet kalimera-secrets-unlock.service') [[ "$broken" == false ]] || exit 3 ;;
            is-active*) exit 3 ;;
            'is-enabled rsyslog.service') echo masked; exit 1 ;;
            show*) echo 0 ;;
            is-failed*) exit 1 ;;
        esac
        ;;
esac
"""

SSHD_POLICY = """passwordauthentication no
kbdinteractiveauthentication no
authenticationmethods publickey
authorizedkeysfile .ssh/authorized_keys
requiredrsasize 2048
pubkeyacceptedalgorithms ssh-ed25519
x11forwarding no
disableforwarding yes
allowagentforwarding no
allowtcpforwarding no
allowstreamlocalforwarding no
permituserenvironment no
permituserrc no
usedns no
permitrootlogin no
"""

# Команды, которые нужны только проверкам настроек безопасности.
SETTING_TOOLS = ("ufw", "fail2ban-client", "sshd", "systemd-analyze", "gpg", "aa-status", "ss", "visudo",
                 "integrity")
INTEGRITY_FAIL = "FAIL целостность управляемых файлов подтверждена"


class AuditStand(commands_base.CommandCase):
    """ENTRY в каталоге: настоящий server-audit, все его проверки проходят."""

    tools = ("df", "ufw", "fail2ban-client", "sshd", "systemd-analyze", "gpg", "aa-status", "ss", "visudo", "id",
             "passwd", "systemctl")

    def fake(self, path: Path) -> Path:
        path.write_text(SYSTEM_TOOL.replace("STATE_DIRECTORY", shlex.quote(str(self.dir))), encoding="utf-8")
        path.chmod(0o755)
        return path

    def program(self, name: str, body: str) -> Path:
        path = self.dir / name
        path.write_text(f"#!/usr/bin/env bash\nstate={shlex.quote(str(self.dir))}\n{body}", encoding="utf-8")
        path.chmod(0o755)
        return path

    def setUp(self) -> None:
        super().setUp()
        self.system = self.dir / "system"
        etc = self.system / "etc"
        files = {
            etc / "fail2ban" / "jail.d" / "zz-awg-sshd.local":
                "mode = aggressive\nbackend = systemd\nbanaction = ufw\nusedns = no\n"
                "ignoreip = 127.0.0.1/8 ::1 192.0.2.10\n",
            etc / "fail2ban" / "fail2ban.local": "logtarget = SYSTEMD-JOURNAL\ndbfile = :memory:\n",
            etc / "apt" / "sources.list.d" / "amnezia-ppa.sources":
                f"Signed-By: {etc}/apt/keyrings/amnezia-ppa.asc\n",
            etc / "sudoers.d" / "90-kalimera-admin": "# ограниченная политика\n",
            self.system / "home" / "kalimera" / ".ssh" / "authorized_keys": "# ключ администратора\n",
            self.dir / "sshd.txt": SSHD_POLICY,
            self.dir / "health.rows": "",
            self.dir / "health.code": "0\n",
        }
        for path, text in files.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        # Параметры основного клиентского профиля для vpn-user: на исправном ENTRY файл на месте.
        self.profile_parameters(etc / "awg" / "client-profiles", standard="S1 = 32\nS2 = 40\n")
        self.deploy_mark = self.run_dir / "kalimera-deploy.active"
        (self.system / "root").mkdir()
        for name in ("bash_history", "lesshst", "viminfo", "nano_history", "python_history", "mysql_history",
                     "psql_history", "sqlite_history", "wget-hsts"):
            (self.system / "root" / f".{name}").symlink_to("/dev/null")
        (self.run_dir / "kalimerawg-accounting").mkdir()
        (self.system / "var" / "log").mkdir(parents=True)
        for name in ("wtmp", "btmp", "lastlog", "faillog"):
            (self.system / "var" / "log" / name).symlink_to(self.run_dir / "kalimerawg-accounting" / name)
        self.root_keys = self.dir / "root-authorized_keys"
        health = self.program(
            "awg-health",
            'printf \'awg-health %s\\n\' "$*" >>"$state/calls.log"\n'
            'cat "$state/health.rows" >>"$KALIMERA_REPORT_RESULTS"\n'
            'exit "$(cat "$state/health.code")"\n',
        )
        integrity = self.program(
            "awg-managed-integrity",
            'printf \'integrity %s\\n\' "$*" >>"$state/calls.log"\n[[ ! -e "$state/broken-integrity" ]]\n',
        )
        swap = self.program("kalimera-swap", "printf 'none\\nподкачка на диске выключена\\n'\n")
        text = commands_base.render(
            "server-audit.sh.j2",
            awg_node_role="entry",
            awg_health_script_path=str(health),
            awg_managed_integrity_path=str(integrity),
            awg_server_audit_service_name="awg-server-audit.service",
            fail2ban_sshd={"maxretry": 3},
            security_automation_source_ipv4="192.0.2.10",
            security_manage_admin_account=True,
            security_admin_user="kalimera",
            security_admin_command_path=str(integrity),
            security_root_authorized_keys_path=str(self.root_keys),
            ssh_listen_port=56777,
            ansible_port=56777,
            entry_awg0_listen_port=443,
            **self.audit_variables(),
        )
        for path in ("/etc/", "/var/", "/home/"):
            text = text.replace(path, f"{self.system}{path}")
        text = text.replace("/root/.", f"{self.system}/root/.").replace("/usr/local/sbin/kalimera-swap", str(swap))
        self.audit_program = self.install("server-audit", self.local(text))
        self.result = self.run_dir / "awg-server-audit.security"

    def audit_variables(self) -> dict:
        return {}

    def local(self, text: str) -> str:
        return text

    def profile_parameters(self, directory: Path, **profiles: str) -> None:
        """Файлы параметров клиентских профилей, как их ставит роль: читает только root."""
        directory.mkdir(parents=True, exist_ok=True)
        for profile, text in profiles.items():
            path = directory / f"{profile}.params"
            path.write_text(text, encoding="utf-8")
            path.chmod(0o600)

    def health(self, code: int, *failed: str) -> None:
        """Ответ awg-health --strict: код возврата и названия непройденных проверок."""
        level = "WARN" if code == 3 else "FAIL"
        (self.dir / "health.rows").write_text("".join(f"{level}\t{name}\tподсказка\n" for name in failed),
                                              encoding="utf-8")
        (self.dir / "health.code").write_text(f"{code}\n", encoding="utf-8")

    def shell_environment(self, **environment: str) -> dict[str, str]:
        env = {**os.environ, "PATH": f"{self.fakebin}{os.pathsep}{os.environ['PATH']}",
               "KALIMERA_REPORT_STYLE": "plain", "SERVER_AUDIT_LISTENER_RECHECK_SECONDS": "0"}
        env.pop("SERVER_AUDIT_SECURITY_INTERVAL_SECONDS", None)
        env.update(environment)
        return env

    def start(self, program: Path, *arguments: str, **environment: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([self.bash, str(program), *arguments], capture_output=True, text=True,
                              env=self.shell_environment(**environment), timeout=120)

    def audit(self, interval: str | None = None) -> subprocess.CompletedProcess[str]:
        """Запуск аудита; interval - срок, который передаёт монитор Telegram."""
        if interval is None:
            return self.start(self.audit_program)
        return self.start(self.audit_program, SERVER_AUDIT_SECURITY_INTERVAL_SECONDS=interval)

    def count(self, name: str) -> int:
        return len(self.called(f"{name} "))

    def setting_calls(self) -> dict[str, int]:
        return {name: self.count(name) for name in SETTING_TOOLS}

    def break_tool(self, name: str, broken: bool = True) -> None:
        flag = self.dir / f"broken-{name}"
        if broken:
            flag.write_text("", encoding="utf-8")
        else:
            flag.unlink()

    def age_result(self, seconds: int) -> None:
        """Полный аудит был столько секунд назад."""
        lines = self.result.read_text(encoding="utf-8").splitlines()
        lines[0] = str(int(time.time()) - seconds)
        self.result.write_text("\n".join(lines) + "\n", encoding="utf-8")


class Ops06MonitorRepeatsSettingChecksRarely(AuditStand):
    """OPS-06. Монитор Telegram каждую минуту выполнял аудит сервера целиком.

    Настройки безопасности (SSH, UFW, Fail2Ban, журналы, целостность файлов) между
    минутами не меняются, а ради них каждую минуту запускались ufw, fail2ban-client,
    sshd -T, gpg, systemd-analyze и пересчёт хэшей управляемых файлов. Теперь
    монитор повторяет пройденные проверки настроек не чаще одного раза за срок;
    состояние каскада, диск, модули systemd, посторонний root-ключ и непройденные
    проверки проверяются каждый запуск. Остальные запуски аудита не изменились.
    """

    def test_stand_is_a_healthy_server(self) -> None:
        result = self.audit()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Ошибок аудита: 0; предупреждений: 0", result.stdout)
        self.assertTrue(all(self.setting_calls().values()), self.setting_calls())

    def test_other_callers_get_every_check_every_time(self) -> None:
        # Ручной запуск, deploy, cascade-check, экран входа и ночной аудит срок не передают.
        first = self.audit()
        once = self.setting_calls()
        second = self.audit()
        self.assertEqual(second.stdout, first.stdout)
        self.assertEqual(self.setting_calls(), {name: number * 2 for name, number in once.items()})
        self.assertFalse(self.result.exists(), "итог запоминается только для монитора")
        # Итог, оставленный монитором, такой запуск не читает.
        self.audit("900")
        before = self.setting_calls()
        self.audit()
        self.assertEqual(self.setting_calls(), {name: before[name] + once[name] for name in once})

    def test_monitor_repeats_passed_setting_checks_only_after_the_term(self) -> None:
        full = self.audit("900")
        self.assertEqual(full.returncode, 0, full.stdout + full.stderr)
        once = self.setting_calls()
        self.assertTrue(all(once.values()), once)
        self.assertLessEqual(abs(int(self.result.read_text(encoding="utf-8").splitlines()[0]) - time.time()), 60)
        self.assertEqual(self.result.stat().st_mode & 0o777, 0o600)
        for _ in range(3):
            short = self.audit("900")
            self.assertEqual(short.returncode, 0, short.stdout + short.stderr)
            # Отчёт тот же: его строки разбирает монитор.
            self.assertEqual(short.stdout, full.stdout)
        self.assertEqual(self.setting_calls(), once, "проверки настроек повторялись до конца срока")
        # То, что замечает отказ, выполняется каждый запуск.
        self.assertEqual(self.count("awg-health"), 4)
        self.assertEqual(self.count("df"), 4)
        self.assertEqual(len(self.called("systemctl --failed")), 4)
        self.assertEqual(len(self.called("systemctl is-active --quiet fail2ban.service")), 4)
        # Срок вышел: аудит снова полный, и отсчёт начинается заново.
        self.age_result(901)
        self.audit("900")
        self.assertEqual(self.setting_calls(), {name: number * 2 for name, number in once.items()})
        self.audit("900")
        self.assertEqual(self.setting_calls(), {name: number * 2 for name, number in once.items()})

    def test_full_disk_and_foreign_root_key_are_noticed_between_full_audits(self) -> None:
        self.audit("900")
        once = self.setting_calls()
        self.break_tool("df")
        self.root_keys.write_text("ssh-ed25519 KEY посторонний\n", encoding="utf-8")
        result = self.audit("900")
        self.assertEqual(result.returncode, 1, result.stdout)
        lines = result.stdout.splitlines()
        self.assertIn("FAIL корневой раздел заполнен менее чем на 90%", lines)
        self.assertIn("WARN root authorized_keys содержит посторонние ключи; выполните ssh-key-audit", lines)
        self.assertEqual(self.setting_calls(), once)

    def test_run_in_which_the_strict_check_fails_is_a_full_audit(self) -> None:
        # awg-health --strict сам проверяет часть тех же настроек. UFW выключили
        # между полными аудитами: отчёт содержал только строку строгой проверки, а
        # строки самого аудита о той же неисправности появлялись при следующем
        # полном аудите, и монитор слал их вторым сообщением.
        self.audit("900")
        once = self.setting_calls()
        self.break_tool("ufw")
        self.health(1, "UFW активен")
        result = self.audit("900")
        self.assertEqual(result.returncode, 3, result.stdout)
        lines = result.stdout.splitlines()
        for line in (f"FAIL {STRICT_CHECK}: UFW активен", "FAIL UFW активен", "FAIL журналирование UFW отключено"):
            self.assertIn(line, lines)
        self.assertEqual(self.setting_calls(), {name: number * 2 for name, number in once.items()})
        # Пока строгая проверка не проходит, аудит полный при каждом запуске.
        self.assertEqual(self.audit("900").stdout, result.stdout)
        self.assertEqual(self.setting_calls(), {name: number * 3 for name, number in once.items()})
        # UFW включили: это видно сразу, остальные проверки настроек не повторяются.
        self.break_tool("ufw", False)
        self.health(0)
        fixed = self.audit("900")
        self.assertEqual(fixed.returncode, 0, fixed.stdout)
        self.assertEqual(self.setting_calls(), {**{name: number * 3 for name, number in once.items()},
                                                "ufw": once["ufw"] * 4})
        # Код 3 - у awg-health только замечания: аудит тоже полный.
        self.health(3, "таймер аудита сервера")
        noted = self.audit("900")
        self.assertIn(f"FAIL {STRICT_CHECK}: только замечания (таймер аудита сервера)", noted.stdout.splitlines())
        self.assertEqual(self.setting_calls(), {**{name: number * 4 for name, number in once.items()},
                                                "ufw": once["ufw"] * 5})
        # Строгая проверка проходит: итог последнего полного аудита снова действует.
        self.health(0)
        self.assertEqual(self.audit("900").returncode, 0)
        self.assertEqual(self.setting_calls(), {**{name: number * 4 for name, number in once.items()},
                                                "ufw": once["ufw"] * 5})

    def test_during_a_deploy_the_audit_is_full_and_nothing_is_remembered(self) -> None:
        # Deploy меняет и настройки, и сам аудит. Отметку идущего deploy ставят и
        # снимают site.yml, entry.yml и exit.yml.
        self.audit("900")
        once = self.setting_calls()
        self.assertTrue(self.result.exists())
        self.deploy_mark.write_text("", encoding="utf-8")
        for number in (2, 3):
            self.assertEqual(self.audit("900").returncode, 0)
            self.assertEqual(self.setting_calls(), {name: count * number for name, count in once.items()})
            self.assertFalse(self.result.exists(), "итог аудита пережил deploy")
        # Deploy закончился: первый запуск полный, дальше проверки настроек не повторяются.
        self.deploy_mark.unlink()
        for _ in range(2):
            self.assertEqual(self.audit("900").returncode, 0)
            self.assertEqual(self.setting_calls(), {name: count * 4 for name, count in once.items()})
            self.assertTrue(self.result.exists())
        # Забытая отметка (процесс установщика убит) через три часа не действует.
        self.deploy_mark.write_text("", encoding="utf-8")
        forgotten = time.time() - 3 * 3600 - 1
        os.utime(self.deploy_mark, (forgotten, forgotten))
        self.assertEqual(self.audit("900").returncode, 0)
        self.assertEqual(self.setting_calls(), {name: count * 4 for name, count in once.items()})
        self.assertTrue(self.result.exists())

    def test_run_in_flight_when_the_deploy_drops_the_result_does_not_write_it_back(self) -> None:
        # Роль останавливает только таймер монитора и удаляет итог. Запуск, начатый
        # за секунды до этого, продолжался и записывал итог уже после сброса: первый
        # запуск после deploy пропускал проверки настроек.
        started, proceed = self.dir / "health.started", self.dir / "health.proceed"
        self.program(
            "awg-health",
            ': >"$state/health.started"\n'
            'for _ in $(seq 600); do [[ ! -e "$state/health.proceed" ]] || break; sleep 0.1; done\n',
        )
        self.deploy_mark.write_text("", encoding="utf-8")
        running = subprocess.Popen(
            [self.bash, str(self.audit_program)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=self.shell_environment(SERVER_AUDIT_SECURITY_INTERVAL_SECONDS="900"))
        try:
            deadline = time.monotonic() + 30
            while not started.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(started.exists(), "аудит не запустился")
            # Этап 26 и сброс итога; затем deploy заканчивается и снимает свою отметку.
            self.result.unlink(missing_ok=True)
            self.deploy_mark.unlink()
            proceed.write_text("", encoding="utf-8")
            self.assertEqual(running.wait(timeout=90), 0)
        finally:
            if running.poll() is None:
                running.kill()
                running.wait()
        self.assertFalse(self.result.exists(), "запуск, шедший во время deploy, записал итог после сброса")
        once = self.setting_calls()
        self.assertTrue(all(once.values()), once)
        # finalize-monitoring включает таймер: первый запуск после deploy - полный аудит.
        for _ in range(2):
            self.assertEqual(self.audit("900").returncode, 0)
            self.assertEqual(self.setting_calls(), {name: number * 2 for name, number in once.items()})
            self.assertTrue(self.result.exists())

    def test_failed_setting_check_is_run_again_every_time(self) -> None:
        # Запомненный отказ держался бы весь срок: разовый сбой стал бы тревогой, а
        # устранённая неисправность числилась бы дальше.
        self.break_tool("integrity")
        full = self.audit("900")
        self.assertEqual(full.returncode, 1, full.stdout)
        self.assertIn(INTEGRITY_FAIL, full.stdout.splitlines())
        once = self.setting_calls()
        short = self.audit("900")
        self.assertEqual(short.stdout, full.stdout)
        self.assertEqual(short.returncode, 1)
        self.assertEqual(self.setting_calls(), {**once, "integrity": 2})
        # Неисправность устранена: следующий же запуск это видит, срока не ждёт.
        self.break_tool("integrity", False)
        fixed = self.audit("900")
        self.assertEqual(fixed.returncode, 0, fixed.stdout)
        self.assertNotIn(INTEGRITY_FAIL, fixed.stdout)
        self.assertEqual(self.setting_calls(), {**once, "integrity": 3})

    def test_setting_broken_after_a_full_audit_is_found_by_the_next_one(self) -> None:
        # Цена решения: о настройке, испорченной между полными аудитами, монитор
        # узнаёт не через минуту, а не позже чем через срок.
        self.audit("900")
        self.break_tool("ufw")
        self.assertEqual(self.audit("900").returncode, 0)
        self.age_result(900)
        result = self.audit("900")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("FAIL UFW активен", result.stdout.splitlines())

    def test_result_that_cannot_be_trusted_gives_a_full_audit(self) -> None:
        self.audit("900")
        once = self.setting_calls()
        saved = self.result.read_text(encoding="utf-8").splitlines()
        cases = {
            "время из будущего": [str(int(time.time()) + 3600), *saved[1:]],
            "вместо времени мусор": ["вчера", *saved[1:]],
            "время с ведущим нулём": ["0" + saved[0], *saved[1:]],
            "пустой файл": [],
        }
        for number, (case, lines) in enumerate(cases.items(), start=2):
            with self.subTest(case=case):
                self.result.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
                result = self.audit("900")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.setting_calls(), {tool: count * number for tool, count in once.items()})
                # Полный аудит оставил верный итог.
                self.assertEqual(self.result.read_text(encoding="utf-8").splitlines()[1:], saved[1:])

    def test_term_that_is_not_a_number_of_seconds_means_no_thinning(self) -> None:
        once: dict[str, int] = {}
        for number, interval in enumerate(("0", "", "15m", "-5", "900 ", "1000000"), start=1):
            with self.subTest(interval=interval):
                self.assertEqual(self.audit(interval).returncode, 0)
                once = once or self.setting_calls()
                self.assertEqual(self.setting_calls(), {tool: count * number for tool, count in once.items()})
                self.assertFalse(self.result.exists())

    def test_result_is_not_inherited_by_programs_the_audit_starts(self) -> None:
        # Вложенные программы срок не получают: переменная сбрасывается сразу.
        (self.dir / "awg-health").write_text(
            "#!/usr/bin/env bash\n"
            f"printenv SERVER_AUDIT_SECURITY_INTERVAL_SECONDS >{shlex.quote(str(self.dir / 'inherited'))} || true\n",
            encoding="utf-8",
        )
        self.assertEqual(self.audit("900").returncode, 0)
        self.assertEqual((self.dir / "inherited").read_text(encoding="utf-8"), "")


class Ops06MonitorMessages(AuditStand):
    """OPS-06. Сообщения монитора при редком повторе проверок настроек.

    Неисправность, найденная полным аудитом, сообщается один раз и числится, пока
    она есть: запуск между полными аудитами не повторяет тревогу и не объявляет
    восстановление, которого не было.
    """

    def setUp(self) -> None:
        super().setUp()
        self.env_file = self.dir / "telegram.env"
        self.env_file.write_text("TELEGRAM_BOT_TOKEN=123456:test-token-value\nTELEGRAM_CHAT_ID=1\n", encoding="utf-8")
        self.sent_log = self.dir / "sent.log"
        curl = self.fakebin / "curl"
        curl.write_text(
            "#!/usr/bin/env bash\ncat >/dev/null\n"
            'for argument in "$@"; do\n'
            '    [[ "$argument" != text=* ]] || '
            f"printf '%s\\x1e' \"${{argument#text=}}\" >>{shlex.quote(str(self.sent_log))}\n"
            "done\n",
            encoding="utf-8",
        )
        curl.chmod(0o755)

    def monitor(self, **variables: object) -> Path:
        text = commands_base.render(
            "telegram-monitor.sh.j2",
            awg_telegram_monitor_env_path=str(self.env_file),
            awg_telegram_monitor_state_dir=str(self.dir / "state"),
            awg_node_role="entry",
            entry_ru_proxy_enabled=False,
            awg_server_audit_path=str(self.audit_program),
            **variables,
        )
        return self.install("awg-telegram-monitor", text)

    def check(self, program: Path) -> None:
        result = self.start(program)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def sent(self) -> list[str]:
        if not self.sent_log.exists():
            return []
        return [item for item in self.sent_log.read_text(encoding="utf-8").split("\x1e") if item]

    def status(self) -> str:
        return (self.dir / "state" / "status").read_text(encoding="utf-8").strip()

    def test_monitor_gives_the_term_and_the_first_run_after_boot_is_full(self) -> None:
        program = self.monitor()
        self.check(program)
        once = self.setting_calls()
        self.assertTrue(all(once.values()), once)
        self.assertEqual(self.status(), "healthy")
        for _ in range(2):
            self.check(program)
        self.assertEqual(self.setting_calls(), once)
        self.assertEqual(self.count("awg-health"), 3)
        # Срок по умолчанию - 15 минут.
        self.age_result(14 * 60)
        self.check(program)
        self.assertEqual(self.setting_calls(), once)
        self.age_result(15 * 60)
        self.check(program)
        self.assertEqual(self.setting_calls(), {name: number * 2 for name, number in once.items()})
        # Перезагрузка: /run пуст, итога прошлой загрузки нет.
        self.result.unlink()
        self.check(program)
        self.assertEqual(self.setting_calls(), {name: number * 3 for name, number in once.items()})
        self.assertEqual(self.sent(), [])

    def test_term_comes_from_the_inventory_and_zero_keeps_the_former_behaviour(self) -> None:
        program = self.monitor(awg_telegram_monitor_full_audit_minutes=2)
        self.check(program)
        once = self.setting_calls()
        self.age_result(90)
        self.check(program)
        self.assertEqual(self.setting_calls(), once)
        self.age_result(120)
        self.check(program)
        self.assertEqual(self.setting_calls(), {name: number * 2 for name, number in once.items()})
        self.result.unlink()
        every_time = self.monitor(awg_telegram_monitor_full_audit_minutes=0)
        for _ in range(2):
            self.check(every_time)
        self.assertEqual(self.setting_calls(), {name: number * 4 for name, number in once.items()})
        self.assertFalse(self.result.exists())

    def test_problem_is_reported_once_and_recovery_is_announced_when_it_is_real(self) -> None:
        program = self.monitor(awg_telegram_monitor_fail_delay=0)
        self.check(program)
        self.break_tool("integrity")
        self.age_result(900)
        for _ in range(4):
            self.check(program)
        self.assertEqual(self.sent(), [f"AWG ENTRY: проверка состояния не пройдена\n{INTEGRITY_FAIL}"])
        self.assertEqual(self.status(), "failed")
        self.assertEqual(self.count("ufw"), 4, "повторялась только непройденная проверка")
        # К давней неисправности добавился отказ службы: о нём сообщается сразу.
        (self.dir / "health.rows").write_text("FAIL\tслужба sing-box\tподсказка\n", encoding="utf-8")
        (self.dir / "health.code").write_text("1\n", encoding="utf-8")
        self.check(program)
        self.check(program)
        self.assertEqual(
            self.sent()[1:],
            ["AWG ENTRY: к непройденным проверкам добавились новые\n"
             "FAIL строгая проверка роли сервера: служба sing-box"],
        )
        (self.dir / "health.code").write_text("0\n", encoding="utf-8")
        self.check(program)
        self.assertEqual(len(self.sent()), 2, "восстановление объявлено при неустранённой неисправности")
        self.break_tool("integrity", False)
        self.check(program)
        self.assertEqual(self.sent()[2:], ["AWG ENTRY: состояние восстановлено"])
        self.assertEqual(self.status(), "healthy")

    def test_one_off_failure_of_a_setting_check_still_raises_no_alarm(self) -> None:
        # Полный аудит попал на перезапись файлов при deploy. Через минуту проверка
        # проходит: сбой моложе выдержки, сообщения нет, как и до изменения.
        program = self.monitor()
        self.check(program)
        self.age_result(900)
        self.break_tool("integrity")
        self.check(program)
        self.assertTrue((self.dir / "state" / "failed-since").exists())
        self.break_tool("integrity", False)
        self.check(program)
        self.assertFalse((self.dir / "state" / "failed-since").exists())
        self.assertEqual(self.sent(), [])
        self.assertEqual(self.status(), "healthy")

    def test_fault_seen_by_the_strict_check_and_by_the_audit_gives_one_message(self) -> None:
        # UFW выключили между полными аудитами. Это видят и awg-health --strict, и
        # проверки настроек самого аудита. Приходило два сообщения: сразу - строка
        # строгой проверки, при следующем полном аудите - «к непройденным проверкам
        # добавились новые» со строками аудита о той же неисправности.
        program = self.monitor(awg_telegram_monitor_fail_delay=0)
        self.check(program)
        self.break_tool("ufw")
        self.health(1, "UFW активен")
        for _ in range(3):
            self.check(program)
        self.age_result(900)
        for _ in range(3):
            self.check(program)
        self.assertEqual(
            self.sent(),
            ["AWG ENTRY: проверка состояния не пройдена\n"
             f"FAIL {STRICT_CHECK}: UFW активен\nFAIL UFW активен\nFAIL журналирование UFW отключено"],
        )
        self.break_tool("ufw", False)
        self.health(0)
        self.check(program)
        self.assertEqual(self.sent()[1:], ["AWG ENTRY: состояние восстановлено"])
        self.assertEqual(self.status(), "healthy")

    def test_recovery_of_the_strict_check_does_not_hide_what_the_same_run_found(self) -> None:
        # Отказала служба, и в те же минуты изменён управляемый файл. Служба
        # вернулась, файл остался изменённым: итог аудита, запомненный до отказа,
        # целостность файлов пройденной больше не считает.
        program = self.monitor(awg_telegram_monitor_fail_delay=0)
        self.check(program)
        self.break_tool("integrity")
        self.health(1, "служба sing-box")
        self.check(program)
        self.assertEqual(
            self.sent(),
            [f"AWG ENTRY: проверка состояния не пройдена\nFAIL {STRICT_CHECK}: служба sing-box\n{INTEGRITY_FAIL}"],
        )
        self.health(0)
        for _ in range(2):
            self.check(program)
        self.assertEqual(len(self.sent()), 1, "восстановление объявлено при неустранённой неисправности")
        self.assertEqual(self.status(), "failed")
        self.break_tool("integrity", False)
        self.check(program)
        self.assertEqual(self.sent()[1:], ["AWG ENTRY: состояние восстановлено"])


class Ops06RoleSettings(plays_base.StandCase):
    """OPS-06. Срок полного аудита - настройка inventory с проверенными границами."""

    def test_default_is_fifteen_minutes_and_the_example_inventory_names_it(self) -> None:
        defaults = yaml.safe_load(DEFAULTS.read_text(encoding="utf-8"))
        example = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
        self.assertEqual(defaults["awg_telegram_monitor_full_audit_minutes"], 15)
        self.assertEqual(example["awg_telegram_monitor_full_audit_minutes"], 15)
        # Итог лежит в /run и не переживает перезагрузку.
        self.assertTrue(defaults["awg_server_audit_security_state_path"].startswith("/run/"))
        # В примере настройка стоит сразу после интервала монитора и описана.
        lines = EXAMPLE.read_text(encoding="utf-8").splitlines()
        place = lines.index("awg_telegram_monitor_full_audit_minutes: 15")
        interval = lines.index("awg_telegram_monitor_interval: 60s")
        self.assertLess(interval, place)
        self.assertTrue(lines[interval + 1:place])
        self.assertTrue(all(line.startswith("# ") for line in lines[interval + 1:place]))

    def test_role_accepts_only_whole_minutes_within_the_range(self) -> None:
        check = plays_base.top_tasks(TASKS, "Проверка срока полного аудита для Telegram-мониторинга")[0]
        values = [15, 0, 1, 60, "30", 61, 600, -1, "15m", "", 1.5, None]
        tasks = []
        for number, value in enumerate(values):
            tasks.append({**check, "vars": {"awg_telegram_monitor_full_audit_minutes": value},
                          "ignore_errors": True, "register": f"verdict_{number}"})
        verdicts = "{{ [" + ", ".join(f"verdict_{number} is failed" for number in range(len(values))) + "] | to_json }}"
        tasks.append({"name": "Итог", "ansible.builtin.copy": {"dest": str(self.work / "verdicts.json"),
                                                              "content": verdicts}})
        self.assertEqual(self.play("entry-main", tasks), 0, self.output)
        refused = json.loads((self.work / "verdicts.json").read_text(encoding="utf-8"))
        self.assertEqual(dict(zip(map(repr, values), refused)),
                         dict(zip(map(repr, values), [False] * 5 + [True] * 7)))

    def test_deploy_drops_the_remembered_result(self) -> None:
        # Deploy меняет настройки и сам server-audit; он же включает мониторинг.
        document = plays_base.document(TASKS)
        names = [item.get("name") for item in document]
        reset = names.index("Сброс итога полного аудита Telegram-мониторинга")
        self.assertGreater(reset, names.index("Включение: администрирование - этап 26"))
        self.assertGreater(reset, names.index("Установка: администрирование - этап 5"))
        result = self.work / "awg-server-audit.security"
        result.write_text("1\n", encoding="utf-8")
        self.assertEqual(self.play("entry-main", [document[reset]], awg_server_audit_security_state_path=str(result)),
                         0, self.output)
        self.assertFalse(result.exists())


def profile_lines(settings: dict, kind: str) -> list[str]:
    """Строки параметров профиля в конфиге клиента, какими их писала vpn-user до изменения."""
    if kind == "old":
        profile = settings["entry_legacy_awg_obfuscation"]
        return [f"{name.upper()} = {profile[name]}" for name in ("s1", "s2", "h1", "h2", "h3", "h4")]
    names = ("s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5")
    if kind == "standard":
        profile = settings["entry_awg0_obfuscation"]
        return [f"{name.upper()} = {profile[name]}" for name in names]
    profile = settings["entry_mobile_awg_obfuscation"]
    return [f"{name.upper()} = {profile[name]}" for name in names] + [
        f"HeaderProtectionKey = {settings['vault_awg_entry_mobile_header_protection_key']}",
        f"ContentPaddingAddition = {settings['awg3_mobile_content_padding_addition']}",
        f"RekeyAfterTime = {settings['awg3_mobile_rekey_after_time']}",
        f"RekeyTimeout = {settings['awg3_mobile_rekey_timeout']}",
        f"RejectAfterTime = {settings['awg3_mobile_reject_after_time']}",
        f"KeepaliveTimeout = {settings['awg3_mobile_keepalive_timeout']}",
        f"MaxHandshakeAttempts = {settings['awg3_mobile_max_handshake_attempts']}",
        "RandomTrailers = on",
        "DisableCookies = on",
    ]


def client_parameters(config: Path) -> list[str]:
    """Блок параметров профиля из конфига клиента: строки после Jmax до пустой строки."""
    lines = config.read_text(encoding="utf-8").splitlines()
    start = next(index for index, line in enumerate(lines) if line.startswith("Jmax = ")) + 1
    return lines[start:lines.index("", start)]


class ProfileStand(ports_base.PortCase):
    """ENTRY в каталоге: vpn-user из шаблона, параметры профилей - файлами в хранилище."""

    def setUp(self) -> None:
        if not PROFILE_PARAMS.is_file():
            self.fail("роль не ставит параметры клиентских профилей отдельным файлом: они вписаны в vpn-user")
        super().setUp()
        self.key = self.vpn_settings["vault_awg_entry_mobile_header_protection_key"]
        # Хранилище секретов открыто: отметку ставит kalimera-secretctl.
        self.unlocked = self.run_dir / "kalimera-secrets" / ".unlocked"
        self.unlocked.parent.mkdir()
        self.unlocked.write_text("", encoding="utf-8")


class Ops05VpnUserReadsProfileParametersFromTheVault(ProfileStand):
    """OPS-05. Ключ HeaderProtectionKey mobile/AWG3+ лежал в /usr/local/sbin/vpn-user.

    Значение из Vault и параметры маскировки S1-S4, H1-H4, I1-I5 всех профилей
    были вписаны в программу на обычном диске, вне хранилища секретов в памяти и
    зашифрованного пакета. Теперь это файлы параметров в хранилище (/etc/awg),
    которые vpn-user читает при запуске. Сами параметры не меняются.
    """

    def test_program_on_disk_carries_no_key_and_no_masking_parameters(self) -> None:
        text = self.vpn.read_text(encoding="utf-8")
        self.assertNotIn(self.key, text)
        self.assertEqual(PARAMETER_LINE.findall(text), [])
        for name in ("entry_awg0_obfuscation", "entry_mobile_awg_obfuscation"):
            self.assertNotIn(str(self.vpn_settings[name]["i1"]), text)
        # Ключ есть только в файле параметров, доступном одному root.
        holder = self.profile_params / "mobile.params"
        self.assertIn(f"HeaderProtectionKey = {self.key}\n", holder.read_text(encoding="utf-8"))
        self.assertEqual(holder.stat().st_mode & 0o777, 0o600)

    def test_new_clients_get_the_same_parameters_as_before(self) -> None:
        for name, profile, kind in (("laptop", "balanced", "standard"), ("phone", "mobile", "mobile"),
                                    ("keenetic", "old", "old")):
            with self.subTest(profile=profile):
                result = self.vpn_user(name, profile)
                self.assertEqual(result.returncode, 0, result.stderr)
                expected = profile_lines(self.vpn_settings, kind)
                self.assertEqual(client_parameters(self.output / f"{name}.conf"), expected)
                # Клиенту показан тот же конфиг, что записан на ENTRY.
                self.assertEqual([line for line in result.stdout.splitlines() if line in expected], expected)

    def test_export_takes_the_packets_and_timers_from_the_parameter_file(self) -> None:
        # Deploy сменил пакеты I1-I5 и таймеры: меняется файл параметров, а не программа.
        for name, profile in (("laptop", "balanced"), ("phone", "mobile")):
            self.assertEqual(self.vpn_user(name, profile).returncode, 0)
        program = self.vpn.read_bytes()
        for kind in ("standard", "mobile"):
            path = self.profile_params / f"{kind}.params"
            text = re.sub(r"(?m)^I1 = .*$", f"I1 = <b 0x{kind.encode().hex()}>", path.read_text(encoding="utf-8"))
            path.write_text(re.sub(r"(?m)^RekeyAfterTime = .*$", "RekeyAfterTime = 100-120", text), encoding="utf-8")
        saved = (self.output / "phone.conf").read_text(encoding="utf-8")
        laptop = self.vpn_user("export", "laptop")
        phone = self.vpn_user("export", "phone")
        self.assertEqual((laptop.returncode, phone.returncode), (0, 0), laptop.stderr + phone.stderr)
        self.assertIn(f"I1 = <b 0x{b'standard'.hex()}>\n", laptop.stdout)
        self.assertIn(f"I1 = <b 0x{b'mobile'.hex()}>\n", phone.stdout)
        self.assertIn("RekeyAfterTime = 100-120\n", phone.stdout)
        self.assertNotIn("RekeyAfterTime = 120-180\n", phone.stdout)
        # Остальное выдаётся как сохранено: ключ, S1-S4, H1-H4.
        self.assertIn(f"HeaderProtectionKey = {self.key}\n", phone.stdout)
        self.assertEqual(self.vpn.read_bytes(), program)
        self.assertEqual((self.output / "phone.conf").read_text(encoding="utf-8"), saved)

    def refused(self, name: str, profile: str) -> subprocess.CompletedProcess[str]:
        """Создание клиента остановлено до ключей: ни файлов, ни peer, ни включённого интерфейса."""
        self.calls.write_text("", encoding="utf-8")
        result = self.vpn_user(name, profile)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("PrivateKey", result.stderr)
        self.assertNotIn("Не удалось создать VPN-пользователя", result.stderr)
        self.assertEqual(list(self.output.glob(f"{name}*")), [])
        self.assertEqual([path for peers in self.peers.values() for path in peers.glob(f"{name}*")], [])
        self.assertEqual(self.calls.read_text(encoding="utf-8"), "")
        return result

    def test_creation_without_parameters_stops_with_the_reason(self) -> None:
        holder = self.profile_params / "mobile.params"
        complete = holder.read_text(encoding="utf-8")
        cases = {
            "файла нет": None,
            "файл пуст": "",
            "в файле нет ключа": "".join(line for line in complete.splitlines(True)
                                         if not line.startswith("HeaderProtectionKey")),
        }
        for case, content in cases.items():
            with self.subTest(case=case):
                holder.unlink(missing_ok=True)
                if content is not None:
                    holder.write_text(content, encoding="utf-8")
                result = self.refused("phone", "mobile")
                self.assertIn(f"Параметры профиля mobile/AWG3+ недоступны ({holder}). VPN-пользователь не создан.",
                              result.stderr)
                self.assertIn("kalimera-deploy --resume", result.stderr)
        # Остальные профили от этого файла не зависят.
        self.assertEqual(self.vpn_user("laptop", "balanced").returncode, 0)
        (self.profile_params / "standard.params").unlink()
        self.assertIn("Параметры профиля masking недоступны", self.refused("router", "masking").stderr)

    @unittest.skipUnless(secrets_base.vault_available(), "нужны ssss и cryptography")
    def test_parameters_survive_a_reboot_and_a_closed_vault_is_named(self) -> None:
        # /etc/awg, каталоги клиентов и копий лежат в хранилище, как на сервере.
        vault = secrets_base.Vault(
            self.dir / "vault", [(self.dir / "peers", "awg"), (self.output, "clients"), (self.backups, "backups")]
        )
        vault.open()
        vault.peer_up.write_text("", encoding="utf-8")
        vault.wrapper(self.fakebin / "kalimera-secretctl", self.calls)
        shutil.rmtree(self.unlocked.parent)
        self.unlocked.parent.symlink_to(vault.runtime)
        self.assertEqual(self.profile_params.resolve(), (vault.runtime / "awg" / "client-profiles").resolve())
        # Deploy на действующем каскаде пишет файл через ссылку /etc/awg и в конце
        # сохраняет хранилище: после перезагрузки файл на месте, с теми же правами.
        holder = self.profile_params / "mobile.params"
        changed = holder.read_text(encoding="utf-8").replace("RekeyAfterTime = 120-180", "RekeyAfterTime = 100-120")
        holder.write_text(changed, encoding="utf-8")
        self.assertEqual(vault.must("seal", peer=True).strip(), "changed")
        vault.reboot()
        self.assertIn(f"HeaderProtectionKey = {self.key}\n", holder.read_text(encoding="utf-8"))
        self.assertIn("RekeyAfterTime = 100-120\n", holder.read_text(encoding="utf-8"))
        self.assertEqual(holder.stat().st_mode & 0o777, 0o600)
        self.vpn_settings["awg3_mobile_rekey_after_time"] = "100-120"
        created = self.vpn_user("phone", "mobile")
        self.assertEqual(created.returncode, 0, created.stderr)
        self.assertEqual(client_parameters(self.output / "phone.conf"), profile_lines(self.vpn_settings, "mobile"))
        # Сервер загрузился, а хранилище не открылось: второй сервер каскада не отдал долю ключа.
        shutil.rmtree(vault.runtime)
        closed = self.refused("tablet", "mobile")
        self.assertIn("Хранилище секретов закрыто", closed.stderr)
        self.assertIn("kalimera-secretctl status", closed.stderr)
        self.assertNotIn("kalimera-deploy --resume", closed.stderr)
        # Хранилище открылось: клиент создаётся, ничего перевыпускать не нужно.
        vault.must("unlock", peer=True)
        again = self.vpn_user("tablet", "mobile")
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(client_parameters(self.output / "tablet.conf"), profile_lines(self.vpn_settings, "mobile"))

    @unittest.skipUnless(secrets_base.vault_available(), "нужны ssss и cryptography")
    def test_files_that_no_seal_has_saved_are_lost_at_reboot_and_the_command_says_so(self) -> None:
        # ENTRY до обновления: в зашифрованном пакете каталога параметров нет.
        shutil.rmtree(self.profile_params)
        vault = secrets_base.Vault(
            self.dir / "vault", [(self.dir / "peers", "awg"), (self.output, "clients"), (self.backups, "backups")]
        )
        vault.open()
        vault.peer_up.write_text("", encoding="utf-8")
        vault.wrapper(self.fakebin / "kalimera-secretctl", self.calls)
        shutil.rmtree(self.unlocked.parent)
        self.unlocked.parent.symlink_to(vault.runtime)
        # Deploy поставил файлы (через ссылку /etc/awg - в память) и новую программу
        # и остановился раньше, чем хранилище сохранено. До перезагрузки всё работает.
        ports_base.write_profile_params(self.profile_params, **self.vpn_settings)
        self.assertEqual(vault.ctl("seal-status", peer=False).returncode, 1)
        vault.reboot()
        self.assertFalse(self.profile_params.exists())
        for name, profile, label in (("phone", "mobile", "mobile/AWG3+"), ("laptop", "balanced", "balanced")):
            refused = self.refused(name, profile)
            self.assertIn(f"Параметры профиля {label} недоступны", refused.stderr)
            self.assertIn("Восстановить: kalimera-deploy --resume", refused.stderr)
        # kalimera-deploy --resume ставит файлы снова. Сохраняет их любое сохранение
        # хранилища, не только deploy: здесь - создание клиента.
        ports_base.write_profile_params(self.profile_params, **self.vpn_settings)
        created = self.vpn_user("laptop", "balanced")
        self.assertEqual(created.returncode, 0, created.stderr)
        self.assertEqual(vault.ctl("seal-status", peer=False).returncode, 0)
        vault.reboot()
        for kind in ("standard", "old", "mobile"):
            path = self.profile_params / f"{kind}.params"
            self.assertEqual(path.read_text(encoding="utf-8").splitlines(), profile_lines(self.vpn_settings, kind))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)


def run_play(work: Path, tasks: list, variables: dict, *arguments: str) -> tuple[int, str]:
    """Задачи роли настоящим ansible-playbook на этом компьютере; вывод возвращается целиком."""
    work.mkdir(exist_ok=True)
    (work / "inventory.yml").write_text(yaml.safe_dump(plays_base.INVENTORY), encoding="utf-8")
    book = work / "play.yml"
    book.write_text(
        yaml.safe_dump([{"name": "Стенд", "hosts": "entry-main", "gather_facts": False, "tasks": tasks}],
                       allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )
    environment = dict(os.environ, ANSIBLE_NOCOLOR="1", ANSIBLE_LOCALHOST_WARNING="False",
                       ANSIBLE_RETRY_FILES_ENABLED="False", ANSIBLE_HOME=str(work / "home"),
                       ANSIBLE_LOCAL_TEMP=str(work / "tmp"), ANSIBLE_REMOTE_TEMP=str(work / "tmp"))
    environment.pop("ANSIBLE_CONFIG", None)
    result = subprocess.run(
        [plays_base.PLAYBOOK, "-i", str(work / "inventory.yml"), str(book), "-e", json.dumps(variables), *arguments],
        capture_output=True, text=True, cwd=work, env=environment, timeout=600, check=False)
    return result.returncode, result.stdout + result.stderr


class Ops05DeployInstallsParametersBeforeTheProgram(ProfileStand):
    """OPS-05. Обновление действующего каскада: файлы параметров, затем программа.

    Задачи роли operations выполняет настоящий ansible-playbook: каталог, файлы
    параметров и vpn-user формируются из шаблонов роли. До запуска на «сервере»
    лежит прежняя vpn-user с вписанным ключом, файлов параметров нет.
    """

    DIRECTORIES = "Создание: администрирование - этап 8"
    PARAMETERS = "Установка параметров клиентских профилей для vpn-user"
    PROGRAMS = "Установка: администрирование - этап 10"

    def setUp(self) -> None:
        super().setUp()
        if not plays_base.PLAYBOOK:
            self.skipTest("нужен ansible-playbook")
        shutil.rmtree(self.profile_params)
        self.sbin = self.dir / "sbin"
        self.sbin.mkdir()
        self.program = self.sbin / "vpn-user"
        self.former = f"#!/usr/bin/env bash\n# прежняя версия\nHeaderProtectionKey = {self.key}\n"
        self.program.write_text(self.former, encoding="utf-8")
        self.variables = {**self.vpn_settings, "awg_node_role": "entry",
                          "awg_domain_policy_dir": str(self.dir / "peers" / "domain-policy")}

    def role_tasks(self) -> list[dict]:
        # Порядок в роли: каталог, файлы параметров, программа. Иначе top_tasks их не находит.
        directories, parameters, programs = copy.deepcopy(
            plays_base.top_tasks(TASKS, self.DIRECTORIES, self.PARAMETERS, self.PROGRAMS))
        for task in (directories, parameters, programs):
            for module in ("ansible.builtin.file", "ansible.builtin.template"):
                task.get(module, {}).pop("owner", None)
                task.get(module, {}).pop("group", None)
        parameters["ansible.builtin.template"]["src"] = str(PROFILE_PARAMS)
        programs["ansible.builtin.template"].update(
            src=f"{TEMPLATES}/{{{{ item.src }}}}", dest=f"{self.sbin}/{{{{ item.dest }}}}")
        programs["loop"] = [item for item in programs["loop"] if item["dest"] == "vpn-user"]
        self.assertEqual(len(programs["loop"]), 1)
        return [directories, parameters, plays_base.STOP, programs]

    def deploy(self, *arguments: str, tasks: list | None = None, **variables: object) -> tuple[int, str]:
        return run_play(self.dir / "ansible", tasks or self.role_tasks(), {**self.variables, **variables}, *arguments)

    def test_deploy_moves_the_parameters_into_the_vault_directory(self) -> None:
        code, output = self.deploy("--diff")
        self.assertEqual(code, 0, output)
        # Ни новые файлы, ни удаляемая строка прежней программы в вывод не попали.
        self.assertNotIn(self.key, output)
        program = self.program.read_text(encoding="utf-8")
        self.assertNotIn(self.key, program)
        self.assertEqual(PARAMETER_LINE.findall(program), [])
        self.assertEqual(self.profile_params.stat().st_mode & 0o777, 0o700)
        self.assertEqual(sorted(path.name for path in self.profile_params.iterdir()),
                         ["mobile.params", "old.params", "standard.params"])
        for kind in ("standard", "old", "mobile"):
            path = self.profile_params / f"{kind}.params"
            # Файл - ровно те строки, что раньше были вписаны в программу.
            self.assertEqual(path.read_text(encoding="utf-8").splitlines(), profile_lines(self.vpn_settings, kind))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        # Программа, сформированная Ansible, выдаёт клиенту ключ из файла.
        self.vpn = self.install("vpn-user", self.local(program))
        created = self.vpn_user("phone", "mobile")
        self.assertEqual(created.returncode, 0, created.stderr)
        self.assertEqual(client_parameters(self.output / "phone.conf"), profile_lines(self.vpn_settings, "mobile"))
        # Повторный deploy ничего не меняет.
        code, output = self.deploy()
        self.assertEqual(code, 0, output)
        self.assertRegex(output, r"entry-main\s+: ok=\d+\s+changed=0\s")

    def test_without_the_guard_the_diff_of_the_first_update_shows_the_key(self) -> None:
        # Контроль к проверке выше: именно diff: false не даёт напечатать прежний ключ.
        tasks = self.role_tasks()
        self.assertIs(tasks[-1].pop("diff"), False)
        code, output = self.deploy("--diff", tasks=tasks)
        self.assertEqual(code, 0, output)
        self.assertIn(f"-HeaderProtectionKey = {self.key}", output)

    def test_tasks_do_not_show_what_they_write(self) -> None:
        directories, parameters, programs = plays_base.top_tasks(TASKS, self.DIRECTORIES, self.PARAMETERS,
                                                                 self.PROGRAMS)
        self.assertIs(parameters["no_log"], True)
        self.assertEqual(parameters["ansible.builtin.template"]["mode"], "0600")
        self.assertIs(programs["diff"], False)
        self.assertIn("{{ awg_client_profile_dir }}", directories["loop"])
        self.assertEqual(directories["ansible.builtin.file"]["mode"], "0700")
        # Каталог лежит в /etc/awg: он уже входит в хранилище секретов и в зашифрованный пакет.
        defaults = yaml.safe_load(DEFAULTS.read_text(encoding="utf-8"))
        self.assertEqual(Path(defaults["awg_client_profile_dir"]).parent, Path("/etc/awg"))
        mappings = (ROOT / "roles" / "runtime_secrets" / "templates" / "config.json.j2").read_text(encoding="utf-8")
        self.assertIn("{'source': '/etc/awg', 'target': 'awg'}", mappings)

    def test_interrupted_deploy_leaves_the_former_program_and_the_new_files(self) -> None:
        # Запуск остановился между файлами параметров и программой: прежняя vpn-user
        # работает как работала, следующий запуск ставит новую.
        code, output = self.deploy(stand_fail=True)
        self.assertNotEqual(code, 0, output)
        self.assertEqual(self.program.read_text(encoding="utf-8"), self.former)
        self.assertTrue((self.profile_params / "mobile.params").is_file())
        code, output = self.deploy()
        self.assertEqual(code, 0, output)
        self.assertNotIn(self.key, self.program.read_text(encoding="utf-8"))

    def test_entry_without_mobile_and_old_profiles_needs_no_mobile_key(self) -> None:
        # В Vault каскада без mobile/AWG3+ ключа может не быть: шаблоны его не требуют.
        self.variables.pop("vault_awg_entry_mobile_header_protection_key")
        code, output = self.deploy(entry_mobile_client_available=False, entry_legacy_client_available=False)
        self.assertEqual(code, 0, output)
        self.assertEqual([path.name for path in self.profile_params.iterdir()], ["standard.params"])
        self.assertEqual(PARAMETER_LINE.findall(self.program.read_text(encoding="utf-8")), [])


class Ops05AuditFindsTheKeyInPrograms(AuditStand):
    """OPS-05. server-audit проверяет, что ключа mobile/AWG3+ нет в /usr/local/sbin.

    Значение ключа аудит берёт из конфигурации интерфейса в хранилище секретов и
    не передаёт его в командной строке.
    """

    def audit_variables(self) -> dict:
        self.sbin = self.dir / "sbin"
        self.sbin.mkdir()
        self.interface = self.dir / "awg-mobile.conf"
        self.profiles = self.dir / "client-profiles"
        return {"entry_mobile_client_available": True, "awg3_mobile_config_path": str(self.interface),
                "awg_client_profile_dir": str(self.profiles)}

    def local(self, text: str) -> str:
        self.assertEqual(text.count(" /usr/local/sbin\n"), 1)
        return text.replace(" /usr/local/sbin\n", f" {self.sbin}\n")

    def setUp(self) -> None:
        super().setUp()
        self.key = ports_base.key("header")
        self.interface.write_text(
            f"[Interface]\nPrivateKey = {ports_base.key('private')}\nHeaderProtectionKey = {self.key}\nJc = 5\n",
            encoding="utf-8",
        )
        (self.sbin / "vpn-user").write_text("#!/usr/bin/env bash\nreadonly profile_params_dir=/etc/awg\n",
                                            encoding="utf-8")
        self.profile_parameters(self.profiles, standard="S1 = 32\n",
                                mobile=f"S1 = 32\nHeaderProtectionKey = {self.key}\n")
        # Настоящий grep; его аргументы записываются.
        grep = shutil.which("grep")
        (self.fakebin / "grep").write_text(
            f"#!/usr/bin/env bash\nprintf 'grep %s\\n' \"$*\" >>{shlex.quote(str(self.dir / 'grep.log'))}\n"
            f"exec {shlex.quote(str(grep))} \"$@\"\n",
            encoding="utf-8",
        )
        (self.fakebin / "grep").chmod(0o755)

    def test_programs_without_the_key_pass(self) -> None:
        result = self.audit()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"OK   {MOBILE_KEY_CHECK}", result.stdout.splitlines())

    def test_program_with_the_key_is_reported_and_the_deploy_is_named(self) -> None:
        # Прежняя vpn-user: deploy ещё не дошёл до неё или программу вернули из копии.
        (self.sbin / "vpn-user").write_text(f"MOBILE\nHeaderProtectionKey = {self.key}\nMOBILE\n", encoding="utf-8")
        results = self.dir / "results"
        result = self.start(self.audit_program, KALIMERA_REPORT_RESULTS=str(results))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"FAIL {MOBILE_KEY_CHECK}", result.stdout.splitlines())
        # Замечание, а не критичная ошибка: каскад работает.
        self.assertIn(f"WARN\t{MOBILE_KEY_CHECK}\tна ENTRY: kalimera-deploy --resume восстановит настройки KalimeraWG",
                      results.read_text(encoding="utf-8").splitlines())
        self.assertNotIn(self.key, result.stdout + result.stderr)
        # Ключ найден и в каталоге глубже.
        (self.sbin / "vpn-user").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
        self.assertEqual(self.audit().returncode, 0)
        (self.sbin / "old").mkdir()
        (self.sbin / "old" / "copy").write_text(f"key={self.key}\n", encoding="utf-8")
        self.assertIn(f"FAIL {MOBILE_KEY_CHECK}", self.audit().stdout.splitlines())

    def test_key_is_not_passed_on_a_command_line(self) -> None:
        self.assertEqual(self.audit().returncode, 0)
        log = (self.dir / "grep.log").read_text(encoding="utf-8")
        self.assertIn(f" {self.sbin}\n", log, "проверка не выполнялась")
        self.assertNotIn(self.key, log)
        self.assertNotIn(self.key, self.calls.read_text(encoding="utf-8"))

    def test_closed_vault_gives_no_verdict_of_this_check(self) -> None:
        # Сравнивать не с чем: о закрытом хранилище сообщают другие проверки.
        (self.sbin / "vpn-user").write_text(f"HeaderProtectionKey = {self.key}\n", encoding="utf-8")
        self.interface.unlink()
        self.assertIn(f"OK   {MOBILE_KEY_CHECK}", self.audit().stdout.splitlines())

    def test_parameter_files_must_be_readable_by_root_only(self) -> None:
        # Файл с ключом - такая же секретная конфигурация, как конфигурация интерфейса.
        holder = self.profiles / "mobile.params"
        holder.chmod(0o644)
        label = "секретные конфигурации имеют права 0600/0400"
        self.assertIn(f"FAIL {label}", self.audit().stdout.splitlines())
        holder.chmod(0o600)
        result = self.audit()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(f"OK   {label}", result.stdout.splitlines())

    def test_monitor_repeats_the_passed_check_rarely(self) -> None:
        self.audit("900")
        searches = len((self.dir / "grep.log").read_text(encoding="utf-8").split(f" {self.sbin}\n")) - 1
        self.assertEqual(searches, 1)
        self.audit("900")
        self.assertEqual(len((self.dir / "grep.log").read_text(encoding="utf-8").split(f" {self.sbin}\n")) - 1, 1)


class Ops05AuditOfAServerWithoutMobile(AuditStand):
    """OPS-05. На сервере без mobile/AWG3+ проверки ключа нет."""

    def test_check_exists_only_where_the_profile_does(self) -> None:
        result = self.audit()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn(MOBILE_KEY_CHECK, result.stdout)
        self.assertNotIn("mobile_key_not_in_programs", self.audit_program.read_text(encoding="utf-8"))

    def test_only_the_main_profile_file_is_required(self) -> None:
        # Профилей old и mobile на этом ENTRY нет: их файлов роль не ставит.
        directory = self.system / "etc" / "awg" / "client-profiles"
        self.assertEqual([path.name for path in directory.iterdir()], ["standard.params"])
        self.assertIn(f"OK   {PROFILE_PARAMS_CHECK}", self.audit().stdout.splitlines())
        (directory / "standard.params").unlink()
        result = self.audit()
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(f"FAIL {PROFILE_PARAMS_CHECK}", result.stdout.splitlines())


class Ops05AuditNoticesMissingProfileParameters(AuditStand):
    """OPS-05. server-audit на ENTRY замечает, что файлов параметров профилей нет.

    Файлы лежат в хранилище секретов и попадают в зашифрованный пакет при его
    сохранении. Deploy остановился до сохранения, ENTRY перезагрузился: файлов
    нет, vpn-user не создаёт клиентов. До первой попытки создать клиента этого
    ничто не показывало.
    """

    HINT = "без них vpn-user не создаёт клиентов, выданные клиенты работают; на ENTRY: kalimera-deploy --resume"

    def audit_variables(self) -> dict:
        self.profiles = self.dir / "client-profiles"
        # kalimera-secretctl verify и служба хранилища отвечают по одному признаку стенда.
        secretctl = self.program("kalimera-secretctl", '[[ ! -e "$state/broken-systemctl" ]]\n')
        return {"entry_mobile_client_available": True, "entry_legacy_client_available": True,
                "awg_client_profile_dir": str(self.profiles),
                "awg3_mobile_config_path": str(self.dir / "awg-mobile.conf"),
                "runtime_secrets_enabled": True,
                "runtime_secrets_service_name": "kalimera-secrets-unlock.service",
                "runtime_secrets_ctl_path": str(secretctl)}

    def setUp(self) -> None:
        super().setUp()
        self.key = ports_base.key("header")
        self.complete = {"standard": "S1 = 32\nS2 = 40\n", "old": "S1 = 15\nS2 = 20\n",
                         "mobile": f"S1 = 32\nHeaderProtectionKey = {self.key}\nRandomTrailers = on\n"}
        self.profile_parameters(self.profiles, **self.complete)
        # Хранилище секретов открыто: отметку ставит kalimera-secretctl.
        self.unlocked = self.run_dir / "kalimera-secrets" / ".unlocked"
        self.unlocked.parent.mkdir()
        self.unlocked.write_text("", encoding="utf-8")

    def test_files_of_every_enabled_profile_in_place_pass(self) -> None:
        result = self.audit()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lines = result.stdout.splitlines()
        self.assertIn(f"OK   {PROFILE_PARAMS_CHECK}", lines)
        self.assertIn(f"OK   {VAULT_CHECK}", lines)

    def test_missing_or_incomplete_file_is_reported_with_the_way_to_restore(self) -> None:
        # Те же случаи, в которых vpn-user отказывается создавать клиента.
        without_key = "".join(line for line in self.complete["mobile"].splitlines(True)
                              if not line.startswith("HeaderProtectionKey"))
        cases = [(f"{profile}: {case}", profile, content)
                 for profile in self.complete for case, content in (("файла нет", None), ("файл пуст", ""))]
        cases.append(("mobile: в файле нет ключа", "mobile", without_key))
        results = self.dir / "results"
        for case, profile, content in cases:
            with self.subTest(case=case):
                holder = self.profiles / f"{profile}.params"
                holder.unlink()
                if content is not None:
                    self.profile_parameters(self.profiles, **{profile: content})
                results.unlink(missing_ok=True)
                result = self.start(self.audit_program, KALIMERA_REPORT_RESULTS=str(results))
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(f"FAIL {PROFILE_PARAMS_CHECK}", result.stdout.splitlines())
                # Замечание, а не критичная ошибка: выданные клиенты работают.
                self.assertIn(f"WARN\t{PROFILE_PARAMS_CHECK}\t{self.HINT}",
                              results.read_text(encoding="utf-8").splitlines())
                self.assertNotIn(self.key, result.stdout + result.stderr)
                self.profile_parameters(self.profiles, **{profile: self.complete[profile]})
        self.assertEqual(self.audit().returncode, 0)

    def test_closed_vault_is_named_by_its_own_check_and_the_files_as_soon_as_it_opens(self) -> None:
        # Сервер загрузился, хранилище ещё закрыто: файлов нет ни у одного профиля,
        # и подсказка про deploy была бы неверной.
        shutil.rmtree(self.profiles)
        self.unlocked.unlink()
        self.break_tool("systemctl")
        closed = self.audit("900").stdout.splitlines()
        self.assertIn(f"FAIL {VAULT_CHECK}", closed)
        self.assertIn(f"OK   {PROFILE_PARAMS_CHECK}", closed)
        # Хранилище открылось, а в зашифрованном пакете файлов не было. Монитор
        # видит это следующим же запуском: срока полного аудита проверка не ждёт.
        self.unlocked.write_text("", encoding="utf-8")
        self.break_tool("systemctl", False)
        opened = self.audit("900")
        self.assertEqual(opened.returncode, 1, opened.stdout)
        self.assertIn(f"FAIL {PROFILE_PARAMS_CHECK}", opened.stdout.splitlines())
        self.assertIn(f"OK   {VAULT_CHECK}", opened.stdout.splitlines())
        # kalimera-deploy --resume поставил файлы снова.
        self.profile_parameters(self.profiles, **self.complete)
        self.assertEqual(self.audit("900").returncode, 0)


if __name__ == "__main__":
    unittest.main()
