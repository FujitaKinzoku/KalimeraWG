"""Аудит 2026-12-22, решение владельца по HEALTH-05: шлюз без пароля - только просмотр.

Документация обещала два уровня доступа: состояние, списки и проверки идут без
пароля, изменения, выдача профилей и ссылок спрашивают пароль sudo
администратора. Шлюз администратора этого не делал: под именем без пароля он
передавал любые аргументы трём десяткам программ, все формы vless-user на FRONT,
kalimera-deploy --resume и cascade-reboot --yes. Тот, у кого есть только SSH-ключ
администратора, без пароля выдавал себе профили, менял российский прокси и
перезагружал каскад.

Здесь настоящий шлюз (шаблон роли security) запускается с подставными
программами. Проверяется, что под именем без пароля выполняются только формы
просмотра, что всё остальное - в том числе действие, которого сегодня нет, -
идёт только под именем с паролем, что канал ENTRY, меню kalimera и короткие
команды оболочки при этом работают, а без терминала изменение получает отказ
сразу, без ожидания ввода.
"""

from __future__ import annotations

import io
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import test_kalimera_menu as menus  # noqa: E402
import test_kalimera_remote as remote  # noqa: E402

ROOT = Path(__file__).parents[1]
SHELL_TOOLS = ROOT / "roles" / "terminal" / "templates" / "kalimera-shell-tools.sh.j2"
BASH = remote.BASH
ROLES = ("entry", "exit", "front")
PASSWORD_NAME = "/usr/local/libexec/kalimera-admin-password"
REFUSAL = "Эта команда выполняется только с паролем sudo:"
# Программы, которые шлюз ENTRY запускает через установщик: подставной deploy.
CONTROLLER = ("kalimera-deploy", "cascade-reboot", "controller-backup", "maintenance-time")


def forms(text: str) -> list:
    """Формы команд из строк «команда аргументы»; пустые строки пропускаются."""
    return [line.split() for line in text.strip().splitlines() if line.strip()]


# Состояние, списки, проверки и справка: без пароля на любом сервере.
VIEW = forms("""
kalimera-status
kalimera-status --login
kalimera-status --commands
kalimera-status --with-commands
kalimera-status --cascade
kalimera-status --cascade --json
kalimera-status --cascade --refresh
kalimera-status --cascade --json --refresh
kalimera-status --help
kalimera-test
awg-health
awg-health --strict
server-audit
server-audit --quiet
cascade-check
cascade-check --tsv
kalimera-updates
kalimera-updates check
self-heal
self-heal status
awg-mobile
awg-mobile status
awg-old status
dns-status
dot-switch
dot-switch status
doh-switch status
reality-dest-switch status
reality-dest-switch list
ru-domain
ru-domain list
se-domain list
entry-domain list
proxy-domain list
warp-bypass list
proxy-address list
ru-direct-ports
ru-direct-ports list
ru-direct-ports status
vpn-user list
vpn-user --help
vpn-user -h
kalimera-secretctl status
kalimera-secretctl verify
kalimera-secretctl check
kalimera-secretctl seal-status
ru-proxy
ru-proxy status
ru-proxy traffic
ru-proxy traffic --hosts
ru-proxy traffic --top 20
ru-proxy traffic --hosts --top 0
ru-proxy traffic --top 5 --hosts
ru-proxy refused
ru-proxy refused list
ru-proxy refused check
ru-proxy refused check --lists
ru-proxy refused check example.com sub.example.org
domain-route example.com
domain-route --json example.com
domain-route example.com sub.example.org --no-resolve
f2b-reset
f2b-reset status
ssh-key-audit
ssh-key-audit status
transport-guard
transport-guard status
transport-guard status --json
reverse-probe
reverse-probe status
reverse-probe status --json
reverse-probe status --report
exit-warp
exit-warp status
exit-warp status --json
exit-warp status --report
exit-warp check
exit-path
exit-path status
exit-path status --json
exit-path status --report
exit-path check
exit-path check standby
exit-path check --hold 60
exit-path check third --hold 900
exit-path speed
exit-path speed primary
exit-path speed --mb 100
exit-path speed standby --mb 20
exit-path quarantine
cascade-maintenance
cascade-maintenance status
cascade-maintenance status --json
kalimera-settings
kalimera-settings --json
kalimera-settings --report
proxy-trackers
proxy-trackers list
proxy-trackers check
proxy-trackers check --banks --heavy
proxy-trackers apply --dry-run
proxy-trackers apply --banks --heavy --dry-run
proxy-trackers apply --dry-run --no-check
proxy-trackers remove --heavy --dry-run
client-direct
client-direct list
client-direct show gov
vless-user list
vless-user list --json
vless-user status
vless-user status --json
vless-user domains
vless-user domains --json
vless-user profiles
vless-user bucket
vless-user bucket status
vless-user bucket window
vless-user announce
vless-user announce show
vless-user route example.com
vless-user route --json example.com a.example.org
vless-user direct phone
vless-user direct phone show
vless-user direct phone check example.com vk.com
kalimera-domains
kalimera-domains status
kalimera-domains check
soax-auto
soax-auto status
soax-auto locations
soax-auto locations --region ru
soax-auto locations --region ru --city msk
soax-auto balance
soax-auto balance --refresh
fail2ban-client status
fail2ban-client status sshd
""")
# То же у команд, которые есть только на ENTRY.
ENTRY_VIEW = forms("""
kalimera-deploy --summary
kalimera-deploy --attach
kalimera-deploy --journal
kalimera-deploy --dns-api
kalimera-deploy --dns-api check
kalimera-deploy --domains
kalimera-deploy --domains list
kalimera-deploy --domains check
kalimera-deploy --spares
kalimera-deploy --spares list
kalimera-deploy --spares check
kalimera-deploy --entry-move-check
cascade-reboot
cascade-reboot status
maintenance-time show
kalimera-settings layers
kalimera-settings layers --all
kalimera-settings layers --json
kalimera-settings layers awg_mtu
""")
# Изменения, выдача профилей и ссылок, вывод секретов: только с паролем sudo.
CHANGE = forms("""
vpn-user phone
vpn-user phone balanced
vpn-user export phone
vpn-user show phone
vpn-user delete phone
vpn-user delete phone --yes
awg-mobile on
awg-mobile off
awg-old on --allow-empty
awg-old off
dot-switch custom 1.1.1.1,1.0.0.1 dns.example.net
dot-switch reset
doh-switch yandex
doh-switch custom 203.0.113.7 dns.example.net /dns-query
doh-switch reset
reality-dest-switch set example.com 443
reality-dest-switch reset
ru-domain add example.com
ru-domain del example.com
ru-domain clear
ru-domain sync
se-domain add example.com sub.example.org
entry-domain del example.com
proxy-domain add example.com --force
proxy-domain add example.com --no-check
warp-bypass add example.com
proxy-address add 203.0.113.0/24
proxy-address del 203.0.113.7
proxy-address clear
proxy-address sync
ru-proxy on
ru-proxy off
ru-proxy refused forget example.com
ru-proxy refused keep-proxy example.com
ru-proxy refused unkeep example.com
ru-proxy-set
ru-proxy-set reset
ru-direct-ports add 587
ru-direct-ports del 587
ru-direct-ports clear
ru-direct-ports apply
f2b-reset --all
f2b-reset 203.0.113.7
ssh-key-audit delete SHA256:fingerprint
kalimera-secretctl seal
kalimera-secretctl unlock
kalimera-secretctl adopt
kalimera-secretctl link
kalimera-secretctl check --recovery-share-file /tmp/share
kalimera-secretctl verify --boot
self-heal run
self-heal on
self-heal off
maintenance
update-all
kalimera-updates install kernel
exit-warp on
exit-warp off
exit-warp transport masque
exit-warp account consumer
exit-path use standby
exit-path prefer primary
exit-path prefer auto
exit-path auto
exit-path works primary --minutes 60
exit-path works off
exit-path drill
exit-path drill --minutes 5
exit-path retest
exit-path transport-drill standby --minutes 3
exit-path quarantine third
exit-path quarantine off
proxy-trackers apply
proxy-trackers apply --banks --heavy
proxy-trackers apply --no-check
proxy-trackers remove
proxy-trackers remove --banks
client-direct add example.com
client-direct add example.com --server
client-direct del example.com
client-direct exclude example.com
client-direct restore example.com
client-direct apply gov banks
client-direct remove gov
client-direct push
vless-user create phone
vless-user create phone tablet cdn
vless-user export phone
vless-user export phone --direct gov,banks
vless-user subscription phone
vless-user subscription phone --new --open 24
vless-user subscription phone --close
vless-user auto phone -
vless-user auto phone r1.json
vless-user auto phone --forget
vless-user bundle phone tablet
vless-user bundle-import --open 24
vless-user direct phone add example.com
vless-user direct phone,tablet exclude vk.com
vless-user direct phone groups gov,banks
vless-user direct phone reset
vless-user profiles --all auto,main
vless-user profiles phone common
vless-user delete phone --yes
vless-user bucket on
vless-user bucket on --hours 3
vless-user bucket off
vless-user bucket check
vless-user bucket window 30
vless-user bucket window default
vless-user announce set Обновите приложение
vless-user announce preset
vless-user announce off
vless-user sync
vless-user subscription-refresh
soax-auto run
soax-auto rotate
kalimera-domains on
kalimera-domains off
kalimera-domains advise
kalimera-domains act
telegram-test
""")
ENTRY_CHANGE = forms("""
kalimera-deploy --resume
kalimera-deploy --resume --entry-move
kalimera-deploy --resume --entry-move --skip-unreachable
kalimera-deploy --resume --update-components
kalimera-deploy --resume --update-xray
kalimera-deploy --resume --rotate-front-disguise
kalimera-deploy --resume --commit-front-replacement
kalimera-deploy --resume --disable-telegram
kalimera-deploy --resume --disable-standby-exit
kalimera-deploy --resume --enable-exit-warp --disable-telegram
kalimera-deploy --resume --skip-unreachable
kalimera-deploy --resume --via-tunnel
kalimera-deploy --resume --raise-mtu
kalimera-deploy --resume --replace-exit
kalimera-deploy --resume --enable-standby-exit
kalimera-deploy --terminal-only
kalimera-deploy --dns-api set
kalimera-deploy --dns-api remove
kalimera-deploy --domains add
kalimera-deploy --domains add cdn2.example.com
kalimera-deploy --domains remove cdn2.example.com
kalimera-deploy --spares add
kalimera-deploy --spares add 203.0.113.9
kalimera-deploy --spares remove 203.0.113.9
kalimera-deploy --resume --replace-exit third --from-spares
cascade-reboot --yes
cascade-reboot --yes --force
cascade-reboot auto on
cascade-reboot auto off
controller-backup
controller-backup key
maintenance-time 02:20 Asia/Manila
""")
# Команды, которые есть только на EXIT и FRONT.
NODE_VIEW = forms("""
entry-address
entry-address status
""")
NODE_CHANGE = forms("""
entry-address allow 203.0.113.7
entry-address cancel
""")
# Этих форм шлюз не выполняет ни под одним именем: отказ сразу, пароль не нужен.
NEVER = forms("""
entry-address allow
entry-address allow entry.example.com
entry-address allow 203.0.113.7 203.0.113.8
entry-address cancel 203.0.113.7
entry-address status --json
exit-warp tick
exit-warp down
transport-guard tick
reverse-probe tick
exit-path tick
exit-path speed-run
vless-user client-direct-receive
vless-user list client-direct-receive
telegram-test --notify текст
soax-auto tick
soax-auto choose-login
kalimera-domains tick
kalimera-domains --report
kalimera-domains status --json
client-direct document
proxy-trackers apply --bogus
fail2ban-client set sshd unbanip 203.0.113.7
kalimera-settings bogus
cascade-maintenance bogus
bash
sh -c id
""")
# То же у ENTRY: форма с ошибкой и форма, которая есть только на EXIT и FRONT.
ENTRY_NEVER = forms("""
kalimera-deploy
kalimera-deploy --resume --bogus
kalimera-deploy --resume --update-xray --enable-telegram
cascade-reboot --now
maintenance-time 25:00 Asia/Manila
controller-backup export
entry-address
entry-address status
entry-address allow 203.0.113.7
entry-address cancel
""")
# То же на EXIT и FRONT: команды, которые выполняет только ENTRY.
ELSEWHERE_NEVER = forms("""
kalimera-deploy --resume
kalimera-deploy --summary
cascade-reboot
cascade-reboot --yes
maintenance-time show
controller-backup
controller-backup key
kalimera-settings layers
kalimera-on front vless-user list
""")
# Формы, которых у программ нет или которые они получат позже, и аргументы,
# лишь похожие на форму просмотра: просмотром не считается ничего из этого.
NOT_LISTED = [
    ["vpn-user", "list", "extra"], ["vpn-user", "list", "--json"], ["vpn-user", "rotate-keys"],
    ["self-heal", "status", "extra"], ["self-heal", "purge"], ["self-heal", "--scheduled"], ["self-heal", "--report"],
    ["maintenance", "--scheduled"], ["kalimera-updates", "--scheduled"], ["kalimera-updates", "install"],
    ["ru-domain", "list", "--defer"], ["ru-domain", "export"], ["proxy-address", "list", "x"],
    ["kalimera-status", "--render", "x"], ["kalimera-status", "--decorate"], ["kalimera-status", "--menu-data"],
    ["kalimera-status", "--cascade", "--reset"], ["awg-health", "--fix"], ["server-audit", "--repair"],
    ["cascade-check", "--tsv", "x"], ["dns-status", "flush"], ["kalimera-test", "--fix"],
    ["kalimera-secretctl", "rotate"], ["kalimera-secretctl", "status", "--recovery-share-file", "/tmp/share"],
    ["ru-proxy", "traffic", "--reset"], ["ru-proxy", "traffic", "--top", "x"], ["ru-proxy", "refused", "clear"],
    ["ru-proxy", "refused", "check", "--lists", "example.com"], ["ru-proxy", "refused", "check", "bad_domain;id"],
    ["domain-route"], ["domain-route", "--json"], ["domain-route", "example.com", "--apply"],
    ["domain-route", "bad domain"], ["f2b-reset", "status", "--all"], ["ssh-key-audit", "status", "delete"],
    ["reality-dest-switch", "list", "apply"], ["dot-switch", "status", "reset"], ["awg-mobile", "status", "on"],
    ["ru-direct-ports", "list", "--defer"], ["exit-path", "check", "--hold", "9999"],
    ["exit-path", "check", "elsewhere"], ["exit-path", "speed", "--mb"], ["exit-path", "status", "--apply"],
    ["vless-user", "list", "--json", "extra"], ["vless-user", "status", "phone"],
    ["vless-user", "profiles", "phone"], ["vless-user", "bucket", "window", "30", "40"],
    ["vless-user", "route"], ["vless-user", "route", "--json"], ["vless-user", "direct", "phone", "check"],
    ["vless-user", "direct", "phone", "show", "extra"], ["vless-user", "direct", "../etc", "show"],
    ["vless-user", "announce", "show", "extra"], ["vless-user", "rekey"],
    # Два слова одним аргументом и пустой аргумент с формой из списка не совпадают.
    ["vpn-user", "list "], ["vpn-user", "list", ""], ["vpn-user", ""], ["self-heal", "status "],
    ["exit-path", "status --json"], ["vless-user", "list --json"], ["kalimera-status", "--cascade --json"],
    ["ru-proxy", "refused check"], ["kalimera-secretctl", "status\n"],
]


def ran(result: subprocess.CompletedProcess, argv: list) -> bool:
    """Подставная программа запущена: она печатает своё имя и аргументы."""
    controller = argv[0] in CONTROLLER or argv[:2] == ["kalimera-settings", "layers"]
    name = "deploy" if controller else argv[0]
    return result.returncode == 0 and result.stdout.decode("utf-8", "replace").startswith(name)


def refused_for_password(result: subprocess.CompletedProcess, argv: list) -> bool:
    """Отказ шлюза без пароля: код 2, программа не запускалась, названа команда с паролем."""
    error = result.stderr.decode("utf-8", "replace")
    return (result.returncode == 2 and result.stdout == b"" and REFUSAL in error
            and f"  sudo {PASSWORD_NAME} {argv[0]}" in error)


@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
class Health05PasswordlessGatewayTests(unittest.TestCase):
    """HEALTH-05: под именем без пароля шлюз выполнял изменения и выдавал профили."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        cls.root = root
        cls.gateways = {(role, tier): remote.FakeGateway(root, role, tier)
                        for role in ROLES for tier in ("open", "password")}

    @classmethod
    def tearDownClass(cls) -> None:
        cls.directory.cleanup()

    def run_gateway(self, role: str, tier: str, argv: list, kind: str = "") -> subprocess.CompletedProcess:
        """Шлюз роли; kind - каким ключом ENTRY открыт канал (так его запускает kalimera-remote)."""
        environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        if kind:
            environment["KALIMERA_REMOTE_KIND"] = kind
        # Ввод закрыт: без терминала шлюз должен ответить сразу, а не ждать.
        return subprocess.run([BASH, str(self.gateways[(role, tier)].path), *argv], capture_output=True,
                              stdin=subprocess.DEVNULL, env=environment, timeout=30)

    def tier(self, role: str, argv: list) -> str:
        return self.run_gateway(role, "open", ["--tier", *argv]).stdout.decode()

    def test_view_forms_run_without_the_password(self) -> None:
        for role in ROLES:
            for argv in VIEW + (ENTRY_VIEW if role == "entry" else NODE_VIEW):
                with self.subTest(role=role, argv=argv):
                    result = self.run_gateway(role, "open", argv)
                    self.assertTrue(ran(result, argv), result.stderr.decode())
                    self.assertEqual(self.tier(role, argv), "open\n")

    def test_changes_profiles_and_secrets_need_the_password_name(self) -> None:
        for role in ROLES:
            for argv in CHANGE + (ENTRY_CHANGE if role == "entry" else NODE_CHANGE):
                with self.subTest(role=role, argv=argv):
                    refused = self.run_gateway(role, "open", argv)
                    self.assertTrue(refused_for_password(refused, argv), (refused.returncode, refused.stderr.decode()))
                    # Под именем с паролем та же форма выполняется.
                    allowed = self.run_gateway(role, "password", argv)
                    self.assertTrue(ran(allowed, argv), allowed.stderr.decode())
                    self.assertEqual(self.tier(role, argv), "password\n")

    def test_everything_not_listed_as_a_view_form_is_denied(self) -> None:
        # Запрет по умолчанию: действие, которое программа получит позже, без пароля
        # не выполнится, пока его не внесут в список просмотра.
        for role in ROLES:
            for argv in NOT_LISTED:
                with self.subTest(role=role, argv=argv):
                    result = self.run_gateway(role, "open", argv)
                    self.assertEqual(result.returncode, 2, result.stderr.decode())
                    self.assertEqual(result.stdout, b"")
                    self.assertIn(REFUSAL, result.stderr.decode())
                    self.assertEqual(self.tier(role, argv), "password\n")

    def test_refusal_names_the_command_to_run_with_the_password(self) -> None:
        # Строку отказа повторяют как есть: аргумент с пробелом в ней в кавычках.
        result = self.run_gateway("front", "open", ["vless-user", "announce", "set", "Обновите приложение"])
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stderr.decode().splitlines(), [
            REFUSAL, f"  sudo {PASSWORD_NAME} vless-user announce set 'Обновите приложение'"])
        result = self.run_gateway("entry", "open", ["ru-domain", "add", "example.com"])
        self.assertEqual(result.stderr.decode().splitlines(), [
            REFUSAL, f"  sudo {PASSWORD_NAME} ru-domain add example.com"])
        words = shlex.split(self.run_gateway("entry", "open", ["vpn-user", "it's", "a b"]).stderr.decode()
                            .splitlines()[1])
        self.assertEqual(words, ["sudo", PASSWORD_NAME, "vpn-user", "it's", "a b"])

    def test_service_forms_are_refused_at_once_without_asking_for_a_password(self) -> None:
        # Служебную форму шлюз не выполнит и с паролем: про пароль он не говорит.
        for role in ROLES:
            for tier in ("open", "password"):
                for argv in NEVER:
                    with self.subTest(role=role, tier=tier, argv=argv):
                        result = self.run_gateway(role, tier, argv)
                        self.assertEqual(result.returncode, 2)
                        self.assertEqual(result.stdout, b"")
                        self.assertNotIn(REFUSAL, result.stderr.decode())

    def test_gateway_names_the_forms_it_runs_under_neither_name(self) -> None:
        # На вопрос об уровне шлюз отвечал password на всё, что не просмотр: и на
        # служебную форму, и на форму с ошибкой, и на команду другого сервера.
        # Оболочка спрашивала пароль sudo, и только после него шлюз печатал отказ.
        for role in ROLES:
            for argv in NEVER + (ENTRY_NEVER if role == "entry" else ELSEWHERE_NEVER) + [[]]:
                with self.subTest(role=role, argv=argv):
                    self.assertEqual(self.tier(role, argv), "refused\n")
                    # Ответ верен: шлюз не выполняет форму ни под одним именем.
                    for tier in ("open", "password"):
                        result = self.run_gateway(role, tier, argv)
                        self.assertEqual((result.returncode, result.stdout), (2, b""))
                        self.assertNotIn(REFUSAL, result.stderr.decode())

    def test_question_about_the_tier_starts_no_program(self) -> None:
        # Форму разбирает та же ветка шлюза, что и при запуске, но до программы
        # дело не доходит: подставная программа при запуске оставляет файл.
        with tempfile.TemporaryDirectory() as directory:
            for role in ROLES:
                gateway = remote.FakeGateway(Path(directory), role)
                asked = (VIEW + ENTRY_VIEW + NODE_VIEW + CHANGE + ENTRY_CHANGE + NODE_CHANGE + NEVER + ENTRY_NEVER
                         + ELSEWHERE_NEVER + NOT_LISTED + forms("""
cascade-maintenance start exit
cascade-maintenance finish --force
cascade-maintenance mark begin 60
cascade-maintenance --help
kalimera-on front vless-user list
kalimera-on exit exit-warp off
vless-user backup
controller-backup export
"""))
                for argv in asked:
                    result = gateway.run("--tier", *argv)
                    self.assertEqual(result.returncode, 0, argv)
                    self.assertIn(result.stdout, (b"open\n", b"password\n", b"refused\n"), argv)
                    self.assertEqual(result.stderr, b"", argv)
                self.assertEqual(sorted(path.name for path in gateway.bin.glob("*.stdin")), [], role)
                # Сама команда программу запускает: проверка видит такой запуск.
                gateway.run("cascade-maintenance")
                self.assertEqual([path.name for path in gateway.bin.glob("*.stdin")], ["cascade-maintenance.stdin"])

    def test_every_command_of_the_gateway_is_classified_here(self) -> None:
        # Новая команда шлюза должна попасть в один из списков этого теста: иначе
        # её уровень никто не сверил.
        text = self.gateways[("entry", "open")].path.read_text(encoding="utf-8")
        body = text.split('case "$command_name" in', 1)[1]
        names: set = set()
        for label in re.findall(r"^    ([a-z0-9|-]+)\)$", body, re.MULTILINE):
            names.update(label.split("|"))
        self.assertGreater(len(names), 40)
        covered = {argv[0] for argv in VIEW + ENTRY_VIEW + NODE_VIEW + CHANGE + ENTRY_CHANGE + NODE_CHANGE}
        # Команду другого сервера сверяет kalimera-remote (см. тест канала ниже).
        self.assertEqual(names - covered, {"kalimera-on"})

    def test_answer_about_the_tier_needs_no_root_and_runs_nothing(self) -> None:
        # Оболочка и меню спрашивают уровень формы от имени администратора, без sudo.
        text = remote.render(remote.GATEWAY, awg_node_role="entry", security_controller_repo_path="/root/KalimeraWG",
                             security_admin_command_tier="open",
                             security_admin_password_command_path=PASSWORD_NAME)
        # Программы на сервере принадлежат root и закрыты для остальных (режим 0750):
        # администратор видит файл, но запустить его не может. Управляющий
        # репозиторий лежит в /root, и его администратор не видит совсем.
        sbin = self.root / "sbin-as-installed"
        sbin.mkdir()
        for name in ("vpn-user", "exit-path", "cascade-maintenance"):
            (sbin / name).write_text("#!/bin/sh\necho запущена\n", encoding="utf-8")
            (sbin / name).chmod(0o600)
        path = self.root / "gateway-as-installed"
        path.write_text(text.replace("/usr/local/sbin/", f"{sbin}/"), encoding="utf-8")

        def ask(*argv: str) -> subprocess.CompletedProcess:
            return subprocess.run([BASH, str(path), *argv], capture_output=True, stdin=subprocess.DEVNULL, timeout=30)

        # Ответ - одно слово, ошибок нет: ни одна программа при этом не запускается.
        for argv, answer in ((["vpn-user", "list"], b"open\n"), (["vpn-user", "phone"], b"password\n"),
                             (["kalimera-deploy", "--resume"], b"password\n"),
                             (["kalimera-deploy", "--attach"], b"open\n"),
                             (["exit-path", "use", "standby"], b"password\n"), (["exit-path", "status"], b"open\n"),
                             (["cascade-maintenance", "start", "exit"], b"password\n"),
                             (["cascade-maintenance"], b"open\n"),
                             # Отказ самого шлюза: служебная форма, форма с ошибкой, чужая команда.
                             (["exit-path", "tick"], b"refused\n"), (["kalimera-deploy"], b"refused\n"),
                             (["cascade-maintenance", "bogus"], b"refused\n"),
                             (["bash"], b"refused\n"), ([], b"refused\n"),
                             # Программы на этом сервере нет: функция не включена или команда
                             # другого сервера. Пароль sudo и здесь ничего не даст.
                             (["soax-auto", "run"], b"refused\n"), (["soax-auto", "status"], b"refused\n"),
                             (["ru-domain", "add", "example.com"], b"refused\n")):
            result = ask("--tier", *argv)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, answer, b""), argv)
        # Вопрос задают без sudo: переменная из окружения администратора ответ не меняет.
        result = subprocess.run([BASH, str(path), "--tier", "kalimera-deploy", "--resume"], capture_output=True,
                                stdin=subprocess.DEVNULL, timeout=30, env=dict(os.environ, executable="/no/such/file"))
        self.assertEqual(result.stdout, b"password\n")
        if os.geteuid() != 0:
            # Сама команда без root не выполняется, как и раньше.
            result = ask("vpn-user", "list")
            self.assertEqual(result.returncode, 1)
            self.assertIn("через sudo", result.stderr.decode())

    def test_backup_copy_is_still_taken_with_the_ssh_key_alone(self) -> None:
        # После потери ENTRY владелец забирает зашифрованную копию с EXIT или FRONT
        # одним SSH-ключом: пароли sudo серверов лежат внутри самой копии.
        for role in ("exit", "front"):
            with self.subTest(role=role):
                self.assertEqual(self.tier(role, ["controller-backup", "export"]), "open\n")
                result = self.run_gateway(role, "open", ["controller-backup", "export"])
                self.assertIn("Копии состояния контроллера на этом сервере нет", result.stderr.decode())
                self.assertNotIn(REFUSAL, result.stderr.decode())
        # На ENTRY создание копии - изменение, а её ключ и раньше шёл с паролем.
        for argv in (["controller-backup"], ["controller-backup", "key"]):
            self.assertTrue(refused_for_password(self.run_gateway("entry", "open", argv), argv))

    def test_front_registry_is_given_out_only_under_the_password_name(self) -> None:
        # Реестр - имя, UUID и режим каждого устройства. Пока установщик читал его
        # при замене FRONT по SSH без пароля sudo, форма оставалась открытой. Теперь
        # он передаёт пароль sudo из Vault, и без пароля шлюз отвечает обычным отказом.
        argv = ["vless-user", "backup"]
        for role in ROLES:
            with self.subTest(role=role):
                refused = self.run_gateway(role, "open", argv)
                self.assertEqual((refused.returncode, refused.stdout), (2, b""))
                self.assertEqual(refused.stderr.decode().splitlines(),
                                 [REFUSAL, f"  sudo {PASSWORD_NAME} vless-user backup"])
                self.assertEqual(self.tier(role, argv), "password\n")
                allowed = self.run_gateway(role, "password", argv)
                self.assertTrue(ran(allowed, argv), allowed.stderr.decode())
        # Канал ENTRY эту форму не несёт ни одним ключом: ключу просмотра отказ шлюза не грозит.
        self.assertIsNone(remote.program("front")["classify"](argv))


@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
class Health05ChannelTests(unittest.TestCase):
    """HEALTH-05: канал ENTRY выполняет на FRONT и EXIT прежние формы; местный оператор - только просмотр."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        cls.gateways = {role: remote.FakeGateway(root, role) for role in ROLES}
        cls.program = remote.program("front")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.directory.cleanup()

    def run_gateway(self, role: str, argv: list, kind: str = "") -> subprocess.CompletedProcess:
        environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        if kind:
            environment["KALIMERA_REMOTE_KIND"] = kind
        return subprocess.run([BASH, str(self.gateways[role].path), *argv], capture_output=True, input=b"",
                              env=environment, timeout=30)

    @staticmethod
    def role_of(argv: list) -> str:
        return "exit" if argv[0] in ("exit-warp", "transport-guard", "reverse-probe") else "front"

    def test_view_forms_of_the_channel_are_view_forms_of_the_gateway(self) -> None:
        # Иначе ключ просмотра получал бы на сервере отказ «только с паролем sudo».
        for argv in remote.VIEW + (["vless-user", "bucket"], ["vless-user", "bucket", "status"],
                                   ["vless-user", "bucket", "window"], ["vless-user", "announce"],
                                   ["vless-user", "announce", "show"]):
            with self.subTest(argv=argv):
                self.assertEqual(self.program["classify"](argv), ("view", False))
                result = self.run_gateway(self.role_of(argv), argv, kind="view")
                self.assertTrue(ran(result, argv), result.stderr.decode())

    def test_change_forms_of_the_channel_run_only_with_the_change_key(self) -> None:
        changes = remote.ADMIN + (["vless-user", "bucket", "on"], ["vless-user", "bucket", "window", "30"],
                                  ["vless-user", "bucket", "window", "default"], ["vless-user", "announce", "off"],
                                  ["vless-user", "auto", "phone", "-"], ["vless-user", "bundle-import"])
        for argv in changes:
            if argv[0] == "cascade-maintenance":
                # Отметку работ проверяет сама программа: шлюз передаёт ей уровень.
                continue
            role = self.role_of(argv)
            with self.subTest(argv=argv):
                self.assertEqual(self.program["classify"](argv)[0], "admin")
                # Ключ изменений: на ENTRY он выдаётся после пароля sudo.
                result = self.run_gateway(role, argv, kind="admin")
                self.assertTrue(ran(result, argv), result.stderr.decode())
                # Оператор самого сервера и ключ просмотра - отказ.
                for kind in ("", "view", "root"):
                    self.assertTrue(refused_for_password(self.run_gateway(role, argv, kind=kind), argv), (kind, argv))

    def test_change_key_means_nothing_on_entry(self) -> None:
        # На ENTRY канал команды не принимает: переменная канала там ничего не открывает.
        for argv in (["self-heal", "off"], ["vpn-user", "phone"], ["kalimera-deploy", "--resume"],
                     ["cascade-reboot", "--yes"], ["controller-backup", "key"]):
            with self.subTest(argv=argv):
                self.assertTrue(refused_for_password(self.run_gateway("entry", argv, kind="admin"), argv))

    def serve(self, mode: str, argv: list) -> tuple:
        request = json.dumps({"version": 1, "argv": argv, "input": "", "terminal": None}).encode()
        out, err = remote.Stream(), remote.Stream()
        previous = signal.getsignal(signal.SIGHUP)
        self.addCleanup(signal.signal, signal.SIGHUP, previous)
        with mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(sys, "stdout", out), \
                mock.patch.object(sys, "stdin", mock.Mock(buffer=io.BytesIO(request))), \
                mock.patch.object(sys, "stderr", err), \
                mock.patch.dict(self.program, {"GATEWAY": str(self.gateways["front"].path)}):
            try:
                code = self.program["serve"](mode)
            except SystemExit as stop:
                code = stop.code
        return code, out.text(), err.text()

    def test_server_side_of_the_channel_runs_through_the_real_gateway(self) -> None:
        # Программа канала на FRONT запускает шлюз под именем без пароля и сама
        # сообщает ему, каким ключом пришла команда.
        code, out, err = self.serve("view", ["vless-user", "list"])
        self.assertEqual((code, out, err), (0, "vless-user list\n", ""))
        code, out, err = self.serve("admin", ["vless-user", "create", "phone"])
        self.assertEqual((code, out, err), (0, "vless-user create phone\n", ""))
        code, out, err = self.serve("admin", ["self-heal", "run"])
        self.assertEqual((code, out, err), (0, "self-heal run\n", ""))
        # Команда просмотра, пришедшая ключом изменений, остаётся просмотром.
        code, out, _err = self.serve("admin", ["kalimera-secretctl", "status"])
        self.assertEqual((code, out), (0, "kalimera-secretctl status\n"))
        # Изменение ключом просмотра канал не выполняет, шлюз не запускается.
        code, out, err = self.serve("view", ["vless-user", "create", "phone"])
        self.assertEqual((code, out), (2, ""))
        self.assertIn("только ключом изменений ENTRY", err)


class GatewayRunner:
    """Запуск команд меню: уровень формы называет настоящий шлюз роли, команды записываются."""

    def __init__(self, gateway: object) -> None:
        self.gateway = gateway
        self.lines: list = []
        self.remote = remote.program("front")

    def tier(self, argv: list) -> str:
        return self.gateway.run("--tier", *argv).stdout.decode().strip()

    def classify(self, argv: list) -> str:
        verdict = self.remote["classify"](argv) if self.remote["valid_arguments"](argv) else None
        return verdict[0] if verdict else "refused"

    def run(self, line: list, capture: bool = False, data: bytes | None = None, timeout: float | None = None) -> tuple:
        self.lines.append(list(line))
        return 0, "", ""

    def root(self) -> bool:
        return False

    def password_gateway(self) -> bool:
        return True

    def remote_installed(self) -> bool:
        return True


@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
class Health05MenuTests(unittest.TestCase):
    """HEALTH-05: меню kalimera запускало изменения под именем шлюза без пароля."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        cls.root = root
        cls.gateways = {(role, tier): remote.FakeGateway(root, role, tier)
                        for role in ROLES for tier in ("open", "password")}
        cls.menu = menus.menu_module

    @classmethod
    def tearDownClass(cls) -> None:
        cls.directory.cleanup()

    def session(self, role: str, **changes: object) -> object:
        return self.menu.Session(menus.data(role, **changes), GatewayRunner(self.gateways[(role, "open")]))

    def test_menu_takes_the_tier_from_the_gateway(self) -> None:
        session = self.session("entry")
        open_name, password_name = self.menu.GATEWAY, self.menu.PASSWORD_GATEWAY
        for argv in (["vpn-user", "list"], ["kalimera-status", "--cascade", "--json"], ["domain-route", "--json",
                     "example.com"], ["cascade-check"], ["kalimera-deploy", "--attach"]):
            self.assertEqual(session.command_line(argv, "local"), (["sudo", "-n", open_name, *argv], False), argv)
        for argv in (["vpn-user", "phone", "balanced"], ["vpn-user", "export", "phone"], ["ru-proxy-set"],
                     ["ru-domain", "add", "example.com"], ["kalimera-deploy", "--resume"],
                     ["kalimera-deploy", "--resume", "--disable-telegram"], ["cascade-reboot", "--yes", "--force"],
                     ["self-heal", "off"], ["controller-backup"]):
            self.assertEqual(session.command_line(argv, "local"), (["sudo", password_name, *argv], True), argv)
        # На FRONT и EXIT местные изменения тоже идут с паролем.
        self.assertEqual(self.session("front").command_line(["vless-user", "export", "phone"], "local"),
                         (["sudo", password_name, "vless-user", "export", "phone"], True))
        self.assertEqual(self.session("exit").command_line(["exit-warp", "off"], "local"),
                         (["sudo", password_name, "exit-warp", "off"], True))

    def test_every_action_goes_to_the_name_that_runs_it(self) -> None:
        # Меню не отправляет изменение под именем без пароля (шлюз там откажет) и
        # не спрашивает пароль для просмотра.
        asked = plain = 0
        for role in ROLES:
            session = self.session(role)
            for path, node in menus.leaves(session):
                if node.command is None or node.where != "local":
                    continue
                for argv in menus.variants(node):
                    with self.subTest(role=role, item=" › ".join(path + (node.title,)), argv=argv):
                        line, password = session.command_line(argv, "local")
                        tier = "password" if password else "open"
                        self.assertEqual(line[:-len(argv)], ["sudo", self.menu.PASSWORD_GATEWAY] if password
                                         else ["sudo", "-n", self.menu.GATEWAY])
                        result = self.gateways[(role, tier)].run(*argv)
                        self.assertEqual(result.returncode, 0, result.stderr.decode())
                        if password:
                            asked += 1
                            # Начало и конец плановых работ без пароля отклоняет сама программа.
                            if argv[0] != "cascade-maintenance":
                                self.assertEqual(self.gateways[(role, "open")].run(*argv).returncode, 2)
                        else:
                            plain += 1
        self.assertGreater(asked, 80)
        self.assertGreater(plain, 60)

    def test_commands_the_menu_reads_are_view_forms(self) -> None:
        # Вывод этих команд читает само меню, экран входа и справочник: ввод у них
        # закрыт, и вопрос о пароле остался бы без ответа.
        for role, argv in (("entry", ["vpn-user", "list"]), ("front", ["vless-user", "list", "--json"]),
                           ("entry", ["domain-route", "--json", "example.com"]),
                           ("front", ["vless-user", "route", "--json", "example.com"]),
                           ("entry", ["kalimera-status", "--cascade", "--json"]),
                           ("exit", ["kalimera-status", "--login"]), ("front", ["kalimera-status", "--commands"])):
            with self.subTest(argv=argv):
                self.assertFalse(self.session(role).command_line(argv, "local")[1])

    def test_program_asks_the_installed_gateway(self) -> None:
        # Настоящий запуск: меню вызывает файл шлюза с ключом --tier от своего имени.
        opened, strong = self.gateways[("entry", "open")].path, self.gateways[("entry", "password")].path
        with mock.patch.object(self.menu, "GATEWAY", str(opened)), \
                mock.patch.object(self.menu, "PASSWORD_GATEWAY", str(strong)):
            runner = self.menu.Runner()
            self.assertEqual(runner.tier(["vpn-user", "list"]), "open")
            self.assertEqual(runner.tier(["vpn-user", "phone"]), "password")
            session = self.menu.Session(menus.data("entry"), runner)
            with mock.patch.object(runner, "root", return_value=False):
                self.assertEqual(session.command_line(["ru-proxy", "off"], "local"),
                                 (["sudo", str(strong), "ru-proxy", "off"], True))
                self.assertEqual(session.command_line(["ru-proxy", "status"], "local"),
                                 (["sudo", "-n", str(opened), "ru-proxy", "status"], False))
                # Форму, которую шлюз не выполнит и с паролем, меню отправляет под
                # именем без пароля: отказ печатается сразу. Это не ответ прежнего
                # шлюза, и прежний список команд с паролем к ней не применяется.
                self.assertEqual(runner.tier(["exit-path", "tick"]), "refused")
                self.assertEqual(runner.tier(["controller-backup", "export"]), "refused")
                for argv in (["exit-path", "tick"], ["kalimera-deploy", "--dns-api", "set", "extra"],
                             ["kalimera-deploy", "--domains", "add", "a b"], ["kalimera-deploy", "--domains", "add", "one.example", "x"],
                             ["kalimera-deploy", "--domains", "remove"], ["kalimera-deploy", "--domains", "add", "--yes"],
                             ["kalimera-deploy", "--spares", "remove"], ["kalimera-deploy", "--spares", "add", "--from-spares"],
                             ["kalimera-deploy", "--spares", "add", "a;b"], ["kalimera-deploy", "--resume", "--from-spares"]):
                    self.assertEqual(session.command_line(argv, "local"), (["sudo", "-n", str(opened), *argv], False))

    def test_gateway_of_the_previous_release_keeps_the_former_list(self) -> None:
        # После kalimera-deploy --terminal-only меню уже новое, а шлюз прежний: на
        # вопрос об уровне он не отвечает, и меню спрашивает пароль там же, где раньше.
        old = self.root / "gateway-previous-release"
        old.write_text("#!/usr/bin/env bash\n[[ $EUID -eq 0 ]] || { echo 'Внутренняя команда должна запускаться "
                       "через sudo.' >&2; exit 1; }\necho \"Команда $1 не входит в ограниченный список KalimeraWG.\" "
                       ">&2\nexit 2\n", encoding="utf-8")
        old.chmod(0o755)
        with mock.patch.object(self.menu, "GATEWAY", str(old)):
            runner = self.menu.Runner()
            self.assertEqual(runner.tier(["vpn-user", "phone"]), "")
            session = self.menu.Session(menus.data("entry"), runner)
            with mock.patch.object(runner, "root", return_value=False), \
                    mock.patch.object(runner, "password_gateway", return_value=True):
                self.assertEqual(session.command_line(["vpn-user", "phone"], "local"),
                                 (["sudo", "-n", str(old), "vpn-user", "phone"], False))
                self.assertTrue(session.command_line(["controller-backup", "key"], "local")[1])
        with mock.patch.object(self.menu, "GATEWAY", str(self.root / "no-such-gateway")):
            self.assertEqual(self.menu.Runner().tier(["vpn-user", "phone"]), "")


SUDO = """\
#!/usr/bin/env bash
# Подставной sudo: записывает, как его вызвали, и выполняет команду без смены пользователя.
printf '%s\\n' "$*" >>{log}
[[ "$1" == -n ]] && shift
exec "$@"
"""


@unittest.skipIf(os.name == "nt" or BASH is None or os.geteuid() == 0,
                 "нужен bash; функции команд создаются только для обычного пользователя")
class Health05ShellTests(unittest.TestCase):
    """HEALTH-05: короткая команда изменения шла под именем без пароля и не спрашивала пароль sudo."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.log = self.root / "sudo.log"
        sudo = self.root / "sudo"
        sudo.write_text(SUDO.format(log=shlex.quote(str(self.log))), encoding="utf-8")
        sudo.chmod(0o755)

    def shell(self, role: str, commands: list, open_gateway: Path | None = None,
              password_gateway: Path | None = None) -> tuple:
        """Команды в оболочке администратора роли: (вызовы sudo, вывод, ошибки)."""
        opened = open_gateway or remote.FakeGateway(self.root, role).path
        strong = password_gateway or remote.FakeGateway(self.root, role, "password").path
        channel = self.root / "kalimera-remote"
        channel.write_text(remote.program_text("entry"), encoding="utf-8")
        channel.chmod(0o755)
        text = remote.render(SHELL_TOOLS, awg_node_role=role)
        text = text.replace("/usr/local/libexec/kalimera-admin-command", str(opened))
        text = text.replace(PASSWORD_NAME, str(strong))
        text = text.replace("/usr/local/libexec/kalimera-remote", str(channel))
        tools = self.root / f"shell-tools-{role}.sh"
        tools.write_text(text, encoding="utf-8")
        self.log.write_text("", encoding="utf-8")
        script = f"source {shlex.quote(str(tools))}\n" + "\n".join(commands) + "\n"
        environment = {name: value for name, value in os.environ.items() if name != "KALIMERA_SHELL_TOOLS_LOADED"}
        environment["PATH"] = f"{self.root}{os.pathsep}{os.environ['PATH']}"
        result = subprocess.run([BASH, "--norc", "-i", "-c", script], capture_output=True, text=True,
                                env=environment, stdin=subprocess.DEVNULL, timeout=120)
        calls = [line.replace(str(opened), "OPEN").replace(str(strong), "PASSWORD")
                 for line in self.log.read_text(encoding="utf-8").splitlines()]
        return calls, result.stdout, result.stderr

    def test_change_asks_for_the_sudo_password_by_itself(self) -> None:
        calls, out, err = self.shell("entry", [
            "vpn-user list", "vpn-user phone balanced", "vpn-user export phone", "ru-proxy-set",
            "ru-domain add example.com", "ru-domain list", "self-heal off", "self-heal status",
            "kalimera-deploy --resume", "kalimera-deploy --resume --disable-telegram", "kalimera-deploy --attach",
            "cascade-reboot --yes --force", "cascade-reboot status", "controller-backup", "update-all",
            "cascade-maintenance", "cascade-maintenance start exit", "kalimera-status --login",
        ])
        self.assertEqual(calls, [
            "-n OPEN vpn-user list", "PASSWORD vpn-user phone balanced", "PASSWORD vpn-user export phone",
            "PASSWORD ru-proxy-set", "PASSWORD ru-domain add example.com", "-n OPEN ru-domain list",
            "PASSWORD self-heal off", "-n OPEN self-heal status", "PASSWORD kalimera-deploy --resume",
            "PASSWORD kalimera-deploy --resume --disable-telegram", "-n OPEN kalimera-deploy --attach",
            "PASSWORD cascade-reboot --yes --force", "-n OPEN cascade-reboot status", "PASSWORD controller-backup",
            "PASSWORD update-all", "-n OPEN cascade-maintenance", "PASSWORD cascade-maintenance start exit",
            "-n OPEN kalimera-status --login",
        ])
        # Программы выполнены: и просмотр, и изменение под именем с паролем.
        shown = [line.strip() for line in out.splitlines()]
        for line in ("vpn-user list", "vpn-user phone balanced", "ru-proxy-set", "deploy --resume",
                     "deploy --cascade-reboot --yes --force", "self-heal off"):
            self.assertIn(line, shown)
        self.assertEqual(err.count("Команда требует пароль sudo учётной записи администратора."), 11)
        self.assertNotIn(REFUSAL, err)

    def test_front_and_exit_shells_follow_the_same_rule(self) -> None:
        calls, _out, _err = self.shell("front", ["vless-user list", "vless-user export phone",
                                                 "vless-user subscription phone --open 1", "vless-user bucket window",
                                                 "vless-user bucket window 30", "awg-health --strict"])
        self.assertEqual(calls, ["-n OPEN vless-user list", "PASSWORD vless-user export phone",
                                 "PASSWORD vless-user subscription phone --open 1", "-n OPEN vless-user bucket window",
                                 "PASSWORD vless-user bucket window 30", "-n OPEN awg-health --strict"])
        calls, _out, _err = self.shell("exit", ["exit-warp status", "exit-warp off", "update-all",
                                                "kalimera-updates", "f2b-reset 203.0.113.7"])
        self.assertEqual(calls, ["-n OPEN exit-warp status", "PASSWORD exit-warp off", "PASSWORD update-all",
                                 "-n OPEN kalimera-updates", "PASSWORD f2b-reset 203.0.113.7"])

    def test_commands_of_other_servers_keep_their_own_tiers_on_entry(self) -> None:
        # Команду FRONT и EXIT на ENTRY сверяет программа канала, как и раньше.
        calls, _out, _err = self.shell("entry", ["vless-user list", "vless-user export phone", "exit-warp status",
                                                 "exit-warp off", "kalimera-on front awg-health --strict"])
        self.assertEqual(calls, ["-n OPEN kalimera-on front vless-user list",
                                 "PASSWORD kalimera-on front vless-user export phone",
                                 "-n OPEN kalimera-on exit exit-warp status", "PASSWORD kalimera-on exit exit-warp off",
                                 "-n OPEN kalimera-on front awg-health --strict"])

    def test_form_the_gateway_never_runs_is_refused_without_the_password(self) -> None:
        # Служебная форма, форма с ошибкой и команда другого сервера: шлюз не
        # выполнит их и с паролем. Оболочка сначала сообщала «Команда требует
        # пароль sudo», sudo спрашивал пароль, и только потом печатался отказ.
        asks = "Команда требует пароль sudo учётной записи администратора."
        calls, out, err = self.shell("entry", [
            "exit-path tick", "kalimera-settings bogus", "kalimera-deploy", "kalimera-deploy --resume --bogus",
            "cascade-reboot --now", "controller-backup export", "cascade-maintenance bogus",
            "vless-user create 'my phone'", "exit-path use standby", "kalimera-deploy --resume",
        ])
        self.assertEqual(calls, [
            "-n OPEN exit-path tick", "-n OPEN kalimera-settings bogus", "-n OPEN kalimera-deploy",
            "-n OPEN kalimera-deploy --resume --bogus", "-n OPEN cascade-reboot --now",
            "-n OPEN controller-backup export", "-n OPEN cascade-maintenance bogus",
            # Форму с пробелом в аргументе канал не знает: её отклоняет kalimera-remote.
            "-n OPEN kalimera-on front vless-user create my phone",
            # Настоящие изменения по-прежнему сами идут под имя с паролем.
            "PASSWORD exit-path use standby", "PASSWORD kalimera-deploy --resume",
        ])
        self.assertEqual(err.count(asks), 2)
        self.assertEqual(err.count("Разрешено: "), 7)
        self.assertEqual([line.strip() for line in out.splitlines()], [
            "kalimera-remote call --tier open -- front vless-user create my phone", "exit-path use standby",
            "deploy --resume"])
        # Команды ENTRY, введённые на EXIT.
        calls, out, err = self.shell("exit", ["kalimera-deploy --resume", "controller-backup", "exit-warp tick",
                                              "exit-warp off"])
        self.assertEqual(calls, ["-n OPEN kalimera-deploy --resume", "-n OPEN controller-backup",
                                 "-n OPEN exit-warp tick", "PASSWORD exit-warp off"])
        self.assertIn("Deploy запускается только на ENTRY сервере.", err)
        self.assertIn("Разрешено: controller-backup export > ФАЙЛ", err)
        self.assertEqual(err.count(asks), 1)
        self.assertEqual(out, "exit-warp off\n")

    def test_command_missing_on_this_server_is_reported_without_the_password(self) -> None:
        # Программы на этом сервере нет: команда другого сервера или выключенная
        # функция. Пароль sudo здесь ничего не даст, шлюз отвечает сразу.
        gateways = [remote.FakeGateway(self.root, "exit"), remote.FakeGateway(self.root, "exit", "password")]
        for gateway in gateways:
            (gateway.bin / "ru-domain").unlink()
            (gateway.bin / "exit-warp").unlink()
        calls, out, err = self.shell("exit", ["ru-domain add example.com", "ru-domain list", "exit-warp on",
                                              "self-heal off"],
                                     open_gateway=gateways[0].path, password_gateway=gateways[1].path)
        self.assertEqual(calls, ["-n OPEN ru-domain add example.com", "-n OPEN ru-domain list", "-n OPEN exit-warp on",
                                 "PASSWORD self-heal off"])
        self.assertEqual(err.count("Команда ru-domain не установлена на этом сервере."), 2)
        self.assertIn("Команда exit-warp не установлена на этом сервере: выход через WARP не включён.", err)
        self.assertEqual(err.count("Команда требует пароль sudo учётной записи администратора."), 1)
        self.assertEqual(out, "self-heal off\n")

    def test_shell_opened_before_the_update_gets_a_clear_refusal(self) -> None:
        # Функции команд читаются при входе: сеанс, открытый до обновления, зовёт
        # шлюз по-старому (sudo -n и имя без пароля). Изменение получает отказ с
        # командой сразу, без ожидания ввода; так же отвечает шлюз сценарию.
        opened = remote.FakeGateway(self.root, "entry").path
        result = subprocess.run([str(self.root / "sudo"), "-n", str(opened), "vpn-user", "phone"],
                                capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertEqual(result.stderr.decode().splitlines(), [REFUSAL, f"  sudo {PASSWORD_NAME} vpn-user phone"])

    def test_gateway_of_the_previous_release_is_called_as_before(self) -> None:
        old = self.root / "gateway-previous-release"
        old.write_text('#!/usr/bin/env bash\n[[ "$1" == --tier ]] && { echo "Внутренняя команда должна запускаться '
                       'через sudo." >&2; exit 1; }\necho "прежний шлюз: $*"\n', encoding="utf-8")
        old.chmod(0o755)
        calls, out, err = self.shell("entry", ["vpn-user phone", "kalimera-deploy --resume"], open_gateway=old)
        self.assertEqual(calls, ["-n OPEN vpn-user phone", "-n OPEN kalimera-deploy --resume"])
        self.assertEqual(out, "прежний шлюз: vpn-user phone\nпрежний шлюз: kalimera-deploy --resume\n")
        self.assertNotIn("Команда требует пароль sudo", err)

    def test_server_without_the_password_name_answers_with_the_refusal(self) -> None:
        # Второго имени шлюза нет: функция не зацикливается, отказ называет сам шлюз.
        calls, out, err = self.shell("entry", ["vpn-user phone", "vpn-user list"],
                                     password_gateway=self.root / "no-password-name")
        self.assertEqual(calls, ["-n OPEN vpn-user phone", "-n OPEN vpn-user list"])
        self.assertEqual(out, "vpn-user list\n")
        self.assertIn(REFUSAL, err)


if __name__ == "__main__":
    unittest.main()
