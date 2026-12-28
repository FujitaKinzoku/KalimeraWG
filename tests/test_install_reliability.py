"""Установка проходит и на рабочем, и на нагруженном каскаде.

Два живых deploy подряд упали на ошибках, которых тесты не видели:

- 2026-12-07 (VK): строгая проверка awg-health не была обновлена под новую
  настройку журнала sing-box, и одно замечание (код 3) остановило шаг «проверка
  каскада» на рабочем каскаде;
- 2026-12-08 (YA): под pipefail awk выходил на первом совпадении в выводе ss,
  ss получал SIGPIPE, и задача на нагруженном FRONT падала, хотя адрес был найден.

Здесь проверяются ошибки тех же видов: читатель конвейера, который закрывает
канал раньше времени; разовая внешняя проба как жёсткое условие deploy;
служба, зависящая от модуля, которого на чистом сервере ещё нет; отдельные
плейбуки, которые расходятся с site.yml. Каждый тест воспроизводит условие
живого сервера (большой вывод, потерянный пакет, медленный sudo) и падает на
прежнем коде. Остальные случаи этого вида: test_command_messages (мониторинг
Telegram, server-audit), test_cascade_check (DoH в строгой проверке),
test_proxy_refusals (сторож REALITY).
"""

from __future__ import annotations

import configparser
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

import jinja2
import yaml

ROOT = Path(__file__).parents[1]
BASH = shutil.which("bash")
PLAYBOOK = shutil.which("ansible-playbook")
ANSIBLE = shutil.which("ansible")
ON_LINUX = BASH is not None and os.name != "nt"


def tasks_of(document: object):
    """Все задачи документа YAML вместе с задачами блоков, rescue и always."""
    if isinstance(document, list):
        for item in document:
            yield from tasks_of(item)
    elif isinstance(document, dict):
        if "hosts" in document:
            for key in ("pre_tasks", "tasks", "post_tasks"):
                yield from tasks_of(document.get(key) or [])
            return
        yield document
        for key in ("block", "rescue", "always"):
            yield from tasks_of(document.get(key) or [])


def task(path: str, name: str) -> dict:
    document = yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))
    return next(item for item in tasks_of(document) if item.get("name") == name)


def shell_of(path: str, name: str) -> str:
    body = task(path, name)["ansible.builtin.shell"]
    return body["cmd"] if isinstance(body, dict) else body


def render(text: str, **variables: object) -> str:
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)  # noqa: S701
    env.filters["quote"] = lambda value: shlex.quote(str(value))
    return env.from_string(text).render(**variables)


class FakeToolsCase(unittest.TestCase):
    """bash-фрагмент с подставными командами в начале PATH."""

    def setUp(self) -> None:
        if not ON_LINUX:
            self.skipTest("нужен bash на Linux")
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.bin = self.dir / "bin"
        self.bin.mkdir()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def tool(self, name: str, body: str) -> None:
        path = self.bin / name
        path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
        path.chmod(0o755)

    def run_bash(self, script: str) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}", "STATE": str(self.dir)}
        return subprocess.run([BASH, "-c", script], capture_output=True, text=True, env=env, check=False,
                              stdin=subprocess.DEVNULL, timeout=120)


class PipelineReaderTests(FakeToolsCase):
    def test_mobile_diagnostics_see_a_loaded_module_on_a_busy_host(self) -> None:
        # Диагностика запуска mobile AWG: grep -q выходил на первой строке, lsmod
        # писал дальше и получал SIGPIPE, pipefail отдавал ветку «отсутствует».
        # Новейшие модули идут первыми, а вывод lsmod на VPS больше блока.
        script = shell_of("roles/awg3_mobile/tasks/main.yml", "Сбор безопасной диагностики запуска mobile AWG 3.1")
        start = script.index("lsmod |")
        end = script.index("echo 'модуль amneziawg: отсутствует'", start) + len("echo 'модуль amneziawg: отсутствует'")
        probe = "set -o pipefail\n" + script[start:end] + "\n"
        modules = "".join(f"echo 'module_{number} 16384 1 parent_{number}'\n" for number in range(400))
        self.tool("lsmod", "echo 'Module Size Used by'\necho 'amneziawg 98304 0'\n/bin/sleep 0.3\n" + modules)
        result = self.run_bash(probe)
        self.assertEqual((result.returncode, result.stdout), (0, "модуль amneziawg: загружен\n"), result.stderr)
        self.tool("lsmod", "echo 'Module Size Used by'\n" + modules)
        self.assertEqual(self.run_bash(probe).stdout, "модуль amneziawg: отсутствует\n")


class ExternalProbeRetryTests(FakeToolsCase):
    def counter(self, name: str) -> str:
        """Строки подставной команды: номер вызова в $count."""
        path = shlex.quote(str(self.dir / f"{name}.count"))
        return f'count=$(( $(cat {path} 2>/dev/null || echo 0) + 1 ))\necho "$count" >{path}\n'

    def calls(self, name: str) -> int:
        path = self.dir / f"{name}.count"
        return int(path.read_text(encoding="utf-8")) if path.exists() else 0

    def test_cdn_probe_survives_one_dns_miss(self) -> None:
        # Задача FRONT делала одну попытку: единственный сбой DNS или медленное
        # рукопожатие с узлом CDN останавливали deploy после ENTRY и EXIT.
        script = render(shell_of("roles/front/tasks/main.yml", "Проверка DNS и TLS готового CDN-ресурса"),
                        front_cdn_domain="cdn.example.invalid")
        self.tool("sleep", "")
        self.tool("getent", self.counter("getent") + "(( count > 1 ))\n")
        self.tool("openssl", self.counter("openssl") + "cat >/dev/null\n")
        result = self.run_bash(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.calls("getent"), self.calls("openssl")), (2, 1))
        # Неверный сертификат по-прежнему останавливает deploy, с причиной.
        self.tool("openssl", self.counter("openssl") + "cat >/dev/null\nexit 1\n")
        result = self.run_bash(script)
        self.assertEqual(result.returncode, 1)
        self.assertIn("cdn.example.invalid", result.stderr)
        self.assertIn("TLS", result.stderr)
        self.assertLessEqual(self.calls("openssl"), 7, "число попыток ограничено")

    def reality_tools(self, fail_first: int) -> None:
        self.tool("sleep", "")
        self.tool("openssl", self.counter("openssl")
                  + 'if [[ "$1" == x509 ]]; then cat >/dev/null; echo "sha256 Fingerprint=AA:BB:CC"; exit 0; fi\n'
                  + f"(( count > {fail_first} )) || exit 1\n"
                  + "echo 'New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256'\n"
                  + "echo '-----BEGIN CERTIFICATE-----'\n")

    def test_reality_dest_probe_survives_one_lost_handshake(self) -> None:
        # Проба dest-сайта REALITY на каждом deploy FRONT-каскада: одно потерянное
        # рукопожатие из трёх давало «dest-сайт непригоден» и останавливало deploy.
        script = render(shell_of("roles/sing_box/tasks/main.yml", "Проверка REALITY: проба TLS-рукопожатия с dest-сайтом"),
                        reality_fallback_effective_dest="dest.example.com", reality_fallback_effective_dest_port=443)
        self.reality_tools(fail_first=1)
        result = self.run_bash(script)
        self.assertEqual(result.stdout.strip(), "true|AA:BB:CC", result.stderr)
        # Сайт без TLS 1.3 не проходит и после повторов.
        (self.dir / "openssl.count").unlink()
        self.reality_tools(fail_first=10)
        self.assertEqual(self.run_bash(script).stdout.strip().split("|")[0], "false")
        self.assertEqual(self.calls("openssl"), 4, "три попытки рукопожатия и разбор сертификата")

    def health_function(self, name: str) -> str:
        text = (ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2").read_text(encoding="utf-8")
        start = text.index(f"{name}() {{")
        return text[start:text.index("\n}\n", start) + 3]

    def test_health_probes_the_running_reality_dest_and_retries(self) -> None:
        # reality-dest-switch меняет сайт маскировки без deploy, а строгая проверка
        # пробовала сайт из inventory. Если он не отвечает TLS 1.3 с этого ENTRY
        # (из-за чего его и заменили), каждый deploy падал на исправном каскаде.
        log = shlex.quote(str(self.dir / "connect.log"))
        self.tool("sleep", "")
        self.tool("jq", "echo 'switched.example.net 8443'\n")
        self.tool("openssl", self.counter("openssl")
                  + f'printf "%s\\n" "$3" >>{log}\n'
                  + "(( count > 1 )) || exit 1\n"
                  + "echo 'New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384'\n")
        # Сначала - одно потерянное рукопожатие с сайтом маскировки: прежде FAIL.
        probe = self.health_function("reality_dest_tls13")
        result = self.run_bash("set -Eeuo pipefail\n" + probe
                               + "if reality_dest_tls13 dest.example.com 443; then echo PASS; else echo FAIL; fi\n")
        self.assertEqual(result.stdout, "PASS\n", result.stderr)
        (self.dir / "connect.log").unlink()
        (self.dir / "openssl.count").unlink()
        functions = probe + self.health_function("reality_running_dest_tls13")
        call = "reality_running_dest_tls13 /etc/sing-box/config.json reality-in inventory.example.com 443"
        result = self.run_bash("set -Eeuo pipefail\n" + functions + f"if {call}; then echo PASS; else echo FAIL; fi\n")
        self.assertEqual(result.stdout, "PASS\n", result.stderr)
        self.assertEqual((self.dir / "connect.log").read_text(encoding="utf-8").split(),
                         ["switched.example.net:8443"] * 2, "одна потерянная попытка и повтор")
        # Конфигурацию прочитать нельзя - проверяется сайт, с которым сформирована программа.
        (self.dir / "connect.log").unlink()
        self.tool("jq", "exit 2\n")
        self.run_bash("set -Eeuo pipefail\n" + functions + call + " || true\n")
        self.assertEqual((self.dir / "connect.log").read_text(encoding="utf-8").split()[-1], "inventory.example.com:443")
        text = (ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2").read_text(encoding="utf-8")
        lines = [line for line in text.splitlines() if line.startswith("check 'dest-сайт REALITY поддерживает TLS 1.3'")]
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertIn(" reality_running_dest_tls13 ", line)

    def test_mtu_probe_is_not_lowered_by_one_lost_burst(self) -> None:
        # Каждый шаг двоичного поиска - три пакета; потеря всех трёх на одном шаге
        # навсегда понижала MTU каскада в этом запуске, и интерфейсы перезапускались.
        script = render(shell_of("playbooks/site.yml", "Определение максимального двустороннего IPv4 PMTU"),
                        awg_mtu_peer_ipv4s=["192.0.2.20"], awg_mtu_wan_interface="eth0")
        self.tool("ip", "echo '2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500 qdisc fq state UP mode DEFAULT'\n")
        self.tool("sleep", "")
        lost = shlex.quote(str(self.dir / "lost"))
        # Путь пропускает 1472 байта данных. Первая серия на каждый размер теряется.
        self.tool("ping", 'size=""\nwhile (( $# )); do [[ "$1" == -s ]] && size="$2"; shift; done\n'
                  f"mkdir -p {lost}\n"
                  f'if [[ ! -e {lost}/"$size" ]]; then : >{lost}/"$size"; exit 1; fi\n'
                  "(( size <= 1472 ))\n")
        result = self.run_bash(script)
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "1500"), result.stderr)
        # Без потерь граница пути находится точно.
        shutil.rmtree(self.dir / "lost")
        self.tool("ping", 'size=""\nwhile (( $# )); do [[ "$1" == -s ]] && size="$2"; shift; done\n(( size <= 1372 ))\n')
        self.assertEqual(self.run_bash(script).stdout.strip(), "1400")


class FrontInterfaceTests(FakeToolsCase):
    ROUTES = (
        "default via 192.0.2.1 dev eth0 proto dhcp src 192.0.2.10 metric 100",
        "default via 192.0.2.1 dev eth0 proto static onlink",
        "default dev eth0 scope link",
        "default nhid 12 via 192.0.2.1 dev eth0",
        "default proto static metric 100\n\tnexthop via 192.0.2.1 dev eth0 weight 1\n"
        "\tnexthop via 192.0.2.2 dev eth1 weight 1",
    )

    def test_front_interface_is_the_word_after_dev(self) -> None:
        # Пятое поле первой строки - не всегда интерфейс: «link» или адрес шлюза
        # попадали в правила UFW, и после сброса UFW SSH и 80/443 закрывались.
        for playbook in ("playbooks/site.yml", "playbooks/front.yml"):
            script = shell_of(playbook, "Определение внешнего интерфейса FRONT")
            for route in self.ROUTES:
                with self.subTest(playbook=playbook, route=route):
                    self.tool("ip", f"cat <<'EOF'\n{route}\nEOF\n")
                    result = self.run_bash(script)
                    self.assertEqual((result.returncode, result.stdout), (0, "eth0\n"), result.stderr)

    def test_front_interface_is_checked_before_the_firewall(self) -> None:
        for playbook in ("playbooks/site.yml", "playbooks/front.yml"):
            plays = yaml.safe_load((ROOT / playbook).read_text(encoding="utf-8"))
            play = next(item for item in plays if item.get("hosts") == "front")
            names = [item.get("name") for item in play["pre_tasks"]]
            check = names.index("Проверка внешнего интерфейса FRONT")
            self.assertGreater(check, names.index("Выбор внешнего интерфейса FRONT"), playbook)
            assertion = play["pre_tasks"][check]["ansible.builtin.assert"]["that"]
            self.assertIn("exit_wan_interface in ansible_facts.interfaces", assertion)


class DownloadRetryTests(unittest.TestCase):
    def test_every_download_survives_one_network_failure(self) -> None:
        # Загрузки закреплённых пакетов с GitHub, go.dev и keyserver делали одну
        # попытку с тайм-аутом 10 секунд: одна задержка или ответ 503 при первой
        # установке или смене версии останавливали deploy.
        found = 0

        def walk(items: list, protected: bool, path: Path) -> None:
            nonlocal found
            for item in items or []:
                if not isinstance(item, dict):
                    continue
                inner = protected or bool(item.get("rescue"))
                if "ansible.builtin.get_url" in item:
                    found += 1
                    with self.subTest(task=item.get("name"), file=str(path.relative_to(ROOT))):
                        if not protected:
                            self.assertGreaterEqual(int(item.get("retries", 0)), 3)
                            self.assertIn("is succeeded", str(item.get("until", "")))
                            self.assertGreaterEqual(int(item["ansible.builtin.get_url"].get("timeout", 10)), 30)
                for key in ("block", "rescue", "always"):
                    walk(item.get(key) or [], inner, path)

        for path in sorted((ROOT / "roles").glob("*/tasks/*.yml")):
            walk(yaml.safe_load(path.read_text(encoding="utf-8")) or [], False, path)
        self.assertGreaterEqual(found, 6)


class HealthGateTests(unittest.TestCase):
    """Шаг «проверка каскада» и проверка в роли health с настоящим Ansible."""

    GATES = (
        ("playbooks/verify.yml", "Запуск строгой проверки состояния сервера"),
        ("roles/health/tasks/main.yml", "Настройка: проверка состояния - этап 4"),
    )

    def run_gate(self, path: str, name: str, codes: list[int]) -> tuple[int, dict]:
        """Задача проверки с подставным awg-health; codes - коды по порядку, последний повторяется."""
        if PLAYBOOK is None or os.name == "nt":
            self.skipTest("нужен ansible-playbook на Linux")
        original = task(path, name)
        register = original["register"]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            health = root / "awg-health"
            sequence = " ".join(str(code) for code in codes)
            health.write_text(
                "#!/usr/bin/env bash\n"
                f"count=$(( $(cat {root}/count 2>/dev/null || echo 0) + 1 ))\necho \"$count\" >{root}/count\n"
                f"codes=({sequence})\n"
                "index=$(( count <= ${#codes[@]} ? count - 1 : ${#codes[@]} - 1 ))\n"
                "echo 'OK   проверка'\n"
                "exit \"${codes[$index]}\"\n",
                encoding="utf-8",
            )
            health.chmod(0o755)
            copy = {key: value for key, value in original.items() if key != "when"}
            copy["ansible.builtin.command"] = {"argv": [str(health), "--strict"]}
            copy["delay"] = 0
            play = [{
                "hosts": "localhost", "connection": "local", "gather_facts": False,
                "tasks": [copy, {"name": "итог", "ansible.builtin.copy": {
                    "dest": str(root / "result.json"),
                    "content": "{{ {'rc': %s.rc, 'attempts': %s.attempts | default(1)} | to_json }}"
                               % (register, register)}}],
            }]
            playbook = root / "play.yml"
            playbook.write_text(yaml.safe_dump(play, allow_unicode=True), encoding="utf-8")
            result = subprocess.run(
                [PLAYBOOK, "-i", "localhost,", str(playbook)], capture_output=True, text=True, check=False,
                env={**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORCE_COLOR": "0"}, timeout=600)
            outcome = (json.loads((root / "result.json").read_text(encoding="utf-8"))
                       if (root / "result.json").exists() else {})
            return result.returncode, outcome

    def test_remarks_alone_do_not_stop_the_deploy(self) -> None:
        # Живой deploy 2026-12-07: одно замечание строгой проверки (код 3) держалось
        # все попытки, и шаг «проверка каскада» остановил deploy рабочего каскада.
        for path, name in self.GATES:
            retries = int(task(path, name)["retries"])
            with self.subTest(gate=path):
                code, outcome = self.run_gate(path, name, [3])
                self.assertEqual(code, 0)
                self.assertEqual(outcome, {"rc": 3, "attempts": retries + 1}, "замечание ждёт все попытки")

    def test_remarks_that_clear_and_critical_errors(self) -> None:
        path, name = self.GATES[1]
        code, outcome = self.run_gate(path, name, [1, 3, 0])
        self.assertEqual((code, outcome), (0, {"rc": 0, "attempts": 3}))
        code, outcome = self.run_gate(path, name, [1])
        self.assertNotEqual(code, 0, "критичная ошибка по-прежнему останавливает deploy")
        self.assertEqual(outcome, {})

    def test_every_gate_accepts_remarks_and_counts_its_own_retries(self) -> None:
        gates = (
            ("playbooks/verify.yml", "Запуск строгой проверки состояния сервера"),
            ("roles/health/tasks/main.yml", "Настройка: проверка состояния - этап 4"),
            ("playbooks/test-failover.yml", "Строгая проверка состояния после восстановления"),
            ("roles/front/tasks/client-export-update.yml", "Строгая проверка FRONT после включения VLESS Encryption"),
            ("playbooks/update-vless-client-export.yml", "Строгая проверка FRONT установленной версией проверки"),
            ("playbooks/rollback-entry.yml", "Проверка состояния ENTRY после rollback"),
            ("playbooks/rollback-exit.yml", "Проверка состояния EXIT после rollback, если health-check установлен"),
        )
        for path, name in gates:
            with self.subTest(gate=path):
                item = task(path, name)
                register = item["register"]
                self.assertEqual(item["failed_when"], f"{register}.rc not in [0, 3]")
                if "retries" in item:
                    self.assertEqual(
                        item["until"],
                        f"{register}.rc == 0 or ({register}.rc == 3 and {register}.attempts > {item['retries']})")
        # Других запусков строгой проверки в плейбуках и задачах нет.
        found = set()
        for path in list((ROOT / "playbooks").rglob("*.yml")) + list((ROOT / "roles").glob("*/tasks/*.yml")):
            for item in tasks_of(yaml.safe_load(path.read_text(encoding="utf-8")) or []):
                command = item.get("ansible.builtin.command")
                argv = command.get("argv", []) if isinstance(command, dict) else []
                if "--strict" in argv and ("awg-health" in argv[0] or argv[0] == "{{ awg_health_script_path }}"):
                    found.add((path.relative_to(ROOT).as_posix(), item["name"]))
        self.assertEqual(found, set(gates))


class StandalonePlaybookTests(unittest.TestCase):
    def play_roles(self, path: str, hosts: str) -> list[str]:
        plays = yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))
        play = next(item for item in plays if item.get("hosts") == hosts and item.get("roles"))
        return [item if isinstance(item, str) else item["role"] for item in play["roles"]]

    def test_entry_playbook_applies_the_same_roles_as_site(self) -> None:
        # Подтверждение замены FRONT применяет playbooks/entry.yml. Роль front_backend
        # в нём отсутствовала, хотя site.yml её выполняет.
        self.assertEqual([role for role in self.play_roles("playbooks/entry.yml", "entry") if role != "preflight"],
                         self.play_roles("playbooks/site.yml", "entry"))

    def test_standalone_playbooks_restore_the_negotiated_mtu(self) -> None:
        for path, hosts in (("playbooks/entry.yml", "entry"), ("playbooks/exit.yml", "exit")):
            plays = yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))
            play = next(item for item in plays if item.get("hosts") == hosts)
            includes = [item.get("ansible.builtin.include_tasks") for item in play["pre_tasks"]]
            self.assertIn("tasks/saved-mtu.yml", includes, path)

    def mtu_after_saved_state(self, state: str | None) -> dict:
        if PLAYBOOK is None or os.name == "nt":
            self.skipTest("нужен ansible-playbook на Linux")
        expressions = {}
        for name, template in (("awg1", "roles/entry/templates/awg1.conf.j2"),
                               ("standby", "roles/entry/templates/awg-standby.conf.j2"),
                               ("awg0", "roles/entry/templates/awg0.conf.j2"),
                               ("legacy", "roles/entry/templates/awg-old.conf.j2"),
                               ("mobile", "roles/awg3_mobile/templates/mobile.conf.j2")):
            line = next(row for row in (ROOT / template).read_text(encoding="utf-8").splitlines()
                        if row.startswith("MTU = "))
            expressions[name] = line.removeprefix("MTU = ").strip()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            saved = root / "mtu.yml"
            if state is not None:
                saved.write_text(state, encoding="utf-8")
            content = "{" + ", ".join(f'"{name}": {expression}' for name, expression in expressions.items()) + "}"
            playbook = root / "play.yml"
            playbook.write_text(textwrap.dedent(f"""\
                - hosts: localhost
                  connection: local
                  gather_facts: false
                  vars:
                    awg_adoption_mode: apply
                    awg_node_role: entry
                    awg_mtu_state_path: {saved}
                    entry_awg1_mtu: 1420
                    entry_awg0_mtu: 1380
                    entry_awg_client_mtu: 1380
                    entry_legacy_client_mtu: 1280
                    entry_mobile_client_mtu: 1380
                  tasks:
                    - ansible.builtin.include_tasks: {ROOT / 'playbooks' / 'tasks' / 'saved-mtu.yml'}
                    - ansible.builtin.copy:
                        dest: {root / 'result.json'}
                        content: '{content.replace("'", "''")}'
                """), encoding="utf-8")
            result = subprocess.run([PLAYBOOK, "-i", "localhost,", str(playbook)], capture_output=True, text=True,
                                    check=False, env={**os.environ, "ANSIBLE_NOCOLOR": "1"}, timeout=300)
            self.assertEqual(result.returncode, 0, result.stdout[-3000:])
            return {key: int(value) for key, value in
                    yaml.safe_load((root / "result.json").read_text(encoding="utf-8")).items()}

    def test_entry_playbook_keeps_the_measured_mtu(self) -> None:
        # Без измерения роль entry перерисовывала межсерверный и клиентские
        # интерфейсы с MTU из inventory (1420/1380), а EXIT оставался на измеренном
        # 1368: крупные пакеты терялись, а awg-health сверялся с тем же источником.
        state = ("directional_outer_pmtu: 1500\nshared_outer_pmtu: 1500\ntransit_mtu: 1368\n"
                 "client_mtu: 1368\nmobile_client_mtu: 1368\n")
        self.assertEqual(self.mtu_after_saved_state(state),
                         {"awg1": 1368, "standby": 1368, "awg0": 1368, "legacy": 1280, "mobile": 1368})
        # MTU ещё не измерялся: оба сервера на значениях inventory, ничего не меняется.
        self.assertEqual(self.mtu_after_saved_state(None),
                         {"awg1": 1420, "standby": 1420, "awg0": 1380, "legacy": 1280, "mobile": 1380})

    def test_terminal_update_reseals_the_integrity_manifest(self) -> None:
        # kalimera-deploy --terminal-only переписывал kalimera-test и
        # kalimera-shell-tools.sh из манифеста целостности без его обновления:
        # server-audit и cascade-check показывали FAIL до следующего полного deploy.
        manifest = (ROOT / "roles" / "operations" / "templates" / "awg-managed-integrity.sh.j2").read_text(
            encoding="utf-8")
        terminal = (ROOT / "roles" / "terminal" / "tasks" / "main.yml").read_text(encoding="utf-8")
        managed = [path for path in ("/usr/local/sbin/kalimera-test", "/etc/profile.d/kalimera-shell-tools.sh")
                   if path in manifest]
        self.assertEqual(len(managed), 2)
        for path in managed:
            self.assertIn(path, terminal)
        for playbook in sorted((ROOT / "playbooks").glob("*.yml")):
            plays = yaml.safe_load(playbook.read_text(encoding="utf-8"))
            if not any("terminal" in [item if isinstance(item, str) else item.get("role")
                                      for item in play.get("roles") or []] for play in plays):
                continue
            with self.subTest(playbook=playbook.name):
                seals = [item for play in plays for item in tasks_of(play)
                         if isinstance(item.get("ansible.builtin.command"), dict) and
                         item["ansible.builtin.command"].get("argv") == ["/usr/local/sbin/awg-managed-integrity", "seal"]]
                self.assertTrue(seals, "плейбук с ролью terminal обновляет манифест")


class UnlockDependencyTests(unittest.TestCase):
    """Службы, которые запускаются раньше роли runtime_secrets, не требуют её модуля."""

    MOVED = {
        "roles/sing_box/templates/kalimera-proxy-refusals.service.j2": "entry_proxy_refusals_service_name",
        "roles/entry_soax_auto/templates/kalimera-soax-auto.service.j2": "entry_soax_auto_service_name",
        "roles/exit_warp/templates/kalimera-exit-warp.service.j2": "exit_warp_service_name",
        "roles/exit_warp/templates/kalimera-exit-warp-masque.service.j2": "exit_warp_masque_service_name",
    }
    # Модули запасного и третьего транспорта получают конфигурацию и ключи через
    # LoadCredential из открытого хранилища: без него они не запустятся и без
    # Requires=, а роли transit_tls и transit_ssh их на этом этапе не запускают.
    SEALED_CREDENTIAL = {
        "roles/transit_tls/templates/kalimera-transit-tls.service.j2",
        "roles/transit_tls/templates/kalimera-transit-tls@.service.j2",
        "roles/transit_ssh/templates/kalimera-transit-ssh.service.j2",
        "roles/transit_ssh/templates/kalimera-transit-ssh-relay.service.j2",
        "roles/transit_ssh/templates/kalimera-transit-ssh@.service.j2",
        "roles/transit_ssh/templates/kalimera-transit-ssh-link@.service.j2",
    }

    def rendered(self, path: Path) -> str:
        source = path.read_text(encoding="utf-8")
        env = jinja2.Environment(undefined=jinja2.ChainableUndefined)  # noqa: S701
        # Фильтры Ansible здесь не важны: проверяются только строки зависимостей.
        for name in set(re.findall(r"\|\s*([A-Za-z_]+)", source)) - {"default"}:
            env.filters[name] = lambda value, *args, **kwargs: value
        env.filters["bool"] = lambda value: str(value).lower() in ("true", "yes", "1")
        return env.from_string(source).render(runtime_secrets_enabled=True)

    def test_units_started_before_runtime_secrets_have_no_static_requires(self) -> None:
        # Чистая установка: роль sing_box в ЭТАПЕ 1 запускала службу обхода отказов
        # SOAX, а её модуль требовал kalimera-secrets-unlock.service, которого ещё
        # нет. systemd отменял запуск («Unit ... not found»), и deploy вставал. Так
        # же таймеры SOAX и WARP уходили в failed до второго этапа.
        plays = yaml.safe_load((ROOT / "playbooks" / "site.yml").read_text(encoding="utf-8"))
        order = [play for play in plays if play.get("roles")]
        secrets = next(index for index, play in enumerate(order)
                       if "runtime_secrets" in [item if isinstance(item, str) else item["role"]
                                                for item in play["roles"]])
        early = {item if isinstance(item, str) else item["role"] for play in order[:secrets]
                 for item in play["roles"]}
        offenders = []
        for role in sorted(early):
            for template in sorted((ROOT / "roles" / role / "templates").glob("*.service.j2")):
                relative = template.relative_to(ROOT).as_posix()
                text = self.rendered(template)
                if re.search(r"^Requires=.*kalimera-secrets-unlock", text, re.M) and relative not in self.SEALED_CREDENTIAL:
                    offenders.append(relative)
        self.assertEqual(offenders, [])
        for path in self.MOVED:
            self.assertTrue((ROOT / path).exists(), path)

    def test_runtime_secrets_adds_the_dependency_as_a_drop_in(self) -> None:
        tasks = yaml.safe_load((ROOT / "roles" / "runtime_secrets" / "tasks" / "main.yml").read_text(encoding="utf-8"))
        directories = next(item for item in tasks if item.get("name") == "Создание каталогов зависимостей защищённых служб")
        dropins = next(item for item in tasks if item.get("name") == "Связывание служб с открытием секретов и systemd credentials")
        manifest = (ROOT / "roles" / "operations" / "templates" / "awg-managed-integrity.sh.j2").read_text(
            encoding="utf-8")
        for variable in self.MOVED.values():
            with self.subTest(unit=variable):
                unit = next(entry for entry in directories["loop"] if variable in entry)
                self.assertIn({"unit": unit, "template": "runtime-dependency.conf.j2"}, dropins["loop"])
                self.assertIn(f"/etc/systemd/system/{unit}.d/90-kalimerawg-runtime-secrets.conf", manifest)
        dependency = (ROOT / "roles" / "runtime_secrets" / "templates" / "runtime-dependency.conf.j2").read_text(
            encoding="utf-8")
        self.assertIn("Requires={{ runtime_secrets_service_name }}", dependency)
        self.assertIn("After={{ runtime_secrets_service_name }}", dependency)


class AnsibleTimeoutTests(unittest.TestCase):
    def test_connection_timeout_outlasts_a_slow_sudo(self) -> None:
        # Живой deploy упал на резервном EXIT: «Timeout (12s) waiting for privilege
        # escalation prompt». Ansible ждёт sudo timeout+2 секунды, по умолчанию 12.
        config = configparser.ConfigParser()
        config.read(ROOT / "ansible.cfg", encoding="utf-8")
        self.assertGreaterEqual(config.getint("defaults", "timeout"), 30)
        if not ON_LINUX:
            self.skipTest("нужен bash на Linux")
        deploy = (ROOT / "deploy").read_text(encoding="utf-8")
        line = next(row for row in deploy.splitlines() if row.startswith("export ANSIBLE_TIMEOUT="))
        self.assertLess(deploy.index(line), deploy.index('exec "$controller_venv/bin/python"'))
        for owner, expected in (("", "30"), ("90", "90")):
            env = {key: value for key, value in os.environ.items() if key != "ANSIBLE_TIMEOUT"}
            if owner:
                env["ANSIBLE_TIMEOUT"] = owner
            result = subprocess.run([BASH, "-c", line + '\necho "$ANSIBLE_TIMEOUT"'], capture_output=True,
                                    text=True, env=env, check=False)
            self.assertEqual(result.stdout.strip(), expected)

    def test_slow_sudo_on_the_server_does_not_fail_the_task(self) -> None:
        # Сервер отвечает через 13 секунд (нагрузка, PAM, logind). Настоящий
        # Ansible с ansible.cfg репозитория; ssh и sudo подставные.
        if ANSIBLE is None or not ON_LINUX:
            self.skipTest("нужен ansible на Linux")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            ssh = root / "ssh"
            ssh.write_text('#!/bin/bash\nsleep 13\ncmd="${@: -1}"\n'
                           f'PATH={shlex.quote(str(root))}:"$PATH" exec /bin/sh -c "$cmd"\n', encoding="utf-8")
            sudo = root / "sudo"
            sudo.write_text('#!/bin/bash\nwhile [[ $# -gt 0 && $1 == -* ]]; do [[ $1 == -u ]] && shift; shift; done\n'
                            'exec "$@"\n', encoding="utf-8")
            for path in (ssh, sudo):
                path.chmod(0o755)
            env = {key: value for key, value in os.environ.items() if not key.startswith("ANSIBLE_")}
            env.update({"ANSIBLE_CONFIG": str(ROOT / "ansible.cfg"), "ANSIBLE_NOCOLOR": "1",
                        "ANSIBLE_LOCAL_TEMP": str(root / "tmp")})
            result = subprocess.run(
                [ANSIBLE, "all", "-i", "exit-standby.example.invalid,", "-e", "ansible_connection=ssh",
                 "-e", f"ansible_ssh_executable={ssh}", "-e", f"ansible_python_interpreter={shutil.which('python3')}",
                 "-m", "ansible.builtin.file", "-a", f"path={root / 'absent'} state=absent"],
                capture_output=True, text=True, env=env, cwd=str(root), check=False, timeout=180)
        self.assertNotIn("waiting for privilege escalation prompt", result.stdout)
        self.assertEqual(result.returncode, 0, result.stdout[-2000:])



class AnsibleStdinTests(unittest.TestCase):
    """Данные из вывода одной задачи в stdin другой доходят байт в байт.

    Живой deploy 2026-12-09 остановился на задаче «Передача: список «напрямую с
    телефона» в vless-user»: Ansible, подставляя строку вида {...} в stdin,
    превращал её в объект Python, и программа получала его представление с
    одинарными кавычками вместо JSON. Задачи передают такие данные в base64.
    """

    TASKS = (
        ("Передача: список «напрямую с телефона» в vless-user", "front_client_direct_document"),
        ("Запись: ответ FRONT в состояние передачи client-direct на ENTRY", "front_client_direct_receive"),
    )

    def test_no_task_feeds_registered_output_to_stdin_unencoded(self) -> None:
        for path in sorted((ROOT / "roles").glob("*/tasks/*.yml")) + sorted((ROOT / "playbooks").glob("*.yml")):
            for item in tasks_of(yaml.safe_load(path.read_text(encoding="utf-8"))):
                for module in ("ansible.builtin.command", "ansible.builtin.shell"):
                    body = item.get(module)
                    stdin = body.get("stdin") if isinstance(body, dict) else None
                    if isinstance(stdin, str) and re.search(r"\{\{\s*\w+\.stdout\s*\}\}", stdin):
                        with self.subTest(task=item.get("name"), file=path.name):
                            self.fail("вывод задачи в stdin без base64 или to_json")

    def test_client_direct_documents_reach_the_programs_unchanged(self) -> None:
        if PLAYBOOK is None or os.name == "nt":
            self.skipTest("нужен ansible-playbook на Linux")
        # Без true/false/null: такую строку Ansible разбирал как литерал Python.
        document = json.dumps({"version": 1, "revision": "ab" * 32, "groups": {"gov": ["gosuslugi.ru"]},
                               "default": ["gov"], "count": 3}, ensure_ascii=False)
        steps = []
        for name, registered in self.TASKS:
            body = task("roles/front/tasks/main.yml", name)["ansible.builtin.command"]
            self.assertIn("--base64", body["argv"], name)
            steps.append({"ansible.builtin.command": {"argv": ["printf", "%s", document]},
                          "register": registered, "changed_when": False})
            steps.append({"name": name, "register": "received", "changed_when": False,
                          "ansible.builtin.command": {"argv": ["base64", "-d"], "stdin": body["stdin"]}})
            steps.append({"ansible.builtin.assert": {"that": ["received.stdout == " + json.dumps(document)]}})
        steps.append({"ansible.builtin.command": {"argv": ["printf", "%s", document]},
                      "register": "plain_source", "changed_when": False})
        steps.append({"ansible.builtin.command": {"argv": ["cat"], "stdin": "{{ plain_source.stdout }}"},
                      "register": "plain", "changed_when": False})
        steps.append({"ansible.builtin.debug": {"msg": "PLAIN={{ plain.stdout }}"}})
        play = [{"hosts": "localhost", "gather_facts": False, "tasks": steps}]
        with tempfile.TemporaryDirectory() as folder:
            book = Path(folder) / "play.yml"
            book.write_text(yaml.safe_dump(play, allow_unicode=True), encoding="utf-8")
            env = {key: value for key, value in os.environ.items() if not key.startswith("ANSIBLE_")}
            env.update({"ANSIBLE_NOCOLOR": "1", "ANSIBLE_LOCALHOST_WARNING": "False",
                        "ANSIBLE_LOCAL_TEMP": str(Path(folder) / "tmp")})
            result = subprocess.run([PLAYBOOK, "-i", "localhost,", "-c", "local", str(book)], capture_output=True,
                                    text=True, check=False, env=env, timeout=300)
        self.assertEqual(result.returncode, 0, result.stdout[-3000:] + result.stderr[-2000:])
        # Прежний способ портил данные до ansible-core 2.19: это и остановило deploy.
        # С 2.19 строка вида {...} остаётся строкой и доходит как есть. Передача в
        # base64 верна при обоих движках: её проверяют задачи assert выше.
        self.assertTrue(
            "PLAIN={'version': 1" in result.stdout or 'PLAIN={\\"version\\": 1' in result.stdout,
            result.stdout[-1500:],
        )


if __name__ == "__main__":
    unittest.main()
