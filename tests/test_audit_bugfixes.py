"""Ошибки, найденные аудитом кода v3.10.0 и исправленные вторым заходом.

Здесь закреплено поведение, а где его нельзя воспроизвести без серверов - место
в коде, которое это поведение задаёт. Граница sudo и изоляция клиентов - в
test_audit_hardening.py, строка о ходе deploy - в test_deploy_progress.py.
"""

from __future__ import annotations

import importlib.util
import os
import re
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

import jinja2
import yaml

ROOT = Path(__file__).parents[1]
OPERATIONS = ROOT / "roles" / "operations" / "templates"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DEPLOY = load("interactive_deploy_bugfixes", ROOT / "scripts" / "lib" / "interactive_deploy.py")


def read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def tasks(relative: str) -> list[dict]:
    """Все задачи файла, включая вложенные в блоки и pre_tasks/post_tasks игр."""
    found: list[dict] = []

    def walk(items: list) -> None:
        for item in items or []:
            if not isinstance(item, dict):
                continue
            if "hosts" in item:
                for key in ("pre_tasks", "tasks", "post_tasks"):
                    walk(item.get(key) or [])
                continue
            found.append(item)
            for key in ("block", "rescue", "always"):
                walk(item.get(key) or [])

    walk(yaml.safe_load(read(relative)))
    return found


def task(relative: str, name: str) -> dict:
    return next(item for item in tasks(relative) if item.get("name") == name)


class InstallerTests(unittest.TestCase):
    def test_piped_install_reads_answers_from_the_terminal(self) -> None:
        # curl ... | bash: стандартный ввод - канал со сценарием, уже прочитанный до конца.
        installer = read("install.sh")
        guard = installer.index("if [[ ! -t 0 ]]; then")
        self.assertLess(guard, installer.index("exec ./deploy </dev/tty"))
        self.assertLess(installer.index("exec ./deploy </dev/tty"), installer.rindex("exec ./deploy\n"))
        self.assertIn("мастеру установки нужен терминал", installer)

    def test_inventory_is_replaced_whole_or_not_at_all(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "entry.yml"
            DEPLOY.yaml_write(path, {"entry_exit_mark": "0x1"})
            self.assertEqual(oct(path.stat().st_mode & 0o777), "0o600")
            # Сбой при замене файла: прежнее содержимое цело, временных файлов нет.
            with mock.patch.object(DEPLOY.os, "replace", side_effect=OSError(28, "No space left")), \
                    self.assertRaises(OSError):
                DEPLOY.yaml_write(path, {"entry_exit_mark": "0x2", "more": "x" * 1000})
            self.assertEqual(DEPLOY.load_yaml(path), {"entry_exit_mark": "0x1"})
            self.assertEqual([item.name for item in Path(directory).iterdir()], ["entry.yml"])

    def test_key_is_not_glued_to_the_last_line_of_authorized_keys(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            (home / ".ssh").mkdir()
            authorized = home / ".ssh" / "authorized_keys"
            authorized.write_text("ssh-ed25519 AAAAexisting panel", encoding="utf-8")  # без перевода строки
            public = home / "new.pub"
            public.write_text("ssh-ed25519 AAAAnew kalimera\n", encoding="utf-8")
            account = types.SimpleNamespace(pw_dir=str(home), pw_uid=os.getuid(), pw_gid=os.getgid())
            with mock.patch.object(DEPLOY.os, "geteuid", return_value=0), \
                    mock.patch.object(DEPLOY.pwd, "getpwnam", return_value=account), \
                    mock.patch.object(DEPLOY.os, "chown"):
                DEPLOY.install_local_key("root", public)
                DEPLOY.install_local_key("root", public)
            self.assertEqual(
                authorized.read_text(encoding="utf-8").splitlines(),
                ["ssh-ed25519 AAAAexisting panel", "ssh-ed25519 AAAAnew kalimera"],
            )

    def test_first_client_name_follows_the_vpn_user_pattern(self) -> None:
        for name in ("vpn-user", "Phone_2"):
            self.assertIsNotNone(DEPLOY._CLIENT_NAME_RE.fullmatch(name))
        for name in ("телефон", "Пётр-1", "", "two words"):
            self.assertIsNone(DEPLOY._CLIENT_NAME_RE.fullmatch(name))
        source = read("scripts/lib/interactive_deploy.py")
        self.assertIn("if not _CLIENT_NAME_RE.fullmatch(client_name):", source)
        self.assertNotIn("character.isalnum()", source)

    def test_share_exchange_address_is_always_an_address(self) -> None:
        address = DEPLOY.runtime_secrets_advertise_address
        self.assertEqual(address({"ansible_host": "203.0.113.7"}, "exit-managed"), "203.0.113.7")
        # Сервер записан по имени: уже сохранённый адрес остаётся, имя его не затирает.
        self.assertEqual(
            address({"ansible_host": "origin.example.org", "runtime_secrets_advertise_ipv4": "198.51.100.9"}, "front-managed"),
            "198.51.100.9",
        )
        with mock.patch.object(DEPLOY, "resolve_single_public_ipv4", return_value="192.0.2.44") as resolve:
            self.assertEqual(address({"ansible_host": "origin.example.org"}, "front-managed"), "192.0.2.44")
            resolve.assert_called_once()
        # Имя сейчас не разрешается: значение не выдумывается.
        with mock.patch.object(DEPLOY, "resolve_single_public_ipv4", side_effect=SystemExit("нет")):
            self.assertEqual(address({"ansible_host": "origin.example.org"}, "front-managed"), "origin.example.org")

    def test_fallback_port_cannot_be_the_ssh_port(self) -> None:
        source = read("scripts/lib/interactive_deploy.py")
        enable = source[source.index("def enable_fallback_transport("):source.index("def ask_install_transit_tls(")]
        self.assertIn('for key in ("ansible_port", "ssh_listen_port", "security_previous_ssh_port")', enable)
        self.assertIn("if port in ssh_ports:", enable)
        self.assertIn('in {new_port, managed_port}:', source)

    def test_front_inventory_is_written_after_the_access_check(self) -> None:
        source = read("scripts/lib/interactive_deploy.py")
        start = source.index('"front_public_ipv4": front_public_ipv4,')
        end = source.index('children["front"] = {"hosts": {"front-managed": front_host_vars}}', start)
        body = source[start:end]
        bootstrap = body.index("front_password = bootstrap_key(")
        # Обе записи стоят после установки ключа и проверки источника SSH.
        self.assertGreater(body.index("yaml_write(entry_path, entry_vars)"), bootstrap)
        self.assertGreater(body.index("yaml_write(front_path, front_vars)"), bootstrap)
        self.assertEqual(body.count("yaml_write(front_path, front_vars)"), 1)

    def test_interrupted_update_puts_the_inventory_back(self) -> None:
        source = read("scripts/lib/interactive_deploy.py")
        handler = source[source.index("        except KeyboardInterrupt:\n"):source.index("        except SystemExit as update_error:")]
        self.assertIn("for path, content in component_backup.items():", handler)
        self.assertIn("restore_file(path, content)", handler)
        self.assertIn("raise\n", handler)
        # Пока идут вопросы общего запуска, обрыв SSH и остановка идут тем же
        # путём, что Ctrl+C.
        self.assertIn("for interrupting in (signal.SIGHUP, signal.SIGTERM):", source)
        with self.assertRaises(KeyboardInterrupt):
            DEPLOY._raise_keyboard_interrupt(1, None)
        # Когда deploy меняет серверы, остановка (SIGTERM) - тоже прерывание, а
        # обрыв SSH отсоединяет deploy: он доводит работу до конца
        # (tests/test_deploy_detach.py).
        main = source[source.index("def run_installer() -> None:"):]
        self.assertIn("begin_protected_phase(production)", main)
        self.assertNotIn("signal.signal(interrupting, _raise_keyboard_interrupt)", main)

    def test_wizard_checks_the_proxy_address(self) -> None:
        source = read("scripts/lib/interactive_deploy.py")
        wizard = source[source.index('"Адрес SOCKS5-прокси", "proxy.soax.com"'):source.index("reality_fallback_enabled = front_enabled")]
        self.assertIn("if not _PROXY_HOST_RE.fullmatch(proxy_host):", wizard)
        self.assertIn("ipaddress.IPv4Address(expected_proxy_ip)", wizard)
        self.assertIsNone(DEPLOY._PROXY_HOST_RE.fullmatch(""))

    def test_deploy_keeps_ansible_work_files_in_memory(self) -> None:
        deploy = read("deploy")
        self.assertIn("export ANSIBLE_LOCAL_TEMP=/run/kalimera-ansible/tmp", deploy)
        self.assertIn('-z "${ANSIBLE_LOCAL_TEMP:-}"', deploy)
        self.assertLess(deploy.index("export ANSIBLE_LOCAL_TEMP="), deploy.index('exec "$controller_venv/bin/python"'))

    def test_vault_without_clients_is_valid(self) -> None:
        # Клиентов ведёт vpn-user; пустые списки в Vault - обычное состояние с версии 3.10.
        source = read("scripts/lib/validate_vault_peers.py")
        self.assertNotIn("требуется хотя бы один", source)

    def test_locked_packages_follow_the_requirements(self) -> None:
        # Dependabot меняет requirements.txt, а CI и deploy ставят пакеты из lock:
        # без этой проверки обновление проходило CI и никуда не попадало.
        wanted = dict(re.findall(r"(?m)^([A-Za-z0-9_.-]+)==(\S+)$", read("requirements.txt")))
        locked = dict(re.findall(r"(?m)^([A-Za-z0-9_.-]+)==([^\s\\]+)", read("requirements.lock")))
        self.assertTrue(wanted)
        locked = {name.lower().replace("_", "-"): version for name, version in locked.items()}
        for name, version in wanted.items():
            with self.subTest(package=name):
                self.assertEqual(locked.get(name.lower().replace("_", "-")), version)


class AdminCommandTests(unittest.TestCase):
    def test_vpn_user_removes_the_live_peer_when_creation_fails(self) -> None:
        text = read("roles/operations/templates/vpn-user.sh.j2")
        cleanup = text[text.index("cleanup() {\n    rm -f \"$private_file\""):text.index("trap cleanup EXIT")]
        self.assertIn('"$wg_tool" set "$iface" peer "$public_key" remove', cleanup)
        self.assertIn('[[ -n "${public_key:-}" ]]', cleanup)

    def test_vpn_user_name_is_unique_across_profiles(self) -> None:
        text = read("roles/operations/templates/vpn-user.sh.j2")
        self.assertIn('for other_peer_dir in "$main_peer_dir" \\', text)
        self.assertIn('[[ ! -e "$other_peer_dir/$name.peer" ]] || {', text)

    def test_mobile_peer_comment_follows_the_peer_header(self) -> None:
        # vpn-user list ищет #_Name после [Peer], как в конфиге основного профиля.
        template = read("roles/awg3_mobile/templates/mobile.conf.j2")
        peers = template[template.index("{% for peer in"):]
        self.assertLess(peers.index("[Peer]"), peers.index("#_Name = {{ peer.name }}"))
        env = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined)  # noqa: S701
        rendered = env.from_string(peers).render(vault_entry_mobile_client_peers=[
            {"name": "phone", "public_key": "KEY1", "preshared_key": "PSK1", "allowed_ips": ["10.68.0.2/32"]},
            {"name": "tablet", "public_key": "KEY2", "allowed_ips": ["10.68.0.3/32"]},
        ])
        self.assertIn("[Peer]\n#_Name = phone\n#_Profile = mobile/AWG3+\nPublicKey = KEY1\nPresharedKey = PSK1\nAllowedIPs = 10.68.0.2/32\n", rendered)
        # Пир без PSK не ломает шаблон и не получает пустую строку ключа.
        self.assertIn("PublicKey = KEY2\nAllowedIPs = 10.68.0.3/32\n", rendered)

    def test_proxy_check_treats_a_silent_udp_relay_as_no_udp(self) -> None:
        source = read("roles/operations/files/ru-proxy-capability.py")
        body = source[source.index("        relay = socket.getaddrinfo(relay_host"):source.index("def tcp_https_probe(")]
        self.assertIn("        except OSError:\n", body)
        self.assertLess(body.index("udp.recvfrom(4096)"), body.index("except OSError:"))
        self.assertIn("return False", body[body.index("except OSError:"):body.index("if len(response) < 10")])

    def test_ru_proxy_on_brings_the_watchdog_back_on_any_exit(self) -> None:
        text = read("roles/operations/templates/ru-proxy.sh.j2")
        on = text[text.index("  on)"):]
        self.assertLess(on.index("systemctl stop {{ entry_ru_proxy_watch_timer_name"), on.index("trap 'systemctl enable --now"))
        self.assertLess(on.index("trap 'systemctl enable --now"), on.index('"$routing" apply'))

    def test_proxy_watchdog_retries_a_switch_that_did_not_apply(self) -> None:
        text = read("roles/entry_watchdog/templates/awg-ru-proxy-watch.sh.j2")
        branch = text[text.index('if [[ ! -e "$DISABLED_FLAG" && "$failures" -ge "$FAIL_THRESHOLD" ]]; then'):]
        branch = branch[:branch.index("\nfi\n")]
        self.assertIn('if ! "$ROUTING_SCRIPT" apply || ! "$DNS_POLICY"; then', branch)
        self.assertLess(branch.index('rm -f "$DISABLED_FLAG"'), branch.index("exit 1"))

    def test_policy_profile_snapshot_includes_proxy_domain(self) -> None:
        text = read("scripts/apply-policy-profile.sh")
        self.assertIn('proxy-domain list >"$snapshot_dir/proxy-domain"', text)
        self.assertIn("for command_name in ru-domain se-domain entry-domain proxy-domain ru-direct-ports; do", text)

    def test_audit_remark_does_not_cut_the_update_short(self) -> None:
        self.assertIn("{{ awg_server_audit_path | quote }} || true\n", read("roles/operations/templates/update-all.sh.j2"))
        manual = read("roles/operations/templates/maintenance.sh.j2")
        self.assertLess(manual.index("{{ awg_server_audit_path | quote }} || true\n"), manual.index("Требуется перезагрузка: "))

    def test_holds_left_by_an_interrupted_run_are_released(self) -> None:
        text = read("roles/operations/templates/apt-full-upgrade.inc.j2")
        self.assertIn("awg_release_stale_holds() {", text)
        upgrade = text[text.index("awg_full_upgrade() {"):]
        self.assertLess(upgrade.index("    awg_release_stale_holds\n"), upgrade.index('held="$(apt-mark showhold)"'))
        self.assertIn('printf \'%s\\n\' "$package" >>"$awg_hold_state"', upgrade)
        release = text[text.index("awg_release_holds() {"):text.index("awg_release_stale_holds() {")]
        self.assertIn('rm -f "$awg_hold_state"', release)


class SelfHealTests(unittest.TestCase):
    HEAL = "roles/health/templates/awg-self-heal.sh.j2"

    def test_cdn_failure_does_not_restart_xray(self) -> None:
        text = read(self.HEAL)
        label = "'аплинк packet-up через CDN доходит до Xray (GET без тела)')"
        index = text.index(label)
        self.assertIn("plan_reason='external:ресурс CDN", text[index:index + 900])
        action = text[text.index("'служба Xray-core FRONT-релея'|"):text.index("plan_action=xray ;;")]
        self.assertNotIn("через CDN", action)

    def test_direct_port_checks_have_an_action(self) -> None:
        text = read(self.HEAL)
        routing = text[text.index("'служба маршрутизации'|"):text.index("plan_action=routing ;;")]
        self.assertIn("'прямой порт '*' force_ru обходит прокси'", routing)
        self.assertIn("'прямой российский порт '*' обходит прокси'", routing)

    def test_persistent_failure_is_reported_once(self) -> None:
        text = read(self.HEAL)
        self.assertIn('local text="$1" key="${2:-$1}" digest', text)
        self.assertIn('digest="$(printf \'%s\' "$key" | sha256sum', text)
        self.assertIn('unresolved_labels+=("$label")', text)
        self.assertIn("declare -a unresolved_labels=()", text)
        self.assertIn('"не устранено: $(printf \'%s\\n\' "${unresolved_labels[@]}" | sort', text)

    def test_health_check_survives_a_closed_secret_store(self) -> None:
        text = read("roles/health/templates/awg-health.sh.j2")
        block = text[text.index("direct_ports_present=false"):text.index("check 'почтовый порт 25 не обходится'")]
        self.assertIn("if [[ -r {{ entry_ru_direct_tcp_ports_file | quote }} ]]; then", block)
        self.assertIn('done <<<"$direct_ports_list"', block)
        self.assertNotIn("done <{{ entry_ru_direct_tcp_ports_file", block)


class PathSelectorTests(unittest.TestCase):
    SELECTOR = "roles/entry_exit_path/files/kalimera-exit-path.py"

    def test_traffic_returns_after_a_drill_without_the_loss_test(self) -> None:
        selector = load("exit_path_bugfixes", ROOT / self.SELECTOR)
        self.assertIs(selector.empty_state()["drill_return"], False)
        source = read(self.SELECTOR)
        self.assertIn('"drill_return", "last_switch"', source)
        self.assertIn('and (state.get("drill_return") or primary_may_return(cfg, state, now))', source)
        tick = source[source.index("def tick(cfg: Config"):source.index("def transport_text(")]
        # Учение идёт на резерв, возврат - на обычный путь: какой из путей кто,
        # задаёт exit-path prefer, по умолчанию резерв - резервный EXIT. Резервов
        # может быть два, поэтому признак - «трафик не на обычном пути».
        self.assertIn('state["drill_return"] = state["active"] != cfg.preferred', tick)
        self.assertIn('if state["active"] == cfg.preferred:\n        state["drill_return"] = False', tick)

    def test_silent_standby_is_a_remark_not_a_failure(self) -> None:
        text = read("roles/cascade_check/templates/kalimera-report.sh.j2")
        self.assertIn("\nlink_fail_status=FAIL\n", text)
        standby = text[text.index('if [[ -n "$entry_standby_iface" ]]; then'):]
        standby = standby[:standby.index("\n            fi\n")]
        self.assertLess(standby.index("link_fail_status=WARN"), standby.index("check_tunnel"))
        self.assertGreater(standby.rindex("link_fail_status=FAIL"), standby.index("report_http LINK"))
        self.assertIn('emit LINK "$link_fail_status" "туннель $pair: TCP через туннель"', text)


class RoleTests(unittest.TestCase):
    def test_rejected_vless_command_changes_nothing(self) -> None:
        # Поведение (отказ ничего не меняет и Xray не перезапускает) проверяет
        # tests/test_vless_batch.py, выполняя команды целиком. Здесь - порядок в
        # тексте: все проверки команды стоят до запоминания прежнего состояния,
        # то есть до первого изменения.
        text = read("roles/front/templates/vless-user.py.j2")
        main = text[text.index("def main() -> int:"):text.index('if __name__ == "__main__":')]
        first_change = main.index("previous_state = USERS_FILE.read_bytes()")
        for check in ("create_names_and_mode(args.names)", "new_records(users, settings, names, mode)",
                      "remaining_users(users, names)", 'fail("Для удаления повторите команду с --yes", 2)',
                      "decode_bundle(pasted or \"\")", "bundle_reserves(document, settings)"):
            self.assertLess(main.index(check), first_change, check)
        body = main[first_change:]
        self.assertEqual(body.count("touched = True\n"), 3)
        rollback = body[body.index("        except BaseException:"):]
        self.assertLess(rollback.index("if not touched:\n                raise"), rollback.index("atomic_write(USERS_FILE, previous_state"))

    def test_user_of_a_disabled_mode_does_not_stop_the_command(self) -> None:
        text = read("roles/front/templates/vless-user.py.j2")
        validate = text[text.index("def validate_state("):text.index("def render_active_config(")]
        self.assertNotIn("не включён на FRONT", validate)
        self.assertIn('if mode not in ("direct", "cdn"):', validate)
        self.assertIn("def require_enabled_mode(record: dict, settings: dict) -> None:", text)
        # Профиль выдают export, auto, ссылка подписки (одного устройства и
        # нескольких), пакет резервов и его приём: каждый путь проверяет режим.
        for function in ("def print_export(", "def print_auto_export(", "def command_subscription(",
                         "def command_subscriptions(", "def bundle_document("):
            body = text[text.index(function):]
            body = body[:body.index("\ndef ", 1)]
            self.assertIn("require_enabled_mode(record, settings)", body, function)
        imported = text[text.index("# bundle-import: резервы и ссылки подписки"):text.index("        except BaseException:")]
        self.assertIn("require_enabled_mode(record, settings)", imported)

    def test_disabling_front_reloads_nginx(self) -> None:
        self.assertEqual(
            task("roles/front/tasks/main.yml", "Отключение: сайт FRONT-релея в Nginx")["notify"],
            "Перезагрузить Nginx FRONT",
        )

    def test_site_served_through_the_cdn_names_the_cdn(self) -> None:
        expression = yaml.safe_load(read("roles/front/defaults/main.yml"))["front_site_domain"]
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701

        def domain(**variables: object) -> str:
            return env.from_string(expression).render(front_client_domain="origin.example.org", **variables).strip()

        self.assertEqual(domain(front_access_modes=["direct", "cdn"], front_cdn_domain="cdn.example.net"), "cdn.example.net")
        self.assertEqual(domain(front_access_modes=["cdn"], front_cdn_domain="cdn.example.net"), "cdn.example.net")
        self.assertEqual(domain(front_access_modes=["direct"], front_cdn_domain=""), "origin.example.org")
        self.assertEqual(domain(front_access_modes=["direct"], front_cdn_domain="cdn.example.net"), "origin.example.org")

    def test_export_update_reseals_after_the_health_role(self) -> None:
        final = tasks("playbooks/update-vless-client-export.yml")
        names = [item.get("name") for item in final]
        health = names.index("Установка проверки VLESS Encryption на FRONT")
        self.assertEqual(names[health + 1:], [
            "Обновление контрольных сумм после установки проверки",
            "Строгая проверка FRONT установленной версией проверки",
        ])

    def test_sing_box_directory_keeps_the_group_of_the_front_backend(self) -> None:
        item = task("roles/sing_box/tasks/main.yml", "Подготовка: прокси sing-box - этап 6")
        self.assertIn("'sing-box' if sing_box_shared_with_front_backend", item["ansible.builtin.file"]["group"])
        self.assertIn("'0710' if sing_box_shared_with_front_backend", item["ansible.builtin.file"]["mode"])
        self.assertIn("runtime_secrets_enabled", item["vars"]["sing_box_shared_with_front_backend"])

    def test_weekly_window_runs_only_where_the_controller_is(self) -> None:
        item = task("roles/operations/tasks/main.yml", "Включение еженедельного окна ENTRY")
        self.assertIn("kalimera_weekly_on_this_server", item["ansible.builtin.systemd_service"]["enabled"])
        self.assertIn("'restarted' if kalimera_weekly_on_this_server", item["ansible.builtin.systemd_service"]["state"])
        self.assertIn("== 'local'", item["vars"]["kalimera_weekly_on_this_server"])

    def test_switched_off_fail2ban_does_not_come_back_after_a_reboot(self) -> None:
        found = 0
        for playbook in ("entry.yml", "exit.yml", "front.yml", "site.yml"):
            for item in tasks(f"playbooks/{playbook}"):
                if item.get("name") == "Остановка ранее запущенного Fail2Ban на время перехода SSH":
                    found += 1
                    service = item["ansible.builtin.systemd_service"]
                    self.assertEqual((service["enabled"], service["state"]), (False, "stopped"))
        self.assertEqual(found, 6)
        # Включённый Fail2Ban роль возвращает в автозапуск сама.
        role = read("roles/fail2ban/tasks/main.yml")
        self.assertIn("enabled: true\n    state: started", role)

    def test_ble_sh_sources_follow_the_pinned_revision(self) -> None:
        text = read("roles/terminal/tasks/main.yml")
        self.assertLess(text.index("- name: Чтение установленной ревизии ble.sh"), text.index("- name: Получение закреплённой версии ble.sh"))
        update = task("roles/terminal/tasks/main.yml", "Получение закреплённой версии ble.sh")["ansible.builtin.git"]["update"]
        self.assertIn("!= terminal_blesh_revision", update)
        self.assertEqual(text.count("- name: Чтение установленной ревизии ble.sh"), 1)

    def test_reboot_notice_goes_through_the_monitor_once(self) -> None:
        text = read("roles/terminal/templates/kalimera-status.py.j2")
        notice = text[text.index("def send_telegram_reboot_notification() -> None:"):]
        # Токен бота не читается и не попадает в командную строку.
        self.assertNotIn("api.telegram.org", text)
        self.assertNotIn("TELEGRAM_BOT_TOKEN", text)
        self.assertIn('[TELEGRAM_NOTIFIER, "--notify", f"AWG {node_role}: требуется перезагрузка сервера"]', notice)
        self.assertIn("start_new_session=True", notice)
        self.assertIn("if REBOOT_NOTICE_MARK.read_text(encoding=\"utf-8\").strip() == stamp:", notice)
        panel = text[text.index("automation_stopped = any("):text.index("def self_heal_row()")]
        self.assertIn('if CONFIG.get("auto_reboot") and not automation_stopped:', panel)
        self.assertIn("/var/lib/kalimera/cascade-reboot/auto-off", panel)

    def test_new_kernel_module_asks_for_a_reboot(self) -> None:
        text = read("roles/amneziawg/tasks/main.yml")
        check = text.index("- name: Сверка загруженного модуля AmneziaWG с установленным")
        self.assertGreater(check, text.index("- name: Проверка доступности модуля ядра AmneziaWG"))
        block = text[check:text.index("# Хранилище заполняется только после успешной установки")]
        self.assertIn("/sys/module/amneziawg/srcversion", block)
        self.assertIn("/var/run/reboot-required", block)
        self.assertIn("amneziawg-dkms >>/var/run/reboot-required.pkgs", block)
        self.assertEqual(block.count("when: \"'pending' in (amneziawg_module_pending.stdout | default(''))\""), 2)

    def test_dns_role_installs_dig_and_keeps_the_first_backup(self) -> None:
        packages = task("roles/entry_dns/tasks/main.yml", "Установка: DNS ENTRY сервера - этап 3")["ansible.builtin.apt"]["name"]
        self.assertIn("bind9-dnsutils", packages)
        backup = task("roles/entry_dns/tasks/manage_file.yml", "Резервное копирование: DNS ENTRY сервера - этап 5")
        self.assertIs(backup["ansible.builtin.copy"]["force"], False)
        sync = task("roles/entry_dns/tasks/via_exit_switch.yml", "Пересборка зон российских имён после смены пересылки")
        self.assertEqual(sync["ansible.builtin.command"]["argv"], ["/usr/local/sbin/awg-ru-dns-sync"])

    def test_old_interface_started_by_hand_is_restarted_with_the_others(self) -> None:
        handlers = yaml.safe_load(read("roles/entry/handlers/main.yml"))
        extra = next(item for item in handlers if "try-restart" in str(item.get("ansible.builtin.command", {})))
        self.assertEqual(extra["listen"], "Перезапустить интерфейсы AWG ENTRY сервера")
        self.assertIn("not (entry_legacy_client_enabled | bool)", extra["when"])

    def test_share_exchange_block_is_removed_from_the_admin_account(self) -> None:
        item = task("roles/runtime_secrets/tasks/main.yml", "Удаление доступа обмена долями у учётной записи администратора")
        self.assertEqual(item["ansible.builtin.blockinfile"]["state"], "absent")
        self.assertIn("runtime_secrets_ssh_user == 'root'", item["when"])

    def test_swap_is_reported_as_a_remark(self) -> None:
        # Состояние и текст даёт kalimera-swap (tests/test_swap_policy.py).
        text = read("roles/operations/templates/server-audit.sh.j2")
        self.assertIn('report="$(/usr/local/sbin/kalimera-swap status 2>/dev/null || true)"', text)
        self.assertIn('[[ "$swap_state" == none || "$swap_state" == kept-policy ]]', text)
        # Замечание, не ошибка: на код возврата и Telegram не влияет.
        self.assertIn('read_swap_state\nrecord_warn_result "$swap_message" "$swap_message" swap_disk_ok', text)
        self.assertIn("*'подкачк'*)\n            hint=\"$swap_hint\" ;;", text)

    def test_share_export_reports_a_wrong_vault_password_plainly(self) -> None:
        source = read("scripts/export-runtime-recovery-share.py")
        self.assertIn("from ansible.errors import AnsibleError", source)
        self.assertIn("ValueError, AnsibleError, yaml.YAMLError) as error:", source)


if __name__ == "__main__":
    unittest.main()
