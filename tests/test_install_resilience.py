import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class InstallResilienceTests(unittest.TestCase):
    # Схемы, которые обязаны быть и на главной странице, и в docs/architecture:
    # устройство платформы, её модули, пути входа устройства, аварийный канал
    # через бакет S3 и смена маршрута и транспорта при отказах.
    DIAGRAMS = (
        "architecture", "traffic-flow", "modules", "control-plane", "recovery", "warp", "soax",
        "route-failover", "fail-slow", "fail-transport", "fail-address", "fail-none", "fail-client",
        "fail-warp", "fail-zero-trust", "fail-proxy",
        "entry-paths", "fail-cdn", "bucket", "bucket-modes",
    )
    # Изображения интерфейса, которые обязаны быть на главной странице: каждое
    # стоит рядом с тем, что оно показывает.
    SCREENS = (
        "screen-paths", "screen-cascade-map",
        "screen-install-key", "screen-deploy", "screen-features", "screen-devices", "screen-bucket",
        "screen-updates",
    )
    DOCUMENTS = ("README.md", "README.en.md", *sorted(
        path.relative_to(ROOT).as_posix() for path in (ROOT / "docs").glob("*.md")
    ))

    def test_readme_starts_with_installation_and_shows_the_current_diagrams(self) -> None:
        # Вверху - баннер, установка - первый раздел, архитектура - сразу за ней.
        # В установке сказано, как установщик входит на сервер, куда пускают
        # только по ключу или закрыт вход root: своим файлом ключа либо
        # управляющим ключом каскада, права root - через sudo. Так работает
        # выпуск 4.1.0 и новее. Команды, которые включают на сервере вход root
        # по паролю, остаются в разделе для выпуска 4.0.0 и раньше: его
        # установщик принимает только пароль. Схемы - на языке страницы.
        for document_name, language, first, second, key_login in (
            ("README.md", "ru", "Быстрый старт", "Архитектура",
             ("файл закрытого ключа", "управляющий ключ каскада")),
            ("README.en.md", "en", "Quick start", "Architecture",
             ("private key file", "management key of the cascade")),
        ):
            document = (ROOT / document_name).read_text(encoding="utf-8")
            self.assertNotIn("```mermaid", document)
            self.assertNotIn("kinzoku", document)
            self.assertEqual(re.findall(r"^## (.+)$", document, re.M)[:2], [first, second], document_name)
            self.assertLess(document.index(f'<img src="assets/hero-{language}.svg"'), document.index("## " + first))
            start = document[document.index("## " + first):]
            start = start[:start.index("\n## ", 5)]
            for phrase in (*key_login, "`sudo`", "~/.ssh/authorized_keys",
                           "sudo passwd root", "PermitRootLogin yes", "/etc/ssh/sshd_config.d/01-bootstrap.conf",
                           "sudo rm /etc/ssh/sshd_config.d/01-bootstrap.conf", "./deploy --resume"):
                self.assertIn(phrase, start, document_name)
            for name in (*self.DIAGRAMS, "secrets"):
                self.assertIn(f'<img src="assets/{name}-{language}.svg"', document, name)
            for name in self.SCREENS:
                self.assertIn(f'<img src="assets/{name}.svg"', document, name)
        for document_name, language in (("docs/architecture.md", "ru"), ("docs/architecture.en.md", "en")):
            document = (ROOT / document_name).read_text(encoding="utf-8")
            for name in self.DIAGRAMS:
                self.assertIn(f'<img src="../assets/{name}-{language}.svg"', document, name)

    def test_every_image_is_a_self_contained_svg_with_a_phone_variant(self) -> None:
        # Каждая картинка документации на месте, это самостоятельный SVG без
        # внешних ресурсов, и у каждой широкой есть узкая для телефона: иначе
        # текст на ней на экране телефона не прочитать.
        forbidden = {"polygon", "script", "foreignObject", "image", "filter"}
        used: set[str] = set()
        for document_name in self.DOCUMENTS:
            document = (ROOT / document_name).read_text(encoding="utf-8")
            base = (ROOT / document_name).parent
            wide = re.findall(r'<img src="((?:\.\./)?assets/[^"]+)"', document)
            narrow = re.findall(r'srcset="((?:\.\./)?assets/[^"]+)"', document)
            if wide:
                self.assertNotIn("```mermaid", document, document_name)
            for reference in wide:
                self.assertIn(reference.replace(".svg", "-mobile.svg"), narrow, f"{document_name}: {reference}")
            for reference in wide + narrow:
                image = (base / reference).resolve()
                self.assertTrue(image.is_file(), f"{document_name}: {reference}")
                used.add(image.name)
                svg_root = ET.parse(image).getroot()
                self.assertIn("viewBox", svg_root.attrib, reference)
                tags = {element.tag.rsplit("}", 1)[-1] for element in svg_root.iter()}
                self.assertFalse(tags & forbidden, reference)
                text = image.read_text(encoding="utf-8")
                self.assertNotRegex(text, r"(?:href|src)\s*=|@import|url\(\s*[\"']?[a-z]+:", reference)
        # Изображение, на которое никто не ссылается, устаревает незаметно. Знак
        # проекта - исключение: он лежит отдельным файлом для карточек и ярлыков.
        used.add("logo.svg")
        unused = sorted(path.name for path in (ROOT / "assets").glob("*.svg") if path.name not in used)
        self.assertEqual(unused, [])

    def test_diagrams_and_screens_match_their_sources(self) -> None:
        # Схемы собирает scripts/docs/make_diagrams.py, изображения интерфейса -
        # scripts/docs/make_screen_images.py из снимков вывода программ. Файл в
        # assets, который разошёлся со своим источником, правили руками.
        import importlib.util
        import sys
        import tempfile

        folder = ROOT / "scripts" / "docs"
        sys.path.insert(0, str(folder))
        try:
            for script in ("make_diagrams", "make_screen_images"):
                spec = importlib.util.spec_from_file_location(f"docs_{script}", folder / f"{script}.py")
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                with tempfile.TemporaryDirectory() as directory:
                    built = module.build(Path(directory))
                    self.assertTrue(built, script)
                    for path in built:
                        self.assertEqual(
                            path.read_text(encoding="utf-8"),
                            (ROOT / "assets" / path.name).read_text(encoding="utf-8"),
                            f"{path.name}: пересоберите командой python scripts/docs/{script}.py",
                        )
        finally:
            sys.path.remove(str(folder))

    def test_release_version_is_used_by_installer_and_deploy(self) -> None:
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        installer = (ROOT / "install.sh").read_text(encoding="utf-8")
        deploy = (ROOT / "deploy").read_text(encoding="utf-8")

        self.assertEqual(version, "4.2.0")
        self.assertIn('REPOSITORY_REF="${KALIMERA_VERSION:-v4.2.0}"', installer)
        self.assertIn('installed_version', installer)
        self.assertIn('if [[ $# -eq 1 && $1 == --version ]]', deploy)
        for document_name in ("README.md", "README.en.md", "docs/install.md", "docs/install.en.md"):
            document = (ROOT / document_name).read_text(encoding="utf-8")
            self.assertIn(f"/v{version}/install.sh", document, document_name)
        self.assertIn(f"## [{version}]", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))

    def test_dns_guard_precedes_apt_timer_changes(self) -> None:
        site = (ROOT / "playbooks/site.yml").read_text(encoding="utf-8")

        dns_guard = site.index("Проверка системного DNS до изменения состояния серверов")
        apt_retries = site.index("Настройка ограниченных повторных попыток APT")
        timers = site.index("Временная остановка таймеров автоматического обновления")

        self.assertLess(dns_guard, apt_retries)
        self.assertLess(apt_retries, timers)
        self.assertIn("/usr/bin/getent ahostsv4", site)
        self.assertIn('Acquire::Retries "5";', site)
        self.assertNotIn("resolvectl dns", site)

    def test_shamir_play_waits_for_ssh_after_possible_sshd_reload(self) -> None:
        site = (ROOT / "playbooks/site.yml").read_text(encoding="utf-8")

        wait_task = site.index("Ожидание восстановления SSH после возможной перезагрузки sshd")
        host_key_read = site.index("Чтение публичного Ed25519 host key без закрытого материала")

        self.assertLess(wait_task, host_key_read)
        wait_block = site[wait_task:host_key_read]
        self.assertIn("ansible.builtin.wait_for_connection", wait_block)

    def test_ipset_is_an_initial_dependency(self) -> None:
        common_defaults = (ROOT / "roles/common/defaults/main.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("  - ipset\n", common_defaults)

    def test_entry_system_resolver_uses_local_unbound(self) -> None:
        tasks = (ROOT / "roles/entry_dns/tasks/main.yml").read_text(encoding="utf-8")
        template = (
            ROOT / "roles/entry_dns/templates/60-kalimerawg-resolved.conf.j2"
        ).read_text(encoding="utf-8")
        health = (ROOT / "roles/health/templates/awg-health.sh.j2").read_text(
            encoding="utf-8"
        )

        self.assertIn("systemd-resolved", tasks)
        self.assertIn("resolvectl, flush-caches", tasks)
        self.assertIn("/usr/bin/getent, ahostsv4, example.com", tasks)
        self.assertIn("DNS=127.0.0.1:{{ entry_dns_default_port }}", template)
        self.assertIn("FallbackDNS=", template)
        self.assertIn("системное разрешение имён", health)

    def test_bootstrap_apt_commands_retry_transient_failures(self) -> None:
        for relative_path in ("install.sh", "deploy"):
            content = (ROOT / relative_path).read_text(encoding="utf-8")
            self.assertIn("Acquire::Retries=5", content, relative_path)

    def test_awg3_start_failure_reports_only_sanitized_diagnostics(self) -> None:
        tasks = (ROOT / "roles/awg3_transit/tasks/main.yml").read_text(
            encoding="utf-8"
        )

        self.assertIn('rescue:', tasks)
        self.assertIn('until: awg3_transit_start_result is succeeded', tasks)
        self.assertIn('retries: 3', tasks)
        self.assertIn('journalctl -u "{{ awg3_transit_service_name }}"', tasks)
        self.assertIn('-p ExecMainStatus', tasks)
        self.assertIn('ss -H -lunp', tasks)
        self.assertIn('[КЛЮЧ СКРЫТ]', tasks)
        self.assertIn('Конфигурация и ключевой материал не выводились.', tasks)
        self.assertNotIn('cat "{{ awg3_transit_config_path }}"', tasks)
        self.assertNotIn('slurp:', tasks)

    def test_awg3_restart_cleans_stale_userspace_state_and_retries(self) -> None:
        setup = (ROOT / "roles/awg3_transit/templates/transit-setup.sh.j2").read_text(
            encoding="utf-8"
        )
        unit = (ROOT / "roles/awg3_transit/templates/awg3-transit.service.j2").read_text(
            encoding="utf-8"
        )
        restart = (ROOT / "roles/awg3_transit/templates/transit-restart.sh.j2").read_text(
            encoding="utf-8"
        )
        handler = (ROOT / "roles/awg3_transit/handlers/main.yml").read_text(
            encoding="utf-8"
        )

        self.assertIn('cleanup_interface()', setup)
        self.assertIn('ip link delete dev "$iface"', setup)
        self.assertIn('rm -f -- "$socket"', setup)
        self.assertIn('ExecStartPre={{ awg3_transit_setup_path }} prepare', unit)
        self.assertIn('KillMode=mixed', unit)
        self.assertIn('for attempt in 1 2 3', restart)
        self.assertIn('systemctl daemon-reload', restart)
        self.assertIn('[КЛЮЧ СКРЫТ]', restart)
        self.assertIn('awg3_transit_restart_path', handler)

    def test_one_time_passwords_are_shown_only_after_successful_summary(self) -> None:
        installer = (ROOT / "scripts/lib/interactive_deploy.py").read_text(
            encoding="utf-8"
        )
        generation = installer.index('account_passwords = {')
        success = installer.rindex(
            'ui_success("Все активные серверы настроены, проверены и готовы к работе.")'
        )
        summary = installer.rindex('show_deployment_summary(production)')
        display = installer.rindex('show_generated_account_passwords(account_passwords)')

        self.assertLess(generation, success)
        self.assertLess(success, summary)
        self.assertLess(summary, display)
        self.assertIn('"security_account_passwords_delivered": False', installer)
        self.assertIn('mark_account_passwords_delivered(production)', installer)

    def test_fresh_local_entry_never_probes_root_over_loopback_ssh(self) -> None:
        installer = (ROOT / "scripts/lib/interactive_deploy.py").read_text(
            encoding="utf-8"
        )
        # Чистая установка обходит хосты inventory: локальный ENTRY пропускается
        # раньше, чем дело доходит до check_ssh. Поведение целиком проверяет
        # tests/test_one_run_install.py.
        self.assertIn(
            '            continue\n        check_ssh(\n            str(variables["ansible_host"]),',
            installer,
        )
        self.assertIn('variables.get("ansible_connection") == "local"', installer)

    def test_front_packages_one_through_four_remain_integrated(self) -> None:
        site = (ROOT / "playbooks/site.yml").read_text(encoding="utf-8")
        sing_box = (ROOT / "roles/sing_box/templates/config.json.j2").read_text(
            encoding="utf-8"
        )
        backend = (
            ROOT / "roles/front_backend/templates/front-backend.json.j2"
        ).read_text(encoding="utf-8")
        front_tasks = (ROOT / "roles/front/tasks/main.yml").read_text(
            encoding="utf-8"
        )
        front_nginx = (
            ROOT / "roles/front/templates/nginx-front.conf.j2"
        ).read_text(encoding="utf-8")
        runtime_config = (
            ROOT / "roles/runtime_secrets/templates/config.json.j2"
        ).read_text(encoding="utf-8")
        installer = (ROOT / "scripts/lib/interactive_deploy.py").read_text(
            encoding="utf-8"
        )

        self.assertIn("- role: front_backend", site)
        front_play = site[site.index("- name: Настройка FRONT сервера") :]
        for role in ("common", "terminal", "security", "front", "operations", "fail2ban", "health"):
            self.assertIn(f"- role: {role}", front_play)

        self.assertIn("not (front_backend_enabled | default(false) | bool)", sing_box)
        self.assertIn('"tag": "front-reality-in"', backend)
        self.assertIn('"name": "front-service"', backend)
        self.assertIn('"routing_mark": "{{ entry_exit_mark }}"', backend)
        self.assertIn('"routing_mark": "{{ entry_ru_mark }}"', backend)
        # "default_interface" привязывает исходящий сокет backend к
        # WAN-интерфейсу и фиксирует исходный адрес ещё до маршрутизации,
        # после чего routing_mark выше не работает: метка выбрала бы таблицу
        # через межсерверный интерфейс, но адрес уже взят публичный, ENTRY.
        # Проявлялось это тем, что весь трафик VLESS/FRONT выходил в интернет
        # с ENTRY вместо EXIT - при исправном туннеле и пустых логах, поэтому
        # искалось долго. Подтверждено на двух каскадах и снято удалением
        # строки; вернуть её - значит вернуть отказ смены страны выхода.
        # Проверяется форма с двоеточием, то есть реальный ключ JSON: само имя
        # опции упоминается в пояснении внутри шаблона и не должно считаться
        # за её присутствие.
        self.assertNotIn('"default_interface":', backend)
        self.assertIn('"disabled": true', backend)
        # Российские назначения VLESS разрешает dnsmasq ENTRY (та же политика,
        # что у клиентов AmneziaWG: .ru/.рф и ru-domain - российский DoH),
        # остальные - зарубежный Unbound. Порт RU-DoH напрямую не годится:
        # без службы RU-прокси его нет.
        ru_outbound = backend[backend.index('"tag": "direct-ru"'):]
        ru_outbound = ru_outbound[: ru_outbound.index("}\n")]
        self.assertIn('"server": "entry-split-dns"', ru_outbound)
        exit_outbound = backend[backend.index('"tag": "direct-exit"'):]
        exit_outbound = exit_outbound[: exit_outbound.index("}\n")]
        self.assertIn('"server": "bootstrap-unbound"', exit_outbound)
        self.assertIn('"server": "{{ entry_client_listen_address }}"', backend)
        self.assertNotIn("{{ entry_dns_ru_port", backend)
        self.assertIn("{'source': '/etc/letsencrypt', 'target': 'letsencrypt'}", runtime_config)
        runtime_tasks = (
            ROOT / "roles/runtime_secrets/tasks/main.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("{unit: nginx.service, template: runtime-dependency.conf.j2}", runtime_tasks)
        self.assertIn("{unit: certbot.service, template: runtime-dependency.conf.j2}", runtime_tasks)

        self.assertIn("front_subscription_enabled", front_tasks)
        # Прежней открытой подписки нет: без подписки внутри туннеля открытый
        # сервер nginx о подписке не знает, а каталог её файлов назван только в
        # сервере на 127.0.0.1.
        self.assertNotIn(
            "subscription",
            front_nginx.partition("{% if front_tunnel_subscription_active")[0].lower(),
        )
        self.assertEqual(front_nginx.count("{{ front_tunnel_subscription_dir }}"), 1)
        self.assertLess(
            front_nginx.index("# Подписка (front_tunnel_subscription_* в defaults роли). Этот сервер"),
            front_nginx.index("{{ front_tunnel_subscription_dir }}"),
        )
        self.assertIn('"front_subscription_enabled": False', installer)
        self.assertIn('"front_cdn_state": front_cdn_state', installer)
        self.assertIn('"front_backend_enabled": front_enabled', installer)


if __name__ == "__main__":
    unittest.main()
