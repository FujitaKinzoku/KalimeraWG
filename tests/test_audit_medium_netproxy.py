"""Регрессионные тесты второго прохода аудита 2026-12-22: российские сети и RU-прокси.

Продолжение tests/test_audit_20261222.py; остальные области второго прохода -
в файлах tests/test_audit_medium_*.py. Каждый тест воспроизводит найденную
ошибку: на коде до исправления он не проходит. Номера в названиях классов -
номера находок из AUDIT_REPORT.md.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

import test_command_messages as commands_base
import test_proxy_refusals as refusals_base
import test_selective_proxy as proxy_base
import test_soax_auto as soax_base

ROOT = Path(__file__).parents[1]
ROUTING_DEFAULTS = yaml.safe_load(
    (ROOT / "roles/entry_routing/defaults/main.yml").read_text(encoding="utf-8")
)
refusals = refusals_base.refusals
soax = soax_base.soax
# Срок свежести проверок сторожа: три его периода и самая долгая проверка
# (первый адрес до entry_ru_proxy_max_probe_time, запасные до 8 секунд), не меньше 60.
WATCH_FRESH = {
    ("10s", 15): 60, ("20s", 15): 83, ("45s", 15): 158, ("60s", 15): 203, ("300s", 15): 923, ("10s", 40): 78,
}


def soax_settings(**facts: object) -> dict:
    """Настройки soax-auto, как их запишет роль entry_soax_auto."""
    values = soax_base.role_defaults(
        entry_soax_auto_enabled=True, entry_soax_auto_package_id=soax_base.PACKAGE,
        entry_soax_auto_session_name=soax_base.NAME, **facts,
    )
    template = (soax_base.ROLE / "templates" / "config.json.j2").read_text(encoding="utf-8")
    return json.loads(soax_base.jinja_environment().from_string(template).render(**values))


def refusals_settings(**facts: object) -> dict:
    """Настройки обхода отказов SOAX, как их запишет роль sing_box."""
    defaults = yaml.safe_load(refusals_base.DEFAULTS.read_text(encoding="utf-8"))
    defaults["entry_proxy_refusals_rule_set_path"] = "/run/kalimera-proxy-refusals/rule-set.json"
    variables = {
        **defaults, "sing_box_service_name": "sing-box.service", "sing_box_clash_api_listen": "127.0.0.1",
        "sing_box_clash_api_port": 9097, "sing_box_clash_api_secret_path": "/etc/sing-box/clash-api.secret",
        "sing_box_config_path": "/etc/sing-box/config.json",
        "entry_ru_proxy_manual_disabled_flag": "/var/lib/awg-routing/ru-proxy.manual-off", **facts,
    }
    template = (refusals_base.ROLE / "templates" / "kalimera-proxy-refusals.json.j2").read_text(encoding="utf-8")
    return json.loads(refusals_base.environment().from_string(template).render(**variables))


class Net05RussianNetworkListIsComparedWithThePreviousOne(proxy_base.ShellCase):
    """NET-05. Объём списка российских сетей не проверялся.

    Набор ru решает, какой трафик выходит с адреса ENTRY. После первого прохода
    список с сетью шире /8 не принимается, но сотня сетей /8 или вдвое выросший
    список проходили: проверялись только число строк и ширина каждой сети.
    Теперь список не принимается, если он покрывает больше адресов, чем может
    быть российских, или слишком сильно отличается от действующего. Вместо
    непринятого списка действует последний принятый (кэш).
    """

    tools = ("ipset", "install")

    def setUp(self) -> None:
        super().setUp()
        self.cache = self.dir / "ru.zone"
        self.source = self.dir / "list.txt"
        curl = self.fakebin / "curl"
        quote = proxy_base.shlex.quote
        curl.write_text(
            "#!/usr/bin/env bash\n"
            f"printf 'curl %s\\n' \"$*\" >>{quote(str(self.calls))}\n"
            f"[[ ! -e {quote(str(self.dir / 'curl-fails'))} ]] || exit 22\n"
            'out=""; while (( $# )); do [[ "$1" != --output ]] || out="$2"; shift; done\n'
            f"cp {quote(str(self.source))} \"$out\"\n",
            encoding="utf-8",
        )
        curl.chmod(0o755)
        self.program = self.updater()

    def updater(self, **variables) -> Path:
        settings = {
            "entry_ru_zone_primary_url": "https://lists.example.org/ru.zone",
            "entry_ru_zone_fallback_url": "https://mirror.example.org/ru.zone",
            "entry_ru_zone_cache_path": str(self.cache),
            "entry_ru_zone_min_networks": 5,
            "entry_ru_zone_max_addresses": ROUTING_DEFAULTS.get("entry_ru_zone_max_addresses"),
            "entry_ru_zone_max_change_percent": ROUTING_DEFAULTS.get("entry_ru_zone_max_change_percent"),
        }
        settings.update(variables)
        text = proxy_base.render(
            ROOT / "roles/entry_routing/templates/awg-ru-zone-update.sh.j2", **settings
        )
        return self.install("awg-ru-zone-update", text)

    @staticmethod
    def usual(count: int = 8) -> list[str]:
        return [f"5.{index}.0.0/16" for index in range(count)]

    def offer(self, *networks: str) -> None:
        self.source.write_text("\n".join(networks) + "\n", encoding="utf-8")

    def remember(self, *networks: str) -> None:
        self.cache.write_text("\n".join(networks) + "\n", encoding="utf-8")

    @staticmethod
    def real_size() -> list[str]:
        """Список объёмом с настоящий: 686 сетей /16, почти 45 миллионов адресов."""
        return [f"{80 + index // 256}.{index % 256}.0.0/16" for index in range(686)]

    def loaded(self) -> list[str]:
        """Сети, загруженные в набор."""
        restored = self.dir / "ipset-restore.txt"
        if not restored.exists():
            return []
        return [
            line.removeprefix("add ru_tmp ")
            for line in restored.read_text(encoding="utf-8").splitlines()
            if line.startswith("add ru_tmp ")
        ]

    def forget_calls(self) -> None:
        self.calls.write_text("", encoding="utf-8")
        (self.dir / "ipset-restore.txt").unlink(missing_ok=True)

    def rule_set(self) -> Path:
        """Заготовка rule-set REALITY, как её оставляет роль sing_box.

        jq - настоящий или подставной; install здесь записывает файл на самом деле.
        """
        if shutil.which("jq") is None:
            jq = self.fakebin / "jq"
            jq.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "networks = [line for line in sys.stdin.read().split('\\n') if line]\n"
                "print(json.dumps({'version': 1, 'rules': [{'ip_cidr': networks}] if networks else []}))\n",
                encoding="utf-8",
            )
            jq.chmod(0o755)
        install = self.fakebin / "install"
        install.write_text(
            "#!/usr/bin/env bash\n"
            f"printf 'install %s\\n' \"$*\" >>{shlex.quote(str(self.calls))}\n"
            'cp -- "${@: -2:1}" "${@: -1}"\n',
            encoding="utf-8",
        )
        install.chmod(0o755)
        path = self.dir / "ru-zone.json"
        path.write_text('{"version": 1, "rules":[]}\n', encoding="utf-8")
        return path

    def assert_refused(
        self, result: subprocess.CompletedProcess[str], kept: list[str] | None = None
    ) -> None:
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Набор оставлен прежним", result.stderr)
        # Кэш не тронут. В набор попадает только последний принятый список (кэш),
        # а когда его нет - ничего.
        self.assertEqual(self.call_lines("install"), [])
        self.assertEqual(self.loaded(), kept or [])
        self.assertEqual(len(self.call_lines("ipset swap")), 1 if kept else 0)

    def assert_loaded(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.call_lines("ipset swap ru_tmp ru")), 1)
        self.assertEqual(len(self.call_lines("install")), 1)

    def test_defaults_leave_room_for_the_real_list(self) -> None:
        # Российских адресов IPv4 около 45 миллионов.
        self.assertEqual(ROUTING_DEFAULTS.get("entry_ru_zone_max_addresses"), 60_000_000)
        self.assertEqual(ROUTING_DEFAULTS.get("entry_ru_zone_max_change_percent"), 20)
        self.offer(*self.real_size())
        self.assert_loaded(self.execute(self.program))

    def test_list_larger_than_the_russian_address_space_is_refused(self) -> None:
        # Пять сетей /8 - почти 84 миллиона адресов. Кэша нет: первая загрузка.
        self.offer(*self.usual(), *(f"{first}.0.0.0/8" for first in (11, 12, 13, 14, 15)))
        result = self.execute(self.program)
        self.assert_refused(result)
        self.assertIn("адресов в списке - 84410368", result.stderr)
        self.assertIn("предел - 60000000", result.stderr)
        self.assertIn("entry_ru_zone_max_addresses", result.stderr)

    def test_one_foreign_wide_network_is_refused_on_the_first_load(self) -> None:
        # Предел в 80 миллионов пропускал настоящий список с двумя чужими сетями /8:
        # при первой загрузке сравнить его не с чем. Теперь не проходит и одна.
        self.offer(*self.real_size(), "8.0.0.0/8")
        result = self.execute(self.program)
        self.assert_refused(result)
        self.assertIn("адресов в списке - 61734912", result.stderr)

    def test_drift_by_allowed_steps_stops_at_the_limit(self) -> None:
        # Принятый список сразу становится образцом, и по 19 % за раз набор можно
        # увести далеко. Останавливает это только предел объёма: при 80 миллионах
        # проходили три таких шага подряд, теперь - один.
        current = self.real_size()
        self.remember(*current)
        current += [f"20.{index}.0.0/16" for index in range(130)]
        self.offer(*current)
        self.assert_loaded(self.execute(self.program))
        self.forget_calls()
        self.remember(*current)
        self.offer(*current, *(f"21.{index}.0.0/16" for index in range(155)))
        result = self.execute(self.program)
        self.assert_refused(result, kept=current)
        self.assertIn("адресов в списке - 63635456", result.stderr)

    def test_nested_and_repeated_networks_are_counted_once(self) -> None:
        # Восемь сетей /16 - 524288 адресов; простая сумма строк дала бы 590080.
        program = self.updater(entry_ru_zone_max_addresses=540_000)
        self.offer(*self.usual(), "5.0.0.0/17", "5.0.128.0/17", "5.1.2.0/24")
        self.assert_loaded(self.execute(program))
        self.forget_calls()
        self.offer(*self.usual(), "5.200.0.0/18")
        result = self.execute(program)
        self.assert_refused(result)
        self.assertIn("адресов в списке - 540672", result.stderr)

    def test_grown_list_keeps_the_previous_set(self) -> None:
        self.remember(*self.usual())
        self.offer(*self.usual(), "6.0.0.0/16", "6.1.0.0/16")
        result = self.execute(self.program)
        self.assert_refused(result, kept=self.usual())
        self.assertIn("изменился больше чем на 20 %", result.stderr)
        self.assertIn("стали российскими - 131072", result.stderr)
        self.assertIn("перестали - 0", result.stderr)
        self.assertIn("было - 524288", result.stderr)

    def test_accept_command_is_given_with_sudo(self) -> None:
        # Команда root-овая, а sudo администратора очищает окружение: переменная
        # перед sudo до программы не доходила, и та же команда отказывала снова.
        self.remember(*self.usual())
        self.offer(*self.usual(), "6.0.0.0/16", "6.1.0.0/16")
        result = self.execute(self.program)
        self.assertIn(f"примите его: sudo AWG_RU_ZONE_ACCEPT=1 {self.program}\n", result.stderr)
        defaults = (ROOT / "roles/entry_routing/defaults/main.yml").read_text(encoding="utf-8")
        self.assertIn("# sudo AWG_RU_ZONE_ACCEPT=1 awg-ru-zone-update\n", defaults)

    def test_refused_list_gives_way_to_the_cached_one(self) -> None:
        # Отказ обрывал команду до rule-set REALITY: пустой после включения REALITY,
        # он оставался пустым, хотя принятый список лежал в кэше. Недоступные
        # источники при этом кэш загружали. Теперь отказ ведёт себя так же, а о
        # нём самом говорит код возврата.
        rules = self.rule_set()
        program = self.updater(reality_fallback_enabled=True, reality_fallback_ru_zone_rule_set_path=str(rules))
        self.remember(*self.usual())
        refusals = {
            "изменился больше чем на 20 %": [*self.usual(), "6.0.0.0/16", "6.1.0.0/16", "6.2.0.0/16"],
            "адресов в списке - 84410368": [*self.usual(), *(f"{first}.0.0.0/8" for first in (11, 12, 13, 14, 15))],
            "сеть шире /8": [*self.usual(), "0.0.0.0/1"],
            "записей - 3": self.usual(3),
        }
        for reason, offered in refusals.items():
            with self.subTest(reason=reason):
                self.forget_calls()
                rules.write_text('{"version": 1, "rules":[]}\n', encoding="utf-8")
                self.offer(*offered)
                result = self.execute(program)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(reason, result.stderr)
                self.assertEqual(self.loaded(), self.usual())
                self.assertEqual(len(self.call_lines("ipset swap ru_tmp ru")), 1)
                document = json.loads(rules.read_text(encoding="utf-8"))
                self.assertEqual(document, {"version": 1, "rules": [{"ip_cidr": self.usual()}]})
                # Сам кэш не переписывается.
                self.assertEqual(
                    [line for line in self.call_lines("install") if line.endswith(f" {self.cache}")], []
                )

    def test_refused_list_and_unusable_cache_change_nothing(self) -> None:
        # Кэш, который сам не прошёл бы проверки, вместо непринятого списка не берётся.
        rules = self.rule_set()
        program = self.updater(reality_fallback_enabled=True, reality_fallback_ru_zone_rule_set_path=str(rules))
        too_large = [*self.usual(), *(f"{first}.0.0.0/8" for first in (11, 12, 13, 14, 15))]
        for cached in (["мусор"], self.usual(3), [*self.usual(), "0.0.0.0/1"], too_large):
            with self.subTest(cache=cached[-1]):
                self.forget_calls()
                self.remember(*cached)
                self.offer(*too_large)
                result = self.execute(program)
                self.assert_refused(result)
                self.assertEqual(result.stderr.count("Проверка списка российских сетей не пройдена"), 1)
                self.assertEqual(json.loads(rules.read_text(encoding="utf-8")), {"version": 1, "rules": []})
        # То же, когда источники недоступны и проверку не прошёл сам кэш.
        self.forget_calls()
        self.flag("curl-fails")
        result = self.execute(program)
        self.assert_refused(result)
        self.assertEqual(result.stderr.count("Проверка списка российских сетей не пройдена"), 1)

    def test_replaced_networks_are_noticed_at_the_same_total(self) -> None:
        # Адресов столько же, но четверть списка - другие сети.
        self.remember(*self.usual())
        self.offer(*self.usual(6), "6.0.0.0/16", "6.1.0.0/16")
        result = self.execute(self.program)
        self.assert_refused(result, kept=self.usual())
        self.assertIn("стали российскими - 131072", result.stderr)
        self.assertIn("перестали - 131072", result.stderr)

    def test_shrunk_list_keeps_the_previous_set(self) -> None:
        self.remember(*self.usual())
        self.offer(*self.usual(6))
        result = self.execute(self.program)
        self.assert_refused(result, kept=self.usual())
        self.assertIn("стали российскими - 0", result.stderr)
        self.assertIn("перестали - 131072", result.stderr)

    def test_usual_daily_change_is_accepted(self) -> None:
        # Сети дробятся и объединяются, несколько процентов адресов меняются.
        self.remember(*self.usual())
        self.offer(*self.usual(7), "5.7.0.0/17", "5.7.128.0/17", "6.0.0.0/18", "# комментарий")
        self.assert_loaded(self.execute(self.program))
        loaded = (self.dir / "ipset-restore.txt").read_text(encoding="utf-8")
        self.assertEqual(loaded.count("add ru_tmp "), 10)

    def test_limit_of_change_follows_the_setting(self) -> None:
        program = self.updater(entry_ru_zone_max_change_percent=30)
        self.remember(*self.usual())
        self.offer(*self.usual(), "6.0.0.0/16", "6.1.0.0/16")
        self.assert_loaded(self.execute(program))

    def test_operator_can_accept_a_changed_list(self) -> None:
        self.remember(*self.usual())
        self.offer(*self.usual(), "6.0.0.0/16", "6.1.0.0/16")
        with mock.patch.dict(os.environ, {"AWG_RU_ZONE_ACCEPT": "1"}):
            self.assert_loaded(self.execute(self.program))
        # Предел числа адресов согласием не снимается.
        self.forget_calls()
        self.offer(*self.usual(), *(f"{first}.0.0.0/8" for first in (11, 12, 13, 14, 15)))
        with mock.patch.dict(os.environ, {"AWG_RU_ZONE_ACCEPT": "1"}):
            self.assert_refused(self.execute(self.program), kept=self.usual())

    def test_first_load_has_nothing_to_compare_with(self) -> None:
        self.offer(*self.usual())
        self.assert_loaded(self.execute(self.program))

    def test_cache_that_would_not_pass_itself_is_not_a_reference(self) -> None:
        # Кэш прежних версий мог содержать что угодно: с ним список не сверяется.
        for cached in (["мусор"], self.usual(3), [*self.usual(), "0.0.0.0/1"]):
            with self.subTest(cache=cached[-1]):
                self.calls.write_text("", encoding="utf-8")
                self.remember(*cached)
                self.offer(*self.usual(), "6.0.0.0/16", "6.1.0.0/16", "6.2.0.0/16")
                self.assert_loaded(self.execute(self.program))

    def test_unreachable_sources_load_the_cached_list(self) -> None:
        self.remember(*self.usual())
        self.offer(*self.usual(), "6.0.0.0/16", "6.1.0.0/16")
        self.flag("curl-fails")
        result = self.execute(self.program)
        self.assertEqual(result.returncode, 0, result.stderr)
        loaded = (self.dir / "ipset-restore.txt").read_text(encoding="utf-8")
        self.assertEqual(loaded.count("add ru_tmp "), 8)
        self.assertEqual(len(self.call_lines("ipset swap ru_tmp ru")), 1)

    def test_rendered_script_passes_shellcheck(self) -> None:
        shellcheck = shutil.which("shellcheck")
        if shellcheck is None:
            self.skipTest("нужен shellcheck")
        for reality in (False, True):
            with self.subTest(reality=reality):
                program = self.updater(
                    reality_fallback_enabled=reality,
                    reality_fallback_ru_zone_rule_set_path=str(self.dir / "ru-zone.json"),
                )
                result = subprocess.run([shellcheck, str(program)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class Ruproxy01SoaxAutoFollowsTheWatchdogPeriod(soax_base.SoaxCase):
    """RUPROXY-01. Срок свежести проверок сторожа RU-прокси был зашит: 60 секунд.

    Сторож переписывает свой файл раз в entry_ru_proxy_watch_interval плюс время
    проверки. С периодом от 45 секунд файл почти всегда был старше минуты:
    soax-auto видел «сторож давно не проверял прокси» и переставал чинить
    сессию по отказу прохода, а итог экрана оставался «OK».
    """

    def setUp(self) -> None:
        super().setUp()
        patcher = mock.patch.object(soax, "unit_active", return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        (self.dir / "net" / "sb-ru").mkdir(parents=True)
        soax_base.live_config(self.dir)
        self.counter = self.dir / "watch" / "failure.count"
        self.counter.parent.mkdir()

    def heard(self, cfg: object, failures: int, age: int) -> str:
        self.counter.write_text(f"{failures}\n", encoding="utf-8")
        os.utime(self.counter, (self.now - age, self.now - age))
        return soax.read_watch(cfg, self.now)["state"]

    def test_role_passes_the_term_that_follows_the_watchdog_period(self) -> None:
        for (interval, probe_time), expected in WATCH_FRESH.items():
            with self.subTest(interval=interval, probe_time=probe_time):
                document = soax_settings(
                    entry_ru_proxy_watch_interval=interval, entry_ru_proxy_max_probe_time=probe_time
                )
                self.assertEqual(document.get("watch_fresh_seconds"), expected)
                self.assertEqual(soax.Config(document).watch_fresh, expected)
        # Без переменных сторожа берутся значения из примера inventory: 10s и 15.
        self.assertEqual(soax_settings().get("watch_fresh_seconds"), 60)

    def test_slow_watchdog_is_heard_between_its_checks(self) -> None:
        # Период сторожа 60 секунд: между проверками его файлу больше минуты.
        cfg = self.config(watch_fresh_seconds=WATCH_FRESH[("60s", 15)])
        self.assertEqual(self.heard(cfg, 0, 70), "ok")
        self.assertEqual(self.heard(cfg, 3, 70), "failing")
        self.assertEqual(self.heard(cfg, 3, 203), "failing")
        # Сторож остановлен: три периода без проверки.
        watch_state = self.heard(cfg, 3, 204)
        self.assertEqual(watch_state, "unknown")
        self.assertEqual(soax.read_watch(cfg, self.now)["why"], "сторож давно не проверял прокси")

    def test_settings_of_the_previous_version_keep_one_minute(self) -> None:
        # В настройках прежней версии срока нет; меньше минуты он не бывает.
        for cfg in (self.config(), self.config(watch_fresh_seconds=5)):
            self.assertEqual(self.heard(cfg, 0, 60), "ok")
            self.assertEqual(self.heard(cfg, 0, 61), "unknown")


class Ruproxy01RefusalsFollowTheWatchdogPeriod(refusals_base.Case):
    """RUPROXY-01. Обход отказов SOAX считал проверку сторожа свежей 60 секунд.

    С периодом сторожа от 45 секунд служба почти всё время стояла на паузе
    «сторож давно не проверял прокси» и новых отказов не запоминала. Итог её
    отчёта при этом оставался «OK служба работает».
    """

    def setUp(self) -> None:
        self.now = 1_800_000_000
        super().setUp()

    def aged(self, failures: int, age: int) -> None:
        path = self.watch / "failure.count"
        path.write_text(f"{failures}\n", encoding="utf-8")
        os.utime(path, (self.now - age, self.now - age))

    def served(self) -> None:
        """Служба работает и только что записала своё состояние."""
        refusals.ensure_state_dir(self.cfg)
        refusals.write_aux(self.cfg, refusals.STATUS_NAME, {"updated_at": self.now - 5, "learning": ""})

    def report(self) -> list[str]:
        out = io.StringIO()
        with mock.patch.object(refusals, "service_state", return_value="active"), contextlib.redirect_stdout(out):
            refusals.command_report(self.cfg, self.now)
        return out.getvalue().rstrip("\n").split("\x1f")

    def test_role_passes_the_same_term_as_to_soax_auto(self) -> None:
        for (interval, probe_time), expected in WATCH_FRESH.items():
            with self.subTest(interval=interval, probe_time=probe_time):
                facts = {"entry_ru_proxy_watch_interval": interval, "entry_ru_proxy_max_probe_time": probe_time}
                document = refusals_settings(**facts)
                self.assertEqual(document.get("watch_fresh_seconds"), expected)
                self.assertEqual(refusals.Config(document).watch_fresh, expected)
                self.assertEqual(soax_settings(**facts).get("watch_fresh_seconds"), expected)
        self.assertEqual(refusals_settings().get("watch_fresh_seconds"), 60)

    def test_learning_goes_on_between_checks_of_a_slow_watchdog(self) -> None:
        cfg = self.config(watch_fresh_seconds=WATCH_FRESH[("60s", 15)])
        self.aged(0, 70)
        self.assertEqual(refusals.watch_problem(cfg, self.now), "")
        # Сбои, которые сторож увидел минуту назад, по-прежнему останавливают проверки.
        self.aged(2, 70)
        self.assertEqual(refusals.watch_problem(cfg, self.now), "сторож RU-прокси видит сбои прокси")
        self.assertEqual(refusals.proxy_health(cfg, self.now)[0], "pause")
        self.aged(0, 204)
        self.assertEqual(refusals.watch_problem(cfg, self.now), "сторож RU-прокси давно не проверял прокси")

    def test_settings_of_the_previous_version_keep_one_minute(self) -> None:
        for cfg in (self.config(), self.config(watch_fresh_seconds=5)):
            self.aged(0, 60)
            self.assertEqual(refusals.watch_problem(cfg, self.now), "")
            self.aged(0, 61)
            self.assertEqual(refusals.watch_problem(cfg, self.now), "сторож RU-прокси давно не проверял прокси")

    def test_silent_watchdog_is_a_remark_in_the_report(self) -> None:
        self.served()
        self.aged(0, 600)
        info = refusals.overview(self.cfg, self.now, "active")
        self.assertEqual(info["level"], "WARN")
        self.assertEqual(
            info["phrase"], "сторож RU-прокси давно не проверял прокси: новые отказы SOAX не запоминаются"
        )
        self.assertIn("systemctl restart awg-ru-proxy-watch.timer", info["action"])
        fields = self.report()
        self.assertEqual(fields[0], "WARN")
        self.assertIn("давно не проверял прокси", fields[1])
        # Имя таймера сторожа приходит из настроек роли.
        self.assertEqual(refusals_settings(entry_ru_proxy_watch_timer_name="w.timer").get("watch_timer"), "w.timer")
        self.assertEqual(refusals_settings().get("watch_timer"), "awg-ru-proxy-watch.timer")

    def test_report_stays_ok_when_the_watchdog_is_not_the_problem(self) -> None:
        self.served()
        # Сторож ещё не проверял прокси (после загрузки): файла нет.
        self.assertEqual(refusals.overview(self.cfg, self.now, "active")["level"], "OK")
        self.aged(0, 30)
        self.assertEqual(refusals.overview(self.cfg, self.now, "active")["level"], "OK")
        self.assertEqual(self.report()[0], "OK")
        # RU-прокси выключен командой ru-proxy off: сторож остановлен нарочно.
        self.aged(0, 600)
        (self.root / "proxy.manual-off").write_text("", encoding="utf-8")
        info = refusals.overview(self.cfg, self.now, "active")
        self.assertEqual((info["level"], info["action"]), ("OK", ""))
        self.assertIn("выключен вручную", info["phrase"])


@unittest.skipUnless(shutil.which("ansible-playbook") and os.name != "nt", "нужен ansible-playbook на Linux")
class Ruproxy01WatchdogPeriodHasAnUpperBound(unittest.TestCase):
    """RUPROXY-01. Период сторожа RU-прокси не был ограничен сверху.

    Сторож считает проверки, а не секунды: с периодом в час неисправный прокси
    получал бы российский трафик часами, и столько же soax-auto и обход отказов
    ждали бы его проверок. Проверку роли выполняет настоящий Ansible.
    """

    def refused(self, *intervals: str) -> dict[str, bool]:
        tasks = yaml.safe_load((ROOT / "roles/entry_watchdog/tasks/main.yml").read_text(encoding="utf-8"))
        check = tasks[0]
        self.assertIn("ansible.builtin.assert", check)
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            steps = [
                {**check, "name": f"check {index}", "vars": {"entry_ru_proxy_watch_interval": interval},
                 "ignore_errors": True, "register": f"verdict_{index}"}
                for index, interval in enumerate(intervals)
            ]
            verdicts = ", ".join(f"verdict_{index} is failed" for index in range(len(intervals)))
            steps.append({"name": "result", "ansible.builtin.copy": {
                "dest": str(directory / "verdicts.json"), "content": "{{ [" + verdicts + "] | to_json }}"}})
            playbook = [{"hosts": "localhost", "connection": "local", "gather_facts": False, "tasks": steps}]
            (directory / "play.yml").write_text(yaml.safe_dump(playbook, allow_unicode=True), encoding="utf-8")
            variables = {
                "entry_ru_proxy_fail_threshold": 6, "entry_ru_proxy_success_threshold": 3,
                "entry_ru_proxy_connect_timeout": 7, "entry_ru_proxy_max_probe_time": 15,
                "entry_ru_proxy_probe_url": "https://api.ipify.org",
            }
            (directory / "vars.json").write_text(json.dumps(variables), encoding="utf-8")
            result = subprocess.run(
                ["ansible-playbook", "-i", "localhost,", str(directory / "play.yml"),
                 "-e", f"@{directory / 'vars.json'}"],
                env={**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_BECOME": "false",
                     "ANSIBLE_LOCALHOST_WARNING": "False", "ANSIBLE_RETRY_FILES_ENABLED": "False"},
                cwd=str(directory), capture_output=True, text=True, timeout=180,
            )
            self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-3000:])
            answers = json.loads((directory / "verdicts.json").read_text(encoding="utf-8"))
        return dict(zip(intervals, answers))

    def test_period_is_accepted_up_to_five_minutes(self) -> None:
        self.assertEqual(
            self.refused("10s", "60s", "300s", "301s", "3600s", "0s", "10"),
            {"10s": False, "60s": False, "300s": False, "301s": True, "3600s": True, "0s": True, "10": True},
        )

    def test_message_names_the_limit(self) -> None:
        tasks = yaml.safe_load((ROOT / "roles/entry_watchdog/tasks/main.yml").read_text(encoding="utf-8"))
        self.assertIn("entry_ru_proxy_watch_interval - от 1s до 300s", tasks[0]["ansible.builtin.assert"]["fail_msg"])


class Ruproxy02SwitchOffIsCarriedThrough(commands_base.CommandCase):
    """RUPROXY-02. ru-proxy off обрывалась на первом сбое и не останавливала идущую проверку сторожа.

    Сбой применения маршрутизации завершал команду до DNS-политики: sing-box
    уже остановлен, сторож выключен, а российские имена по-прежнему направлены в
    резолвер sing-box и не открываются. Идущая проверка сторожа продолжалась и
    применяла маршрутизацию одновременно с командой.
    """

    # Подставной systemctl ведёт себя как systemd 255 (проверено на Ubuntu 24.04):
    # служба Type=oneshot, остановленная посреди проверки, остаётся неисправной
    # (Result=signal), пока отметку не снимет reset-failed. Команда не проходит,
    # пока есть файл systemctl-fails с её текстом.
    SYSTEMCTL = """#!/usr/bin/env bash
state={state}
printf 'systemctl %s\\n' "$*" >>"$state/calls.log"
case "$*" in
    'stop awg-ru-proxy-watch.service') : >"$state/watch-failed" ;;
    'reset-failed awg-ru-proxy-watch.service') rm -f "$state/watch-failed" ;;
esac
[[ ! -e "$state/systemctl-fails" || "$*" != "$(<"$state/systemctl-fails")" ]] || exit 1
"""

    def setUp(self) -> None:
        super().setUp()
        systemctl = self.fakebin / "systemctl"
        systemctl.write_text(self.SYSTEMCTL.format(state=shlex.quote(str(self.dir))), encoding="utf-8")
        systemctl.chmod(0o755)
        self.manual = self.dir / "state" / "proxy.manual-off"
        text = commands_base.render(
            "ru-proxy.sh.j2",
            entry_ru_proxy_enabled=True,
            entry_ru_proxy_scope="all",
            entry_ru_proxy_disabled_flag=str(self.dir / "state" / "proxy.disabled"),
            entry_ru_proxy_manual_disabled_flag=str(self.manual),
            entry_routing_script_path=str(self.step("awg-entry-routing")),
            awg_dns_policy_path=str(self.step("awg-dns-policy")),
            entry_ru_proxy_watch_timer_name="awg-ru-proxy-watch.timer",
            entry_ru_proxy_watch_service_name="awg-ru-proxy-watch.service",
            entry_ru_proxy_connect_timeout=5,
            entry_ru_proxy_max_probe_time=10,
        )
        self.program = self.install("ru-proxy", text)

    def step(self, name: str) -> Path:
        """Подставной шаг: записывает вызов и не проходит, пока есть файл <имя>-fails."""
        path = self.dir / name
        path.write_text(
            "#!/usr/bin/env bash\n"
            f"printf '%s %s\\n' {name} \"$*\" >>{shlex.quote(str(self.calls))}\n"
            f"[[ ! -e {shlex.quote(str(self.dir / (name + '-fails')))} ]] || exit 1\n",
            encoding="utf-8",
        )
        path.chmod(0o755)
        return path

    def fails(self, name: str, broken: bool = True) -> None:
        marker = self.dir / f"{name}-fails"
        if broken:
            marker.write_text("", encoding="utf-8")
        else:
            marker.unlink()

    def sequence(self) -> list[str]:
        return self.calls.read_text(encoding="utf-8").splitlines()

    def test_dns_policy_is_applied_when_routing_fails(self) -> None:
        self.fails("awg-entry-routing")
        result = self.execute(self.program, "off")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.called("awg-dns-policy"), ["awg-dns-policy "])
        self.assertEqual(
            result.stderr,
            "RU-прокси выключен не до конца: не применено - маршрутизация. Повторите команду: ru-proxy off\n",
        )
        # Об удачном переключении команда не сообщает.
        self.assertEqual(result.stdout, "")
        self.assertTrue(self.manual.exists())

    def test_every_step_that_failed_is_named(self) -> None:
        self.fails("awg-dns-policy")
        result = self.execute(self.program, "off")
        self.assertEqual(result.returncode, 1)
        self.assertIn("не применено - DNS-политика. Повторите команду: ru-proxy off", result.stderr)
        self.fails("awg-entry-routing")
        result = self.execute(self.program, "off")
        self.assertEqual(result.returncode, 1)
        self.assertIn("не применено - маршрутизация и DNS-политика. Повторите", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_repeated_command_finishes_the_switch(self) -> None:
        self.fails("awg-entry-routing")
        self.assertEqual(self.execute(self.program, "off").returncode, 1)
        self.fails("awg-entry-routing", False)
        result = self.execute(self.program, "off")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "RU-прокси уже был выключен вручную; состояние применено повторно.\n")
        self.assertEqual(len(self.called("awg-entry-routing apply")), 2)
        self.assertEqual(len(self.called("awg-dns-policy")), 2)

    def test_running_watchdog_check_is_stopped_before_the_switch(self) -> None:
        result = self.execute(self.program, "off")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "RU-трафик теперь выходит напрямую через ENTRY.\n")
        self.assertEqual(result.stderr, "")
        self.assertEqual(self.sequence(), [
            "systemctl disable --now awg-ru-proxy-watch.timer",
            "systemctl stop awg-ru-proxy-watch.service",
            "systemctl reset-failed awg-ru-proxy-watch.service",
            "systemctl disable --now sing-box.service",
            "awg-entry-routing apply",
            "awg-dns-policy ",
        ])

    def test_stopped_check_does_not_leave_a_failed_unit(self) -> None:
        # Остановленная посреди проверки служба сторожа оставалась неисправной:
        # таймер выключен, и отметку никто не снимал. Отчёты показывали
        # неисправный модуль, а самовосстановление запускало сторожа снова -
        # при выключенном вручную прокси.
        result = self.execute(self.program, "off")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.dir / "watch-failed").exists())
        # Отметка снимается и тогда, когда остальное переключение не удалось.
        self.fails("awg-entry-routing")
        self.assertEqual(self.execute(self.program, "off").returncode, 1)
        self.assertFalse((self.dir / "watch-failed").exists())

    def test_switch_goes_on_when_sing_box_does_not_stop(self) -> None:
        # Сбой остановки sing-box обрывал команду: отметка ручного отключения уже
        # стояла, сторож был выключен, а маршрутизация и DNS-политика оставались
        # прежними, и команда не говорила, что не сделано.
        (self.dir / "systemctl-fails").write_text("disable --now sing-box.service", encoding="utf-8")
        result = self.execute(self.program, "off")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.called("awg-entry-routing"), ["awg-entry-routing apply"])
        self.assertEqual(self.called("awg-dns-policy"), ["awg-dns-policy "])
        self.assertEqual(
            result.stderr,
            "RU-прокси выключен не до конца: sing-box не остановлен. Повторите команду: ru-proxy off\n",
        )
        self.assertEqual(result.stdout, "")
        self.assertTrue(self.manual.exists())
        self.fails("awg-entry-routing")
        result = self.execute(self.program, "off")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(
            result.stderr,
            "RU-прокси выключен не до конца: sing-box не остановлен; не применено - маршрутизация. "
            "Повторите команду: ru-proxy off\n",
        )
        # Повтор после устранения причины доводит переключение до конца.
        (self.dir / "systemctl-fails").unlink()
        self.fails("awg-entry-routing", False)
        result = self.execute(self.program, "off")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "RU-прокси уже был выключен вручную; состояние применено повторно.\n")


if __name__ == "__main__":
    unittest.main()
