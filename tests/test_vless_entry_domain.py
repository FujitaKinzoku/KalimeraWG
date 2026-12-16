"""entry-domain для клиентов VLESS и пометка warp-bypass в командах списков.

До этого выпуска entry-domain («напрямую с ENTRY») действовал только для
клиентов AmneziaWG: ru-domain sync писал rule-set лишь для ru-domain, se-domain
и proxy-domain, и VLESS-клиент шёл на такой сайт через EXIT или SOAX. Здесь
проверяется, что список доходит до backend FRONT и прежнего REALITY в том же
порядке, что у AmneziaWG (entry-domain, se-domain, proxy-*, российские сети),
что вложенные имена разных списков решаются самым длинным совпадением, как в
dnsmasq, и что новая проверка awg-health - только замечание: строгая проверка
не должна останавливать deploy на исправном каскаде (живой deploy 2026-12-07,
tests/test_install_reliability.py).

warp-bypass - пометка поверх четырёх списков: dnsmasq кладёт адреса имени ещё и
в набор warp_bypass, а очистка наборов идёт парами «имя - набор», чтобы
дописанный набор не очищал force_ru у клиентов AmneziaWG.

С переменной KALIMERA_TEST_SING_BOX (пути к sing-box через двоеточие) rule-set
и конфигурации проверяются настоящим sing-box: rule-set match и check.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import test_selective_proxy as sp  # noqa: E402

ROOT = Path(__file__).parents[1]
DOMAIN_ADMIN = ROOT / "roles" / "operations" / "templates" / "domain-admin.sh.j2"
FRONT_BACKEND = ROOT / "roles" / "front_backend" / "templates" / "front-backend.json.j2"
LEGACY = ROOT / "roles" / "sing_box" / "templates" / "config.json.j2"
WATCHDOG = ROOT / "roles" / "entry_watchdog" / "templates" / "awg-ru-proxy-watch.sh.j2"
HEALTH = ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2"
SELF_HEAL = ROOT / "roles" / "health" / "templates" / "awg-self-heal.sh.j2"
SING_BOX_TASKS = ROOT / "roles" / "sing_box" / "tasks" / "main.yml"
SING_BOX_DEFAULTS = ROOT / "roles" / "sing_box" / "defaults" / "main.yml"
OPERATIONS_TASKS = ROOT / "roles" / "operations" / "tasks" / "main.yml"
CHECK_PLAYBOOK = ROOT / "tests" / "check-sing-box.yml"

ENTRY_LABEL = "rule-set REALITY для entry-domain корректен"
WARP_LABEL = "rule-set REALITY для warp-bypass корректен"


def sing_box_binaries() -> list[str]:
    value = os.environ.get("KALIMERA_TEST_SING_BOX", "")
    return [path for path in value.split(":") if path and os.access(path, os.X_OK)]


def matches(binary: str, rule_set: Path, host: str) -> bool:
    result = subprocess.run([binary, "rule-set", "match", str(rule_set), host],
                            capture_output=True, text=True, timeout=30)
    return "match rules" in result.stdout + result.stderr


def plain_rule_set(*domains: str) -> str:
    """Файл rule-set в том виде, в каком его писал jq: так он и остаётся без вложенных имён."""
    rules = [{"domain_suffix": list(domains)}] if domains else []
    return json.dumps({"version": 1, "rules": rules}, indent=2) + "\n"


class DomainAdminCase(sp.ShellCase):
    tools = ("systemctl", "dnsmasq", "ipset", "kalimera-secretctl")

    def domain_admin(self, *, reality: bool = True, warp: bool = True, secrets: bool = False) -> Path:
        self.dnsmasq = self.dir / "dnsmasq.d"
        self.dnsmasq.mkdir(exist_ok=True)
        self.rules = self.dir / "rules"
        self.rules.mkdir(exist_ok=True)
        text = sp.render(
            DOMAIN_ADMIN,
            awg_domain_policy_dir=str(self.policy),
            entry_ru_proxy_disabled_flag=str(self.dir / "proxy.disabled"),
            entry_ru_proxy_manual_disabled_flag=str(self.dir / "proxy.manual-off"),
            entry_ru_proxy_enabled=True,
            entry_ru_proxy_scope="selected",
            sing_box_service_name="sing-box.service",
            entry_dns_default_port=5353,
            entry_dns_ru_port=5354,
            reality_fallback_enabled=reality,
            reality_fallback_ru_rule_set_path=str(self.rules / "ru-domains.json"),
            reality_fallback_se_rule_set_path=str(self.rules / "se-domains.json"),
            reality_fallback_proxy_rule_set_path=str(self.rules / "proxy-domains.json"),
            reality_fallback_entry_rule_set_path=str(self.rules / "entry-domains.json"),
            reality_fallback_warp_bypass_rule_set_path=str(self.rules / "warp-bypass.json"),
            exit_warp_enabled=warp,
            runtime_secrets_enabled=secrets,
            runtime_secrets_ctl_path=str(self.fakebin / "kalimera-secretctl"),
        ).replace("/etc/dnsmasq.d/", f"{self.dnsmasq}/")
        script = self.install("awg-domain-admin", text)
        for name in ("ru-domain", "se-domain", "entry-domain", "proxy-domain", "warp-bypass"):
            link = self.dir / name
            if not link.exists():
                link.symlink_to(script)
        return script

    def run_command(self, name: str, *arguments: str) -> subprocess.CompletedProcess[str]:
        result = self.execute(self.dir / name, *arguments)
        return result

    def ok(self, name: str, *arguments: str) -> subprocess.CompletedProcess[str]:
        result = self.run_command(name, *arguments)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def policy_file(self) -> str:
        return (self.dnsmasq / "63-awg-local-domain-policy.conf").read_text(encoding="utf-8")

    def rule_set(self, name: str) -> dict:
        return json.loads((self.rules / name).read_text(encoding="utf-8"))

    def flushed_sets(self) -> list[str]:
        flushed = sorted(line.split()[2] for line in self.call_lines("ipset flush "))
        self.calls.write_text("", encoding="utf-8")
        return flushed


class EntryDomainRuleSetTests(DomainAdminCase):
    def test_entry_domain_reaches_the_vless_rule_set(self) -> None:
        self.domain_admin()
        self.ok("entry-domain", "add", "bank.example.ru")
        self.assertEqual(self.rule_set("entry-domains.json"),
                         {"version": 1, "rules": [{"domain_suffix": ["bank.example.ru"]}]})
        for name in ("ru-domains.json", "se-domains.json", "proxy-domains.json", "warp-bypass.json"):
            self.assertEqual(self.rule_set(name), {"version": 1, "rules": []}, name)
        self.ok("entry-domain", "del", "bank.example.ru")
        self.assertEqual(self.rule_set("entry-domains.json"), {"version": 1, "rules": []})

    def test_lists_without_nested_names_keep_the_previous_format(self) -> None:
        # Тот же текст, что давал jq: rule-set на каскадах без вложенных имён не
        # меняется, и sing-box не перечитывает его зря.
        self.domain_admin()
        self.ok("ru-domain", "add", "vk.com", "example.ru")
        self.ok("se-domain", "add", "example.org")
        self.assertEqual((self.rules / "ru-domains.json").read_text(encoding="utf-8"),
                         plain_rule_set("example.ru", "vk.com"))
        self.assertEqual((self.rules / "se-domains.json").read_text(encoding="utf-8"), plain_rule_set("example.org"))
        self.assertEqual((self.rules / "entry-domains.json").read_text(encoding="utf-8"), plain_rule_set())

    def test_nested_names_of_other_lists_win_like_in_dnsmasq(self) -> None:
        # entry-domain example.com, se-domain music.example.com, ru-domain
        # x.music.example.com: у AmneziaWG dnsmasq берёт самое длинное совпадение.
        self.domain_admin()
        self.ok("entry-domain", "add", "example.com", "example.net")
        self.ok("se-domain", "add", "music.example.com")
        self.ok("ru-domain", "add", "x.music.example.com")
        self.assertEqual(self.rule_set("entry-domains.json"), {"version": 1, "rules": [
            {"domain_suffix": ["example.net"]},
            {"type": "logical", "mode": "and", "rules": [
                {"domain_suffix": ["example.com"]},
                {"domain_suffix": ["music.example.com", "x.music.example.com"], "invert": True}]},
        ]})
        self.assertEqual(self.rule_set("se-domains.json"), {"version": 1, "rules": [
            {"type": "logical", "mode": "and", "rules": [
                {"domain_suffix": ["music.example.com"]},
                {"domain_suffix": ["x.music.example.com"], "invert": True}]},
        ]})
        self.assertEqual(self.rule_set("ru-domains.json"),
                         {"version": 1, "rules": [{"domain_suffix": ["x.music.example.com"]}]})
        # Имя своего же списка внутри домена исключением не становится: выход тот же.
        self.ok("entry-domain", "add", "pay.example.net")
        self.assertEqual(self.rule_set("entry-domains.json")["rules"][0],
                         {"domain_suffix": ["example.net", "pay.example.net"]})
        binaries = sing_box_binaries()
        if not binaries:
            self.skipTest("KALIMERA_TEST_SING_BOX не задан: проверка настоящим sing-box пропущена")
        expected = {
            "entry-domains.json": {"example.com": True, "www.example.com": True, "music.example.com": False,
                                   "a.music.example.com": False, "x.music.example.com": False,
                                   "pay.example.net": True},
            "se-domains.json": {"music.example.com": True, "a.music.example.com": True,
                                "x.music.example.com": False, "example.com": False},
            "ru-domains.json": {"x.music.example.com": True, "y.x.music.example.com": True,
                                "music.example.com": False},
        }
        for binary in binaries:
            for name, hosts in expected.items():
                for host, wanted in hosts.items():
                    with self.subTest(binary=binary, rule_set=name, host=host):
                        self.assertEqual(matches(binary, self.rules / name, host), wanted)

    def test_warp_bypass_rule_set_lists_its_names_plainly(self) -> None:
        self.domain_admin()
        self.ok("ru-domain", "add", "example.ru")
        self.ok("warp-bypass", "add", "reuters.com", "news.example.ru")
        self.assertEqual(self.rule_set("warp-bypass.json"),
                         {"version": 1, "rules": [{"domain_suffix": ["news.example.ru", "reuters.com"]}]})
        # Пометка не меняет rule-set списков политики.
        self.assertEqual(self.rule_set("ru-domains.json"), {"version": 1, "rules": [{"domain_suffix": ["example.ru"]}]})

    def test_failed_change_restores_the_rule_sets_too(self) -> None:
        self.domain_admin()
        self.ok("entry-domain", "add", "bank.example.ru")
        self.flag("dnsmasq-fails")
        # dnsmasq --test подставной: при отметке отказывает, и команда откатывается.
        fake = self.fakebin / "dnsmasq"
        fake.write_text("#!/usr/bin/env bash\n[[ ! -e %s ]]\n" % (self.dir / "dnsmasq-fails"), encoding="utf-8")
        fake.chmod(0o755)
        result = self.run_command("entry-domain", "add", "other.example.ru")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("отменено", result.stderr)
        self.assertEqual(self.rule_set("entry-domains.json"),
                         {"version": 1, "rules": [{"domain_suffix": ["bank.example.ru"]}]})


class WarpBypassListTests(DomainAdminCase):
    def test_mark_and_policy_lists_do_not_exclude_each_other(self) -> None:
        self.domain_admin()
        self.ok("ru-domain", "add", "example.ru")
        added = self.ok("warp-bypass", "add", "example.ru")
        self.assertIn("example.ru добавлен в warp-bypass.", added.stdout)
        self.assertNotIn("перенесён", added.stdout)
        self.assertEqual(self.run_command("ru-domain", "list").stdout, "example.ru\n")
        # Перенос между списками политики пометку не снимает.
        self.ok("se-domain", "add", "example.ru")
        self.assertEqual(self.run_command("ru-domain", "list").stdout, "")
        self.assertEqual(self.run_command("se-domain", "list").stdout, "example.ru\n")
        self.assertEqual(self.run_command("warp-bypass", "list").stdout, "example.ru\n")
        # del только из своего списка, в обе стороны.
        self.assertEqual(self.ok("warp-bypass", "del", "example.ru").stdout, "example.ru удалён из warp-bypass.\n")
        self.assertEqual(self.run_command("se-domain", "list").stdout, "example.ru\n")
        self.ok("warp-bypass", "add", "example.ru")
        self.ok("se-domain", "del", "example.ru")
        self.assertEqual(self.run_command("warp-bypass", "list").stdout, "example.ru\n")
        self.assertEqual(self.run_command("warp-bypass", "del", "absent.example.org").stdout,
                         "absent.example.org не найден в warp-bypass.\n")

    def test_names_get_one_combined_ipset_line(self) -> None:
        # dnsmasq берёт одну строку ipset= на запрос: вторая строка того же имени
        # набор не добавила бы.
        self.domain_admin()
        self.ok("se-domain", "add", "reuters.com")
        self.ok("warp-bypass", "add", "reuters.com")
        text = self.policy_file()
        self.assertIn("ipset=/reuters.com/force_exit,warp_bypass\n", text)
        self.assertEqual(text.count("ipset=/reuters.com/"), 1)
        self.assertIn("server=/reuters.com/127.0.0.1#5353\n", text)

    def test_marked_name_under_a_policy_domain_keeps_its_route(self) -> None:
        # news.example.ru в warp-bypass при ru-domain example.ru: без набора
        # force_ru самое длинное совпадение увело бы имя через EXIT.
        self.domain_admin()
        self.ok("ru-domain", "add", "example.ru")
        self.ok("warp-bypass", "add", "news.example.ru", "reuters.com")
        text = self.policy_file()
        self.assertIn("ipset=/news.example.ru/force_ru,warp_bypass\n", text)
        self.assertIn("ipset=/reuters.com/warp_bypass\n", text)
        self.assertIn("ipset=/example.ru/force_ru\n", text)
        # Свой server= у такого имени не нужен: действует строка домена выше.
        self.assertNotIn("server=/news.example.ru/", text)
        self.assertNotIn("server=/reuters.com/", text)

    def test_policy_name_under_a_marked_domain_carries_the_mark(self) -> None:
        self.domain_admin()
        self.ok("warp-bypass", "add", "example.com")
        self.ok("se-domain", "add", "api.example.com")
        text = self.policy_file()
        self.assertIn("ipset=/api.example.com/force_exit,warp_bypass\n", text)
        self.assertIn("ipset=/example.com/warp_bypass\n", text)

    def test_empty_mark_list_leaves_the_policy_file_as_before(self) -> None:
        self.domain_admin()
        self.ok("ru-domain", "add", "example.ru")
        self.ok("se-domain", "add", "example.org")
        self.ok("entry-domain", "add", "bank.example.ru")
        self.ok("proxy-domain", "add", "kinopoisk.example.ru", "--no-check")
        before = self.policy_file()
        self.assertNotIn("warp_bypass", before)
        self.ok("warp-bypass", "add", "example.org")
        self.assertNotEqual(self.policy_file(), before)
        self.ok("warp-bypass", "del", "example.org")
        self.assertEqual(self.policy_file(), before)

    def test_sets_are_flushed_only_when_a_name_really_leaves_them(self) -> None:
        self.domain_admin()
        self.ok("ru-domain", "add", "example.ru", "api.example.ru")
        self.ok("se-domain", "add", "reuters.com")
        self.flushed_sets()
        # Дописанный ,warp_bypass ничего не очищает: force_ru и force_exit целы.
        self.ok("warp-bypass", "add", "example.ru", "reuters.com", "news.example.ru")
        self.assertEqual(self.flushed_sets(), [])
        # Снятая пометка вложенного имени: его адреса по-прежнему force_ru.
        self.ok("warp-bypass", "del", "news.example.ru")
        self.assertEqual(self.flushed_sets(), [])
        self.ok("warp-bypass", "del", "example.ru")
        self.assertEqual(self.flushed_sets(), ["warp_bypass"])
        # Имя ушло из se-domain, пометка осталась: очищается только force_exit.
        self.ok("se-domain", "del", "reuters.com")
        self.assertEqual(self.flushed_sets(), ["force_exit"])
        # Вложенное имя того же набора: домен выше остаётся в force_ru.
        self.ok("ru-domain", "del", "api.example.ru")
        self.assertEqual(self.flushed_sets(), [])
        self.ok("warp-bypass", "clear")
        self.assertEqual(self.flushed_sets(), ["warp_bypass"])

    def test_change_is_sealed_with_the_other_lists(self) -> None:
        self.domain_admin(secrets=True)
        self.ok("warp-bypass", "add", "reuters.com")
        self.assertEqual(self.call_lines("kalimera-secretctl"), ["kalimera-secretctl seal"])
        self.ok("warp-bypass", "add", "reuters.com")
        self.ok("warp-bypass", "list")
        self.assertEqual(len(self.call_lines("kalimera-secretctl")), 1)
        self.ok("warp-bypass", "del", "reuters.com")
        self.assertEqual(len(self.call_lines("kalimera-secretctl")), 2)

    def test_messages_explain_when_the_mark_works(self) -> None:
        self.domain_admin(warp=False)
        off = self.ok("warp-bypass", "add", "reuters.com")
        self.assertIn("kalimera-deploy --resume --enable-exit-warp", off.stdout)
        self.ok("warp-bypass", "clear")
        self.domain_admin(warp=True)
        self.ok("ru-domain", "add", "example.ru")
        self.ok("entry-domain", "add", "bank.example.ru")
        on = self.ok("warp-bypass", "add", "news.example.ru", "bank.example.ru", "example.org")
        self.assertIn("news.example.ru идёт через ENTRY (список ru-domain)", on.stdout)
        self.assertIn("bank.example.ru идёт через ENTRY (список entry-domain)", on.stdout)
        self.assertNotIn("example.org идёт через ENTRY", on.stdout)
        self.assertIn("мимо WARP", on.stdout)
        self.assertIn("авиарежим", on.stdout)
        self.assertNotIn("--enable-exit-warp", on.stdout)
        # Повтор ничего не меняет: подсказок нет.
        self.assertEqual(self.ok("warp-bypass", "add", "example.org").stdout, "example.org уже есть в warp-bypass.\n")

    def test_soax_flags_are_refused_for_the_mark(self) -> None:
        self.domain_admin()
        self.assertEqual(self.run_command("warp-bypass", "add", "reuters.com", "--force").returncode, 2)
        self.assertEqual(self.run_command("warp-bypass", "add", "не домен").returncode, 2)
        self.assertEqual(self.run_command("warp-bypass", "list").stdout, "")

    def test_rendered_script_passes_shellcheck(self) -> None:
        shellcheck = shutil.which("shellcheck")
        if shellcheck is None:
            self.skipTest("нужен shellcheck")
        for reality in (False, True):
            for secrets in (False, True):
                script = self.domain_admin(reality=reality, secrets=secrets)
                result = subprocess.run([shellcheck, "--exclude=SC2317", str(script)],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                script.unlink()


FRONT_VALUES = {
    "reality_fallback_port": 8444,
    "reality_fallback_front_client_uuid": "00000000-0000-4000-8000-000000000000",
    "reality_fallback_dest": "example.org",
    "reality_fallback_dest_port": 443,
    "reality_fallback_private_key": "fixture-private-key",
    "reality_fallback_short_id": "0123456789abcdef",
    "entry_exit_mark": "0x1",
    "entry_ru_mark": "0x2",
    "reality_fallback_ru_rule_set_path": "/rules/ru-domains.json",
    "reality_fallback_ru_zone_rule_set_path": "/rules/ru-zone.json",
    "reality_fallback_se_rule_set_path": "/rules/se-domains.json",
    "reality_fallback_proxy_rule_set_path": "/rules/proxy-domains.json",
    "reality_fallback_proxy_address_rule_set_path": "/rules/proxy-addresses.json",
    "reality_fallback_entry_rule_set_path": "/rules/entry-domains.json",
    "reality_fallback_warp_bypass_rule_set_path": "/rules/warp-bypass.json",
    "entry_dns_default_port": 5353,
    "entry_client_listen_address": "10.66.0.1",
}
SCOPES = ({}, {"entry_ru_proxy_enabled": True}, {"entry_ru_proxy_enabled": True, "entry_ru_proxy_scope": "selected"})


def front_backend(**variables: object) -> dict:
    return json.loads(sp.render(FRONT_BACKEND, **{**FRONT_VALUES, **variables}))


def rule_index(rules: list[dict], tag: str) -> int:
    return next(index for index, rule in enumerate(rules) if "outbound" in rule and tag in rule.get("rule_set", []))


class FrontBackendEntryDomainTests(unittest.TestCase):
    def test_entry_domain_leaves_from_entry_without_a_mark(self) -> None:
        for scope in SCOPES:
            with self.subTest(scope=scope):
                document = front_backend(**scope)
                outbound = document["outbounds"][-1]
                # Без routing_mark: обычный маршрут через WAN ENTRY и мимо RU-прокси
                # даже в области all, как набор force_entry_bank у AmneziaWG.
                self.assertEqual(outbound, {"type": "direct", "tag": "direct-entry",
                                            "domain_resolver": {"server": "entry-split-dns",
                                                                "strategy": "ipv4_only"}})
                # Прежние выходы на своих местах: на номера смотрит check-sing-box.yml.
                self.assertEqual(document["outbounds"][0]["tag"], "direct-exit")
                self.assertEqual(document["outbounds"][1]["tag"], "direct-ru")

    def test_lists_follow_the_order_of_amneziawg(self) -> None:
        for scope in SCOPES:
            with self.subTest(scope=scope):
                rules = front_backend(**scope)["route"]["rules"]
                entry = rule_index(rules, "front-entry-domains")
                self.assertEqual(rules[entry]["outbound"], "direct-entry")
                self.assertEqual(rules[entry]["inbound"], ["front-reality-in"])
                # Запрет внутренних адресов - раньше любого выхода.
                rejects = [index for index, rule in enumerate(rules) if rule.get("action") == "reject"]
                self.assertTrue(rejects and max(rejects) < entry)
                order = [entry, rule_index(rules, "front-se-domains")]
                if scope:
                    order.append(rule_index(rules, "front-proxy-domains"))
                order.append(next(index for index, rule in enumerate(rules)
                                  if "outbound" in rule and rule.get("domain_suffix") == [".ru", ".xn--p1ai"]))
                order.append(rule_index(rules, "front-ru-zone"))
                self.assertEqual(order, sorted(order))

    def test_names_of_the_lists_are_resolved_by_entry_dnsmasq(self) -> None:
        for scope in SCOPES:
            for warp in (False, True):
                with self.subTest(scope=scope, warp=warp):
                    document = front_backend(exit_warp_enabled=warp, **scope)
                    rules = document["route"]["rules"]
                    resolve = [rule for rule in rules if rule.get("action") == "resolve"]
                    by_dnsmasq = next(rule for rule in resolve if "rule_set" in rule)
                    generic = next(rule for rule in resolve if rule.get("type") == "logical")
                    inverted = generic["rules"][1]["rule_set"]
                    self.assertEqual(by_dnsmasq["server"], "entry-split-dns")
                    self.assertEqual(generic["server"], "bootstrap-unbound")
                    # Второе действие resolve не должно перекрыть первое.
                    self.assertEqual(by_dnsmasq["rule_set"], inverted)
                    self.assertIn("front-entry-domains", inverted)
                    self.assertEqual("front-warp-bypass" in inverted, warp)
                    self.assertEqual("front-proxy-domains" in inverted, bool(scope))
                    tags = [item["tag"] for item in document["route"]["rule_set"]]
                    self.assertIn("front-entry-domains", tags)
                    self.assertEqual("front-warp-bypass" in tags, warp)
                    # warp-bypass не выход, а только разрешение имени через dnsmasq.
                    self.assertFalse(any("front-warp-bypass" in rule.get("rule_set", [])
                                         for rule in rules if "outbound" in rule))

    def test_real_sing_box_accepts_every_variant(self) -> None:
        binaries = sing_box_binaries()
        if not binaries:
            self.skipTest("KALIMERA_TEST_SING_BOX не задан")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = {}
            for key, value in FRONT_VALUES.items():
                if key.endswith("_rule_set_path"):
                    path = root / Path(value).name
                    path.write_text('{"version": 1, "rules": []}\n', encoding="utf-8")
                    paths[key] = str(path)
            (root / "entry-domains.json").write_text(json.dumps({"version": 1, "rules": [
                {"domain_suffix": ["example.net"]},
                {"type": "logical", "mode": "and", "rules": [
                    {"domain_suffix": ["example.com"]},
                    {"domain_suffix": ["music.example.com"], "invert": True}]}]}), encoding="utf-8")
            for binary in binaries:
                keypair = subprocess.run([binary, "generate", "reality-keypair"], capture_output=True, text=True,
                                         check=True).stdout
                private_key = next(line.split(":", 1)[1].strip() for line in keypair.splitlines()
                                   if line.startswith("PrivateKey:"))
                for scope in SCOPES:
                    for warp in (False, True):
                        with self.subTest(binary=binary, scope=scope, warp=warp):
                            config = root / "front-backend.json"
                            config.write_text(json.dumps(front_backend(
                                exit_warp_enabled=warp, reality_fallback_private_key=private_key,
                                **paths, **scope)), encoding="utf-8")
                            result = subprocess.run([binary, "check", "-c", str(config)],
                                                    capture_output=True, text=True, timeout=60)
                            self.assertEqual(result.returncode, 0, result.stderr)


def legacy(root: Path, **variables: object) -> dict:
    import test_proxy_refusals as refusals_tests

    values = {**refusals_tests.reality(root), "reality_fallback_entry_rule_set_path": str(root / "entry.json"),
              "reality_fallback_warp_bypass_rule_set_path": str(root / "warp.json"),
              "entry_client_listen_address": "10.66.0.1", **variables}
    return refusals_tests.render_config(**values)


def watchdog_rewrite(config: dict, outbound: str) -> dict:
    """Переписывание сторожа RU-прокси (awg-ru-proxy-watch.sh.j2) без jq: те же условия."""
    result = json.loads(json.dumps(config))
    for rule in result["route"]["rules"]:
        if ("reality-in" in (rule.get("inbound") or []) and (rule.get("rule_set") or rule.get("domain_suffix"))
                and rule.get("outbound") in ("ru-socks", "direct-entry")):
            rule["outbound"] = outbound
    return result


class LegacyRealityEntryDomainTests(unittest.TestCase):
    ENTRY_RULE = {"inbound": ["reality-in"], "rule_set": ["reality-entry-domains"], "outbound": "entry-list-direct"}

    def test_entry_rule_stands_first_and_survives_the_watchdog(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for refusals in (False, True):
                with self.subTest(refusals=refusals):
                    config = legacy(Path(directory), entry_proxy_refusal_fallback_enabled=refusals)
                    rules = config["route"]["rules"]
                    sniff = rules.index({"inbound": ["reality-in"], "action": "sniff"})
                    self.assertEqual(rules[sniff + 1], self.ENTRY_RULE)
                    se = rules.index({"inbound": ["reality-in"], "rule_set": ["reality-se-domains"],
                                      "outbound": "direct-exit"})
                    self.assertLess(sniff + 1, se)
                    outbound = next(item for item in config["outbounds"] if item["tag"] == "entry-list-direct")
                    self.assertNotIn("routing_mark", outbound)
                    # Отдельный тег: сторож переписывает выход ru-socks и direct-entry.
                    for target in ("direct-entry", "ru-socks"):
                        self.assertIn(self.ENTRY_RULE, watchdog_rewrite(config, target)["route"]["rules"])
        watchdog = WATCHDOG.read_text(encoding="utf-8")
        self.assertIn('(.outbound == "ru-socks" or .outbound == "direct-entry")', watchdog)

    def test_warp_bypass_is_resolved_by_entry_dnsmasq_only_with_warp(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for warp in (False, True):
                with self.subTest(warp=warp):
                    config = legacy(Path(directory), exit_warp_enabled=warp)
                    servers = {item["tag"]: item for item in config["dns"]["servers"]}
                    resolve = [rule for rule in config["route"]["rules"]
                               if rule.get("rule_set") == ["reality-warp-bypass"]]
                    tags = [item["tag"] for item in config["route"]["rule_set"]]
                    if not warp:
                        self.assertEqual(resolve, [])
                        self.assertNotIn("entry-split-dns", servers)
                        self.assertNotIn("reality-warp-bypass", tags)
                        continue
                    self.assertEqual(resolve, [{"inbound": ["reality-in"], "rule_set": ["reality-warp-bypass"],
                                                "action": "resolve", "server": "entry-split-dns",
                                                "strategy": "ipv4_only"}])
                    self.assertEqual(servers["entry-split-dns"]["server"], "10.66.0.1")
                    self.assertIn("reality-warp-bypass", tags)
                    # У правила нет выхода: сторож его не трогает.
                    self.assertEqual(watchdog_rewrite(config, "direct-entry")["route"]["rules"][
                        config["route"]["rules"].index(resolve[0])], resolve[0])

    def test_without_reality_nothing_changes(self) -> None:
        import test_proxy_refusals as refusals_tests

        text = json.dumps(refusals_tests.render_config(exit_warp_enabled=True))
        for word in ("entry-list-direct", "reality-entry-domains", "entry-split-dns", "warp-bypass"):
            self.assertNotIn(word, text)

    def test_real_sing_box_accepts_the_legacy_variants(self) -> None:
        binaries = sing_box_binaries()
        if not binaries:
            self.skipTest("KALIMERA_TEST_SING_BOX не задан")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("ru.json", "zone.json", "se.json", "entry.json", "warp.json"):
                (root / name).write_text('{"version": 1, "rules": [{"domain_suffix": ["example.com"]}]}\n',
                                         encoding="utf-8")
            for binary in binaries:
                keypair = subprocess.run([binary, "generate", "reality-keypair"], capture_output=True, text=True,
                                         check=True).stdout
                private_key = next(line.split(":", 1)[1].strip() for line in keypair.splitlines()
                                   if line.startswith("PrivateKey:"))
                for warp in (False, True):
                    with self.subTest(binary=binary, warp=warp):
                        config = root / "config.json"
                        config.write_text(json.dumps(legacy(root, exit_warp_enabled=warp,
                                                            reality_fallback_private_key=private_key)),
                                          encoding="utf-8")
                        result = subprocess.run([binary, "check", "-c", str(config)],
                                                capture_output=True, text=True, timeout=60)
                        self.assertEqual(result.returncode, 0, result.stderr)


class DeployWiringTests(unittest.TestCase):
    def test_placeholders_exist_before_any_sing_box_check(self) -> None:
        defaults = SING_BOX_DEFAULTS.read_text(encoding="utf-8")
        self.assertIn('reality_fallback_entry_rule_set_path: "{{ reality_fallback_rule_set_dir }}/entry-domains.json"',
                      defaults)
        self.assertIn('reality_fallback_warp_bypass_rule_set_path: "{{ reality_fallback_rule_set_dir }}/warp-bypass.json"',
                      defaults)
        tasks = SING_BOX_TASKS.read_text(encoding="utf-8")
        placeholder = tasks.index("заготовки rule-set REALITY для entry-domain и warp-bypass")
        block = tasks[placeholder:tasks.index("\n- name:", placeholder)]
        self.assertIn('- "{{ reality_fallback_entry_rule_set_path }}"', block)
        self.assertIn('- "{{ reality_fallback_warp_bypass_rule_set_path }}"', block)
        # Заготовки ставит роль sing_box до своей проверки конфигурации; backend
        # FRONT проверяется в роли front_backend, которая идёт позже (site.yml).
        self.assertLess(placeholder, tasks.index("src: config.json.j2"))
        site = (ROOT / "playbooks" / "site.yml").read_text(encoding="utf-8")
        self.assertLess(site.index("- role: sing_box"), site.index("- role: front_backend"))
        entry_play = (ROOT / "playbooks" / "entry.yml").read_text(encoding="utf-8")
        self.assertLess(entry_play.index("role: sing_box"), entry_play.index("role: front_backend"))

    def test_strict_health_only_remarks_on_the_new_rule_sets(self) -> None:
        # 2026-12-07: одно лишнее замечание строгой проверки остановило deploy.
        # Новые проверки - check_minor (код 3 не останавливает deploy) и стоят
        # только при включённом REALITY.
        health = HEALTH.read_text(encoding="utf-8")
        for label in (ENTRY_LABEL, WARP_LABEL):
            self.assertIn(f"check_minor '{label}'", health)
            self.assertNotIn(f"check '{label}'", health)
            position = health.index(label)
            opened = health.rfind("{% if reality_fallback_enabled | default(false) | bool %}", 0, position)
            self.assertGreater(opened, health.rfind("{% endif %}", 0, opened))
        heal = SELF_HEAL.read_text(encoding="utf-8")
        line = next(line for line in heal.splitlines() if ENTRY_LABEL in line)
        self.assertIn(WARP_LABEL, line)
        after = heal[heal.index(line):]
        self.assertTrue(after.split("\n", 2)[1].strip().startswith("plan_action=domain_sync"))
        # Проверка принимает и заготовку deploy, и файл ru-domain sync.
        expression = '.version == 1 and (.rules | type == "array")'
        self.assertIn(f"jq -e '{expression}'", health)

    def test_rendered_health_runs_the_check_against_the_role_paths(self) -> None:
        text = HEALTH.read_text(encoding="utf-8")
        self.assertIn("reality_fallback_entry_rule_set_path | default('/etc/sing-box/reality/rules/entry-domains.json')",
                      text)
        self.assertIn("reality_fallback_warp_bypass_rule_set_path | default('/etc/sing-box/reality/rules/warp-bypass.json')",
                      text)

    def test_mark_list_is_installed_like_the_other_lists(self) -> None:
        tasks = OPERATIONS_TASKS.read_text(encoding="utf-8")
        self.assertIn("loop: [ru-domain, se-domain, entry-domain, proxy-domain, warp-bypass]", tasks)
        files = tasks[tasks.index('dest: "{{ awg_domain_policy_dir }}/{{ item.name }}"'):]
        self.assertIn("- {name: warp-bypass}", files[:files.index("when:")])

    def test_sing_box_check_playbook_knows_the_new_rule_sets(self) -> None:
        playbook = CHECK_PLAYBOOK.read_text(encoding="utf-8")
        self.assertEqual(playbook.count("reality_fallback_entry_rule_set_path:"), 2)
        self.assertIn("- name: entry-domains", playbook)
        self.assertIn("outbounds[2].tag == 'direct-entry'", playbook)
        fixture = (ROOT / "tests" / "tasks" / "render-sing-box-fixture.yml").read_text(encoding="utf-8")
        self.assertIn("reality_fallback_entry_rule_set_path:", fixture)


if __name__ == "__main__":
    unittest.main()
