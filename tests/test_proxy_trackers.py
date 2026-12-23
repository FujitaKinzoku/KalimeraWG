"""Команда proxy-trackers: домены трекеров и проверок адреса в proxy-domain.

Требование владельца: одной командой направить через российский прокси все
известные службы, которые проверяют адрес, считают телеметрию или ищут VPN,
чтобы они видели адрес прокси, а не адрес ENTRY. Список ведётся в репозитории,
у каждой группы есть источник, из интернета ничего не загружается.
"""

from __future__ import annotations

import io
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import jinja2

ROOT = Path(__file__).parents[1]
DATA = ROOT / "roles" / "operations" / "files" / "proxy-trackers.txt"
COMMAND = ROOT / "roles" / "operations" / "templates" / "proxy-trackers.sh.j2"
TASKS = ROOT / "roles" / "operations" / "tasks" / "main.yml"
GATEWAY = ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2"
SHELL_TOOLS = ROOT / "roles" / "terminal" / "templates" / "kalimera-shell-tools.sh.j2"
STATUS = ROOT / "roles" / "terminal" / "templates" / "kalimera-status.py.j2"
BASH = shutil.which("bash")
SHELLCHECK = shutil.which("shellcheck")

DEFAULT_GROUPS = ("ip-check", "telemetry", "max", "apps")
OPTIONAL_GROUPS = ("banks", "heavy")
DOMAIN = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
# Объёмный трафик: в группах по умолчанию его быть не должно, он оплачивается
# по трафику прокси. Суффиксы CDN и сами объёмные службы.
HEAVY_SUFFIXES = (
    "okcdn.ru", "mycdn.me", "userapi.com", "vkuser.net", "vk-cdn.net", "googlevideo.com", "ytimg.com",
    "rtbcdn.ru", "rustore.ru", "2gis.ru", "2gis.com", "strm.yandex.net",
)
HEAVY_EXACT = ("mail.ru", "yandex.net")


def parse(text: str) -> list[tuple[str, str]]:
    """Список (группа, домен) по порядку файла; ошибка формата - исключение."""
    result: list[tuple[str, str]] = []
    group = ""
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        header = re.fullmatch(r"\[([a-z-]+)\]", line)
        if header:
            group = header.group(1)
            continue
        if not group:
            raise ValueError(f"строка {number}: домен вне группы")
        result.append((group, line))
    return result


def environment() -> jinja2.Environment:
    env = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined, keep_trailing_newline=True)  # noqa: S701
    env.filters["quote"] = lambda value: shlex.quote(str(value))
    env.filters["bool"] = lambda value: str(value).lower() in ("true", "yes", "1")
    return env


def render(path: Path, **variables: object) -> str:
    return environment().from_string(path.read_text(encoding="utf-8")).render(**variables)


class DataFileTests(unittest.TestCase):
    """Файл списка: группы, источники, домены."""

    def setUp(self) -> None:
        self.text = DATA.read_text(encoding="utf-8")
        self.entries = parse(self.text)

    def test_groups_are_known_and_in_order(self) -> None:
        groups = list(dict.fromkeys(group for group, _domain in self.entries))
        self.assertEqual(groups, [*DEFAULT_GROUPS, *OPTIONAL_GROUPS])

    def test_every_group_names_its_source(self) -> None:
        # Под заголовком группы до первого домена стоит комментарий с источником.
        for group in (*DEFAULT_GROUPS, *OPTIONAL_GROUPS):
            with self.subTest(group=group):
                block = self.text[self.text.index(f"[{group}]\n") + len(group) + 3:]
                first = block.splitlines()[0]
                self.assertTrue(first.startswith("# "), first)
        for source in ("Habr, статья 1006666", "RKNHardering, коммит 6014117", "RKS Global (апрель 2026)",
                       "AppMetrica"):
            self.assertIn(source, self.text)

    def test_domains_are_valid_lowercase_and_unique(self) -> None:
        domains = [domain for _group, domain in self.entries]
        self.assertGreater(len(domains), 50)
        self.assertEqual(len(domains), len(set(domains)), [d for d in domains if domains.count(d) > 1])
        for domain in domains:
            with self.subTest(domain=domain):
                self.assertRegex(domain, DOMAIN)
                self.assertLessEqual(len(domain), 253)

    def test_groups_hold_the_agreed_domains(self) -> None:
        by_group: dict[str, list[str]] = {}
        for group, domain in self.entries:
            by_group.setdefault(group, []).append(domain)
        for domain in ("ipv4-internet.yandex.net", "ip.mail.ru", "ifconfig.me", "2ip.ru", "ipinfo.io",
                       "whoer.net", "icanhazip.com", "ipify.org"):
            self.assertIn(domain, by_group["ip-check"])
        for domain in ("startup.mobile.yandex.net", "mc.yandex.ru", "tracker-api.my.com", "tns-counter.ru"):
            self.assertIn(domain, by_group["telemetry"])
        self.assertEqual(by_group["max"], ["oneme.ru", "max.ru"])
        for domain in ("vk.com", "ok.ru", "yandex.ru", "ozon.ru", "wildberries.ru"):
            self.assertIn(domain, by_group["apps"])
        for domain in ("dzen.ru", "beeline.ru", "mos.ru"):
            self.assertIn(domain, by_group["apps"])
        # Владелец относит Rutube к объёмному трафику: группа heavy, как и у
        # client-direct (телефон открывает его напрямую).
        self.assertNotIn("rutube.ru", by_group["apps"])
        self.assertEqual(by_group["banks"], [
            "tbank.ru", "tinkoff.ru", "tbank-online.com", "tinkoffpay.com", "vtb.ru", "vtb.com", "vtb24.ru",
            "yandex-bank.net", "otpbank.ru", "mtsdengi.ru", "nspk.ru", "mirpayonline.ru", "cloudpayments.com",
            "robokassa.com", "paymaster.pro", "facct.ru", "uxfeedback.ru",
        ])
        self.assertEqual(by_group["heavy"], ["calls.okcdn.ru", "2gis.ru", "2gis.com", "mail.ru", "rutube.ru"])

    def test_live_soax_refusals_and_split_services_stay_out(self) -> None:
        # Живая проверка 2026-12-07: SOAX отказывает госсегменту и части банков
        # (код 2). Банк, которому SOAX отказывает хотя бы в одном домене (Сбер:
        # online.sberbank.ru, Альфа: alfabank.ru), не входит в список целиком:
        # иначе приложение видело бы два адреса в одной сессии. Госключ и ЕБС
        # SOAX пропускает: владелец ведёт их через прокси (группа apps).
        domains = {domain for _group, domain in self.entries}
        by_group = {domain: group for group, domain in self.entries}
        self.assertEqual((by_group.get("goskey.ru"), by_group.get("ebs.ru")), ("apps", "apps"))
        for absent in ("gosuslugi.ru", "gov.ru", "nalog.ru",
                       "sberbank.ru", "online.sberbank.ru", "sber.ru", "sbrf.ru", "sbol.ru", "sberbank.com",
                       "alfabank.ru", "alfa-bank.ru", "gazprombank.ru", "psbank.ru", "rshb.ru", "rustore.ru"):
            with self.subTest(absent=absent):
                self.assertNotIn(absent, domains)

    def test_no_names_on_shared_anycast_addresses(self) -> None:
        # Клиенты AmneziaWG идут через прокси по адресу из ответа DNS (ipset).
        # one.one.one.one отдаёт 1.1.1.1 и 1.0.0.1: с ним через платный прокси
        # пошли бы DoH устройств к 1.1.1.1, а UDP к нему при прокси без UDP
        # отклонялся бы. www.cloudflare.com стоит на общих адресах Cloudflare и
        # увёл бы в прокси чужие сайты на тех же адресах.
        domains = [domain for _group, domain in self.entries]
        for shared in ("cloudflare.com", "one.one.one.one", "cloudflare-dns.com", "dns.google", "1dot1dot1dot1.cloudflare-dns.com"):
            with self.subTest(shared=shared):
                self.assertFalse(
                    [domain for domain in domains if domain == shared or domain.endswith("." + shared)], shared
                )
        # Файл объясняет, почему: маршрут по адресу тянет за собой соседей по адресу.
        header = self.text[:self.text.index("[ip-check]")]
        self.assertIn("идут через прокси по адресу, а не по имени", header)
        self.assertIn("one.one.one.one", header)
        self.assertIn("www.cloudflare.com", header)
        self.assertIn("самое длинное совпадение имени", header)

    def test_default_groups_carry_no_heavy_traffic(self) -> None:
        # YouTube через российский домашний адрес замедляется: его адресов в списке нет.
        self.assertNotIn("googlevideo.com", self.text.replace("redirector.googlevideo.com сюда не входит", ""))
        for group, domain in self.entries:
            if group not in DEFAULT_GROUPS:
                continue
            with self.subTest(domain=domain):
                self.assertNotIn(domain, HEAVY_EXACT)
                for suffix in HEAVY_SUFFIXES:
                    self.assertFalse(domain == suffix or domain.endswith("." + suffix), (domain, suffix))


@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
class CommandTests(unittest.TestCase):
    """Поведение команды с подставной proxy-domain и настоящими файлами списков."""

    LISTS = ("ru-domain", "se-domain", "entry-domain", "proxy-domain")

    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.lists = self.root / "domain-policy"
        self.lists.mkdir()
        for name in self.LISTS:
            (self.lists / name).write_text("", encoding="utf-8")
        self.data = self.root / "proxy-trackers.txt"
        self.data.write_text(DATA.read_text(encoding="utf-8"), encoding="utf-8")
        self.log = self.root / "calls.log"
        self.log.write_text("", encoding="utf-8")
        self.fake = self.root / "proxy-domain"
        # Подставная proxy-domain повторяет то, что важно команде: add убирает домен
        # из всех списков и пишет в proxy-domain, del трогает только proxy-domain.
        # resolve ИМЯ - только для тестов: какой список действует на имя у
        # dnsmasq. Он выбирает самую длинную запись, с которой совпадает конец
        # имени, поэтому api.ipify.org в ru-domain сильнее ipify.org в proxy-domain.
        self.fake.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            f"dir={shlex.quote(str(self.lists))}\n"
            "if [[ \"$1\" == resolve ]]; then\n"
            "  best=''; best_list=none\n"
            "  for name in ru-domain se-domain entry-domain proxy-domain; do\n"
            "    while IFS= read -r entry; do\n"
            "      [[ -n \"$entry\" ]] || continue\n"
            "      if [[ \"$2\" == \"$entry\" || \"$2\" == *\".$entry\" ]] && (( ${#entry} > ${#best} )); then\n"
            "        best=\"$entry\"; best_list=\"$name\"\n"
            "      fi\n"
            "    done <\"$dir/$name\"\n"
            "  done\n"
            "  echo \"$best_list\"\n"
            "  exit 0\n"
            "fi\n"
            f"printf '%s\\n' \"$*\" >>{shlex.quote(str(self.log))}\n"
            "case \"$1\" in\n"
            "  add)\n"
            "    [[ \"${FAIL_ON:-}\" != \"$2\" ]] || { echo \"отказ $2\" >&2; exit 1; }\n"
            "    for name in ru-domain se-domain entry-domain proxy-domain; do\n"
            "      grep -Fxv -- \"$2\" \"$dir/$name\" >\"$dir/$name.new\" || true\n"
            "      mv \"$dir/$name.new\" \"$dir/$name\"\n"
            "    done\n"
            "    printf '%s\\n' \"$2\" >>\"$dir/proxy-domain\"\n"
            "    echo 'Изменение proxy-domain подготовлено; применение отложено.' ;;\n"
            "  del)\n"
            "    grep -Fxv -- \"$2\" \"$dir/proxy-domain\" >\"$dir/proxy-domain.new\" || true\n"
            "    mv \"$dir/proxy-domain.new\" \"$dir/proxy-domain\"\n"
            "    echo 'Изменение proxy-domain подготовлено; применение отложено.' ;;\n"
            "  sync) [[ -z \"${FAIL_SYNC:-}\" ]] || exit 1; echo 'Локальная доменная политика синхронизирована.' ;;\n"
            "  *) exit 2 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        self.fake.chmod(0o755)
        self.disabled = self.root / "ru-proxy.disabled"
        self.manual = self.root / "ru-proxy.manual-off"

    def script(self, enabled: bool = True, scope: str = "selected") -> Path:
        text = render(
            COMMAND,
            awg_proxy_trackers_data_path=str(self.data),
            awg_domain_policy_dir=str(self.lists),
            entry_ru_proxy_disabled_flag=str(self.disabled),
            entry_ru_proxy_manual_disabled_flag=str(self.manual),
            entry_ru_proxy_enabled=enabled,
            entry_ru_proxy_scope=scope,
        )
        self.assertIn("readonly PROXY_DOMAIN=/usr/local/sbin/proxy-domain\n", text)
        self.assertIn("readonly LOCK=/run/kalimera-proxy-trackers.lock\n", text)
        text = text.replace("[[ $EUID -eq 0 ]]", "true")
        text = text.replace("/usr/local/sbin/proxy-domain", str(self.fake))
        text = text.replace("/run/kalimera-proxy-trackers.lock", str(self.root / "lock"))
        path = self.root / f"proxy-trackers-{enabled}-{scope}"
        path.write_text(text, encoding="utf-8")
        return path

    def run_command(self, *arguments: str, enabled: bool = True, scope: str = "selected",
                    env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [BASH, str(self.script(enabled, scope)), *arguments],
            capture_output=True, text=True, timeout=60,
            env={**os.environ, "LC_ALL": "C.UTF-8", **(env or {})},
        )

    def put(self, name: str, *domains: str) -> None:
        (self.lists / name).write_text("".join(f"{domain}\n" for domain in domains), encoding="utf-8")

    def listed(self, name: str) -> list[str]:
        return (self.lists / name).read_text(encoding="utf-8").split()

    def calls(self) -> list[str]:
        return self.log.read_text(encoding="utf-8").splitlines()

    def state(self) -> dict[str, str]:
        return {name: (self.lists / name).read_text(encoding="utf-8") for name in self.LISTS}

    def defaults(self) -> list[str]:
        return [domain for group, domain in parse(DATA.read_text(encoding="utf-8")) if group in DEFAULT_GROUPS]

    def route(self, host: str) -> str:
        """Список, по которому dnsmasq направит имя: самая длинная совпавшая запись."""
        result = subprocess.run([BASH, str(self.fake), "resolve", host], capture_output=True, text=True, check=True)
        return result.stdout.strip()

    def test_fake_resolves_like_dnsmasq(self) -> None:
        self.put("proxy-domain", "ipify.org")
        self.put("ru-domain", "api.ipify.org")
        self.assertEqual(self.route("ipify.org"), "proxy-domain")
        self.assertEqual(self.route("www.ipify.org"), "proxy-domain")
        self.assertEqual(self.route("api.ipify.org"), "ru-domain")
        self.assertEqual(self.route("x.api.ipify.org"), "ru-domain")
        self.assertEqual(self.route("notipify.org"), "none")
        self.assertEqual(self.calls(), [])

    def test_more_specific_ru_domain_entry_is_moved_too(self) -> None:
        # Профиль политики ставит api.ipify.org в ru-domain, а в списке трекеров
        # стоит ipify.org. Без переноса поддомена ipify.org попал бы в
        # proxy-domain, а настоящий адрес API по-прежнему выходил бы с ENTRY.
        self.put("ru-domain", "api.ipify.org", "example.ru", "ipify.org.example.ru")
        result = self.run_command("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.route("api.ipify.org"), "proxy-domain")
        self.assertEqual(self.route("ipify.org"), "proxy-domain")
        self.assertEqual(self.listed("ru-domain"), ["example.ru", "ipify.org.example.ru"])
        self.assertIn("  api.ipify.org: перенесён из ru-domain (более точная запись для ipify.org)", result.stdout)
        self.assertIn("add api.ipify.org --defer", self.calls())
        self.assertEqual(self.calls()[-1], "sync")
        self.assertEqual(self.calls().count("sync"), 1)
        self.assertIn(f"Итог: добавлено и перенесено в proxy-domain {len(self.defaults()) + 1}, уже были там 0", result.stdout)
        # Каждое имя списка трекеров теперь уходит в прокси.
        for domain in self.defaults():
            with self.subTest(domain=domain):
                self.assertEqual(self.route(domain), "proxy-domain")

    def test_more_specific_entry_and_se_entries_follow_the_rules_of_their_list(self) -> None:
        self.put("proxy-domain", "ipify.org")
        self.put("entry-domain", "pay.ozon.ru")
        self.put("se-domain", "api.ipinfo.io")
        result = self.run_command("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        added = [call.split()[1] for call in self.calls() if call.startswith("add ")]
        self.assertNotIn("pay.ozon.ru", added)
        self.assertNotIn("api.ipinfo.io", added)
        self.assertEqual(self.route("pay.ozon.ru"), "entry-domain")
        self.assertEqual(self.route("api.ipinfo.io"), "se-domain")
        self.assertIn(
            "  пропущен pay.ozon.ru: более точная запись для ozon.ru в entry-domain, прямой выход с ENTRY. "
            "Перенести: proxy-domain add pay.ozon.ru или proxy-trackers apply --banks",
            result.stdout,
        )
        self.assertIn(
            "  пропущен api.ipinfo.io: более точная запись для ipinfo.io в se-domain, всегда через EXIT; "
            "она действует вместо правила для ipinfo.io. Если нужен прокси: proxy-domain add api.ipinfo.io",
            result.stdout,
        )
        self.assertRegex(result.stdout, r"уже были там 1, пропущено 2\.")
        banks = self.run_command("apply", "--banks", "--dry-run")
        self.assertIn("  pay.ozon.ru: перенесён из entry-domain (более точная запись для ozon.ru)", banks.stdout)
        self.assertNotIn("api.ipinfo.io: перенесён", banks.stdout)
        real = self.run_command("apply", "--banks")
        self.assertEqual(real.returncode, 0, real.stderr)
        self.assertEqual(self.route("pay.ozon.ru"), "proxy-domain")
        self.assertEqual(self.route("api.ipinfo.io"), "se-domain")

    def test_more_specific_entries_of_unselected_groups_stay(self) -> None:
        # Поддомен банка в ru-domain без --banks не трогается, как и сам банк.
        self.put("ru-domain", "api.tbank.ru", "maps.2gis.ru")
        result = self.run_command("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.listed("ru-domain"), ["api.tbank.ru", "maps.2gis.ru"])
        heavy = self.run_command("apply", "--heavy")
        self.assertIn("  maps.2gis.ru: перенесён из ru-domain (более точная запись для 2gis.ru)", heavy.stdout)
        self.assertEqual(self.listed("ru-domain"), ["api.tbank.ru"])

    def test_list_shows_more_specific_entries_under_their_domain(self) -> None:
        self.put("proxy-domain", "ipify.org")
        self.put("ru-domain", "api.ipify.org")
        self.put("se-domain", "api.ipinfo.io")
        before = self.state()
        result = self.run_command("list")
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        row = next(index for index, line in enumerate(lines) if line.split()[:1] == ["ipify.org"])
        self.assertEqual(lines[row].split(None, 2)[1:], ["ip-check", "proxy-domain"])
        self.assertEqual(lines[row + 1].split(None, 2), ["api.ipify.org", "ip-check", "ru-domain, точнее чем ipify.org"])
        info = next(line for line in lines if line.startswith("api.ipinfo.io "))
        self.assertEqual(info.split(None, 2)[1:], ["ip-check", "se-domain, точнее чем ipinfo.io"])
        # Столбцы остаются на месте: строки поддоменов той же ширины.
        self.assertEqual(lines[row].index("ip-check"), lines[row + 1].index("ip-check"))
        self.assertIn("Более точных записей в других списках: 2.", result.stdout)
        self.assertEqual((self.state(), self.calls()), (before, []))

    def test_apply_adds_default_groups_moves_ru_domain_and_syncs_once(self) -> None:
        self.put("ru-domain", "yandex.ru", "example.ru")
        self.put("proxy-domain", "2ip.ru", "example.net")
        result = self.run_command("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        # Каждое изменение отложено, политика применяется одним sync в конце.
        self.assertEqual(calls[-1], "sync")
        self.assertEqual(calls.count("sync"), 1)
        self.assertTrue(all(call.startswith("add ") and call.endswith(" --defer") for call in calls[:-1]), calls)
        defaults = self.defaults()
        self.assertEqual(sorted(call.split()[1] for call in calls[:-1]), sorted(set(defaults) - {"2ip.ru"}))
        # ru-domain в области selected выходит напрямую с ENTRY: домен переносится.
        self.assertNotIn("yandex.ru", self.listed("ru-domain"))
        self.assertIn("example.ru", self.listed("ru-domain"))
        self.assertIn("  yandex.ru: перенесён из ru-domain", result.stdout)
        self.assertIn("  mc.yandex.ru: добавлен", result.stdout)
        self.assertEqual(set(self.listed("proxy-domain")), {*defaults, "example.net"})
        # Группы по флагам не тронуты.
        self.assertNotIn("tbank.ru", self.listed("proxy-domain"))
        self.assertNotIn("2gis.ru", self.listed("proxy-domain"))
        self.assertIn(
            f"Итог: добавлено и перенесено в proxy-domain {len(defaults) - 1}, уже были там 1, пропущено 0.",
            result.stdout,
        )
        self.assertIn("Клиенты AmneziaWG пойдут через прокси после нового DNS-запроса", result.stdout)
        self.assertNotIn("Область RU-прокси all", result.stdout)

    def test_entry_domain_moves_only_with_banks_and_se_domain_is_skipped(self) -> None:
        self.put("entry-domain", "tbank.ru", "ozon.ru")
        self.put("se-domain", "ifconfig.me")
        result = self.run_command("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        added = [call.split()[1] for call in self.calls() if call.startswith("add ")]
        self.assertNotIn("ozon.ru", added)
        self.assertNotIn("ifconfig.me", added)
        self.assertEqual(self.listed("entry-domain"), ["tbank.ru", "ozon.ru"])
        self.assertEqual(self.listed("se-domain"), ["ifconfig.me"])
        self.assertIn(
            "  пропущен ozon.ru: в entry-domain, прямой выход с ENTRY. "
            "Перенести: proxy-domain add ozon.ru или proxy-trackers apply --banks",
            result.stdout,
        )
        self.assertIn(
            "  пропущен ifconfig.me: в se-domain, всегда через EXIT. Если нужен прокси: proxy-domain add ifconfig.me",
            result.stdout,
        )
        self.assertRegex(result.stdout, r"уже были там 0, пропущено 2\.")
        # С --banks переносятся и банки, и остальные домены из entry-domain.
        self.log.write_text("", encoding="utf-8")
        banks = self.run_command("apply", "--banks")
        self.assertEqual(banks.returncode, 0, banks.stderr)
        self.assertEqual(self.listed("entry-domain"), [])
        self.assertIn("  tbank.ru: перенесён из entry-domain", banks.stdout)
        self.assertIn("  ozon.ru: перенесён из entry-domain", banks.stdout)
        self.assertIn("tinkoff.ru", self.listed("proxy-domain"))
        self.assertEqual(self.listed("se-domain"), ["ifconfig.me"])
        self.assertRegex(banks.stdout, r"пропущено 1\.")
        self.assertEqual(self.calls().count("sync"), 1)

    def test_parent_rule_counts_like_the_domain_itself(self) -> None:
        # Правило списка действует на поддомены: mc.yandex.ru подчиняется yandex.ru.
        self.put("entry-domain", "yandex.ru")
        self.put("se-domain", "mail.ru")
        self.put("proxy-domain", "amazonaws.com")
        result = self.run_command("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            "  пропущен mc.yandex.ru: yandex.ru в entry-domain, прямой выход с ENTRY. "
            "Перенести: proxy-domain add mc.yandex.ru или proxy-trackers apply --banks",
            result.stdout,
        )
        self.assertIn("  пропущен ip.mail.ru: mail.ru в se-domain, всегда через EXIT.", result.stdout)
        self.assertIn(
            "  checkip.amazonaws.com: добавлен (уже шёл через прокси по правилу для amazonaws.com)", result.stdout
        )
        self.assertEqual(self.listed("se-domain"), ["mail.ru"])
        self.assertNotIn("mc.yandex.ru", self.listed("proxy-domain"))
        banks = self.run_command("apply", "--banks")
        self.assertIn("  mc.yandex.ru: добавлен (действовало правило entry-domain для yandex.ru)", banks.stdout)

    def test_dry_run_changes_nothing_and_shows_the_same_plan(self) -> None:
        self.put("ru-domain", "yandex.ru")
        self.put("entry-domain", "sberbank.ru")
        self.put("se-domain", "ifconfig.me")
        before = self.state()
        dry = self.run_command("apply", "--dry-run", "--banks", "--heavy")
        self.assertEqual(dry.returncode, 0, dry.stderr)
        self.assertEqual(self.state(), before)
        self.assertEqual(self.calls(), [])
        self.assertIn("Пробный запуск: списки не изменены.", dry.stdout)
        self.assertRegex(dry.stdout, r"\nБудет: добавлено и перенесено в proxy-domain \d+, уже были там 0, пропущено 1\.\n")
        self.assertNotIn("Клиенты AmneziaWG", dry.stdout)
        real = self.run_command("apply", "--banks", "--heavy")
        self.assertEqual(real.returncode, 0, real.stderr)

        def plan(text: str) -> list[str]:
            return [line for line in text.splitlines() if line.startswith("  ")]

        self.assertEqual(plan(dry.stdout), plan(real.stdout))
        self.assertIn("2gis.ru", self.listed("proxy-domain"))

    def test_remove_takes_out_only_domains_of_the_list(self) -> None:
        self.put("proxy-domain", "2ip.ru", "vk.com", "example.net", "2gis.ru")
        self.put("ru-domain", "yandex.ru")
        result = self.run_command("remove")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["del 2ip.ru --defer", "del vk.com --defer", "sync"])
        # Домены вне списка и группы без флага остаются; другие списки не тронуты.
        self.assertEqual(self.listed("proxy-domain"), ["example.net", "2gis.ru"])
        self.assertEqual(self.listed("ru-domain"), ["yandex.ru"])
        self.assertIn(f"Итог: убрано из proxy-domain 2, не было там {len(self.defaults()) - 2}.", result.stdout)
        self.assertIn("ru-domain add ДОМЕН", result.stdout)
        heavy = self.run_command("remove", "--heavy", "--dry-run")
        self.assertEqual(heavy.returncode, 0, heavy.stderr)
        self.assertIn("  2gis.ru: убран из proxy-domain", heavy.stdout)
        self.assertEqual(self.listed("proxy-domain"), ["example.net", "2gis.ru"])
        self.run_command("remove", "--heavy")
        self.assertEqual(self.listed("proxy-domain"), ["example.net"])

    def test_remove_banks_names_entry_domain_where_banks_were(self) -> None:
        # Профиль политики ставит банки в entry-domain. После apply --banks и
        # remove --banks банк не стоит ни в одном списке и теряет прямой выход с
        # ENTRY: подсказка называет entry-domain add, а не только ru-domain add.
        self.put("entry-domain", "tbank.ru", "vtb.ru")
        self.assertEqual(self.run_command("apply", "--banks").returncode, 0)
        self.assertEqual(self.listed("entry-domain"), [])
        result = self.run_command("remove", "--banks")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ru-domain add ДОМЕН", result.stdout)
        self.assertIn("банки обычно стоят в entry-domain", result.stdout)
        for bank in [domain for group, domain in parse(DATA.read_text(encoding="utf-8")) if group == "banks"]:
            self.assertIn(f"\n  entry-domain add {bank}\n", result.stdout)
        # Без банков подсказки про entry-domain нет.
        self.run_command("apply")
        plain = self.run_command("remove")
        self.assertNotIn("entry-domain add", plain.stdout)

    def test_remove_reports_more_specific_entries_left_in_proxy_domain(self) -> None:
        self.put("ru-domain", "api.ipify.org")
        self.assertEqual(self.run_command("apply").returncode, 0)
        self.assertIn("api.ipify.org", self.listed("proxy-domain"))
        result = self.run_command("remove")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.listed("proxy-domain"), ["api.ipify.org"])
        self.assertIn("В proxy-domain остаются более точные записи этих доменов: api.ipify.org.", result.stdout)
        self.assertIn("proxy-domain del ДОМЕН", result.stdout)

    def test_nothing_to_do_means_no_sync(self) -> None:
        self.put("proxy-domain", *self.defaults())
        result = self.run_command("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), [])
        self.assertIn(f"уже были там {len(self.defaults())}, пропущено 0.", result.stdout)
        self.assertNotIn("Клиенты AmneziaWG", result.stdout)
        self.put("proxy-domain", "example.net")
        self.assertEqual(self.run_command("remove").returncode, 0)
        self.assertEqual(self.calls(), [])

    def test_without_the_proxy_apply_is_refused_but_list_and_remove_work(self) -> None:
        self.put("proxy-domain", "2ip.ru")
        before = self.state()
        refused = self.run_command("apply", enabled=False)
        self.assertEqual(refused.returncode, 1)
        self.assertIn("RU-прокси не включён", refused.stderr)
        self.assertIn("kalimera-deploy --resume --enable-ru-proxy", refused.stderr)
        self.assertEqual((self.state(), self.calls()), (before, []))
        listing = self.run_command("list", enabled=False)
        self.assertEqual(listing.returncode, 0, listing.stderr)
        self.assertIn("RU-прокси не включён: kalimera-deploy --resume --enable-ru-proxy", listing.stdout)
        removed = self.run_command("remove", enabled=False)
        self.assertEqual(removed.returncode, 0, removed.stderr)
        self.assertEqual(self.listed("proxy-domain"), [])

    def test_area_all_and_disabled_proxy_are_explained(self) -> None:
        result = self.run_command("apply", scope="all")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Область RU-прокси all", result.stdout)
        self.assertIn("Вреда от списка нет", result.stdout)
        self.disabled.write_text("", encoding="utf-8")
        self.put("proxy-domain")
        off = self.run_command("apply")
        self.assertIn("RU-прокси сейчас выключен (ru-proxy status)", off.stdout)
        self.assertNotIn("Область RU-прокси all", off.stdout)

    def test_list_shows_group_and_place_of_every_domain(self) -> None:
        self.put("proxy-domain", "2ip.ru")
        self.put("ru-domain", "yandex.ru")
        self.put("entry-domain", "vtb.ru")
        self.put("se-domain", "mail.ru")
        before = self.state()
        for arguments in ((), ("list",)):
            result = self.run_command(*arguments)
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = result.stdout.splitlines()
            self.assertEqual(lines[0].split(), ["ДОМЕН", "ГРУППА", "СЕЙЧАС"])
            self.assertRegex(lines[1], r"^-+  -{9}  -+$")
            # Заголовки стоят над своими столбцами.
            self.assertEqual(lines[0].index("ГРУППА"), lines[1].index(" -") + 1)
            rows = {line.split()[0]: line.split(None, 2)[1:] for line in lines[2:] if line and "  " in line}
            self.assertEqual(rows["2ip.ru"], ["ip-check", "proxy-domain"])
            self.assertEqual(rows["yandex.ru"], ["apps", "ru-domain"])
            self.assertEqual(rows["mc.yandex.ru"], ["telemetry", "ru-domain через yandex.ru"])
            self.assertEqual(rows["vtb.ru"], ["banks", "entry-domain"])
            self.assertEqual(rows["ip.mail.ru"], ["ip-check", "se-domain через mail.ru"])
            self.assertEqual(rows["ifconfig.me"], ["ip-check", "нет ни в одном списке"])
            total = len(parse(DATA.read_text(encoding="utf-8")))
            self.assertEqual(len(rows), total)
            self.assertIn("Группы banks и heavy применяются только с флагами --banks и --heavy.", result.stdout)
            self.assertRegex(result.stdout, rf"Итог: доменов {total}; через прокси 1, в других списках \d+, ни в одном списке \d+\.")
        self.assertEqual((self.state(), self.calls()), (before, []))

    def test_list_is_a_table_for_the_terminal_renderer(self) -> None:
        import test_status_screen as screen

        self.put("proxy-domain", "2ip.ru")
        output = self.run_command("list").stdout
        server = screen.Server("entry")
        ui = server.namespace["KalimeraUi"](io.StringIO(), fancy=False, width=99)
        text = "\n".join(server.namespace["render_text"](ui, "домены трекеров", output.split("\n")))
        self.assertRegex(text, r"Домен +Группа +Сейчас")
        self.assertRegex(text, r"2ip\.ru +ip-check +proxy-domain")
        self.assertRegex(text, r"ifconfig\.me +ip-check +нет ни в одном списке")
        self.assertIn("┌", text)

    def test_wrong_arguments_are_refused_before_any_change(self) -> None:
        for arguments in (
            ("apply", "--banks", "--banks"),
            ("apply", "--dry-run", "--dry-run"),
            ("apply", "--all"),
            ("apply", "vk.com"),
            ("remove", "--heavy", "--heavy"),
            ("list", "--banks"),
            ("add", "vk.com"),
            ("--help", "extra"),
        ):
            with self.subTest(arguments=arguments):
                result = self.run_command(*arguments)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn("Использование: proxy-trackers", result.stderr)
        self.assertEqual(self.calls(), [])
        helped = self.run_command("--help")
        self.assertEqual(helped.returncode, 0)
        self.assertIn("apply [--banks] [--heavy] [--dry-run]", helped.stdout)

    def test_broken_list_stops_the_command(self) -> None:
        original = DATA.read_text(encoding="utf-8")
        for broken, message in (
            (original + "\n[unknown]\nexample.ru\n", "неизвестная группа [unknown]"),
            (original + "\n[apps]\nvk.com\n", "vk.com уже есть в группе apps"),
            (original + "\nexample..ru\n", "ожидался домен внутри группы"),
            ("example.ru\n" + original, "ожидался домен внутри группы"),
        ):
            with self.subTest(message=message):
                self.data.write_text(broken, encoding="utf-8")
                result = self.run_command("apply")
                self.assertEqual(result.returncode, 1)
                self.assertIn(message, result.stderr)
        self.assertEqual(self.calls(), [])
        self.data.unlink()
        missing = self.run_command("list")
        self.assertEqual(missing.returncode, 1)
        self.assertIn("Файл списка не найден", missing.stderr)

    def test_failed_change_stops_but_applies_what_was_done(self) -> None:
        result = self.run_command("apply", env={"FAIL_ON": "ip.mail.ru"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("proxy-domain не принял ip.mail.ru", result.stderr)
        calls = self.calls()
        self.assertEqual(calls[-1], "sync")
        self.assertEqual([call.split()[1] for call in calls[:-1]][-1], "ip.mail.ru")
        self.assertEqual(self.listed("proxy-domain"), ["ipv4-internet.yandex.net", "ipv6-internet.yandex.net"])
        self.log.write_text("", encoding="utf-8")
        sync = self.run_command("apply", env={"FAIL_SYNC": "1"})
        self.assertEqual(sync.returncode, 1)
        self.assertIn("proxy-domain sync завершился с ошибкой", sync.stderr)

    def test_second_run_waits_for_nobody(self) -> None:
        # Одновременный второй запуск отказывает сразу, а не ждёт.
        lock = self.root / "lock"
        holder = subprocess.Popen([BASH, "-c", f"exec 8>{shlex.quote(str(lock))}; flock 8; sleep 5"])
        self.addCleanup(holder.wait)
        self.addCleanup(holder.kill)
        for _attempt in range(50):
            probe = subprocess.run(["flock", "-n", str(lock), "true"], check=False)
            if probe.returncode != 0:
                break
            subprocess.run(["sleep", "0.1"], check=False)
        result = self.run_command("apply")
        self.assertEqual(result.returncode, 1)
        self.assertIn("уже выполняется", result.stderr)
        self.assertEqual(self.calls(), [])

    @unittest.skipIf(SHELLCHECK is None, "нужен shellcheck")
    def test_rendered_command_passes_shellcheck(self) -> None:
        for enabled in (True, False):
            text = render(COMMAND, entry_ru_proxy_enabled=enabled, entry_ru_proxy_scope="selected")
            path = self.root / f"rendered-{enabled}"
            path.write_text(text, encoding="utf-8")
            result = subprocess.run([SHELLCHECK, "-s", "bash", str(path)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout)


@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
class GatewayTests(unittest.TestCase):
    """Шлюз администратора пропускает только точные формы proxy-trackers и soax-auto."""

    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        deploy = self.repo / "deploy"
        deploy.write_text('#!/usr/bin/env bash\nprintf "deploy %s\\n" "$*"\n', encoding="utf-8")
        deploy.chmod(0o755)
        for name in ("proxy-trackers", "soax-auto"):
            fake = self.root / name
            fake.write_text(f'#!/usr/bin/env bash\nprintf "{name} %s\\n" "$*"\n', encoding="utf-8")
            fake.chmod(0o755)

    def run_gateway(self, *arguments: str, installed: bool = True,
                    tier: str = "open") -> subprocess.CompletedProcess[str]:
        text = render(
            GATEWAY,
            awg_node_role="entry",
            security_controller_repo_path=str(self.repo),
            security_admin_command_tier=tier,
            security_admin_password_command_path="/usr/local/libexec/kalimera-admin-password",
        )
        text = text.replace("[[ $EUID -eq 0 ]]", "true")
        for name in ("proxy-trackers", "soax-auto"):
            self.assertIn(f"executable=/usr/local/sbin/{name}\n", text)
            target = self.root / (name if installed else f"missing-{name}")
            text = text.replace(f"executable=/usr/local/sbin/{name}\n", f"executable={target}\n")
        path = self.root / "gateway"
        path.write_text(text, encoding="utf-8")
        return subprocess.run([BASH, str(path), *arguments], capture_output=True, text=True, timeout=30)

    def assert_needs_password(self, *arguments: str) -> None:
        """Изменение: под именем без пароля шлюз называет команду с паролем и ничего не запускает."""
        refused = self.run_gateway(*arguments)
        self.assertEqual((refused.returncode, refused.stdout), (2, ""), refused.stderr)
        self.assertIn("только с паролем sudo", refused.stderr)
        self.assertIn("/usr/local/libexec/kalimera-admin-password " + " ".join(arguments), refused.stderr)

    def test_proxy_trackers_forms(self) -> None:
        # Список, проверка и пробный запуск идут без пароля; перенос доменов в
        # proxy-domain и обратно меняет списки и выполняется с паролем sudo.
        changes = (("apply",), ("remove",), ("remove", "--heavy", "--banks"))
        for arguments in (
            (), ("list",), ("--help",), ("apply",), ("remove",), ("apply", "--dry-run"),
            ("apply", "--banks", "--heavy", "--dry-run"), ("remove", "--heavy", "--banks"),
            ("apply", "--dry-run", "--banks"),
        ):
            with self.subTest(arguments=arguments):
                if arguments in changes:
                    self.assert_needs_password("proxy-trackers", *arguments)
                result = self.run_gateway("proxy-trackers", *arguments,
                                          tier="password" if arguments in changes else "open")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), " ".join(("proxy-trackers", *arguments)).strip())
        for arguments in (
            ("apply", "--banks", "--banks"), ("apply", "--dry-run", "--dry-run"), ("apply", "--all"),
            ("apply", "vk.com"), ("list", "--banks"), ("list", "extra"), ("add", "vk.com"),
            ("apply", "--banks=1"), ("apply", ""), ("--dry-run",), ("remove", "--heavy", "x"),
            ("apply", "--banks", "--heavy", "--dry-run", "--banks"),
        ):
            with self.subTest(arguments=arguments):
                result = self.run_gateway("proxy-trackers", *arguments)
                self.assertEqual((result.returncode, result.stdout), (2, ""), result.stderr)
                self.assertIn("Разрешено: proxy-trackers list", result.stderr)
        missing = self.run_gateway("proxy-trackers", "list", installed=False)
        self.assertEqual(missing.returncode, 127)
        self.assertIn("не установлена", missing.stderr)

    def test_soax_auto_forms(self) -> None:
        # Подстройка и смена адреса SOAX - изменения: с паролем sudo.
        changes = (("run",), ("rotate",))
        for arguments in (
            (), ("status",), ("run",), ("rotate",), ("locations",), ("balance",), ("balance", "--refresh"),
            ("locations", "--region", "moscow"), ("locations", "--region", "RU-MOW", "--city", "moscow_1.a"),
        ):
            with self.subTest(arguments=arguments):
                if arguments in changes:
                    self.assert_needs_password("soax-auto", *arguments)
                result = self.run_gateway("soax-auto", *arguments, tier="password" if arguments in changes else "open")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), " ".join(("soax-auto", *arguments)).strip())
        for arguments in (
            ("tick",), ("ready",), ("choose-login",), ("choose-login", "--disable"), ("status", "--json"), ("run", "now"), ("locations", "--city", "moscow"),
            ("locations", "--region"), ("locations", "--region", "a b"), ("locations", "--region", "x;id"),
            ("locations", "--region", "a" * 65), ("locations", "--region", ""),
            ("locations", "--region", "moscow", "--city"), ("locations", "--region", "m", "--isp", "x"),
            ("locations", "--region", "m", "--city", "c", "extra"), ("--config", "/tmp/x"), ("status", "status"),
            # Служебные формы баланса вызывают экран kalimera и cascade-check сами, от root.
            ("balance", "--json"), ("balance", "--report"), ("balance", "foo"), ("balance", "--refresh", "--json"),
            ("balance", "--refresh", "--refresh"), ("--refresh",), ("refresh",),
        ):
            with self.subTest(arguments=arguments):
                result = self.run_gateway("soax-auto", *arguments)
                self.assertEqual((result.returncode, result.stdout), (2, ""), result.stderr)
                self.assertIn("Разрешено: soax-auto status, run, rotate, balance [--refresh], locations", result.stderr)
        missing = self.run_gateway("soax-auto", installed=False)
        self.assertEqual(missing.returncode, 127)
        self.assertIn("kalimera-deploy --resume --enable-soax-auto", missing.stderr)

    def test_deploy_accepts_the_soax_switches_alone_and_combined(self) -> None:
        # Переключение функции - изменение каскада: раньше оно шло без пароля,
        # теперь шлюз выполняет его под именем с паролем sudo.
        for arguments in (
            ("--resume", "--enable-soax-auto"),
            ("--resume", "--disable-soax-auto"),
            ("--resume", "--enable-ru-proxy", "--enable-soax-auto"),
            ("--resume", "--enable-soax-auto", "--enable-exit-warp"),
        ):
            with self.subTest(arguments=arguments):
                self.assert_needs_password("kalimera-deploy", *arguments)
                result = self.run_gateway("kalimera-deploy", *arguments, tier="password")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "deploy " + " ".join(arguments))
        refused = self.run_gateway("kalimera-deploy", "--resume", "--enable-soax-auto", "--update-xray")
        self.assertEqual(refused.returncode, 2)
        self.assertIn("--enable-soax-auto, --disable-soax-auto", refused.stderr)


PROFILE = ROOT / "scripts" / "apply-policy-profile.sh"

# Подставные команды списков для профиля политики: add убирает значение из всех
# доменных списков и пишет в свой, как настоящая awg-domain-admin.
FAKE_LIST_COMMAND = """#!/usr/bin/env bash
set -euo pipefail
dir={dir}
name="$(basename "$0")"
file="$dir/$name"
touch "$file"
if [[ "${{!#}}" == --defer ]]; then
    set -- "${{@:1:$(($# - 1))}}"
fi
case "$1" in
    list) cat "$file" ;;
    clear) : >"$file" ;;
    sync|apply) ;;
    add)
        if [[ "$name" != ru-direct-ports ]]; then
            for other in ru-domain se-domain entry-domain proxy-domain; do
                touch "$dir/$other"
                grep -Fxv -- "$2" "$dir/$other" >"$dir/$other.new" || true
                mv "$dir/$other.new" "$dir/$other"
            done
        fi
        printf '%s\\n' "$2" >>"$file"
        ;;
    *) exit 2 ;;
esac
"""


@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
class PolicyProfileTests(unittest.TestCase):
    """Профиль политики не забирает домены из proxy-domain.

    Раньше повторный apply-policy-profile.sh --merge переносил 2ip.ru, ifconfig.me
    и другие проверки адреса из proxy-domain обратно в ru-domain: add переносит
    домен между списками. А api.ipify.org в ru-domain действовал бы вместо
    ipify.org в proxy-domain. Так профиль отменял proxy-trackers apply.
    """

    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.lists = self.root / "lists"
        self.lists.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name in ("ru-domain", "se-domain", "entry-domain", "proxy-domain", "ru-direct-ports"):
            tool = self.bin / name
            tool.write_text(FAKE_LIST_COMMAND.format(dir=shlex.quote(str(self.lists))), encoding="utf-8")
            tool.chmod(0o755)
            (self.lists / name).write_text("", encoding="utf-8")
        health = self.bin / "awg-health"
        health.write_text("#!/usr/bin/env bash\necho 'awg-health: OK'\n", encoding="utf-8")
        health.chmod(0o755)
        text = PROFILE.read_text(encoding="utf-8")
        self.assertIn("[[ $EUID -eq 0 ]] || {", text)
        self.assertIn("mktemp -d /run/awg-policy-profile.XXXXXX", text)
        text = text.replace("[[ $EUID -eq 0 ]] || {", "true || {", 1)
        text = text.replace("/run/awg-policy-profile.XXXXXX", str(self.root / "snapshot.XXXXXX"))
        self.script = self.root / "apply-policy-profile.sh"
        self.script.write_text(text, encoding="utf-8")

    def put(self, name: str, *values: str) -> None:
        (self.lists / name).write_text("".join(f"{value}\n" for value in values), encoding="utf-8")

    def listed(self, name: str) -> list[str]:
        return (self.lists / name).read_text(encoding="utf-8").split()

    def run_profile(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [BASH, str(self.script), *arguments], capture_output=True, text=True, timeout=60,
            env={**os.environ, "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}", "LC_ALL": "C.UTF-8"},
        )

    def check_proxy_domain_is_kept(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # proxy-domain не изменился ни на одну запись.
        self.assertEqual(self.listed("proxy-domain"), ["ifconfig.me", "ipify.org", "sberbank.ru", "my.example"])
        for value in ("ifconfig.me", "api.ipify.org"):
            self.assertNotIn(value, self.listed("ru-domain"))
        self.assertEqual(self.listed("entry-domain"), [])
        self.assertIn(
            "Пропущено: ifconfig.me → ru-domain: домен в proxy-domain, профиль его оттуда не забирает. "
            "Перенести вручную: ru-domain add ifconfig.me",
            result.stdout,
        )
        self.assertIn(
            "Пропущено: api.ipify.org → ru-domain: ipify.org в proxy-domain, а более точная запись увела бы "
            "домен мимо прокси. Добавить вручную: ru-domain add api.ipify.org",
            result.stdout,
        )
        self.assertIn("Пропущено: sberbank.ru → entry-domain: домен в proxy-domain", result.stdout)
        self.assertIn("Пропущено: online.sberbank.ru → entry-domain: sberbank.ru в proxy-domain", result.stdout)
        # Остальные значения профиля добавлены как раньше.
        for value in ("2ip.ru", "2ip.io", "whoer.net", "okx.com"):
            self.assertIn(value, self.listed("ru-domain"))
        self.assertIn("22", self.listed("ru-direct-ports"))

    def test_merge_skips_values_routed_through_the_proxy(self) -> None:
        self.put("proxy-domain", "ifconfig.me", "ipify.org", "sberbank.ru", "my.example")
        self.put("ru-domain", "example.ru", "whoer.net")
        result = self.run_profile("--merge")
        self.check_proxy_domain_is_kept(result)
        self.assertIn("example.ru", self.listed("ru-domain"))
        self.assertIn("Уже настроено: whoer.net → ru-domain", result.stdout)

    def test_replace_clears_other_lists_but_not_proxy_domain(self) -> None:
        self.put("proxy-domain", "ifconfig.me", "ipify.org", "sberbank.ru", "my.example")
        self.put("ru-domain", "example.ru")
        self.put("se-domain", "example.com")
        result = self.run_profile("--replace")
        self.check_proxy_domain_is_kept(result)
        self.assertNotIn("example.ru", self.listed("ru-domain"))
        self.assertEqual(self.listed("se-domain"), [])

    def test_without_proxy_entries_the_profile_is_unchanged(self) -> None:
        result = self.run_profile()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("Пропущено", result.stdout)
        self.assertIn("api.ipify.org", self.listed("ru-domain"))
        self.assertIn("ifconfig.me", self.listed("ru-domain"))
        self.assertEqual(self.listed("entry-domain"), ["online.sberbank.ru", "sberbank.ru"])


class WiringTests(unittest.TestCase):
    def test_entry_installs_the_command_and_the_list(self) -> None:
        tasks = TASKS.read_text(encoding="utf-8")
        block = tasks[tasks.index("# --- Домены трекеров и проверок адреса: команда proxy-trackers ---"):]
        block = block[:block.index("# --- Домены «напрямую с телефона»")]
        self.assertIn("    src: proxy-trackers.txt\n", block)
        self.assertIn("    dest: \"{{ awg_proxy_trackers_data_path | default('/etc/kalimera/proxy-trackers.txt') }}\"\n", block)
        self.assertIn("    src: proxy-trackers.sh.j2\n    dest: /usr/local/sbin/proxy-trackers\n", block)
        self.assertEqual(block.count("  when: awg_node_role == 'entry'\n"), 3)
        command = COMMAND.read_text(encoding="utf-8")
        self.assertIn("awg_proxy_trackers_data_path | default('/etc/kalimera/proxy-trackers.txt')", command)
        # Список не загружается из интернета.
        for tool in ("curl", "wget", "urllib"):
            self.assertNotIn(tool, command)

    def test_shell_and_catalogue_know_the_commands_on_entry(self) -> None:
        tools = SHELL_TOOLS.read_text(encoding="utf-8")
        entry = tools[tools.index("{% if awg_node_role | default('') == 'entry' %}"):]
        entry = entry[:entry.index("{% endif %}")]
        for name in ("proxy-trackers", "soax-auto"):
            self.assertIn(f"    function {name} {{ _kalimera_admin {name} \"$@\"; }}\n", entry)
        status = STATUS.read_text(encoding="utf-8")
        for command in ("proxy-trackers list", "proxy-trackers apply [--banks] [--heavy]",
                        "proxy-trackers remove [--banks] [--heavy]", "soax-auto status", "soax-auto run",
                        "soax-auto rotate", "soax-auto locations [--region КОД]", "--enable-soax-auto | --disable-…"):
            self.assertIn(f'("{command}", ', status)
        self.assertIn('("soax-auto", "Автонастройка SOAX", "f", "soax_auto", "proxy", ("entry",), True),', status)
        # Автонастройка SOAX считается включённой только вместе с RU-прокси.
        self.assertIn(
            '"soax_auto": {{ \'True\' if ((entry_soax_auto_enabled | default(false) | bool) and '
            '(entry_ru_proxy_enabled | default(false) | bool)) else \'False\' }},',
            status,
        )
        self.assertIn('("ru-proxy traffic [--hosts] [--top N]", ', status)

    def test_docs_describe_the_command(self) -> None:
        guide = (ROOT / "docs" / "interactive-deploy.md").read_text(encoding="utf-8")
        for phrase in ("proxy-trackers apply", "proxy-trackers list", "proxy-trackers remove", "--banks", "--heavy",
                       "--dry-run", "roles/operations/files/proxy-trackers.txt"):
            self.assertIn(phrase, guide)
        for readme in ("README.md", "README.en.md"):
            self.assertIn("`proxy-trackers apply`", (ROOT / readme).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
