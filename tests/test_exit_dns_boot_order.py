"""Порядок загрузки EXIT: Unbound не замыкает кольцо с туннелем до ENTRY.

Пакетный awg-quick@.service запускается после nss-lookup.target, пакетный
unbound.service - до неё (Before=nss-lookup.target). Drop-in, который ставил
Unbound после awg-quick@awg3, замыкал кольцо unbound → awg-quick →
nss-lookup.target → unbound. systemd при загрузке разрывал его, выбрасывая
один из запусков: третий EXIT после перезагрузки остался без туннеля и DNS,
хотя awg-quick@awg3 был включён и в журнале загрузки о нём не было ни строки.
"""

from __future__ import annotations

import ipaddress
import unittest
from pathlib import Path

import jinja2

ROOT = Path(__file__).parents[1]
TEMPLATES = ROOT / "roles" / "exit_dns" / "templates"
DROPIN = TEMPLATES / "90-awg-recursive.service.conf.j2"
CONFIG = TEMPLATES / "90-awg-recursive.conf.j2"

# Порядок из пакетов Ubuntu 24.04, которого нет в проекте: «юнит → после чего».
# Before= в пакете записан здесь как After= у второго юнита.
PACKAGE_AFTER: dict[str, set[str]] = {
    # amneziawg-tools: After=network-online.target nss-lookup.target
    "awg-quick@awg3.service": {"network-online.target", "nss-lookup.target"},
    # unbound: Before=nss-lookup.target
    "nss-lookup.target": {"unbound.service"},
    "unbound.service": {"network.target"},
}


def environment() -> jinja2.Environment:
    # Ansible отдаёт шаблоны с trim_blocks.
    env = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined, keep_trailing_newline=True)  # noqa: S701
    env.filters["bool"] = lambda value: str(value).lower() in ("true", "yes", "1")

    def ipaddr(value: str, query: str) -> str:
        interface = ipaddress.ip_interface(value)
        return str(interface.ip) if query == "address" else str(interface.network)

    env.filters["ansible.utils.ipaddr"] = ipaddr
    return env


def render_dropin(transit: bool) -> str:
    return environment().from_string(DROPIN.read_text(encoding="utf-8")).render(
        awg3_transit_enabled=transit,
        awg3_transit_service_name="awg3-transit.service",
        exit_awg_interface="awg3",
    )


def unit_values(text: str, key: str) -> list[str]:
    values: list[str] = []
    for line in text.splitlines():
        if line.startswith(key + "="):
            values.extend(line.split("=", 1)[1].split())
    return values


def find_cycle(after: dict[str, set[str]]) -> list[str]:
    """Кольцо в графе «юнит запускается после»; пустой список - кольца нет."""
    state: dict[str, int] = {}
    stack: list[str] = []

    def visit(unit: str) -> list[str]:
        state[unit] = 1
        stack.append(unit)
        for previous in sorted(after.get(unit, ())):
            if state.get(previous) == 1:
                return stack[stack.index(previous):] + [previous]
            if previous not in state:
                found = visit(previous)
                if found:
                    return found
        stack.pop()
        state[unit] = 2
        return []

    for unit in sorted(after):
        if unit not in state:
            found = visit(unit)
            if found:
                return found
    return []


class KernelEngineBootOrderTests(unittest.TestCase):
    def test_unbound_is_not_ordered_after_the_tunnel(self) -> None:
        text = render_dropin(transit=False)
        self.assertNotIn("awg-quick@", "\n".join(
            line for line in text.splitlines() if not line.startswith("#")
        ))
        self.assertEqual(unit_values(text, "After"), ["network-online.target"])
        self.assertEqual(unit_values(text, "Requires"), [])

    def test_boot_order_of_unbound_and_tunnel_has_no_cycle(self) -> None:
        after = {unit: set(previous) for unit, previous in PACKAGE_AFTER.items()}
        after["unbound.service"] |= set(unit_values(render_dropin(transit=False), "After"))
        self.assertEqual(find_cycle(after), [])

    def test_old_order_after_the_tunnel_is_a_cycle(self) -> None:
        # Проверка самой модели: прежний drop-in (After=awg-quick@awg3) она ловит.
        after = {unit: set(previous) for unit, previous in PACKAGE_AFTER.items()}
        after["unbound.service"] |= {"network-online.target", "awg-quick@awg3.service"}
        self.assertEqual(
            find_cycle(after),
            ["awg-quick@awg3.service", "nss-lookup.target", "unbound.service", "awg-quick@awg3.service"],
        )

    def test_unbound_takes_the_tunnel_address_before_the_interface_exists(self) -> None:
        text = environment().from_string(CONFIG.read_text(encoding="utf-8")).render(
            exit_awg_address="10.66.66.1/24",
            exit_dns_port=53,
            exit_dns_trust_anchor_path="/var/lib/unbound/root.key",
        )
        server = text.split("remote-control:", 1)[0]
        self.assertIn("    interface: 10.66.66.1\n", server)
        self.assertIn("    ip-freebind: yes\n", server)

    def test_restart_keeps_its_safeguards(self) -> None:
        text = render_dropin(transit=False)
        self.assertIn("Restart=on-failure\n", text)
        self.assertIn("StartLimitBurst=5\n", text)
        self.assertIn("ExecStartPre=/bin/rm -f /var/lib/unbound/root.key\n", text)


class UserspaceEngineBootOrderTests(unittest.TestCase):
    def test_unbound_still_waits_for_the_userspace_tunnel(self) -> None:
        # awg3-transit.service не ждёт nss-lookup.target: кольца нет, порядок прежний.
        text = render_dropin(transit=True)
        self.assertEqual(unit_values(text, "After"), ["network-online.target", "awg3-transit.service"])
        self.assertEqual(unit_values(text, "Requires"), ["awg3-transit.service"])


class RoleAppliesNewOrderTests(unittest.TestCase):
    def test_daemon_reload_follows_a_changed_dropin(self) -> None:
        tasks = (ROOT / "roles" / "exit_dns" / "tasks" / "main.yml").read_text(encoding="utf-8")
        dropin = tasks.index("register: exit_dns_service_dropin")
        reload_task = tasks.index("exit_dns_service_dropin is changed")
        restart = tasks.index("ansible.builtin.meta: flush_handlers")
        self.assertLess(dropin, reload_task)
        self.assertLess(reload_task, restart)


if __name__ == "__main__":
    unittest.main()
