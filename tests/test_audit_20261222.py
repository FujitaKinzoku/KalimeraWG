"""Регрессионные тесты полного аудита проекта (2026-12-22).

Каждый тест воспроизводит найденную ошибку: на коде до исправления он не
проходит. Номера в названиях классов - номера находок из AUDIT_REPORT.md.
Тесты обрезанного вывода (находки OUT) лежат рядом с экранами, которые они
проверяют: tests/test_ui_style.py и tests/test_deploy_progress.py.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).parents[1]


class _AnsibleYaml(yaml.SafeLoader):
    """SafeLoader, который не спотыкается о теги Ansible (!vault, !unsafe)."""


def _any_tag(loader: yaml.SafeLoader, _suffix: str, node: yaml.Node):
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_mapping(node)


_AnsibleYaml.add_multi_constructor("!", _any_tag)

CONDITION_KEYS = ("when", "that", "failed_when", "changed_when", "until")


def odd_conditions(node, found: list[str], where: str = "") -> list[str]:
    """Условия задач, которые YAML разобрал не как строку и не как да/нет."""
    if isinstance(node, dict):
        name = node.get("name") if isinstance(node.get("name"), str) else where
        for key, value in node.items():
            if key in CONDITION_KEYS:
                for item in value if isinstance(value, list) else [value]:
                    if item is not None and not isinstance(item, (str, bool)):
                        found.append(f"[{name}] {key}: {type(item).__name__} {str(item)[:120]}")
            odd_conditions(value, found, name)
    elif isinstance(node, list):
        for item in node:
            odd_conditions(item, found, where)
    return found


class Stat01ConditionsAreStrings(unittest.TestCase):
    """STAT-01. Условие с «: » без кавычек YAML читает как словарь.

    Ansible считает условие-словарь истинным всегда: предупреждение «Пока сессия
    не работает, адреса RU-прокси идут напрямую» печаталось после каждого deploy
    с автонастройкой SOAX, и при итоге OK тоже. Проверено настоящим Ansible 2.18.
    """

    def test_no_condition_in_roles_and_playbooks_is_parsed_as_a_mapping(self) -> None:
        checked = 0
        for base in ("roles", "playbooks", "tests"):
            for path in sorted((ROOT / base).rglob("*.yml")):
                documents = list(yaml.load_all(path.read_text(encoding="utf-8"), Loader=_AnsibleYaml))
                checked += 1
                for document in documents:
                    with self.subTest(file=path.relative_to(ROOT).as_posix()):
                        self.assertEqual(odd_conditions(document, []), [])
        self.assertGreater(checked, 100)

    def test_the_scanner_sees_the_mistake_it_is_written_for(self) -> None:
        broken = yaml.load(
            "- name: Предупреждение\n"
            "  when:\n"
            "    - active | bool\n"
            "    - (status.stdout_lines)[-1] is not match('^Итог: (OK|INFO) ')\n",
            Loader=_AnsibleYaml,
        )
        self.assertEqual(len(odd_conditions(broken, [])), 1)
        fixed = yaml.load(
            "- name: Предупреждение\n"
            "  when:\n"
            "    - active | bool\n"
            "    - \"(status.stdout_lines)[-1] is not match('^Итог: (OK|INFO) ')\"\n",
            Loader=_AnsibleYaml,
        )
        self.assertEqual(odd_conditions(fixed, []), [])

    def test_soax_warning_is_tied_to_the_verdict_line(self) -> None:
        tasks = yaml.load(
            (ROOT / "roles/entry_soax_auto/tasks/main.yml").read_text(encoding="utf-8"), Loader=_AnsibleYaml
        )
        warning = next(task for task in tasks if task.get("name") == "Предупреждение о сессии SOAX")
        self.assertEqual(
            warning["when"],
            [
                "entry_soax_auto_active | bool",
                "(entry_soax_auto_first_status.stdout_lines | default([''], true))[-1] "
                "is not match('^Итог: (OK|INFO) ')",
            ],
        )


if __name__ == "__main__":
    unittest.main()
