"""Регрессионные тесты второго прохода аудита 2026-12-22: хранилище секретов.

Продолжение tests/test_audit_20261222.py; остальные области второго прохода -
в файлах tests/test_audit_medium_*.py. Каждый тест воспроизводит найденную
ошибку: на коде до исправления он не проходит. Номера в названиях классов -
номера находок из AUDIT_REPORT.md.

kalimera-secretctl здесь настоящий: программа формируется из шаблона и работает
на временных путях с долями ssss 2 из 3 и пакетом AES-256-GCM. Сосед, который
отдаёт долю ключа, заменён файлом второй доли: пока файла peer-up нет, сосед
«не отвечает», и seal завершается так же, как на сервере без связи с каскадом.
"""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import jinja2

import test_client_ports as ports_base
import test_report_style as report_base
import test_self_heal as heal_base

ROOT = Path(__file__).parents[1]
SECRETCTL = ROOT / "roles" / "runtime_secrets" / "templates" / "secretctl.py.j2"
UNLOCK_UNIT = ROOT / "roles" / "runtime_secrets" / "templates" / "unlock.service.j2"
HEALTH = ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2"
SEALED = "изменения хранилища секретов сохранены в зашифрованном пакете"
SEAL_TITLE = "сохранение хранилища секретов в зашифрованный пакет"
SSSS = Path("/usr/bin/ssss-split")
RUN_GUARD = 'runtime.parts[:2] != ("/", "run")'

try:
    import cryptography  # noqa: F401 - нужна программе kalimera-secretctl
except ImportError:  # pragma: no cover - в CI пакет установлен
    cryptography = None


def vault_available() -> bool:
    return cryptography is not None and SSSS.exists() and Path("/usr/bin/ssss-combine").exists()


class Vault:
    """Настоящее хранилище секретов во временном каталоге.

    mappings - пары «путь на диске, имя в хранилище», как в config.json роли.
    """

    def __init__(self, root: Path, mappings: list[tuple[Path, str]]) -> None:
        self.root = root
        self.run = root / "run"
        self.runtime = self.run / "kalimera-secrets"
        self.seal_failed = self.run / "kalimera-secrets.seal-failed"
        self.sealed_digest = self.run / "kalimera-secrets.sealed.sha256"
        self.lists_pending = self.run / "kalimera-lists.seal-pending"
        self.bundle = root / "state" / "bundle.v1.json"
        self.config = root / "config.json"
        self.peer_share = root / "peer.share"
        self.peer_up = root / "peer-up"
        self.program = root / "kalimera-secretctl.py"
        for directory in (self.run, self.bundle.parent):
            directory.mkdir(parents=True)
        key = os.urandom(32).hex()
        split = subprocess.run(
            [str(SSSS), "-t", "2", "-n", "3", "-s", "256", "-x", "-Q", "-w", "kalimerawgruntimev1"],
            input=key + "\n", text=True, capture_output=True, check=True,
        )
        shares = [line for line in split.stdout.splitlines() if line]
        assert len(shares) == 3, split.stderr
        files = {
            root / "local.share": shares[0],
            self.peer_share: shares[1],
            root / "identity": "identity",
            root / "known_hosts": "",
        }
        for path, value in files.items():
            path.write_text(value + "\n", encoding="ascii")
            path.chmod(0o400)
        self.config.write_text(
            json.dumps({
                "cluster_id": os.urandom(16).hex(),
                "threshold": 2,
                "total_shares": 3,
                "key_sha256": hashlib.sha256(bytes.fromhex(key)).hexdigest(),
                "runtime_root": str(self.runtime),
                "bundle_path": str(self.bundle),
                "local_share_path": str(root / "local.share"),
                "identity_path": str(root / "identity"),
                "known_hosts_path": str(root / "known_hosts"),
                "peer_timeout_seconds": 2,
                "peers": [],
                "mappings": [{"source": str(source), "target": target} for source, target in mappings],
            }),
            encoding="ascii",
        )
        self.config.chmod(0o600)
        environment = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
        environment.filters["to_json"] = json.dumps
        text = environment.from_string(SECRETCTL.read_text(encoding="utf-8")).render(
            runtime_secrets_config_path=str(self.config)
        )
        # Программа принимает каталог хранилища только в /run. Для теста тем же
        # условием разрешён временный каталог run; остальной код не меняется.
        assert RUN_GUARD in text, "в kalimera-secretctl нет проверки каталога /run"
        self.program.write_text(
            text.replace(RUN_GUARD, f"not runtime.is_relative_to({str(self.run)!r})"), encoding="utf-8"
        )
        # Команда для программ, которым не нужен журнал вызовов (проверка awg-health).
        self.command = root / "kalimera-secretctl"
        self.wrapper(self.command, root / "secretctl-calls.log")

    def ctl(self, *arguments: str, peer: bool | None = None) -> subprocess.CompletedProcess[str]:
        """kalimera-secretctl; peer - отдаёт ли сосед долю (по умолчанию по файлу peer-up)."""
        if peer is None:
            peer = self.peer_up.exists()
        command = [sys.executable, str(self.program), *arguments]
        if peer:
            command += ["--recovery-share-file", str(self.peer_share)]
        return subprocess.run(
            command, capture_output=True, text=True, timeout=60,
            env={**os.environ, "KALIMERA_SECRET_CONFIG": str(self.config)},
        )

    def must(self, *arguments: str, peer: bool | None = None) -> str:
        result = self.ctl(*arguments, peer=peer)
        if result.returncode != 0:
            raise AssertionError(f"kalimera-secretctl {' '.join(arguments)}: {result.stderr}")
        return result.stdout

    def open(self) -> None:
        """То же, что делает роль runtime_secrets: adopt, seal, link."""
        for action in ("adopt", "seal", "link"):
            self.must(action, peer=True)
        self.must("verify")

    def reboot(self) -> None:
        """Перезагрузка сервера: /run пуст, хранилище открывается из пакета."""
        shutil.rmtree(self.runtime)
        self.seal_failed.unlink(missing_ok=True)
        self.sealed_digest.unlink(missing_ok=True)
        self.lists_pending.unlink(missing_ok=True)
        self.must("unlock", peer=True)

    def wrapper(self, path: Path, calls: Path) -> None:
        """Команда kalimera-secretctl для программ: сосед отвечает, пока есть файл peer-up."""
        quote = shlex.quote
        path.write_text(
            "#!/usr/bin/env bash\n"
            f"printf 'kalimera-secretctl %s\\n' \"$*\" >>{quote(str(calls))}\n"
            "extra=()\n"
            f"[[ ! -e {quote(str(self.peer_up))} ]] || extra=(--recovery-share-file {quote(str(self.peer_share))})\n"
            f"KALIMERA_SECRET_CONFIG={quote(str(self.config))} exec {quote(sys.executable)} "
            f"{quote(str(self.program))} \"$@\" \"${{extra[@]}}\"\n",
            encoding="utf-8",
        )
        path.chmod(0o755)


def health_check_script(vault: Vault, ctl: Path | None = None) -> str:
    """awg-health из одной проверки: общая часть программы и проверка отметки из шаблона.

    ctl - команда kalimera-secretctl, которую вызывает проверка (по умолчанию
    настоящая программа хранилища vault).
    """
    source = HEALTH.read_text(encoding="utf-8")
    start = source.index("runtime_secret_changes_are_sealed() {")
    function = report_base.environment().from_string(source[start:source.index("\n}\n", start) + 3]).render(
        runtime_secrets_runtime_root=str(vault.runtime),
        runtime_secrets_ctl_path=str(ctl or vault.command),
    )
    check = f"check_minor '{SEALED}' runtime_secret_changes_are_sealed\n"
    assert "\n" + check in source, "в awg-health нет проверки сохранения хранилища"
    return report_base.health_prologue() + function.rstrip("\n") + "\n" + check + "health_finish\n"


@unittest.skipUnless(vault_available(), "нужны ssss и cryptography")
class Health08FailedSealIsVisible(unittest.TestCase):
    """HEALTH-08. Изменение, которое не попало в зашифрованный пакет, не было видно.

    Для seal нужна доля ключа второго сервера. Если он не отвечал, изменение
    оставалось только в памяти: отметку ставили одни команды списков, awg-health
    и самовосстановление её не читали. Неплановая перезагрузка молча возвращала
    прежнее состояние: выданный клиент VPN, настройки DNS и прокси.
    """

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.settings = self.dir / "etc" / "awg"
        self.settings.mkdir(parents=True)
        (self.settings / "dot-override.json").write_text('{"servers": []}\n', encoding="utf-8")
        self.vault = Vault(self.dir / "vault", [(self.settings, "awg")])
        self.vault.open()

    def health(self) -> tuple[int, str, list[str]]:
        rows = self.dir / "rows.tsv"
        rows.write_text("", encoding="utf-8")
        with mock.patch.dict(os.environ, {"KALIMERA_REPORT_RESULTS": str(rows)}):
            result = report_base.bash(health_check_script(self.vault), "--strict", style="plain")
        return result.returncode, result.stdout, rows.read_text(encoding="utf-8").splitlines()

    def test_failed_seal_leaves_a_mark_and_a_successful_one_removes_it(self) -> None:
        bundle = self.vault.bundle.read_bytes()
        (self.settings / "dot-override.json").write_text('{"servers": ["9.9.9.9"]}\n', encoding="utf-8")
        failed = self.vault.ctl("seal", peer=False)
        self.assertEqual(failed.returncode, 1)
        self.assertIn("Runtime-секреты:", failed.stderr)
        self.assertEqual(self.vault.bundle.read_bytes(), bundle, "пакет прежний")
        self.assertTrue(self.vault.seal_failed.is_file(), "неудачный seal обязан оставить отметку")
        # Вторая неудача отметку не снимает.
        self.assertEqual(self.vault.ctl("seal", peer=False).returncode, 1)
        self.assertTrue(self.vault.seal_failed.exists())
        # Сосед вернулся: тот же seal сохраняет изменение и снимает обе отметки.
        self.vault.lists_pending.write_text("", encoding="utf-8")
        self.assertEqual(self.vault.must("seal", peer=True).strip(), "changed")
        self.assertFalse(self.vault.seal_failed.exists())
        self.assertFalse(self.vault.lists_pending.exists())
        self.vault.reboot()
        self.assertIn("9.9.9.9", (self.settings / "dot-override.json").read_text(encoding="utf-8"))

    def test_closed_vault_gets_no_mark(self) -> None:
        # Хранилище закрыто: сохранять нечего, и повторять seal было бы незачем.
        shutil.rmtree(self.vault.runtime)
        failed = self.vault.ctl("seal", peer=True)
        self.assertEqual(failed.returncode, 1)
        self.assertIn("runtime-каталог ещё не подготовлен", failed.stderr)
        self.assertFalse(self.vault.seal_failed.exists())

    def test_health_shows_the_mark_as_a_remark_with_advice(self) -> None:
        code, output, rows = self.health()
        self.assertEqual((code, output), (0, f"OK   {SEALED}\nGOOD: все проверки пройдены\n"))
        (self.settings / "dot-override.json").write_text('{"servers": ["9.9.9.9"]}\n', encoding="utf-8")
        self.vault.ctl("seal", peer=False)
        code, output, rows = self.health()
        # Код 3 - замечание: каскад работает, deploy из-за него не останавливается.
        self.assertEqual(code, 3, output)
        self.assertIn(f"FAIL {SEALED}\n", output)
        self.assertEqual(len(rows), 1, rows)
        status, label, hint = rows[0].split("\t")
        self.assertEqual((status, label), ("WARN", SEALED))
        self.assertIn("после перезагрузки сервера вернётся прежнее состояние", hint)
        self.assertIn("kalimera-secretctl seal", hint)
        self.vault.must("seal", peer=True)
        self.assertEqual(self.health()[0], 0)


@unittest.skipUnless(vault_available(), "нужны ssss и cryptography")
class Health08RolledBackChangeIsNotReported(unittest.TestCase):
    """HEALTH-08. Отметка неудачного seal оставалась и тогда, когда сохранять нечего.

    Команда, которой seal не удался, своё изменение отменяет (vpn-user при
    создании клиента, ru-proxy-set, dot-switch). Каталог в памяти после этого
    совпадает с пакетом, но отметка стояла: awg-health сообщал, что после
    перезагрузки вернётся прежнее состояние, а снять отметку мог только seal с
    долей второго сервера, то есть не раньше, чем тот вернётся.
    """

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.settings = self.dir / "etc" / "awg"
        self.settings.mkdir(parents=True)
        self.setting = self.settings / "dot-override.json"
        self.setting.write_text('{"servers": []}\n', encoding="utf-8")
        self.vault = Vault(self.dir / "vault", [(self.settings, "awg")])
        self.vault.open()

    def health_code(self) -> int:
        return report_base.bash(health_check_script(self.vault), "--strict", style="plain").returncode

    def change_and_fail_to_seal(self) -> None:
        self.setting.write_text('{"servers": ["9.9.9.9"]}\n', encoding="utf-8")
        self.assertEqual(self.vault.ctl("seal", peer=False).returncode, 1)
        self.assertTrue(self.vault.seal_failed.exists())

    def test_failed_seal_of_an_unchanged_vault_leaves_no_mark(self) -> None:
        failed = self.vault.ctl("seal", peer=False)
        self.assertEqual(failed.returncode, 1)
        self.assertIn("недостаточно разных долей", failed.stderr)
        self.assertFalse(self.vault.seal_failed.exists(), "в памяти то же, что в пакете: сохранять нечего")
        self.assertEqual(self.health_code(), 0)

    def test_mark_goes_without_the_peer_once_the_change_is_rolled_back(self) -> None:
        bundle = self.vault.bundle.read_bytes()
        self.change_and_fail_to_seal()
        self.assertEqual(self.health_code(), 3)
        # Пока изменение на месте, сверка без долей ключа отметку не снимает.
        pending = self.vault.ctl("seal-status", peer=False)
        self.assertEqual(pending.returncode, 1)
        self.assertIn("kalimera-secretctl seal", pending.stderr)
        self.assertTrue(self.vault.seal_failed.exists())
        # Команда отменила своё изменение: сосед всё ещё не отвечает.
        self.setting.write_text('{"servers": []}\n', encoding="utf-8")
        self.assertEqual(self.health_code(), 0, "замечание о несохранённом изменении, которого нет")
        self.assertFalse(self.vault.seal_failed.exists())
        self.assertEqual(self.vault.must("seal-status", peer=False).strip(), "sealed")
        self.assertEqual(self.vault.bundle.read_bytes(), bundle, "пакет не трогался")

    def test_second_failed_seal_after_the_rollback_removes_the_mark(self) -> None:
        self.change_and_fail_to_seal()
        self.setting.write_text('{"servers": []}\n', encoding="utf-8")
        self.assertEqual(self.vault.ctl("seal", peer=False).returncode, 1)
        self.assertFalse(self.vault.seal_failed.exists())

    def test_comparison_works_after_a_reboot(self) -> None:
        # После перезагрузки сверяется то, что открыто из пакета.
        self.vault.reboot()
        self.assertEqual(self.vault.ctl("seal", peer=False).returncode, 1)
        self.assertFalse(self.vault.seal_failed.exists())
        self.change_and_fail_to_seal()
        self.assertEqual(self.health_code(), 3)
        self.setting.write_text('{"servers": []}\n', encoding="utf-8")
        self.assertEqual(self.health_code(), 0)
        self.assertFalse(self.vault.seal_failed.exists())

    def test_saved_sums_stay_in_memory_and_are_readable_by_root_only(self) -> None:
        digest = self.vault.sealed_digest
        self.assertEqual(digest.parent, self.vault.runtime.parent, "суммы лежат в /run рядом с каталогом")
        self.assertEqual(digest.stat().st_mode & 0o777, 0o600)
        # Сумма каталога в памяти и сумма файла пакета.
        self.assertRegex(digest.read_text(encoding="ascii"), r"\A[0-9a-f]{64} [0-9a-f]{64}\n\Z")
        self.assertIn(hashlib.sha256(self.vault.bundle.read_bytes()).hexdigest(), digest.read_text(encoding="ascii"))

    def test_damaged_bundle_is_not_taken_for_the_saved_state(self) -> None:
        # В памяти ничего не менялось, но файл пакета повреждён: после перезагрузки
        # хранилище не открылось бы. Неудачный seal - единственный признак этого,
        # и сверка его не скрывает.
        intact = self.vault.bundle.read_bytes()
        document = json.loads(intact)
        document["ciphertext"] = ("A" if document["ciphertext"][0] != "A" else "B") + document["ciphertext"][1:]
        self.vault.bundle.write_text(json.dumps(document), encoding="ascii")
        failed = self.vault.ctl("seal", peer=True)
        self.assertEqual(failed.returncode, 1)
        self.assertIn("аутентификация runtime-пакета не пройдена", failed.stderr)
        self.assertTrue(self.vault.seal_failed.exists())
        self.assertEqual(self.health_code(), 3)
        self.assertTrue(self.vault.seal_failed.exists())
        # Без соседа отметка тоже остаётся.
        self.assertEqual(self.vault.ctl("seal", peer=False).returncode, 1)
        self.assertTrue(self.vault.seal_failed.exists())
        # Пакет возвращён: seal подтверждает его и снимает отметку.
        self.vault.bundle.write_bytes(intact)
        self.assertEqual(self.vault.must("seal", peer=True).strip(), "unchanged")
        self.assertFalse(self.vault.seal_failed.exists())

    def test_without_the_saved_sum_a_failed_seal_is_still_reported(self) -> None:
        # Сверить не с чем (сумму записать не удалось): отметка ставится, как раньше.
        self.vault.sealed_digest.unlink()
        self.assertEqual(self.vault.ctl("seal", peer=False).returncode, 1)
        self.assertTrue(self.vault.seal_failed.exists())
        self.assertEqual(self.health_code(), 3)
        # Удачный seal записывает сумму и снимает отметку.
        self.assertEqual(self.vault.must("seal", peer=True).strip(), "unchanged")
        self.assertTrue(self.vault.sealed_digest.is_file())
        self.assertFalse(self.vault.seal_failed.exists())


def pass_time(case: heal_base.SelfHealCase, seconds: int) -> None:
    """Прошло seconds секунд: записи self-heal о попытках действий стали старше."""
    attempts = case.state_dir / "attempts"
    rows = [line.split("\t", 1) for line in attempts.read_text(encoding="utf-8").splitlines()]
    attempts.write_text("".join(f"{int(epoch) - seconds}\t{action}\n" for epoch, action in rows), encoding="utf-8")


class Health08PendingSealIsRetried(heal_base.SelfHealCase):
    """HEALTH-08. Самовосстановление не повторяло неудавшееся сохранение хранилища.

    Повтор ограничен: каждая попытка - SSH-соединение к каждому держателю доли.
    Повтор в каждом цикле, как у открытия хранилища, за десять минут набирал бы
    на держателе, который отвечает отказом до входа, три неудачи Fail2Ban, и тот
    закрывал бы этому серверу все порты, пока стоит отметка.
    """

    def setUp(self) -> None:
        super().setUp()
        quoted = shlex.quote(str(self.dir))
        self.write_tool(
            "kalimera-secretctl",
            heal_base.FAKE_TOOL.format(state=quoted) + f'[[ ! -e {quoted}/secretctl-"$1"-fails ]] || exit 1\n',
        )

    def secretctl_calls(self) -> list[str]:
        return self.calls("kalimera-secretctl")

    def seal_attempts(self) -> int:
        return self.secretctl_calls().count("kalimera-secretctl seal")

    def test_pending_seal_is_saved_and_counted_as_repaired(self) -> None:
        self.health(1, SEALED, status="WARN")
        self.health(2, SEALED, status="WARN")
        result = self.run_heal("--scheduled")
        self.assertEqual(result.returncode, 0, result.stderr)
        # Сначала проверка хранилища, затем сохранение; ничего не перезапускается.
        self.assertEqual(self.changes(), ["kalimera-secretctl verify --boot", "kalimera-secretctl seal"])
        status, _when, repaired, unresolved = self.state()
        self.assertEqual((status, repaired, unresolved), ("REPAIRED", f"{SEALED} ({SEAL_TITLE})", ""))

    def test_failed_seal_is_not_repeated_in_every_cycle(self) -> None:
        self.health("last", SEALED, status="WARN")
        (self.dir / "secretctl-seal-fails").write_text("", encoding="utf-8")
        self.assertEqual(self.run_heal("--scheduled").returncode, 0)
        self.assertEqual(self.seal_attempts(), 1)
        failed = f"{SEALED} - действие «{SEAL_TITLE}» завершилось ошибкой"
        self.assertIn(failed, self.state()[3])
        # Час работы службы: соединений к держателям долей больше не было.
        for _ in range(12):
            self.assertEqual(self.run_heal("--scheduled").returncode, 0)
        self.assertEqual(self.seal_attempts(), 1, "сохранение повторяется в каждом цикле")
        # Причина названа вместе с командой, а не словами «попытки на этот час исчерпаны».
        self.assertIn(
            f"{SEALED} - действие «{SEAL_TITLE}» выполняется не чаще раза в сутки; "
            "сохранить сейчас: sudo kalimera-secretctl seal",
            self.state()[3],
        )
        # Постоянная ошибка сообщается в Telegram один раз, и команда в сообщении есть.
        notices = self.calls("awg-telegram-monitor")
        self.assertEqual(len(notices), 1)
        self.assertIn(
            failed + "; повтор не чаще раза в сутки, сохранить сейчас: sudo kalimera-secretctl seal", notices[0]
        )

    def test_seal_is_tried_again_only_after_the_fail2ban_window_of_the_peers(self) -> None:
        # Fail2Ban держателя считает неудачи за 24 часа: вторая попытка службы в это окно
        # вместе с неудачным seal самой команды была бы третьей неудачей.
        self.health("last", SEALED, status="WARN")
        (self.dir / "secretctl-seal-fails").write_text("", encoding="utf-8")
        self.run_heal("--scheduled")
        pass_time(self, 24 * 3600 + 1800)
        self.run_heal("--scheduled")
        self.assertEqual(self.seal_attempts(), 1)
        pass_time(self, 1800 + 1)
        self.run_heal("--scheduled")
        self.assertEqual(self.seal_attempts(), 2)
        self.run_heal("--scheduled")
        self.assertEqual(self.seal_attempts(), 2)

    def test_vault_that_fails_its_check_is_not_sealed(self) -> None:
        # seal записывает в пакет весь каталог в памяти: неполный каталог заменил бы пакет.
        self.health("last", SEALED, status="WARN")
        (self.dir / "secretctl-verify-fails").write_text("", encoding="utf-8")
        self.run_heal("--scheduled")
        self.assertEqual(self.secretctl_calls(), ["kalimera-secretctl verify --boot"])
        self.assertIn("действие к этому состоянию не применимо", self.state()[3])
        # Попытка при этом не расходуется: соединений к держателям не было.
        (self.dir / "secretctl-verify-fails").unlink()
        self.run_heal("--scheduled")
        self.assertEqual(self.seal_attempts(), 1)

    def test_open_vault_with_a_file_left_on_disk_is_still_sealed(self) -> None:
        # HEALTH-06: с файлом, оставшимся на диске, сервер работает, но строгая проверка
        # хранилища не проходит. Открывать его незачем (служба открытия работает), а
        # сохранение выполняется: его допускает та же проверка, что и загрузку.
        self.health("last", "пороговое хранилище 2-of-N открыто и аутентифицировано", SEALED)
        (self.dir / "secrets-open").write_text("", encoding="utf-8")
        self.run_heal("--scheduled")
        self.assertEqual(self.changes(), ["kalimera-secretctl verify --boot", "kalimera-secretctl seal"])

    def test_closed_vault_is_opened_first_and_the_seal_waits(self) -> None:
        self.health("last", "пороговое хранилище 2-of-N открыто и аутентифицировано", SEALED)
        (self.dir / "systemctl-fails").write_text("", encoding="utf-8")
        self.run_heal("--scheduled")
        self.assertEqual(self.changes(), [f"systemctl start {heal_base.UNLOCK}"])
        self.assertIn(f"{SEALED} - ждёт открытия хранилища секретов", self.state()[3])

    def test_other_roles_seal_their_vault_too(self) -> None:
        for role in ("exit", "front"):
            with self.subTest(role=role):
                (self.dir / "calls.log").write_text("", encoding="utf-8")
                (self.dir / "health-count").unlink(missing_ok=True)
                # Другой сервер: своих попыток сохранения у него ещё не было.
                (self.state_dir / "attempts").unlink(missing_ok=True)
                self.health(1, SEALED, status="WARN")
                self.health(2, SEALED, status="WARN")
                self.run_heal("--scheduled", role=role)
                self.assertEqual(self.changes(), ["kalimera-secretctl verify --boot", "kalimera-secretctl seal"])


@unittest.skipUnless(vault_available(), "нужны ssss и cryptography")
class Health08UnsavedChangeSurvivesWithoutTheAdministrator(heal_base.SelfHealCase):
    """HEALTH-08. Вся цепочка: неудачный seal, замечание awg-health, повтор службой.

    Программы настоящие: kalimera-secretctl, проверка awg-health и self-heal.
    """

    OLD = '{"server": "old"}\n'
    NEW = '{"server": "new"}\n'

    def setUp(self) -> None:
        super().setUp()
        self.settings = self.dir / "etc" / "awg"
        self.settings.mkdir(parents=True)
        self.setting = self.settings / "proxy.json"
        self.setting.write_text(self.OLD, encoding="utf-8")
        self.token = self.dir / "etc" / "awg-telegram-monitor.env"
        self.vault = Vault(self.dir / "vault", [(self.settings, "awg"), (self.token, "telegram/monitor.env")])
        self.vault.open()
        self.ctl = self.bin / "kalimera-secretctl"
        self.vault.wrapper(self.ctl, self.dir / "calls.log")
        self.write_tool("awg-health", health_check_script(self.vault, self.ctl))

    def change_without_the_peer(self) -> None:
        """Команда оператора (ru-proxy-set, dot-switch, vpn-user) меняет настройку, сосед не отвечает."""
        self.setting.write_text(self.NEW, encoding="utf-8")
        self.assertEqual(self.vault.ctl("seal").returncode, 1)
        self.assertTrue(self.vault.seal_failed.exists())

    def cycle(self) -> str:
        result = self.run_heal("--scheduled")
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.state()[0]

    def service_seals(self) -> int:
        """Сколько раз служба вызывала seal, то есть обращалась к держателям долей."""
        return self.calls("kalimera-secretctl").count("kalimera-secretctl seal")

    def test_change_is_saved_by_the_first_cycle_when_the_peer_is_back(self) -> None:
        self.change_without_the_peer()
        self.vault.peer_up.write_text("", encoding="utf-8")
        self.assertEqual(self.cycle(), "REPAIRED", self.state()[3])
        self.assertFalse(self.vault.seal_failed.exists())
        self.vault.reboot()
        self.assertEqual(self.setting.read_text(encoding="utf-8"), self.NEW)
        # Следующий цикл чист: замечания больше нет.
        self.assertEqual(self.cycle(), "OK")

    def test_change_made_without_the_peer_is_saved_a_day_later_at_the_latest(self) -> None:
        self.change_without_the_peer()
        self.assertEqual(self.cycle(), "UNRESOLVED")
        self.assertIn(f"{SEALED} - действие «{SEAL_TITLE}» завершилось ошибкой", self.state()[3])
        self.assertTrue(self.vault.seal_failed.exists())
        # Сосед вернулся. В ближайших циклах служба к держателям долей не обращается
        # и называет команду, которой изменение сохраняют сразу.
        self.vault.peer_up.write_text("", encoding="utf-8")
        self.assertEqual(self.cycle(), "UNRESOLVED")
        self.assertEqual(self.service_seals(), 1)
        self.assertIn("не чаще раза в сутки; сохранить сейчас: sudo kalimera-secretctl seal", self.state()[3])
        self.assertTrue(self.vault.seal_failed.exists())
        # Через сутки с запасом служба сохраняет изменение без администратора.
        pass_time(self, 25 * 3600 + 1)
        self.assertEqual(self.cycle(), "REPAIRED", self.state()[3])
        self.assertEqual(self.service_seals(), 2)
        self.assertFalse(self.vault.seal_failed.exists())
        self.vault.reboot()
        self.assertEqual(self.setting.read_text(encoding="utf-8"), self.NEW)
        self.assertEqual(self.cycle(), "OK")

    def test_seal_by_the_operator_closes_the_remark(self) -> None:
        self.change_without_the_peer()
        self.assertEqual(self.cycle(), "UNRESOLVED")
        self.vault.peer_up.write_text("", encoding="utf-8")
        self.assertEqual(self.vault.must("seal").strip(), "changed")
        self.assertEqual(self.cycle(), "OK")
        self.assertEqual(self.service_seals(), 1)

    def test_rolled_back_change_is_neither_reported_nor_retried(self) -> None:
        # Команда отменила своё изменение после неудачного seal (vpn-user при создании
        # клиента, ru-proxy-set): в памяти то же, что в пакете. Сосед не отвечает.
        self.change_without_the_peer()
        self.setting.write_text(self.OLD, encoding="utf-8")
        self.assertEqual(self.cycle(), "OK")
        self.assertFalse(self.vault.seal_failed.exists())
        # Ни одного соединения к держателям долей и ни одного уведомления.
        self.assertEqual(self.service_seals(), 0)
        self.assertEqual(self.calls("awg-telegram-monitor"), [])

    def test_change_is_saved_while_a_plain_file_is_left_on_disk(self) -> None:
        # HEALTH-06: прерванный deploy оставил файл токена на диске, сервер перезагружен
        # и работает. Строгая проверка хранилища в этом состоянии не проходит, и
        # сохранение не выполнялось ни разу: отметка оставалась и при вернувшемся соседе.
        self.token.write_text("TELEGRAM_BOT_TOKEN=first\n", encoding="utf-8")
        self.vault.reboot()
        self.assertEqual(self.vault.ctl("verify", "--boot").returncode, 0)
        self.assertEqual(self.vault.ctl("verify").returncode, 1)
        self.change_without_the_peer()
        self.vault.peer_up.write_text("", encoding="utf-8")
        self.assertEqual(self.cycle(), "REPAIRED", self.state()[3])
        self.assertIn("kalimera-secretctl verify --boot", self.calls("kalimera-secretctl"))
        self.assertFalse(self.vault.seal_failed.exists())
        # Изменение сохранено; файл на диске остался файлом, его переносит deploy.
        self.vault.reboot()
        self.assertEqual(self.setting.read_text(encoding="utf-8"), self.NEW)
        self.assertFalse(self.token.is_symlink())
        self.assertFalse((self.vault.runtime / "telegram").exists())

    def test_vault_with_a_directory_in_place_of_the_link_is_still_not_sealed(self) -> None:
        # Каталог на месте ссылки deploy не оставляет: такое хранилище не сохраняется.
        self.change_without_the_peer()
        self.settings.unlink()
        self.settings.mkdir()
        (self.settings / "proxy.json").write_text('{"server": "planted"}\n', encoding="utf-8")
        self.vault.peer_up.write_text("", encoding="utf-8")
        self.assertEqual(self.cycle(), "UNRESOLVED")
        self.assertIn("действие к этому состоянию не применимо", self.state()[3])
        self.assertEqual(self.service_seals(), 0)
        self.assertTrue(self.vault.seal_failed.exists())


@unittest.skipUnless(vault_available(), "нужны ssss и cryptography")
class Ops04ClientIsRevokedWhileTheSealFails(ports_base.PortCase):
    """OPS-04. Отзыв клиента AmneziaWG при сбое сохранения хранилища.

    vpn-user delete убирает peer и файлы, а затем сохраняет хранилище. Сбой seal
    (второй сервер каскада не отдал долю ключа) уводил команду в откат, который
    по замыслу возвращал peer: потерянное устройство сохраняло бы доступ на всё
    время аварии. На bash 5.2 обработчик отката не видел переменных функции и
    обрывался словами «completed: unbound variable»: peer оставался удалённым,
    но команда об этом не сообщала, пакет оставался прежним, сохранение никто не
    повторял, и после перезагрузки ENTRY клиент молча возвращался.

    Так же обрывалась команда при сбое шага между отзывом и сохранением (повторное
    применение пиров, порт основного профиля): до seal она не доходила вовсе, и
    отметки о несохранённом отзыве не оставалось.
    """

    def setUp(self) -> None:
        super().setUp()
        # Каталоги клиентов лежат в хранилище, как /etc/awg и /root/awg-client-configs.
        self.vault = Vault(
            self.dir / "vault",
            [(self.dir / "peers", "awg"), (self.output, "clients"), (self.backups, "backups")],
        )
        self.vault.open()
        self.vault.peer_up.write_text("", encoding="utf-8")
        self.vault.wrapper(self.fakebin / "kalimera-secretctl", self.calls)
        created = self.vpn_user("laptop", "balanced")
        self.assertEqual(created.returncode, 0, created.stderr)
        self.peer_file = self.peers["main"] / "laptop.peer"
        self.public_key = self.peer_file.read_text(encoding="utf-8").splitlines()[0]
        self.calls.write_text("", encoding="utf-8")

    def test_access_is_revoked_and_stays_revoked_when_the_seal_fails(self) -> None:
        self.vault.peer_up.unlink()
        result = self.vpn_user("delete", "laptop", "--yes")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(f"awg set awg0 peer {self.public_key} remove", self.call_lines("awg "))
        self.assertFalse(self.peer_file.exists(), "peer возвращён: доступ не отозван")
        self.assertFalse((self.output / "laptop.conf").exists())
        self.assertNotIn("Удаление VPN-пользователя отменено", result.stderr)
        # Команда говорит, что произошло, а не обрывается ошибкой оболочки.
        self.assertNotIn("unbound variable", result.stderr)
        self.assertIn("VPN-пользователь laptop удалён и доступ отозван", result.stderr)
        self.assertIn("sudo kalimera-secretctl seal", result.stderr)
        self.assertNotIn("доступ отозван. Резервная копия", result.stdout, "итог без оговорки не печатается")
        # Порт основного профиля закрыт вместе с последним клиентом, как при обычном удалении.
        self.assertFalse(self.port_open())
        # Отметку ставит сам kalimera-secretctl: её показывает awg-health.
        self.assertTrue(self.vault.seal_failed.exists())
        # Команда просит сохранить вручную: самовосстановление повторяет сохранение редко.
        self.assertIn("Сохраните сами", result.stderr)
        self.assertIn("не чаще раза в сутки", result.stderr)
        # Сосед вернулся: сохранение закрепляет отзыв.
        self.vault.peer_up.write_text("", encoding="utf-8")
        self.assertEqual(self.vault.must("seal").strip(), "changed")
        self.assertFalse(self.vault.seal_failed.exists())
        self.vault.reboot()
        self.assertFalse(self.peer_file.exists())

    def test_removal_with_a_working_seal_is_as_before(self) -> None:
        result = self.vpn_user("delete", "laptop", "--yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("VPN-пользователь laptop удалён; доступ отозван. Резервная копия:", result.stdout)
        self.assertFalse(self.vault.seal_failed.exists())
        self.vault.reboot()
        self.assertFalse(self.peer_file.exists())

    def assert_deletion_is_cancelled(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue(self.peer_file.is_file())
        self.assertTrue((self.output / "laptop.conf").is_file())
        self.assertTrue(self.port_open())
        self.assertNotIn("доступ отозван", result.stdout + result.stderr)
        # Отмена названа словами, а не ошибкой оболочки из обработчика выхода.
        self.assertNotIn("unbound variable", result.stderr)
        self.assertIn("Удаление VPN-пользователя отменено; peer восстановлен.", result.stderr)
        self.assertEqual(self.call_lines("kalimera-secretctl"), [])
        self.assertFalse(self.vault.seal_failed.exists())
        # Клиент остаётся и после перезагрузки: пакет не менялся.
        self.vault.reboot()
        self.assertTrue(self.peer_file.is_file())

    def test_failure_before_the_revocation_keeps_the_client(self) -> None:
        # Сбой до отзыва, как и раньше, оставляет клиента на месте и ничего не сохраняет.
        self.flag("apply-fails")
        self.assert_deletion_is_cancelled(self.vpn_user("delete", "laptop", "--yes"))

    def test_peer_that_is_not_removed_from_the_interface_keeps_the_client(self) -> None:
        # Peer с интерфейса снять не удалось: файлы клиента не удаляются, удаление отменяется.
        self.fail_tool("awg", 'if [[ "${1:-}" == set && "${*: -1}" == remove ]]; then fail=1; fi')
        result = self.vpn_user("delete", "laptop", "--yes")
        self.assertIn(f"awg set awg0 peer {self.public_key} remove", self.call_lines("awg "))
        self.assert_deletion_is_cancelled(result)

    def fail_tool(self, name: str, condition: str) -> None:
        """Подставная команда name завершается ошибкой, когда condition задаёт fail=1.

        В остальных вызовах работает прежняя подставная команда: она лежит в
        другом каталоге под тем же именем, потому что различает команды по нему.
        """
        original = self.dir / "original-bin" / name
        original.parent.mkdir(exist_ok=True)
        (self.fakebin / name).rename(original)
        quote = shlex.quote
        tool = self.fakebin / name
        tool.write_text(
            "#!/usr/bin/env bash\n"
            f"state={quote(str(self.dir))}\n"
            "fail=0\n"
            f"{condition}\n"
            'if [[ "$fail" == 1 ]]; then\n'
            f"    printf '{name} %s\\n' \"$*\" >>\"$state/calls.log\"\n"
            "    exit 1\n"
            "fi\n"
            f"exec bash {quote(str(original))} \"$@\"\n",
            encoding="utf-8",
        )
        tool.chmod(0o755)

    def assert_revoked_and_sealed(self, result: subprocess.CompletedProcess[str], step: str) -> None:
        # Код 1 и названный шаг, а не ошибка оболочки.
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn("unbound variable", result.stderr)
        self.assertNotIn("Удаление VPN-пользователя отменено", result.stderr)
        self.assertIn(f"VPN-пользователь laptop удалён и доступ отозван, но не выполнено: {step}", result.stderr)
        self.assertNotIn("доступ отозван. Резервная копия", result.stdout, "итог без оговорки не печатается")
        # Доступ отозван.
        self.assertIn(f"awg set awg0 peer {self.public_key} remove", self.call_lines("awg "))
        self.assertFalse(self.peer_file.exists())
        self.assertFalse((self.output / "laptop.conf").exists())
        # Команда дошла до сохранения: отзыв переживает перезагрузку ENTRY.
        self.assertEqual(self.call_lines("kalimera-secretctl"), ["kalimera-secretctl seal"])
        self.assertFalse(self.vault.seal_failed.exists())
        self.vault.reboot()
        self.assertFalse(self.peer_file.exists(), "после перезагрузки клиент вернулся вместе с доступом")

    def test_failed_apply_after_the_revocation_does_not_stop_the_seal(self) -> None:
        # Первый restart - проверка до отзыва, второй идёт после удаления файлов клиента.
        self.fail_tool(
            "systemctl",
            'if [[ "${1:-}" == restart ]]; then\n'
            '    count=$(( $(cat "$state/restarts" 2>/dev/null || echo 0) + 1 ))\n'
            '    echo "$count" >"$state/restarts"\n'
            "    (( count != 2 )) || fail=1\n"
            "fi",
        )
        result = self.vpn_user("delete", "laptop", "--yes")
        self.assert_revoked_and_sealed(
            result, "применение локальных VPN-пиров (sudo systemctl restart awg-local-peer-apply.service)."
        )
        # Порт основного профиля закрыт: команда не остановилась на сбое.
        self.assertFalse(self.port_open())

    def test_failed_port_sync_after_the_revocation_does_not_stop_the_seal(self) -> None:
        self.port.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
        result = self.vpn_user("delete", "laptop", "--yes")
        self.assert_revoked_and_sealed(
            result, f"согласование внешнего порта основного профиля (sudo {self.port} sync)."
        )

    def test_failed_step_and_failed_seal_are_both_named(self) -> None:
        self.port.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
        self.vault.peer_up.unlink()
        result = self.vpn_user("delete", "laptop", "--yes")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn("unbound variable", result.stderr)
        self.assertFalse(self.peer_file.exists())
        self.assertIn("удаление не сохранено в зашифрованном пакете", result.stderr)
        self.assertIn(
            f"Не выполнено: согласование внешнего порта основного профиля (sudo {self.port} sync).", result.stderr
        )
        # Несохранённый отзыв виден awg-health по отметке.
        self.assertTrue(self.vault.seal_failed.exists())

    def test_client_is_still_not_created_without_a_seal(self) -> None:
        # Создание клиента не меняется: конфиг, который пропал бы после перезагрузки, не выдаётся.
        self.vault.peer_up.unlink()
        result = self.vpn_user("router", "masking")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.peers["main"] / "router.peer").exists())
        self.assertNotIn("PrivateKey", result.stdout)
        # Команда отменила создание: в памяти то же, что в пакете. Отметка неудачного
        # seal не ждёт соседа: её снимает сверка без долей ключа (проверка awg-health).
        check = report_base.bash(health_check_script(self.vault), "--strict", style="plain")
        self.assertEqual(check.returncode, 0, check.stdout)
        self.assertFalse(self.vault.seal_failed.exists())


@unittest.skipUnless(vault_available(), "нужны ssss и cryptography")
class Health06PlainFileDoesNotCloseTheServerAtBoot(unittest.TestCase):
    """HEALTH-06. Файл секрета, оставшийся на диске, после перезагрузки закрывал сервер.

    Deploy, прерванный между записью файла (токен Telegram) и переносом его в
    хранилище, оставляет обычный файл на месте ссылки. После перезагрузки
    проверка в службе открытия хранилища завершалась ошибкой, и ни одна зависящая
    от хранилища служба не запускалась: сервер оставался закрытым.
    """

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.settings = self.dir / "etc" / "awg"
        self.settings.mkdir(parents=True)
        (self.settings / "list").write_text("example.org\n", encoding="utf-8")
        self.token = self.dir / "etc" / "awg-telegram-monitor.env"
        self.vault = Vault(self.dir / "vault", [(self.settings, "awg"), (self.token, "telegram/monitor.env")])

    def boot_check(self) -> subprocess.CompletedProcess[str]:
        return self.vault.ctl("verify", "--boot")

    def test_token_rewritten_as_a_plain_file_is_a_warning_at_boot(self) -> None:
        self.token.write_text("TELEGRAM_BOT_TOKEN=old\n", encoding="utf-8")
        self.vault.open()
        self.assertTrue(self.token.is_symlink())
        # Прерванный deploy: ссылка заменена файлом, перенос в хранилище не выполнен.
        self.token.unlink()
        self.token.write_text("TELEGRAM_BOT_TOKEN=new\n", encoding="utf-8")
        self.vault.reboot()
        strict = self.vault.ctl("verify")
        self.assertEqual(strict.returncode, 1, "обычная проверка по-прежнему считает файл ошибкой")
        self.assertIn(f"открытая копия осталась вне /run: {self.token}", strict.stderr)
        boot = self.boot_check()
        self.assertEqual(boot.returncode, 0, boot.stderr)
        self.assertIn(f"вне /run остался открытый файл {self.token}", boot.stderr)
        self.assertIn("kalimera-deploy --resume", boot.stderr)
        # Проверка кворума перед плановой перезагрузкой остаётся строгой.
        self.assertEqual(self.vault.ctl("check", peer=True).returncode, 1)
        # Следующий deploy переносит файл в хранилище теми же шагами, что и раньше.
        for action in ("adopt", "seal", "link"):
            self.vault.must(action, peer=True)
        self.vault.must("verify")
        self.assertTrue(self.token.is_symlink())
        self.assertEqual(self.token.read_text(encoding="utf-8"), "TELEGRAM_BOT_TOKEN=new\n")

    def test_token_written_for_the_first_time_is_a_warning_at_boot(self) -> None:
        # Мониторинг включён впервые: в пакете файла ещё нет.
        self.vault.open()
        self.token.write_text("TELEGRAM_BOT_TOKEN=first\n", encoding="utf-8")
        self.vault.reboot()
        strict = self.vault.ctl("verify")
        self.assertEqual(strict.returncode, 1)
        self.assertIn("управляемый источник существует без runtime-копии", strict.stderr)
        boot = self.boot_check()
        self.assertEqual(boot.returncode, 0, boot.stderr)
        self.assertIn(str(self.token), boot.stderr)

    def test_clean_vault_passes_the_boot_check_silently(self) -> None:
        self.token.write_text("TELEGRAM_BOT_TOKEN=old\n", encoding="utf-8")
        self.vault.open()
        self.vault.reboot()
        boot = self.boot_check()
        self.assertEqual((boot.returncode, boot.stderr), (0, ""))

    def test_directory_in_place_of_the_link_still_fails_at_boot(self) -> None:
        # Каталог на месте ссылки deploy не оставляет: это не тот случай, отказ остаётся.
        self.vault.open()
        self.settings.unlink()
        self.settings.mkdir()
        (self.settings / "list").write_text("planted.example\n", encoding="utf-8")
        self.vault.reboot()
        boot = self.boot_check()
        self.assertEqual(boot.returncode, 1)
        self.assertIn(f"открытая копия осталась вне /run: {self.settings}", boot.stderr)

    def test_closed_vault_still_fails_at_boot(self) -> None:
        self.vault.open()
        shutil.rmtree(self.vault.runtime)
        boot = self.boot_check()
        self.assertEqual(boot.returncode, 1)
        self.assertIn("runtime-пакет не открыт", boot.stderr)

    def test_unlock_unit_checks_in_boot_mode_and_health_stays_strict(self) -> None:
        environment = jinja2.Environment(undefined=jinja2.StrictUndefined)
        unit = environment.from_string(UNLOCK_UNIT.read_text(encoding="utf-8")).render(
            runtime_secrets_ctl_path="/usr/local/sbin/kalimera-secretctl",
            runtime_secrets_unlock_path="/usr/local/libexec/kalimera-secrets-unlock",
            runtime_secrets_unlock_timeout_seconds=180,
        )
        self.assertIn("ExecStartPost=/usr/local/sbin/kalimera-secretctl verify --boot", unit.splitlines())
        health = HEALTH.read_text(encoding="utf-8")
        start = health.index("runtime_secrets_are_healthy() {")
        strict = health[start:health.index("\n}\n", start)]
        self.assertIn("{{ runtime_secrets_ctl_path | quote }} verify >/dev/null 2>&1", strict)
        self.assertNotIn("--boot", health)


if __name__ == "__main__":
    unittest.main()
