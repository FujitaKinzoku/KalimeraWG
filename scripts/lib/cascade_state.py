"""Ревизия конфигурации каскада, журнал операций и история inventory.

Каскад управляется одним контроллером: он хранит inventory и применяет его ко
всем серверам. До этого модуля нигде не было записано, что именно применено на
каждом сервере, и не оставалось следа сделанных операций.

Ревизия - это отпечаток того, что контроллер применяет: версия проекта, его
коммит и все файлы inventory/production. Каждый полный запуск site.yml получает
ревизию и передаёт её серверам: сервер записывает её в начале применения
(отметка «начато») и в конце (отметка «применено»). ENTRY участвует в каждом
запуске, поэтому его отметка и есть нужная ревизия каскада: cascade-check
сравнивает с ней отметки остальных серверов.

Журнал операций - записи о запусках установщика: когда, что запрошено, какая
ревизия была и стала, чем кончилось. Действий клиентов в нём нет. История
inventory - копии применённых inventory (Vault в них остаётся зашифрованным):
по ним видно, что изменилось между ревизиями, и к ним можно вернуться.

Модуль не зависит от Ansible и не читает секреты: Vault входит в отпечаток
зашифрованным, каким он лежит на диске. Перешифрование Vault без изменения
значений поэтому тоже меняет ревизию; следующий запуск её выравнивает.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

SCHEMA = 1
REVISION_LENGTH = 12
JOURNAL_NAME = "journal.jsonl"
JOURNAL_KEEP = 500
HISTORY_DIR = "history"
HISTORY_KEEP = 20
APPLIED_NAME = "revision.json"
ARGUMENT_LIMIT = 30
ARGUMENT_LENGTH = 80
MESSAGE_LENGTH = 240
# Имена временных файлов редакторов и установщика: в отпечаток не входят.
SKIPPED_SUFFIXES = ("~", ".swp", ".swo", ".tmp", ".bak", ".orig")


def clock() -> float:
    return time.time()


def stamp(moment: float | None = None) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(clock() if moment is None else moment))


def iso(moment: float | None = None) -> str:
    """Время без пробелов: значение уходит в Ansible в виде «ключ=значение»."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(clock() if moment is None else moment))


def inventory_files(production: Path) -> list[Path]:
    """Файлы inventory в устойчивом порядке; каталоги и временные файлы пропущены."""
    if not production.is_dir():
        return []
    # Скрытые файлы и всё внутри скрытых каталогов (например, .git, заведённый
    # оператором в inventory) в отпечаток и в копии не входят.
    return sorted(
        path for path in production.rglob("*")
        if path.is_file() and not path.is_symlink()
        and not any(part.startswith(".") for part in path.relative_to(production).parts)
        and not path.name.endswith(SKIPPED_SUFFIXES)
    )


def inventory_digest(production: Path) -> str:
    """Отпечаток inventory: имена файлов и их содержимое, как они лежат на диске."""
    digest = hashlib.sha256()
    for path in inventory_files(production):
        name = path.relative_to(production).as_posix().encode("utf-8")
        data = path.read_bytes()
        digest.update(len(name).to_bytes(4, "big") + name)
        digest.update(len(data).to_bytes(8, "big") + data)
    return digest.hexdigest()


def project_identity(repo: Path) -> tuple[str, str]:
    """Версия проекта и короткий коммит его каталога; пустая строка - узнать не удалось."""
    try:
        version = (repo / "VERSION").read_text(encoding="utf-8").strip()[:32]
    except OSError:
        version = ""
    commit = ""
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--short=12", "HEAD"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if result.returncode == 0 and result.stdout.strip().isalnum():
            commit = result.stdout.strip()[:12]
    except (OSError, subprocess.SubprocessError):
        commit = ""
    return version, commit


def revision_of(repo: Path, production: Path) -> dict:
    """Ревизия того, что контроллер применил бы сейчас."""
    version, commit = project_identity(repo)
    inventory = inventory_digest(production)
    identity = hashlib.sha256(f"{SCHEMA}\n{version}\n{commit}\n{inventory}".encode("utf-8")).hexdigest()
    return {"id": identity[:REVISION_LENGTH], "version": version, "commit": commit, "inventory": inventory}


def extra_vars(revision: dict, run: str, moment: float | None = None) -> dict:
    """Переменные Ansible, по которым серверы записывают отметку ревизии."""
    return {
        "kalimera_revision_id": revision["id"],
        "kalimera_revision_version": revision["version"] or "unknown",
        "kalimera_revision_commit": revision["commit"] or "unknown",
        "kalimera_revision_run": run,
        "kalimera_revision_time": iso(moment),
    }


def load_json(path: Path) -> dict | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def write_private(path: Path, text: str) -> None:
    """Записать файл целиком: во временный рядом и переименованием."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        with_suppressed(lambda: temporary.unlink())


def with_suppressed(action) -> None:
    try:
        action()
    except OSError:
        pass


def applied_revision(state_root: Path) -> dict | None:
    """Ревизия последнего полного применения, как её запомнил контроллер."""
    return load_json(state_root / APPLIED_NAME)


def remember_applied(state_root: Path, revision: dict, run: str, moment: float | None = None) -> None:
    record = dict(revision, schema=SCHEMA, run=run, applied=stamp(moment))
    write_private(state_root / APPLIED_NAME, json.dumps(record, ensure_ascii=False, indent=2) + "\n")


def remember_settled(state_root: Path, production: Path) -> None:
    """Запомнить inventory, каким его оставила отметка установщика после применения.

    После последнего site.yml установщик ещё пишет в inventory свои отметки:
    убирает из Vault запись первого клиента, отмечает показанные пароли,
    закрепляет версии уже установленных пакетов. Применять их не нужно, но
    отпечаток inventory они меняют. Без этой записи каскад после чистой
    установки или обновления пакетов считался «с неприменёнными изменениями»,
    и запуск без недоступного сервера (--skip-unreachable) и через туннель
    (--via-tunnel) отказывал. Вызывается из Operation.bookkeeping и после записи,
    которой серверы не читают (список «готовится» команды --domains), если до неё
    inventory был применён целиком.
    """
    record = applied_revision(state_root)
    if not record or not record.get("inventory"):
        return
    settled = inventory_digest(production)
    if record.get("settled_inventory") == settled:
        return
    record["settled_inventory"] = settled
    write_private(state_root / APPLIED_NAME, json.dumps(record, ensure_ascii=False, indent=2) + "\n")


def inventory_is_applied(state_root: Path | None, inventory: str) -> bool:
    """Совпадает ли inventory с применённым целиком.

    Применённым считается и inventory, каким его оставил тот же запуск после
    последнего site.yml (см. remember_settled).
    """
    if state_root is None or not inventory:
        return False
    applied = applied_revision(state_root) or {}
    return inventory in (applied.get("inventory"), applied.get("settled_inventory"))


def snapshot_inventory(production: Path, state_root: Path, revision: dict, moment: float | None = None) -> Path | None:
    """Копия применённого inventory. Vault копируется зашифрованным, как лежит.

    Копия не создаётся, если последняя уже хранит такой же inventory. Лишние
    старые копии удаляются: остаётся HISTORY_KEEP последних.
    """
    history = state_root / HISTORY_DIR
    existing = sorted(path for path in history.iterdir() if path.is_dir()) if history.is_dir() else []
    if existing:
        last = load_json(existing[-1] / "revision.json") or {}
        if last.get("inventory") == revision["inventory"]:
            return None
    name = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(clock() if moment is None else moment)) + "-" + revision["id"]
    target = history / name
    temporary = history / f".{name}.{os.getpid()}.tmp"
    history.mkdir(parents=True, exist_ok=True, mode=0o700)
    shutil.rmtree(temporary, ignore_errors=True)
    files = inventory_files(production)
    for path in files:
        copy = temporary / "inventory" / path.relative_to(production)
        copy.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        shutil.copyfile(path, copy)
        os.chmod(copy, 0o600)
    (temporary / "inventory").mkdir(parents=True, exist_ok=True, mode=0o700)
    write_private(temporary / "revision.json",
                  json.dumps(dict(revision, schema=SCHEMA, saved=stamp(moment)), ensure_ascii=False, indent=2) + "\n")
    os.chmod(temporary, 0o700)
    os.replace(temporary, target)
    for old in sorted(path for path in history.iterdir() if path.is_dir() and not path.name.startswith("."))[:-HISTORY_KEEP]:
        shutil.rmtree(old, ignore_errors=True)
    return target


def history(state_root: Path) -> list[dict]:
    """Сохранённые копии inventory, от старых к новым."""
    root = state_root / HISTORY_DIR
    if not root.is_dir():
        return []
    result = []
    for path in sorted(item for item in root.iterdir() if item.is_dir() and not item.name.startswith(".")):
        record = load_json(path / "revision.json") or {}
        result.append({"path": str(path), "id": str(record.get("id", "")), "saved": str(record.get("saved", "")),
                       "version": str(record.get("version", ""))})
    return result


def clean_arguments(argv: list[str]) -> list[str]:
    """Аргументы запуска для журнала: без переводов строк и не длиннее предела.

    Служебный --repo-root с путём каталога проекта, который ./deploy добавляет к
    каждому запуску, в журнал не идёт: об операции он ничего не говорит.
    """
    cleaned = []
    skip = False
    for argument in argv:
        if skip:
            skip = False
            continue
        if argument == "--repo-root":
            skip = True
            continue
        if str(argument).startswith("--repo-root="):
            continue
        text = "".join(char if char.isprintable() else " " for char in str(argument))
        cleaned.append(text[:ARGUMENT_LENGTH])
    return cleaned[:ARGUMENT_LIMIT]


def read_journal(state_root: Path) -> list[dict]:
    """Записи журнала. Испорченная строка пропускается, остальные читаются.

    Файл читается байтами: запись, оборванная посреди буквы (кончилось место,
    пропало питание), иначе не давала бы прочитать весь журнал.
    """
    try:
        raw = (state_root / JOURNAL_NAME).read_bytes()
    except OSError:
        return []
    records = []
    for line in raw.split(b"\n"):
        try:
            record = json.loads(line.decode("utf-8"))
        except ValueError:
            continue
        if isinstance(record, dict):
            records.append(record)
    return records


def append_journal(state_root: Path, record: dict) -> None:
    """Дописать запись. При превышении предела файл переписывается без старых записей."""
    path = state_root / JOURNAL_NAME
    line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
    records = read_journal(state_root)
    if len(records) >= JOURNAL_KEEP:
        kept = [json.dumps(item, ensure_ascii=False, separators=(",", ":")) for item in records[-(JOURNAL_KEEP - 1):]]
        write_private(path, "\n".join([*kept, line]) + "\n")
        return
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Прежняя запись могла оборваться без перевода строки: новая начинается со
    # своей строки, иначе обе слились бы в одну испорченную.
    lead = ""
    try:
        with path.open("rb") as existing:
            existing.seek(0, os.SEEK_END)
            if existing.tell() > 0:
                existing.seek(-1, os.SEEK_END)
                if existing.read(1) != b"\n":
                    lead = "\n"
    except OSError:
        lead = ""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(descriptor, "a", encoding="utf-8") as handle:
        handle.write(lead + line + "\n")
        handle.flush()
        os.fsync(handle.fileno())


class Operation:
    """Одна операция установщика: запись о начале и запись об итоге.

    Сбой записи журнала операцию не останавливает: журнал - сведение, а не
    условие работы каскада.
    """

    def __init__(self) -> None:
        self.state_root: Path | None = None
        self.repo: Path | None = None
        self.production: Path | None = None
        self.run = ""
        self.started = 0.0
        self.before = ""
        self.applied: dict | None = None
        self.enabled = True
        self.notes: list[str] = []

    @property
    def active(self) -> bool:
        return bool(self.run)

    def begin(self, argv: list[str], repo: Path, production: Path, state_root: Path, enabled: bool = True) -> None:
        self.state_root, self.repo, self.production = state_root, repo, production
        self.run = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(clock())) + "-" + uuid.uuid4().hex[:6]
        self.started = clock()
        self.enabled = enabled
        self.applied = None
        self.notes = []
        try:
            previous = applied_revision(state_root) or {}
        except Exception:  # noqa: BLE001 - журнал не останавливает операцию
            previous = {}
        self.before = str(previous.get("id", ""))
        self.write({"event": "start", "arguments": clean_arguments(argv), "revision": self.before})

    def write(self, fields: dict) -> None:
        if not self.enabled or self.state_root is None:
            return
        record = {"schema": SCHEMA, "run": self.run, "time": stamp(), **fields}
        try:
            append_journal(self.state_root, record)
        except Exception as error:  # noqa: BLE001 - любой сбой журнала операцию не останавливает
            print(f"Журнал операций не записан: {type(error).__name__}.", file=sys.stderr)

    def revision(self) -> dict | None:
        """Ревизия для очередного запуска site.yml: по нынешнему inventory."""
        if not self.active or self.repo is None or self.production is None:
            return None
        try:
            return revision_of(self.repo, self.production)
        except Exception:  # noqa: BLE001 - без ревизии запуск идёт как раньше
            return None

    def site_applied(self, revision: dict) -> None:
        """site.yml дошёл до конца: серверы записали отметку этой ревизии."""
        self.applied = revision
        if self.state_root is None:
            return
        try:
            remember_applied(self.state_root, revision, self.run)
            if self.production is not None and self.enabled:
                snapshot_inventory(self.production, self.state_root, revision)
        except Exception as error:  # noqa: BLE001
            print(f"Ревизия каскада не запомнена на контроллере: {type(error).__name__}.", file=sys.stderr)

    def note(self, text: str) -> None:
        self.notes.append(str(text)[:MESSAGE_LENGTH])

    @contextlib.contextmanager
    def bookkeeping(self):
        """Запись, которую установщик сам делает в inventory после применения.

        Отметки установщика (запись первого клиента убрана из Vault, пароли
        показаны, версии уже установленных пакетов закреплены) применять не
        нужно, но отпечаток inventory они меняют. Если перед записью inventory
        совпадал с применённым целиком, то и после неё он считается
        применённым. Изменение, которое за время запуска внёс кто-то ещё
        (оператор, kalimera-settings), так применённым не становится: отпечаток
        перед записью тогда уже не совпадает.
        """
        trusted = False
        try:
            if self.active and self.applied and self.state_root is not None and self.production is not None:
                trusted = inventory_is_applied(self.state_root, inventory_digest(self.production))
        except Exception:  # noqa: BLE001 - отметка не останавливает операцию
            trusted = False
        yield
        if trusted:
            try:
                remember_settled(self.state_root, self.production)
            except Exception as error:  # noqa: BLE001
                print(f"Итоговый inventory не запомнен на контроллере: {type(error).__name__}.", file=sys.stderr)

    def finish(self, outcome: str, message: str = "") -> None:
        if not self.active:
            return
        fields = {
            "event": "finish",
            "outcome": outcome,
            "seconds": int(max(0.0, clock() - self.started)),
            "revision": self.applied["id"] if self.applied else self.before,
            "applied": bool(self.applied),
        }
        if message:
            fields["message"] = " ".join(str(message).split())[:MESSAGE_LENGTH]
        if self.notes:
            fields["notes"] = self.notes[:10]
        self.write(fields)
        self.run = ""


OPERATION = Operation()


def run_recorded(main) -> None:
    """Выполнить установщик и записать итог операции, если она была начата."""
    try:
        main()
    except SystemExit as stop:
        code = stop.code
        if code in (None, 0):
            OPERATION.finish("ok")
        else:
            OPERATION.finish("failed", "" if isinstance(code, int) else str(code).splitlines()[0] if str(code) else "")
        raise
    except KeyboardInterrupt:
        OPERATION.finish("interrupted")
        raise
    except BaseException as error:
        OPERATION.finish("failed", type(error).__name__)
        raise
    OPERATION.finish("ok")


OUTCOMES = {"ok": "выполнено", "failed": "ОТКАЗ", "interrupted": "прервано", "": "не завершено"}


def operations(records: list[dict]) -> list[dict]:
    """Записи журнала, сведённые по операциям: начало и итог в одной строке."""
    merged: dict[str, dict] = {}
    for record in records:
        run = str(record.get("run", ""))
        if not run:
            continue
        item = merged.setdefault(run, {"run": run, "started": "", "arguments": [], "before": "", "after": "",
                                       "outcome": "", "seconds": None, "message": "", "applied": False,
                                       "notes": []})
        if record.get("event") == "start":
            item["started"] = str(record.get("time", ""))
            item["arguments"] = [str(value) for value in record.get("arguments", []) if isinstance(value, str)]
            item["before"] = str(record.get("revision", ""))
        elif record.get("event") == "finish":
            item["outcome"] = str(record.get("outcome", ""))
            item["after"] = str(record.get("revision", ""))
            item["seconds"] = record.get("seconds") if isinstance(record.get("seconds"), int) else None
            item["message"] = str(record.get("message", ""))
            item["applied"] = record.get("applied") is True
            item["notes"] = [str(value) for value in record.get("notes", []) if isinstance(value, str)]
    return list(merged.values())


def journal_lines(state_root: Path, limit: int = 20) -> list[str]:
    """Журнал операций текстом: последние limit операций, новые внизу."""
    items = operations(read_journal(state_root))[-max(1, limit):]
    applied = applied_revision(state_root)
    lines = []
    if applied:
        lines.append(f"Ревизия каскада: {applied.get('id', '')} · версия {applied.get('version', '') or 'неизвестна'} · "
                     f"применена {applied.get('applied', '')}")
    else:
        lines.append("Ревизия каскада: ещё не записана - её запишет первый полный deploy.")
    saved = history(state_root)
    lines.append(f"Копий inventory в истории: {len(saved)}" + (f" · каталог {Path(saved[-1]['path']).parent}" if saved else ""))
    lines.append("")
    if not items:
        lines.append("Операций в журнале нет.")
        return lines
    lines.append("Операции (последние внизу):")
    for item in items:
        command = " ".join(item["arguments"]) or "(без аргументов)"
        outcome = OUTCOMES.get(item["outcome"], item["outcome"])
        duration = "" if item["seconds"] is None else f" · {item['seconds'] // 60} мин {item['seconds'] % 60} с"
        change = ""
        if item["after"] and item["after"] != item["before"]:
            change = f" · ревизия {item['before'] or 'нет'} -> {item['after']}"
        elif item["after"]:
            change = f" · ревизия {item['after']}"
        lines.append(f"  {item['started'] or '?'}  {outcome}{duration}{change}")
        lines.append(f"      {command}")
        if item["message"]:
            lines.append(f"      причина: {item['message']}")
        for note in item["notes"]:
            lines.append(f"      {note}")
    return lines
