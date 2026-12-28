#!/usr/bin/env python3
"""Домены CDN на ENTRY: какой перестал работать у телефонов и почему (kalimera-domains).

Из облака мобильную сеть не видно, но её видит телефон. С профилем -AUTO он сам
опрашивает каждый домен каскада, и FRONT помнит, когда через какой домен приходили
телефоны (vless-user domains). Эта программа раз в несколько минут спрашивает об
этом FRONT. Пока все домены живы, больше она не делает ничего: лишних запросов к
доменам CDN с ENTRY нет.

Когда телефоны приходят через одни домены и не приходят через другой, программа
проверяет молчащий домен сама - с ENTRY напрямую и через туннель EXIT:

  отвечает с ENTRY                      закрыт у абонентов;
  с ENTRY молчит, из-за рубежа отвечает закрыт внутри страны;
  молчит отовсюду                       сбой CDN, сертификата или DNS, не блокировка;
  молчат все домены одного CDN          закрыт или сломан сам CDN.

Проверка сверяется с доменом, через который телефоны приходят: если не ответил и он,
неисправно место, откуда проверяли, и вывода нет. Причина считается подтверждённой
после двух одинаковых проверок подряд. Если телефоны молчат на всех доменах, FRONT
этого не отличит от «никого нет в сети», и вывода тоже нет.

Программа ничего не меняет: она показывает, сообщает и называет команду замены
(vless-user domains replace). Телефоны к этому времени уже работают через запасной домен.

Состояние - один файл: у домена причина и время. Адресов и имён устройств в нём нет.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CONFIG_PATH = Path(os.environ.get("KALIMERA_DOMAINS_CONFIG", "/etc/kalimera-domains/config.json"))
DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
STATES = ("working", "silent", "blind", "idle", "unseen")
# Причины, которые подтверждаются и о которых сообщается. unclear - проверить не удалось:
# домен молчит, но откуда бы его ни проверяли, сверить ответ не с чем.
CAUSES = ("subscribers", "country", "broken", "cdn", "unclear")
CONFIRM_CHECKS = 2
# Неудача проверки обычно проходит сама; о ней сообщается, когда она держится дольше.
UNCLEAR_CHECKS = 6
# О том же домене с той же причиной - не чаще: у одного оператора домен бывает закрыт,
# у другого открыт, и телефоны разных операторов меняли бы ответ по нескольку раз в день.
NOTICE_SECONDS = 6 * 3600
# Столько проверок подряд FRONT не отвечает, прежде чем это станет замечанием.
FRONT_MISSES = 3
CURL_REASONS = {
    6: "имя не находится в DNS",
    7: "соединение отклонено",
    28: "нет ответа",
    35: "TLS обрывается",
    52: "ответ пустой",
    56: "соединение обрывается",
    60: "сертификат не принят",
}
CAUSE_TEXT = {
    "subscribers": "закрыт у абонентов",
    "country": "закрыт внутри страны",
    "broken": "не отвечает ниоткуда",
    "cdn": "молчит вместе с остальными доменами своего CDN",
    "unclear": "молчит, причину проверить не удалось",
}


def fail(message: str, code: int = 1) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(code)


def atomic_write(path: Path, text: str) -> None:
    temporary = path.with_name(f".{path.name}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def log(message: str) -> None:
    logger = shutil.which("logger")
    if logger:
        run([logger, "-t", "kalimera-domains", message], 10)


def run(argv: list, timeout: int) -> subprocess.CompletedProcess:
    """Запуск без вывода на экран; сбой запуска и срок - код 1."""
    try:
        return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError, ValueError):
        return subprocess.CompletedProcess(argv, 1, "", "")


class Config:
    def __init__(self, document: dict) -> None:
        self.front_command = [str(item) for item in document["front_command"]]
        self.table = int(document["table"])
        self.interfaces = [str(item) for item in document["interfaces"]]
        self.state_dir = Path(document["state_dir"])
        self.hold_file = Path(document["hold_file"])
        self.works_mark = Path(document["works_mark"])
        self.notify_command = [str(item) for item in document["notify_command"]]
        self.interval = int(document["interval_seconds"])

    @property
    def state_file(self) -> Path:
        return self.state_dir / "state.json"

    @property
    def off_file(self) -> Path:
        return self.state_dir / "off"


def load_config() -> Config:
    try:
        return Config(json.loads(CONFIG_PATH.read_text(encoding="utf-8")))
    except (OSError, ValueError, KeyError, TypeError):
        fail(f"Настройки {CONFIG_PATH} не читаются: на ENTRY kalimera-deploy --resume")


# --- Состояние ---


def number(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def empty_state() -> dict:
    return {"schema": 1, "checked": 0, "misses": 0, "problem": "", "active": True, "auto_age": None, "domains": {},
            "queue": [], "retired": []}


def read_state(cfg: Config) -> dict:
    """Прежнее состояние; повреждённый файл - наблюдение с начала."""
    state = empty_state()
    try:
        raw = json.loads(cfg.state_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return state
    if not isinstance(raw, dict) or raw.get("schema") != 1:
        return state
    for key in ("checked", "misses"):
        if number(raw.get(key)):
            state[key] = raw[key]
    state["problem"] = str(raw.get("problem") or "")
    state["active"] = raw.get("active") is not False
    state["auto_age"] = raw["auto_age"] if number(raw.get("auto_age")) else None
    state["queue"], state["retired"] = clean_names(raw.get("queue")), clean_names(raw.get("retired"))
    domains = raw.get("domains")
    for name, item in (domains.items() if isinstance(domains, dict) else ()):
        if DOMAIN_RE.fullmatch(name) and isinstance(item, dict):
            state["domains"][name] = clean_entry(item)
    return state


def clean_names(value: object) -> list:
    """Имена доменов из чужого списка; прежний FRONT списка не присылает - пусто."""
    return [name for name in value if isinstance(name, str) and DOMAIN_RE.fullmatch(name)][:16] \
        if isinstance(value, list) else []


def clean_entry(item: dict) -> dict:
    return {
        "role": "main" if item.get("role") == "main" else "spare",
        "state": item["state"] if item.get("state") in STATES else "unseen",
        "client_age": item["client_age"] if number(item.get("client_age")) else None,
        "cause": item["cause"] if item.get("cause") in CAUSES else None,
        "since": item["since"] if number(item.get("since")) else 0,
        "reason": str(item.get("reason") or "")[:200],
        "found": str(item.get("found") or "")[:200],
        "candidate": item["candidate"] if item.get("candidate") in CAUSES else None,
        "matches": item["matches"] if number(item.get("matches")) else 0,
        "told": item["told"] if item.get("told") in CAUSES else None,
        "told_at": item["told_at"] if number(item.get("told_at")) else 0,
        "announced": item.get("announced") is True,
    }


def write_state(cfg: Config, state: dict) -> None:
    cfg.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic_write(cfg.state_file, json.dumps(state, ensure_ascii=False) + "\n")


# --- Когда выводов не делают ---


def paused(cfg: Config, now: int) -> str:
    """Идёт deploy или плановые работы: службы перезапускаются намеренно."""
    try:
        if now - int(cfg.hold_file.stat().st_mtime) < 3 * 3600:
            return "идёт deploy"
    except OSError:
        pass
    try:
        # Дальше в отметке стоит причина работ, её пишет владелец.
        until = cfg.works_mark.read_text(encoding="utf-8", errors="replace").split("\n", 1)[0].strip()
        # Отметка со сроком дальше 12 часов записана при ушедших вперёд часах.
        if re.fullmatch(r"[0-9]{1,12}", until) and now < int(until) <= now + 43500:
            return "идут плановые работы"
    except (OSError, ValueError):
        pass
    return ""


# --- Сведения с FRONT ---


def ask_front(cfg: Config) -> tuple:
    """(сведения, чем не удалось) - vless-user domains --json через канал команд FRONT."""
    result = run(cfg.front_command, 90)
    if result.returncode != 0:
        lines = [line.strip() for line in result.stderr.splitlines() if line.strip()]
        return None, (lines[-1][:200] if lines else "FRONT не ответил")
    try:
        document = clean_document(json.loads(result.stdout))
    except (ValueError, KeyError, TypeError, AttributeError):
        return None, "FRONT ответил непонятно: обновите его, на ENTRY kalimera-deploy --resume"
    return document, ""


def clean_document(raw: dict) -> dict:
    """Проверенный ответ FRONT: имена доменов идут дальше в команды и сообщения."""
    if raw["schema"] != 1 or not isinstance(raw["domains"], list) or len(raw["domains"]) > 16:
        raise ValueError("schema")
    domains = []
    for item in raw["domains"]:
        name, state = item["name"], item["state"]
        if not isinstance(name, str) or not DOMAIN_RE.fullmatch(name) or state not in STATES:
            raise ValueError("domain")
        silent = item.get("silent")
        if state == "silent" and not number(silent):
            raise ValueError("silent")
        domains.append({
            "name": name,
            "role": "main" if item.get("role") == "main" else "spare",
            "state": state,
            "silent": silent if state == "silent" else None,
            "client_age": item["client_age"] if number(item.get("client_age")) else None,
        })
    return {"active": raw.get("active") is True, "domains": domains,
            "auto_age": raw["auto_age"] if number(raw.get("auto_age")) else None,
            "queue": clean_names(raw.get("queue")), "retired": clean_names(raw.get("retired"))}


# --- Проверки изнутри и из-за рубежа ---


def exit_interface(cfg: Config) -> str:
    """Туннель, через который сейчас идёт зарубежный трафик; пусто - его нет."""
    listing = run(["ip", "-4", "route", "show", "table", str(cfg.table)], 10).stdout
    for line in listing.splitlines():
        words = line.split()
        if words[:1] == ["default"] and "dev" in words[:-1]:
            name = words[words.index("dev") + 1]
            if name in cfg.interfaces:
                return name
    return ""


def probe(name: str, interface: str) -> tuple:
    """(ответил ли домен, чем не ответил). Ответ - любой ответ CDN по TLS, кроме 5xx.

    Телефону нужны имя, соединение и действующий сертификат: то же проверяет curl.
    Запрос идёт на главную страницу и до пути VLESS не доходит.
    """
    argv = ["curl", "-4", "-sS", "-o", "/dev/null", "--connect-timeout", "6", "--max-time", "10",
            "-w", "%{http_code}"]
    if interface:
        argv += ["--interface", interface]
    result = run([*argv, f"https://{name}/"], 20)
    if result.returncode != 0:
        return False, CURL_REASONS.get(result.returncode, f"ошибка curl {result.returncode}")
    code = result.stdout.strip()
    if not re.fullmatch(r"[1-4][0-9]{2}", code):
        return False, f"CDN отвечает {code[:3]}"
    return True, ""


def judge(name: str, witness: str, interface: str, ask=probe) -> tuple:
    """(причина или unclear, пояснение) для домена, который молчит у телефонов.

    witness - домен, через который телефоны сейчас приходят. Он обязан ответить и на
    эту проверку: иначе неисправно место проверки (сеть ENTRY, туннель, CDN не
    отвечает зарубежным адресам), а не домен.
    """
    places = [""] + ([interface] if interface else [])
    pairs = [(host, place) for place in places for host in (name, witness)]
    with ThreadPoolExecutor(max_workers=len(pairs)) as pool:
        answers = dict(zip(pairs, pool.map(lambda pair: ask(*pair), pairs)))
    inside, why = answers[(name, "")]
    if inside:
        return "subscribers", ""
    if not answers[(witness, "")][0]:
        return "unclear", f"с ENTRY не отвечает и {witness}: проверять неоткуда"
    if not interface:
        return "unclear", f"с ENTRY: {why}; туннеля до EXIT нет, проверить из-за рубежа нельзя"
    outside, outside_why = answers[(name, interface)]
    if outside:
        return "country", why
    if not answers[(witness, interface)][0]:
        return "unclear", f"с ENTRY: {why}; из-за рубежа не отвечает и {witness}"
    return "broken", why if why == outside_why else f"с ENTRY: {why}; из-за рубежа: {outside_why}"


def provider(name: str) -> str:
    """Чей это CDN: последние две части имени, на которое указывает CNAME домена; пусто - не видно."""
    try:
        answers = socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM, 0, socket.AI_CANONNAME)
    except (OSError, UnicodeError):
        return ""
    canonical = next((item[3] for item in answers if item[3]), "").rstrip(".").lower()
    if not canonical or canonical == name.lower():
        return ""
    return ".".join(canonical.split(".")[-2:])


def shared_silence(domains: list, whose=None) -> set:
    """Молчащие домены, у чьего CDN не осталось ни одного живого, а молчит их больше одного."""
    if sum(item["state"] == "silent" for item in domains) < 2:
        return set()
    groups: dict = {}
    for item in domains:
        owner = (whose or provider)(item["name"])
        if owner:
            groups.setdefault(owner, []).append(item)
    return {item["name"] for items in groups.values()
            if len(items) > 1 and all(entry["state"] == "silent" for entry in items) for item in items}


# --- Решение ---


def minutes(seconds: int) -> str:
    if seconds < 5400:
        return f"{max(1, seconds // 60)} мин"
    return f"{seconds // 3600} ч"


def replacement(name: str, queue: list) -> str:
    """Чем заменить домен: команда, если готовый домен есть, иначе - как его подготовить."""
    if queue:
        return f"vless-user domains replace {name}"
    return "готового домена нет, сначала kalimera-deploy --domains add ДОМЕН и kalimera-deploy --resume"


def cause_notice(name: str, entry: dict, alive: list, now: int, queue: list = ()) -> str:
    through = ", ".join(alive)
    text = f"Домен CDN {name}: телефоны не приходят через него {minutes(now - entry['since'])}, "
    text += f"а через {through} приходят. "
    cause = entry["cause"]
    if cause == "subscribers":
        text += "Сам домен с ENTRY отвечает: он закрыт у абонентов, либо закрыт его CDN."
    elif cause == "country":
        text += f"С ENTRY он тоже не отвечает ({entry['reason']}), а из-за рубежа отвечает: закрыт внутри страны."
    elif cause == "unclear":
        text += f"Причину проверить не удалось: {entry['reason']}. Посмотреть сейчас: kalimera-domains check."
    elif cause == "cdn":
        text += ("Вместе с ним замолчали все домены того же CDN: похоже, закрыт или не работает сам CDN. "
                 "Другой домен у этого же провайдера не поможет.")
    else:
        text += (f"Он не отвечает ни с ENTRY, ни из-за рубежа ({entry['reason']}): это сбой CDN, сертификата "
                 "или DNS, а не блокировка. Проверьте ресурс в кабинете CDN и запись DNS домена.")
    text += " Телефоны с -AUTO уже работают через запасной домен."
    if cause not in ("broken", "unclear"):
        text += f" Заменить его, на ENTRY: {replacement(name, queue)}."
    return text


def advance(state: dict, document: dict, now: int, verdicts: dict) -> list:
    """Обновить состояние по ответу FRONT и проверкам; вернуть сообщения.

    verdicts - {домен: (причина или unclear, пояснение)} для молчащих доменов.
    """
    notices = []
    previous, state["domains"] = state["domains"], {}
    alive = [item["name"] for item in document["domains"] if item["state"] == "working"]
    for item in document["domains"]:
        name = item["name"]
        entry = previous.get(name) or clean_entry({})
        entry.update({"role": item["role"], "state": item["state"], "client_age": item["client_age"]})
        state["domains"][name] = entry
        if item["state"] == "working":
            if entry["cause"] and entry["announced"]:
                notices.append(f"Домен CDN {name}: телефоны снова приходят через него.")
            entry.update({"cause": None, "since": 0, "reason": "", "found": "", "candidate": None, "matches": 0,
                          "announced": False})
            continue
        if item["state"] != "silent":
            # Телефонов с -AUTO нет или отметок нет: прежний вывод остаётся, новый не делается.
            entry.update({"candidate": None, "matches": 0})
            continue
        cause, reason = verdicts.get(name, ("unclear", "сравнить не с чем"))
        entry["found"] = reason
        if not entry["since"]:
            entry["since"] = max(1, now - item["silent"])
        entry["matches"] = entry["matches"] + 1 if entry["candidate"] == cause else 1
        entry["candidate"] = cause
        if entry["cause"] == cause:
            entry["reason"] = reason
            continue
        # Неудавшаяся проверка прежнего вывода не отменяет.
        if entry["cause"] and cause == "unclear":
            continue
        if entry["matches"] < (UNCLEAR_CHECKS if cause == "unclear" else CONFIRM_CHECKS):
            continue
        entry.update({"cause": cause, "reason": reason})
        if entry["told"] == cause and now - entry["told_at"] < NOTICE_SECONDS:
            continue
        entry.update({"told": cause, "told_at": now, "announced": True})
        notices.append(cause_notice(name, entry, alive, now, document["queue"]))
    return notices


def inspect(cfg: Config, document: dict) -> dict:
    """Проверить молчащие домены; {домен: (причина, пояснение)}."""
    silent = [item["name"] for item in document["domains"] if item["state"] == "silent"]
    witness = next((item["name"] for item in document["domains"] if item["state"] == "working"), "")
    if not silent or not witness:
        return {}
    shared = shared_silence(document["domains"])
    interface = exit_interface(cfg)
    return {name: ("cdn", "") if name in shared else judge(name, witness, interface) for name in silent}


def notify(cfg: Config, message: str) -> None:
    log(message)
    if cfg.notify_command and run([*cfg.notify_command, message], 45).returncode != 0:
        log("сообщение в Telegram не отправлено")


def tick(cfg: Config, now: int | None = None) -> None:
    now = int(time.time()) if now is None else now
    if cfg.off_file.exists() or paused(cfg, now):
        return
    document, problem = ask_front(cfg)
    state = read_state(cfg)
    if document is None:
        state.update({"misses": state["misses"] + 1, "problem": problem})
        write_state(cfg, state)
        return
    state.update({"checked": now, "misses": 0, "problem": "", "active": document["active"],
                  "auto_age": document["auto_age"], "queue": document["queue"], "retired": document["retired"]})
    notices = advance(state, document, now, inspect(cfg, document))
    # Состояние записывается до отправки: оборванная отправка не повторит сообщение.
    write_state(cfg, state)
    for message in notices:
        notify(cfg, message)


# --- Показ ---


def state_text(item: dict) -> str:
    if item["state"] == "working":
        return "телефоны приходят"
    if item["state"] == "silent":
        return "молчит"
    if item["state"] == "blind":
        return "CDN не передаёт Referer"
    if item["state"] == "idle":
        return "нет телефонов с -AUTO"
    return "ещё не приходили"


def age_text(seconds: int | None) -> str:
    if seconds is None:
        return "-"
    return "только что" if seconds < 90 else f"{minutes(seconds)} назад"


def domain_table(domains: dict, causes: dict) -> list:
    rows = [("ДОМЕН", "РОЛЬ", "ТЕЛЕФОНЫ", "ПОСЛЕДНИЙ ПРИХОД", "ПРИЧИНА")]
    for name, item in domains.items():
        rows.append((name, "основной" if item["role"] == "main" else "запасной", state_text(item),
                     age_text(item["client_age"]), causes.get(name, "") or "-"))
    widths = [max(len(row[column]) for row in rows) for column in range(len(rows[0]))]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip() for row in rows]
    return [lines[0], "  ".join("-" * width for width in widths), *lines[1:]]


def summary(domains: dict, causes: dict) -> str:
    silent = [name for name, item in domains.items() if item["state"] == "silent" or causes.get(name)]
    if silent:
        return "молчит " + ", ".join(silent)
    if any(item["state"] == "blind" for item in domains.values()):
        return "домены не различаются: CDN обязан передавать заголовок Referer"
    working = sum(item["state"] == "working" for item in domains.values())
    if working < len(domains):
        return f"телефоны приходят через {working} из {len(domains)}, молчащих доменов не видно"
    return f"телефоны приходят через все домены ({len(domains)})"


def show(domains: dict, causes: dict, known: dict) -> None:
    active, auto_age = known["active"], known["auto_age"]
    if not active or not domains:
        print("Датчик на FRONT не работает: сравнивать домены не с чем.")
        print("Он нужен, когда в профиле -AUTO больше одного домена этого каскада.")
        print("Запасной домен: kalimera-deploy --resume --enable-spare-cdn")
        return
    print()
    print("\n".join(domain_table(domains, causes)))
    print()
    print(f"Телефоны с -AUTO: {age_text(auto_age) if auto_age is not None else 'не приходили'}")
    print(f"Готовы на замену: {', '.join(known['queue']) or 'нет'}")
    if known["retired"]:
        print(f"Заменены: {', '.join(known['retired'])}. Записать в inventory: kalimera-deploy --resume")
    for name in [name for name, item in domains.items() if item["state"] == "silent"]:
        print(f"Заменить {name}: {replacement(name, known['queue'])}")
    print(f"Итог: {summary(domains, causes)}")


def command_status(cfg: Config, now: int) -> int:
    state = read_state(cfg)
    if cfg.off_file.exists():
        print("Наблюдение: выключено. Включить: kalimera-domains on")
    elif paused(cfg, now):
        print(f"Наблюдение: приостановлено, {paused(cfg, now)}")
    else:
        print("Наблюдение: включено, причину только показывает и сообщает")
    if not state["checked"]:
        print("Проверок ещё не было. Посмотреть сейчас: kalimera-domains check")
        if state["problem"]:
            print(f"FRONT: {state['problem']}")
        return 0
    print(f"Последняя проверка: {minutes(max(0, now - state['checked']))} назад")
    if state["problem"]:
        print(f"FRONT: {state['problem']}")
    causes = {name: cause_text(item) for name, item in state["domains"].items() if item["cause"] or item["state"] == "silent"}
    show(state["domains"], causes, state)
    return 0


def cause_text(item: dict) -> str:
    if not item["cause"]:
        # Домен замолчал недавно: одна проверка ещё ничего не подтверждает.
        return "молчит, причина проверяется" + (f" ({item['found']})" if item["found"] else "")
    text = CAUSE_TEXT[item["cause"]]
    return f"{text}: {item['reason']}" if item["reason"] else text


def command_check(cfg: Config) -> int:
    """Посмотреть сейчас: ничего не записывает и в подтверждение не засчитывается."""
    document, problem = ask_front(cfg)
    if document is None:
        print(f"FRONT: {problem}", file=sys.stderr)
        return 1
    verdicts = inspect(cfg, document)
    causes = {}
    for name, (cause, reason) in verdicts.items():
        causes[name] = f"{CAUSE_TEXT[cause]}: {reason}" if reason else CAUSE_TEXT[cause]
    domains = {item["name"]: item for item in document["domains"]}
    show(domains, causes, document)
    return 1 if verdicts else 0


def report_row(cfg: Config, now: int) -> tuple | None:
    """Строка cascade-check: (состояние, проверка, значение, что сделать) или None."""
    label = "домены CDN у телефонов"
    state = read_state(cfg)
    if cfg.off_file.exists() or paused(cfg, now):
        return None
    if state["misses"] >= FRONT_MISSES:
        return "WARN", label, f"FRONT не сообщает: {state['problem']}", "на ENTRY: kalimera-domains check"
    if not state["checked"] or not state["active"] or not state["domains"]:
        return None
    age = now - state["checked"]
    if age > cfg.interval * 6:
        return "WARN", label, f"последняя проверка {minutes(age)} назад", \
            "на ENTRY: systemctl status kalimera-domains.timer"
    troubled = {name: item for name, item in state["domains"].items() if item["cause"] or item["state"] == "silent"}
    if troubled:
        causes = {item["cause"] for item in troubled.values()}
        advice = f"телефоны с -AUTO работают через запасной домен; замена: {replacement(next(iter(troubled)), state['queue'])}"
        if causes == {"broken"}:
            advice = "проверьте ресурс в кабинете CDN, его сертификат и запись DNS"
        elif causes <= {None, "unclear"}:
            advice = "проверить сейчас: на ENTRY kalimera-domains check"
        return "WARN", label, "; ".join(f"{name} {cause_text(item)}" for name, item in troubled.items()), advice
    if any(item["state"] == "blind" for item in state["domains"].values()):
        return "WARN", label, "CDN не передаёт Referer, молчащий домен не определить", \
            "в кабинете CDN разрешите передачу заголовка Referer источнику"
    if state["retired"]:
        # До записи в inventory проверки каскада и DNS на ENTRY смотрят на прежний домен.
        return "WARN", label, "заменены на FRONT: " + ", ".join(state["retired"]), \
            "записать замену в inventory: kalimera-deploy --resume"
    return "OK", label, summary(state["domains"], {}), ""


def command_switch(cfg: Config, on: bool) -> int:
    cfg.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if on:
        cfg.off_file.unlink(missing_ok=True)
        print("Наблюдение за доменами CDN включено.")
        return 0
    cfg.off_file.touch(mode=0o600)
    # Прежние выводы стареют, пока никто не смотрит: после включения всё начнётся заново.
    cfg.state_file.unlink(missing_ok=True)
    print("Наблюдение за доменами CDN выключено до команды kalimera-domains on.")
    return 0


USAGE = "Использование: kalimera-domains [status|check|on|off]"


def main() -> int:
    arguments = sys.argv[1:] or ["status"]
    if arguments in (["--help"], ["-h"]):
        print(USAGE)
        return 0
    if len(arguments) != 1 or arguments[0] not in ("status", "check", "on", "off", "tick", "--report"):
        print(USAGE, file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        fail("Команда выполняется через управление KalimeraWG.")
    cfg = load_config()
    now = int(time.time())
    action = arguments[0]
    if action == "status":
        return command_status(cfg, now)
    if action == "check":
        return command_check(cfg)
    if action == "--report":
        row = report_row(cfg, now)
        if row is not None:
            print("\x1f".join(re.sub(r"[\x00-\x1f]", " ", field) for field in row))
        return 0
    cfg.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(cfg.state_dir / "lock", "w", encoding="ascii") as lock:
        if action == "tick":
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return 0
            tick(cfg)
            return 0
        fcntl.flock(lock, fcntl.LOCK_EX)
        return command_switch(cfg, action == "on")


if __name__ == "__main__":
    raise SystemExit(main())
