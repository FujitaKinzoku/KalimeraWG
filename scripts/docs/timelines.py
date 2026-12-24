"""Схемы отказов: как меняются маршрут и транспорт во времени.

Каждый сценарий - данные: дорожки (что могло бы нести трафик), состояние каждой
дорожки в каждой фазе, подписи фаз и пояснения. Рисует их одна функция, поэтому
все схемы читаются одинаково: время идёт слева направо, сплошная зелёная полоса
несёт трафик, синяя стрелка - переход трафика. Числа взяты из docs/ и значений
по умолчанию ролей.
"""

from __future__ import annotations

from svgkit import SIZES, Svg, text_width

# состояние: (класс полосы, класс текста на ней)
STATES = {
    "run": ("b-run", "t-on"),
    "open": ("b-open", "t-tun"),
    "slow": ("b-slow", "t-res"),
    "bad": ("b-bad", "t-bad"),
}
LEGEND = {
    "run": ("несёт трафик", "carries traffic"),
    "open": ("открыт, проверяется", "open, being checked"),
    "slow": ("отвечает с задержками или потерями", "answers with delay or loss"),
    "bad": ("не отвечает", "not responding"),
    "idle": ("закрыт, не используется", "closed, not used"),
}
MOVE = ("переход трафика", "traffic moves")

SCENARIOS: dict[str, dict] = {
    "route-failover": {
        "title": ("EXIT перестал отвечать", "An EXIT stopped responding"),
        "sub": ("Три EXIT, трафик нёс основной. Время идёт слева направо.",
                "Three EXIT servers, the primary carried traffic. Time runs left to right."),
        "lanes": [("EXIT основной", "EXIT primary"), ("EXIT резервный", "EXIT standby"),
                  ("EXIT третий", "EXIT third")],
        "states": [("run", "bad", "bad", "open", "run"), ("idle", "open", "run", "run", "idle"),
                   ("idle", "open", "idle", "idle", "idle")],
        "marks": {1: ("отказ", "failure"), 2: ("30-40 с", "30-40 s"), 4: ("15 минут", "15 min")},
        "moves": [(2, 0, 1), (4, 1, 0)],
        "captions": [
            ("Обычная работа: трафик через основной, резервы закрыты.",
             "Normal operation: traffic through the primary, standbys closed."),
            ("Основной молчит: оба резерва открыты и проверяются.",
             "The primary is silent: both standbys are opened and checked."),
            ("Трафик на резервном, третий снова закрыт.", "Traffic is on the standby; the third closes again."),
            ("Основной снова отвечает, за ним идёт наблюдение.", "The primary answers again and is being watched."),
            ("15 минут без сбоев: трафик вернулся на основной.",
             "15 minutes without failures: traffic is back on the primary."),
        ],
        "legend": {"idle": ("туннель закрыт (холодный резерв)", "tunnel closed (cold standby)")},
        "notes": [
            ("В режиме самого быстрого пути постоянного основного нет: трафик уходит на самый быстрый из "
             "отвечающих и остаётся там, пока другой путь не окажется лучше.",
             "In fastest-path mode there is no fixed primary: traffic moves to the fastest path that answers and "
             "stays there until another one proves better."),
        ],
    },
    "fail-slow": {
        "title": ("Путь замедлился или теряет пакеты", "A path slows down or loses packets"),
        "sub": ("Режим самого быстрого пути: каскад не ждёт, пока вечерняя перегрузка станет отказом.",
                "Fastest-path mode: the cascade does not wait for evening congestion to become an outage."),
        "lanes": [("EXIT основной", "EXIT primary"), ("EXIT резервный", "EXIT standby"),
                  ("EXIT третий", "EXIT third")],
        "states": [("run", "slow", "idle", "open", "run"), ("idle", "idle", "idle", "open", "idle"),
                   ("idle", "open", "run", "run", "idle")],
        "marks": {1: ("ухудшение", "degradation"), 2: ("3 минуты", "3 min"), 3: ("30 минут", "30 min"),
                  4: ("2 круга замеров", "2 rounds")},
        "moves": [(2, 0, 2), (4, 2, 0)],
        "captions": [
            ("Трафик идёт по самому быстрому пути.", "Traffic runs on the fastest path."),
            ("Задержка выше обычной на 30% или 2,5% проверок с потерей: открыт кандидат.",
             "Delay 30% above normal or 2.5% of checks with loss: a candidate is opened."),
            ("Кандидат 3 минуты подряд лучше: трафик на нём.",
             "The candidate has been better for 3 minutes: traffic moves to it."),
            ("Повторный выбор: все пути измерены заново. Дальше - раз в час.",
             "A new choice: every path is measured again, then once an hour."),
            ("Прежний путь снова быстрее и устойчив: трафик на нём.",
             "The former path is faster and stable again: traffic is back on it."),
        ],
        "legend": {"idle": ("туннель закрыт (холодный резерв)", "tunnel closed (cold standby)")},
        "notes": [
            ("Без метаний: ради одной скорости трафик переходит, только если другой путь в двух кругах замеров "
             "быстрее в 1,25 раза и на 15 Мбит/с. Путь, с которого трафик ушёл вынужденно, проходит испытательный "
             "срок: 10 минут чистых проверок, при повторных уходах - 20 и 40.",
             "No flapping: for speed alone traffic moves only if another path is 1.25 times and 15 Mbit/s faster in "
             "two measurement rounds. A path that traffic was forced to leave passes a probation period: 10 minutes "
             "of clean checks, 20 and 40 after repeated departures."),
            ("Если теряют все пути, трафик идёт по тому, который теряет меньше.",
             "If every path loses packets, traffic uses the one that loses least."),
        ],
    },
    "fail-transport": {
        "title": ("UDP заблокирован: туннель уходит в TLS", "UDP is blocked: the tunnel moves into TLS"),
        "sub": ("Меняется только транспорт: сервер, ключи и маршруты прежние.",
                "Only the transport changes: the server, keys and routes stay the same."),
        "lanes": [("Туннель по UDP", "Tunnel over UDP"), ("Тот же туннель в TLS", "Same tunnel in TLS")],
        "states": [("run", "bad", "bad", "open", "run"), ("idle", "open", "run", "run", "idle")],
        "marks": {1: ("блокировка", "block"), 2: ("≈ 1,5 минуты", "≈ 1.5 min"), 3: ("раз в сутки", "once a day")},
        "moves": [(2, 0, 1), (4, 1, 0)],
        "captions": [
            ("AmneziaWG 3.1 идёт по UDP, порт TLS закрыт.", "AmneziaWG 3.1 runs over UDP, the TLS port is closed."),
            ("Через 30 секунд меняется исходный порт, через минуту ENTRY пробует TLS.",
             "After 30 seconds the source port changes; after a minute ENTRY tries TLS."),
            ("EXIT открыл TLS и закрыл UDP: трафик идёт по TCP внутри TLS 1.3.",
             "EXIT has opened TLS and closed UDP: traffic runs over TCP inside TLS 1.3."),
            ("Прямой путь проверяется снова: по расписанию или exit-path retest.",
             "The direct path is tried again: on schedule or by exit-path retest."),
            ("UDP проходит: трафик вернулся на прямой транспорт.",
             "UDP works: traffic is back on the direct transport."),
        ],
        "legend": {"bad": ("заблокирован", "blocked")},
        "notes": [
            ("Если у другого EXIT туннель по UDP работает, трафик за 30-40 секунд уходит на него: прямой транспорт "
             "предпочтительнее запасного. Снаружи запасной транспорт - одно обычное HTTPS-соединение.",
             "If UDP still works to another EXIT, traffic moves there in 30-40 seconds: the direct transport is "
             "preferred to the fallback one. From outside the fallback is a single ordinary HTTPS connection."),
        ],
    },
    "fail-address": {
        "title": ("Адрес EXIT заблокирован", "An EXIT address is blocked"),
        "sub": ("ENTRY отличает блокировку адреса от блокировки туннеля и от сбоя сервера.",
                "ENTRY tells a blocked address from a blocked tunnel and from a server failure."),
        "lanes": [("EXIT основной", "EXIT primary"), ("EXIT резервный", "EXIT standby")],
        "states": [("run", "bad", "bad", "bad", "run"), ("idle", "open", "run", "run", "idle")],
        "marks": {1: ("блокировка", "block"), 2: ("30-40 с", "30-40 s"), 3: ("≈ 5 минут", "≈ 5 min"),
                  4: ("замена", "replaced")},
        "moves": [(2, 0, 1), (4, 1, 0)],
        "captions": [
            ("Трафик идёт через основной EXIT.", "Traffic runs through the primary EXIT."),
            ("Адрес закрыт для соединений из России.", "The address is closed to connections from Russia."),
            ("Трафик уже на резервном, причина выясняется.", "Traffic is already on the standby; the cause is being found."),
            ("Из России адрес молчит, из-за рубежа отвечает: это блокировка.",
             "Silent from Russia, answering from abroad: the address is blocked."),
            ("Сервер заменён одной командой, трафик вернулся.", "The server is replaced with one command; traffic is back."),
        ],
        "legend": {"bad": ("недоступен", "unreachable"),
                   "idle": ("туннель закрыт (холодный резерв)", "tunnel closed (cold standby)")},
        "notes": [
            ("Причина приходит в Telegram и видна в exit-path status и cascade-check. Замена основного EXIT: "
             "kalimera-deploy --resume --replace-exit. Обратная проверка показывает, не односторонняя ли блокировка.",
             "The cause arrives in Telegram and is shown by exit-path status and cascade-check. Replacing the primary "
             "EXIT: kalimera-deploy --resume --replace-exit. The reverse probe shows whether the block is one-way."),
        ],
    },
    "fail-none": {
        "title": ("Не отвечает ни один EXIT", "No EXIT responds"),
        "sub": ("Зарубежный трафик не выходит с адреса ENTRY, российские сайты продолжают открываться.",
                "Foreign traffic never leaves from the ENTRY address; Russian sites keep working."),
        "lanes": [("Пути до EXIT", "Paths to EXIT"), ("Зарубежный трафик", "Foreign traffic"),
                  ("Российский трафик", "Russian traffic")],
        "states": [("run", "bad", "run"), ("run", "bad", "run"), ("run", "run", "run")],
        "labels": {(0, 1): ("все открыты и проверяются", "all open and being checked"),
                   (1, 1): ("отклоняется на ENTRY", "rejected at ENTRY"),
                   (2, 0): ("напрямую с ENTRY, без перерыва", "directly from ENTRY, without a break")},
        "marks": {1: ("отказ всех путей", "every path fails"), 2: ("ответил первый", "the first one answers")},
        "moves": [],
        "captions": [
            ("Обычная работа.", "Normal operation."),
            ("Пути проверяются каждые 10 секунд. С адреса ENTRY зарубежный трафик не выходит.",
             "Paths are checked every 10 seconds. Foreign traffic does not leave from the ENTRY address."),
            ("Трафик идёт через тот EXIT, который ответил.", "Traffic uses the EXIT that answered."),
        ],
        "legend": {"run": ("идёт", "flows"), "bad": ("не проходит", "does not pass")},
        "notes": [],
    },
    "fail-client": {
        "title": ("AmneziaWG заблокирован у устройства", "AmneziaWG is blocked for the device"),
        "sub": ("Запасные входы по TLS. Профили выдаются заранее, после ENTRY маршрут прежний.",
                "Fallback entries over TLS. Profiles are issued in advance; after ENTRY the route is the same."),
        "lanes": [("AmneziaWG · UDP", "AmneziaWG · UDP"), ("VLESS → FRONT", "VLESS → FRONT"),
                  ("VLESS → CDN → FRONT", "VLESS → CDN → FRONT")],
        "states": [("run", "bad", "bad", "bad", "run"), ("idle", "idle", "run", "bad", "idle"),
                   ("idle", "idle", "idle", "run", "idle")],
        "marks": {1: ("блокировка", "block"), 3: ("белые списки", "allowlists")},
        "moves": [(2, 0, 1), (3, 1, 2), (4, 2, 0)],
        "captions": [
            ("Устройство подключено к ENTRY напрямую.", "The device is connected to ENTRY directly."),
            ("Оператор связи блокирует AmneziaWG.", "The carrier blocks AmneziaWG."),
            ("Включён профиль VLESS: снаружи это обычный HTTPS.", "The VLESS profile is on: from outside it is plain HTTPS."),
            ("Открываются только разрешённые сайты: вход через облачный CDN.",
             "Only approved sites open: the entry is a cloud CDN."),
            ("Ограничения сняты: снова AmneziaWG.", "Restrictions are lifted: AmneziaWG again."),
        ],
        "legend": {"bad": ("заблокирован", "blocked"), "run": ("устройство подключено", "device connected"),
                   "idle": ("не используется", "not used")},
        "notes": [
            ("Вход выбирает человек в приложении. Если резервом служит второй каскад, профиль AUTO переключается "
             "между каскадами сам.",
             "The person picks the entry in the app. When a second cascade serves as a reserve, the AUTO profile "
             "switches between the cascades by itself."),
        ],
    },
    "fail-warp": {
        "title": ("WARP отвечает с задержками или молчит", "WARP stalls or goes silent"),
        "sub": ("Сторож на каждом EXIT проверяет WARP каждые 10 секунд настоящими соединениями.",
                "A watchdog on every EXIT checks WARP every 10 seconds with real connections."),
        "lanes": [("Через WARP", "Through WARP"), ("Напрямую с EXIT", "Directly from EXIT")],
        "states": [("run", "slow", "slow", "open", "run"), ("idle", "idle", "run", "run", "idle")],
        "marks": {1: ("перебой", "stall"), 2: ("10-20 с", "10-20 s"), 4: ("90 с", "90 s")},
        "moves": [(2, 0, 1), (4, 1, 0)],
        "captions": [
            ("Сайты видят адрес Cloudflare.", "Websites see a Cloudflare address."),
            ("Две проверки подряд с задержкой или без ответа.", "Two checks in a row are late or unanswered."),
            ("Новые соединения выходят с адреса EXIT, открытые ждут на WARP до 2 минут.",
             "New connections leave from the EXIT address; open ones wait on WARP for up to 2 minutes."),
            ("WARP отвечает: копится 90 секунд проверок без задержек.",
             "WARP answers: 90 seconds of clean checks are collected."),
            ("Новые соединения снова через WARP, прямые доживают до конца.",
             "New connections use WARP again; direct ones live until they end."),
        ],
        "legend": {"slow": ("задержки или нет ответа", "delays or no answer"), "idle": ("не используется", "not used")},
        "notes": [
            ("При частых перебоях срок возврата растёт, самое большее до 10 минут. О затяжных перебоях приходит одно "
             "сообщение в Telegram в начале и одно в конце.",
             "When stalls are frequent the return period grows, up to 10 minutes at most. A long stretch of stalls "
             "brings one Telegram message at the start and one at the end."),
        ],
    },
    "fail-zero-trust": {
        "title": ("Zero Trust перестал отвечать", "Zero Trust stopped responding"),
        "sub": ("Меняется протокол и учётная запись Cloudflare, EXIT остаётся тем же.",
                "The protocol and the Cloudflare account change; the EXIT stays the same."),
        "lanes": [("WireGuard · Zero Trust", "WireGuard · Zero Trust"), ("MASQUE · WARP", "MASQUE · WARP"),
                  ("Напрямую с EXIT", "Directly from EXIT")],
        "states": [("run", "bad", "idle", "idle", "open", "run"), ("idle", "idle", "open", "run", "run", "idle"),
                   ("idle", "run", "run", "idle", "idle", "idle")],
        "marks": {1: ("отказ", "failure"), 2: ("5 минут", "5 min"), 3: ("90 с", "90 s"), 4: ("30 минут", "30 min"),
                  5: ("15 минут", "15 min")},
        "moves": [(1, 0, 2), (3, 2, 1), (5, 1, 0)],
        "captions": [
            ("Трафик идёт через вашу организацию Cloudflare.", "Traffic runs through your Cloudflare organization."),
            ("Через 10-20 секунд - напрямую. Пробуются другие серверы Cloudflare.",
             "Direct exit after 10-20 seconds. Other Cloudflare servers are tried."),
            ("Запущен MASQUE, туннель проверяется.", "MASQUE is started and checked."),
            ("Трафик через MASQUE: адрес снова Cloudflare.", "Traffic over MASQUE: a Cloudflare address again."),
            ("WireGuard проверяется отдельно, трафик не трогается.", "WireGuard is probed aside; traffic is not touched."),
            ("15 минут без задержек: снова Zero Trust.", "15 minutes without delay: Zero Trust again."),
        ],
        "legend": {"idle": ("выключен", "off")},
        "notes": [
            ("Если Cloudflare заблокирует организацию, так же на MASQUE перейдут все EXIT. Если не отвечают оба "
             "протокола, трафик выходит с адреса EXIT: связь не пропадает.",
             "If Cloudflare suspends the organization, every EXIT moves to MASQUE the same way. If neither protocol "
             "answers, traffic leaves from the EXIT address: connectivity is kept."),
            ("Без Zero Trust порядок тот же: WireGuard работает на обычной регистрации WARP.",
             "Without Zero Trust the order is the same: WireGuard uses the ordinary WARP registration."),
        ],
    },
    "fail-proxy": {
        "title": ("SOAX перестал отвечать", "SOAX stopped responding"),
        "sub": ("Прокси чинит себя сам, а российский трафик не останавливается.",
                "The proxy session repairs itself, and Russian traffic does not stop."),
        "lanes": [("Через SOAX", "Through SOAX"), ("Напрямую с ENTRY", "Directly from ENTRY")],
        "states": [("run", "bad", "bad", "open", "run"), ("idle", "idle", "run", "run", "idle")],
        "marks": {1: ("отказ", "failure"), 2: ("≈ 1 минута", "≈ 1 min"), 4: ("3 проверки", "3 checks")},
        "moves": [(2, 0, 1), (4, 1, 0)],
        "captions": [
            ("Выбранные сайты видят адрес российского провайдера.", "Selected sites see a Russian ISP address."),
            ("Автонастройка просит новый адрес, затем берёт следующий уровень.",
             "Auto-tuning asks for a new address, then takes the next level."),
            ("Шесть проверок без ответа: списки идут напрямую с ENTRY.",
             "Six checks without an answer: the lists go directly from ENTRY."),
            ("Сессия восстановлена, прокси проверяется.", "The session is restored and the proxy is checked."),
            ("Трафик вернулся на прокси.", "Traffic is back on the proxy."),
        ],
        "legend": {"idle": ("не используется", "not used")},
        "notes": [
            ("Отказ по правилам SOAX (финансовые и государственные сайты) - другой случай: напрямую с ENTRY идёт "
             "только этот сайт, остальные остаются на прокси.",
             "A refusal by SOAX rules (financial and government sites) is a different case: only that site goes "
             "directly from ENTRY, the rest stay on the proxy."),
        ],
    },
    "fail-cdn": {
        "title": ("Облачный CDN недоступен для устройства", "The cloud CDN is unreachable for the device"),
        "sub": ("Запасные пути -AUTO перебирает сам; последний резерв, канал через бакет, включает владелец.",
                "-AUTO walks the spare paths by itself; the last reserve, the bucket channel, is switched on by "
                "the owner."),
        "lanes": [("Основной CDN", "Main CDN"), ("Запасной CDN", "Spare CDN"),
                  ("Резервный каскад", "Reserve cascade"), ("Бакет S3", "S3 bucket")],
        "states": [("run", "bad", "bad", "bad", "bad", "run"), ("open", "open", "run", "bad", "bad", "open"),
                   ("open", "open", "open", "run", "bad", "open"), ("idle", "idle", "idle", "idle", "run", "idle")],
        "marks": {1: ("отказ CDN", "CDN fails"), 2: ("15-30 с", "15-30 s"), 3: ("отказ запасного", "spare fails"),
                  4: ("вручную", "by hand"), 5: ("вручную", "by hand")},
        "moves": [(2, 0, 1), (3, 1, 2), (4, 2, 3), (5, 3, 0)],
        "captions": [
            ("-AUTO ведёт трафик через основной CDN.", "-AUTO sends traffic through the main CDN."),
            ("Основной CDN не отвечает устройству.", "The main CDN stops answering the device."),
            ("Две проверки из трёх неудачны: запасной CDN.", "Two checks out of three failed: the spare CDN."),
            ("Запасной CDN тоже исключён: резервный каскад.",
             "The spare CDN is excluded too: the reserve cascade."),
            # На узкой схеме отметок «вручную» нет: о том, что оба шага делает человек, говорят сами подписи.
            ("Не отвечает ни один путь: владелец включает канал, на устройстве выбирают -BUCKET.",
             "No path answers: the owner switches the channel on, -BUCKET is picked on the device."),
            ("CDN вернулся: на устройстве снова выбирают -AUTO, канал выключают командой.",
             "The CDN is back: -AUTO is picked on the device again, the channel is switched off by command."),
        ],
        "legend": {"open": ("проверяется профилем -AUTO", "probed by the -AUTO profile"),
                   "bad": ("недоступен", "unreachable"),
                   "idle": ("холодный резерв: служба остановлена", "cold reserve: the service is stopped")},
        "notes": [
            ("Когда основной CDN снова отвечает, -AUTO возвращается на него сам. Запасной CDN, оставленный в "
             "холодном резерве, в -AUTO не входит: тогда профиль -SPARE выбирают в приложении.",
             "When the main CDN answers again, -AUTO returns to it by itself. A spare CDN kept in cold reserve is "
             "not part of -AUTO: the -SPARE profile is then picked in the app."),
            ("Канал через бакет в -AUTO не входит. Его включают на FRONT командой vless-user bucket on, с ENTRY - "
             "kalimera-on front vless-user bucket on, и выключают командой bucket off. В режиме «стук» канал будит "
             "само подключение профилем -BUCKET.",
             "The bucket channel is not part of -AUTO. It is switched on with vless-user bucket on on FRONT, or "
             "kalimera-on front vless-user bucket on from ENTRY, and off with bucket off. In “knock” mode a "
             "connection with the -BUCKET profile wakes the channel by itself."),
        ],
    },
}


def _bars(s: Svg, spec: dict, index: int, edges: list[float], rows: list[float], height: float) -> None:
    """Полосы дорожек: соседние одинаковые фазы - одной полосой, подпись - если помещается."""
    for lane, y in enumerate(rows):
        states, phase = spec["states"][lane], 0
        while phase < len(states):
            state, last = states[phase], phase
            while last + 1 < len(states) and states[last + 1] == state:
                last += 1
            x0, x1 = edges[phase], edges[last + 1]
            if state == "idle":
                s.line([(x0 + 4, y + height / 2), (x1 - 4, y + height / 2)], "idle", arrow=False)
            else:
                bar, text = STATES[state]
                s.rect(x0 + 2, y, x1 - x0 - 4, height, bar, 5)
                label = spec.get("labels", {}).get((lane, phase))
                if label and text_width(label[index], SIZES["t-on"], True) < x1 - x0 - 16:
                    s.text((x0 + x1) / 2, y + height / 2 + 4, label[index], text, "middle")
            phase = last + 1


def _arrows(s: Svg, spec: dict, edges: list[float], rows: list[float], height: float) -> None:
    for edge, source, target in spec["moves"]:
        x = edges[edge]
        if target > source:
            s.line([(x, rows[source] + height), (x, rows[target])], "main", width=2.6)
        else:
            s.line([(x, rows[source]), (x, rows[target] + height)], "main", width=2.6)


def timeline(name: str, lang: str, narrow: bool) -> Svg:
    spec, index = SCENARIOS[name], 0 if lang == "ru" else 1
    title, sub = spec["title"][index], spec["sub"][index]
    lanes = [lane[index] for lane in spec["lanes"]]
    captions = [caption[index] for caption in spec["captions"]]
    notes = [note[index] for note in spec["notes"]]
    count = len(captions)
    used = {state for states in spec["states"] for state in states}
    legend = [(kind if kind == "idle" else f"box:b-{kind}", spec.get("legend", {}).get(kind, words)[index])
              for kind, words in LEGEND.items() if kind in used]
    if spec["moves"]:
        legend.append(("main", MOVE[index]))
    desc = f"{sub} " + " ".join(f"{number}. {caption}" for number, caption in enumerate(captions, 1))

    if not narrow:
        s = Svg(760, 400, title, desc)
        s.text(20, 30, title, "t-title")
        s.text(20, 50, sub, "t-sub")
        left = 172.0
        step = (744.0 - left) / count
        edges = [left + step * number for number in range(count + 1)]
        rows = [102.0 + 50 * lane for lane in range(len(lanes))]
        bottom = rows[-1] + 26
        depth = max(s.lines_of(caption, step - 12, "t-det") for caption in captions) * 16.5
        s.rect(14, 68, 732, bottom + 22 + depth - 68, "zone", 10)
        for number, edge in enumerate(edges[1:-1], 1):
            s.parts.append(f'<path d="M{edge:g},94 L{edge:g},{bottom + 14 + depth:g}" class="tick" fill="none"/>')
            if number in spec["marks"]:
                s.text(edge, 88, spec["marks"][number][index], "t-lab", "middle")
        for lane, y in enumerate(rows):
            s.text(26, y + 17, lanes[lane], "t-lane")
        _bars(s, spec, index, edges, rows, 26)
        _arrows(s, spec, edges, rows, 26)
        for number, caption in enumerate(captions):
            s.block((edges[number] + edges[number + 1]) / 2, bottom + 22, caption, step - 12, "t-det", "middle")
        y = s.legend(20, bottom + depth + 46, legend)
        for note in notes:
            y = s.block(20, y + 4, note, 720, "t-det")
        s.height = int(y + 4)
        return s

    s = Svg(390, 700, title, desc)
    y = s.block(16, 28, title, 358, "t-title")
    y = s.block(16, y - 4, sub, 358, "t-sub")
    top = y + 2
    step = 350.0 / count
    edges = [20.0 + step * number for number in range(count + 1)]
    rows = [top + 60 + 54 * lane for lane in range(len(lanes))]
    bottom = rows[-1] + 22
    s.rect(10, top, 370, bottom + 14 - top, "zone", 10)
    for number in range(count):
        s.number((edges[number] + edges[number + 1]) / 2, top + 20, number + 1)
    for edge in edges[1:-1]:
        s.parts.append(f'<path d="M{edge:g},{top + 10:g} L{edge:g},{bottom + 6:g}" class="tick" fill="none"/>')
    _bars(s, spec, index, edges, rows, 22)
    _arrows(s, spec, edges, rows, 22)
    for lane, row in enumerate(rows):
        s.text(22, row - 6, lanes[lane], "t-lab halo")
    y = bottom + 38
    for number, caption in enumerate(captions):
        s.number(26, y - 4, number + 1)
        # На узкой схеме отметок над полосами нет: срок, которого нет в подписи, стоит перед ней.
        mark = spec["marks"].get(number, ("", ""))[index]
        told = not any(char.isdigit() for char in mark) or mark in caption
        text = caption if told else f"{mark}. {caption}"
        y = s.block(44, y, text[0].upper() + text[1:], 330, "t-det") + 5
    y = s.legend(16, y + 12, legend, gap=14)
    for note in notes:
        y = s.block(16, y + 5, note, 358, "t-det")
    s.height = int(y + 4)
    return s
