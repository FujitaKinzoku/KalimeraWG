#!/usr/bin/env python3
"""Изображения интерфейса из снимков вывода программ.

Запуск из корня репозитория: python scripts/docs/make_screen_images.py
Снимки лежат в scripts/docs/captures: ИМЯ.ansi (100 столбцов) и ИМЯ.narrow.ansi
(60 столбцов). Их создаёт scripts/docs/make_screens.py, который запускает
настоящие программы каскада на демонстрационных данных. Здесь снимки только
переводятся в SVG: assets/screen-ИМЯ.svg и assets/screen-ИМЯ-mobile.svg.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ansi_svg import render  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
CAPTURES = Path(__file__).resolve().parent / "captures"
ASSETS = ROOT / "assets"

# имя изображения: (снимок, команда в заголовке окна, подпись для чтения с экрана)
SCREENS = {
    "menu": ("01-menu", "kalimera", "Меню kalimera: состояние каскада и разделы действий"),
    "cascade-map": ("02-cascade-map", "kalimera-status --cascade", "Карта каскада: путь трафика, связи, серверы и ревизии"),
    "server": ("03-server-status", "kalimera-status", "Экран состояния сервера ENTRY"),
    "devices": ("04-devices-status", "vless-user status", "Устройства VLESS и состояние их подписок"),
    "paths": ("05-paths", "exit-path status", "Пути до EXIT: действующий путь, замеры скорости, резервы"),
    "revisions": ("06-revisions-behind", "kalimera-status --cascade", "Ревизии конфигурации серверов: один сервер отстаёт"),
    "diagnostics": ("07-diagnostics", "cascade-check", "Проверка каскада: строки по серверам и итог"),
    "journal": ("08-journal", "kalimera-deploy --journal", "Журнал операций контроллера"),
    "bucket": ("09-bucket", "vless-user bucket",
               "Аварийный канал через бакет S3: холодный резерв, включение на 12 часов, состояние и выключение"),
    "features": ("10-features", "kalimera", "Меню kalimera, раздел «Функции каскада»: что включено и что выключено"),
    "updates": ("11-updates", "kalimera-updates", "Проверка обновлений на EXIT: ядро, AmneziaWG, usque и wgcf"),
    "deploy": ("12-deploy-step", "kalimera-deploy --resume",
               "Экран хода deploy: шаги, текущая задача, счёт по серверам, изменения, шкала и путь журнала"),
    "install-key": ("13-first-login", "kalimera-deploy --resume --enable-standby-exit",
                    "Первый вход на новый сервер по SSH-ключу от пользователя с sudo: вопросы установщика"),
}


def build(target: Path = ASSETS) -> list[Path]:
    written = []
    for name, (capture, command, label) in SCREENS.items():
        for suffix, source, width, columns in (("", f"{capture}.ansi", 760, 100), ("-mobile", f"{capture}.narrow.ansi", 390, 60)):
            text = (CAPTURES / source).read_text(encoding="utf-8")
            path = target / f"screen-{name}{suffix}.svg"
            # В узком окне длинная команда наезжала на кнопки заголовка: там
            # остаётся имя программы.
            title = command if columns >= 100 or len(command) <= 36 else command.split()[0]
            path.write_text(render(text, title, width, columns, label), encoding="utf-8", newline="\n")
            written.append(path)
    return written


if __name__ == "__main__":
    for item in build():
        print(item.relative_to(ROOT).as_posix())
