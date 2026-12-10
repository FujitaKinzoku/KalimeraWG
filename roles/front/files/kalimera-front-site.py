#!/usr/bin/env python3
"""Сайт в корне FRONT: сайт туристического агентства.

Nginx на FRONT отвечает не только на путь XHTTP: всё остальное получает этот
сайт. Без него домен с настоящим сертификатом на любой запрос отдавал 404 и
выглядел заглушкой - у настоящего сайта есть страницы, разделы, формы, карта
сайта и прочие признаки, которых у заглушки нет. Этот сборщик собирает сайт
вымышленного туристического агентства: главная, каталог направлений и страницы
направлений, витрина туров с поиском и фильтром, страницы туров, услуги, «о
компании», контакты, вопросы и ответы, вход, регистрация, восстановление
пароля, личный кабинет, политика конфиденциальности, условия использования,
своя страница 404, лента, карта сайта и значок.

Агентство ВЫМЫШЛЕННОЕ. Название, домен, контакты, цвета и оформление выводятся
из случайного зерна установки (название можно задать явно), поэтому у каждой
установки сайт свой, а после замены FRONT остаётся прежним. Формы НИЧЕГО не
передают и не сохраняют: у полей нет атрибута name, у форм нет action и метода
POST, сценарий лишь показывает обычное сообщение и не делает сетевых запросов.
Сайт физически неспособен собрать учётные данные. Используется только
стандартная библиотека Python.
"""

from __future__ import annotations

import argparse
import colorsys
import datetime as dt
import hashlib
import html
import json
import math
import os
import re
import shutil
import struct
import sys
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from string import Template

# Меняется только намеренно: от неё зависит, пересобирается ли сайт при
# обновлении каскада. Правка генератора без смены номера оставляет уже
# собранный сайт как есть, и его страницы не получают новые даты и ETag.
GENERATOR_REVISION = 2

MASK = (1 << 64) - 1
UTC = dt.timezone.utc


class SiteError(Exception):
    """Настройки сайта нельзя применить."""


class Rng:
    """Собственный генератор случайных чисел (splitmix64).

    random из стандартной библиотеки не подходит: его методы меняли алгоритм
    между версиями Python, а сайт обязан собираться одинаково на прежнем и на
    новом FRONT. Каждая часть сайта получает свой поток по метке, поэтому
    изменение одной части не сдвигает остальные.
    """

    def __init__(self, seed: str, *labels: object) -> None:
        material = "\x1f".join([seed, *(str(label) for label in labels)])
        digest = hashlib.sha256(material.encode("utf-8")).digest()
        self.state = int.from_bytes(digest[:8], "big")

    def next(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK
        value = self.state
        value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & MASK
        value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & MASK
        return value ^ (value >> 31)

    def random(self) -> float:
        return (self.next() >> 11) / float(1 << 53)

    def below(self, limit: int) -> int:
        return self.next() % limit

    def randint(self, low: int, high: int) -> int:
        return low + self.below(high - low + 1)

    def uniform(self, low: float, high: float) -> float:
        return low + (high - low) * self.random()

    def chance(self, probability: float) -> bool:
        return self.random() < probability

    def choice(self, items):
        return items[self.below(len(items))]

    def shuffle(self, items: list) -> None:
        for index in range(len(items) - 1, 0, -1):
            other = self.below(index + 1)
            items[index], items[other] = items[other], items[index]

    def sample(self, items, count: int) -> list:
        pool = list(items)
        self.shuffle(pool)
        return pool[:count]


def esc(text: object) -> str:
    return html.escape(str(text), quote=True)


def num(value: float) -> str:
    """Число для SVG: один знак после запятой, без хвоста '.0' и без '-0'."""
    text = f"{value:.1f}"
    if text.endswith(".0"):
        text = text[:-2]
    return "0" if text == "-0" else text


# --- цвет -------------------------------------------------------------------


def rgb(color: str) -> tuple[int, int, int]:
    return int(color[1:3], 16), int(color[3:5], 16), int(color[5:7], 16)


def to_hex(red: float, green: float, blue: float) -> str:
    parts = (max(0, min(255, round(part))) for part in (red, green, blue))
    return "#%02x%02x%02x" % tuple(parts)


def mix(first: str, second: str, share: float) -> str:
    one, two = rgb(first), rgb(second)
    return to_hex(*(a + (b - a) * share for a, b in zip(one, two)))


def rotate(color: str, degrees: float) -> str:
    red, green, blue = (part / 255 for part in rgb(color))
    hue, light, saturation = colorsys.rgb_to_hls(red, green, blue)
    red, green, blue = colorsys.hls_to_rgb((hue + degrees / 360) % 1, light, saturation)
    return to_hex(red * 255, green * 255, blue * 255)


def luminance(color: str) -> float:
    red, green, blue = rgb(color)
    return (0.2126 * red + 0.7152 * green + 0.0722 * blue) / 255


def readable(background: str) -> str:
    """Тёмный или светлый текст - чтобы он читался на фоне background."""
    return "#15202b" if luminance(background) > 0.55 else "#ffffff"


# Палитры: ключ, название по-русски и по-английски, фон, тушь, цвета. Оттенки
# каждой установки дополнительно сдвигаются на свой угол, поэтому даже при одной
# палитре цвета у установок разные.
PALETTES = (
    ("sand", "Песок", "Sand", "#f3ead7", "#2b2a27", ("#c8553d", "#f28f3b", "#588b8b", "#2d3047")),
    ("harbour", "Гавань", "Harbour", "#eef2f3", "#1d2a35", ("#1f6f8b", "#2a7f9e", "#e6a04b", "#e45826")),
    ("moss", "Мох", "Moss", "#f1f0e4", "#22301f", ("#4f6f52", "#6a994e", "#2f5d50", "#b5651d")),
    ("ink", "Тушь", "Ink", "#f7f5f0", "#16161a", ("#30507d", "#4a6fa5", "#3f7d6e", "#b23a48")),
    ("dusk", "Сумерки", "Dusk", "#1f2033", "#f2e9e4", ("#c9ada7", "#9a8c98", "#4a4e69", "#f2cc8f")),
    ("clay", "Глина", "Clay", "#f6efe9", "#3a2e2a", ("#a44a3f", "#c06b3e", "#6b705c", "#8a6d3b")),
    ("frost", "Иней", "Frost", "#f4f8fb", "#1b263b", ("#2a4f7c", "#3d6fa5", "#2e8b8b", "#e63946")),
    ("plum", "Слива", "Plum", "#f5eef4", "#2d1e2f", ("#6d466b", "#8a5b86", "#3f7d6e", "#c06b3e")),
    ("signal", "Сигнал", "Signal", "#fafafa", "#111111", ("#c0392b", "#1d3557", "#d99a1c", "#2a9d8f")),
    ("night", "Ночь", "Night", "#101418", "#e8e6e3", ("#2f7f8c", "#3a506b", "#d7a93a", "#ee6c4d")),
    ("paper", "Бумага", "Paper", "#fbf8f1", "#33312e", ("#4a4a44", "#8c7a3a", "#2f6f6f", "#9a5b3b")),
    ("kelp", "Водоросли", "Kelp", "#eaf0ea", "#17301c", ("#2f5d50", "#4f8f5a", "#9a5b3b", "#386273")),
)


@dataclass(frozen=True)
class Palette:
    key: str
    name: str
    background: str
    ink: str
    colors: tuple[str, ...]


def palette_for(entry: tuple, language: str, shift: float) -> Palette:
    key, russian, english, background, ink, colors = entry
    return Palette(
        key=key,
        name=russian if language == "ru" else english,
        background=rotate(background, shift),
        ink=rotate(ink, shift),
        colors=tuple(rotate(color, shift) for color in colors),
    )


# --- иллюстрации ------------------------------------------------------------
#
# Каждому направлению и туру рисуется своя абстрактная «открытка»: градиент неба,
# солнце и слои по мотиву направления. Элементы - только обычные фигуры SVG с
# атрибутами представления (без inline style), чтобы строгий CSP не мешал.

SCENE_MOTIFS = ("coast", "mountains", "city", "islands", "desert", "forest", "north")


def _gradient(identifier: str, stops: list[tuple[float, str]], vertical: bool = True) -> str:
    coords = 'x1="0" y1="0" x2="0" y2="1"' if vertical else 'x1="0" y1="0" x2="1" y2="0"'
    body = "".join(f'<stop offset="{num(offset)}" stop-color="{color}"/>' for offset, color in stops)
    return f'<linearGradient id="{identifier}" {coords}>{body}</linearGradient>'


def _polyline_area(points: list[tuple[float, float]], base: float, color: str) -> str:
    chain = " ".join(f"{num(x)},{num(y)}" for x, y in points)
    first_x = points[0][0]
    last_x = points[-1][0]
    return (
        f'<path d="M{num(first_x)},{num(base)} L{chain} L{num(last_x)},{num(base)} Z" '
        f'fill="{color}"/>'
    )


def scene(rng: Rng, palette: Palette, motif: str, width: int, height: int) -> list[str]:
    cols = palette.colors
    horizon = height * rng.uniform(0.52, 0.66)
    light = max(cols, key=luminance)
    deep = min(cols, key=luminance)
    sky_top = mix(light, palette.background, 0.55)
    sky_bottom = mix(cols[rng.below(len(cols))], palette.background, 0.3)
    elements = [
        "<defs>"
        + _gradient("sky", [(0.0, sky_top), (1.0, sky_bottom)])
        + _gradient("ground", [(0.0, mix(deep, palette.background, 0.2)), (1.0, deep)])
        + "</defs>",
        f'<rect width="{width}" height="{height}" fill="url(#sky)"/>',
    ]
    # Солнце или луна.
    sun_x = width * rng.uniform(0.16, 0.84)
    sun_y = horizon * rng.uniform(0.3, 0.72)
    sun_r = min(width, height) * rng.uniform(0.05, 0.1)
    sun = mix(light, "#ffffff", 0.4)
    elements.append(f'<circle cx="{num(sun_x)}" cy="{num(sun_y)}" r="{num(sun_r)}" fill="{sun}"/>')

    if motif in ("coast", "islands"):
        sea = mix(cols[0], deep, 0.35)
        elements.append(
            f'<rect x="0" y="{num(horizon)}" width="{width}" height="{num(height - horizon)}" fill="{sea}"/>'
        )
        for band in range(rng.randint(3, 6)):
            y = horizon + (height - horizon) * (band + 1) / (rng.randint(6, 9))
            glint = mix(sea, "#ffffff", rng.uniform(0.2, 0.5))
            dash = width * rng.uniform(0.1, 0.24)
            elements.append(
                f'<line x1="{num(width * rng.uniform(0.05, 0.3))}" y1="{num(y)}" '
                f'x2="{num(width * rng.uniform(0.05, 0.3) + dash)}" y2="{num(y)}" '
                f'stroke="{glint}" stroke-width="{num(sun_r * 0.12)}" stroke-linecap="round"/>'
            )
        if motif == "islands":
            for _ in range(rng.randint(2, 4)):
                cx = width * rng.uniform(0.1, 0.9)
                base = horizon + (height - horizon) * rng.uniform(0.1, 0.45)
                reach = width * rng.uniform(0.06, 0.16)
                rise = (height - horizon) * rng.uniform(0.2, 0.5)
                hill = mix(cols[1], deep, rng.uniform(0.2, 0.5))
                elements.append(
                    f'<path d="M{num(cx - reach)},{num(base)} Q{num(cx)},{num(base - rise)} '
                    f'{num(cx + reach)},{num(base)} Z" fill="{hill}"/>'
                )
            # Пальма-силуэт.
            trunk_x = width * rng.uniform(0.12, 0.3)
            trunk_base = horizon + (height - horizon) * rng.uniform(0.2, 0.4)
            trunk_top = trunk_base - (height - horizon) * rng.uniform(0.5, 0.8)
            elements.append(
                f'<path d="M{num(trunk_x)},{num(trunk_base)} Q{num(trunk_x - 10)},'
                f'{num((trunk_base + trunk_top) / 2)} {num(trunk_x + 6)},{num(trunk_top)}" '
                f'fill="none" stroke="{deep}" stroke-width="{num(sun_r * 0.22)}" stroke-linecap="round"/>'
            )
            for angle in (-55, -20, 20, 55, 0):
                reach = width * rng.uniform(0.06, 0.1)
                dx = reach * math.cos(math.radians(angle - 90))
                dy = reach * math.sin(math.radians(angle - 90))
                elements.append(
                    f'<path d="M{num(trunk_x + 6)},{num(trunk_top)} q{num(dx / 2)},{num(dy / 2 - 6)} '
                    f'{num(dx)},{num(dy)}" fill="none" stroke="{mix(deep, cols[2], 0.5)}" '
                    f'stroke-width="{num(sun_r * 0.16)}" stroke-linecap="round"/>'
                )
    elif motif in ("mountains", "north"):
        elements.append(
            f'<rect x="0" y="{num(horizon)}" width="{width}" height="{num(height - horizon)}" fill="url(#ground)"/>'
        )
        if motif == "north":
            for _ in range(rng.randint(3, 5)):
                x = width * rng.uniform(0, 1)
                tone = mix(cols[rng.below(len(cols))], sky_top, rng.uniform(0.2, 0.6))
                sway = width * rng.uniform(0.05, 0.14)
                elements.append(
                    f'<path d="M{num(x)},{num(sun_y * 0.2)} Q{num(x + sway)},{num(horizon * 0.5)} '
                    f'{num(x - sway)},{num(horizon)}" fill="none" stroke="{tone}" '
                    f'stroke-width="{num(sun_r * 0.3)}" stroke-linecap="round" opacity="0.7"/>'
                )
        layers = rng.randint(2, 4)
        for layer in range(layers):
            depth = layer / max(1, layers - 1)
            tone = mix(cols[(layer + 1) % len(cols)], deep, 0.2 + 0.5 * depth)
            base = horizon + (height - horizon) * (0.05 + 0.25 * depth)
            points = [(0.0, base)]
            peaks = rng.randint(3, 6)
            for peak in range(peaks + 1):
                x = width * peak / peaks
                y = base - (height) * rng.uniform(0.12, 0.3) * (1 - 0.4 * depth)
                points.append((x, y))
                points.append((x + width / (peaks * 2), base - (height) * rng.uniform(0.02, 0.08)))
            points.append((float(width), base))
            elements.append(_polyline_area(points, height, tone))
    elif motif == "city":
        elements.append(
            f'<rect x="0" y="{num(horizon)}" width="{width}" height="{num(height - horizon)}" fill="url(#ground)"/>'
        )
        count = rng.randint(9, 16)
        step = width / count
        for index in range(count):
            bh = (height - horizon) * rng.uniform(0.25, 1.15)
            bw = step * rng.uniform(0.6, 0.95)
            bx = index * step + (step - bw) / 2
            by = horizon - bh
            tone = mix(cols[rng.below(len(cols))], deep, rng.uniform(0.25, 0.6))
            elements.append(
                f'<rect x="{num(bx)}" y="{num(by)}" width="{num(bw)}" height="{num(bh)}" fill="{tone}"/>'
            )
            win = mix(light, "#ffffff", 0.5)
            rows = max(1, int(bh / (sun_r * 0.6)))
            for r in range(rows):
                if rng.chance(0.45):
                    continue
                wy = by + (r + 0.5) * bh / rows
                elements.append(
                    f'<rect x="{num(bx + bw * 0.25)}" y="{num(wy)}" width="{num(bw * 0.12)}" '
                    f'height="{num(bh / rows * 0.4)}" fill="{win}" opacity="0.7"/>'
                )
    elif motif == "desert":
        elements.append(
            f'<rect x="0" y="{num(horizon)}" width="{width}" height="{num(height - horizon)}" '
            f'fill="{mix(cols[1], palette.background, 0.3)}"/>'
        )
        for dune in range(rng.randint(3, 5)):
            base = horizon + (height - horizon) * (dune + 1) / rng.randint(5, 7)
            tone = mix(cols[0], deep, 0.2 + 0.15 * dune)
            cx = width * rng.uniform(0.2, 0.8)
            elements.append(
                f'<path d="M0,{num(base + 40)} Q{num(cx)},{num(base - height * 0.1)} '
                f'{num(width)},{num(base + 20)} L{num(width)},{num(height)} L0,{num(height)} Z" fill="{tone}"/>'
            )
    else:  # forest
        elements.append(
            f'<rect x="0" y="{num(horizon)}" width="{width}" height="{num(height - horizon)}" fill="url(#ground)"/>'
        )
        trees = rng.randint(7, 14)
        for index in range(trees):
            tx = width * (index + 0.5) / trees + width * rng.uniform(-0.03, 0.03)
            th = (height - horizon) * rng.uniform(0.4, 1.0)
            tw = th * rng.uniform(0.35, 0.5)
            ty = horizon - th
            tone = mix(cols[rng.below(len(cols))], deep, rng.uniform(0.2, 0.55))
            elements.append(
                f'<path d="M{num(tx)},{num(ty)} L{num(tx + tw / 2)},{num(horizon)} '
                f'L{num(tx - tw / 2)},{num(horizon)} Z" fill="{tone}"/>'
            )
    return elements


# --- содержимое -------------------------------------------------------------
#
# Направления, типы туров, услуги и т. п. - структуры с обоими языками,
# выбираются по индексу, поэтому ru- и en-сайт одной установки описывают одни и
# те же направления и туры. Названия направлений - настоящие страны и регионы
# (так делает любое агентство); вымышлена сама КОМПАНИЯ, а не география.

# key, ru, en, motif, ru-blurb, en-blurb
DESTINATIONS = (
    ("it", "Италия", "Italy", "city",
     "Рим, Флоренция и Венеция, тосканские холмы и побережье Амальфи.",
     "Rome, Florence and Venice, the Tuscan hills and the Amalfi coast."),
    ("gr", "Греция", "Greece", "islands",
     "Острова Эгейского моря, античные города и спокойные бухты.",
     "Aegean islands, ancient cities and quiet bays."),
    ("es", "Испания", "Spain", "coast",
     "Барселона и Мадрид, пляжи Коста-Бравы, вечерние набережные.",
     "Barcelona and Madrid, the beaches of Costa Brava, evening promenades."),
    ("tr", "Турция", "Turkey", "coast",
     "Средиземноморское побережье, Стамбул и древние города Анатолии.",
     "The Mediterranean coast, Istanbul and the ancient cities of Anatolia."),
    ("ge", "Грузия", "Georgia", "mountains",
     "Тбилиси и Кахетия, горные дороги Сванетии, вино и долгие застолья.",
     "Tbilisi and Kakheti, the mountain roads of Svaneti, wine and long feasts."),
    ("jp", "Япония", "Japan", "city",
     "Токио и Киото, сады, храмы и поезда между городами.",
     "Tokyo and Kyoto, gardens, temples and trains between cities."),
    ("is", "Исландия", "Iceland", "north",
     "Водопады, гейзеры, чёрные пляжи и северное сияние.",
     "Waterfalls, geysers, black-sand beaches and the northern lights."),
    ("ae", "ОАЭ", "the UAE", "desert",
     "Дубай и Абу-Даби, пустынные сафари и современная архитектура.",
     "Dubai and Abu Dhabi, desert safaris and modern architecture."),
    ("vn", "Вьетнам", "Vietnam", "coast",
     "Бухта Халонг, старые кварталы Ханоя, рисовые террасы и море.",
     "Ha Long Bay, the old quarters of Hanoi, rice terraces and the sea."),
    ("me", "Черногория", "Montenegro", "mountains",
     "Которский залив, старые города у воды и горы над побережьем.",
     "The Bay of Kotor, old towns by the water and mountains above the coast."),
    ("pt", "Португалия", "Portugal", "coast",
     "Лиссабон и Порту, океанские волны и долина Дору.",
     "Lisbon and Porto, ocean waves and the Douro valley."),
    ("fi", "Финляндия", "Finland", "forest",
     "Озёра и леса, тихие хутора и зимние маршруты на севере.",
     "Lakes and forests, quiet farmsteads and winter routes in the north."),
)

# key, ru, en, ru-desc, en-desc
TOUR_TYPES = (
    ("beach", "Пляжный отдых", "Beach holiday",
     "Море, спокойный отель и свободное время без спешки.",
     "The sea, a calm hotel and free time without a rush."),
    ("sight", "Экскурсионный тур", "Sightseeing tour",
     "Главные города и места направления с гидом и переездами.",
     "The main cities and sights of the destination with a guide and transfers."),
    ("active", "Активный отдых", "Active & hiking",
     "Маршруты по тропам, вода и горы, умеренная нагрузка каждый день.",
     "Trail routes, water and mountains, a moderate load every day."),
    ("family", "Семейный отдых", "Family holiday",
     "Удобные отели, короткие переезды и программа для детей и взрослых.",
     "Convenient hotels, short transfers and a programme for children and adults."),
    ("food", "Гастрономический тур", "Food & wine",
     "Местная кухня, рынки, винодельни и ужины в проверенных местах.",
     "Local food, markets, wineries and dinners in tested places."),
    ("city", "Городские выходные", "City break",
     "Несколько дней в одном городе: музеи, прогулки и кафе.",
     "A few days in one city: museums, walks and cafes."),
    ("cruise", "Морской круиз", "Cruise",
     "Несколько портов за одну поездку, переезды между ними - по воде.",
     "Several ports in one trip, with the legs between them by sea."),
    ("spa", "Оздоровительный тур", "Spa & wellness",
     "Отель с программой, спокойный режим и процедуры по расписанию.",
     "A hotel with a programme, a calm routine and scheduled treatments."),
)

# key, ru, en, ru-desc, en-desc
SERVICES = (
    ("visa", "Визовая поддержка", "Visa support",
     "Список документов, запись и проверка анкеты перед подачей.",
     "A document checklist, an appointment and a review of the form before filing."),
    ("insurance", "Страхование путешествий", "Travel insurance",
     "Полис на поездку: медицина, багаж и отмена по уважительной причине.",
     "A policy for the trip: medical cover, luggage and cancellation for a valid reason."),
    ("transfer", "Трансферы", "Transfers",
     "Встреча в аэропорту и переезды до отеля и обратно.",
     "An airport meeting and transfers to the hotel and back."),
    ("flights", "Авиабилеты", "Flights",
     "Подбор рейсов под программу тура и под удобное время.",
     "Flights chosen to fit the tour programme and a convenient time."),
    ("guide", "Экскурсии и гиды", "Guided excursions",
     "Экскурсии с русскоговорящими гидами и входные билеты.",
     "Excursions with English-speaking guides and entry tickets."),
    ("car", "Аренда автомобиля", "Car rental",
     "Автомобиль на месте с бронью заранее и понятными условиями.",
     "A car on arrival, booked in advance, with clear terms."),
    ("corporate", "Корпоративные поездки", "Corporate travel",
     "Поездки для команд и мероприятий: логистика, отели, отчётность.",
     "Trips for teams and events: logistics, hotels and reporting."),
)

# Преимущества на главной: ключ значка + ru/en заголовок + ru/en строка.
FEATURES = (
    ("shield", "Надёжность", "Dependable",
     "Проверенные партнёры и прозрачные условия на каждом этапе.",
     "Tested partners and clear terms at every step."),
    ("route", "Маршрут под вас", "Your own route",
     "Собираем программу под даты, бюджет и темп, который вам удобен.",
     "We build the programme around your dates, budget and pace."),
    ("clock", "Поддержка в поездке", "Support on the trip",
     "Связь с менеджером до выезда и во время поездки.",
     "A manager you can reach before departure and during the trip."),
    ("tag", "Честная цена", "A fair price",
     "Стоимость известна заранее, без скрытых доплат в последний момент.",
     "The price is known in advance, with no hidden fees at the last moment."),
)

ICON_PATHS = {
    "shield": '<path d="M12 3 L19 6 V11 C19 16 15 19 12 21 C9 19 5 16 5 11 V6 Z" '
              'fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>',
    "route": '<circle cx="6" cy="18" r="2.2" fill="none" stroke="currentColor" stroke-width="1.6"/>'
             '<circle cx="18" cy="6" r="2.2" fill="none" stroke="currentColor" stroke-width="1.6"/>'
             '<path d="M8 17 C14 15 10 9 16 7" fill="none" stroke="currentColor" '
             'stroke-width="1.6" stroke-linecap="round"/>',
    "clock": '<circle cx="12" cy="12" r="8.2" fill="none" stroke="currentColor" stroke-width="1.6"/>'
             '<path d="M12 7 V12 L15.5 14" fill="none" stroke="currentColor" '
             'stroke-width="1.6" stroke-linecap="round"/>',
    "tag": '<path d="M4 12 L12 4 H20 V12 L12 20 Z" fill="none" stroke="currentColor" '
           'stroke-width="1.6" stroke-linejoin="round"/>'
           '<circle cx="16" cy="8" r="1.4" fill="currentColor"/>',
    "pin": '<path d="M12 21 C7 15 5 12 5 9 A7 7 0 0 1 19 9 C19 12 17 15 12 21 Z" '
           'fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>'
           '<circle cx="12" cy="9" r="2.3" fill="none" stroke="currentColor" stroke-width="1.6"/>',
    "mail": '<rect x="4" y="6" width="16" height="12" rx="1.5" fill="none" stroke="currentColor" '
            'stroke-width="1.6"/><path d="M5 7 L12 13 L19 7" fill="none" stroke="currentColor" '
            'stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>',
    "phone": '<path d="M7 4 H10 L11.5 9 L9.5 10.5 C10.5 13 11 13.5 13.5 14.5 L15 12.5 L20 14 V17 '
             'C20 18.5 18.5 20 17 19.8 C10 19 5 14 4.2 7 C4 5.5 5.5 4 7 4 Z" '
             'fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>',
    "clock2": '<circle cx="12" cy="12" r="8.2" fill="none" stroke="currentColor" stroke-width="1.6"/>'
              '<path d="M12 8 V12 L15 13.5" fill="none" stroke="currentColor" stroke-width="1.6"/>',
}


# --- тексты -----------------------------------------------------------------

TEXT = {
    "ru": {
        "brand_suffixes": ("Travel", "Voyage", "Tours", "Journeys", "Holidays", "Trip"),
        "hero_titles": (
            "Путешествия, собранные под вас",
            "Поездки, о которых не нужно беспокоиться",
            "Хорошие маршруты и спокойная подготовка",
            "Отдых, продуманный до мелочей",
            "Направления, в которые хочется вернуться",
        ),
        "hero_leads": (
            "Подбираем туры по вашим датам, бюджету и темпу. Берём на себя перелёты, "
            "отели, трансферы и визы, чтобы вам осталось только собрать чемодан.",
            "Готовые программы и маршруты под заказ. От первого разговора до возвращения "
            "домой вас ведёт один менеджер.",
            "Направления по всему миру, проверенные отели и прозрачные цены. Поможем "
            "выбрать и всё оформим.",
        ),
        "cta_primary": "Подобрать тур",
        "cta_secondary": "Все направления",
        "nav_home": "Главная",
        "nav_destinations": "Направления",
        "nav_tours": "Туры",
        "nav_services": "Услуги",
        "nav_about": "О компании",
        "nav_contact": "Контакты",
        "nav_faq": "Вопросы",
        "nav_login": "Войти",
        "menu": "Меню",
        "skip": "Перейти к содержимому",
        "featured_destinations": "Популярные направления",
        "featured_tours": "Избранные туры",
        "why_us": "Почему с нами удобно",
        "all_destinations": "Смотреть все направления",
        "all_tours": "Смотреть все туры",
        "home_about_title": "Коротко о нас",
        "home_about": "Мы - туристическое агентство полного цикла. Собираем поездки под "
                      "задачу: отдых у моря, экскурсии, активные маршруты, семейные и "
                      "корпоративные поездки. Работаем с проверенными партнёрами и остаёмся "
                      "на связи на всех этапах.",
        "destinations_title": "Направления",
        "destinations_lead": "Страны и регионы, по которым у нас есть готовые туры и маршруты "
                             "под заказ.",
        "tours_title": "Туры",
        "tours_lead": "Готовые программы. Выберите направление, тип отдыха и ориентир по цене - "
                      "список обновится сразу.",
        "services_title": "Услуги",
        "services_lead": "Отдельные услуги для самостоятельной поездки или в дополнение к туру.",
        "about_title": "О компании",
        "contact_title": "Контакты",
        "faq_title": "Вопросы и ответы",
        "login_title": "Вход для клиентов",
        "register_title": "Регистрация",
        "recover_title": "Восстановление пароля",
        "account_title": "Личный кабинет",
        "privacy_title": "Политика конфиденциальности",
        "terms_title": "Условия использования",
        "missing_title": "Страница не найдена",
        "missing_text": "Такой страницы здесь нет. Возможно, адрес набран с ошибкой или страница "
                        "была перемещена.",
        "missing_link": "На главную",
        "filter_search": "Поиск по названию",
        "filter_search_ph": "Например: море, город, горы",
        "filter_destination": "Направление",
        "filter_type": "Тип отдыха",
        "filter_sort": "Сортировка",
        "filter_any": "Любое",
        "filter_any_type": "Любой",
        "sort_price_up": "Сначала дешевле",
        "sort_price_down": "Сначала дороже",
        "sort_new": "Сначала новые",
        "filter_empty": "По этим условиям туров не нашлось. Снимите часть фильтров.",
        "filter_count": "Показано туров:",
        "label_destination": "Направление",
        "label_type": "Тип отдыха",
        "label_duration": "Длительность",
        "label_price": "Цена",
        "label_updated": "Обновлено",
        "nights": ("ночь", "ночи", "ночей"),
        "days": ("день", "дня", "дней"),
        "from_price": "от",
        "currency": "₽",
        "book": "Оставить заявку",
        "tour_included": "Что входит",
        "tour_program": "О программе",
        "related_tours": "Другие туры направления",
        "crumb_home": "Главная",
        "older": "Предыдущий",
        "newer": "Следующий",
        "feed": "Лента туров",
        "footer_company": "Компания",
        "footer_clients": "Клиентам",
        "footer_legal": "Документы",
        "footer_about_short": "Туристическое агентство полного цикла. Подбор туров, "
                              "перелёты, отели, визы и поддержка в поездке.",
        "footer_rights": "Все права защищены.",
        "footer_disclaimer": "Цены на сайте - ориентировочные и не являются публичной офертой.",
        "contact_lead": "Напишите или позвоните - поможем выбрать направление и рассчитать "
                        "поездку. Форма ниже ничего не отправляет автоматически: это демонстрация "
                        "интерфейса.",
        "contact_office": "Офис",
        "contact_phone": "Телефон",
        "contact_email": "Почта",
        "contact_hours": "Часы работы",
        "contact_hours_value": "Пн-Пт 10:00-19:00, Сб 11:00-16:00",
        "contact_map_caption": "Схема расположения офиса (условная).",
        "form_name": "Имя",
        "form_email": "Электронная почта",
        "form_phone": "Телефон",
        "form_message": "Сообщение",
        "form_password": "Пароль",
        "form_password_repeat": "Повторите пароль",
        "form_login_submit": "Войти",
        "form_register_submit": "Зарегистрироваться",
        "form_recover_submit": "Отправить ссылку",
        "form_contact_submit": "Отправить заявку",
        "form_required": "Заполните это поле.",
        "form_bad_email": "Проверьте адрес электронной почты.",
        "form_check": "Проверьте выделенные поля.",
        "form_sent": "Заявка отправлена. Мы свяжемся с вами в рабочее время.",
        "form_login_note": "Личный кабинет временно недоступен.",
        "form_register_note": "Регистрация будет доступна позже.",
        "form_recover_note": "Если такой адрес зарегистрирован, на него придёт ссылка.",
        "login_lead": "Войдите, чтобы видеть свои заявки и подобранные туры.",
        "login_no_account": "Нет аккаунта?",
        "login_register_link": "Зарегистрируйтесь",
        "login_forgot": "Забыли пароль?",
        "register_lead": "Создайте аккаунт, чтобы сохранять подборки и быстрее оформлять заявки.",
        "register_have": "Уже есть аккаунт?",
        "register_login_link": "Войти",
        "recover_lead": "Укажите электронную почту - пришлём ссылку для смены пароля.",
        "account_lead": "Личный кабинет временно недоступен. Мы обновляем систему. "
                        "Пока оставьте заявку на странице контактов или свяжитесь с менеджером.",
        "account_login_link": "Перейти ко входу",
        "months": (
            "января", "февраля", "марта", "апреля", "мая", "июня", "июля", "августа",
            "сентября", "октября", "ноября", "декабря",
        ),
        "intro_city": "Город, музеи и прогулки без лишних переездов.",
        "about": (
            "Мы - туристическое агентство полного цикла. Собираем поездки под задачу и "
            "сопровождаем клиента от первого разговора до возвращения домой.",
            "Начинали с нескольких направлений и небольшой команды. Со временем выросли "
            "список стран, набор услуг и число постоянных клиентов.",
            "Берём на себя перелёты, отели, трансферы, визы и страховку. Программу "
            "согласуем заранее, а в поездке остаёмся на связи.",
            "Работаем прозрачно: стоимость известна до оформления, а условия - до оплаты. "
            "Это демонстрационный сайт вымышленного агентства.",
        ),
        "faq": (
            ("Как подобрать тур?",
             "Выберите направление и тип отдыха в каталоге или напишите нам - предложим "
             "варианты под ваши даты и бюджет."),
            ("Цены на сайте окончательные?",
             "Цены ориентировочные и зависят от дат, отеля и состава группы. Точную "
             "стоимость менеджер рассчитает под ваш запрос."),
            ("Помогаете с визами и страховкой?",
             "Да. Визовая поддержка, страхование, трансферы и авиабилеты - в разделе услуг, "
             "отдельно или вместе с туром."),
            ("Можно поехать не по готовой программе?",
             "Можно. Соберём маршрут под заказ: даты, города, темп и бюджет на ваш выбор."),
            ("Как с вами связаться?",
             "Через форму на странице контактов, по телефону или почте. Отвечаем в рабочее "
             "время."),
            ("Личный кабинет не открывается - почему?",
             "Кабинет временно недоступен: мы обновляем систему. Заявку можно оставить на "
             "странице контактов."),
        ),
        "privacy": (
            "Эта политика описывает, как вымышленное агентство относилось бы к данным "
            "посетителей. Сайт - демонстрационный: формы на нём ничего не отправляют и не "
            "сохраняют, поля не передаются ни на какой сервер.",
            "Мы собираем минимум данных и используем их только для подбора и оформления "
            "поездки. Данные не передаются третьим лицам, кроме случаев, без которых "
            "поездка невозможна (например, бронирование отеля или оформление страховки).",
            "Вы можете запросить сведения о своих данных и их удаление. Для демонстрационного "
            "сайта это описание носит справочный характер.",
        ),
        "terms": (
            "Это условия использования демонстрационного сайта вымышленного туристического "
            "агентства. Материалы на сайте носят ознакомительный характер.",
            "Цены, программы и наличие туров приведены как пример и могут меняться. Ничто на "
            "сайте не является публичной офертой.",
            "Формы на сайте не оформляют заявок и не производят оплаты: они показывают, как "
            "выглядел бы интерфейс настоящего агентства.",
        ),
    },
    "en": {
        "brand_suffixes": ("Travel", "Voyage", "Tours", "Journeys", "Holidays", "Trip"),
        "hero_titles": (
            "Trips built around you",
            "Travel you do not have to worry about",
            "Good routes and calm preparation",
            "Holidays planned down to the detail",
            "Destinations worth returning to",
        ),
        "hero_leads": (
            "We plan tours around your dates, budget and pace. We take on flights, hotels, "
            "transfers and visas, so all that is left for you is to pack.",
            "Ready-made programmes and routes to order. One manager guides you from the first "
            "talk to the way home.",
            "Destinations across the world, tested hotels and clear prices. We help you choose "
            "and arrange everything.",
        ),
        "cta_primary": "Find a tour",
        "cta_secondary": "All destinations",
        "nav_home": "Home",
        "nav_destinations": "Destinations",
        "nav_tours": "Tours",
        "nav_services": "Services",
        "nav_about": "About",
        "nav_contact": "Contact",
        "nav_faq": "FAQ",
        "nav_login": "Sign in",
        "menu": "Menu",
        "skip": "Skip to content",
        "featured_destinations": "Popular destinations",
        "featured_tours": "Featured tours",
        "why_us": "Why it is easy with us",
        "all_destinations": "See all destinations",
        "all_tours": "See all tours",
        "home_about_title": "About us in short",
        "home_about": "We are a full-service travel agency. We build trips to fit the task: a "
                      "holiday by the sea, sightseeing, active routes, family and corporate "
                      "trips. We work with tested partners and stay in touch at every step.",
        "destinations_title": "Destinations",
        "destinations_lead": "Countries and regions for which we have ready tours and routes to "
                             "order.",
        "tours_title": "Tours",
        "tours_lead": "Ready programmes. Choose a destination, a type of holiday and a price "
                      "guide - the list updates at once.",
        "services_title": "Services",
        "services_lead": "Separate services for an independent trip or in addition to a tour.",
        "about_title": "About",
        "contact_title": "Contact",
        "faq_title": "Questions and answers",
        "login_title": "Client sign-in",
        "register_title": "Registration",
        "recover_title": "Password recovery",
        "account_title": "Client area",
        "privacy_title": "Privacy policy",
        "terms_title": "Terms of use",
        "missing_title": "Page not found",
        "missing_text": "There is no such page here. The address may be mistyped, or the page "
                        "has been moved.",
        "missing_link": "Go to the home page",
        "filter_search": "Search by title",
        "filter_search_ph": "For example: sea, city, mountains",
        "filter_destination": "Destination",
        "filter_type": "Type of holiday",
        "filter_sort": "Sorting",
        "filter_any": "Any",
        "filter_any_type": "Any",
        "sort_price_up": "Cheapest first",
        "sort_price_down": "Most expensive first",
        "sort_new": "Newest first",
        "filter_empty": "No tours match these filters. Remove some of them.",
        "filter_count": "Tours shown:",
        "label_destination": "Destination",
        "label_type": "Type of holiday",
        "label_duration": "Length",
        "label_price": "Price",
        "label_updated": "Updated",
        "nights": ("night", "nights", "nights"),
        "days": ("day", "days", "days"),
        "from_price": "from",
        "currency": "€",
        "book": "Send a request",
        "tour_included": "What is included",
        "tour_program": "About the programme",
        "related_tours": "Other tours of this destination",
        "crumb_home": "Home",
        "older": "Previous",
        "newer": "Next",
        "feed": "Tours feed",
        "footer_company": "Company",
        "footer_clients": "Clients",
        "footer_legal": "Documents",
        "footer_about_short": "A full-service travel agency. Tours, flights, hotels, visas "
                              "and support on the trip.",
        "footer_rights": "All rights reserved.",
        "footer_disclaimer": "Prices on the site are indicative and are not a public offer.",
        "contact_lead": "Write or call - we will help you choose a destination and price a "
                        "trip. The form below does not send anything automatically: it is an "
                        "interface demonstration.",
        "contact_office": "Office",
        "contact_phone": "Phone",
        "contact_email": "Email",
        "contact_hours": "Working hours",
        "contact_hours_value": "Mon-Fri 10:00-19:00, Sat 11:00-16:00",
        "contact_map_caption": "A schematic plan of the office location.",
        "form_name": "Name",
        "form_email": "Email",
        "form_phone": "Phone",
        "form_message": "Message",
        "form_password": "Password",
        "form_password_repeat": "Repeat the password",
        "form_login_submit": "Sign in",
        "form_register_submit": "Register",
        "form_recover_submit": "Send the link",
        "form_contact_submit": "Send the request",
        "form_required": "Please fill in this field.",
        "form_bad_email": "Please check the email address.",
        "form_check": "Please check the highlighted fields.",
        "form_sent": "The request has been sent. We will contact you during working hours.",
        "form_login_note": "The client area is temporarily unavailable.",
        "form_register_note": "Registration will be available later.",
        "form_recover_note": "If this address is registered, a link will be sent to it.",
        "login_lead": "Sign in to see your requests and chosen tours.",
        "login_no_account": "No account?",
        "login_register_link": "Register",
        "login_forgot": "Forgot your password?",
        "register_lead": "Create an account to save selections and send requests faster.",
        "register_have": "Already have an account?",
        "register_login_link": "Sign in",
        "recover_lead": "Enter your email - we will send a link to change the password.",
        "account_lead": "The client area is temporarily unavailable. We are updating the "
                        "system. For now, send a request on the contact page or reach a manager.",
        "account_login_link": "Go to sign-in",
        "months": (
            "January", "February", "March", "April", "May", "June", "July", "August",
            "September", "October", "November", "December",
        ),
        "intro_city": "A city, museums and walks without extra transfers.",
        "about": (
            "We are a full-service travel agency. We build trips to fit the task and stay with "
            "the client from the first talk to the way home.",
            "We started with a few destinations and a small team. In time the list of "
            "countries, the set of services and the number of regular clients grew.",
            "We take on flights, hotels, transfers, visas and insurance. The programme is "
            "agreed in advance, and we stay in touch during the trip.",
            "We work openly: the price is known before booking and the terms before payment. "
            "This is a demonstration site of a fictional agency.",
        ),
        "faq": (
            ("How do I choose a tour?",
             "Pick a destination and a type of holiday in the catalogue, or write to us - we "
             "will offer options to fit your dates and budget."),
            ("Are the prices on the site final?",
             "Prices are indicative and depend on dates, the hotel and the group. A manager "
             "will price the exact trip for your request."),
            ("Do you help with visas and insurance?",
             "Yes. Visa support, insurance, transfers and flights are in the services section, "
             "on their own or together with a tour."),
            ("Can I travel off the ready programme?",
             "Yes. We will build a route to order: dates, cities, pace and budget of your "
             "choice."),
            ("How do I reach you?",
             "Through the form on the contact page, by phone or email. We answer during "
             "working hours."),
            ("The client area does not open - why?",
             "The area is temporarily unavailable: we are updating the system. You can send a "
             "request on the contact page."),
        ),
        "privacy": (
            "This policy describes how a fictional agency would treat visitors' data. The site "
            "is a demonstration: the forms on it do not send or store anything, and the fields "
            "are not passed to any server.",
            "We collect the minimum of data and use it only to plan and arrange a trip. Data is "
            "not passed to third parties, except where a trip is impossible without it (for "
            "example, booking a hotel or arranging insurance).",
            "You may request information about your data and its deletion. For a demonstration "
            "site this description is for reference only.",
        ),
        "terms": (
            "These are the terms of use of a demonstration site of a fictional travel agency. "
            "The materials on the site are for information only.",
            "Prices, programmes and tour availability are shown as an example and may change. "
            "Nothing on the site is a public offer.",
            "The forms on the site do not place requests or take payment: they show how the "
            "interface of a real agency would look.",
        ),
    },
}

# Корни вымышленных названий: латиница, чтобы en-страницы были без кириллицы, а
# ru-страницы несли узнаваемый бренд (как у многих агентств). Намеренно не
# совпадают с настоящими туроператорами.
BRAND_ROOTS = (
    "Azurra", "Meridea", "Ventara", "Orilan", "Teralen", "Solmare", "Caravella",
    "Northwind", "Marisol", "Veltora", "Adrion", "Lumiera", "Sentara", "Pharia",
    "Zephyra", "Calenda", "Mirova", "Terranova", "Oriana", "Belmare",
)

# Имена классов: у каждой роли свой набор синонимов, наборы не пересекаются.
CLASS_NAMES = {
    "wrap": ("wrap", "container", "inner", "shell", "frame"),
    "header": ("site-header", "masthead", "topbar", "head"),
    "brand": ("brand", "site-title", "logo", "name"),
    "menu": ("menu", "drawer", "navbox", "burger"),
    "nav": ("nav", "site-nav", "links", "primary-nav"),
    "cta": ("cta", "action", "call", "lead-button"),
    "hero": ("hero", "banner", "intro", "cover"),
    "section": ("section", "block", "band", "row"),
    "grid": ("grid", "cards", "gallery", "list"),
    "card": ("card", "tile", "item", "offer"),
    "button": ("button", "btn", "action-link", "pill"),
    "form": ("form", "fields", "request", "panel-form"),
    "field": ("field", "control", "input-row", "group"),
    "note": ("note", "lead", "summary", "muted"),
    "panel": ("panel", "box", "surface", "sheet"),
    "feature": ("feature", "benefit", "point", "value"),
    "footer": ("site-footer", "foot", "colophon", "bottom"),
    "meta": ("meta", "facts", "details", "specs"),
    "crumbs": ("crumbs", "breadcrumb", "path", "trail"),
    "filters": ("filters", "toolbar", "refine", "controls"),
}

FONTS = (
    'system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif',
    'Georgia, "Times New Roman", Times, serif',
    '"Helvetica Neue", Helvetica, Arial, sans-serif',
    '"Trebuchet MS", "Lucida Grande", Verdana, sans-serif',
    'Charter, "Bitstream Charter", "Iowan Old Style", Georgia, serif',
    '"Segoe UI", Tahoma, Geneva, Verdana, sans-serif',
)

IMAGE_SIZES = ((1200, 800), (1280, 800), (1200, 720))

STYLE = Template("""\
:root {
  --bg: $bg;
  --fg: $fg;
  --muted: $muted;
  --line: $line;
  --card: $card;
  --accent: $accent;
  --accent2: $accent2;
  --on-accent: $on_accent;
  --on-hero: $on_hero;
}
* { box-sizing: border-box; }
html { font-size: ${font_size}px; scroll-behavior: smooth; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--fg);
  font-family: $font;
  line-height: $line_height;
}
img, svg { display: block; max-width: 100%; }
img { height: auto; }
a { color: var(--accent); text-decoration: $link_decoration; }
a:hover { text-decoration: underline; }
:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
h1, h2, h3 { font-family: $heading_font; font-weight: $heading_weight; line-height: 1.2; }
h1 { font-size: ${h1_size}rem; margin: 0 0 ${gap_small}px; }
h2 { font-size: 1.5rem; margin: ${gap}px 0 ${gap_small}px; }
h3 { font-size: 1.15rem; margin: 0 0 8px; }
p { margin: 0 0 ${gap_small}px; }
.$wrap { max-width: ${max_width}px; margin: 0 auto; padding: 0 ${side}px; }
.skip {
  position: absolute; left: -9999px; top: 0; background: var(--accent);
  color: var(--on-accent); padding: 10px 16px; z-index: 20; border-radius: 0 0 ${radius}px 0;
}
.skip:focus { left: 0; }
.$header { border-bottom: 1px solid var(--line); background: var(--bg); position: sticky; top: 0; z-index: 10; }
.$header .$wrap { display: flex; flex-wrap: wrap; gap: 10px ${gap}px; align-items: center; justify-content: space-between; padding-top: 12px; padding-bottom: 12px; }
.$brand { color: var(--fg); font-family: $heading_font; font-weight: 700; font-size: 1.3rem; text-decoration: none; $brand_case }
.$menu { position: relative; }
.$menu > summary { list-style: none; cursor: pointer; display: inline-flex; align-items: center; gap: 8px; color: var(--fg); padding: 8px; border: 1px solid var(--line); border-radius: ${radius}px; }
.$menu > summary::-webkit-details-marker { display: none; }
.$menu > summary svg { width: 22px; height: 22px; }
.$nav { display: flex; flex-wrap: wrap; gap: 6px ${nav_gap}px; align-items: center; $nav_case }
.$nav a { color: var(--fg); text-decoration: none; padding: 6px 2px; }
.$nav a:hover { color: var(--accent); text-decoration: none; }
.$nav a[aria-current] { color: var(--accent); border-bottom: 2px solid var(--accent); }
.$nav .login { color: var(--accent); }
.$cta { display: inline-block; background: var(--accent); color: var(--on-accent); padding: 9px 16px; border-radius: ${button_radius}px; text-decoration: none; font-weight: 600; }
.$cta:hover { background: var(--accent2); text-decoration: none; }
main { display: block; }
.$hero { background: linear-gradient(135deg, $hero_from, $hero_to); color: var(--on-hero); }
.$hero .$wrap { display: grid; grid-template-columns: 1.1fr 0.9fr; gap: ${gap}px; align-items: center; padding-top: ${gap_large}px; padding-bottom: ${gap_large}px; }
.$hero h1 { color: var(--on-hero); font-size: calc(${h1_size}rem + 0.4rem); }
.$hero p { color: var(--on-hero); opacity: 0.95; max-width: 40em; }
.$hero .buttons { display: flex; flex-wrap: wrap; gap: 12px; margin-top: ${gap_small}px; }
.$hero img { border-radius: ${radius}px; width: 100%; box-shadow: 0 10px 30px rgba(0,0,0,0.18); }
.$button { display: inline-block; padding: 10px 18px; border-radius: ${button_radius}px; text-decoration: none; font-weight: 600; border: 1px solid transparent; cursor: pointer; font: inherit; }
.$button.primary { background: var(--accent); color: var(--on-accent); }
.$button.primary:hover { background: var(--accent2); text-decoration: none; }
.$button.ghost { background: transparent; border-color: currentColor; color: inherit; }
.$button.ghost:hover { background: rgba(255,255,255,0.12); text-decoration: none; }
.$section { padding: ${gap_large}px 0; }
.$section:nth-of-type(even) { background: var(--card); }
.section-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 10px; }
.$note { color: var(--muted); max-width: 52em; }
.$grid { display: grid; grid-template-columns: repeat($columns, minmax(0, 1fr)); gap: ${gap}px; list-style: none; margin: ${gap}px 0 0; padding: 0; }
.$grid.two { grid-template-columns: repeat(2, minmax(0, 1fr)); }
.$card { background: var(--bg); border: ${border}px solid var(--line); border-radius: ${radius}px; overflow: hidden; display: flex; flex-direction: column; }
.$card > a { text-decoration: none; color: inherit; display: block; }
.$card img { width: 100%; aspect-ratio: 3 / 2; object-fit: cover; }
.$card .body { padding: ${gap_small}px; display: flex; flex-direction: column; gap: 6px; flex: 1; }
.$card h3 { margin: 0; }
.$card .place { color: var(--muted); font-size: 0.9rem; }
.$card .price { font-weight: 700; color: var(--accent); margin-top: auto; }
.$card time { color: var(--muted); font-size: 0.82rem; }
.$feature { display: flex; gap: 12px; align-items: flex-start; }
.$feature svg { width: 34px; height: 34px; flex: none; color: var(--accent); }
.$feature h3 { margin: 0 0 4px; }
.$panel { background: var(--card); border: 1px solid var(--line); border-radius: ${radius}px; padding: ${gap}px; }
.$meta { display: grid; grid-template-columns: max-content 1fr; gap: 6px ${gap}px; margin: ${gap_small}px 0; }
.$meta dt { color: var(--muted); }
.$meta dd { margin: 0; }
.$filters { display: grid; grid-template-columns: 1.4fr 1fr 1fr 1fr; gap: 12px; align-items: end; margin: ${gap}px 0; }
.$filters label { display: block; font-size: 0.85rem; color: var(--muted); margin-bottom: 4px; }
.$filters input, .$filters select { width: 100%; }
input, select, textarea {
  font: inherit; color: var(--fg); background: var(--bg); border: 1px solid var(--line);
  border-radius: ${radius}px; padding: 10px 12px; width: 100%;
}
input:focus, select:focus, textarea:focus { outline: 2px solid var(--accent); outline-offset: 0; border-color: var(--accent); }
[aria-invalid="true"] { border-color: #c0392b; }
.$form { max-width: 34rem; }
.$field { margin-bottom: ${gap_small}px; }
.$field label { display: block; margin-bottom: 6px; font-weight: 600; }
.field-error { color: #c0392b; font-size: 0.85rem; margin-top: 4px; min-height: 1em; }
.form-msg { margin-top: ${gap_small}px; padding: 12px 14px; border-radius: ${radius}px; background: var(--card); border: 1px solid var(--line); }
.form-msg.ok { border-color: var(--accent); }
.$crumbs { color: var(--muted); font-size: 0.88rem; margin: ${gap_small}px 0; }
.$crumbs a { color: var(--muted); }
.result-count { color: var(--muted); margin: ${gap_small}px 0; }
details.faq { border: 1px solid var(--line); border-radius: ${radius}px; margin-bottom: 10px; background: var(--card); }
details.faq > summary { cursor: pointer; padding: 14px 16px; font-weight: 600; list-style: none; }
details.faq > summary::-webkit-details-marker { display: none; }
details.faq[open] > summary { border-bottom: 1px solid var(--line); }
details.faq .answer { padding: 12px 16px; color: var(--muted); }
.pager { display: flex; justify-content: space-between; gap: ${gap}px; border-top: 1px solid var(--line); padding-top: ${gap_small}px; margin-top: ${gap}px; }
.prose { max-width: 48rem; }
.prose p { margin: 0 0 ${gap_small}px; color: var(--fg); }
.$footer { border-top: 1px solid var(--line); background: var(--card); margin-top: ${gap_large}px; color: var(--muted); }
.$footer .$wrap { padding-top: ${gap_large}px; padding-bottom: ${gap}px; }
.foot-cols { display: grid; grid-template-columns: 1.6fr 1fr 1fr 1fr; gap: ${gap}px; }
.foot-cols h3 { color: var(--fg); font-size: 1rem; }
.foot-cols ul { list-style: none; margin: 0; padding: 0; }
.foot-cols li { margin-bottom: 6px; }
.foot-cols a { color: var(--muted); text-decoration: none; }
.foot-cols a:hover { color: var(--accent); }
.foot-bottom { border-top: 1px solid var(--line); margin-top: ${gap}px; padding-top: ${gap_small}px; font-size: 0.85rem; display: flex; flex-wrap: wrap; gap: 8px ${gap}px; justify-content: space-between; }
.office-map { width: 100%; height: auto; border: 1px solid var(--line); border-radius: ${radius}px; }
@media (max-width: 860px) {
  .$hero .$wrap { grid-template-columns: 1fr; }
  .$filters { grid-template-columns: 1fr 1fr; }
  .foot-cols { grid-template-columns: 1fr 1fr; }
  .$grid { grid-template-columns: repeat($columns_medium, minmax(0, 1fr)); }
}
@media (max-width: 760px) {
  .$menu > summary { display: inline-flex; }
  .$nav { display: none; position: absolute; right: 0; top: calc(100% + 8px); flex-direction: column; align-items: flex-start; background: var(--bg); border: 1px solid var(--line); border-radius: ${radius}px; padding: 10px 14px; min-width: 200px; box-shadow: 0 10px 30px rgba(0,0,0,0.15); }
  .$menu[open] > .$nav { display: flex; }
}
@media (min-width: 761px) {
  .$menu > summary { display: none; }
  .$menu > .$nav { display: flex !important; }
}
@media (max-width: 560px) {
  .$grid { grid-template-columns: repeat($columns_small, minmax(0, 1fr)); }
  .$filters { grid-template-columns: 1fr; }
  .foot-cols { grid-template-columns: 1fr; }
  .$meta { grid-template-columns: 1fr; }
}
""")

# Имена в сценарии и первая строка у каждой установки свои: иначе один и тот же
# файл с одним и тем же хешем в имени лежал бы на всех FRONT. Сценарий НИЧЕГО не
# передаёт: нет fetch, XMLHttpRequest, sendBeacon; значения полей не сохраняются.
# Подстановка - простым replace по меткам, а не string.Template: в коде много
# литеральных $ (имена переменных, конец регулярного выражения).
SCRIPT = """\
/* __BANNER__ */
(function () {
  "use strict";
  var __DOC__ = document;
  __DOC__.documentElement.className += " __FLAG__";
  function message(form, ok) {
    var box = form.querySelector("[data-msg]");
    if (!box) { return; }
    box.hidden = false;
    box.className = "form-msg" + (ok ? " ok" : "");
    box.textContent = form.getAttribute(ok ? "data-done" : "data-check") || "";
  }
  function invalid(input, text) {
    input.setAttribute("aria-invalid", "true");
    var holder = input.parentNode.querySelector(".field-error");
    if (holder) { holder.textContent = text || ""; }
  }
  function reset(input) {
    input.removeAttribute("aria-invalid");
    var holder = input.parentNode.querySelector(".field-error");
    if (holder) { holder.textContent = ""; }
  }
  var mail = /^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$/;
  function check(form) {
    var fields = form.querySelectorAll("input, textarea");
    var good = true;
    for (var i = 0; i < fields.length; i++) {
      var field = fields[i];
      reset(field);
      if (field.hasAttribute("data-required") && !field.value.trim()) {
        invalid(field, field.getAttribute("data-msg-required")); good = false; continue;
      }
      if (field.type === "email" && field.value && !mail.test(field.value)) {
        invalid(field, field.getAttribute("data-msg-email")); good = false;
      }
    }
    return good;
  }
  function wire(form) {
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      message(form, check(form));
    });
  }
  var forms = __DOC__.querySelectorAll("form[data-form]");
  for (var i = 0; i < forms.length; i++) { wire(forms[i]); }

  var box = __DOC__.querySelector("[data-filter]");
  if (box) {
    var items = [].slice.call(box.querySelectorAll("[data-item]"));
    var parent = items.length ? items[0].parentNode : null;
    var order = items.slice();
    var cost = function (el) { return parseInt(el.getAttribute("data-price"), 10) || 0; };
    var value = function (role) {
      var el = box.querySelector('[data-control="' + role + '"]');
      return el ? el.value : "";
    };
    var apply = function () {
      var q = value("q").toLowerCase();
      var dest = value("dest");
      var type = value("type");
      var sort = value("sort");
      var list = order.slice();
      if (sort === "price-up") { list.sort(function (a, b) { return cost(a) - cost(b); }); }
      else if (sort === "price-down") { list.sort(function (a, b) { return cost(b) - cost(a); }); }
      var shown = 0;
      for (var j = 0; j < list.length; j++) {
        var it = list[j];
        var ok = (!dest || it.getAttribute("data-dest") === dest) &&
                 (!type || it.getAttribute("data-type") === type) &&
                 (!q || it.getAttribute("data-title").toLowerCase().indexOf(q) !== -1);
        it.hidden = !ok;
        if (ok) { shown++; }
        if (parent) { parent.appendChild(it); }
      }
      var counter = box.querySelector("[data-count]");
      if (counter) { counter.textContent = counter.getAttribute("data-label") + " " + shown; }
      var empty = box.querySelector("[data-empty]");
      if (empty) { empty.hidden = shown !== 0; }
    };
    var controls = box.querySelectorAll("[data-control]");
    for (var c = 0; c < controls.length; c++) {
      controls[c].addEventListener("input", apply);
      controls[c].addEventListener("change", apply);
    }
    apply();
  }

  function follow(rel) {
    var link = __DOC__.querySelector('link[rel="' + rel + '"]');
    if (link) { window.location.href = link.getAttribute("href"); }
  }
  __DOC__.addEventListener("keydown", function (event) {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) { return; }
    var tag = (event.target.tagName || "").toLowerCase();
    if (tag === "input" || tag === "textarea" || tag === "select") { return; }
    if (event.key === "ArrowLeft") { follow("prev"); }
    if (event.key === "ArrowRight") { follow("next"); }
  });
})();
"""


# --- настройки --------------------------------------------------------------


@dataclass(frozen=True)
class Config:
    seed: str
    created: dt.date
    language: str
    title: str
    domain: str
    reserved: tuple[str, ...]


def parse_config(raw: object) -> Config:
    if not isinstance(raw, dict):
        raise SiteError("настройки сайта должны быть объектом JSON")
    seed = raw.get("seed")
    if not isinstance(seed, str) or not re.fullmatch(r"[0-9a-f]{32,64}", seed):
        raise SiteError("seed: нужно от 32 до 64 шестнадцатеричных символов")
    try:
        created = dt.date.fromisoformat(str(raw.get("created")))
    except ValueError as error:
        raise SiteError("created: нужна дата вида ГГГГ-ММ-ДД") from error
    language = raw.get("language", "ru")
    if language not in TEXT:
        raise SiteError("language: поддерживаются ru и en")
    title = raw.get("title", "")
    if not isinstance(title, str) or len(title) > 60 or re.search(r"[\x00-\x1f\x7f]", title):
        raise SiteError("title: не длиннее 60 символов и без управляющих символов")
    domain = raw.get("domain")
    if not isinstance(domain, str) or not re.fullmatch(r"[A-Za-z0-9.-]{3,253}", domain):
        raise SiteError("domain: нужно DNS-имя сайта")
    reserved = raw.get("reserved", [])
    if not isinstance(reserved, list) or not all(
        isinstance(item, str) and re.fullmatch(r"/[A-Za-z0-9/_-]+", item) for item in reserved
    ):
        raise SiteError("reserved: список путей вида /path")
    return Config(seed, created, language, title.strip(), domain.lower(), tuple(reserved))


def load_config(path: Path) -> Config:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise SiteError(f"не удалось прочитать настройки сайта {path}: {error}") from error
    return parse_config(raw)


def config_digest(config: Config) -> str:
    document = {
        "revision": GENERATOR_REVISION,
        "seed": config.seed,
        "created": config.created.isoformat(),
        "language": config.language,
        "title": config.title,
        "domain": config.domain,
        "reserved": list(config.reserved),
    }
    canonical = json.dumps(document, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# --- модель сайта -----------------------------------------------------------


@dataclass(frozen=True)
class Urls:
    tours: str
    destinations: str
    services: str
    about: str
    contact: str
    faq: str
    account: str
    privacy: str
    terms: str
    assets: str
    images: str
    feed: str
    folders: bool

    def top_level(self) -> tuple[str, ...]:
        return (self.tours, self.destinations, self.services, self.about, self.contact,
                self.faq, self.account, self.privacy, self.terms, self.assets, self.images,
                self.feed)

    def page(self, *parts: str) -> str:
        """Адрес страницы: каталог с index.html либо файл .html."""
        joined = "/".join(parts)
        return f"/{joined}/" if self.folders else f"/{joined}.html"

    def file(self, address: str) -> str:
        """Путь файла внутри корня сайта для адреса страницы."""
        if address.endswith("/"):
            return address.lstrip("/") + "index.html"
        return address.lstrip("/")


FIXED_FILES = (
    "index.html", "404.html", "robots.txt", "sitemap.xml", "favicon.ico", "favicon.svg",
    "apple-touch-icon.png",
)


def conflicts(path: str, reserved: tuple[str, ...]) -> bool:
    """Nginx отдаёт Xray всё, что начинается с пути XHTTP: сайту туда нельзя."""
    return any(("/" + path).startswith(prefix) for prefix in reserved)


def pick_urls(config: Config) -> Urls:
    for name in FIXED_FILES:
        if conflicts(name, config.reserved):
            raise SiteError(
                f"путь XHTTP совпадает с началом обязательного адреса сайта /{name}: "
                "сайт в корне FRONT с таким путём невозможен"
            )
    for attempt in range(64):
        rng = Rng(config.seed, "urls", attempt)
        urls = Urls(
            tours=rng.choice(("tours", "offers", "packages", "trips", "deals")),
            destinations=rng.choice(("destinations", "directions", "places", "regions", "where")),
            services=rng.choice(("services", "extras", "assistance", "help")),
            about=rng.choice(("about", "company", "about-us")),
            contact=rng.choice(("contacts", "contact", "office")),
            faq=rng.choice(("faq", "questions", "answers")),
            account=rng.choice(("account", "cabinet", "client", "profile")),
            privacy=rng.choice(("privacy", "privacy-policy")),
            terms=rng.choice(("terms", "terms-of-use", "rules")),
            assets=rng.choice(("assets", "static", "media", "res")),
            images=rng.choice(("img", "images", "photos", "scenes")),
            feed=rng.choice(("feed.xml", "atom.xml")),
            folders=rng.chance(0.6),
        )
        if len(set(urls.top_level())) == len(urls.top_level()) and not any(
            conflicts(name, config.reserved) for name in urls.top_level()
        ):
            return urls
    raise SiteError("не удалось подобрать адреса сайта, не пересекающиеся с путём XHTTP")


@dataclass(frozen=True)
class Skin:
    names: dict
    values: dict
    columns: int
    flag: str


def pick_skin(config: Config, accent_source: Palette) -> Skin:
    rng = Rng(config.seed, "skin")
    names = {role: rng.choice(options) for role, options in CLASS_NAMES.items()}
    dark = rng.chance(0.2)
    tint = accent_source.colors[0]
    accent = min(accent_source.colors, key=luminance)
    accent2 = rotate(accent, rng.choice((-18, -12, 12, 18, 24)))
    if dark:
        background = mix("#111316", tint, 0.07)
        foreground = "#e9e7e2"
        card = mix(background, "#ffffff", 0.06)
        accent = max(accent_source.colors, key=luminance)
        accent2 = rotate(accent, rng.choice((-18, 12, 18)))
    else:
        background = mix("#ffffff", tint, rng.uniform(0.01, 0.04))
        foreground = mix("#15181c", tint, 0.1)
        card = mix("#ffffff", tint, rng.uniform(0.05, 0.1))
    hero_from = accent
    hero_to = accent2 if luminance(accent2) < 0.72 else rotate(accent, 20)
    font = rng.choice(FONTS)
    heading_font = font if rng.chance(0.5) else rng.choice(FONTS)
    columns = rng.choice((3, 3, 4))
    gap = rng.choice((18, 22, 24, 28))
    radius = rng.choice((0, 4, 6, 8, 12))
    values = {
        "bg": background,
        "fg": foreground,
        "muted": mix(foreground, background, 0.42),
        "line": mix(foreground, background, 0.82),
        "card": card,
        "accent": accent,
        "accent2": accent2,
        "on_accent": readable(accent),
        "hero_from": hero_from,
        "hero_to": hero_to,
        "font": font,
        "heading_font": heading_font,
        "heading_weight": rng.choice(("600", "700")),
        "font_size": rng.choice((16, 17, 18)),
        "line_height": rng.choice(("1.5", "1.55", "1.6")),
        "link_decoration": rng.choice(("none", "underline")),
        "h1_size": rng.choice(("1.9", "2.1", "2.3")),
        "max_width": rng.choice((1080, 1140, 1200, 1280)),
        "side": rng.choice((16, 20, 24)),
        "gap": gap,
        "gap_small": gap // 2,
        "gap_large": gap * 2,
        "nav_gap": rng.choice((16, 20, 24)),
        "radius": radius,
        "button_radius": rng.choice((radius, 999)),
        "border": rng.choice((1, 1, 0)),
        "columns": columns,
        "columns_medium": 2,
        "columns_small": 1,
        "brand_case": rng.choice(("", "", "letter-spacing: 0.02em;")),
        "nav_case": rng.choice(("", "", "font-size: 0.96rem;")),
    }
    # Цвет текста на hero-градиенте - по светлоте начального цвета.
    values["on_hero"] = readable(hero_from)
    values.update(names)
    return Skin(names=names, values=values, columns=columns, flag=rng.choice(("js", "has-js", "ready")))


@dataclass
class Dest:
    key: str
    name: str
    blurb: str
    motif: str
    slug: str = ""
    moment: dt.datetime | None = None
    image: bytes = b""


@dataclass
class Tour:
    key: str
    dest: Dest
    ttype: tuple
    title: str
    nights: int
    price: int
    moment: dt.datetime
    slug: str = ""
    art_seed: int = 0
    image: bytes = b""
    highlights: list = field(default_factory=list)


class Site:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.text = TEXT[config.language]
        self.urls = pick_urls(config)
        rng = Rng(config.seed, "site")
        self.title = config.title or self.make_brand(rng)
        self.hero_title = rng.choice(self.text["hero_titles"])
        self.hero_lead = rng.choice(self.text["hero_leads"])
        self.width, self.height = rng.choice(IMAGE_SIZES)
        shift = rng.uniform(-16, 16)
        chosen = rng.sample(PALETTES, rng.randint(4, 6))
        self.palettes = [palette_for(entry, config.language, shift) for entry in chosen]
        light = [palette for palette in self.palettes if luminance(palette.background) > 0.5]
        self.skin = pick_skin(config, rng.choice(light or self.palettes))
        self.contacts = self.make_contacts(Rng(config.seed, "contacts"))
        self.destinations, self.tours = self.plan()
        self.newest = self.tours[0].moment
        self.oldest = self.tours[-1].moment
        self.founded = self.oldest - dt.timedelta(days=rng.randint(4, 14), minutes=rng.randint(0, 600))
        self.files: dict[str, tuple[bytes, int]] = {}
        self.pages: list[tuple[str, dt.datetime]] = []

    # -- бренд и контакты ----------------------------------------------------

    def make_brand(self, rng: Rng) -> str:
        root = rng.choice(BRAND_ROOTS)
        if rng.chance(0.65):
            return f"{root} {rng.choice(self.text['brand_suffixes'])}"
        return root

    def make_contacts(self, rng: Rng) -> dict:
        cities_ru = ("Москва", "Санкт-Петербург", "Казань", "Новосибирск", "Екатеринбург")
        cities_en = ("Moscow", "St Petersburg", "Kazan", "Novosibirsk", "Yekaterinburg")
        streets_ru = ("Приморская", "Солнечная", "Парковая", "Набережная", "Садовая", "Озёрная")
        streets_en = ("Primorskaya", "Solnechnaya", "Parkovaya", "Naberezhnaya", "Sadovaya",
                      "Ozyornaya")
        index = rng.below(len(cities_ru))
        street = rng.below(len(streets_ru))
        house = rng.randint(2, 48)
        office = rng.randint(101, 420)
        local = f"{rng.randint(10, 99)}-{rng.randint(10, 99)}"
        # 555 - очевидно условный блок, как в примерах; номер не принадлежит
        # реальной организации.
        phone = f"+7 800 555-{local}"
        phone2 = f"+7 499 555-{rng.randint(10, 99)}-{rng.randint(10, 99)}"
        if self.config.language == "ru":
            address = f"г. {cities_ru[index]}, ул. {streets_ru[street]}, д. {house}, офис {office}"
        else:
            address = f"{office} {streets_en[street]} St, {cities_en[index]}"
        return {
            "address": address,
            "phone": phone,
            "phone2": phone2,
            "email": f"info@{self.config.domain}",
            "sales": f"sales@{self.config.domain}",
        }

    # -- планирование --------------------------------------------------------

    def plan(self) -> tuple[list[Dest], list[Tour]]:
        rng = Rng(self.config.seed, "plan")
        chosen = rng.sample(DESTINATIONS, rng.randint(6, 8))
        destinations = []
        for entry in chosen:
            key, ru, en, motif, blurb_ru, blurb_en = entry
            destinations.append(Dest(
                key=key,
                name=ru if self.config.language == "ru" else en,
                blurb=blurb_ru if self.config.language == "ru" else blurb_en,
                motif=motif,
            ))
        for dest in destinations:
            art = Rng(self.config.seed, "dest-art", dest.key)
            dest.slug = dest.key
            dest.image = self.svg(dest.name, scene(art, rng.choice(self.palettes), dest.motif,
                                                   self.width, self.height))

        types = rng.sample(TOUR_TYPES, rng.randint(5, len(TOUR_TYPES)))
        total = rng.randint(16, 22)
        # Каждое направление получает хотя бы один тур.
        plan_pairs = [(dest, rng.choice(types)) for dest in destinations]
        while len(plan_pairs) < total:
            plan_pairs.append((rng.choice(destinations), rng.choice(types)))
        rng.shuffle(plan_pairs)

        tours: list[Tour] = []
        day = self.config.created - dt.timedelta(days=rng.randint(2, 10))
        counters: dict[str, int] = {}
        for dest, ttype in plan_pairs:
            moment = dt.datetime(day.year, day.month, day.day,
                                 rng.randint(8, 21), rng.randint(0, 59), rng.randint(0, 59))
            counters[dest.key] = counters.get(dest.key, 0) + 1
            slug = f"{dest.key}-{ttype[0]}-{counters[dest.key]:02d}"
            nights = rng.choice((3, 4, 5, 6, 7, 8, 10, 11, 14))
            base = {"beach": 1100, "sight": 1300, "active": 1200, "family": 1500, "food": 1600,
                    "city": 900, "cruise": 2100, "spa": 1700}.get(ttype[0], 1300)
            price = int(round((base + nights * rng.randint(180, 340)) * rng.uniform(0.9, 1.4)))
            price = price // 10 * 10
            if self.config.language == "ru":
                price *= 90  # ориентир в рублях
                price = price // 100 * 100
                title = f"{ttype[1]}: {dest.name}"
            else:
                title = f"{ttype[2]} in {dest.name}"
            art = Rng(self.config.seed, "tour-art", slug)
            tour = Tour(
                key=slug, dest=dest, ttype=ttype, title=title, nights=nights, price=price,
                moment=moment, slug=slug, art_seed=art.randint(1000, 99999),
                highlights=self.highlights(art, dest, ttype),
            )
            tour.image = self.svg(title, scene(Rng(self.config.seed, "tour-art2", slug),
                                               rng.choice(self.palettes), dest.motif,
                                               self.width, self.height))
            tours.append(tour)
            day -= dt.timedelta(days=rng.randint(4, 18))
        return destinations, tours

    def highlights(self, rng: Rng, dest: Dest, ttype: tuple) -> list[str]:
        pool_ru = ["Перелёт и трансферы", "Проживание в отеле", "Завтраки", "Страховка",
                   "Сопровождение менеджера", "Экскурсионная программа", "Входные билеты",
                   "Поддержка 24/7"]
        pool_en = ["Flights and transfers", "Hotel accommodation", "Breakfasts", "Insurance",
                   "A manager alongside", "A sightseeing programme", "Entry tickets",
                   "24/7 support"]
        pool = pool_ru if self.config.language == "ru" else pool_en
        return rng.sample(pool, rng.randint(4, 6))

    # -- справочники ---------------------------------------------------------

    def count_text(self, count: int, forms: tuple) -> str:
        one, few, many = forms
        if self.config.language == "ru":
            if count % 10 == 1 and count % 100 != 11:
                word = one
            elif count % 10 in (2, 3, 4) and count % 100 not in (12, 13, 14):
                word = few
            else:
                word = many
        else:
            word = one if count == 1 else few
        return f"{count} {word}"

    def nights_text(self, count: int) -> str:
        return self.count_text(count, self.text["nights"])

    def price_text(self, amount: int) -> str:
        grouped = f"{amount:,}".replace(",", " ")
        return f"{self.text['from_price']} {grouped} {self.text['currency']}"

    def human_date(self, moment: dt.datetime) -> str:
        return f"{moment.day} {self.text['months'][moment.month - 1]} {moment.year}"

    def svg(self, title: str, elements: list[str]) -> bytes:
        lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.width} {self.height}" '
            f'width="{self.width}" height="{self.height}" role="img" aria-label="{esc(title)}">',
            f"<title>{esc(title)}</title>",
            *elements,
            "</svg>",
        ]
        return ("\n".join(lines) + "\n").encode("utf-8")

    # -- адреса --------------------------------------------------------------

    def tours_index_url(self) -> str:
        return f"/{self.urls.tours}/"

    def destinations_index_url(self) -> str:
        return f"/{self.urls.destinations}/"

    def tour_url(self, tour: Tour) -> str:
        return self.urls.page(self.urls.tours, tour.slug)

    def dest_url(self, dest: Dest) -> str:
        return self.urls.page(self.urls.destinations, dest.slug)

    def simple_url(self, section: str) -> str:
        return self.urls.page(section)

    def account_url(self, leaf: str = "") -> str:
        if leaf:
            return self.urls.page(self.urls.account, leaf)
        return f"/{self.urls.account}/"

    def image_url(self, slug: str) -> str:
        return f"/{self.urls.images}/{slug}.svg"

    def absolute(self, address: str) -> str:
        return f"https://{self.config.domain}{address}"

    # -- вёрстка -------------------------------------------------------------

    def add(self, path: str, content: bytes | str, moment: dt.datetime) -> None:
        data = content.encode("utf-8") if isinstance(content, str) else content
        self.files[path] = (data, int(moment.replace(tzinfo=UTC).timestamp()))

    def add_page(self, address: str, html_text: str, moment: dt.datetime) -> None:
        self.add(self.urls.file(address), html_text, moment)
        self.pages.append((address, moment))

    def icon(self, key: str) -> str:
        return (
            '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">'
            f"{ICON_PATHS[key]}</svg>"
        )

    def nav_links(self, section: str) -> str:
        links = (
            ("home", "/", self.text["nav_home"]),
            ("destinations", self.destinations_index_url(), self.text["nav_destinations"]),
            ("tours", self.tours_index_url(), self.text["nav_tours"]),
            ("services", self.simple_url(self.urls.services), self.text["nav_services"]),
            ("about", self.simple_url(self.urls.about), self.text["nav_about"]),
            ("contact", self.simple_url(self.urls.contact), self.text["nav_contact"]),
            ("faq", self.simple_url(self.urls.faq), self.text["nav_faq"]),
        )
        current = ' aria-current="page"'
        items = [
            f'<a href="{link}"{current if key == section else ""}>{esc(label)}</a>'
            for key, link, label in links
        ]
        items.append(
            f'<a class="login" href="{self.account_url("login")}"'
            f'{current if section == "account" else ""}>{esc(self.text["nav_login"])}</a>'
        )
        return "".join(items)

    def document(self, address: str, title: str, description: str, body: list[str],
                 section: str = "", previous: str = "", following: str = "",
                 indexed: bool = True, jsonld: str = "", image: str = "") -> str:
        names = self.skin.names
        full_title = self.title if not title else f"{title} - {self.title}"
        share = self.absolute(image or "/apple-touch-icon.png")
        head = [
            "<!doctype html>",
            f'<html lang="{self.config.language}">',
            "<head>",
            '<meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            f"<title>{esc(full_title)}</title>",
            f'<meta name="description" content="{esc(description)}">',
            f'<meta name="theme-color" content="{self.skin.values["accent"]}">',
        ]
        if indexed:
            head.append(f'<link rel="canonical" href="{esc(self.absolute(address))}">')
        else:
            head.append('<meta name="robots" content="noindex">')
        if previous:
            head.append(f'<link rel="prev" href="{esc(previous)}">')
        if following:
            head.append(f'<link rel="next" href="{esc(following)}">')
        head += [
            f'<link rel="alternate" type="application/atom+xml" title="{esc(self.title)}" '
            f'href="/{self.urls.feed}">',
            '<link rel="icon" href="/favicon.ico" sizes="32x32">',
            '<link rel="icon" href="/favicon.svg" type="image/svg+xml">',
            '<link rel="apple-touch-icon" href="/apple-touch-icon.png">',
            f'<meta property="og:site_name" content="{esc(self.title)}">',
            f'<meta property="og:title" content="{esc(title or self.title)}">',
            f'<meta property="og:description" content="{esc(description)}">',
            '<meta property="og:type" content="website">',
            f'<meta property="og:image" content="{esc(share)}">',
            '<meta name="twitter:card" content="summary_large_image">',
        ]
        if indexed:
            head.append(f'<meta property="og:url" content="{esc(self.absolute(address))}">')
        head += [
            f'<link rel="stylesheet" href="{self.style_url}">',
            f'<script src="{self.script_url}" defer></script>',
        ]
        if jsonld:
            safe = jsonld.replace("<", "\\u003c")
            head.append(f'<script type="application/ld+json">{safe}</script>')
        head += ["</head>", "<body>"]

        header = [
            f'<a class="skip" href="#main">{esc(self.text["skip"])}</a>',
            f'<header class="{names["header"]}">',
            f'<div class="{names["wrap"]}">',
            f'<a class="{names["brand"]}" href="/">{esc(self.title)}</a>',
            f'<details class="{names["menu"]}">',
            f'<summary aria-label="{esc(self.text["menu"])}">{self.icon("route")}'
            f'<span>{esc(self.text["menu"])}</span></summary>',
            f'<nav class="{names["nav"]}" aria-label="{esc(self.text["nav_home"])}">'
            f'{self.nav_links(section)}</nav>',
            "</details>",
            "</div>",
            "</header>",
        ]
        main = [f'<main id="main" class="{names["main"] if "main" in names else "content"}">',
                *body, "</main>"]
        footer = self.footer()
        return "\n".join([*head, *header, *main, *footer, "</body>", "</html>"]) + "\n"

    def footer(self) -> list[str]:
        names = self.skin.names
        text = self.text
        company = [
            (text["nav_about"], self.simple_url(self.urls.about)),
            (text["nav_services"], self.simple_url(self.urls.services)),
            (text["nav_faq"], self.simple_url(self.urls.faq)),
            (text["nav_contact"], self.simple_url(self.urls.contact)),
        ]
        clients = [
            (text["nav_login"], self.account_url("login")),
            (text["register_title"], self.account_url("register")),
            (text["account_title"], self.account_url()),
            (text["recover_title"], self.account_url("recover")),
        ]
        legal = [
            (text["privacy_title"], self.simple_url(self.urls.privacy)),
            (text["terms_title"], self.simple_url(self.urls.terms)),
            (text["feed"], f"/{self.urls.feed}"),
        ]

        def column(title: str, links: list[tuple[str, str]]) -> str:
            items = "".join(f'<li><a href="{href}">{esc(label)}</a></li>' for label, href in links)
            return f"<div><h3>{esc(title)}</h3><ul>{items}</ul></div>"

        return [
            f'<footer class="{names["footer"]}">',
            f'<div class="{names["wrap"]}">',
            '<div class="foot-cols">',
            f'<div><h3>{esc(self.title)}</h3><p class="{names["note"]}">'
            f'{esc(text["footer_about_short"])}</p>'
            f'<p class="{names["note"]}">{esc(self.contacts["phone"])}<br>'
            f'{esc(self.contacts["email"])}</p></div>',
            column(text["footer_company"], company),
            column(text["footer_clients"], clients),
            column(text["footer_legal"], legal),
            "</div>",
            '<div class="foot-bottom">',
            f"<span>&copy; {self.newest.year} {esc(self.title)}. {esc(text['footer_rights'])}</span>",
            f'<span>{esc(text["footer_disclaimer"])}</span>',
            "</div>",
            "</div>",
            "</footer>",
        ]

    def tour_card(self, tour: Tour) -> str:
        names = self.skin.names
        return (
            f'<li class="{names["card"]}" data-item data-title="{esc(tour.title)}" '
            f'data-dest="{tour.dest.key}" data-type="{tour.ttype[0]}" data-price="{tour.price}">'
            f'<a href="{self.tour_url(tour)}">'
            f'<img src="{self.image_url(tour.slug)}" width="{self.width}" height="{self.height}" '
            f'alt="{esc(tour.title)}" loading="lazy">'
            f'<div class="body"><h3>{esc(tour.title)}</h3>'
            f'<span class="place">{esc(tour.dest.name)} &middot; {esc(self.nights_text(tour.nights))}</span>'
            f'<span class="price">{esc(self.price_text(tour.price))}</span></div>'
            "</a></li>"
        )

    def dest_card(self, dest: Dest) -> str:
        names = self.skin.names
        return (
            f'<li class="{names["card"]}">'
            f'<a href="{self.dest_url(dest)}">'
            f'<img src="{self.image_url("d-" + dest.slug)}" width="{self.width}" '
            f'height="{self.height}" alt="{esc(dest.name)}" loading="lazy">'
            f'<div class="body"><h3>{esc(dest.name)}</h3>'
            f'<span class="place">{esc(dest.blurb)}</span></div>'
            "</a></li>"
        )

    def crumbs(self, trail: list[tuple[str, str]]) -> str:
        names = self.skin.names
        parts = []
        for index, (label, href) in enumerate(trail):
            if href and index < len(trail) - 1:
                parts.append(f'<a href="{href}">{esc(label)}</a>')
            else:
                parts.append(f"<span>{esc(label)}</span>")
        return f'<nav class="{names["crumbs"]}" aria-label="breadcrumb">{" &rsaquo; ".join(parts)}</nav>'

    # -- страницы ------------------------------------------------------------

    def build(self) -> dict[str, tuple[bytes, int]]:
        names = self.skin.names
        text = self.text
        style = STYLE.substitute(self.skin.values).encode("utf-8")
        naming = Rng(self.config.seed, "script")
        banner = f"{self.title.replace('*/', '')} {naming.next() & 0xFFFFFFF:07x}"
        doc = naming.choice(("doc", "d", "root", "page"))
        script = (
            SCRIPT.replace("__BANNER__", banner)
            .replace("__FLAG__", self.skin.flag)
            .replace("__DOC__", doc)
            .encode("utf-8")
        )
        style_name = Rng(self.config.seed, "style").choice(("site", "main", "style", "screen"))
        script_name = naming.choice(("app", "site", "main", "nav"))
        self.style_url = f"/{self.urls.assets}/{style_name}.{hashlib.sha256(style).hexdigest()[:8]}.css"
        self.script_url = f"/{self.urls.assets}/{script_name}.{hashlib.sha256(script).hexdigest()[:8]}.js"
        self.add(self.style_url.lstrip("/"), style, self.founded)
        self.add(self.script_url.lstrip("/"), script, self.founded)

        # Изображения.
        for dest in self.destinations:
            self.add(self.image_url("d-" + dest.slug).lstrip("/"), dest.image, dest.moment or self.founded)
        for tour in self.tours:
            self.add(self.image_url(tour.slug).lstrip("/"), tour.image, tour.moment)

        self.page_home()
        self.page_destinations()
        for dest in self.destinations:
            self.page_destination(dest)
        self.page_tours()
        for index, tour in enumerate(self.tours):
            self.page_tour(index, tour)
        self.page_services()
        self.page_about()
        self.page_contact()
        self.page_faq()
        self.page_account()
        self.page_auth("login")
        self.page_auth("register")
        self.page_auth("recover")
        self.page_prose(self.urls.privacy, text["privacy_title"], text["privacy"], "privacy")
        self.page_prose(self.urls.terms, text["terms_title"], text["terms"], "terms")
        self.page_404()

        self.add(self.urls.feed, self.feed(), self.newest)
        self.add("sitemap.xml", self.sitemap(), self.newest)
        self.add("robots.txt",
                 f"User-agent: *\nAllow: /\n\nSitemap: {self.absolute('/sitemap.xml')}\n",
                 self.founded)
        motif = Rng(self.config.seed, "icon").choice(("disc", "ring", "split", "quarters"))
        ground, mark = self.skin.values["accent"], "#ffffff"
        self.add("favicon.svg", icon_svg(motif, ground, mark), self.founded)
        self.add("favicon.ico", icon_ico(motif, ground, mark), self.founded)
        self.add("apple-touch-icon.png", icon_png(motif, ground, mark, 180), self.founded)

        for path in self.files:
            if conflicts(path, self.config.reserved):
                raise SiteError(f"адрес сайта /{path} пересекается с путём XHTTP")
        return self.files

    def section(self, title: str, body: list[str], lead: str = "", extra: str = "") -> list[str]:
        names = self.skin.names
        head = [f'<section class="{names["section"]}">', f'<div class="{names["wrap"]}">']
        if title:
            head.append('<div class="section-head">')
            head.append(f"<h2>{esc(title)}</h2>")
            if extra:
                head.append(extra)
            head.append("</div>")
        if lead:
            head.append(f'<p class="{names["note"]}">{esc(lead)}</p>')
        head += body
        head += ["</div>", "</section>"]
        return head

    def jsonld_agency(self) -> str:
        document = {
            "@context": "https://schema.org",
            "@type": "TravelAgency",
            "name": self.title,
            "url": self.absolute("/"),
            "image": self.absolute("/apple-touch-icon.png"),
            "telephone": self.contacts["phone"],
            "email": self.contacts["email"],
            "address": {"@type": "PostalAddress", "streetAddress": self.contacts["address"]},
            "priceRange": "€€",
        }
        return json.dumps(document, ensure_ascii=False)

    def page_home(self) -> None:
        names = self.skin.names
        text = self.text
        featured_tours = self.tours[:self.skin.columns * 2]
        featured_dest = self.destinations[:self.skin.columns]
        hero = [
            f'<section class="{names["hero"]}">',
            f'<div class="{names["wrap"]}">',
            "<div>",
            f"<h1>{esc(self.hero_title)}</h1>",
            f"<p>{esc(self.hero_lead)}</p>",
            '<div class="buttons">',
            f'<a class="{names["button"]} primary" href="{self.tours_index_url()}">'
            f'{esc(text["cta_primary"])}</a>',
            f'<a class="{names["button"]} ghost" href="{self.destinations_index_url()}">'
            f'{esc(text["cta_secondary"])}</a>',
            "</div>",
            "</div>",
            f'<img src="{self.image_url("d-" + featured_dest[0].slug)}" width="{self.width}" '
            f'height="{self.height}" alt="{esc(featured_dest[0].name)}">',
            "</div>",
            "</section>",
        ]
        dest_extra = f'<a href="{self.destinations_index_url()}">{esc(text["all_destinations"])}</a>'
        tours_extra = f'<a href="{self.tours_index_url()}">{esc(text["all_tours"])}</a>'
        dest_block = self.section(
            text["featured_destinations"],
            [f'<ul class="{names["grid"]}">', *(self.dest_card(d) for d in featured_dest), "</ul>"],
            extra=dest_extra,
        )
        tours_block = self.section(
            text["featured_tours"],
            [f'<ul class="{names["grid"]}">', *(self.tour_card(t) for t in featured_tours), "</ul>"],
            extra=tours_extra,
        )
        features = [f'<ul class="{names["grid"]}">']
        for key, ru, en, dru, den in FEATURES:
            features.append(
                f'<li class="{names["feature"]}">{self.icon(key)}<div>'
                f'<h3>{esc(ru if self.config.language == "ru" else en)}</h3>'
                f'<p class="{names["note"]}">{esc(dru if self.config.language == "ru" else den)}</p>'
                "</div></li>"
            )
        features.append("</ul>")
        why_block = self.section(text["why_us"], features)
        about_block = self.section(
            text["home_about_title"],
            [f'<div class="prose"><p>{esc(text["home_about"])}</p></div>'],
        )
        body = [*hero, *dest_block, *tours_block, *why_block, *about_block]
        page = self.document("/", "", self.hero_lead, body, section="home",
                             jsonld=self.jsonld_agency(),
                             image=self.image_url("d-" + featured_dest[0].slug))
        self.add_page("/", page, self.newest)

    def page_destinations(self) -> None:
        names = self.skin.names
        text = self.text
        cards = [f'<ul class="{names["grid"]}">', *(self.dest_card(d) for d in self.destinations), "</ul>"]
        body = self.section(text["destinations_title"], cards, lead=text["destinations_lead"])
        page = self.document(self.destinations_index_url(), text["destinations_title"],
                             text["destinations_lead"], body, section="destinations")
        self.add_page(self.destinations_index_url(), page, self.newest)

    def page_destination(self, dest: Dest) -> None:
        names = self.skin.names
        text = self.text
        tours = [tour for tour in self.tours if tour.dest is dest]
        crumb = self.crumbs([
            (text["crumb_home"], "/"),
            (text["destinations_title"], self.destinations_index_url()),
            (dest.name, ""),
        ])
        body = [
            f'<section class="{names["section"]}">',
            f'<div class="{names["wrap"]}">',
            crumb,
            f"<h1>{esc(dest.name)}</h1>",
            f'<img class="office-map" src="{self.image_url("d-" + dest.slug)}" '
            f'width="{self.width}" height="{self.height}" alt="{esc(dest.name)}">',
            f'<p class="{names["note"]}">{esc(dest.blurb)}</p>',
            f"<h2>{esc(text['related_tours'])}</h2>",
            f'<ul class="{names["grid"]}">', *(self.tour_card(t) for t in tours), "</ul>",
            "</div>",
            "</section>",
        ]
        jsonld = json.dumps({
            "@context": "https://schema.org",
            "@type": "TouristDestination",
            "name": dest.name,
            "description": dest.blurb,
            "url": self.absolute(self.dest_url(dest)),
        }, ensure_ascii=False)
        page = self.document(self.dest_url(dest), dest.name, dest.blurb, body,
                             section="destinations", jsonld=jsonld,
                             image=self.image_url("d-" + dest.slug))
        self.add_page(self.dest_url(dest), page, tours[0].moment if tours else self.founded)

    def page_tours(self) -> None:
        names = self.skin.names
        text = self.text
        dest_options = "".join(
            f'<option value="{d.key}">{esc(d.name)}</option>' for d in self.destinations
        )
        type_keys = []
        type_options = []
        for tour in self.tours:
            if tour.ttype[0] not in type_keys:
                type_keys.append(tour.ttype[0])
                label = tour.ttype[1] if self.config.language == "ru" else tour.ttype[2]
                type_options.append(f'<option value="{tour.ttype[0]}">{esc(label)}</option>')
        filters = [
            f'<div class="{names["filters"]}">',
            f'<div><label for="f-q">{esc(text["filter_search"])}</label>'
            f'<input id="f-q" type="search" data-control="q" '
            f'placeholder="{esc(text["filter_search_ph"])}" autocomplete="off"></div>',
            f'<div><label for="f-dest">{esc(text["filter_destination"])}</label>'
            f'<select id="f-dest" data-control="dest"><option value="">{esc(text["filter_any"])}'
            f"</option>{dest_options}</select></div>",
            f'<div><label for="f-type">{esc(text["filter_type"])}</label>'
            f'<select id="f-type" data-control="type"><option value="">'
            f'{esc(text["filter_any_type"])}</option>{"".join(type_options)}</select></div>',
            f'<div><label for="f-sort">{esc(text["filter_sort"])}</label>'
            f'<select id="f-sort" data-control="sort">'
            f'<option value="new">{esc(text["sort_new"])}</option>'
            f'<option value="price-up">{esc(text["sort_price_up"])}</option>'
            f'<option value="price-down">{esc(text["sort_price_down"])}</option></select></div>',
            "</div>",
            f'<p class="result-count" data-count data-label="{esc(text["filter_count"])}">'
            f'{esc(text["filter_count"])} {len(self.tours)}</p>',
            f'<p class="{names["note"]}" data-empty hidden>{esc(text["filter_empty"])}</p>',
        ]
        grid = [f'<ul class="{names["grid"]}">', *(self.tour_card(t) for t in self.tours), "</ul>"]
        inner = [
            f'<section class="{names["section"]}">',
            f'<div class="{names["wrap"]}" data-filter>',
            f"<h1>{esc(text['tours_title'])}</h1>",
            f'<p class="{names["note"]}">{esc(text["tours_lead"])}</p>',
            *filters, *grid,
            "</div>",
            "</section>",
        ]
        page = self.document(self.tours_index_url(), text["tours_title"], text["tours_lead"],
                             inner, section="tours")
        self.add_page(self.tours_index_url(), page, self.newest)

    def page_tour(self, index: int, tour: Tour) -> None:
        names = self.skin.names
        text = self.text
        newer = self.tours[index - 1] if index > 0 else None
        older = self.tours[index + 1] if index + 1 < len(self.tours) else None
        crumb = self.crumbs([
            (text["crumb_home"], "/"),
            (text["tours_title"], self.tours_index_url()),
            (tour.title, ""),
        ])
        facts = [
            (text["label_destination"],
             f'<a href="{self.dest_url(tour.dest)}">{esc(tour.dest.name)}</a>'),
            (text["label_type"],
             esc(tour.ttype[1] if self.config.language == "ru" else tour.ttype[2])),
            (text["label_duration"], esc(self.nights_text(tour.nights))),
            (text["label_price"], esc(self.price_text(tour.price))),
            (text["label_updated"],
             f'<time datetime="{tour.moment.date().isoformat()}">'
             f'{esc(self.human_date(tour.moment))}</time>'),
        ]
        included = "".join(f"<li>{esc(item)}</li>" for item in tour.highlights)
        program_desc = tour.ttype[3] if self.config.language == "ru" else tour.ttype[4]
        pager = []
        if older:
            pager.append(f'<a href="{self.tour_url(older)}" rel="prev">&larr; {esc(text["older"])}</a>')
        else:
            pager.append("<span></span>")
        if newer:
            pager.append(f'<a href="{self.tour_url(newer)}" rel="next">{esc(text["newer"])} &rarr;</a>')
        else:
            pager.append("<span></span>")
        body = [
            f'<section class="{names["section"]}">',
            f'<div class="{names["wrap"]}">',
            crumb,
            f"<h1>{esc(tour.title)}</h1>",
            f'<img class="office-map" src="{self.image_url(tour.slug)}" width="{self.width}" '
            f'height="{self.height}" alt="{esc(tour.title)}">',
            f'<dl class="{names["meta"]}">',
            *(f"<dt>{esc(label)}</dt><dd>{value}</dd>" for label, value in facts),
            "</dl>",
            f"<h2>{esc(text['tour_program'])}</h2>",
            f'<p class="{names["note"]}">{esc(program_desc)} {esc(tour.dest.blurb)}</p>',
            f"<h2>{esc(text['tour_included'])}</h2>",
            f"<ul>{included}</ul>",
            f'<p><a class="{names["button"]} primary" href="{self.simple_url(self.urls.contact)}">'
            f'{esc(text["book"])}</a></p>',
            f'<nav class="pager">{"".join(pager)}</nav>',
            "</div>",
            "</section>",
        ]
        jsonld = json.dumps({
            "@context": "https://schema.org",
            "@type": "TouristTrip",
            "name": tour.title,
            "description": program_desc,
            "touristType": tour.ttype[2],
            "image": self.absolute(self.image_url(tour.slug)),
            "offers": {
                "@type": "Offer",
                "price": tour.price,
                "priceCurrency": "RUB" if self.config.language == "ru" else "EUR",
                "availability": "https://schema.org/InStock",
                "url": self.absolute(self.tour_url(tour)),
            },
        }, ensure_ascii=False)
        page = self.document(self.tour_url(tour), tour.title, program_desc, body, section="tours",
                             previous=self.tour_url(older) if older else "",
                             following=self.tour_url(newer) if newer else "",
                             jsonld=jsonld, image=self.image_url(tour.slug))
        self.add_page(self.tour_url(tour), page, tour.moment)

    def page_services(self) -> None:
        names = self.skin.names
        text = self.text
        items = [f'<ul class="{names["grid"]}">']
        for key, ru, en, dru, den in SERVICES:
            items.append(
                f'<li class="{names["card"]}"><div class="body">'
                f'<h3>{esc(ru if self.config.language == "ru" else en)}</h3>'
                f'<p class="{names["note"]}">{esc(dru if self.config.language == "ru" else den)}</p>'
                "</div></li>"
            )
        items.append("</ul>")
        body = self.section(text["services_title"], items, lead=text["services_lead"])
        page = self.document(self.simple_url(self.urls.services), text["services_title"],
                             text["services_lead"], body, section="services")
        self.add_page(self.simple_url(self.urls.services), page, self.founded)

    def page_about(self) -> None:
        names = self.skin.names
        text = self.text
        prose = "".join(f"<p>{esc(paragraph)}</p>" for paragraph in text["about"])
        stats = [
            (str(len(self.destinations)), text["nav_destinations"]),
            (str(len(self.tours)), text["nav_tours"]),
            (str(len(SERVICES)), text["nav_services"]),
        ]
        stat_cards = "".join(
            f'<li class="{names["card"]}"><div class="body"><h3>{esc(value)}</h3>'
            f'<span class="place">{esc(label)}</span></div></li>'
            for value, label in stats
        )
        body = self.section(
            text["about_title"],
            [f'<div class="prose">{prose}</div>',
             f'<ul class="{names["grid"]}">{stat_cards}</ul>'],
        )
        page = self.document(self.simple_url(self.urls.about), text["about_title"],
                             text["about"][0], body, section="about")
        self.add_page(self.simple_url(self.urls.about), page, self.founded)

    def office_map(self) -> str:
        rng = Rng(self.config.seed, "map")
        width, height = 640, 360
        line = self.skin.values["line"]
        accent = self.skin.values["accent"]
        card = self.skin.values["card"]
        parts = [
            f'<svg class="office-map" viewBox="0 0 {width} {height}" '
            f'xmlns="http://www.w3.org/2000/svg" role="img" '
            f'aria-label="{esc(self.text["contact_map_caption"])}">',
            f'<rect width="{width}" height="{height}" fill="{card}"/>',
        ]
        for _ in range(rng.randint(3, 5)):
            y = rng.randint(30, height - 30)
            parts.append(f'<line x1="0" y1="{y}" x2="{width}" y2="{y}" stroke="{line}" stroke-width="2"/>')
        for _ in range(rng.randint(3, 5)):
            x = rng.randint(30, width - 30)
            parts.append(f'<line x1="{x}" y1="0" x2="{x}" y2="{height}" stroke="{line}" stroke-width="2"/>')
        px, py = rng.randint(width // 3, width * 2 // 3), rng.randint(height // 3, height * 2 // 3)
        parts.append(
            f'<path d="M{px} {py} C{px - 16} {py - 24} {px - 18} {py - 44} {px} {py - 52} '
            f'C{px + 18} {py - 44} {px + 16} {py - 24} {px} {py} Z" fill="{accent}"/>'
        )
        parts.append(f'<circle cx="{px}" cy="{py - 40}" r="7" fill="{card}"/>')
        parts.append("</svg>")
        return "".join(parts)

    def page_contact(self) -> None:
        names = self.skin.names
        text = self.text
        contacts = self.contacts
        details = (
            f'<dl class="{names["meta"]}">'
            f'<dt>{esc(text["contact_office"])}</dt><dd>{esc(contacts["address"])}</dd>'
            f'<dt>{esc(text["contact_phone"])}</dt>'
            f'<dd><a href="tel:{contacts["phone"].replace(" ", "").replace("-", "")}">'
            f'{esc(contacts["phone"])}</a><br>{esc(contacts["phone2"])}</dd>'
            f'<dt>{esc(text["contact_email"])}</dt>'
            f'<dd><a href="mailto:{esc(contacts["email"])}">{esc(contacts["email"])}</a></dd>'
            f'<dt>{esc(text["contact_hours"])}</dt><dd>{esc(text["contact_hours_value"])}</dd>'
            "</dl>"
        )
        form = self.form(
            "contact",
            [("name", text["form_name"], "text", True),
             ("email", text["form_email"], "email", True),
             ("phone", text["form_phone"], "tel", False),
             ("message", text["form_message"], "textarea", True)],
            text["form_contact_submit"], text["form_sent"],
        )
        jsonld = json.dumps({
            "@context": "https://schema.org",
            "@type": "TravelAgency",
            "name": self.title,
            "url": self.absolute("/"),
            "telephone": contacts["phone"],
            "email": contacts["email"],
            "address": {"@type": "PostalAddress", "streetAddress": contacts["address"]},
            "openingHours": "Mo-Fr 10:00-19:00",
        }, ensure_ascii=False)
        body = self.section(
            text["contact_title"],
            [f'<div class="{names["grid"]} two">',
             f'<div><div class="{names["panel"]}">{details}</div>'
             f'<p class="{names["note"]}">{esc(text["contact_map_caption"])}</p>{self.office_map()}</div>',
             f"<div>{form}</div>",
             "</div>"],
            lead=text["contact_lead"],
        )
        page = self.document(self.simple_url(self.urls.contact), text["contact_title"],
                             text["contact_lead"], body, section="contact", jsonld=jsonld)
        self.add_page(self.simple_url(self.urls.contact), page, self.founded)

    def form(self, kind: str, fields: list[tuple], submit: str, done: str,
             links: str = "") -> str:
        names = self.skin.names
        rows = []
        for fid, label, ftype, required in fields:
            req = " data-required" if required else ""
            star = ' <span aria-hidden="true">*</span>' if required else ""
            msg_req = esc(self.text["form_required"])
            msg_mail = esc(self.text["form_bad_email"])
            attrs = (
                f'id="{kind}-{fid}" data-msg-required="{msg_req}" '
                f'data-msg-email="{msg_mail}"{req}'
            )
            if ftype == "textarea":
                control = f'<textarea {attrs} rows="4"></textarea>'
            elif ftype == "password":
                control = f'<input {attrs} type="password" autocomplete="off">'
            else:
                auto = ' autocomplete="off"' if ftype in ("email", "tel", "text") else ""
                control = f'<input {attrs} type="{ftype}"{auto}>'
            rows.append(
                f'<div class="{names["field"]}">'
                f'<label for="{kind}-{fid}">{esc(label)}{star}</label>'
                f"{control}<div class=\"field-error\" aria-live=\"polite\"></div></div>"
            )
        link_html = f'<p class="{names["note"]}">{links}</p>' if links else ""
        return (
            f'<form class="{names["form"]}" data-form="{kind}" novalidate '
            f'data-done="{esc(done)}" data-check="{esc(self.text["form_check"])}">'
            f"{''.join(rows)}"
            f'<button class="{names["button"]} primary" type="submit">{esc(submit)}</button>'
            f'<div class="form-msg" data-msg hidden></div>'
            f"{link_html}</form>"
        )

    def page_auth(self, kind: str) -> None:
        names = self.skin.names
        text = self.text
        if kind == "login":
            title = text["login_title"]
            lead = text["login_lead"]
            fields = [("email", text["form_email"], "email", True),
                      ("password", text["form_password"], "password", True)]
            submit = text["form_login_submit"]
            note = text["form_login_note"]
            links = (
                f'{esc(text["login_no_account"])} '
                f'<a href="{self.account_url("register")}">{esc(text["login_register_link"])}</a>. '
                f'<a href="{self.account_url("recover")}">{esc(text["login_forgot"])}</a>'
            )
        elif kind == "register":
            title = text["register_title"]
            lead = text["register_lead"]
            fields = [("name", text["form_name"], "text", True),
                      ("email", text["form_email"], "email", True),
                      ("password", text["form_password"], "password", True),
                      ("password2", text["form_password_repeat"], "password", True)]
            submit = text["form_register_submit"]
            note = text["form_register_note"]
            links = (
                f'{esc(text["register_have"])} '
                f'<a href="{self.account_url("login")}">{esc(text["register_login_link"])}</a>'
            )
        else:
            title = text["recover_title"]
            lead = text["recover_lead"]
            fields = [("email", text["form_email"], "email", True)]
            submit = text["form_recover_submit"]
            note = text["form_recover_note"]
            links = f'<a href="{self.account_url("login")}">{esc(text["form_login_submit"])}</a>'
        form = self.form(kind, fields, submit, note, links=links)
        body = self.section(title, [f'<p class="{names["note"]}">{esc(lead)}</p>', form])
        address = self.account_url(kind)
        page = self.document(address, title, lead, body, section="account", indexed=False)
        self.add_page(address, page, self.founded)

    def page_account(self) -> None:
        names = self.skin.names
        text = self.text
        body = self.section(
            text["account_title"],
            [f'<div class="{names["panel"]}"><p>{esc(text["account_lead"])}</p>'
             f'<p><a class="{names["button"]} primary" href="{self.account_url("login")}">'
             f'{esc(text["account_login_link"])}</a></p></div>'],
        )
        page = self.document(self.account_url(), text["account_title"], text["account_lead"],
                             body, section="account", indexed=False)
        self.add_page(self.account_url(), page, self.founded)

    def page_faq(self) -> None:
        names = self.skin.names
        text = self.text
        items = []
        questions = []
        for question, answer in text["faq"]:
            items.append(
                f'<details class="faq"><summary>{esc(question)}</summary>'
                f'<div class="answer">{esc(answer)}</div></details>'
            )
            questions.append({
                "@type": "Question",
                "name": question,
                "acceptedAnswer": {"@type": "Answer", "text": answer},
            })
        body = self.section(text["faq_title"], items)
        jsonld = json.dumps({
            "@context": "https://schema.org",
            "@type": "FAQPage",
            "mainEntity": questions,
        }, ensure_ascii=False)
        page = self.document(self.simple_url(self.urls.faq), text["faq_title"],
                             text["faq"][0][0], body, section="faq", jsonld=jsonld)
        self.add_page(self.simple_url(self.urls.faq), page, self.founded)

    def page_prose(self, section_url: str, title: str, paragraphs: tuple, which: str) -> None:
        prose = "".join(f"<p>{esc(paragraph)}</p>" for paragraph in paragraphs)
        body = self.section(title, [f'<div class="prose">{prose}</div>'])
        page = self.document(self.simple_url(section_url), title, paragraphs[0], body)
        self.add_page(self.simple_url(section_url), page, self.founded)

    def page_404(self) -> None:
        names = self.skin.names
        text = self.text
        body = self.section(
            text["missing_title"],
            [f'<p class="{names["note"]}">{esc(text["missing_text"])}</p>',
             f'<p><a class="{names["button"]} primary" href="/">{esc(text["missing_link"])}</a></p>'],
        )
        page = self.document("/404.html", text["missing_title"], text["missing_text"],
                             body, indexed=False)
        self.add("404.html", page, self.founded)

    def feed(self) -> str:
        stamp = "%Y-%m-%dT%H:%M:%SZ"
        lines = [
            '<?xml version="1.0" encoding="utf-8"?>',
            '<feed xmlns="http://www.w3.org/2005/Atom">',
            f"<title>{esc(self.title)}</title>",
            f"<subtitle>{esc(self.hero_lead)}</subtitle>",
            f'<link href="{esc(self.absolute("/"))}"/>',
            f'<link rel="self" href="{esc(self.absolute("/" + self.urls.feed))}"/>',
            f"<id>{esc(self.absolute('/'))}</id>",
            f"<updated>{self.newest.strftime(stamp)}</updated>",
            f"<author><name>{esc(self.title)}</name></author>",
        ]
        for tour in self.tours:
            link = self.absolute(self.tour_url(tour))
            summary = tour.ttype[3] if self.config.language == "ru" else tour.ttype[4]
            lines += [
                "<entry>",
                f"<title>{esc(tour.title)}</title>",
                f'<link href="{esc(link)}"/>',
                f"<id>{esc(link)}</id>",
                f"<updated>{tour.moment.strftime(stamp)}</updated>",
                f"<summary>{esc(summary)}</summary>",
                "</entry>",
            ]
        lines.append("</feed>")
        return "\n".join(lines) + "\n"

    def sitemap(self) -> str:
        lines = ['<?xml version="1.0" encoding="UTF-8"?>',
                 '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
        for address, moment in self.pages:
            lines.append(
                f"<url><loc>{esc(self.absolute(address))}</loc>"
                f"<lastmod>{moment.date().isoformat()}</lastmod></url>"
            )
        lines.append("</urlset>")
        return "\n".join(lines) + "\n"


# --- значок -----------------------------------------------------------------


def icon_mark(motif: str, across: float, down: float) -> bool:
    """Точка значка в единичном квадрате относится к знаку, а не к фону."""
    distance = math.hypot(across - 0.5, down - 0.5)
    if motif == "disc":
        return distance < 0.3
    if motif == "ring":
        return 0.2 < distance < 0.36
    if motif == "split":
        return across + down > 1
    return (across < 0.5) != (down < 0.5)


def icon_svg(motif: str, ground: str, mark: str) -> str:
    shapes = {
        "disc": f'<circle cx="16" cy="16" r="9.6" fill="{mark}"/>',
        "ring": f'<circle cx="16" cy="16" r="9" fill="none" stroke="{mark}" stroke-width="5"/>',
        "split": f'<polygon points="32,0 32,32 0,32" fill="{mark}"/>',
        "quarters": f'<rect x="16" width="16" height="16" fill="{mark}"/>'
                    f'<rect y="16" width="16" height="16" fill="{mark}"/>',
    }
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
        f'<rect width="32" height="32" fill="{ground}"/>{shapes[motif]}</svg>\n'
    )


def icon_png(motif: str, ground: str, mark: str, size: int) -> bytes:
    """PNG RGBA без сторонних библиотек: значок рисуется по точкам."""
    colors = {False: bytes((*rgb(ground), 255)), True: bytes((*rgb(mark), 255))}
    rows = []
    for row in range(size):
        line = bytearray(b"\x00")
        for column in range(size):
            line += colors[icon_mark(motif, (column + 0.5) / size, (row + 0.5) / size)]
        rows.append(bytes(line))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    return b"".join((
        b"\x89PNG\r\n\x1a\n",
        chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)),
        chunk(b"IDAT", zlib.compress(b"".join(rows), 9)),
        chunk(b"IEND", b""),
    ))


def icon_ico(motif: str, ground: str, mark: str) -> bytes:
    image = icon_png(motif, ground, mark, 32)
    return struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", 32, 32, 0, 0, 1, 32, len(image), 22) + image


# --- сборка и проверка ------------------------------------------------------


def build_site(config: Config) -> dict[str, tuple[bytes, int]]:
    return Site(config).build()


def manifest_path(state: Path) -> Path:
    return state / "manifest.json"


def read_manifest(state: Path) -> dict | None:
    try:
        document = json.loads(manifest_path(state).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(document, dict) or not isinstance(document.get("files"), dict):
        return None
    return document


def tree_problems(root: Path, manifest: dict) -> list[str]:
    """Расхождения каталога сайта с тем, что было собрано."""
    problems = []
    expected = manifest["files"]
    for name, digest in sorted(expected.items()):
        path = root / name
        try:
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            problems.append(f"нет файла {name}")
            continue
        if actual != digest:
            problems.append(f"изменён файл {name}")
    if root.is_dir():
        for path in sorted(root.rglob("*")):
            if path.is_symlink() or path.is_file():
                name = path.relative_to(root).as_posix()
                if name not in expected:
                    problems.append(f"лишний файл {name}")
    return problems


def remove_tree(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)


def write_tree(root: Path, files: dict[str, tuple[bytes, int]]) -> None:
    root.mkdir(parents=True, mode=0o755)
    os.chmod(root, 0o755)
    for name, (data, moment) in sorted(files.items()):
        path = root / name
        if not path.parent.is_dir():
            path.parent.mkdir(parents=True, mode=0o755)
            folder = path.parent
            while folder != root:
                os.chmod(folder, 0o755)
                folder = folder.parent
        path.write_bytes(data)
        os.chmod(path, 0o644)
        os.utime(path, (moment, moment))


def build(config: Config, root: Path, state: Path) -> bool:
    """Собрать сайт, если его нет или он не соответствует настройкам."""
    digest = config_digest(config)
    manifest = read_manifest(state)
    if manifest and manifest.get("config") == digest and not tree_problems(root, manifest):
        return False
    files = build_site(config)
    staging = root.with_name(root.name + ".new")
    retired = root.with_name(root.name + ".old")
    remove_tree(staging)
    remove_tree(retired)
    write_tree(staging, files)
    if root.exists():
        os.replace(root, retired)
    os.replace(staging, root)
    remove_tree(retired)
    state.mkdir(parents=True, exist_ok=True)
    document = {
        "config": digest,
        "files": {name: hashlib.sha256(data).hexdigest() for name, (data, _) in sorted(files.items())},
    }
    temporary = manifest_path(state).with_suffix(".tmp")
    temporary.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, manifest_path(state))
    return True


def command_build(arguments: argparse.Namespace) -> int:
    changed = build(load_config(arguments.config), arguments.root, arguments.state)
    print("changed" if changed else "unchanged")
    return 0


def command_verify(arguments: argparse.Namespace) -> int:
    manifest = read_manifest(arguments.state)
    if manifest is None:
        print("Сайт FRONT не собран: нет описи файлов.", file=sys.stderr)
        return 1
    if arguments.config is not None and manifest.get("config") != config_digest(load_config(arguments.config)):
        print("Сайт FRONT собран с другими настройками.", file=sys.stderr)
        return 1
    problems = tree_problems(arguments.root, manifest)
    for problem in problems[:20]:
        print(f"Сайт FRONT: {problem}", file=sys.stderr)
    return 1 if problems else 0


def command_describe(arguments: argparse.Namespace) -> int:
    site = Site(load_config(arguments.config))
    files = site.build()
    pages = sum(1 for name in files if name.endswith(".html") and name != "404.html")
    size = sum(len(data) for data, _ in files.values())
    print(f"Название: {site.title}")
    print(f"Направлений: {len(site.destinations)}, туров: {len(site.tours)}, "
          f"страниц: {pages}, файлов: {len(files)}, объём: {size // 1024} КБ")
    print(f"Адрес: {site.absolute('/')}")
    return 0


def command_remove(arguments: argparse.Namespace) -> int:
    for path in (arguments.root, arguments.root.with_name(arguments.root.name + ".new"),
                 arguments.root.with_name(arguments.root.name + ".old"), arguments.state):
        remove_tree(path)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Сайт в корне FRONT")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, handler, needs in (
        ("build", command_build, ("config", "root", "state")),
        ("verify", command_verify, ("root", "state")),
        ("describe", command_describe, ("config",)),
        ("remove", command_remove, ("root", "state")),
    ):
        sub = commands.add_parser(name)
        sub.set_defaults(handler=handler)
        for option in needs:
            sub.add_argument(f"--{option}", type=Path, required=True)
        if name == "verify":
            sub.add_argument("--config", type=Path, default=None)
    arguments = parser.parse_args(argv)
    try:
        return arguments.handler(arguments)
    except SiteError as error:
        print(f"Сайт FRONT: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
