#!/usr/bin/env python3
"""Сайт в корне FRONT: сайт туристического агентства.

Nginx на FRONT отвечает не только на путь XHTTP: всё остальное получает этот
сайт. Без него домен с настоящим сертификатом на любой запрос отдавал 404 и
выглядел заглушкой. Сборщик собирает сайт вымышленного туристического агентства
уровня коммерческого сайта: высокий первый экран с иллюстрацией и карточкой
поиска тура, каталог направлений, витрина туров с поиском и фильтром, страницы
туров с программой, услуги, «о компании», контакты, вопросы и ответы, вход,
регистрация, восстановление пароля, личный кабинет, политика конфиденциальности,
условия использования, своя страница 404, лента, карта сайта и значок.

Фотографий нет: всю графику рисует сам сборщик - плоские слоистые пейзажи в SVG
(море, горы, город, пустыня, север, озёра и другие сюжеты), эмблему и значки.
Оформление не случайное: палитра выбирается из подобранного набора, шрифты - из
подобранных пар, отступы кратны 8.

Агентство ВЫМЫШЛЕННОЕ. Название, палитра, сюжеты, набор направлений и туров,
адреса страниц и контакты выводятся из случайного зерна установки (название можно
задать явно), поэтому у каждой установки сайт свой, а после замены FRONT остаётся
прежним. Формы НИЧЕГО не передают и не сохраняют: у полей нет атрибута name, у
форм нет action и метода POST, сценарий лишь показывает обычное сообщение и не
делает сетевых запросов. Используется только стандартная библиотека Python.
"""

from __future__ import annotations

import argparse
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
GENERATOR_REVISION = 3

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


def op(value: float) -> str:
    """Непрозрачность: два знака после запятой без лишних нулей."""
    text = f"{max(0.0, min(1.0, value)):.2f}".rstrip("0").rstrip(".")
    return text or "0"


# --- цвет -------------------------------------------------------------------


def rgb(color: str) -> tuple[int, int, int]:
    return int(color[1:3], 16), int(color[3:5], 16), int(color[5:7], 16)


def to_hex(red: float, green: float, blue: float) -> str:
    parts = (max(0, min(255, round(part))) for part in (red, green, blue))
    return "#%02x%02x%02x" % tuple(parts)


def mix(first: str, second: str, share: float) -> str:
    one, two = rgb(first), rgb(second)
    return to_hex(*(a + (b - a) * share for a, b in zip(one, two)))


def luminance(color: str) -> float:
    red, green, blue = rgb(color)
    return (0.2126 * red + 0.7152 * green + 0.0722 * blue) / 255


def relative_luminance(color: str) -> float:
    """Относительная яркость по WCAG 2."""
    def channel(value: int) -> float:
        share = value / 255
        return share / 12.92 if share <= 0.03928 else ((share + 0.055) / 1.055) ** 2.4

    red, green, blue = rgb(color)
    return 0.2126 * channel(red) + 0.7152 * channel(green) + 0.0722 * channel(blue)


def contrast(first: str, second: str) -> float:
    """Контраст двух цветов по WCAG 2 (от 1 до 21)."""
    one, two = relative_luminance(first), relative_luminance(second)
    high, low = max(one, two), min(one, two)
    return (high + 0.05) / (low + 0.05)


def ink_on(background: str, dark: str = "#101828") -> str:
    """Цвет текста на фоне background: тот из двух, что контрастнее."""
    return "#ffffff" if contrast("#ffffff", background) >= contrast(dark, background) else dark


def rgba(color: str, alpha: float) -> str:
    red, green, blue = rgb(color)
    return f"rgba({red}, {green}, {blue}, {op(alpha)})"


# --- иллюстрации ------------------------------------------------------------
#
# Плоские слоистые пейзажи в духе туристических плакатов. У каждого сюжета небо с
# градиентом, солнце или луна, три-пять планов с воздушной перспективой (дальние
# планы светлее и ближе к цвету неба) и узнаваемые силуэты. Цвета берутся из
# подобранных «настроений» (время суток), а не выводятся случайно. Только
# обычные фигуры SVG с атрибутами представления: строгий CSP им не мешает.

MOODS = {
    "day": {
        "sky": ("#2f7fc4", "#79bde6", "#d9eff8"), "sun": "#fff5cf", "far": "#a4c3d8",
        "near": "#1c4a5c", "sea": ("#4ea8d6", "#1a5f8c"), "cloud": "#ffffff",
        "accent": "#f2604c", "sand": "#f1dcae",
    },
    "golden": {
        "sky": ("#46376f", "#dc6a78", "#fbb768"), "sun": "#ffe9a6", "far": "#b46c8c",
        "near": "#2b1b3f", "sea": ("#e98d6e", "#4b2f60"), "cloud": "#ffd8b5",
        "accent": "#ffd166", "sand": "#e9b98a",
    },
    "dawn": {
        "sky": ("#8db7de", "#f1cdc6", "#fdebcd"), "sun": "#fff7df", "far": "#b7abc9",
        "near": "#3c4868", "sea": ("#c5d6e8", "#6d8db4"), "cloud": "#ffffff",
        "accent": "#e76f51", "sand": "#f3e2c0",
    },
    "dusk": {
        "sky": ("#131c3b", "#3d3f7c", "#e38e6e"), "sun": "#fdf2d2", "far": "#4b4f88",
        "near": "#0d132e", "sea": ("#57528c", "#131939"), "cloud": "#7a79b3",
        "accent": "#ffcf6e", "sand": "#8b6f8f",
    },
    "tropic": {
        "sky": ("#1b9db5", "#82d4d1", "#eaf8e8"), "sun": "#fffbe1", "far": "#7cbcab",
        "near": "#0e5055", "sea": ("#3bc8c8", "#0d7a85"), "cloud": "#ffffff",
        "accent": "#ff7b54", "sand": "#f6e3b4",
    },
    "desert": {
        "sky": ("#e4744c", "#f5b06a", "#fde4b3"), "sun": "#fff2c4", "far": "#dc9164",
        "near": "#7b3b2d", "sea": ("#e3a070", "#9a5a3f"), "cloud": "#ffe3c4",
        "accent": "#2f4858", "sand": "#eab676",
    },
    "night": {
        "sky": ("#0a0f25", "#122848", "#1e5868"), "sun": "#f5f2df", "far": "#2c4c6e",
        "near": "#070e1e", "sea": ("#1b485a", "#0a1a2e"), "cloud": "#33507a",
        "accent": "#ffd27a", "sand": "#22384f",
    },
    "mist": {
        "sky": ("#9cc3bf", "#cfe3d7", "#f4f2e1"), "sun": "#fffdf1", "far": "#a3bcaa",
        "near": "#1e3c2f", "sea": ("#accfc9", "#4e897f"), "cloud": "#ffffff",
        "accent": "#e9c46a", "sand": "#e6dcc0",
    },
}

# Сюжет -> настроения, в которых он хорошо выглядит.
MOTIF_MOODS = {
    "coast": ("golden", "day", "dawn", "dusk"),
    "islands": ("tropic", "day", "golden"),
    "karst": ("dawn", "mist", "golden", "tropic"),
    "mountains": ("day", "dawn", "golden", "mist"),
    "volcano": ("dawn", "golden", "dusk"),
    "city": ("dusk", "golden", "dawn"),
    "desert": ("desert", "golden", "dusk"),
    "pyramids": ("desert", "golden"),
    "savanna": ("golden", "desert", "dusk"),
    "north": ("night",),
    "forest": ("dawn", "mist", "day"),
    "balloons": ("dawn", "golden", "day"),
}

AURORA_COLORS = ("#4ade80", "#2dd4bf", "#a78bfa", "#86efac", "#67e8f9")


def smooth(points: list[tuple[float, float]], start: str = "M") -> str:
    """Плавная линия через точки: квадратичные кривые через середины отрезков."""
    first = points[0]
    parts = [f"{start}{num(first[0])},{num(first[1])}"]
    for index in range(1, len(points) - 1):
        cx, cy = points[index]
        nx, ny = points[index + 1]
        parts.append(f"Q{num(cx)},{num(cy)} {num((cx + nx) / 2)},{num((cy + ny) / 2)}")
    last = points[-1]
    parts.append(f"L{num(last[0])},{num(last[1])}")
    return "".join(parts)


def lerp(first: tuple[float, float], second: tuple[float, float], share: float) -> tuple[float, float]:
    return first[0] + (second[0] - first[0]) * share, first[1] + (second[1] - first[1]) * share


def pt(point: tuple[float, float]) -> str:
    return f"{num(point[0])},{num(point[1])}"


class Art:
    """Холст одной иллюстрации: слои добавляются от дальнего плана к ближнему."""

    def __init__(self, rng: Rng, mood: str, width: int, height: int) -> None:
        self.rng = rng
        self.m = MOODS[mood]
        self.mood = mood
        self.w = width
        self.h = height
        self.k = width / 1600
        self.defs: list[str] = []
        self.out: list[str] = []

    def add(self, element: str) -> None:
        self.out.append(element)

    def render(self) -> list[str]:
        return ["<defs>" + "".join(self.defs) + "</defs>", *self.out]

    def ramp(self, depth: float) -> str:
        """Цвет плана: 0 - самый дальний (в дымке), 1 - самый ближний."""
        return mix(self.m["far"], self.m["near"], max(0.0, min(1.0, depth)))

    # -- небо и свет ---------------------------------------------------------

    def sky(self, horizon: float) -> None:
        top, middle, low = self.m["sky"]
        self.defs.append(
            '<linearGradient id="sky" x1="0" y1="0" x2="0" y2="1">'
            f'<stop offset="0" stop-color="{top}"/><stop offset="0.6" stop-color="{middle}"/>'
            f'<stop offset="1" stop-color="{low}"/></linearGradient>'
        )
        self.add(f'<rect width="{self.w}" height="{self.h}" fill="{low}"/>')
        self.add(f'<rect width="{self.w}" height="{num(horizon)}" fill="url(#sky)"/>')

    def sun_x(self, hero: bool) -> float:
        low, high = (0.6, 0.8) if hero else (0.22, 0.78)
        return self.w * self.rng.uniform(low, high)

    def sun(self, x: float, y: float, radius: float, halo: bool = True, color: str = "") -> None:
        tone = color or self.m["sun"]
        if halo:
            self.add(f'<circle cx="{num(x)}" cy="{num(y)}" r="{num(radius * 2.7)}" fill="{tone}" opacity="0.1"/>')
            self.add(f'<circle cx="{num(x)}" cy="{num(y)}" r="{num(radius * 1.75)}" fill="{tone}" opacity="0.16"/>')
        self.add(f'<circle cx="{num(x)}" cy="{num(y)}" r="{num(radius)}" fill="{tone}"/>')

    @staticmethod
    def pill(x: float, y: float, length: float, thick: float) -> str:
        return (
            f'<rect x="{num(x)}" y="{num(y)}" width="{num(length)}" height="{num(thick)}" '
            f'rx="{num(thick / 2)}"/>'
        )

    def clouds(self, top: float, bottom: float, count: int, low: float = 0.5, high: float = 0.85) -> None:
        rng = self.rng
        for _ in range(count):
            length = self.w * rng.uniform(0.09, 0.2)
            thick = length * rng.uniform(0.075, 0.11)
            x = rng.uniform(-0.05, 0.95) * self.w
            y = rng.uniform(top, bottom)
            parts = [
                self.pill(x, y, length, thick),
                self.pill(x + length * rng.uniform(0.12, 0.3), y - thick * 0.8,
                          length * rng.uniform(0.4, 0.6), thick),
            ]
            if rng.chance(0.6):
                parts.append(self.pill(x - length * rng.uniform(0.05, 0.2), y + thick * 0.8,
                                       length * rng.uniform(0.5, 0.8), thick))
            self.add(f'<g fill="{self.m["cloud"]}" opacity="{op(rng.uniform(low, high))}">{"".join(parts)}</g>')

    def birds(self, x: float, y: float, count: int, color: str = "") -> None:
        rng, k = self.rng, self.k
        strokes = []
        for _ in range(count):
            bx = x + rng.uniform(-110, 110) * k
            by = y + rng.uniform(-50, 50) * k
            size = rng.uniform(9, 16) * k
            strokes.append(
                f"M{num(bx - size)},{num(by)}Q{num(bx - size / 2)},{num(by - size * 0.75)} {num(bx)},{num(by)}"
                f"Q{num(bx + size / 2)},{num(by - size * 0.75)} {num(bx + size)},{num(by)}"
            )
        self.add(
            f'<path d="{"".join(strokes)}" fill="none" stroke="{color or self.m["near"]}" '
            f'stroke-width="{num(2.6 * k)}" stroke-linecap="round" opacity="0.7"/>'
        )

    def stars(self, bottom: float, count: int) -> None:
        rng, k = self.rng, self.k
        dots = "".join(
            f'<circle cx="{num(rng.uniform(0, self.w))}" cy="{num(rng.uniform(0, bottom))}" '
            f'r="{num(rng.uniform(0.9, 2.4) * k)}"/>'
            for _ in range(count)
        )
        self.add(f'<g fill="#ffffff" opacity="0.85">{dots}</g>')

    def aurora(self, base: float, thick: float, color: str, index: int) -> None:
        rng = self.rng
        self.defs.append(
            f'<linearGradient id="au{index}" x1="0" y1="0" x2="0" y2="1">'
            f'<stop offset="0" stop-color="{color}" stop-opacity="0"/>'
            f'<stop offset="0.65" stop-color="{color}" stop-opacity="0.22"/>'
            f'<stop offset="1" stop-color="{color}" stop-opacity="0.7"/></linearGradient>'
        )
        steps = 9
        phase = rng.uniform(0, math.tau)
        waves = rng.uniform(0.8, 1.6)
        lower, upper = [], []
        for step in range(steps + 1):
            share = step / steps
            x = self.w * (share * 1.1 - 0.05)
            swing = math.sin(share * math.tau * waves + phase)
            y = base + thick * 0.35 * swing
            lower.append((x, y))
            upper.append((x, y - thick * (0.75 + 0.35 * math.sin(share * 9 + phase * 2))))
        upper.reverse()
        self.add(
            f'<path d="{smooth(lower)}{smooth(upper, start="L")}Z" fill="url(#au{index})"/>'
        )

    # -- земля ---------------------------------------------------------------

    def terrain(self, base: float, amp: float, detail: int = 3, low: float = 0.6, high: float = 2.2):
        """Функция высоты холмистой линии: сумма нескольких синусоид."""
        rng = self.rng
        waves = [
            (rng.uniform(low, high) * (index + 1), rng.uniform(0, math.tau), 1.0 / (index + 1))
            for index in range(detail)
        ]
        norm = sum(wave[2] for wave in waves)
        width = self.w

        def height(x: float) -> float:
            share = x / width
            value = sum(size * math.sin(freq * share * math.tau + phase) for freq, phase, size in waves) / norm
            return base - amp * (0.5 + 0.5 * value)

        return height

    def land(self, height, color: str, steps: int = 16, opacity: float | None = None,
             bottom: float | None = None) -> list[tuple[float, float]]:
        points = [(self.w * index / steps, height(self.w * index / steps)) for index in range(-1, steps + 2)]
        floor = self.h if bottom is None else bottom
        extra = f' opacity="{op(opacity)}"' if opacity is not None else ""
        self.add(
            f'<path d="{smooth(points)}L{num(points[-1][0])},{num(floor)}'
            f'L{num(points[0][0])},{num(floor)}Z" fill="{color}"{extra}/>'
        )
        return points

    def dune_shadow(self, points: list[tuple[float, float]], strength: float) -> None:
        """Тень подветренного склона: полоса под гребнем там, где он спускается вправо."""
        lower = []
        for index, (x, y) in enumerate(points):
            before = points[max(0, index - 1)]
            after = points[min(len(points) - 1, index + 1)]
            slope = (after[1] - before[1]) / max(1.0, after[0] - before[0])
            lower.append((x, y + max(0.0, slope) * strength + 2 * self.k))
        lower.reverse()
        self.add(f'<path d="{smooth(points)}{smooth(lower, start="L")}Z" fill="#000000" opacity="0.13"/>')

    def ridge(self, base: float, height: float, peaks: int, color: str, snow: str = "",
              facets: bool = True, bottom: float | None = None) -> None:
        """Горная гряда: ломаный силуэт, тени склонов и снежные шапки."""
        rng, width = self.rng, self.w
        step = width / peaks
        x = -step * rng.uniform(0.2, 0.6)
        points = [(x - 10, base)]
        tops = []
        while x < width + step * 0.5:
            valley = base - height * rng.uniform(0.02, 0.22)
            peak_x = x + step * rng.uniform(0.38, 0.62)
            peak_y = base - height * rng.uniform(0.55, 1.0)
            points.append((x, valley))
            if rng.chance(0.55):
                share = rng.uniform(0.4, 0.65)
                points.append((x + (peak_x - x) * share,
                               valley + (peak_y - valley) * share * rng.uniform(0.75, 1.15)))
            tops.append(len(points))
            points.append((peak_x, peak_y))
            x += step
            if rng.chance(0.55):
                share = rng.uniform(0.35, 0.6)
                foot = base - height * 0.12
                points.append((peak_x + (x - peak_x) * share,
                               peak_y + (foot - peak_y) * share * rng.uniform(0.8, 1.2)))
        points.append((x, base - height * rng.uniform(0.02, 0.2)))
        points.append((x + 10, base))
        floor = self.h if bottom is None else bottom
        outline = "L".join(pt(point) for point in points)
        self.add(
            f'<path d="M{outline}L{num(points[-1][0])},{num(floor)}L{num(points[0][0])},{num(floor)}Z" '
            f'fill="{color}"/>'
        )
        shades, caps = [], []
        for index in tops:
            peak = points[index]
            left, right = points[index - 1], points[index + 1]
            if facets:
                foot = (peak[0] + (right[0] - peak[0]) * 0.3, base)
                shades.append(f"M{pt(peak)}L{pt(right)}L{pt(foot)}Z")
            if snow and peak[1] < base - height * 0.62:
                share = rng.uniform(0.22, 0.36)
                a, b = lerp(peak, left, share), lerp(peak, right, share)
                drop = height * 0.05
                zig = [lerp(b, a, 0.25), lerp(b, a, 0.5), lerp(b, a, 0.75)]
                zig = [(zig[0][0], zig[0][1] + drop), (zig[1][0], zig[1][1] - drop * 0.5),
                       (zig[2][0], zig[2][1] + drop)]
                caps.append(f"M{pt(a)}L{pt(peak)}L{pt(b)}" + "".join(f"L{pt(point)}" for point in zig) + "Z")
        if shades:
            self.add(f'<path d="{"".join(shades)}" fill="#000000" opacity="0.12"/>')
        if caps:
            self.add(f'<path d="{"".join(caps)}" fill="{snow}" opacity="0.95"/>')

    def headland(self, left: bool, span: float, height: float, horizon: float, color: str):
        """Мыс: высокий у края листа и спускающийся к воде. Возвращает функцию высоты."""
        phase = self.rng.uniform(0, math.tau)
        width = self.w

        def top(x: float) -> float:
            share = (x if left else width - x) / (span * width)
            if share >= 1:
                return horizon
            share = max(0.0, share)
            return horizon - height * (1 - share) ** 1.5 * (1 + 0.14 * math.sin(share * 9 + phase))

        steps = 10
        points = []
        for step in range(steps + 1):
            x = span * width * step / steps
            x = x if left else width - x
            points.append((x, top(x) if step < steps else horizon))
        edge = -10 if left else width + 10
        points.insert(0, (edge, points[0][1]))
        self.add(f'<path d="M{num(edge)},{num(horizon)}{smooth(points, start="L")}Z" fill="{color}"/>')
        return top

    def mesa(self, x: float, base: float, width: float, height: float, color: str) -> None:
        shape = [
            (x - width, base), (x - width * 0.8, base - height * 0.55), (x - width * 0.62, base - height * 0.6),
            (x - width * 0.55, base - height), (x + width * 0.5, base - height),
            (x + width * 0.6, base - height * 0.5), (x + width * 0.85, base - height * 0.45), (x + width, base),
        ]
        self.add(f'<path d="M{"L".join(pt(point) for point in shape)}Z" fill="{color}"/>')

    # -- вода ----------------------------------------------------------------

    def sea(self, top: float, bottom: float | None = None) -> None:
        first, second = self.m["sea"]
        if not any('id="sea"' in item for item in self.defs):
            self.defs.append(
                '<linearGradient id="sea" x1="0" y1="0" x2="0" y2="1">'
                f'<stop offset="0" stop-color="{first}"/><stop offset="1" stop-color="{second}"/>'
                "</linearGradient>"
            )
        floor = self.h if bottom is None else bottom
        self.add(f'<rect x="0" y="{num(top)}" width="{self.w}" height="{num(floor - top)}" fill="url(#sea)"/>')

    def streaks(self, top: float, bottom: float, count: int, color: str = "#ffffff",
                opacity: float = 0.16) -> None:
        rng, k = self.rng, self.k
        rows = []
        for _ in range(count):
            share = rng.random()
            length = self.w * rng.uniform(0.04, 0.16) * (0.5 + share)
            rows.append(self.pill(rng.uniform(0, 1) * self.w - length / 2, top + (bottom - top) * share,
                                  length, (2 + 3 * share) * k))
        self.add(f'<g fill="{color}" opacity="{op(opacity)}">{"".join(rows)}</g>')

    def reflection(self, x: float, top: float, bottom: float, radius: float, color: str = "") -> None:
        rng, k = self.rng, self.k
        rows = []
        y = top + 6 * k
        index = 0
        while y < bottom and index < 14:
            width = radius * rng.uniform(0.7, 2.4) * (1 + index * 0.1)
            tall = (4 + index * 0.6) * k
            rows.append(
                f'<rect x="{num(x - width / 2 + rng.uniform(-0.15, 0.15) * radius)}" y="{num(y)}" '
                f'width="{num(width)}" height="{num(tall)}" rx="{num(tall / 2)}" '
                f'opacity="{op(max(0.15, 0.85 - index * 0.06))}"/>'
            )
            y += tall + (5 + index * 2.2) * k
            index += 1
        self.add(f'<g fill="{color or self.m["sun"]}">{"".join(rows)}</g>')

    # -- силуэты -------------------------------------------------------------

    def sailboat(self, x: float, y: float, size: float, sail: str, hull: str) -> None:
        self.add(
            f'<path d="M{num(x)},{num(y - size * 1.9)}L{num(x + size * 0.95)},{num(y - size * 0.25)}'
            f'L{num(x)},{num(y - size * 0.25)}Z" fill="{sail}"/>'
            f'<path d="M{num(x - size * 0.12)},{num(y - size * 1.5)}L{num(x - size * 0.12)},{num(y - size * 0.25)}'
            f'L{num(x - size * 0.8)},{num(y - size * 0.25)}Z" fill="{sail}" opacity="0.85"/>'
            f'<path d="M{num(x - size)},{num(y - size * 0.12)}L{num(x + size * 1.05)},{num(y - size * 0.12)}'
            f'L{num(x + size * 0.7)},{num(y + size * 0.22)}L{num(x - size * 0.7)},{num(y + size * 0.22)}Z" '
            f'fill="{hull}"/>'
        )

    def junk(self, x: float, y: float, size: float, hull: str, sail: str) -> None:
        parts = [
            f'<path d="M{num(x - size)},{num(y - size * 0.18)}L{num(x + size * 1.1)},{num(y - size * 0.32)}'
            f'L{num(x + size * 0.8)},{num(y + size * 0.12)}L{num(x - size * 0.75)},{num(y + size * 0.12)}Z" '
            f'fill="{hull}"/>'
        ]
        for mast, tall, wide in ((-0.45, 1.0, 0.3), (0.1, 1.45, 0.42), (0.68, 0.9, 0.26)):
            mx = x + size * mast
            parts.append(
                f'<path d="M{num(mx - size * wide)},{num(y - size * 0.36)}'
                f'L{num(mx - size * wide * 0.7)},{num(y - size * tall)}'
                f'L{num(mx + size * wide * 0.9)},{num(y - size * tall * 0.92)}'
                f'L{num(mx + size * wide)},{num(y - size * 0.42)}Z" fill="{sail}"/>'
            )
        self.add("".join(parts))

    def palm(self, x: float, base: float, height: float, lean: float, color: str) -> None:
        rng = self.rng
        top_x, top_y = x + lean * height, base - height
        self.add(
            f'<path d="M{num(x)},{num(base)}Q{num(x + lean * height * 0.15)},{num(base - height * 0.55)} '
            f'{num(top_x)},{num(top_y)}" fill="none" stroke="{color}" stroke-width="{num(height * 0.045)}" '
            'stroke-linecap="round"/>'
        )
        leaves = []
        for angle in (-172, -142, -112, -72, -40, -10):
            reach = height * rng.uniform(0.36, 0.48)
            dx = math.cos(math.radians(angle))
            dy = math.sin(math.radians(angle))
            end = (top_x + dx * reach, top_y + dy * reach * 0.55 + reach * 0.42)
            bend = (top_x + dx * reach * 0.55, top_y + dy * reach * 0.6 - reach * 0.2)
            under = (bend[0], bend[1] + reach * 0.24)
            leaves.append(f"M{num(top_x)},{num(top_y)}Q{pt(bend)} {pt(end)}Q{pt(under)} {num(top_x)},{num(top_y)}Z")
        self.add(f'<path d="{"".join(leaves)}" fill="{color}"/>')

    def cypress(self, x: float, base: float, height: float, color: str) -> None:
        wide = height * 0.13
        self.add(
            f'<path d="M{num(x)},{num(base)}Q{num(x - wide)},{num(base - height * 0.45)} {num(x)},{num(base - height)}'
            f'Q{num(x + wide)},{num(base - height * 0.45)} {num(x)},{num(base)}Z" fill="{color}"/>'
        )

    def pine(self, x: float, base: float, height: float, color: str) -> None:
        top = base - height
        wide = height * 0.42
        right, left = [], []
        tiers = 3
        for tier in range(tiers):
            y = top + height * 0.84 * (tier + 1) / tiers
            half = wide * 0.5 * (tier + 1.0) / tiers
            right += [(x + half, y), (x + half * 0.42, y)]
            left += [(x - half, y), (x - half * 0.42, y)]
        right.pop()
        left.pop()
        left.reverse()
        trunk = height * 0.035
        shape = [(x, top), *right, (x + trunk, top + height * 0.84), (x + trunk, base),
                 (x - trunk, base), (x - trunk, top + height * 0.84), *left]
        self.add(f'<path d="M{"L".join(pt(point) for point in shape)}Z" fill="{color}"/>')

    def treeline(self, height, color: str, tree: float, tall: float, opacity: float | None = None) -> None:
        """Зубчатая кромка хвойного леса вдоль линии height."""
        rng = self.rng
        start = x = -tree
        parts = [f"M{num(x)},{num(height(x) + tall)}"]
        while x < self.w + tree:
            wide = tree * rng.uniform(0.7, 1.15)
            parts.append(
                f"L{num(x)},{num(height(x))}L{num(x + wide / 2)},{num(height(x + wide / 2) - tall * rng.uniform(0.65, 1.2))}"
            )
            x += wide
        parts.append(f"L{num(x)},{num(height(x))}")
        # Нижняя кромка идёт назад по той же линии, опущенной на высоту дерева:
        # полоса перекрывает землю под собой, и между лесом и склоном нет щелей.
        steps = 14
        for index in range(steps, -1, -1):
            back = start + (x - start) * index / steps
            parts.append(f"L{num(back)},{num(height(back) + tall)}")
        parts.append("Z")
        extra = f' opacity="{op(opacity)}"' if opacity is not None else ""
        self.add(f'<path d="{"".join(parts)}" fill="{color}"{extra}/>')

    def skyline(self, base: float, low: float, high: float, unit: float, color: str,
                lights: str = "", floor: float | None = None) -> None:
        rng = self.rng
        x = -rng.uniform(0, unit)
        parts = [f"M{num(x)},{num(base)}"]
        windows = []
        while x < self.w + 10:
            wide = unit * rng.uniform(0.7, 1.8)
            tall = rng.uniform(low, high)
            if rng.chance(0.12):
                tall = high * rng.uniform(1.05, 1.35)
            top = base - tall
            kind = rng.below(10)
            parts.append(f"L{num(x)},{num(top)}")
            if kind < 5:
                parts.append(f"L{num(x + wide)},{num(top)}")
            elif kind < 7:
                inset, raised = wide * 0.22, top - tall * rng.uniform(0.12, 0.25)
                parts.append(
                    f"L{num(x + inset)},{num(top)}L{num(x + inset)},{num(raised)}"
                    f"L{num(x + wide - inset)},{num(raised)}L{num(x + wide - inset)},{num(top)}L{num(x + wide)},{num(top)}"
                )
            elif kind < 8:
                middle = x + wide / 2
                parts.append(
                    f"L{num(middle - wide * 0.08)},{num(top)}L{num(middle)},{num(top - tall * 0.35)}"
                    f"L{num(middle + wide * 0.08)},{num(top)}L{num(x + wide)},{num(top)}"
                )
            elif kind < 9:
                middle, radius = x + wide / 2, wide * 0.34
                parts.append(
                    f"L{num(middle - radius)},{num(top)}A{num(radius)},{num(radius)} 0 0 1 {num(middle + radius)},{num(top)}"
                    f"L{num(x + wide)},{num(top)}"
                )
            else:
                parts.append(f"L{num(x + wide)},{num(top - tall * 0.12)}")
            if lights and len(windows) < 90 and rng.chance(0.75):
                cell = unit * 0.16
                columns = max(1, int(wide / (cell * 2.2)))
                rows = max(1, int(tall / (cell * 2.8)))
                for row in range(min(rows, 9)):
                    for column in range(columns):
                        if rng.chance(0.36) and len(windows) < 90:
                            wx = x + cell * 0.9 + column * cell * 2.2
                            wy = top + cell * 1.2 + row * cell * 2.8
                            if wx + cell < x + wide - cell * 0.4:
                                windows.append(
                                    f"M{num(wx)},{num(wy)}h{num(cell)}v{num(cell * 1.4)}h{num(-cell)}z"
                                )
            x += wide
            if rng.chance(0.18):
                parts.append(f"L{num(x)},{num(base)}")
                x += unit * rng.uniform(0.15, 0.5)
                parts.append(f"L{num(x)},{num(base)}")
        bottom = self.h if floor is None else floor
        parts.append(f"L{num(x)},{num(bottom)}L{num(-unit)},{num(bottom)}Z")
        self.add(f'<path d="{"".join(parts)}" fill="{color}"/>')
        if windows:
            self.add(f'<path d="{"".join(windows)}" fill="{lights}" opacity="0.8"/>')

    def balloon(self, x: float, y: float, size: float, body: str, stripe: str, dark: str) -> None:
        self.add(
            f'<path d="M{num(x - size * 0.2)},{num(y + size * 1.42)}L{num(x - size * 0.14)},{num(y + size * 1.64)}'
            f'M{num(x + size * 0.2)},{num(y + size * 1.42)}L{num(x + size * 0.14)},{num(y + size * 1.64)}" '
            f'fill="none" stroke="{dark}" stroke-width="{num(max(1.0, size * 0.03))}"/>'
            f'<path d="M{num(x - size)},{num(y)}A{num(size)},{num(size)} 0 1 1 {num(x + size)},{num(y)}'
            f'Q{num(x + size * 0.72)},{num(y + size * 0.95)} {num(x + size * 0.2)},{num(y + size * 1.42)}'
            f'L{num(x - size * 0.2)},{num(y + size * 1.42)}'
            f'Q{num(x - size * 0.72)},{num(y + size * 0.95)} {num(x - size)},{num(y)}Z" fill="{body}"/>'
            f'<path d="M{num(x)},{num(y - size)}C{num(x + size * 0.42)},{num(y - size * 0.6)} '
            f'{num(x + size * 0.42)},{num(y + size * 0.7)} {num(x + size * 0.1)},{num(y + size * 1.42)}'
            f'L{num(x - size * 0.1)},{num(y + size * 1.42)}C{num(x - size * 0.42)},{num(y + size * 0.7)} '
            f'{num(x - size * 0.42)},{num(y - size * 0.6)} {num(x)},{num(y - size)}Z" fill="{stripe}"/>'
            f'<path d="M{num(x + size * 0.55)},{num(y - size * 0.83)}A{num(size)},{num(size)} 0 0 1 {num(x + size)},{num(y)}'
            f'Q{num(x + size * 0.72)},{num(y + size * 0.95)} {num(x + size * 0.2)},{num(y + size * 1.42)}'
            f'L{num(x + size * 0.1)},{num(y + size * 1.42)}C{num(x + size * 0.6)},{num(y + size * 0.6)} '
            f'{num(x + size * 0.78)},{num(y - size * 0.3)} {num(x + size * 0.55)},{num(y - size * 0.83)}Z" '
            'fill="#000000" opacity="0.14"/>'
            f'<rect x="{num(x - size * 0.16)}" y="{num(y + size * 1.62)}" width="{num(size * 0.32)}" '
            f'height="{num(size * 0.24)}" rx="{num(size * 0.04)}" fill="{dark}"/>'
        )

    def pyramid(self, x: float, base: float, half: float, height: float, lit: str, shade: str) -> None:
        apex = (x, base - height)
        corner = (x + half * 0.35, base)
        self.add(
            f'<path d="M{pt(apex)}L{num(x - half)},{num(base)}L{pt(corner)}Z" fill="{lit}"/>'
            f'<path d="M{pt(apex)}L{pt(corner)}L{num(x + half)},{num(base)}Z" fill="{shade}"/>'
        )

    def acacia(self, x: float, base: float, size: float, color: str) -> None:
        self.add(
            f'<path d="M{num(x)},{num(base)}C{num(x - size * 0.05)},{num(base - size * 0.5)} '
            f'{num(x + size * 0.1)},{num(base - size * 0.7)} {num(x - size * 0.25)},{num(base - size)}'
            f'M{num(x + size * 0.02)},{num(base - size * 0.55)}Q{num(x + size * 0.2)},{num(base - size * 0.8)} '
            f'{num(x + size * 0.5)},{num(base - size * 1.02)}" fill="none" stroke="{color}" '
            f'stroke-width="{num(size * 0.07)}" stroke-linecap="round"/>'
            f'<g fill="{color}">'
            f'<ellipse cx="{num(x - size * 0.35)}" cy="{num(base - size * 1.08)}" rx="{num(size * 0.75)}" ry="{num(size * 0.16)}"/>'
            f'<ellipse cx="{num(x + size * 0.45)}" cy="{num(base - size * 1.1)}" rx="{num(size * 0.7)}" ry="{num(size * 0.15)}"/>'
            f'<ellipse cx="{num(x + size * 0.05)}" cy="{num(base - size * 1.22)}" rx="{num(size * 0.6)}" ry="{num(size * 0.14)}"/>'
            "</g>"
        )

    def karst(self, x: float, base: float, wide: float, height: float, color: str, mirror: bool = True) -> None:
        lean = self.rng.uniform(-0.15, 0.15) * wide

        def shape(direction: float, scale: float) -> str:
            def y(share: float) -> str:
                return num(base - direction * height * share * scale)

            return (
                f"M{num(x - wide)},{num(base)}C{num(x - wide * 0.95)},{y(0.7)} "
                f"{num(x - wide * 0.55 + lean)},{y(1)} {num(x + lean)},{y(1)}"
                f"C{num(x + wide * 0.5 + lean)},{y(1)} {num(x + wide * 0.9)},{y(0.62)} {num(x + wide)},{num(base)}Z"
            )

        if mirror:
            self.add(f'<path d="{shape(-1, 0.55)}" fill="{color}" opacity="0.28"/>')
        self.add(f'<path d="{shape(1, 1)}" fill="{color}"/>')

    def lighthouse(self, x: float, base: float, height: float, direction: int) -> None:
        wide_base, wide_top = height * 0.16, height * 0.1
        top = base - height
        sun = self.m["sun"]

        def half(share: float) -> float:
            return wide_base + (wide_top - wide_base) * share

        def level(share: float) -> float:
            return base - height * share

        lamp = (x, top - height * 0.1)
        far = x + direction * height * 3.4
        parts = [
            f'<path d="M{pt(lamp)}L{num(far)},{num(top - height * 0.62)}L{num(far)},{num(top + height * 0.22)}Z" '
            f'fill="{sun}" opacity="0.16"/>',
            f'<path d="M{num(x - wide_base)},{num(base)}L{num(x - wide_top)},{num(top)}L{num(x + wide_top)},{num(top)}'
            f'L{num(x + wide_base)},{num(base)}Z" fill="#f6f1e7"/>',
        ]
        for start, end in ((0.24, 0.42), (0.62, 0.8)):
            parts.append(
                f'<path d="M{num(x - half(start))},{num(level(start))}L{num(x - half(end))},{num(level(end))}'
                f'L{num(x + half(end))},{num(level(end))}L{num(x + half(start))},{num(level(start))}Z" '
                f'fill="{self.m["accent"]}"/>'
            )
        dark = self.m["near"]
        parts += [
            f'<rect x="{num(x - wide_top * 1.5)}" y="{num(top - height * 0.03)}" width="{num(wide_top * 3)}" '
            f'height="{num(height * 0.03)}" fill="{dark}"/>',
            f'<rect x="{num(x - wide_top * 0.75)}" y="{num(top - height * 0.16)}" width="{num(wide_top * 1.5)}" '
            f'height="{num(height * 0.13)}" fill="{sun}"/>',
            f'<path d="M{num(x - wide_top * 1.1)},{num(top - height * 0.16)}L{num(x)},{num(top - height * 0.27)}'
            f'L{num(x + wide_top * 1.1)},{num(top - height * 0.16)}Z" fill="{dark}"/>',
        ]
        self.add("".join(parts))

    def volcano(self, x: float, base: float, half: float, height: float, color: str, snow: str,
                cap: float = 0.36) -> None:
        top = base - height
        flat = half * 0.085
        l0, l1, l2 = (x - half, base), (x - half * 0.42, base - height * 0.28), (x - flat, top)
        r0, r1, r2 = (x + flat, top), (x + half * 0.42, base - height * 0.28), (x + half, base)
        self.add(f'<path d="M{pt(l0)}Q{pt(l1)} {pt(l2)}L{pt(r0)}Q{pt(r1)} {pt(r2)}Z" fill="{color}"/>')
        if not snow:
            return
        share = 1 - cap
        left_point = lerp(lerp(l0, l1, share), lerp(l1, l2, share), share)
        left_ctrl = lerp(l1, l2, share)
        right_ctrl = lerp(r0, r1, cap)
        right_point = lerp(right_ctrl, lerp(r1, r2, cap), cap)
        teeth = 6
        drop = height * 0.07
        zig = []
        for index in range(1, teeth):
            point = lerp(right_point, left_point, index / teeth)
            zig.append((point[0], point[1] + (drop if index % 2 else -drop * 0.4)))
        self.add(
            f'<path d="M{pt(left_point)}Q{pt(left_ctrl)} {pt(l2)}L{pt(r0)}Q{pt(right_ctrl)} {pt(right_point)}'
            + "".join(f"L{pt(point)}" for point in zig) + f'Z" fill="{snow}" opacity="0.96"/>'
        )

    def torii(self, x: float, base: float, size: float, color: str) -> None:
        post = size * 0.11
        self.add(
            f'<g fill="{color}">'
            f'<rect x="{num(x - size * 0.62 - post / 2)}" y="{num(base - size * 1.5)}" width="{num(post)}" height="{num(size * 1.5)}"/>'
            f'<rect x="{num(x + size * 0.62 - post / 2)}" y="{num(base - size * 1.5)}" width="{num(post)}" height="{num(size * 1.5)}"/>'
            f'<path d="M{num(x - size * 1.05)},{num(base - size * 1.62)}Q{num(x)},{num(base - size * 1.5)} '
            f'{num(x + size * 1.05)},{num(base - size * 1.62)}L{num(x + size * 0.98)},{num(base - size * 1.44)}'
            f'Q{num(x)},{num(base - size * 1.34)} {num(x - size * 0.98)},{num(base - size * 1.44)}Z"/>'
            f'<rect x="{num(x - size * 0.8)}" y="{num(base - size * 1.22)}" width="{num(size * 1.6)}" height="{num(size * 0.1)}"/>'
            "</g>"
        )

    def cabin(self, x: float, base: float, size: float, color: str, light: str) -> None:
        self.add(
            f'<path d="M{num(x - size)},{num(base)}L{num(x - size)},{num(base - size * 0.9)}'
            f'L{num(x - size * 1.2)},{num(base - size * 0.9)}L{num(x)},{num(base - size * 1.7)}'
            f'L{num(x + size * 1.2)},{num(base - size * 0.9)}L{num(x + size)},{num(base - size * 0.9)}'
            f'L{num(x + size)},{num(base)}Z" fill="{color}"/>'
            f'<rect x="{num(x - size * 0.3)}" y="{num(base - size * 0.68)}" width="{num(size * 0.6)}" '
            f'height="{num(size * 0.4)}" fill="{light}"/>'
        )

    # -- сюжеты --------------------------------------------------------------

    def scene_coast(self, hero: bool) -> None:
        rng, w, h, k, m = self.rng, self.w, self.h, self.k, self.m
        horizon = h * rng.uniform(0.56, 0.63)
        self.sky(horizon)
        sun_x = self.sun_x(hero)
        radius = rng.uniform(48, 72) * k
        self.sun(sun_x, horizon - rng.uniform(30, 150) * k, radius)
        self.clouds(h * 0.07, horizon * 0.6, rng.randint(3, 5))
        left = False if hero else sun_x > w * 0.5
        self.headland(left, rng.uniform(0.5, 0.62), h * rng.uniform(0.1, 0.16), horizon, self.ramp(0.22))
        near_top = self.headland(left, rng.uniform(0.3, 0.4), h * rng.uniform(0.17, 0.24), horizon, self.ramp(0.58))
        if rng.chance(0.65):
            tower_x = w * rng.uniform(0.1, 0.17)
            tower_x = tower_x if left else w - tower_x
            self.lighthouse(tower_x, near_top(tower_x) + 4 * k, h * rng.uniform(0.11, 0.15), 1 if left else -1)
        self.sea(horizon)
        self.reflection(sun_x, horizon, h * 0.96, radius)
        self.streaks(horizon + 20 * k, h, 9)
        for _ in range(rng.randint(1, 2)):
            self.sailboat(w * rng.uniform(0.3, 0.7), horizon + rng.uniform(40, 170) * k,
                          rng.uniform(22, 40) * k, "#fffaf0", m["near"])
        self.birds(w * rng.uniform(0.25, 0.75), horizon * rng.uniform(0.3, 0.55), rng.randint(3, 5))
        rise = h * rng.uniform(0.2, 0.28)
        corner_left = not left

        def slope(x: float) -> float:
            distance = (x if corner_left else w - x) / (w * 0.5)
            return h - rise * max(0.0, 1 - distance) ** 1.35

        dark = self.ramp(1.0)
        for _ in range(rng.randint(2, 4)):
            tree_x = w * rng.uniform(0.03, 0.2)
            tree_x = tree_x if corner_left else w - tree_x
            self.cypress(tree_x, slope(tree_x) + 6 * k, h * rng.uniform(0.16, 0.26), dark)
        self.land(slope, dark)

    def scene_islands(self, hero: bool) -> None:
        rng, w, h, k, m = self.rng, self.w, self.h, self.k, self.m
        horizon = h * rng.uniform(0.5, 0.58)
        self.sky(horizon)
        sun_x = self.sun_x(hero)
        radius = rng.uniform(44, 64) * k
        self.sun(sun_x, horizon - rng.uniform(120, 260) * k, radius)
        self.clouds(h * 0.06, horizon * 0.7, rng.randint(3, 5), 0.6, 0.95)
        for _ in range(rng.randint(2, 3)):
            cx = w * rng.uniform(0.15, 0.9)
            half = w * rng.uniform(0.07, 0.16)
            tall = h * rng.uniform(0.05, 0.1)
            tone = self.ramp(rng.uniform(0.18, 0.42))
            self.add(
                f'<path d="M{num(cx - half)},{num(horizon)}C{num(cx - half * 0.5)},{num(horizon - tall * 1.3)} '
                f'{num(cx + half * 0.35)},{num(horizon - tall * 1.3)} {num(cx + half)},{num(horizon)}Z" fill="{tone}"/>'
            )
        self.sea(horizon)
        self.reflection(sun_x, horizon, h * 0.8, radius, "#ffffff")
        self.streaks(horizon + 16 * k, h * 0.9, 10, opacity=0.22)
        self.sailboat(w * rng.uniform(0.35, 0.65), horizon + rng.uniform(50, 150) * k,
                      rng.uniform(22, 36) * k, "#ffffff", m["near"])
        self.birds(w * rng.uniform(0.3, 0.7), horizon * rng.uniform(0.35, 0.6), rng.randint(2, 4))
        left = True if hero else rng.chance(0.5)
        shore = h * rng.uniform(0.8, 0.86)

        def mirror(x: float) -> float:
            return x if left else w - x

        edge = (
            f"M{num(mirror(-10))},{num(shore)}C{num(mirror(w * 0.25))},{num(shore - 30 * k)} "
            f"{num(mirror(w * 0.45))},{num(shore + 70 * k)} {num(mirror(w * 0.72))},{num(h + 10)}"
        )
        self.add(f'<path d="{edge}L{num(mirror(-10))},{num(h + 10)}Z" fill="{m["sand"]}"/>')
        self.add(f'<path d="{edge}" fill="none" stroke="#ffffff" stroke-width="{num(7 * k)}" opacity="0.75"/>')
        dark = self.ramp(1.0)
        for index in range(rng.randint(1, 2)):
            palm_x = mirror(w * (0.08 + 0.1 * index + rng.uniform(0, 0.04)))
            self.palm(palm_x, shore + 40 * k, h * rng.uniform(0.42, 0.56) * (1 - 0.18 * index),
                      (0.22 if left else -0.22) * rng.uniform(0.7, 1.2), dark)

    def scene_karst(self, hero: bool) -> None:
        rng, w, h, k, m = self.rng, self.w, self.h, self.k, self.m
        horizon = h * rng.uniform(0.55, 0.62)
        self.sky(horizon)
        sun_x = self.sun_x(hero)
        radius = rng.uniform(50, 70) * k
        self.sun(sun_x, horizon - rng.uniform(90, 220) * k, radius)
        self.clouds(h * 0.08, horizon * 0.55, rng.randint(2, 3), 0.4, 0.7)
        self.sea(horizon)
        self.reflection(sun_x, horizon, h * 0.9, radius)
        count = rng.randint(6, 9)
        depths = sorted(rng.uniform(0, 1) for _ in range(count))
        for depth in depths:
            low, high = (0.42, 1.0) if hero and depth > 0.5 else (0.02, 0.98)
            self.karst(
                w * rng.uniform(low, high), horizon + depth * h * 0.13, w * (0.03 + 0.05 * depth),
                h * (0.1 + 0.26 * depth) * rng.uniform(0.7, 1.2), self.ramp(0.15 + 0.75 * depth),
            )
        self.streaks(horizon + 30 * k, h, 8, opacity=0.2)
        self.junk(w * rng.uniform(0.3, 0.6), horizon + h * rng.uniform(0.16, 0.24), rng.uniform(34, 52) * k,
                  m["near"], m["accent"])
        self.birds(w * rng.uniform(0.3, 0.7), horizon * rng.uniform(0.3, 0.5), rng.randint(3, 5))

    def scene_mountains(self, hero: bool) -> None:
        rng, w, h, k = self.rng, self.w, self.h, self.k
        horizon = h * rng.uniform(0.6, 0.67)
        self.sky(horizon)
        self.sun(self.sun_x(hero), h * rng.uniform(0.14, 0.3), rng.uniform(44, 66) * k)
        self.clouds(h * 0.06, h * 0.32, rng.randint(2, 4))
        layers = rng.randint(3, 4)
        snow = mix("#ffffff", self.m["sky"][2], 0.15)
        for index in range(layers):
            depth = index / (layers - 1)
            self.ridge(
                horizon + depth * h * 0.1, h * (0.36 - 0.11 * depth) * rng.uniform(0.85, 1.1),
                3 + index, self.ramp(0.12 + 0.58 * depth), snow if index < 2 else "",
            )
            if index == 0:
                self.clouds(horizon - h * 0.08, horizon - h * 0.01, 2, 0.3, 0.5)
        lake = rng.chance(0.55)
        if lake:
            shore = h * rng.uniform(0.8, 0.84)
            self.sea(shore)
            self.streaks(shore + 8 * k, h, 8, opacity=0.2)
        base = self.terrain(h * (0.97 if lake else 0.9), h * 0.09, low=0.5, high=1.6)
        dark = self.ramp(1.0)
        self.treeline(base, dark, 26 * k, 46 * k)
        for side in (0, 1):
            for _ in range(rng.randint(1, 3)):
                x = w * rng.uniform(0.02, 0.2)
                x = x if side == 0 else w - x
                self.pine(x, base(x) + 30 * k, h * rng.uniform(0.2, 0.36), dark)
        self.land(base, dark)

    def scene_volcano(self, hero: bool) -> None:
        rng, w, h, k, m = self.rng, self.w, self.h, self.k, self.m
        horizon = h * rng.uniform(0.62, 0.68)
        self.sky(horizon)
        centre = w * (rng.uniform(0.6, 0.72) if hero else rng.uniform(0.4, 0.6))
        radius = rng.uniform(80, 110) * k
        self.sun(centre + w * rng.choice((-0.2, 0.2, 0.24, -0.24)), horizon - h * rng.uniform(0.3, 0.42), radius)
        self.clouds(h * 0.06, h * 0.26, rng.randint(2, 3))
        self.land(self.terrain(horizon, h * 0.07, low=0.5, high=1.5), self.ramp(0.18))
        height = h * rng.uniform(0.42, 0.5)
        self.volcano(centre, horizon + h * 0.03, w * rng.uniform(0.3, 0.36), height, self.ramp(0.36),
                     mix("#ffffff", m["sky"][2], 0.1))
        for _ in range(rng.randint(3, 5)):
            length = w * rng.uniform(0.14, 0.3)
            self.add(
                f'<g fill="{m["cloud"]}" opacity="{op(rng.uniform(0.45, 0.7))}">'
                + self.pill(centre + w * rng.uniform(-0.34, 0.2), horizon - height * rng.uniform(0.02, 0.3),
                            length, length * 0.07)
                + "</g>"
            )
        middle = self.terrain(horizon + h * 0.08, h * 0.07, low=0.6, high=1.8)
        self.treeline(middle, self.ramp(0.62), 22 * k, 34 * k)
        self.land(middle, self.ramp(0.62))
        if rng.chance(0.6):
            shore = h * rng.uniform(0.84, 0.88)
            self.sea(shore)
            self.streaks(shore + 6 * k, h, 7, opacity=0.2)
        dark = self.ramp(1.0)
        left = True if hero else rng.chance(0.5)
        rise = h * rng.uniform(0.13, 0.18)

        def slope(x: float) -> float:
            distance = (x if left else w - x) / (w * 0.46)
            return h - rise * max(0.0, 1 - distance) ** 1.2

        gate_x = w * rng.uniform(0.1, 0.16)
        gate_x = gate_x if left else w - gate_x
        if rng.chance(0.6):
            self.torii(gate_x, slope(gate_x) + 10 * k, h * 0.085, mix(m["accent"], "#c0392b", 0.6))
        else:
            self.pine(gate_x, slope(gate_x) + 20 * k, h * 0.3, dark)
        self.land(slope, dark)

    def scene_city(self, hero: bool) -> None:
        rng, w, h, k, m = self.rng, self.w, self.h, self.k, self.m
        horizon = h * rng.uniform(0.66, 0.72)
        self.sky(horizon)
        sun_x = self.sun_x(hero)
        radius = rng.uniform(50, 80) * k
        self.sun(sun_x, horizon - rng.uniform(150, 330) * k, radius)
        self.clouds(h * 0.06, h * 0.34, rng.randint(2, 4))
        self.birds(w * rng.uniform(0.2, 0.8), h * rng.uniform(0.16, 0.3), rng.randint(3, 5), self.ramp(0.8))
        water = horizon + h * 0.05
        self.skyline(horizon, h * 0.07, h * 0.2, 44 * k, self.ramp(0.18), floor=water)
        self.skyline(horizon + h * 0.02, h * 0.1, h * 0.3, 62 * k, self.ramp(0.5), floor=water)
        self.skyline(water, h * 0.1, h * 0.36, 88 * k, self.ramp(0.9), lights=m["accent"], floor=water)
        self.sea(water)
        self.reflection(sun_x, water, h * 0.98, radius)
        self.streaks(water + 8 * k, h, 14, color=m["accent"], opacity=0.3)

    def scene_desert(self, hero: bool) -> None:
        rng, w, h, k = self.rng, self.w, self.h, self.k
        horizon = h * rng.uniform(0.6, 0.66)
        self.sky(horizon)
        radius = rng.uniform(84, 120) * k
        self.sun(self.sun_x(hero), horizon - rng.uniform(70, 220) * k, radius)
        if rng.chance(0.5):
            self.clouds(h * 0.08, h * 0.28, rng.randint(1, 2), 0.35, 0.6)
        for _ in range(rng.randint(1, 3)):
            self.mesa(w * rng.uniform(0.05, 0.95), horizon, w * rng.uniform(0.06, 0.12),
                      h * rng.uniform(0.05, 0.11), self.ramp(rng.uniform(0.1, 0.25)))
        layers = 4
        oasis = None
        for index in range(layers):
            depth = index / (layers - 1)
            line = self.terrain(horizon + h * (0.03 + 0.3 * depth ** 1.2), h * (0.07 + 0.07 * depth),
                                detail=2, low=0.5, high=1.4)
            if index == 2:
                oasis = line
                spot = w * (rng.uniform(0.1, 0.35) if hero else rng.uniform(0.15, 0.85))
                for offset in (-34, 0, 40):
                    self.palm(spot + offset * k, line(spot + offset * k) + 12 * k,
                              h * rng.uniform(0.1, 0.15), rng.uniform(-0.2, 0.2), self.ramp(0.95))
            points = self.land(line, self.ramp(0.1 + 0.82 * depth))
            self.dune_shadow(points, w * 0.2)
        if oasis is not None:
            self.birds(w * rng.uniform(0.3, 0.7), h * rng.uniform(0.2, 0.34), rng.randint(2, 4))

    def scene_pyramids(self, hero: bool) -> None:
        rng, w, h, k, m = self.rng, self.w, self.h, self.k, self.m
        horizon = h * rng.uniform(0.62, 0.66)
        self.sky(horizon)
        self.sun(self.sun_x(hero), horizon - rng.uniform(110, 260) * k, rng.uniform(70, 100) * k)
        if rng.chance(0.6):
            self.clouds(h * 0.08, h * 0.3, rng.randint(1, 2), 0.35, 0.6)
        self.land(self.terrain(horizon + h * 0.01, h * 0.035, detail=2, low=0.5, high=1.2), self.ramp(0.14))
        lit = mix(m["sand"], m["far"], 0.3)
        shade = mix(lit, m["near"], 0.42)
        start = w * (rng.uniform(0.42, 0.5) if hero else rng.uniform(0.2, 0.42))
        gap = w * rng.uniform(0.17, 0.21)
        for index, scale in sorted(enumerate((0.13, 0.3, 0.21)), key=lambda item: item[1]):
            self.pyramid(start + gap * index, horizon + h * (0.02 + scale * 0.1), h * scale * 1.05, h * scale, lit, shade)
        first = self.terrain(horizon + h * 0.12, h * 0.07, detail=2, low=0.5, high=1.3)
        points = self.land(first, self.ramp(0.52))
        self.dune_shadow(points, w * 0.2)
        second = self.terrain(horizon + h * 0.27, h * 0.1, detail=2, low=0.5, high=1.3)
        spot = w * (rng.uniform(0.08, 0.2) if hero else rng.choice((rng.uniform(0.06, 0.2), rng.uniform(0.8, 0.94))))
        for offset in (-40, 10, 52):
            self.palm(spot + offset * k, second(spot + offset * k) + 14 * k, h * rng.uniform(0.14, 0.2),
                      rng.uniform(-0.2, 0.2), self.ramp(1.0))
        points = self.land(second, self.ramp(0.9))
        self.dune_shadow(points, w * 0.22)
        self.birds(w * rng.uniform(0.25, 0.75), h * rng.uniform(0.18, 0.3), rng.randint(3, 5))

    def scene_savanna(self, hero: bool) -> None:
        rng, w, h, k, m = self.rng, self.w, self.h, self.k, self.m
        horizon = h * rng.uniform(0.62, 0.68)
        self.sky(horizon)
        radius = rng.uniform(110, 160) * k
        self.sun(self.sun_x(hero), horizon - radius * rng.uniform(0.3, 0.95), radius)
        self.clouds(h * 0.08, h * 0.3, rng.randint(1, 3), 0.35, 0.6)
        if rng.chance(0.6):
            self.volcano(w * rng.uniform(0.2, 0.8), horizon + h * 0.01, w * rng.uniform(0.22, 0.3),
                         h * rng.uniform(0.16, 0.22), self.ramp(0.12), mix("#ffffff", m["sky"][2], 0.3), 0.2)
        self.land(self.terrain(horizon + h * 0.01, h * 0.04, detail=2, low=0.5, high=1.3), self.ramp(0.28))
        plain = self.terrain(horizon + h * 0.06, h * 0.03, detail=2, low=0.4, high=1.0)
        middle = self.ramp(0.7)
        for _ in range(rng.randint(2, 3)):
            x = w * rng.uniform(0.2, 0.85)
            self.acacia(x, plain(x) + 6 * k, h * rng.uniform(0.09, 0.13), middle)
        self.land(plain, self.ramp(0.5))
        front = self.terrain(h * 0.93, h * 0.06, detail=2, low=0.4, high=1.1)
        dark = self.ramp(1.0)
        big = w * (rng.uniform(0.1, 0.24) if hero else rng.choice((rng.uniform(0.12, 0.28), rng.uniform(0.72, 0.88))))
        self.acacia(big, front(big) + 12 * k, h * rng.uniform(0.28, 0.36), dark)
        self.land(front, dark)
        self.birds(w * rng.uniform(0.3, 0.7), h * rng.uniform(0.16, 0.3), rng.randint(4, 6))

    def scene_north(self, hero: bool) -> None:
        rng, w, h, k, m = self.rng, self.w, self.h, self.k, self.m
        horizon = h * rng.uniform(0.6, 0.66)
        self.sky(horizon)
        self.stars(horizon * 0.9, rng.randint(60, 90))
        if rng.chance(0.45):
            self.sun(w * rng.uniform(0.12, 0.88), h * rng.uniform(0.1, 0.2), rng.uniform(26, 38) * k, halo=False)
        colors = rng.sample(AURORA_COLORS, 3)
        for index in range(rng.randint(2, 3)):
            self.aurora(h * (0.2 + 0.13 * index + rng.uniform(-0.02, 0.02)), h * rng.uniform(0.14, 0.2),
                        colors[index], index)
        snow = "#dce9f5"
        layers = rng.randint(2, 3)
        for index in range(layers):
            depth = index / max(1, layers - 1)
            self.ridge(horizon + depth * h * 0.08, h * (0.3 - 0.08 * depth) * rng.uniform(0.85, 1.1),
                       3 + index, self.ramp(0.25 + 0.45 * depth), snow)
        shore = h * rng.uniform(0.78, 0.82)
        self.sea(shore)
        self.streaks(shore + 10 * k, h, 9, color=colors[0], opacity=0.28)
        base = self.terrain(h * 0.97, h * 0.08, low=0.5, high=1.4)
        dark = self.ramp(1.0)
        self.treeline(base, dark, 26 * k, 44 * k)
        left = True if hero else rng.chance(0.5)
        for _ in range(rng.randint(2, 4)):
            x = w * rng.uniform(0.02, 0.22)
            x = x if left else w - x
            self.pine(x, base(x) + 30 * k, h * rng.uniform(0.2, 0.34), dark)
        if rng.chance(0.65):
            x = w * rng.uniform(0.28, 0.4)
            x = w - x if left else x
            self.cabin(x, base(x) + 6 * k, 30 * k, dark, m["accent"])
        self.land(base, dark)

    def scene_forest(self, hero: bool) -> None:
        rng, w, h, k = self.rng, self.w, self.h, self.k
        horizon = h * rng.uniform(0.52, 0.6)
        self.sky(horizon)
        sun_x = self.sun_x(hero)
        radius = rng.uniform(46, 66) * k
        self.sun(sun_x, horizon - rng.uniform(110, 240) * k, radius)
        self.clouds(h * 0.06, horizon * 0.6, rng.randint(2, 4))
        self.birds(w * rng.uniform(0.25, 0.75), horizon * rng.uniform(0.35, 0.6), rng.randint(3, 5))
        lake = horizon + h * 0.11
        for index, depth in enumerate((0.15, 0.36)):
            line = self.terrain(horizon + h * 0.03 * index, h * (0.07 - 0.02 * index), low=0.6, high=1.8)
            self.treeline(line, self.ramp(depth), (18 + 6 * index) * k, (26 + 12 * index) * k)
            self.land(line, self.ramp(depth), bottom=lake + 4)
        self.sea(lake)
        self.reflection(sun_x, lake, h * 0.9, radius)
        self.streaks(lake + 10 * k, h * 0.92, 10, opacity=0.22)
        left = False if hero else rng.chance(0.5)
        rise = h * rng.uniform(0.1, 0.15)

        def shore(x: float) -> float:
            distance = (x if left else self.w - x) / (self.w * 0.62)
            return lake + h * 0.2 - rise * max(0.0, 1 - distance) ** 1.4

        tone = self.ramp(0.7)
        self.treeline(shore, tone, 30 * k, 56 * k)
        self.land(shore, tone)
        base = self.terrain(h * 0.98, h * 0.07, low=0.5, high=1.3)
        dark = self.ramp(1.0)
        for side in (0, 1):
            for _ in range(rng.randint(2, 3)):
                x = w * rng.uniform(0.02, 0.2)
                x = x if side == 0 else w - x
                self.pine(x, base(x) + 30 * k, h * rng.uniform(0.34, 0.6), dark)
        self.land(base, dark)

    def scene_balloons(self, hero: bool) -> None:
        rng, w, h, k, m = self.rng, self.w, self.h, self.k, self.m
        horizon = h * rng.uniform(0.62, 0.7)
        self.sky(horizon)
        self.sun(self.sun_x(hero), horizon - rng.uniform(80, 240) * k, rng.uniform(54, 78) * k)
        self.clouds(h * 0.06, h * 0.3, rng.randint(2, 3))
        layers = 4
        lines = []
        for index in range(layers):
            depth = index / (layers - 1)
            line = self.terrain(horizon + h * (0.02 + 0.3 * depth), h * (0.08 + 0.07 * depth), low=0.6, high=1.9)
            lines.append((line, self.ramp(0.15 + 0.75 * depth)))
        dark = self.ramp(0.95)
        palette = (m["accent"], "#ffffff", m["sun"], mix(m["accent"], m["near"], 0.45), mix(m["sky"][0], "#ffffff", 0.2))
        balloons = []
        for _ in range(rng.randint(6, 8)):
            depth = rng.random()
            low = 0.4 if hero and depth > 0.55 else 0.06
            balloons.append((depth, w * rng.uniform(low, 0.94), h * (0.1 + 0.42 * rng.random() * (0.5 + 0.5 * depth))))
        balloons.sort()
        drawn = 0
        for index, (line, tone) in enumerate(lines):
            if index in (1, 2):
                for _ in range(rng.randint(2, 4)):
                    x = w * rng.uniform(0.05, 0.95)
                    tall = h * rng.uniform(0.05, 0.1) * (0.7 + 0.3 * index)
                    foot = line(x) + 10 * k
                    self.add(
                        f'<path d="M{num(x - tall * 0.26)},{num(foot)}L{num(x)},{num(foot - tall)}'
                        f'L{num(x + tall * 0.26)},{num(foot)}Z" fill="{tone}"/>'
                    )
            self.land(line, tone)
            if index == 0:
                for depth, x, y in balloons:
                    size = (14 + 62 * depth ** 1.5) * k
                    body = palette[drawn % len(palette)]
                    stripe = palette[(drawn + 1 + drawn // 2) % len(palette)]
                    if stripe == body:
                        stripe = palette[(drawn + 2) % len(palette)]
                    self.balloon(x, y, size, body, stripe, dark)
                    drawn += 1


def scene(rng: Rng, motif: str, mood: str, width: int, height: int, hero: bool = False) -> list[str]:
    """Элементы SVG одной иллюстрации."""
    art = Art(rng, mood, width, height)
    getattr(art, "scene_" + motif)(hero)
    return art.render()


# --- содержимое -------------------------------------------------------------
#
# Основной язык сайта - английский; русский остаётся доступным в настройках.
# Направления - настоящие страны (так делает любое агентство); вымышлена сама
# компания. Каждому направлению назначен сюжет иллюстрации и допустимые типы
# туров, чтобы не получалось «пляжного отдыха в Исландии».

# key, en, ru, en в обороте "in ...", сюжет, en-подпись, ru-подпись, en-текст, ru-текст, типы туров
DESTINATIONS = (
    ("it", "Italy", "Италия", "Italy", "city",
     "Art cities & coastal roads", "Города искусства и дороги вдоль моря",
     "Rome, Florence and Venice by fast train, then slower days among Tuscan vineyards and along the "
     "Amalfi Coast.",
     "Рим, Флоренция и Венеция на скорых поездах, а потом неспешные дни среди тосканских "
     "виноградников и на побережье Амальфи.",
     ("sight", "food", "city", "family", "beach", "cruise")),
    ("gr", "Greece", "Греция", "Greece", "islands",
     "Island-hopping in the Aegean", "От острова к острову по Эгейскому морю",
     "Whitewashed villages, quiet coves and ferries between islands, with Athens and its ancient hills "
     "to begin or end.",
     "Белые деревни, тихие бухты и паромы между островами, а в начале или в конце пути - Афины и их "
     "древние холмы.",
     ("beach", "cruise", "sight", "family", "food")),
    ("es", "Spain", "Испания", "Spain", "coast",
     "Late dinners & long beaches", "Поздние ужины и длинные пляжи",
     "Barcelona's architecture, Andalusia's courtyards and long lunches by the sea, from the Costa Brava "
     "to Cadiz.",
     "Архитектура Барселоны, дворики Андалусии и долгие обеды у моря - от Коста-Бравы до Кадиса.",
     ("beach", "city", "food", "sight", "family")),
    ("tr", "Turkey", "Турция", "Turkey", "balloons",
     "Balloons, bazaars & the turquoise coast", "Воздушные шары, базары и бирюзовый берег",
     "Dawn balloon flights over Cappadocia, the bazaars of Istanbul and a few easy days on the "
     "turquoise coast.",
     "Полёт на воздушном шаре над Каппадокией на рассвете, базары Стамбула и несколько спокойных дней "
     "на бирюзовом берегу.",
     ("beach", "sight", "family", "spa", "cruise", "city")),
    ("ge", "Georgia", "Грузия", "Georgia", "mountains",
     "High Caucasus & wine valleys", "Большой Кавказ и винные долины",
     "Tbilisi's old town, the wine cellars of Kakheti and mountain roads that climb into the High "
     "Caucasus.",
     "Старый Тбилиси, винные погреба Кахетии и горные дороги, уходящие к вершинам Большого Кавказа.",
     ("active", "food", "sight", "city")),
    ("jp", "Japan", "Япония", "Japan", "volcano",
     "Temples, gardens & bullet trains", "Храмы, сады и скоростные поезда",
     "Tokyo's energy, Kyoto's temples and gardens, and Mount Fuji from the window of a bullet train.",
     "Энергия Токио, храмы и сады Киото и гора Фудзи за окном скоростного поезда.",
     ("sight", "city", "food", "active", "spa")),
    ("is", "Iceland", "Исландия", "Iceland", "north",
     "Waterfalls & northern lights", "Водопады и северное сияние",
     "Waterfalls, black-sand beaches and geothermal lagoons by day; with luck, the northern lights by "
     "night.",
     "Днём - водопады, чёрные пляжи и геотермальные лагуны, а ночью, если повезёт, северное сияние.",
     ("active", "sight", "spa", "wild")),
    ("ae", "UAE", "ОАЭ", "the UAE", "desert",
     "Desert dunes & modern skylines", "Барханы и города будущего",
     "The skylines of Dubai and Abu Dhabi, quiet desert camps among the dunes and warm sea all year "
     "round.",
     "Небоскрёбы Дубая и Абу-Даби, тихие лагеря среди барханов и тёплое море круглый год.",
     ("beach", "city", "family", "spa")),
    ("vn", "Vietnam", "Вьетнам", "Vietnam", "karst",
     "Ha Long Bay & lantern towns", "Бухта Халонг и города фонарей",
     "The limestone islands of Ha Long Bay, the lanterns of Hoi An and street food worth planning a day "
     "around.",
     "Известняковые острова бухты Халонг, фонари Хойана и уличная еда, ради которой стоит выделить "
     "целый день.",
     ("cruise", "sight", "food", "beach", "active")),
    ("me", "Montenegro", "Черногория", "Montenegro", "mountains",
     "Bay of Kotor & mountain lakes", "Которский залив и горные озёра",
     "The Bay of Kotor, walled towns by the water and mountain lakes an hour's drive from the beach.",
     "Которский залив, старые города у воды и горные озёра в часе езды от пляжа.",
     ("beach", "active", "sight", "cruise")),
    ("pt", "Portugal", "Португалия", "Portugal", "coast",
     "Atlantic light & tiled cities", "Свет Атлантики и города в изразцах",
     "The tiled streets of Lisbon and Porto, Atlantic beaches and the terraced vineyards of the Douro "
     "valley.",
     "Улицы Лиссабона и Порту в изразцах, пляжи Атлантики и виноградные террасы долины Дору.",
     ("beach", "city", "food", "sight", "active")),
    ("fi", "Finland", "Финляндия", "Finland", "forest",
     "Lakeside cabins & quiet forests", "Домики у озёр и тихие леса",
     "Lakeside cabins, forest trails and saunas by the water, and deep, quiet winters in Lapland.",
     "Домики у озёр, лесные тропы и сауны у воды, а зимой - глубокая тишина Лапландии.",
     ("active", "spa", "family", "city", "wild")),
    ("no", "Norway", "Норвегия", "Norway", "north",
     "Fjords under the aurora", "Фьорды под северным сиянием",
     "Fjords by boat and by rail, fishing villages on the Lofoten islands and the aurora above the "
     "Arctic Circle.",
     "Фьорды с воды и из окна поезда, рыбацкие деревни Лофотенских островов и сияние за Полярным "
     "кругом.",
     ("cruise", "active", "sight", "wild")),
    ("ch", "Switzerland", "Швейцария", "Switzerland", "mountains",
     "Alpine railways & lake towns", "Альпийские поезда и города у озёр",
     "Mountain railways, lakeside towns and well-marked trails beneath the peaks of the Alps.",
     "Горные железные дороги, города у озёр и размеченные тропы под вершинами Альп.",
     ("active", "sight", "spa", "family", "city")),
    ("ma", "Morocco", "Марокко", "Morocco", "desert",
     "Medinas, kasbahs & the Sahara", "Медины, касбы и Сахара",
     "The medinas of Marrakech and Fes, kasbahs in the Atlas foothills and a night under the Saharan "
     "sky.",
     "Медины Марракеша и Феса, касбы в предгорьях Атласа и ночь под небом Сахары.",
     ("sight", "active", "food", "city")),
    ("mv", "Maldives", "Мальдивы", "the Maldives", "islands",
     "Overwater villas & house reefs", "Виллы на воде и домашние рифы",
     "Overwater villas, house reefs a few steps from your door and sandbanks you may have entirely to "
     "yourself.",
     "Виллы на воде, риф в нескольких шагах от двери и песчаные косы, на которых может не оказаться "
     "никого, кроме вас.",
     ("beach", "spa", "family", "cruise")),
    ("eg", "Egypt", "Египет", "Egypt", "pyramids",
     "The Nile & the pyramids", "Нил и пирамиды",
     "The pyramids of Giza, temples along the Nile and a few days of reef and sunshine on the Red Sea.",
     "Пирамиды Гизы, храмы вдоль Нила и несколько дней солнца и рифов на Красном море.",
     ("sight", "cruise", "beach", "family")),
    ("ke", "Kenya", "Кения", "Kenya", "savanna",
     "Safari plains & acacia sunsets", "Саванна и закаты среди акаций",
     "Open savanna, acacia trees at sunset and game drives with guides who read the land like a map.",
     "Открытая саванна, акации на закате и сафари с проводниками, которые читают землю как карту.",
     ("wild", "family", "beach", "active")),
    ("th", "Thailand", "Таиланд", "Thailand", "karst",
     "Limestone bays & island beaches", "Скалы в море и пляжи островов",
     "Limestone bays, island beaches and the markets of Bangkok, with as much or as little activity as "
     "you like.",
     "Известняковые бухты, пляжи островов и рынки Бангкока - и столько занятий, сколько захочется.",
     ("beach", "family", "food", "spa", "cruise", "active")),
    ("pe", "Peru", "Перу", "Peru", "mountains",
     "Andean trails & Inca stone", "Тропы Анд и камни инков",
     "The Sacred Valley, Inca stonework and Andean trails, with time in Cusco to get used to the "
     "altitude.",
     "Священная долина, каменная кладка инков и тропы Анд - и время в Куско, чтобы привыкнуть к "
     "высоте.",
     ("active", "sight", "food", "wild")),
)

# key, en, ru, en-описание, ru-описание, en-шаблоны названий, ru-подписи, ночи, цена (фунты, от-до)
TOUR_TYPES = (
    ("beach", "Beach holiday", "Пляжный отдых",
     "Sea, sunshine and a well-chosen hotel a short walk from the water. Nothing to organise once you "
     "arrive.",
     "Море, солнце и хорошо выбранный отель в двух шагах от воды. После прилёта ничего не нужно "
     "организовывать.",
     ("{d} Beach Escape", "Sun, Sand & {d}", "By the Sea in {din}"),
     ("дни у моря", "пляжный отдых", "солнце и море"),
     (7, 8, 10, 12, 14), (1090, 2390)),
    ("sight", "Sightseeing tour", "Экскурсионный тур",
     "The cities and landmarks you came for, in a sensible order, with guides who bring them to life.",
     "Города и места, ради которых вы едете, в разумном порядке и с гидами, которые умеют о них "
     "рассказать.",
     ("Classic {d}", "{d} Highlights", "Grand Tour of {din}"),
     ("главные города", "большое путешествие", "классический маршрут"),
     (7, 8, 9, 10, 12), (1490, 3190)),
    ("active", "Active & hiking", "Активный отдых",
     "Days on foot or on the water with certified guides, and comfortable places to rest in between.",
     "Дни на тропе или на воде с опытными проводниками и удобные места для отдыха между ними.",
     ("{d} Trails & Peaks", "Active {d}", "Hiking in {din}"),
     ("тропы и вершины", "активный маршрут", "походы налегке"),
     (6, 7, 8, 10), (1290, 2790)),
    ("family", "Family holiday", "Семейный отдых",
     "Short transfers, family rooms and days that keep everyone happy, from five to seventy-five.",
     "Короткие переезды, семейные номера и дни, которые понравятся всем - от пяти до семидесяти пяти.",
     ("{d} Family Adventure", "Family Holiday in {din}", "{d} for All Ages"),
     ("семейное путешествие", "каникулы всей семьёй", "отдых с детьми"),
     (7, 8, 10), (1390, 2890)),
    ("food", "Food & wine", "Гастрономический тур",
     "Markets, vineyards, home kitchens and tables worth travelling for, at an unhurried pace.",
     "Рынки, виноградники, домашние кухни и столы, ради которых стоит ехать, - без спешки.",
     ("Flavours of {din}", "{d} Food & Wine Journey", "A Taste of {d}"),
     ("вкусы и вино", "гастрономический маршрут", "кухня и рынки"),
     (5, 6, 7, 8), (1590, 2990)),
    ("city", "City break", "Городские выходные",
     "A few well-planned days in one city: the highlights, a little local knowledge and time to wander.",
     "Несколько продуманных дней в одном городе: главное, немного местных секретов и время просто "
     "погулять.",
     ("{d} City Break", "Long Weekend in {din}", "A Few Days in {din}"),
     ("выходные в городе", "городские каникулы", "несколько дней в городе"),
     (3, 4, 5), (590, 1290)),
    ("cruise", "Cruise", "Морской круиз",
     "Unpack once and wake up somewhere new: small ships, quiet harbours and swims off the deck.",
     "Один раз разобрать чемодан и каждое утро просыпаться в новом месте: небольшие суда, тихие "
     "гавани и купание прямо с палубы.",
     ("{d} by Sea", "{d} Coastal Cruise", "Sailing {din}"),
     ("под парусом", "морской круиз", "вдоль берега"),
     (7, 8, 10), (1890, 3890)),
    ("spa", "Spa & wellness", "Оздоровительный тур",
     "Thermal waters, treatments and good food in a calm setting. A proper reset, properly planned.",
     "Термальная вода, процедуры и хорошая кухня в спокойном месте. Настоящая перезагрузка, "
     "продуманная заранее.",
     ("{d} Wellness Retreat", "Rest & Reset in {din}", "{d} Spa Escape"),
     ("отдых и восстановление", "спа и тишина", "время для себя"),
     (5, 6, 7, 10), (1390, 3290)),
    ("wild", "Wildlife & nature", "Природа и заповедники",
     "National parks, big landscapes and wildlife at its own pace, with expert local guides.",
     "Национальные парки, большие пейзажи и дикая природа в её собственном ритме - с местными "
     "проводниками.",
     ("Wild {d}", "{d} Nature & Wildlife", "Into the Wild: {d}"),
     ("дикая природа", "заповедные места", "в сердце природы"),
     (6, 7, 8, 9), (2190, 4590)),
)

# Программа тура: (en-заголовок, en-текст, ru-заголовок, ru-текст). Первый и
# последний этапы общие, два средних зависят от типа тура.
OUTLINE_ARRIVAL = (
    "Arrival", "Private transfer from the airport, check-in and a relaxed first evening to settle in.",
    "Прилёт", "Индивидуальный трансфер из аэропорта, заселение и спокойный первый вечер.",
)
OUTLINE_DEPARTURE = (
    "Departure", "A final morning at your own pace, then a transfer to the airport. We stay on call until "
                 "you are home.",
    "Возвращение", "Последнее утро в своём ритме и трансфер в аэропорт. Мы на связи, пока вы не "
                   "вернётесь домой.",
)
OUTLINE = {
    "beach": (
        ("Days by the sea", "Unhurried beach days with nothing to organise: just the water, the shade and "
                            "a good book.",
         "Дни у моря", "Неторопливые дни на пляже, когда ничего не нужно организовывать: вода, тень и "
                       "хорошая книга."),
        ("A day out", "An optional boat trip or coastal drive with a local guide, and lunch somewhere "
                      "worth the detour.",
         "День в пути", "По желанию - прогулка на катере или поездка вдоль берега с местным гидом и обед "
                        "там, куда стоит заехать."),
    ),
    "sight": (
        ("The essential sights", "Guided visits to the places you came for, timed to avoid the busiest "
                                 "hours.",
         "Главные места", "Экскурсии с гидом по местам, ради которых вы приехали, - в часы, когда там "
                          "меньше людей."),
        ("Beyond the guidebook", "Smaller towns, markets and viewpoints that most itineraries skip, with "
                                 "time to wander.",
         "За пределами путеводителя", "Небольшие города, рынки и смотровые площадки, которые обычно "
                                      "пропускают, и время просто побродить."),
    ),
    "active": (
        ("On the trail", "Day hikes with a certified guide, picnic lunches and transfers to and from "
                         "each trailhead.",
         "На тропе", "Однодневные походы с проводником, обеды на природе и трансферы к началу каждого "
                     "маршрута и обратно."),
        ("Rest and explore", "A lighter day to recover: an easy walk, a swim or a long lunch in the "
                             "nearest town.",
         "Отдых и прогулки", "Лёгкий день, чтобы восстановиться: короткая прогулка, купание или долгий "
                             "обед в ближайшем городке."),
    ),
    "family": (
        ("Something for everyone", "Short, varied days: a boat ride, a castle, an easy trail, and plenty "
                                   "of time for the pool.",
         "Каждому своё", "Короткие и разные дни: прогулка на лодке, замок, простая тропа - и много "
                         "времени у бассейна."),
        ("Free time together", "No schedule today. We suggest a few favourites nearby if you feel like "
                               "exploring.",
         "Свободное время", "День без расписания. Подскажем несколько любимых мест поблизости, если "
                            "захочется прогуляться."),
    ),
    "food": (
        ("Markets and kitchens", "A morning at the market with a local cook, then a hands-on class and a "
                                 "long lunch.",
         "Рынки и кухни", "Утро на рынке с местным поваром, затем мастер-класс и долгий обед."),
        ("Vineyards and tables", "Cellar visits, tastings and dinner at a restaurant we would happily "
                                 "send our own friends to.",
         "Виноградники и столы", "Погреба, дегустации и ужин в ресторане, куда мы с радостью отправили бы "
                                 "собственных друзей."),
    ),
    "city": (
        ("The city on foot", "A guided walk through the old quarters, with coffee stops and the stories "
                             "behind the facades.",
         "Город пешком", "Прогулка с гидом по старым кварталам, остановки на кофе и истории, которые "
                         "скрываются за фасадами."),
        ("Museums and free time", "Pre-booked entry to the main museums, then an afternoon that is "
                                  "entirely yours.",
         "Музеи и свободное время", "Билеты в главные музеи куплены заранее, а вторая половина дня "
                                    "полностью ваша."),
    ),
    "cruise": (
        ("Setting sail", "Board in the morning and follow the coast, stopping to swim in quiet bays along "
                         "the way.",
         "Выход в море", "Утром - посадка, дальше путь вдоль берега с остановками для купания в тихих "
                         "бухтах."),
        ("Ports and harbours", "A new harbour each day, with time ashore for a walk, a market and dinner "
                               "by the water.",
         "Порты и гавани", "Каждый день новая гавань и время на берегу: прогулка, рынок и ужин у воды."),
    ),
    "spa": (
        ("Settling in", "A consultation, your first treatments and an early night. The pace is yours to "
                        "set.",
         "Первые дни", "Консультация, первые процедуры и ранний отбой. Темп задаёте вы."),
        ("Rest and restore", "Daily treatments, gentle movement, good food and long stretches of doing "
                             "very little.",
         "Отдых и восстановление", "Ежедневные процедуры, лёгкая нагрузка, хорошая еда и долгие часы "
                                   "заслуженного безделья."),
    ),
    "wild": (
        ("Into the wild", "Early starts with an expert guide, when the light is best and the animals are "
                          "most active.",
         "Навстречу природе", "Ранние выезды с опытным проводником - когда свет лучше всего, а животные "
                              "активнее всего."),
        ("Open landscapes", "A full day in the national park, with a picnic lunch and time simply to "
                            "watch.",
         "Большие пейзажи", "Целый день в национальном парке, обед на природе и время просто смотреть."),
    ),
}

# Что входит: первые три пункта есть в каждом туре, остальные выбираются.
INCLUDED = (
    ("Airport transfers in both directions", "Трансферы из аэропорта и обратно"),
    ("Hand-picked hotels with breakfast", "Проверенные отели с завтраком"),
    ("A dedicated trip planner", "Личный менеджер путешествия"),
    ("Local guides on excursion days", "Местные гиды в дни экскурсий"),
    ("Entry tickets on guided days", "Входные билеты в дни экскурсий"),
    ("Travel insurance for the whole trip", "Страховка на всю поездку"),
    ("Support while you travel, day and night", "Поддержка в поездке днём и ночью"),
    ("A printed guide to your route", "Путеводитель по вашему маршруту"),
)

# key, значок, en, ru, en-описание, ru-описание
SERVICES = (
    ("visa", "doc", "Visa support", "Визовая поддержка",
     "We check the entry rules for your passport, prepare the paperwork and book the appointment.",
     "Проверим правила въезда для вашего паспорта, подготовим документы и запишем на подачу."),
    ("insurance", "shield", "Travel insurance", "Страхование путешествий",
     "Medical cover, luggage and cancellation in one policy, arranged for the exact dates of your trip.",
     "Медицина, багаж и отмена поездки в одном полисе - точно на даты вашего путешествия."),
    ("flights", "plane", "Flights", "Авиабилеты",
     "Sensible connections at sensible hours, with seats and luggage sorted before you ask.",
     "Удобные стыковки в удобные часы, с местами и багажом, о которых не придётся напоминать."),
    ("transfer", "car", "Private transfers", "Трансферы",
     "A driver waiting at arrivals and on time for every departure, wherever the route takes you.",
     "Водитель встречает в зале прилёта и вовремя подаёт машину к каждому выезду."),
    ("guide", "compass", "Guides & excursions", "Гиды и экскурсии",
     "Licensed local guides, small groups or private tours, and entry tickets booked in advance.",
     "Местные гиды, небольшие группы или индивидуальные экскурсии и билеты, купленные заранее."),
    ("car", "key", "Car rental", "Аренда автомобиля",
     "The right car for the road ahead, with clear terms and no surprises at the rental desk.",
     "Подходящий автомобиль для вашего маршрута, понятные условия и никаких сюрпризов на стойке."),
    ("corporate", "briefcase", "Corporate travel", "Корпоративные поездки",
     "Offsites, incentive trips and events: logistics, venues and reporting handled end to end.",
     "Выездные встречи, поощрительные поездки и мероприятия: логистика, площадки и отчётность под "
     "ключ."),
    ("rail", "route", "Rail journeys", "Путешествия на поезде",
     "Scenic routes and sleeper trains, with seats reserved and connections that actually work.",
     "Живописные маршруты и ночные поезда: места забронированы, а пересадки действительно "
     "состыкованы."),
    ("occasions", "calendar", "Special occasions", "Особые события",
     "Honeymoons, anniversaries and milestone birthdays, planned quietly and with care.",
     "Медовый месяц, годовщина или юбилей - спланируем без лишнего шума и с вниманием к деталям."),
)

# значок, en, ru, en-описание, ru-описание
FEATURES = (
    ("route", "Planned around you", "Маршрут под вас",
     "Every itinerary starts with your dates, your pace and your budget, not with a catalogue page.",
     "Каждый маршрут начинается с ваших дат, темпа и бюджета, а не со страницы каталога."),
    ("user", "One dedicated planner", "Один менеджер",
     "The same person looks after your trip from the first call to your flight home.",
     "Один и тот же человек ведёт вашу поездку от первого звонка до обратного рейса."),
    ("tag", "Clear, honest pricing", "Понятная цена",
     "You see what is included before you book. No surprise fees at the airport or the hotel.",
     "Вы видите, что входит в стоимость, до оформления. Никаких доплат в аэропорту или отеле."),
    ("support", "Support while you travel", "Поддержка в пути",
     "Plans change. We stay on call during your trip to rebook, reroute and sort things out.",
     "Планы меняются. В поездке мы остаёмся на связи: перебронируем, изменим маршрут, решим вопрос."),
)

# en, ru, en-описание, ru-описание
STEPS = (
    ("Tell us your idea", "Расскажите о задумке",
     "Share where you would like to go, when, and what a great trip feels like to you.",
     "Расскажите, куда и когда хочется поехать и каким вы видите хорошее путешествие."),
    ("Get a tailored proposal", "Получите предложение",
     "You receive a route with hotels, transfers and a clear price, usually within a few days.",
     "Вы получаете маршрут с отелями, трансферами и понятной ценой - обычно за несколько дней."),
    ("Fine-tune the details", "Уточните детали",
     "Swap a hotel, add a day by the sea, change the pace. We adjust until it fits.",
     "Заменить отель, добавить день у моря, изменить темп - правим, пока не станет как надо."),
    ("Travel with support", "Отправляйтесь в путь",
     "Your documents arrive in one place, and your planner stays on call while you are away.",
     "Все документы приходят в одном письме, а менеджер остаётся на связи всю поездку."),
)

# значок, en, ru, en-описание, ru-описание
VALUES = (
    ("pin", "Local knowledge", "Знание мест",
     "We plan destinations we have travelled ourselves and work with guides who live there.",
     "Мы планируем направления, где бывали сами, и работаем с гидами, которые там живут."),
    ("clock", "Unhurried by design", "Без спешки",
     "Fewer hotel changes and more time in each place. A good trip has room to breathe.",
     "Меньше переездов и больше времени в каждом месте. В хорошей поездке есть воздух."),
    ("check", "Clear from the start", "Всё понятно с начала",
     "One price, one point of contact and written confirmation of everything we arrange.",
     "Одна цена, один менеджер и письменное подтверждение всего, что мы организуем."),
)

# Корни вымышленных названий: латиница. Подобраны так, чтобы не совпадать с
# известными туроператорами; ни одно не копирует реальную компанию.
BRAND_ROOTS = (
    "Velmara", "Orvanta", "Marelune", "Solenne", "Calvera", "Norvale", "Estrelle", "Quillon",
    "Azurel", "Meridea", "Ventara", "Orilan", "Teralen", "Adrion", "Lumiera", "Zephyra",
    "Pharia", "Veltora", "Calenda", "Ilvane",
)
BRAND_SUFFIXES = ("Travel", "Journeys", "Voyages", "Escapes", "Travel Co.")

# Контакты вымышлены. Английская версия: британские города и номера из блоков,
# которые Ofcom отвёл для кино и телевидения (никому не принадлежат). Русская
# версия: заведомо условный блок 555.
EN_OFFICES = (
    ("London", "+44 20 7946 0"), ("Manchester", "+44 161 496 0"), ("Edinburgh", "+44 131 496 0"),
    ("Bristol", "+44 117 496 0"), ("Leeds", "+44 113 496 0"), ("Glasgow", "+44 141 496 0"),
    ("Birmingham", "+44 121 496 0"),
)
EN_STREETS = (
    "Kestrel Yard", "Marlowe Quay", "Foundry Row", "Larkspur Court", "Tidewater Lane", "Quill Street",
    "Harbour Mews", "Saltmarsh Place",
)
RU_CITIES = ("Москва", "Санкт-Петербург", "Казань", "Новосибирск", "Екатеринбург")
RU_STREETS = ("Приморская", "Солнечная", "Парковая", "Набережная", "Садовая", "Озёрная")

TEXT = {
    "en": {
        "eyebrows": ("Tailor-made travel", "Private journeys & small-group tours", "Independent travel planners"),
        "heroes": (
            ("Journeys shaped around you",
             "Tailor-made trips planned by people who know each destination well, from the first idea to "
             "the flight home."),
            ("The world, at your own pace",
             "Private itineraries, hand-picked stays and a planner on call. Tell us how you like to "
             "travel and we take care of the rest."),
            ("Travel that feels like yours",
             "No coach tours and no copy-paste routes. Every trip is built around your dates, your budget "
             "and your idea of a good day."),
            ("Go further, worry less",
             "We design the route, book the details and stay in touch while you are away, so the only "
             "thing left to do is enjoy it."),
            ("Slow mornings, far horizons",
             "Thoughtfully planned holidays for people who would rather remember the view than the "
             "logistics."),
        ),
        "cta_tours": "Explore tours",
        "cta_talk": "Talk to a planner",
        "cta_plan": "Plan a trip",
        "nav_destinations": "Destinations",
        "nav_tours": "Tours",
        "nav_services": "Services",
        "nav_about": "About",
        "nav_faq": "FAQ",
        "nav_contact": "Contact",
        "nav_login": "Sign in",
        "nav_main": "Main",
        "nav_mobile": "Menu",
        "home": "Home",
        "menu": "Menu",
        "skip": "Skip to content",
        "search_where": "Where to?",
        "search_style": "Travel style",
        "search_length": "Trip length",
        "search_go": "Search tours",
        "any_destination": "Anywhere",
        "any_style": "Any style",
        "any_length": "Any length",
        "len_short": "Up to 5 nights",
        "len_medium": "6 to 9 nights",
        "len_long": "10 nights or more",
        "dest_eyebrow": "Destinations",
        "dest_title": "Where would you like to go?",
        "dest_lead": "A short list of places we know inside out. Each one can be a ready-made tour or the "
                     "starting point for something entirely your own.",
        "dest_all": "All destinations",
        "tours_eyebrow": "Featured tours",
        "tours_home_title": "Hand-picked trips for this season",
        "tours_home_lead": "Fixed itineraries with everything arranged. Travel as they are, or use them as "
                           "a starting point.",
        "tours_all": "All tours",
        "why_eyebrow": "Why travel with us",
        "why_title": "Planning that makes the difference",
        "steps_eyebrow": "How it works",
        "steps_title": "From first idea to boarding pass",
        "band_title": "Ready to start planning?",
        "band_text": "Tell us where you would like to go. We come back with ideas, not a sales pitch.",
        "band_button": "Start planning",
        "tour_count": ("tour", "tours", "tours"),
        "nights": ("night", "nights", "nights"),
        "days": ("day", "days", "days"),
        "from_price": "from",
        "per_person": "per person",
        "pp": "pp",
        "view_tour": "View tour",
        "destinations_title": "Destinations",
        "destinations_lead": "Countries and regions where we have ready-made tours and can build a route "
                             "from scratch.",
        "tours_title": "Tours",
        "tours_lead": "Fixed itineraries with stays, guides and transfers arranged. Filter by destination, "
                      "style or length, and the list updates instantly.",
        "filter_search": "Search",
        "filter_search_ph": "Try coast, food or a country",
        "filter_destination": "Destination",
        "filter_type": "Travel style",
        "filter_length": "Trip length",
        "filter_sort": "Sort by",
        "all_destinations": "All destinations",
        "all_styles": "All styles",
        "sort_new": "Newest first",
        "sort_price_up": "Price: low to high",
        "sort_price_down": "Price: high to low",
        "filter_empty": "No tours match these filters. Try removing one of them.",
        "filter_count": "Tours found:",
        "label_destination": "Destination",
        "label_type": "Travel style",
        "label_duration": "Length",
        "label_updated": "Updated",
        "overview": "Overview",
        "outline": "Trip outline",
        "included": "What is included",
        "day": "Day",
        "days_range": "Days",
        "enquire": "Enquire about this tour",
        "book_note": "No payment is taken online. Guide price per person, based on two people sharing.",
        "adjust_note": "This itinerary can be adjusted: add days, change hotels or travel privately.",
        "related": "More tours in {din}",
        "other_tours": "You may also like",
        "previous": "Previous tour",
        "next": "Next tour",
        "about_dest": "About {d}",
        "dest_note": "Every trip here can be taken as it is or reshaped around your dates, your pace and "
                     "your budget. Tell us what matters most and we will build the route around it.",
        "glance": "At a glance",
        "glance_tours": "Tours available",
        "glance_styles": "Travel styles",
        "glance_from": "Prices from",
        "dest_tours": "Tours in {din}",
        "services_title": "Travel services",
        "services_lead": "Everything around the trip itself. Add them to a tour or book them on their own.",
        "about_title": "About us",
        "about_lead": "A small team of travel planners who believe a good holiday starts long before the "
                      "airport.",
        "about": (
            "We plan trips the way we like to travel ourselves: at a sensible pace, with comfortable "
            "places to stay and enough free time to enjoy them.",
            "Some of our clients arrive with a full list of places; others with just a month and a mood. "
            "Either way, we turn it into a route that works, with one planner responsible for the whole "
            "journey.",
            "We keep our list of destinations deliberately short. These are places we know well, where "
            "we trust the people we work with and can step in quickly if plans change.",
        ),
        "values_title": "What matters to us",
        "contact_title": "Get in touch",
        "contact_lead": "Tell us about the trip you have in mind. A planner will come back to you with "
                        "ideas and a rough budget.",
        "contact_office": "Office",
        "contact_phone": "Phone",
        "contact_email": "Email",
        "contact_hours": "Opening hours",
        "contact_hours_value": "Mon-Fri 9:00-18:00, Sat 10:00-14:00",
        "contact_map": "Illustrative map of the office location",
        "contact_form_title": "Send an enquiry",
        "form_name": "Full name",
        "form_email": "Email",
        "form_phone": "Phone (optional)",
        "form_where": "Where would you like to go?",
        "form_message": "Tell us about your trip",
        "form_password": "Password",
        "form_password_repeat": "Repeat password",
        "form_contact_submit": "Send enquiry",
        "form_login_submit": "Sign in",
        "form_register_submit": "Create account",
        "form_recover_submit": "Send reset link",
        "form_required": "Please fill in this field.",
        "form_bad_email": "Please enter a valid email address.",
        "form_check": "Please check the highlighted fields.",
        "form_sent": "Thank you. We have your enquiry and will reply within one working day.",
        "form_login_note": "The client area is temporarily unavailable. Please try again later.",
        "form_register_note": "Online registration is temporarily unavailable. Please try again later.",
        "form_recover_note": "Password reset is temporarily unavailable. Please try again later.",
        "login_title": "Sign in",
        "login_lead": "Access your proposals, travel documents and saved tours.",
        "login_new": "New here?",
        "login_register": "Create an account",
        "login_forgot": "Forgot your password?",
        "register_title": "Create an account",
        "register_lead": "Save tours, keep your documents in one place and enquire faster.",
        "register_have": "Already have an account?",
        "recover_title": "Reset your password",
        "recover_lead": "Enter the email you signed up with and we will send you a reset link.",
        "recover_back": "Back to sign in",
        "auth_quote": "Your next journey starts here.",
        "account_title": "Client area",
        "account_heading": "The client area is temporarily unavailable",
        "account_lead": "We are updating the client area. In the meantime your planner can send any "
                        "documents by email.",
        "account_login": "Go to sign in",
        "account_contact": "Contact a planner",
        "faq_title": "Questions & answers",
        "faq_lead": "The things travellers ask us most often.",
        "faq_more_title": "Still have a question?",
        "faq_more_text": "Ask a planner directly. It is usually quicker than searching.",
        "faq": (
            ("How do I book a tour?",
             "Choose a tour or send us an enquiry. Your planner confirms availability and the final "
             "price, then sends a written proposal. Nothing is booked until you approve it."),
            ("Are the prices on the website final?",
             "They are guide prices per person, based on two people sharing. The final price depends on "
             "your dates, flights and hotel category, and is confirmed in your proposal."),
            ("Can you change a ready-made itinerary?",
             "Yes. Add or remove days, upgrade hotels, travel privately or combine two destinations. "
             "Most of our trips start as a tour and end up tailor-made."),
            ("Do you help with visas and insurance?",
             "Yes. We check the entry requirements for your passport, prepare the paperwork and can "
             "arrange travel insurance for the whole trip."),
            ("What happens if my plans change?",
             "Tell your planner as early as you can. We explain the options, such as moving dates or "
             "changing the route, and what each one costs before you decide."),
            ("Is there support during the trip?",
             "Your planner stays on call while you travel, and our local partners can step in on the "
             "spot if a flight is delayed or a plan needs to change."),
            ("How do I pay?",
             "We do not take payments through this website. Payment details are provided with your "
             "written proposal."),
            ("I cannot sign in to the client area.",
             "The client area is temporarily unavailable while we update it. Your planner can send any "
             "documents by email in the meantime."),
        ),
        "privacy_title": "Privacy policy",
        "privacy": (
            ("Overview",
             "{brand} respects your privacy. This policy explains what information we handle when you "
             "plan a trip with us and what choices you have."),
            ("This website",
             "This website does not use advertising trackers, analytics scripts or third-party cookies. "
             "Pages are served as static files, and information typed into forms on this site is not "
             "stored by the website."),
            ("Information you share with us",
             "When you contact us by phone or email, we use the details you provide, such as your name, "
             "contact details and travel preferences, only to answer your enquiry and plan your trip."),
            ("Sharing with travel partners",
             "To arrange a booking we pass the necessary details to the airlines, hotels and local "
             "partners involved, and only once you have approved a proposal."),
            ("How long we keep it",
             "We keep enquiry and booking records for as long as needed to provide the trip and to meet "
             "legal and accounting obligations, and then delete them."),
            ("Your choices",
             "You can ask what information we hold about you, ask us to correct it or ask us to delete "
             "it. Write to {email} and we will respond."),
            ("Changes to this policy",
             "If this policy changes, the updated version will be published on this page."),
        ),
        "terms_title": "Terms of use",
        "terms": (
            ("About these terms",
             "These terms apply to the use of this website. Booking a trip is subject to separate "
             "booking conditions, which are provided with your written proposal."),
            ("Information on this site",
             "Tour descriptions, itineraries and prices are provided for general information. They are "
             "guide prices, may change and do not constitute an offer."),
            ("Enquiries and bookings",
             "Sending an enquiry does not create a booking. A booking exists only when you have accepted "
             "a written proposal and received our confirmation."),
            ("No online payments", "We do not take payments through this website."),
            ("Illustrations",
             "Images on this site are illustrations. They are not photographs of specific hotels or "
             "places."),
            ("Liability",
             "We take care to keep this site accurate, but we cannot guarantee that it is free of "
             "errors. To the extent permitted by law, we are not liable for losses arising from reliance "
             "on it."),
            ("Contact", "Questions about these terms can be sent to {email}."),
        ),
        "legal_updated": "Last updated",
        "missing_title": "Page not found",
        "missing_text": "The page you are looking for has moved or never existed. Let us get you back on "
                        "the map.",
        "missing_home": "Back to home",
        "missing_tours": "Browse tours",
        "feed": "Tours feed",
        "footer_blurb": "Tailor-made holidays and small-group tours, planned with care.",
        "footer_explore": "Explore",
        "footer_company": "Company",
        "footer_clients": "Clients",
        "footer_contact": "Contact",
        "footer_register": "Create account",
        "footer_rights": "All rights reserved.",
        "footer_note": "Prices shown are guide prices per person and do not constitute an offer.",
        "months": (
            "January", "February", "March", "April", "May", "June", "July", "August",
            "September", "October", "November", "December",
        ),
    },
    "ru": {
        "eyebrows": ("Путешествия по индивидуальному плану", "Индивидуальные и небольшие групповые туры",
                     "Независимое туристическое агентство"),
        "heroes": (
            ("Путешествия, собранные под вас",
             "Поездки планируют люди, которые хорошо знают каждое направление, - от первой идеи до "
             "обратного рейса."),
            ("Мир в вашем собственном темпе",
             "Индивидуальные маршруты, проверенные отели и менеджер на связи. Расскажите, как вы любите "
             "отдыхать, - остальное возьмём на себя."),
            ("Путешествие, похожее на вас",
             "Никаких автобусных туров и маршрутов под копирку. Каждая поездка строится вокруг ваших дат, "
             "бюджета и представления о хорошем дне."),
            ("Ехать дальше, беспокоиться меньше",
             "Мы продумываем маршрут, бронируем детали и остаёмся на связи в поездке, чтобы вам осталось "
             "только получать удовольствие."),
            ("Неспешное утро, далёкие горизонты",
             "Продуманный отдых для тех, кто хочет запомнить вид из окна, а не хлопоты в дороге."),
        ),
        "cta_tours": "Смотреть туры",
        "cta_talk": "Поговорить с менеджером",
        "cta_plan": "Спланировать поездку",
        "nav_destinations": "Направления",
        "nav_tours": "Туры",
        "nav_services": "Услуги",
        "nav_about": "О компании",
        "nav_faq": "Вопросы",
        "nav_contact": "Контакты",
        "nav_login": "Войти",
        "nav_main": "Основное меню",
        "nav_mobile": "Меню",
        "home": "Главная",
        "menu": "Меню",
        "skip": "Перейти к содержимому",
        "search_where": "Куда?",
        "search_style": "Тип отдыха",
        "search_length": "Длительность",
        "search_go": "Найти тур",
        "any_destination": "Куда угодно",
        "any_style": "Любой",
        "any_length": "Любая",
        "len_short": "До 5 ночей",
        "len_medium": "6-9 ночей",
        "len_long": "От 10 ночей",
        "dest_eyebrow": "Направления",
        "dest_title": "Куда бы вы хотели поехать?",
        "dest_lead": "Небольшой список мест, которые мы знаем досконально. Каждое может стать готовым "
                     "туром или отправной точкой для собственного маршрута.",
        "dest_all": "Все направления",
        "tours_eyebrow": "Избранные туры",
        "tours_home_title": "Лучшие поездки этого сезона",
        "tours_home_lead": "Готовые маршруты, где всё уже организовано. Поезжайте как есть или возьмите "
                           "их за основу.",
        "tours_all": "Все туры",
        "why_eyebrow": "Почему с нами",
        "why_title": "Планирование, которое решает всё",
        "steps_eyebrow": "Как это работает",
        "steps_title": "От первой идеи до посадочного талона",
        "band_title": "Готовы начать планировать?",
        "band_text": "Расскажите, куда хочется поехать. Мы вернёмся с идеями, а не с рекламным "
                     "предложением.",
        "band_button": "Начать планировать",
        "tour_count": ("тур", "тура", "туров"),
        "nights": ("ночь", "ночи", "ночей"),
        "days": ("день", "дня", "дней"),
        "from_price": "от",
        "per_person": "на человека",
        "pp": "с чел.",
        "view_tour": "Подробнее",
        "destinations_title": "Направления",
        "destinations_lead": "Страны и регионы, где у нас есть готовые туры и где мы соберём маршрут с "
                             "нуля.",
        "tours_title": "Туры",
        "tours_lead": "Готовые маршруты с отелями, гидами и трансферами. Выберите направление, тип "
                      "отдыха или длительность - список обновится сразу.",
        "filter_search": "Поиск",
        "filter_search_ph": "Например: море, кухня или страна",
        "filter_destination": "Направление",
        "filter_type": "Тип отдыха",
        "filter_length": "Длительность",
        "filter_sort": "Сортировка",
        "all_destinations": "Все направления",
        "all_styles": "Любой тип",
        "sort_new": "Сначала новые",
        "sort_price_up": "Сначала дешевле",
        "sort_price_down": "Сначала дороже",
        "filter_empty": "По этим условиям туров не нашлось. Попробуйте снять один из фильтров.",
        "filter_count": "Найдено туров:",
        "label_destination": "Направление",
        "label_type": "Тип отдыха",
        "label_duration": "Длительность",
        "label_updated": "Обновлено",
        "overview": "О туре",
        "outline": "Программа",
        "included": "Что входит",
        "day": "День",
        "days_range": "Дни",
        "enquire": "Оставить заявку на тур",
        "book_note": "Оплата на сайте не принимается. Ориентировочная цена на человека при "
                     "двухместном размещении.",
        "adjust_note": "Маршрут можно изменить: добавить дни, заменить отели или поехать индивидуально.",
        "related": "Ещё туры: {d}",
        "other_tours": "Вам также может понравиться",
        "previous": "Предыдущий тур",
        "next": "Следующий тур",
        "about_dest": "{d}: о направлении",
        "dest_note": "Любую поездку можно взять как есть или перестроить под ваши даты, темп и бюджет. "
                     "Расскажите, что для вас важнее всего, и мы соберём маршрут вокруг этого.",
        "glance": "Коротко",
        "glance_tours": "Туров в каталоге",
        "glance_styles": "Типы отдыха",
        "glance_from": "Цены от",
        "dest_tours": "Туры: {d}",
        "services_title": "Услуги",
        "services_lead": "Всё, что вокруг самой поездки. Добавьте к туру или закажите отдельно.",
        "about_title": "О компании",
        "about_lead": "Небольшая команда, которая уверена: хороший отпуск начинается задолго до "
                      "аэропорта.",
        "about": (
            "Мы планируем поездки так, как любим путешествовать сами: в разумном темпе, с удобными "
            "отелями и свободным временем, чтобы ими насладиться.",
            "Одни приходят к нам с готовым списком мест, другие - только с месяцем и настроением. В "
            "любом случае мы превращаем это в рабочий маршрут, за который отвечает один менеджер.",
            "Список направлений у нас намеренно короткий. Это места, которые мы хорошо знаем, где "
            "доверяем партнёрам и можем быстро вмешаться, если планы изменятся.",
        ),
        "values_title": "Что для нас важно",
        "contact_title": "Связаться с нами",
        "contact_lead": "Расскажите о поездке, которую задумали. Менеджер вернётся с идеями и "
                        "ориентиром по бюджету.",
        "contact_office": "Офис",
        "contact_phone": "Телефон",
        "contact_email": "Почта",
        "contact_hours": "Часы работы",
        "contact_hours_value": "Пн-Пт 10:00-19:00, Сб 11:00-16:00",
        "contact_map": "Условная схема расположения офиса",
        "contact_form_title": "Оставить заявку",
        "form_name": "Имя и фамилия",
        "form_email": "Электронная почта",
        "form_phone": "Телефон (необязательно)",
        "form_where": "Куда вы хотите поехать?",
        "form_message": "Расскажите о поездке",
        "form_password": "Пароль",
        "form_password_repeat": "Повторите пароль",
        "form_contact_submit": "Отправить заявку",
        "form_login_submit": "Войти",
        "form_register_submit": "Создать аккаунт",
        "form_recover_submit": "Отправить ссылку",
        "form_required": "Заполните это поле.",
        "form_bad_email": "Проверьте адрес электронной почты.",
        "form_check": "Проверьте выделенные поля.",
        "form_sent": "Спасибо. Заявка отправлена, мы ответим в течение рабочего дня.",
        "form_login_note": "Личный кабинет временно недоступен. Попробуйте позже.",
        "form_register_note": "Регистрация временно недоступна. Попробуйте позже.",
        "form_recover_note": "Восстановление пароля временно недоступно. Попробуйте позже.",
        "login_title": "Вход",
        "login_lead": "Ваши предложения, документы на поездку и сохранённые туры.",
        "login_new": "Впервые здесь?",
        "login_register": "Создать аккаунт",
        "login_forgot": "Забыли пароль?",
        "register_title": "Создать аккаунт",
        "register_lead": "Сохраняйте туры, держите документы в одном месте и оформляйте заявки быстрее.",
        "register_have": "Уже есть аккаунт?",
        "recover_title": "Восстановление пароля",
        "recover_lead": "Укажите почту, с которой регистрировались, - пришлём ссылку для смены пароля.",
        "recover_back": "Вернуться ко входу",
        "auth_quote": "Ваше следующее путешествие начинается здесь.",
        "account_title": "Личный кабинет",
        "account_heading": "Личный кабинет временно недоступен",
        "account_lead": "Мы обновляем личный кабинет. Пока что менеджер может прислать любые документы "
                        "по почте.",
        "account_login": "Перейти ко входу",
        "account_contact": "Связаться с менеджером",
        "faq_title": "Вопросы и ответы",
        "faq_lead": "То, о чём путешественники спрашивают чаще всего.",
        "faq_more_title": "Остался вопрос?",
        "faq_more_text": "Спросите менеджера напрямую - обычно это быстрее, чем искать.",
        "faq": (
            ("Как забронировать тур?",
             "Выберите тур или оставьте заявку. Менеджер подтвердит наличие и итоговую цену и пришлёт "
             "письменное предложение. Ничего не бронируется, пока вы его не одобрите."),
            ("Цены на сайте окончательные?",
             "Это ориентировочные цены на человека при двухместном размещении. Итоговая цена зависит от "
             "дат, перелёта и категории отеля и фиксируется в предложении."),
            ("Можно ли изменить готовый маршрут?",
             "Да. Добавить или убрать дни, выбрать отели выше классом, поехать индивидуально или "
             "объединить два направления. Большинство поездок начинается с готового тура и становится "
             "индивидуальным."),
            ("Помогаете с визами и страховкой?",
             "Да. Проверим требования для вашего паспорта, подготовим документы и оформим страховку на "
             "всю поездку."),
            ("Что если планы изменятся?",
             "Сообщите менеджеру как можно раньше. Мы объясним варианты - перенос дат или изменение "
             "маршрута - и сколько стоит каждый, прежде чем вы решите."),
            ("Есть ли поддержка во время поездки?",
             "Менеджер остаётся на связи всю поездку, а партнёры на месте помогут, если рейс задержали "
             "или план нужно поменять."),
            ("Как происходит оплата?",
             "Оплата на этом сайте не принимается. Реквизиты для оплаты приходят вместе с письменным "
             "предложением."),
            ("Не получается войти в личный кабинет.",
             "Личный кабинет временно недоступен: мы его обновляем. Пока что менеджер может прислать "
             "документы по почте."),
        ),
        "privacy_title": "Политика конфиденциальности",
        "privacy": (
            ("Общие положения",
             "{brand} уважает вашу частную жизнь. Здесь описано, с какими сведениями мы работаем, когда "
             "вы планируете поездку с нами, и какой у вас есть выбор."),
            ("Этот сайт",
             "Сайт не использует рекламные трекеры, счётчики аналитики и сторонние cookie. Страницы "
             "отдаются как статические файлы, а сведения, введённые в формы, сайт не сохраняет."),
            ("Сведения, которые вы сообщаете",
             "Когда вы обращаетесь к нам по телефону или почте, мы используем ваши имя, контакты и "
             "пожелания только для ответа на запрос и планирования поездки."),
            ("Передача партнёрам",
             "Чтобы оформить бронирование, мы передаём необходимые сведения авиакомпаниям, отелям и "
             "партнёрам на месте - и только после того, как вы одобрили предложение."),
            ("Срок хранения",
             "Мы храним записи о запросах и бронированиях столько, сколько нужно для организации поездки "
             "и выполнения требований закона и бухгалтерского учёта, после чего удаляем их."),
            ("Ваш выбор",
             "Вы можете узнать, какие сведения о вас у нас есть, попросить исправить или удалить их. "
             "Напишите на {email}, и мы ответим."),
            ("Изменения",
             "Если политика изменится, новая редакция будет опубликована на этой странице."),
        ),
        "terms_title": "Условия использования",
        "terms": (
            ("Об этих условиях",
             "Эти условия относятся к использованию сайта. Бронирование поездки регулируется отдельными "
             "условиями, которые приходят вместе с письменным предложением."),
            ("Сведения на сайте",
             "Описания туров, маршруты и цены приведены для общего сведения. Цены ориентировочные, "
             "могут меняться и не являются офертой."),
            ("Заявки и бронирования",
             "Отправка заявки не создаёт бронирования. Бронирование возникает, только когда вы приняли "
             "письменное предложение и получили наше подтверждение."),
            ("Оплата", "Оплата через этот сайт не принимается."),
            ("Иллюстрации",
             "Изображения на сайте - иллюстрации. Это не фотографии конкретных отелей или мест."),
            ("Ответственность",
             "Мы следим за точностью сведений на сайте, но не можем гарантировать отсутствие ошибок. В "
             "пределах, допустимых законом, мы не отвечаем за убытки, возникшие из-за того, что на них "
             "положились."),
            ("Контакты", "Вопросы об этих условиях можно направить на {email}."),
        ),
        "legal_updated": "Последнее обновление",
        "missing_title": "Страница не найдена",
        "missing_text": "Такой страницы нет: возможно, она переехала или никогда не существовала. "
                        "Вернёмся на карту.",
        "missing_home": "На главную",
        "missing_tours": "Смотреть туры",
        "feed": "Лента туров",
        "footer_blurb": "Индивидуальные путешествия и небольшие групповые туры, спланированные с "
                        "заботой.",
        "footer_explore": "Каталог",
        "footer_company": "Компания",
        "footer_clients": "Клиентам",
        "footer_contact": "Контакты",
        "footer_register": "Создать аккаунт",
        "footer_rights": "Все права защищены.",
        "footer_note": "Цены на сайте ориентировочные, указаны на человека и не являются офертой.",
        "months": (
            "января", "февраля", "марта", "апреля", "мая", "июня", "июля", "августа",
            "сентября", "октября", "ноября", "декабря",
        ),
    },
}

# Значки интерфейса: сетка 24x24, одна толщина линии, скруглённые концы.
ICONS = {
    "menu": '<path d="M4 7h16M4 12h16M4 17h16"/>',
    "arrow": '<path d="M5 12h14M13 6l6 6-6 6"/>',
    "check": '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
    "search": '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/>',
    "user": '<circle cx="12" cy="8.5" r="3.5"/><path d="M5 20c.8-3.6 3.6-5.5 7-5.5s6.2 1.9 7 5.5"/>',
    "pin": '<path d="M12 21c-4.2-4.6-6.5-8-6.5-11a6.5 6.5 0 0 1 13 0c0 3-2.3 6.4-6.5 11z"/>'
           '<circle cx="12" cy="10" r="2.4"/>',
    "calendar": '<rect x="4" y="5.5" width="16" height="14.5" rx="2"/><path d="M4 10h16M8.5 3.5v4M15.5 3.5v4"/>',
    "compass": '<circle cx="12" cy="12" r="8.5"/><path d="M15.5 8.5l-2 5-5 2 2-5z"/>',
    "shield": '<path d="M12 3.5l7 2.6v5.4c0 4.4-2.9 7.7-7 9-4.1-1.3-7-4.6-7-9V6.1z"/>'
              '<path d="M9 12l2.2 2.2L15.2 10"/>',
    "route": '<circle cx="6" cy="18" r="2.3"/><circle cx="18" cy="6" r="2.3"/>'
             '<path d="M8.2 17.2c5-1.4 2.6-8.8 7.6-10.4"/>',
    "support": '<path d="M5 13v-1a7 7 0 0 1 14 0v1"/><rect x="3.5" y="13" width="4" height="6" rx="1.5"/>'
               '<rect x="16.5" y="13" width="4" height="6" rx="1.5"/><path d="M18.5 19c0 1.5-2 2.5-5 2.5"/>',
    "clock": '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
    "tag": '<path d="M4 12.2V5a1 1 0 0 1 1-1h7.2L20 11.8a1 1 0 0 1 0 1.4L13.2 20a1 1 0 0 1-1.4 0z"/>'
           '<circle cx="8.5" cy="8.5" r="1.3"/>',
    "mail": '<rect x="3.5" y="5.5" width="17" height="13" rx="2"/><path d="M4.5 7.5l7.5 6 7.5-6"/>',
    "phone": '<path d="M6.5 3.5h3l1.6 4.2-2.1 1.5c1 2.2 2.6 3.8 4.8 4.8l1.5-2.1 4.2 1.6v3c0 1.1-.9 2-2 2'
             'C10 18.5 5.5 14 4.5 5.5c0-1.1.9-2 2-2z"/>',
    "plane": '<path d="M3 13.5l18-8.5-5.5 15-3.2-6.3z"/><path d="M12.3 13.7L21 5"/>',
    "briefcase": '<rect x="3.5" y="7.5" width="17" height="12" rx="2"/>'
                 '<path d="M9 7.5V6a1.5 1.5 0 0 1 1.5-1.5h3A1.5 1.5 0 0 1 15 6v1.5M3.5 13h17"/>',
    "car": '<path d="M4.5 16.5v-3.3l1.8-4.4a2 2 0 0 1 1.9-1.3h7.6a2 2 0 0 1 1.9 1.3l1.8 4.4v3.3z"/>'
           '<path d="M5 13h14"/><circle cx="8" cy="16.5" r="1.8"/><circle cx="16" cy="16.5" r="1.8"/>',
    "doc": '<rect x="5.5" y="3.5" width="13" height="17" rx="2"/><circle cx="12" cy="10" r="2.6"/>'
           '<path d="M9 16h6"/>',
    "key": '<circle cx="8" cy="15.5" r="3.5"/><path d="M10.6 13l8.4-8.4M15.5 8l2.5 2.5M18 5.5l2 2"/>',
    "chevron": '<path d="M6 9l6 6 6-6"/>',
}


# --- оформление -------------------------------------------------------------
#
# Палитра не выводится случайно из зерна: зерно лишь выбирает одну из подобранных
# палитр (основной цвет компании и один акцент; нейтральные тона считаются от
# основного). Контраст текста в каждой палитре не ниже AA - это проверяет тест.

# ключ, основной цвет, акцент
PALETTES = (
    ("lagoon", "#0f4c5c", "#e2622c"),
    ("navy", "#16254a", "#d99a2b"),
    ("forest", "#1f4d3a", "#c8553d"),
    ("aubergine", "#40204f", "#e0803f"),
    ("ocean", "#0b4f8a", "#f0a202"),
    ("graphite", "#1f2933", "#d64933"),
    ("pine", "#20443d", "#d9a21b"),
    ("burgundy", "#5a1a2c", "#c08a3e"),
    ("indigo", "#2b2f77", "#e0457b"),
    ("petrol", "#134e4a", "#e07a1f"),
    ("slate", "#27364b", "#0f9bb5"),
    ("espresso", "#3b2a22", "#c2571a"),
)

SANS = 'system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif'

# Пары системных шрифтов: заголовки, текст, насыщенность и трекинг заголовков.
FONT_PAIRS = (
    ('"Iowan Old Style", "Palatino Linotype", Palatino, "Book Antiqua", Georgia, serif', SANS, "600", "-0.01em"),
    ('Georgia, "Times New Roman", Times, serif', SANS, "700", "-0.015em"),
    ('Cambria, "Hoefler Text", Georgia, "Times New Roman", serif',
     '"Helvetica Neue", Helvetica, "Segoe UI", Arial, sans-serif', "700", "-0.01em"),
    ('Charter, "Bitstream Charter", "Sitka Text", Cambria, Georgia, serif', SANS, "700", "-0.01em"),
    ('"Avenir Next", "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif', SANS,
     "700", "-0.025em"),
)


def readable(color: str, background: str, target: float = 4.5) -> str:
    """Цвет color, затемнённый ровно настолько, чтобы читаться на background."""
    tone = color
    for step in range(1, 21):
        if contrast(tone, background) >= target:
            return tone
        tone = mix(color, "#0b1220", step / 20)
    return tone


def solid(color: str) -> tuple[str, str]:
    """Заливка кнопки и цвет текста на ней с контрастом не ниже AA.

    Если на исходном цвете не читается ни белый, ни тёмный текст, заливка чуть
    затемняется - ровно настолько, чтобы белый текст проходил порог 4.5.
    """
    text = ink_on(color)
    if contrast(text, color) >= 4.5:
        return color, text
    tone = color
    for step in range(1, 41):
        tone = mix(color, "#0b1220", step / 40)
        if contrast("#ffffff", tone) >= 4.5:
            break
    return tone, "#ffffff"


def palette_tokens(primary: str, accent: str) -> dict:
    """Все цвета оформления, выведенные из основного цвета и акцента."""
    background = mix("#ffffff", primary, 0.012)
    tint = mix("#ffffff", primary, 0.06)
    ink = mix("#0f1720", primary, 0.25)
    deep = mix(primary, "#05080f", 0.5)
    accent, on_accent = solid(accent)
    return {
        "bg": background,
        "tint": tint,
        "ink": ink,
        "muted": readable(mix(ink, "#ffffff", 0.42), tint),
        "line": mix(ink, "#ffffff", 0.87),
        "primary": primary,
        "primary_strong": mix(primary, "#05080f", 0.22),
        "on_primary": ink_on(primary),
        "accent": accent,
        # При наведении кнопка уходит в ту сторону, где контраст с текстом растёт.
        "accent_strong": mix(accent, "#05080f" if on_accent == "#ffffff" else "#ffffff", 0.14),
        "on_accent": on_accent,
        "accent_ink": readable(accent, tint),
        "deep": deep,
        "deep_soft": readable(mix("#ffffff", deep, 0.3), deep),
        "ring": rgba(primary, 0.22),
    }


# Имена классов: у каждой роли свой набор синонимов, наборы не пересекаются.
CLASS_NAMES = {
    "wrap": ("wrap", "container", "inner", "shell", "frame"),
    "header": ("site-header", "masthead", "topbar", "head"),
    "brand": ("brand", "site-title", "logo", "name"),
    "menu": ("menu", "drawer", "navbox", "burger"),
    "nav": ("nav", "site-nav", "links", "primary-nav"),
    "hero": ("hero", "banner", "intro", "cover"),
    "section": ("section", "block", "band", "row"),
    "grid": ("grid", "cards", "gallery", "list"),
    "card": ("card", "tile", "item", "offer"),
    "button": ("button", "btn", "action-link", "pill"),
    "form": ("form", "fields", "request", "panel-form"),
    "field": ("field", "control", "input-row", "group"),
    "note": ("note", "lead-text", "summary", "muted"),
    "feature": ("feature", "benefit", "point", "value"),
    "footer": ("site-footer", "foot", "colophon", "bottom"),
    "meta": ("meta", "facts", "details", "specs"),
    "crumbs": ("crumbs", "breadcrumb", "path", "trail"),
    "filters": ("filters", "toolbar", "refine", "controls"),
}

CARD_WIDTH, CARD_HEIGHT = 1600, 1000
HERO_WIDTH, HERO_HEIGHT = 2400, 1200

STYLE = Template("""\
:root {
  --bg: $bg;
  --surface: #ffffff;
  --tint: $tint;
  --ink: $ink;
  --muted: $muted;
  --line: $line;
  --primary: $primary;
  --primary-strong: $primary_strong;
  --on-primary: $on_primary;
  --accent: $accent;
  --accent-strong: $accent_strong;
  --on-accent: $on_accent;
  --accent-ink: $accent_ink;
  --deep: $deep;
  --deep-soft: $deep_soft;
  --ring: $ring;
  --radius: ${radius}px;
  --radius-lg: ${radius_lg}px;
  --btn-radius: ${btn_radius}px;
  --shadow-sm: 0 1px 2px rgba(16, 24, 40, 0.06), 0 1px 3px rgba(16, 24, 40, 0.1);
  --shadow-md: 0 14px 30px -10px rgba(16, 24, 40, 0.22), 0 4px 10px -4px rgba(16, 24, 40, 0.08);
  --shadow-lg: 0 32px 64px -18px rgba(16, 24, 40, 0.32);
  --head: $font_head;
  --body: $font_body;
  --speed: 0.2s;
  --ease: cubic-bezier(0.2, 0.7, 0.2, 1);
}
*, *::before, *::after { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; scroll-behavior: smooth; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font-family: var(--body);
  font-size: 1.0625rem;
  line-height: 1.65;
  -webkit-font-smoothing: antialiased;
}
[hidden] { display: none !important; }
img, svg { display: block; max-width: 100%; }
img { height: auto; }
a { color: var(--primary); text-decoration: none; transition: color var(--speed) var(--ease); }
a:hover { color: var(--accent-ink); }
:focus-visible { outline: 3px solid var(--ring); outline-offset: 3px; border-radius: 4px; }
h1, h2, h3 {
  font-family: var(--head);
  font-weight: $head_weight;
  letter-spacing: $head_spacing;
  line-height: 1.15;
  margin: 0;
  text-wrap: balance;
}
h1 { font-size: clamp(2.25rem, 4.2vw, 3.25rem); }
h2 { font-size: clamp(1.75rem, 3vw, 2.5rem); }
h3 { font-size: 1.25rem; line-height: 1.3; }
p { margin: 0 0 16px; }
.icon { width: 20px; height: 20px; flex: none; }
.$wrap { width: 100%; max-width: 1248px; margin: 0 auto; padding: 0 24px; }
.skip {
  position: absolute; left: -9999px; top: 0; z-index: 50; background: var(--primary);
  color: var(--on-primary); padding: 12px 20px; border-radius: 0 0 var(--radius) 0; font-weight: 700;
}
.skip:focus { left: 0; color: var(--on-primary); }

/* Шапка */
.$header {
  position: sticky; top: 0; z-index: 30; background: rgba(255, 255, 255, 0.94);
  -webkit-backdrop-filter: saturate(1.4) blur(12px); backdrop-filter: saturate(1.4) blur(12px);
  border-bottom: 1px solid var(--line);
}
.bar { display: flex; align-items: center; gap: 32px; min-height: 76px; }
.$brand { display: inline-flex; align-items: center; gap: 12px; color: var(--ink); }
.$brand:hover { color: var(--ink); }
.emblem { width: 40px; height: 40px; flex: none; }
.wm { display: grid; line-height: 1.05; }
.wm-a { font-family: var(--head); font-weight: $head_weight; font-size: 1.375rem; letter-spacing: $head_spacing; }
.wm-b { font-size: 0.6875rem; font-weight: 700; letter-spacing: 0.22em; text-transform: uppercase; color: var(--muted); margin-top: 3px; }
.$brand.light, .$brand.light:hover { color: #ffffff; }
.$brand.light .wm-b { color: rgba(255, 255, 255, 0.72); }
.$nav { display: flex; align-items: center; gap: 28px; margin: 0 auto; }
.$nav a { position: relative; color: var(--ink); font-weight: 600; font-size: 0.9375rem; padding: 8px 0; white-space: nowrap; }
.$nav a::after {
  content: ""; position: absolute; left: 0; right: 0; bottom: 0; height: 2px; background: var(--accent);
  transform: scaleX(0); transform-origin: left; transition: transform var(--speed) var(--ease);
}
.$nav a:hover { color: var(--ink); }
.$nav a:hover::after, .$nav a[aria-current]::after { transform: scaleX(1); }
.$nav a[aria-current] { color: var(--primary); }
.bar-end { display: flex; align-items: center; gap: 20px; }
.signin { display: inline-flex; align-items: center; gap: 8px; color: var(--ink); font-weight: 600; font-size: 0.9375rem; white-space: nowrap; }
.signin .icon { width: 18px; height: 18px; }
.$menu { display: none; position: relative; }
.$menu > summary {
  list-style: none; cursor: pointer; width: 44px; height: 44px; display: grid; place-items: center;
  border: 1.5px solid var(--line); border-radius: 12px; color: var(--ink); background: var(--surface);
}
.$menu > summary::-webkit-details-marker { display: none; }
.menu-panel {
  position: absolute; right: 0; top: calc(100% + 12px); min-width: 250px; display: grid; gap: 4px; padding: 12px;
  background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); box-shadow: var(--shadow-md);
}
.menu-panel a { padding: 11px 14px; border-radius: 8px; color: var(--ink); font-weight: 600; }
.menu-panel a:hover, .menu-panel a[aria-current] { background: var(--tint); color: var(--primary); }

/* Кнопки */
.$button {
  display: inline-flex; align-items: center; justify-content: center; gap: 10px; font: inherit; font-weight: 700;
  font-size: 0.9375rem; line-height: 1; padding: 14px 22px; border-radius: var(--btn-radius);
  border: 1.5px solid transparent; cursor: pointer; white-space: nowrap;
  transition: background var(--speed) var(--ease), color var(--speed) var(--ease), border-color var(--speed) var(--ease),
    transform var(--speed) var(--ease), box-shadow var(--speed) var(--ease);
}
.$button .icon { width: 18px; height: 18px; }
.$button:hover { transform: translateY(-2px); }
.$button.primary { background: var(--primary); color: var(--on-primary); }
.$button.primary:hover { background: var(--primary-strong); color: var(--on-primary); box-shadow: var(--shadow-md); }
.$button.accent { background: var(--accent); color: var(--on-accent); }
.$button.accent:hover { background: var(--accent-strong); color: var(--on-accent); box-shadow: var(--shadow-md); }
.$button.glass { background: rgba(255, 255, 255, 0.14); color: #ffffff; border-color: rgba(255, 255, 255, 0.62); -webkit-backdrop-filter: blur(6px); backdrop-filter: blur(6px); }
.$button.glass:hover { background: rgba(255, 255, 255, 0.24); color: #ffffff; }
.$button.outline { background: var(--surface); color: var(--primary); border-color: var(--line); }
.$button.outline:hover { border-color: var(--primary); color: var(--primary); }
.$button.large { padding: 18px 28px; font-size: 1rem; }
.$button.full { width: 100%; }
.actions { display: flex; flex-wrap: wrap; gap: 16px; margin-top: 32px; }

/* Первый экран */
.$hero {
  position: relative; isolation: isolate; color: #ffffff; display: flex; flex-direction: column;
  justify-content: flex-end; min-height: 620px; min-height: max(620px, min(84vh, 860px));
}
.hero-art { position: absolute; inset: 0; width: 100%; height: 100%; object-fit: cover; object-position: 72% 50%; z-index: -2; }
.hero-scrim {
  position: absolute; inset: 0; z-index: -1;
  background: linear-gradient(90deg, rgba(8, 14, 28, 0.8) 0%, rgba(8, 14, 28, 0.5) 42%, rgba(8, 14, 28, 0.06) 74%),
    linear-gradient(0deg, rgba(8, 14, 28, 0.5) 0%, rgba(8, 14, 28, 0) 40%);
}
.hero-center .hero-scrim { background: linear-gradient(0deg, rgba(8, 14, 28, 0.66), rgba(8, 14, 28, 0.36)); }
.hero-inner { padding-top: 112px; padding-bottom: 56px; }
.$hero h1 { font-size: clamp(2.5rem, 5.4vw, 4rem); line-height: 1.04; max-width: 15ch; color: #ffffff; text-shadow: 0 2px 30px rgba(0, 0, 0, 0.3); }
.hero-lead { font-size: clamp(1.0625rem, 1.5vw, 1.25rem); max-width: 34em; margin: 24px 0 0; color: rgba(255, 255, 255, 0.93); }
.hero-center .hero-inner { text-align: center; }
.hero-center h1, .hero-center .hero-lead { margin-left: auto; margin-right: auto; }
.hero-center .actions { justify-content: center; }
.eyebrow { font-size: 0.8125rem; font-weight: 700; letter-spacing: 0.14em; text-transform: uppercase; color: var(--accent-ink); margin: 0 0 12px; }
.$hero .eyebrow { color: #ffffff; display: inline-flex; align-items: center; gap: 12px; margin-bottom: 20px; }
.$hero .eyebrow::before { content: ""; width: 32px; height: 2px; background: var(--accent); flex: none; }
.hero-center .eyebrow::before { display: none; }
.hero-home { margin-bottom: 88px; }
.hero-search { position: relative; z-index: 2; margin-bottom: -56px; }
.search-card {
  background: var(--surface); color: var(--ink); border-radius: var(--radius-lg); box-shadow: var(--shadow-lg);
  padding: 12px; display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)) auto; align-items: center;
}
.search-field { display: flex; align-items: center; gap: 14px; padding: 12px 20px; border-right: 1px solid var(--line); min-width: 0; }
.search-field > div { min-width: 0; flex: 1; }
.search-field .icon { color: var(--primary); width: 24px; height: 24px; }
.search-field label { display: block; font-size: 0.75rem; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); }
.search-field select { border: 0; border-radius: 6px; padding: 2px 28px 2px 0; background-color: transparent; background-position: right 2px center; font-weight: 700; font-size: 1.0625rem; }
.search-field select:focus { box-shadow: none; outline: 2px solid var(--ring); outline-offset: 2px; }
.search-go { margin-left: 12px; }
.hero-page { min-height: 440px; }
.hero-page .hero-inner { padding-top: 96px; padding-bottom: 56px; }
.hero-page h1 { max-width: none; }
.hero-page .hero-scrim { background: linear-gradient(0deg, rgba(8, 14, 28, 0.78), rgba(8, 14, 28, 0.14) 72%); }
.hero-page .$crumbs, .hero-page .$crumbs a { color: rgba(255, 255, 255, 0.86); }

/* Разделы */
.$section { padding: 96px 0; }
.$section.tinted { background: var(--tint); }
.$section.compact { padding: 56px 0 96px; }
.$section.pull { padding-top: 0; }
.section-head { display: flex; justify-content: space-between; align-items: flex-end; gap: 32px; margin-bottom: 48px; }
.section-head.center { flex-direction: column; align-items: center; text-align: center; }
.section-head.center .$note { margin-left: auto; margin-right: auto; }
.$note { color: var(--muted); max-width: 60ch; }
.section-head .$note { margin: 16px 0 0; font-size: 1.125rem; }
.more { display: inline-flex; align-items: center; gap: 8px; font-weight: 700; white-space: nowrap; }
.more .icon { width: 18px; height: 18px; transition: transform var(--speed) var(--ease); }
.more:hover .icon { transform: translateX(4px); }

/* Направления */
.dest-grid { list-style: none; margin: 0; padding: 0; display: grid; gap: 24px; grid-template-columns: repeat(4, minmax(0, 1fr)); grid-auto-rows: 264px; }
.dest-grid.bento .dest-card:first-child { grid-column: span 2; grid-row: span 2; }
.dest-grid.trio { grid-template-columns: repeat(3, minmax(0, 1fr)); grid-auto-rows: 340px; }
.dest-grid.all { grid-template-columns: repeat(3, minmax(0, 1fr)); grid-auto-rows: 320px; }
.dest-card a {
  position: relative; display: block; height: 100%; border-radius: var(--radius-lg); overflow: hidden; color: #ffffff;
  box-shadow: var(--shadow-sm); isolation: isolate; transition: box-shadow var(--speed) var(--ease), transform var(--speed) var(--ease);
}
.dest-card img { position: absolute; inset: 0; width: 100%; height: 100%; object-fit: cover; z-index: -2; transition: transform 0.6s var(--ease); }
.dest-shade { position: absolute; inset: 0; z-index: -1; background: linear-gradient(0deg, rgba(8, 14, 28, 0.76) 0%, rgba(8, 14, 28, 0.1) 58%, rgba(8, 14, 28, 0) 100%); }
.dest-text { position: absolute; left: 24px; right: 24px; bottom: 22px; display: grid; gap: 4px; }
.dest-text strong { font-family: var(--head); font-weight: $head_weight; letter-spacing: $head_spacing; font-size: 1.5rem; line-height: 1.15; }
.dest-grid.bento .dest-card:first-child .dest-text strong { font-size: 2.25rem; }
.dest-text em { font-style: normal; font-size: 0.9375rem; color: rgba(255, 255, 255, 0.9); }
.dest-count { position: absolute; top: 16px; left: 16px; background: rgba(255, 255, 255, 0.94); color: var(--ink); font-size: 0.8125rem; font-weight: 700; padding: 6px 12px; border-radius: 999px; }
.dest-card a:hover { transform: translateY(-4px); box-shadow: var(--shadow-md); color: #ffffff; }
.dest-card a:hover img { transform: scale(1.05); }

/* Карточки туров */
.$grid { list-style: none; margin: 0; padding: 0; display: grid; gap: 32px 24px; grid-template-columns: repeat(3, minmax(0, 1fr)); }
.$card {
  background: var(--surface); border-radius: var(--radius-lg); box-shadow: var(--shadow-sm); overflow: hidden;
  border: 1px solid $card_border; transition: transform var(--speed) var(--ease), box-shadow var(--speed) var(--ease);
}
.$card:hover { transform: translateY(-6px); box-shadow: var(--shadow-md); }
.$card > a { display: flex; flex-direction: column; height: 100%; color: inherit; }
.thumb { position: relative; display: block; aspect-ratio: 16 / 10; overflow: hidden; }
.thumb img { width: 100%; height: 100%; object-fit: cover; transition: transform 0.6s var(--ease); }
.$card:hover .thumb img { transform: scale(1.05); }
.chip { display: inline-flex; align-items: center; background: rgba(255, 255, 255, 0.95); color: var(--ink); font-size: 0.75rem; font-weight: 700; letter-spacing: 0.04em; padding: 6px 12px; border-radius: 999px; }
.thumb .chip { position: absolute; left: 16px; top: 16px; box-shadow: var(--shadow-sm); }
.chip.solid { background: var(--surface); color: var(--primary); border: 1px solid var(--line); }
.tour-body { display: flex; flex-direction: column; gap: 8px; padding: 20px 24px 24px; flex: 1; }
.place { display: inline-flex; align-items: center; gap: 6px; font-size: 0.8125rem; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; color: var(--accent-ink); }
.place .icon { width: 15px; height: 15px; }
.tour-title { font-size: 1.3125rem; line-height: 1.25; color: var(--ink); }
.tour-meta { color: var(--muted); font-size: 0.9375rem; }
.tour-foot { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-top: auto; padding-top: 16px; border-top: 1px solid var(--line); }
.price { font-family: var(--head); font-weight: $head_weight; font-size: 1.375rem; color: var(--ink); white-space: nowrap; }
.price small { font-family: var(--body); font-weight: 500; font-size: 0.8125rem; color: var(--muted); }
.go { width: 40px; height: 40px; border-radius: 50%; display: grid; place-items: center; background: var(--tint); color: var(--primary); transition: background var(--speed) var(--ease), color var(--speed) var(--ease), transform var(--speed) var(--ease); }
.go .icon { width: 18px; height: 18px; }
.$card:hover .go { background: var(--primary); color: var(--on-primary); transform: translateX(2px); }

/* Преимущества, шаги, призыв */
.feature-grid { list-style: none; margin: 0; padding: 0; display: grid; gap: 32px; grid-template-columns: repeat(4, minmax(0, 1fr)); }
.$feature { display: grid; gap: 10px; align-content: start; }
.icon-badge { width: 56px; height: 56px; border-radius: 16px; display: grid; place-items: center; background: var(--tint); color: var(--primary); margin-bottom: 8px; }
.icon-badge .icon { width: 26px; height: 26px; }
.tinted .icon-badge { background: var(--surface); box-shadow: var(--shadow-sm); }
.$feature p { color: var(--muted); margin: 0; font-size: 1rem; }
.steps { list-style: none; margin: 0; padding: 0; display: grid; gap: 32px; grid-template-columns: repeat(4, minmax(0, 1fr)); }
.steps li { position: relative; padding-top: 72px; }
.step-num { position: absolute; top: 0; left: 0; width: 48px; height: 48px; border-radius: 50%; display: grid; place-items: center; background: var(--primary); color: var(--on-primary); font-family: var(--head); font-weight: 700; font-size: 1.125rem; }
.steps li::before { content: ""; position: absolute; top: 23px; left: 64px; right: -16px; border-top: 2px dashed var(--line); }
.steps li:last-child::before { display: none; }
.steps h3 { margin-bottom: 8px; }
.steps p { color: var(--muted); margin: 0; font-size: 1rem; }
.cta-band {
  position: relative; overflow: hidden; isolation: isolate; display: flex; align-items: center; justify-content: space-between;
  gap: 32px; flex-wrap: wrap; background: var(--primary); color: var(--on-primary); border-radius: calc(var(--radius-lg) + 8px); padding: 64px;
}
.cta-band::before, .cta-band::after { content: ""; position: absolute; border-radius: 50%; border: 2px solid rgba(255, 255, 255, 0.12); z-index: -1; }
.cta-band::before { width: 420px; height: 420px; right: -120px; top: -210px; }
.cta-band::after { width: 260px; height: 260px; right: 140px; bottom: -180px; }
.cta-band h2 { color: inherit; }
.cta-band p { margin: 12px 0 0; opacity: 0.88; max-width: 46ch; font-size: 1.125rem; }

/* Подвал */
.$footer { background: var(--deep); color: var(--deep-soft); padding: 80px 0 32px; font-size: 0.9375rem; }
.foot-grid { display: grid; gap: 48px 32px; grid-template-columns: 1.7fr 1fr 1fr 1fr 1.6fr; }
.$footer h3 { font-family: var(--body); font-size: 0.8125rem; font-weight: 700; letter-spacing: 0.12em; text-transform: uppercase; color: #ffffff; margin-bottom: 16px; }
.$footer ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 10px; }
.$footer a { color: var(--deep-soft); }
.$footer a:hover { color: #ffffff; }
.foot-brand p { margin: 16px 0 0; max-width: 30ch; }
.foot-contact li { display: flex; gap: 10px; align-items: flex-start; }
.foot-contact .icon { width: 18px; height: 18px; margin-top: 3px; color: #ffffff; opacity: 0.7; }
.foot-bottom { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px 32px; border-top: 1px solid rgba(255, 255, 255, 0.12); margin-top: 56px; padding-top: 24px; }
.foot-links { display: flex; flex-wrap: wrap; gap: 8px 24px; }
.foot-note { margin: 16px 0 0; font-size: 0.8125rem; }

/* Заголовок внутренних страниц */
.page-head { position: relative; overflow: hidden; isolation: isolate; background: var(--tint); padding: 56px 0 64px; }
.page-head::before { content: ""; position: absolute; z-index: -1; width: 520px; height: 520px; border-radius: 50%; right: -140px; top: -280px; background: var(--surface); opacity: 0.65; }
.page-head.deep { padding-bottom: 112px; }
.page-head h1 { max-width: 22ch; }
.page-head .lead { font-size: 1.1875rem; margin: 16px 0 0; max-width: 60ch; color: var(--muted); }
.title-row { display: flex; flex-wrap: wrap; align-items: center; gap: 16px; }
.page-head .place { margin-top: 16px; font-size: 0.875rem; }
.$crumbs { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; font-size: 0.875rem; color: var(--muted); margin-bottom: 20px; }
.$crumbs a { color: var(--muted); }
.$crumbs a:hover { color: var(--primary); }
.$crumbs .sep { opacity: 0.5; }

/* Поля и фильтр */
input, select, textarea {
  font: inherit; color: var(--ink); background-color: var(--surface); border: 1.5px solid var(--line); border-radius: 10px;
  padding: 12px 14px; width: 100%; transition: border-color var(--speed) var(--ease), box-shadow var(--speed) var(--ease);
}
select {
  -webkit-appearance: none; appearance: none; padding-right: 40px; background-repeat: no-repeat; background-position: right 12px center; background-size: 18px;
  background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%2364748b' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M6 9l6 6 6-6'/%3E%3C/svg%3E");
}
textarea { resize: vertical; min-height: 120px; }
input:focus, select:focus, textarea:focus { outline: none; border-color: var(--primary); box-shadow: 0 0 0 4px var(--ring); }
input::placeholder, textarea::placeholder { color: var(--muted); opacity: 0.8; }
.$filters { position: relative; z-index: 2; display: grid; grid-template-columns: 1.4fr 1fr 1fr 1fr 1fr; gap: 16px; padding: 20px; margin-top: -56px; background: var(--surface); border-radius: var(--radius-lg); box-shadow: var(--shadow-md); border: 1px solid var(--line); }
.$filters label { display: block; font-size: 0.75rem; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); margin-bottom: 6px; }
.result-count { margin: 32px 0 24px; font-weight: 700; color: var(--muted); }
.empty { padding: 48px 24px; text-align: center; background: var(--tint); border-radius: var(--radius-lg); color: var(--muted); margin: 0 0 24px; }

/* Страница тура */
.tour-layout { display: grid; grid-template-columns: minmax(0, 1fr) 368px; gap: 56px; align-items: start; }
.tour-art { width: 100%; aspect-ratio: 16 / 9; object-fit: cover; border-radius: var(--radius-lg); box-shadow: var(--shadow-md); }
.tour-main h2 { font-size: 1.75rem; margin: 48px 0 16px; }
.tour-main > p { font-size: 1.125rem; max-width: 68ch; }
.outline { list-style: none; margin: 0; padding: 0; }
.outline li { display: grid; grid-template-columns: 104px minmax(0, 1fr); gap: 24px; }
.outline .when { font-weight: 700; font-size: 0.8125rem; letter-spacing: 0.08em; text-transform: uppercase; color: var(--accent-ink); padding-top: 4px; }
.outline li > div { position: relative; padding: 0 0 32px 32px; border-left: 2px solid var(--line); }
.outline li > div::before { content: ""; position: absolute; left: -9px; top: 4px; width: 16px; height: 16px; border-radius: 50%; background: var(--surface); border: 4px solid var(--primary); }
.outline li:last-child > div { border-left-color: transparent; padding-bottom: 0; }
.outline h3 { margin-bottom: 6px; }
.outline p { margin: 0; color: var(--muted); }
.ticks { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px 32px; }
.ticks li { display: flex; gap: 12px; align-items: flex-start; }
.ticks .icon { width: 24px; height: 24px; padding: 5px; border-radius: 50%; background: var(--tint); color: var(--primary); margin-top: 2px; }
.callout { margin: 32px 0 0; padding: 20px 24px; background: var(--tint); border-radius: var(--radius); border-left: 4px solid var(--accent); }
.tour-side { position: sticky; top: 104px; }
.book-card { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg); box-shadow: var(--shadow-md); padding: 28px; }
.book-from { margin: 0; font-size: 0.8125rem; font-weight: 700; letter-spacing: 0.1em; text-transform: uppercase; color: var(--muted); }
.book-price { margin: 4px 0 20px; font-family: var(--head); font-weight: $head_weight; font-size: 2.5rem; line-height: 1.1; }
.book-price small { font-family: var(--body); font-size: 0.9375rem; font-weight: 500; color: var(--muted); }
.$meta { display: grid; grid-template-columns: auto 1fr; gap: 12px 16px; margin: 0 0 24px; padding: 20px 0; border-top: 1px solid var(--line); border-bottom: 1px solid var(--line); font-size: 0.9375rem; }
.$meta dt { color: var(--muted); }
.$meta dd { margin: 0; text-align: right; font-weight: 700; }
.fine { font-size: 0.8125rem; color: var(--muted); margin: 16px 0 0; }
.pager { display: flex; justify-content: space-between; gap: 16px; margin-top: 56px; padding-top: 24px; border-top: 1px solid var(--line); }
.pager a { display: inline-flex; align-items: center; gap: 8px; font-weight: 700; }
.pager .icon { width: 18px; height: 18px; }
.pager .back .icon { transform: rotate(180deg); }

/* Формы */
.form-card { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg); box-shadow: var(--shadow-md); padding: 40px; }
.form-card h2 { font-size: 1.5rem; margin-bottom: 24px; }
.$form { display: grid; gap: 20px; }
.$field label { display: block; font-size: 0.875rem; font-weight: 700; margin-bottom: 8px; }
.req { color: var(--accent-ink); }
.pair { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 20px; }
.field-error { color: #b42318; font-size: 0.8125rem; font-weight: 600; margin-top: 6px; }
.field-error:empty { display: none; }
[aria-invalid="true"] { border-color: #d92d20; }
[aria-invalid="true"]:focus { border-color: #d92d20; box-shadow: 0 0 0 4px rgba(217, 45, 32, 0.18); }
.form-msg { padding: 14px 16px; border-radius: 10px; background: #fef3f2; color: #b42318; border: 1px solid #fecdca; font-size: 0.9375rem; font-weight: 600; }
.form-msg.ok { background: var(--tint); color: var(--primary); border-color: var(--line); }
.form-links { display: flex; flex-wrap: wrap; gap: 8px 20px; justify-content: space-between; font-size: 0.9375rem; color: var(--muted); margin: 0; }
.form-links a { font-weight: 700; }
.auth { display: grid; grid-template-columns: 1.05fr 1fr; min-height: calc(100vh - 77px); }
.auth-art { position: relative; isolation: isolate; overflow: hidden; display: flex; align-items: flex-end; padding: 56px; color: #ffffff; }
.auth-art img { position: absolute; inset: 0; width: 100%; height: 100%; object-fit: cover; z-index: -2; }
.auth-art::after { content: ""; position: absolute; inset: 0; z-index: -1; background: linear-gradient(0deg, rgba(8, 14, 28, 0.74), rgba(8, 14, 28, 0.08) 62%); }
.auth-quote { font-family: var(--head); font-weight: $head_weight; letter-spacing: $head_spacing; font-size: clamp(1.75rem, 3vw, 2.5rem); line-height: 1.15; max-width: 14ch; margin: 0; }
.auth-panel { display: grid; place-items: center; padding: 56px 24px; }
.auth-panel .form-card { width: 100%; max-width: 460px; }
.auth-panel h1 { font-size: 2rem; margin-bottom: 8px; }
.auth-panel .lead { color: var(--muted); margin-bottom: 28px; }

/* Вопросы, тексты, контакты, услуги */
.faq-layout { display: grid; grid-template-columns: 320px minmax(0, 1fr); gap: 64px; align-items: start; }
.faq-aside { position: sticky; top: 108px; background: var(--tint); border-radius: var(--radius-lg); padding: 32px; }
.faq-aside h2 { font-size: 1.5rem; margin-bottom: 12px; }
.faq-aside p { color: var(--muted); margin-bottom: 24px; }
.faq-list { display: grid; gap: 12px; }
details.faq { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); transition: box-shadow var(--speed) var(--ease), border-color var(--speed) var(--ease); }
details.faq[open] { box-shadow: var(--shadow-md); border-color: transparent; }
details.faq > summary { list-style: none; cursor: pointer; display: flex; justify-content: space-between; align-items: center; gap: 16px; padding: 20px 24px; font-weight: 700; font-size: 1.0625rem; }
details.faq > summary::-webkit-details-marker { display: none; }
details.faq > summary .icon { color: var(--primary); transition: transform var(--speed) var(--ease); }
details.faq[open] > summary .icon { transform: rotate(180deg); }
details.faq .answer { padding: 0 24px 22px; color: var(--muted); max-width: 70ch; }
.prose { max-width: 72ch; }
.prose h2 { font-size: 1.5rem; margin: 40px 0 12px; }
.prose p { font-size: 1.0625rem; }
.prose .updated { color: var(--muted); font-size: 0.9375rem; margin-bottom: 8px; }
.split { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 64px; align-items: center; }
.split img { width: 100%; aspect-ratio: 4 / 3; object-fit: cover; border-radius: var(--radius-lg); box-shadow: var(--shadow-md); }
.split.top { align-items: start; grid-template-columns: minmax(0, 1.5fr) minmax(0, 1fr); }
.prose-lg p { font-size: 1.1875rem; }
.prose-lg .eyebrow { font-size: 0.8125rem; }
.prose-lg h2 { margin-bottom: 20px; }
.hero-page .hero-art { object-position: 50% 40%; }
.glance { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg); box-shadow: var(--shadow-sm); padding: 28px; }
.glance h2 { font-size: 1.25rem; }
.glance .$meta { margin: 16px 0 24px; }
.info-grid { list-style: none; margin: 0; padding: 0; display: grid; gap: 24px; grid-template-columns: repeat(3, minmax(0, 1fr)); }
.info-card { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg); padding: 28px; display: grid; gap: 10px; align-content: start; transition: transform var(--speed) var(--ease), box-shadow var(--speed) var(--ease); }
.info-card:hover { transform: translateY(-4px); box-shadow: var(--shadow-md); }
.info-card p { color: var(--muted); margin: 0; font-size: 1rem; }
.contact-layout { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.1fr); gap: 48px; align-items: start; }
.info-list { list-style: none; margin: 0 0 32px; padding: 0; display: grid; gap: 20px; }
.info-list li { display: flex; gap: 16px; align-items: center; }
.info-list .icon-badge { width: 48px; height: 48px; border-radius: 14px; margin: 0; flex: none; }
.info-list .icon-badge .icon { width: 22px; height: 22px; }
.info-list strong { display: block; font-size: 0.75rem; letter-spacing: 0.1em; text-transform: uppercase; color: var(--muted); }
.info-list span, .info-list a { font-weight: 700; color: var(--ink); }
.office-map { width: 100%; height: auto; border-radius: var(--radius-lg); border: 1px solid var(--line); }
.notfound { text-align: center; padding: 88px 0 120px; }
.notfound .code { font-family: var(--head); font-weight: $head_weight; font-size: clamp(6rem, 18vw, 11rem); line-height: 1; color: var(--primary); opacity: 0.16; margin: 0 0 8px; }
.notfound p { color: var(--muted); max-width: 46ch; margin: 16px auto 0; font-size: 1.125rem; }
.notfound .actions { justify-content: center; }

/* Движение: только короткие переходы при наведении. Появление содержимого не
   анимируется: текст первого экрана не должен зависеть от того, запустилась ли
   анимация. */
@media (prefers-reduced-motion: reduce) {
  html { scroll-behavior: auto; }
  *, *::before, *::after { animation: none !important; transition: none !important; }
}

/* Планшет и телефон */
@media (max-width: 1100px) {
  .$nav { gap: 20px; }
  .feature-grid, .steps { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .steps li::before { display: none; }
  .foot-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .foot-brand { grid-column: 1 / -1; }
  .tour-layout { grid-template-columns: minmax(0, 1fr); gap: 40px; }
  .tour-side { position: static; }
  .dest-grid, .dest-grid.all { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .dest-grid.trio { grid-template-columns: repeat(3, minmax(0, 1fr)); grid-auto-rows: 300px; }
  .dest-grid.bento .dest-card:first-child { grid-column: span 2; grid-row: span 1; }
  .$filters { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .$filters .wide { grid-column: 1 / -1; }
}
@media (max-width: 980px) {
  .$nav, .signin { display: none; }
  .$menu { display: block; }
  .bar { gap: 16px; justify-content: space-between; }
  .$grid, .info-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .search-card { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 4px; }
  .search-field:nth-child(2) { border-right: 0; }
  .search-go { margin: 8px; grid-column: auto; }
  .auth { grid-template-columns: minmax(0, 1fr); min-height: 0; }
  .auth-art { display: none; }
  .faq-layout, .contact-layout, .split, .split.top { grid-template-columns: minmax(0, 1fr); gap: 40px; }
  .faq-aside { position: static; }
}
@media (max-width: 640px) {
  body { font-size: 1rem; }
  .$wrap { padding: 0 20px; }
  .$section { padding: 64px 0; }
  .$section.compact { padding: 40px 0 64px; }
  .$section.pull { padding-top: 0; }
  .section-head { flex-direction: column; align-items: flex-start; margin-bottom: 32px; gap: 16px; }
  .bar { min-height: 68px; }
  .bar-end .$button { display: none; }
  .wm-a { font-size: 1.25rem; }
  .$hero { min-height: 560px; }
  .hero-inner { padding-top: 72px; padding-bottom: 40px; }
  .hero-art { object-position: 78% 50%; }
  .hero-scrim { background: linear-gradient(0deg, rgba(8, 14, 28, 0.82) 0%, rgba(8, 14, 28, 0.5) 60%, rgba(8, 14, 28, 0.3) 100%); }
  .actions { gap: 12px; }
  .actions .$button { width: 100%; }
  .hero-home { margin-bottom: 232px; }
  .hero-search { margin-bottom: -208px; }
  .search-card { grid-template-columns: minmax(0, 1fr); padding: 8px; gap: 0; }
  .search-field { border-right: 0; border-bottom: 1px solid var(--line); padding: 12px 14px; }
  .search-go { margin: 12px 4px 4px; width: auto; }
  .hero-page { min-height: 340px; }
  .$grid, .info-grid, .feature-grid, .steps, .dest-grid, .dest-grid.trio, .dest-grid.all { grid-template-columns: minmax(0, 1fr); }
  .dest-grid, .dest-grid.trio, .dest-grid.all { grid-auto-rows: 232px; }
  .dest-grid.bento .dest-card:first-child { grid-column: auto; }
  .dest-grid.bento .dest-card:first-child .dest-text strong { font-size: 1.75rem; }
  .steps li { padding-top: 0; padding-left: 68px; min-height: 48px; }
  .cta-band { padding: 40px 28px; }
  .cta-band .$button { width: 100%; }
  .foot-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 40px 24px; }
  .foot-contact { grid-column: 1 / -1; }
  .$filters { grid-template-columns: minmax(0, 1fr); margin-top: -40px; }
  .page-head { padding: 40px 0 48px; }
  .page-head.deep { padding-bottom: 88px; }
  .ticks, .pair { grid-template-columns: minmax(0, 1fr); }
  .outline li { grid-template-columns: minmax(0, 1fr); gap: 8px; }
  .outline li > div { padding-left: 24px; }
  .form-card { padding: 28px 20px; }
  .book-price { font-size: 2.125rem; }
  .auth-panel { padding: 40px 20px; }
}
""")

# Имена в сценарии и первая строка у каждой установки свои: иначе один и тот же
# файл с одним и тем же хешем в имени лежал бы на всех FRONT. Сценарий НИЧЕГО не
# передаёт: в нём нет сетевых вызовов, а значения полей никуда не сохраняются.
# Подстановка - простым replace по меткам, а не string.Template: в коде много
# литеральных $ (например, конец регулярного выражения).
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
  function note(input, text) {
    var holder = input.parentNode.querySelector(".field-error");
    if (text) { input.setAttribute("aria-invalid", "true"); } else { input.removeAttribute("aria-invalid"); }
    if (holder) { holder.textContent = text || ""; }
  }
  var mail = /^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$/;
  function check(form) {
    var fields = form.querySelectorAll("input, textarea");
    var good = true;
    for (var i = 0; i < fields.length; i++) {
      var field = fields[i];
      note(field, "");
      if (field.hasAttribute("data-required") && !field.value.trim()) {
        note(field, field.getAttribute("data-msg-required")); good = false; continue;
      }
      if (field.type === "email" && field.value && !mail.test(field.value)) {
        note(field, field.getAttribute("data-msg-email")); good = false;
      }
    }
    return good;
  }
  var forms = __DOC__.querySelectorAll("form[data-form]");
  for (var f = 0; f < forms.length; f++) {
    (function (form) {
      form.addEventListener("submit", function (event) {
        event.preventDefault();
        message(form, check(form));
      });
    })(forms[f]);
  }

  var params = {};
  var raw = window.location.hash.replace(/^#/, "").split("&");
  for (var p = 0; p < raw.length; p++) {
    var pair = raw[p].split("=");
    if (pair.length === 2) { try { params[pair[0]] = decodeURIComponent(pair[1]); } catch (error) { params[pair[0]] = ""; } }
  }

  var box = __DOC__.querySelector("[data-filter]");
  if (box) {
    var items = [].slice.call(box.querySelectorAll("[data-item]"));
    var parent = items.length ? items[0].parentNode : null;
    var order = items.slice();
    var number = function (el, name) { return parseInt(el.getAttribute(name), 10) || 0; };
    var control = function (role) { return box.querySelector('[data-control="' + role + '"]'); };
    var value = function (role) { var el = control(role); return el ? el.value : ""; };
    var fits = function (nights, length) {
      if (length === "short") { return nights <= 5; }
      if (length === "medium") { return nights >= 6 && nights <= 9; }
      if (length === "long") { return nights >= 10; }
      return true;
    };
    var apply = function () {
      var q = value("q").toLowerCase().trim();
      var dest = value("dest");
      var type = value("type");
      var length = value("len");
      var sort = value("sort");
      var list = order.slice();
      if (sort === "price-up") { list.sort(function (a, b) { return number(a, "data-price") - number(b, "data-price"); }); }
      else if (sort === "price-down") { list.sort(function (a, b) { return number(b, "data-price") - number(a, "data-price"); }); }
      var shown = 0;
      for (var j = 0; j < list.length; j++) {
        var it = list[j];
        var ok = (!dest || it.getAttribute("data-dest") === dest) &&
                 (!type || it.getAttribute("data-type") === type) &&
                 fits(number(it, "data-nights"), length) &&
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
    var roles = ["dest", "type", "len"];
    for (var r = 0; r < roles.length; r++) {
      var target = control(roles[r]);
      if (target && params[roles[r]] && target.querySelector('option[value="' + params[roles[r]].replace(/[^a-z0-9-]/g, "") + '"]')) {
        target.value = params[roles[r]];
      }
    }
    var controls = box.querySelectorAll("[data-control]");
    for (var c = 0; c < controls.length; c++) {
      controls[c].addEventListener("input", apply);
      controls[c].addEventListener("change", apply);
    }
    apply();
  }

  var finder = __DOC__.querySelector("[data-hero-search]");
  if (finder) {
    var go = finder.querySelector("[data-go]");
    var base = go ? go.getAttribute("href") : "";
    var refresh = function () {
      var parts = [];
      var selects = finder.querySelectorAll("select[data-key]");
      for (var s = 0; s < selects.length; s++) {
        if (selects[s].value) { parts.push(selects[s].getAttribute("data-key") + "=" + encodeURIComponent(selects[s].value)); }
      }
      if (go) { go.setAttribute("href", base + (parts.length ? "#" + parts.join("&") : "")); }
    };
    finder.addEventListener("change", refresh);
    refresh();
  }

  var menus = __DOC__.querySelectorAll("details[data-menu]");
  __DOC__.addEventListener("click", function (event) {
    for (var m = 0; m < menus.length; m++) {
      if (menus[m].open && !menus[m].contains(event.target)) { menus[m].open = false; }
    }
  });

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
    language = raw.get("language", "en")
    if language not in TEXT:
        raise SiteError("language: поддерживаются en и ru")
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
            tours=rng.choice(("tours", "offers", "packages", "trips", "holidays")),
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
        if not any(conflicts(name, config.reserved) for name in urls.top_level()):
            return urls
    raise SiteError("не удалось подобрать адреса сайта, не пересекающиеся с путём XHTTP")


# --- эмблема ----------------------------------------------------------------
#
# Знак компании задан фигурами в единичном квадрате. Из одного описания
# получаются и SVG (шапка, подвал, значок сайта), и PNG/ICO (значок и
# apple-touch-icon) - поэтому они совпадают. Последнее число фигуры: 1 - знак,
# 2 - акцент.

EMBLEMS = {
    "peak": (
        ("poly", ((0.16, 0.74), (0.42, 0.36), (0.68, 0.74)), 1),
        ("poly", ((0.46, 0.74), (0.65, 0.47), (0.84, 0.74)), 1),
        ("disc", (0.7, 0.3), 0.085, 2),
    ),
    "sail": (
        ("poly", ((0.5, 0.2), (0.5, 0.6), (0.76, 0.6)), 1),
        ("poly", ((0.45, 0.3), (0.45, 0.6), (0.27, 0.6)), 2),
        ("poly", ((0.22, 0.66), (0.78, 0.66), (0.72, 0.76), (0.28, 0.76)), 1),
    ),
    "compass": (
        ("ring", (0.5, 0.5), 0.29, 0.335, 1),
        ("poly", ((0.5, 0.25), (0.575, 0.5), (0.425, 0.5)), 2),
        ("poly", ((0.425, 0.5), (0.575, 0.5), (0.5, 0.75)), 1),
    ),
    "horizon": (
        ("half", (0.5, 0.55), 0.2, 2),
        ("bar", (0.22, 0.64), (0.78, 0.64), 0.05, 1),
        ("bar", (0.32, 0.75), (0.68, 0.75), 0.05, 1),
    ),
    "sunrise": (
        ("disc", (0.5, 0.5), 0.15, 2),
        ("rays", (0.5, 0.5), 0.23, 0.34, 8, 0.05, 1),
    ),
}


def _rays(shape: tuple) -> list[tuple[tuple[float, float], tuple[float, float]]]:
    _, (cx, cy), inner, outer, count, _, _ = shape
    lines = []
    for index in range(count):
        angle = math.tau * index / count
        dx, dy = math.cos(angle), math.sin(angle)
        lines.append(((cx + dx * inner, cy + dy * inner), (cx + dx * outer, cy + dy * outer)))
    return lines


def _segment_distance(u: float, v: float, a: tuple[float, float], b: tuple[float, float]) -> float:
    dx, dy = b[0] - a[0], b[1] - a[1]
    length = dx * dx + dy * dy
    share = 0.0 if length == 0 else max(0.0, min(1.0, ((u - a[0]) * dx + (v - a[1]) * dy) / length))
    return math.hypot(u - a[0] - dx * share, v - a[1] - dy * share)


def _in_polygon(points: tuple, u: float, v: float) -> bool:
    sign = 0
    for index, (ax, ay) in enumerate(points):
        bx, by = points[(index + 1) % len(points)]
        cross = (bx - ax) * (v - ay) - (by - ay) * (u - ax)
        if cross == 0:
            continue
        current = 1 if cross > 0 else -1
        if sign and current != sign:
            return False
        sign = current
    return True


# Лучи разворачиваются в отрезки один раз: значок рисуется по точкам, и считать
# их заново для каждой точки было бы самой медленной частью сборки.
_EMBLEM_RAYS = {
    motif: {index: _rays(shape) for index, shape in enumerate(shapes) if shape[0] == "rays"}
    for motif, shapes in EMBLEMS.items()
}


def emblem_class(motif: str, u: float, v: float) -> int:
    """Чем закрашена точка значка: 0 - фон, 1 - знак, 2 - акцент."""
    if not (0.12 < u < 0.88 and 0.12 < v < 0.88):
        return 0
    found = 0
    for index, shape in enumerate(EMBLEMS[motif]):
        kind = shape[0]
        if kind == "poly":
            inside = _in_polygon(shape[1], u, v)
        elif kind == "disc":
            inside = math.hypot(u - shape[1][0], v - shape[1][1]) <= shape[2]
        elif kind == "ring":
            inside = shape[2] <= math.hypot(u - shape[1][0], v - shape[1][1]) <= shape[3]
        elif kind == "half":
            inside = v <= shape[1][1] and math.hypot(u - shape[1][0], v - shape[1][1]) <= shape[2]
        elif kind == "bar":
            inside = _segment_distance(u, v, shape[1], shape[2]) <= shape[3] / 2
        else:
            distance = math.hypot(u - shape[1][0], v - shape[1][1])
            inside = shape[2] - shape[5] <= distance <= shape[3] + shape[5] and any(
                _segment_distance(u, v, a, b) <= shape[5] / 2 for a, b in _EMBLEM_RAYS[motif][index]
            )
        if inside:
            found = shape[-1]
    return found


def emblem_shapes(motif: str, mark: str, accent: str, size: float = 48) -> str:
    """Фигуры знака в SVG для квадрата size x size."""
    colors = {1: mark, 2: accent}

    def at(point: tuple[float, float]) -> str:
        return f"{num(point[0] * size)},{num(point[1] * size)}"

    def line(a: tuple[float, float], b: tuple[float, float], width: float, color: str) -> str:
        return (
            f'<path d="M{at(a)}L{at(b)}" fill="none" stroke="{color}" stroke-width="{num(width * size)}" '
            'stroke-linecap="round"/>'
        )

    parts = []
    for shape in EMBLEMS[motif]:
        kind, color = shape[0], colors[shape[-1]]
        if kind == "poly":
            parts.append(f'<path d="M{"L".join(at(point) for point in shape[1])}Z" fill="{color}"/>')
        elif kind == "disc":
            parts.append(
                f'<circle cx="{num(shape[1][0] * size)}" cy="{num(shape[1][1] * size)}" '
                f'r="{num(shape[2] * size)}" fill="{color}"/>'
            )
        elif kind == "ring":
            parts.append(
                f'<circle cx="{num(shape[1][0] * size)}" cy="{num(shape[1][1] * size)}" '
                f'r="{num((shape[2] + shape[3]) / 2 * size)}" fill="none" stroke="{color}" '
                f'stroke-width="{num((shape[3] - shape[2]) * size)}"/>'
            )
        elif kind == "half":
            (cx, cy), radius = shape[1], shape[2]
            parts.append(
                f'<path d="M{at((cx - radius, cy))}A{num(radius * size)},{num(radius * size)} 0 0 1 '
                f'{at((cx + radius, cy))}Z" fill="{color}"/>'
            )
        elif kind == "bar":
            parts.append(line(shape[1], shape[2], shape[3], color))
        else:
            parts += [line(a, b, shape[5], color) for a, b in _rays(shape)]
    return "".join(parts)


def emblem_svg(motif: str, ground: str, mark: str, accent: str) -> str:
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48">'
        f'<rect width="48" height="48" rx="11" fill="{ground}"/>{emblem_shapes(motif, mark, accent)}</svg>\n'
    )


def emblem_png(motif: str, ground: str, mark: str, accent: str, size: int, samples: int,
               rounded: bool) -> bytes:
    """PNG RGBA без сторонних библиотек: значок рисуется по точкам со сглаживанием."""
    colors = (rgb(ground), rgb(mark), rgb(accent))
    corner = 11 / 48
    total = samples * samples
    rows = []
    for row in range(size):
        line = bytearray(b"\x00")
        for column in range(size):
            red = green = blue = covered = 0
            for sub_y in range(samples):
                v = (row + (sub_y + 0.5) / samples) / size
                for sub_x in range(samples):
                    u = (column + (sub_x + 0.5) / samples) / size
                    if rounded:
                        dx = max(corner - u, u - (1 - corner), 0.0)
                        dy = max(corner - v, v - (1 - corner), 0.0)
                        if dx * dx + dy * dy > corner * corner:
                            continue
                    color = colors[emblem_class(motif, u, v)]
                    red += color[0]
                    green += color[1]
                    blue += color[2]
                    covered += 1
            if covered:
                line += bytes((red // covered, green // covered, blue // covered, 255 * covered // total))
            else:
                line += b"\x00\x00\x00\x00"
        rows.append(bytes(line))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    return b"".join((
        b"\x89PNG\r\n\x1a\n",
        chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)),
        chunk(b"IDAT", zlib.compress(b"".join(rows), 9)),
        chunk(b"IEND", b""),
    ))


def emblem_ico(motif: str, ground: str, mark: str, accent: str) -> bytes:
    image = emblem_png(motif, ground, mark, accent, 32, 3, True)
    return struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", 32, 32, 0, 0, 1, 32, len(image), 22) + image


# --- облик ------------------------------------------------------------------


@dataclass(frozen=True)
class Skin:
    names: dict
    values: dict
    flag: str
    palette: str
    emblem: str
    hero_align: str
    dest_layout: str


def pick_skin(config: Config) -> Skin:
    rng = Rng(config.seed, "skin")
    names = {role: rng.choice(options) for role, options in CLASS_NAMES.items()}
    palette, primary, accent = rng.choice(PALETTES)
    head, body, weight, spacing = rng.choice(FONT_PAIRS)
    radius = rng.choice((10, 12, 14, 16))
    values = palette_tokens(primary, accent)
    values.update(
        font_head=head, font_body=body, head_weight=weight, head_spacing=spacing,
        radius=radius, radius_lg=radius + 8, btn_radius=rng.choice((999, 999, 10, 12)),
        card_border=rng.choice(("transparent", values["line"])),
    )
    values.update(names)
    return Skin(
        names=names, values=values, flag=rng.choice(("js", "has-js", "ready")), palette=palette,
        emblem=rng.choice(tuple(EMBLEMS)), hero_align="left" if rng.chance(0.7) else "center",
        dest_layout="bento" if rng.chance(0.65) else "trio",
    )


@dataclass
class Dest:
    key: str
    name: str
    name_in: str
    tag: str
    blurb: str
    motif: str
    types: tuple
    slug: str = ""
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
    image: bytes = b""
    included: list = field(default_factory=list)


class Site:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.en = config.language == "en"
        self.text = TEXT[config.language]
        self.urls = pick_urls(config)
        rng = Rng(config.seed, "site")
        root, suffix = rng.choice(BRAND_ROOTS), rng.choice(BRAND_SUFFIXES)
        self.wordmark = (config.title, "") if config.title else (root, suffix)
        self.title = config.title or f"{root} {suffix}"
        self.eyebrow = rng.choice(self.text["eyebrows"])
        self.hero_title, self.hero_lead = rng.choice(self.text["heroes"])
        self.skin = pick_skin(config)
        self.contacts = self.make_contacts(Rng(config.seed, "contacts"))
        self.destinations, self.tours = self.plan()
        self.newest = self.tours[0].moment
        self.oldest = self.tours[-1].moment
        self.founded = self.oldest - dt.timedelta(days=rng.randint(4, 14), minutes=rng.randint(0, 600))
        self.files: dict[str, tuple[bytes, int]] = {}
        self.pages: list[tuple[str, dt.datetime]] = []

    # -- справочники ---------------------------------------------------------

    def pick(self, english: str, russian: str) -> str:
        return english if self.en else russian

    def make_contacts(self, rng: Rng) -> dict:
        if self.en:
            city, prefix = rng.choice(EN_OFFICES)
            address = f"{rng.randint(2, 48)} {rng.choice(EN_STREETS)}, {city}"
            phone = f"{prefix}{rng.randint(0, 999):03d}"
            email = f"hello@{self.config.domain}"
        else:
            address = (
                f"г. {rng.choice(RU_CITIES)}, ул. {rng.choice(RU_STREETS)}, д. {rng.randint(2, 48)}, "
                f"офис {rng.randint(101, 420)}"
            )
            phone = f"+7 800 555-{rng.randint(10, 99)}-{rng.randint(10, 99)}"
            email = f"info@{self.config.domain}"
        return {"address": address, "phone": phone, "email": email}

    def count_text(self, count: int, forms: tuple) -> str:
        one, few, many = forms
        if self.en:
            word = one if count == 1 else few
        elif count % 10 == 1 and count % 100 != 11:
            word = one
        elif count % 10 in (2, 3, 4) and count % 100 not in (12, 13, 14):
            word = few
        else:
            word = many
        return f"{count} {word}"

    def nights_text(self, count: int) -> str:
        return self.count_text(count, self.text["nights"])

    def money(self, amount: int) -> str:
        if self.en:
            return f"£{amount:,}"
        return f"{amount:,}".replace(",", " ") + " ₽"

    def human_date(self, moment: dt.datetime) -> str:
        return f"{moment.day} {self.text['months'][moment.month - 1]} {moment.year}"

    def type_name(self, ttype: tuple) -> str:
        return ttype[1] if self.en else ttype[2]

    def type_text(self, ttype: tuple) -> str:
        return ttype[3] if self.en else ttype[4]

    def tour_title(self, dest: Dest, ttype: tuple, index: int) -> str:
        if self.en:
            return ttype[5][index].format(d=dest.name, din=dest.name_in)
        return f"{dest.name}: {ttype[6][index]}"

    # -- планирование --------------------------------------------------------

    def svg(self, title: str, elements: list[str], width: int, height: int) -> bytes:
        lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
            f'width="{width}" height="{height}" role="img" aria-label="{esc(title)}">',
            f"<title>{esc(title)}</title>",
            *elements,
            "</svg>",
        ]
        return ("\n".join(lines) + "\n").encode("utf-8")

    def artwork(self, label: str, key: str, title: str, motif: str, width: int = CARD_WIDTH,
                height: int = CARD_HEIGHT, hero: bool = False) -> bytes:
        seed = self.config.seed
        mood = Rng(seed, label, "mood", key).choice(MOTIF_MOODS[motif])
        return self.svg(title, scene(Rng(seed, label, "art", key), motif, mood, width, height, hero),
                        width, height)

    def plan(self) -> tuple[list[Dest], list[Tour]]:
        rng = Rng(self.config.seed, "plan")
        destinations = []
        for key, english, russian, english_in, motif, tag_en, tag_ru, text_en, text_ru, types in rng.sample(
            DESTINATIONS, rng.randint(6, 8)
        ):
            name = self.pick(english, russian)
            destinations.append(Dest(
                key=key, name=name, name_in=self.pick(english_in, russian), tag=self.pick(tag_en, tag_ru),
                blurb=self.pick(text_en, text_ru), motif=motif, types=types, slug=key,
                image=self.artwork("destination", key, name, motif),
            ))
        kinds = {entry[0]: entry for entry in TOUR_TYPES}
        total = rng.randint(16, 22)
        queue = list(destinations)
        while len(queue) < total:
            queue.append(rng.choice(destinations))
        rng.shuffle(queue)

        tours: list[Tour] = []
        taken: set[str] = set()
        counters: dict[str, int] = {}
        day = self.config.created - dt.timedelta(days=rng.randint(2, 10))
        for dest in queue:
            options = list(dest.types)
            rng.shuffle(options)
            choice = None
            for key in options:
                order = list(range(len(kinds[key][5])))
                rng.shuffle(order)
                for index in order:
                    title = self.tour_title(dest, kinds[key], index)
                    if title not in taken:
                        choice = (kinds[key], title)
                        break
                if choice:
                    break
            if not choice:
                continue
            ttype, title = choice
            taken.add(title)
            counters[dest.key] = counters.get(dest.key, 0) + 1
            slug = f"{dest.key}-{ttype[0]}-{counters[dest.key]:02d}"
            low, high = ttype[8]
            price = int((low + (high - low) * rng.random()) // 100) * 100 + 90
            if not self.en:
                price = int(round(price * 105 / 1000.0)) * 1000
            extras = rng.sample(INCLUDED[3:], rng.randint(2, 3))
            tours.append(Tour(
                key=slug, dest=dest, ttype=ttype, title=title, nights=rng.choice(ttype[7]), price=price,
                moment=dt.datetime(day.year, day.month, day.day, rng.randint(8, 21), rng.randint(0, 59),
                                   rng.randint(0, 59)),
                slug=slug, image=self.artwork("tour", slug, title, dest.motif),
                included=[self.pick(*item) for item in (*INCLUDED[:3], *extras)],
            ))
            day -= dt.timedelta(days=rng.randint(4, 18))
        return destinations, tours

    # -- адреса --------------------------------------------------------------

    def tours_url(self) -> str:
        return f"/{self.urls.tours}/"

    def destinations_url(self) -> str:
        return f"/{self.urls.destinations}/"

    def tour_url(self, tour: Tour) -> str:
        return self.urls.page(self.urls.tours, tour.slug)

    def dest_url(self, dest: Dest) -> str:
        return self.urls.page(self.urls.destinations, dest.slug)

    def simple_url(self, section: str) -> str:
        return self.urls.page(section)

    def contact_url(self) -> str:
        return self.simple_url(self.urls.contact)

    def account_url(self, leaf: str = "") -> str:
        if leaf:
            return self.urls.page(self.urls.account, leaf)
        return f"/{self.urls.account}/"

    def image_url(self, slug: str) -> str:
        return f"/{self.urls.images}/{slug}.svg"

    def absolute(self, address: str) -> str:
        return f"https://{self.config.domain}{address}"

    # -- кирпичики вёрстки ---------------------------------------------------

    def add(self, path: str, content: bytes | str, moment: dt.datetime) -> None:
        data = content.encode("utf-8") if isinstance(content, str) else content
        self.files[path] = (data, int(moment.replace(tzinfo=UTC).timestamp()))

    def add_page(self, address: str, html_text: str, moment: dt.datetime) -> None:
        self.add(self.urls.file(address), html_text, moment)
        self.pages.append((address, moment))

    @staticmethod
    def icon(name: str) -> str:
        return (
            '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" '
            f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">{ICONS[name]}</svg>'
        )

    def emblem(self, light: bool = False) -> str:
        values = self.skin.values
        ground, mark = ("#ffffff", values["primary"]) if light else (values["primary"], "#ffffff")
        return (
            '<svg class="emblem" viewBox="0 0 48 48" aria-hidden="true" focusable="false">'
            f'<rect width="48" height="48" rx="11" fill="{ground}"/>'
            f'{emblem_shapes(self.skin.emblem, mark, values["accent"])}</svg>'
        )

    def brand(self, light: bool = False) -> str:
        first, second = self.wordmark
        extra = f'<span class="wm-b">{esc(second)}</span>' if second else ""
        tone = " light" if light else ""
        return (
            f'<a class="{self.skin.names["brand"]}{tone}" href="/" aria-label="{esc(self.title)}">'
            f'{self.emblem(light)}<span class="wm"><span class="wm-a">{esc(first)}</span>{extra}</span></a>'
        )

    def button(self, label: str, href: str, style: str = "primary", icon: str = "", extra: str = "") -> str:
        mark = self.icon(icon) if icon else ""
        return f'<a class="{self.skin.names["button"]} {style}" href="{href}"{extra}>{esc(label)}{mark}</a>'

    def nav_items(self, section: str) -> str:
        text = self.text
        links = (
            ("destinations", self.destinations_url(), text["nav_destinations"]),
            ("tours", self.tours_url(), text["nav_tours"]),
            ("services", self.simple_url(self.urls.services), text["nav_services"]),
            ("about", self.simple_url(self.urls.about), text["nav_about"]),
            ("faq", self.simple_url(self.urls.faq), text["nav_faq"]),
            ("contact", self.contact_url(), text["nav_contact"]),
        )
        current = ' aria-current="page"'
        return "".join(
            f'<a href="{link}"{current if key == section else ""}>{esc(label)}</a>' for key, link, label in links
        )

    def header(self, section: str) -> list[str]:
        names, text = self.skin.names, self.text
        items = self.nav_items(section)
        current = ' aria-current="page"' if section == "account" else ""
        login = self.account_url("login")
        return [
            f'<a class="skip" href="#main">{esc(text["skip"])}</a>',
            f'<header class="{names["header"]}">',
            f'<div class="{names["wrap"]} bar">',
            self.brand(),
            f'<nav class="{names["nav"]}" aria-label="{esc(text["nav_main"])}">{items}</nav>',
            '<div class="bar-end">',
            f'<a class="signin" href="{login}"{current}>{self.icon("user")}<span>{esc(text["nav_login"])}</span></a>',
            self.button(text["cta_plan"], self.contact_url()),
            f'<details class="{names["menu"]}" data-menu>',
            f'<summary aria-label="{esc(text["menu"])}">{self.icon("menu")}</summary>',
            f'<nav class="menu-panel" aria-label="{esc(text["nav_mobile"])}">{items}'
            f'<a href="{login}"{current}>{esc(text["nav_login"])}</a></nav>',
            "</details>",
            "</div>",
            "</div>",
            "</header>",
        ]

    def footer(self) -> list[str]:
        names, text, contacts = self.skin.names, self.text, self.contacts
        explore = [
            (text["nav_destinations"], self.destinations_url()),
            (text["nav_tours"], self.tours_url()),
            (text["nav_services"], self.simple_url(self.urls.services)),
        ]
        company = [
            (text["nav_about"], self.simple_url(self.urls.about)),
            (text["nav_faq"], self.simple_url(self.urls.faq)),
            (text["nav_contact"], self.contact_url()),
        ]
        clients = [
            (text["nav_login"], self.account_url("login")),
            (text["footer_register"], self.account_url("register")),
            (text["account_title"], self.account_url()),
        ]

        def column(title: str, links: list[tuple[str, str]]) -> str:
            rows = "".join(f'<li><a href="{href}">{esc(label)}</a></li>' for label, href in links)
            return f"<div><h3>{esc(title)}</h3><ul>{rows}</ul></div>"

        phone_link = "tel:" + re.sub(r"[^0-9+]", "", contacts["phone"])
        return [
            f'<footer class="{names["footer"]}">',
            f'<div class="{names["wrap"]}">',
            '<div class="foot-grid">',
            f'<div class="foot-brand">{self.brand(light=True)}<p>{esc(text["footer_blurb"])}</p></div>',
            column(text["footer_explore"], explore),
            column(text["footer_company"], company),
            column(text["footer_clients"], clients),
            f'<div><h3>{esc(text["footer_contact"])}</h3><ul class="foot-contact">'
            f'<li>{self.icon("pin")}<span>{esc(contacts["address"])}</span></li>'
            f'<li>{self.icon("phone")}<a href="{phone_link}">{esc(contacts["phone"])}</a></li>'
            f'<li>{self.icon("mail")}<a href="mailto:{esc(contacts["email"])}">{esc(contacts["email"])}</a></li>'
            "</ul></div>",
            "</div>",
            '<div class="foot-bottom">',
            f"<span>&copy; {self.newest.year} {esc(self.title)}. {esc(text['footer_rights'])}</span>",
            '<span class="foot-links">'
            f'<a href="{self.simple_url(self.urls.privacy)}">{esc(text["privacy_title"])}</a>'
            f'<a href="{self.simple_url(self.urls.terms)}">{esc(text["terms_title"])}</a>'
            f'<a href="/{self.urls.feed}">{esc(text["feed"])}</a></span>',
            "</div>",
            f'<p class="foot-note">{esc(text["footer_note"])}</p>',
            "</div>",
            "</footer>",
        ]

    def document(self, address: str, title: str, description: str, body: list[str],
                 section: str = "", previous: str = "", following: str = "",
                 indexed: bool = True, jsonld: str = "", image: str = "") -> str:
        full_title = f"{self.title} | {self.eyebrow}" if not title else f"{title} | {self.title}"
        share = self.absolute(image or "/apple-touch-icon.png")
        head = [
            "<!doctype html>",
            f'<html lang="{self.config.language}">',
            "<head>",
            '<meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            f"<title>{esc(full_title)}</title>",
            f'<meta name="description" content="{esc(description)}">',
            f'<meta name="theme-color" content="{self.skin.values["primary"]}">',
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
            head.append('<script type="application/ld+json">' + jsonld.replace("<", "\\u003c") + "</script>")
        head += ["</head>", "<body>"]
        return "\n".join([
            *head, *self.header(section), '<main id="main">', *body, "</main>", *self.footer(),
            "</body>", "</html>",
        ]) + "\n"

    def section(self, body: list[str], style: str = "") -> list[str]:
        names = self.skin.names
        tone = f" {style}" if style else ""
        return [f'<section class="{names["section"]}{tone}">', f'<div class="{names["wrap"]}">', *body,
                "</div>", "</section>"]

    def section_head(self, eyebrow: str, title: str, lead: str = "", link: tuple[str, str] | None = None,
                     center: bool = False) -> str:
        names = self.skin.names
        note = f'<p class="{names["note"]}">{esc(lead)}</p>' if lead else ""
        more = ""
        if link:
            more = f'<a class="more" href="{link[1]}">{esc(link[0])}{self.icon("arrow")}</a>'
        tone = " center" if center else ""
        return (
            f'<div class="section-head{tone}"><div><p class="eyebrow">{esc(eyebrow)}</p>'
            f"<h2>{esc(title)}</h2>{note}</div>{more}</div>"
        )

    def crumbs(self, trail: list[tuple[str, str]]) -> str:
        parts = []
        for label, href in trail:
            parts.append(f'<a href="{href}">{esc(label)}</a>' if href else f"<span>{esc(label)}</span>")
        joined = '<span class="sep">/</span>'.join(parts)
        return f'<nav class="{self.skin.names["crumbs"]}" aria-label="breadcrumb">{joined}</nav>'

    def page_head(self, title: str, lead: str, trail: list[tuple[str, str]], deep: bool = False,
                  extra: str = "") -> list[str]:
        names = self.skin.names
        tone = " deep" if deep else ""
        note = f'<p class="lead">{esc(lead)}</p>' if lead else ""
        return [
            f'<section class="page-head{tone}">',
            f'<div class="{names["wrap"]}">',
            self.crumbs([(self.text["home"], "/"), *trail]),
            f"<h1>{esc(title)}</h1>" if not extra else extra,
            note,
            "</div>",
            "</section>",
        ]

    def band(self) -> list[str]:
        text = self.text
        return self.section([
            '<div class="cta-band">',
            f"<div><h2>{esc(text['band_title'])}</h2><p>{esc(text['band_text'])}</p></div>",
            self.button(text["band_button"], self.contact_url(), "accent large", "arrow"),
            "</div>",
        ])

    def tour_card(self, tour: Tour) -> str:
        names, text = self.skin.names, self.text
        kind = self.type_name(tour.ttype)
        return (
            f'<li class="{names["card"]}" data-item data-title="{esc(tour.title + " " + tour.dest.name + " " + kind)}" '
            f'data-dest="{tour.dest.key}" data-type="{tour.ttype[0]}" data-price="{tour.price}" '
            f'data-nights="{tour.nights}">'
            f'<a href="{self.tour_url(tour)}">'
            f'<span class="thumb"><img src="{self.image_url(tour.slug)}" width="{CARD_WIDTH}" '
            f'height="{CARD_HEIGHT}" alt="{esc(tour.title)}" loading="lazy">'
            f'<span class="chip">{esc(kind)}</span></span>'
            '<div class="tour-body">'
            f'<span class="place">{self.icon("pin")}{esc(tour.dest.name)}</span>'
            f'<h3 class="tour-title">{esc(tour.title)}</h3>'
            f'<span class="tour-meta">{esc(self.nights_text(tour.nights))} &middot; {esc(kind)}</span>'
            '<div class="tour-foot">'
            f'<span class="price"><small>{esc(text["from_price"])}</small> {esc(self.money(tour.price))} '
            f'<small>{esc(text["pp"])}</small></span>'
            f'<span class="go">{self.icon("arrow")}</span>'
            "</div></div></a></li>"
        )

    def tour_grid(self, tours: list[Tour]) -> list[str]:
        return [f'<ul class="{self.skin.names["grid"]}">', *(self.tour_card(tour) for tour in tours), "</ul>"]

    def dest_card(self, dest: Dest) -> str:
        count = sum(1 for tour in self.tours if tour.dest is dest)
        return (
            '<li class="dest-card">'
            f'<a href="{self.dest_url(dest)}">'
            f'<img src="{self.image_url("d-" + dest.slug)}" width="{CARD_WIDTH}" height="{CARD_HEIGHT}" '
            f'alt="{esc(dest.name)}" loading="lazy">'
            '<span class="dest-shade"></span>'
            f'<span class="dest-count">{esc(self.count_text(count, self.text["tour_count"]))}</span>'
            f'<span class="dest-text"><strong>{esc(dest.name)}</strong><em>{esc(dest.tag)}</em></span>'
            "</a></li>"
        )

    def form(self, kind: str, fields: list[tuple], submit: str, done: str, links: str = "") -> str:
        names, text = self.skin.names, self.text
        rows = []
        for fid, label, ftype, required in fields:
            need = " data-required" if required else ""
            star = ' <span class="req" aria-hidden="true">*</span>' if required else ""
            attrs = (
                f'id="{kind}-{fid}" data-msg-required="{esc(text["form_required"])}" '
                f'data-msg-email="{esc(text["form_bad_email"])}"{need}'
            )
            if ftype == "textarea":
                control = f'<textarea {attrs} rows="5"></textarea>'
            else:
                control = f'<input {attrs} type="{ftype}" autocomplete="off">'
            rows.append(
                f'<div class="{names["field"]}"><label for="{kind}-{fid}">{esc(label)}{star}</label>'
                f'{control}<div class="field-error" aria-live="polite"></div></div>'
            )
        footer = f'<p class="form-links">{links}</p>' if links else ""
        return (
            f'<form class="{names["form"]}" data-form="{kind}" novalidate data-done="{esc(done)}" '
            f'data-check="{esc(text["form_check"])}">'
            f'{"".join(rows)}'
            f'<button class="{names["button"]} primary large full" type="submit">{esc(submit)}</button>'
            '<div class="form-msg" data-msg hidden></div>'
            f"{footer}</form>"
        )

    def agency_jsonld(self) -> str:
        return json.dumps({
            "@context": "https://schema.org",
            "@type": "TravelAgency",
            "name": self.title,
            "url": self.absolute("/"),
            "image": self.absolute("/apple-touch-icon.png"),
            "telephone": self.contacts["phone"],
            "email": self.contacts["email"],
            "address": {"@type": "PostalAddress", "streetAddress": self.contacts["address"]},
        }, ensure_ascii=False)

    # -- страницы ------------------------------------------------------------

    def build(self) -> dict[str, tuple[bytes, int]]:
        text = self.text
        values = self.skin.values
        # Пояснения в таблице стилей написаны по-русски и нужны только здесь, в
        # исходнике: в файл сайта они не попадают.
        style = re.sub(r"/\*.*?\*/\s*", "", STYLE.substitute(values), flags=re.DOTALL).encode("utf-8")
        naming = Rng(self.config.seed, "script")
        banner = f"{self.title.replace('*/', '')} {naming.next() & 0xFFFFFFF:07x}"
        script = (
            SCRIPT.replace("__BANNER__", banner)
            .replace("__FLAG__", self.skin.flag)
            .replace("__DOC__", naming.choice(("doc", "d", "root", "page")))
            .encode("utf-8")
        )
        style_name = Rng(self.config.seed, "style").choice(("site", "main", "style", "screen"))
        script_name = naming.choice(("app", "site", "main", "nav"))
        self.style_url = f"/{self.urls.assets}/{style_name}.{hashlib.sha256(style).hexdigest()[:8]}.css"
        self.script_url = f"/{self.urls.assets}/{script_name}.{hashlib.sha256(script).hexdigest()[:8]}.js"
        self.add(self.style_url.lstrip("/"), style, self.founded)
        self.add(self.script_url.lstrip("/"), script, self.founded)

        first = self.destinations[0]
        self.add(self.image_url("hero").lstrip("/"),
                 self.artwork("hero", "home", self.title, first.motif, HERO_WIDTH, HERO_HEIGHT, True),
                 self.founded)
        for dest in self.destinations:
            newest = next(tour.moment for tour in self.tours if tour.dest is dest)
            self.add(self.image_url("d-" + dest.slug).lstrip("/"), dest.image, newest)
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
        for kind in ("login", "register", "recover"):
            self.page_auth(kind)
        self.page_legal(self.urls.privacy, text["privacy_title"], text["privacy"])
        self.page_legal(self.urls.terms, text["terms_title"], text["terms"])
        self.page_404()

        self.add(self.urls.feed, self.feed(), self.newest)
        self.add("sitemap.xml", self.sitemap(), self.newest)
        self.add("robots.txt", f"User-agent: *\nAllow: /\n\nSitemap: {self.absolute('/sitemap.xml')}\n",
                 self.founded)
        ground, accent, motif = values["primary"], values["accent"], self.skin.emblem
        self.add("favicon.svg", emblem_svg(motif, ground, "#ffffff", accent), self.founded)
        self.add("favicon.ico", emblem_ico(motif, ground, "#ffffff", accent), self.founded)
        self.add("apple-touch-icon.png", emblem_png(motif, ground, "#ffffff", accent, 180, 2, False),
                 self.founded)

        for path in self.files:
            if conflicts(path, self.config.reserved):
                raise SiteError(f"адрес сайта /{path} пересекается с путём XHTTP")
        return self.files

    def search_card(self) -> str:
        text = self.text
        places = "".join(f'<option value="{dest.key}">{esc(dest.name)}</option>' for dest in self.destinations)
        return (
            f'<div class="search-card" data-hero-search>'
            f'<div class="search-field">{self.icon("pin")}<div><label for="hs-dest">{esc(text["search_where"])}</label>'
            f'<select id="hs-dest" data-key="dest"><option value="">{esc(text["any_destination"])}</option>{places}'
            "</select></div></div>"
            f'<div class="search-field">{self.icon("compass")}<div><label for="hs-type">{esc(text["search_style"])}</label>'
            f'<select id="hs-type" data-key="type"><option value="">{esc(text["any_style"])}</option>'
            f"{self.type_options()}</select></div></div>"
            f'<div class="search-field">{self.icon("calendar")}<div><label for="hs-len">{esc(text["search_length"])}</label>'
            f'<select id="hs-len" data-key="len">{self.length_options()}</select></div></div>'
            + self.button(text["search_go"], self.tours_url(), "primary large search-go", "search", " data-go")
            + "</div>"
        )

    def type_options(self) -> str:
        seen, options = [], []
        for tour in self.tours:
            if tour.ttype[0] not in seen:
                seen.append(tour.ttype[0])
                options.append(f'<option value="{tour.ttype[0]}">{esc(self.type_name(tour.ttype))}</option>')
        return "".join(options)

    def length_options(self) -> str:
        text = self.text
        return (
            f'<option value="">{esc(text["any_length"])}</option>'
            f'<option value="short">{esc(text["len_short"])}</option>'
            f'<option value="medium">{esc(text["len_medium"])}</option>'
            f'<option value="long">{esc(text["len_long"])}</option>'
        )

    def page_home(self) -> None:
        names, text, skin = self.skin.names, self.text, self.skin
        hero = [
            f'<section class="{names["hero"]} hero-home hero-{skin.hero_align}">',
            f'<img class="hero-art" src="{self.image_url("hero")}" width="{HERO_WIDTH}" height="{HERO_HEIGHT}" alt="">',
            '<div class="hero-scrim"></div>',
            f'<div class="{names["wrap"]} hero-inner">',
            f'<p class="eyebrow">{esc(self.eyebrow)}</p>',
            f"<h1>{esc(self.hero_title)}</h1>",
            f'<p class="hero-lead">{esc(self.hero_lead)}</p>',
            '<div class="actions">',
            self.button(text["cta_tours"], self.tours_url(), "accent large", "arrow"),
            self.button(text["cta_talk"], self.contact_url(), "glass large"),
            "</div>",
            "</div>",
            f'<div class="{names["wrap"]} hero-search">{self.search_card()}</div>',
            "</section>",
        ]
        shown = self.destinations[:5] if skin.dest_layout == "bento" else self.destinations[:3]
        places = self.section([
            self.section_head(text["dest_eyebrow"], text["dest_title"], text["dest_lead"],
                              (text["dest_all"], self.destinations_url())),
            f'<ul class="dest-grid {skin.dest_layout}">', *(self.dest_card(dest) for dest in shown), "</ul>",
        ])
        tours = self.section([
            self.section_head(text["tours_eyebrow"], text["tours_home_title"], text["tours_home_lead"],
                              (text["tours_all"], self.tours_url())),
            *self.tour_grid(self.featured(6)),
        ], "tinted")
        features = self.section([
            self.section_head(text["why_eyebrow"], text["why_title"]),
            '<ul class="feature-grid">',
            *(
                f'<li class="{names["feature"]}"><span class="icon-badge">{self.icon(icon)}</span>'
                f"<h3>{esc(self.pick(en, ru))}</h3><p>{esc(self.pick(text_en, text_ru))}</p></li>"
                for icon, en, ru, text_en, text_ru in FEATURES
            ),
            "</ul>",
        ])
        page = self.document(
            "/", "", self.hero_lead, [*hero, *places, *tours, *features, *self.steps("tinted"), *self.band()],
            section="home", jsonld=self.agency_jsonld(),
        )
        self.add_page("/", page, self.newest)

    def featured(self, count: int) -> list[Tour]:
        """Туры для главной: сначала по одному из каждого направления, чтобы витрина была разной."""
        seen: set[str] = set()
        first, rest = [], []
        for tour in self.tours:
            (rest if tour.dest.key in seen else first).append(tour)
            seen.add(tour.dest.key)
        return (first + rest)[:count]

    def steps(self, style: str = "") -> list[str]:
        text = self.text
        return self.section([
            self.section_head(text["steps_eyebrow"], text["steps_title"]),
            '<ol class="steps">',
            *(
                f'<li><span class="step-num">{index:02d}</span><h3>{esc(self.pick(en, ru))}</h3>'
                f"<p>{esc(self.pick(text_en, text_ru))}</p></li>"
                for index, (en, ru, text_en, text_ru) in enumerate(STEPS, 1)
            ),
            "</ol>",
        ], style)

    def page_destinations(self) -> None:
        text = self.text
        body = [
            *self.page_head(text["destinations_title"], text["destinations_lead"],
                            [(text["destinations_title"], "")]),
            *self.section(['<ul class="dest-grid all">', *(self.dest_card(dest) for dest in self.destinations),
                           "</ul>"], "compact"),
            *self.band(),
        ]
        address = self.destinations_url()
        page = self.document(address, text["destinations_title"], text["destinations_lead"], body,
                             section="destinations")
        self.add_page(address, page, self.newest)

    def page_destination(self, dest: Dest) -> None:
        names, text = self.skin.names, self.text
        tours = [tour for tour in self.tours if tour.dest is dest]
        styles = []
        for tour in tours:
            if self.type_name(tour.ttype) not in styles:
                styles.append(self.type_name(tour.ttype))
        hero = [
            f'<section class="{names["hero"]} hero-page">',
            f'<img class="hero-art" src="{self.image_url("d-" + dest.slug)}" width="{CARD_WIDTH}" '
            f'height="{CARD_HEIGHT}" alt="{esc(dest.name)}">',
            '<div class="hero-scrim"></div>',
            f'<div class="{names["wrap"]} hero-inner">',
            self.crumbs([(text["home"], "/"), (text["destinations_title"], self.destinations_url()),
                         (dest.name, "")]),
            f"<h1>{esc(dest.name)}</h1>",
            f'<p class="hero-lead">{esc(dest.tag)}</p>',
            "</div>",
            "</section>",
        ]
        glance = (
            f'<aside class="glance"><h2>{esc(text["glance"])}</h2><dl class="{names["meta"]}">'
            f'<dt>{esc(text["glance_tours"])}</dt><dd>{len(tours)}</dd>'
            f'<dt>{esc(text["glance_styles"])}</dt><dd>{esc(", ".join(styles))}</dd>'
            f'<dt>{esc(text["glance_from"])}</dt><dd>{esc(self.money(min(tour.price for tour in tours)))}</dd>'
            "</dl>"
            + self.button(text["cta_plan"], self.contact_url(), "accent large full", "arrow")
            + "</aside>"
        )
        about = self.section([
            '<div class="split top">',
            f'<div class="prose-lg"><p class="eyebrow">{esc(text["dest_eyebrow"])}</p>'
            f'<h2>{esc(text["about_dest"].format(d=dest.name))}</h2>'
            f'<p>{esc(dest.blurb)}</p><p>{esc(text["dest_note"])}</p></div>',
            glance,
            "</div>",
        ], "compact")
        listing = self.section([
            self.section_head(text["tours_eyebrow"], text["dest_tours"].format(d=dest.name, din=dest.name_in)),
            *self.tour_grid(tours),
        ], "tinted")
        jsonld = json.dumps({
            "@context": "https://schema.org",
            "@type": "TouristDestination",
            "name": dest.name,
            "description": dest.blurb,
            "url": self.absolute(self.dest_url(dest)),
        }, ensure_ascii=False)
        address = self.dest_url(dest)
        page = self.document(address, dest.name, dest.blurb, [*hero, *about, *listing, *self.band()],
                             section="destinations", jsonld=jsonld, image=self.image_url("d-" + dest.slug))
        self.add_page(address, page, tours[0].moment)

    def page_tours(self) -> None:
        names, text = self.skin.names, self.text
        places = "".join(f'<option value="{dest.key}">{esc(dest.name)}</option>' for dest in self.destinations)
        filters = (
            f'<div class="{names["filters"]}">'
            f'<div class="wide"><label for="f-q">{esc(text["filter_search"])}</label>'
            f'<input id="f-q" type="search" data-control="q" placeholder="{esc(text["filter_search_ph"])}" '
            'autocomplete="off"></div>'
            f'<div><label for="f-dest">{esc(text["filter_destination"])}</label>'
            f'<select id="f-dest" data-control="dest"><option value="">{esc(text["all_destinations"])}</option>'
            f"{places}</select></div>"
            f'<div><label for="f-type">{esc(text["filter_type"])}</label>'
            f'<select id="f-type" data-control="type"><option value="">{esc(text["all_styles"])}</option>'
            f"{self.type_options()}</select></div>"
            f'<div><label for="f-len">{esc(text["filter_length"])}</label>'
            f'<select id="f-len" data-control="len">{self.length_options()}</select></div>'
            f'<div><label for="f-sort">{esc(text["filter_sort"])}</label>'
            f'<select id="f-sort" data-control="sort"><option value="new">{esc(text["sort_new"])}</option>'
            f'<option value="price-up">{esc(text["sort_price_up"])}</option>'
            f'<option value="price-down">{esc(text["sort_price_down"])}</option></select></div>'
            "</div>"
        )
        body = [
            *self.page_head(text["tours_title"], text["tours_lead"], [(text["tours_title"], "")], deep=True),
            f'<section class="{names["section"]} compact pull">',
            f'<div class="{names["wrap"]}" data-filter>',
            filters,
            f'<p class="result-count" data-count data-label="{esc(text["filter_count"])}">'
            f'{esc(text["filter_count"])} {len(self.tours)}</p>',
            f'<p class="empty" data-empty hidden>{esc(text["filter_empty"])}</p>',
            *self.tour_grid(self.tours),
            "</div>",
            "</section>",
        ]
        address = self.tours_url()
        page = self.document(address, text["tours_title"], text["tours_lead"], body, section="tours")
        self.add_page(address, page, self.newest)

    def outline(self, tour: Tour) -> list[tuple[str, str, str]]:
        text = self.text
        nights = tour.nights
        split = 1 + (nights + 1) // 2

        def span(first: int, last: int) -> str:
            if first >= last:
                return f"{text['day']} {first}"
            return f"{text['days_range']} {first}-{last}"

        first, second = OUTLINE[tour.ttype[0]]
        stages = (
            (span(1, 1), OUTLINE_ARRIVAL),
            (span(2, split), first),
            (span(split + 1, nights), second),
            (span(nights + 1, nights + 1), OUTLINE_DEPARTURE),
        )
        return [(when, self.pick(item[0], item[2]), self.pick(item[1], item[3])) for when, item in stages]

    def page_tour(self, index: int, tour: Tour) -> None:
        names, text = self.skin.names, self.text
        newer = self.tours[index - 1] if index > 0 else None
        older = self.tours[index + 1] if index + 1 < len(self.tours) else None
        kind = self.type_name(tour.ttype)
        length = f"{self.nights_text(tour.nights)} / {self.count_text(tour.nights + 1, text['days'])}"
        head = self.page_head(
            tour.title, "", [(text["tours_title"], self.tours_url()), (tour.title, "")],
            extra=(
                f'<div class="title-row"><h1>{esc(tour.title)}</h1><span class="chip solid">{esc(kind)}</span></div>'
                f'<p class="place">{self.icon("pin")}{esc(tour.dest.name)} &middot; {esc(length)}</p>'
            ),
        )
        stages = "".join(
            f'<li><span class="when">{esc(when)}</span><div><h3>{esc(title)}</h3><p>{esc(body)}</p></div></li>'
            for when, title, body in self.outline(tour)
        )
        ticks = "".join(f"<li>{self.icon('check')}<span>{esc(item)}</span></li>" for item in tour.included)
        pager = []
        if older:
            pager.append(f'<a class="back" href="{self.tour_url(older)}" rel="prev">{self.icon("arrow")}'
                         f'{esc(text["previous"])}</a>')
        else:
            pager.append("<span></span>")
        if newer:
            pager.append(f'<a href="{self.tour_url(newer)}" rel="next">{esc(text["next"])}{self.icon("arrow")}</a>')
        facts = (
            (text["label_destination"], f'<a href="{self.dest_url(tour.dest)}">{esc(tour.dest.name)}</a>'),
            (text["label_type"], esc(kind)),
            (text["label_duration"], esc(self.nights_text(tour.nights))),
            (text["label_updated"],
             f'<time datetime="{tour.moment.date().isoformat()}">{esc(self.human_date(tour.moment))}</time>'),
        )
        main = [
            f'<section class="{names["section"]} compact">',
            f'<div class="{names["wrap"]} tour-layout">',
            '<div class="tour-main">',
            f'<img class="tour-art" src="{self.image_url(tour.slug)}" width="{CARD_WIDTH}" height="{CARD_HEIGHT}" '
            f'alt="{esc(tour.title)}">',
            f"<h2>{esc(text['overview'])}</h2>",
            f"<p>{esc(self.type_text(tour.ttype))}</p>",
            f"<p>{esc(tour.dest.blurb)}</p>",
            f"<h2>{esc(text['outline'])}</h2>",
            f'<ol class="outline">{stages}</ol>',
            f"<h2>{esc(text['included'])}</h2>",
            f'<ul class="ticks">{ticks}</ul>',
            f'<p class="callout">{esc(text["adjust_note"])}</p>',
            f'<nav class="pager">{"".join(pager)}</nav>',
            "</div>",
            '<aside class="tour-side"><div class="book-card">',
            f'<p class="book-from">{esc(text["from_price"])}</p>',
            f'<p class="book-price">{esc(self.money(tour.price))} <small>{esc(text["per_person"])}</small></p>',
            f'<dl class="{names["meta"]}">',
            *(f"<dt>{esc(label)}</dt><dd>{value}</dd>" for label, value in facts),
            "</dl>",
            self.button(text["enquire"], self.contact_url(), "accent large full"),
            f'<p class="fine">{esc(text["book_note"])}</p>',
            "</div></aside>",
            "</div>",
            "</section>",
        ]
        same = [other for other in self.tours if other.dest is tour.dest and other is not tour][:3]
        if same:
            heading = text["related"].format(d=tour.dest.name, din=tour.dest.name_in)
        else:
            same = [other for other in self.tours if other is not tour][:3]
            heading = text["other_tours"]
        related = self.section([self.section_head(text["tours_eyebrow"], heading), *self.tour_grid(same)], "tinted")
        description = self.type_text(tour.ttype)
        jsonld = json.dumps({
            "@context": "https://schema.org",
            "@type": "TouristTrip",
            "name": tour.title,
            "description": description,
            "touristType": tour.ttype[1],
            "image": self.absolute(self.image_url(tour.slug)),
            "offers": {
                "@type": "Offer",
                "price": tour.price,
                "priceCurrency": "GBP" if self.en else "RUB",
                "availability": "https://schema.org/InStock",
                "url": self.absolute(self.tour_url(tour)),
            },
        }, ensure_ascii=False)
        address = self.tour_url(tour)
        page = self.document(
            address, tour.title, description, [*head, *main, *related], section="tours",
            previous=self.tour_url(older) if older else "", following=self.tour_url(newer) if newer else "",
            jsonld=jsonld, image=self.image_url(tour.slug),
        )
        self.add_page(address, page, tour.moment)

    def page_services(self) -> None:
        text = self.text
        tiles = "".join(
            f'<li class="info-card"><span class="icon-badge">{self.icon(icon)}</span>'
            f"<h3>{esc(self.pick(en, ru))}</h3><p>{esc(self.pick(text_en, text_ru))}</p></li>"
            for _, icon, en, ru, text_en, text_ru in SERVICES
        )
        body = [
            *self.page_head(text["services_title"], text["services_lead"], [(text["services_title"], "")]),
            *self.section([f'<ul class="info-grid">{tiles}</ul>'], "compact"),
            *self.band(),
        ]
        address = self.simple_url(self.urls.services)
        page = self.document(address, text["services_title"], text["services_lead"], body, section="services")
        self.add_page(address, page, self.founded)

    def page_about(self) -> None:
        text = self.text
        prose = "".join(f"<p>{esc(paragraph)}</p>" for paragraph in text["about"])
        art = self.destinations[-1]
        values = "".join(
            f'<li class="info-card"><span class="icon-badge">{self.icon(icon)}</span>'
            f"<h3>{esc(self.pick(en, ru))}</h3><p>{esc(self.pick(text_en, text_ru))}</p></li>"
            for icon, en, ru, text_en, text_ru in VALUES
        )
        body = [
            *self.page_head(text["about_title"], text["about_lead"], [(text["about_title"], "")]),
            *self.section([
                '<div class="split">',
                f'<div class="prose-lg">{prose}</div>',
                f'<img src="{self.image_url("d-" + art.slug)}" width="{CARD_WIDTH}" height="{CARD_HEIGHT}" '
                f'alt="{esc(art.name)}" loading="lazy">',
                "</div>",
            ]),
            *self.section([self.section_head(text["why_eyebrow"], text["values_title"]),
                           f'<ul class="info-grid">{values}</ul>'], "tinted"),
            *self.steps(),
            *self.band(),
        ]
        address = self.simple_url(self.urls.about)
        page = self.document(address, text["about_title"], text["about_lead"], body, section="about")
        self.add_page(address, page, self.founded)

    def office_map(self) -> str:
        rng = Rng(self.config.seed, "map")
        values = self.skin.values
        width, height = 640, 400
        water = mix(values["primary"], "#ffffff", 0.78)
        park = mix("#3f9b63", "#ffffff", 0.7)
        parts = [
            f'<svg class="office-map" viewBox="0 0 {width} {height}" role="img" '
            f'aria-label="{esc(self.text["contact_map"])}">',
            f'<rect width="{width}" height="{height}" fill="{values["tint"]}"/>',
        ]
        columns, rows = 6, 4
        cell_x, cell_y = width / columns, height / rows
        green = (rng.below(columns), rng.below(rows))
        for row in range(rows):
            for column in range(columns):
                inset = 7
                fill = park if (column, row) == green else "#ffffff"
                parts.append(
                    f'<rect x="{num(column * cell_x + inset)}" y="{num(row * cell_y + inset)}" '
                    f'width="{num(cell_x - 2 * inset)}" height="{num(cell_y - 2 * inset)}" rx="8" fill="{fill}"/>'
                )
        bend = rng.uniform(0.25, 0.75) * height
        parts.append(
            f'<path d="M-20,{num(bend)}C{num(width * 0.3)},{num(bend - 90)} {num(width * 0.6)},{num(bend + 110)} '
            f'{width + 20},{num(bend - 30)}" fill="none" stroke="{water}" stroke-width="30" stroke-linecap="round"/>'
        )
        road = rng.randint(1, columns - 1) * cell_x
        parts.append(
            f'<path d="M{num(road)},-10L{num(road)},{height + 10}" fill="none" stroke="#ffffff" stroke-width="14"/>'
        )
        pin_x = (rng.randint(1, columns - 2) + 0.5) * cell_x
        pin_y = (rng.randint(1, rows - 2) + 0.55) * cell_y
        parts += [
            f'<ellipse cx="{num(pin_x)}" cy="{num(pin_y + 4)}" rx="16" ry="5" fill="#000000" opacity="0.18"/>',
            f'<path d="M{num(pin_x)},{num(pin_y)}C{num(pin_x - 20)},{num(pin_y - 26)} {num(pin_x - 22)},{num(pin_y - 50)} '
            f'{num(pin_x)},{num(pin_y - 58)}C{num(pin_x + 22)},{num(pin_y - 50)} {num(pin_x + 20)},{num(pin_y - 26)} '
            f'{num(pin_x)},{num(pin_y)}Z" fill="{values["accent"]}"/>',
            f'<circle cx="{num(pin_x)}" cy="{num(pin_y - 38)}" r="8" fill="#ffffff"/>',
            "</svg>",
        ]
        return "".join(parts)

    def page_contact(self) -> None:
        text, contacts = self.text, self.contacts
        phone_link = "tel:" + re.sub(r"[^0-9+]", "", contacts["phone"])

        def row(icon: str, label: str, value: str) -> str:
            return (
                f'<li><span class="icon-badge">{self.icon(icon)}</span>'
                f"<div><strong>{esc(label)}</strong>{value}</div></li>"
            )

        details = "".join((
            row("pin", text["contact_office"], f"<span>{esc(contacts['address'])}</span>"),
            row("phone", text["contact_phone"], f'<a href="{phone_link}">{esc(contacts["phone"])}</a>'),
            row("mail", text["contact_email"],
                f'<a href="mailto:{esc(contacts["email"])}">{esc(contacts["email"])}</a>'),
            row("clock", text["contact_hours"], f"<span>{esc(text['contact_hours_value'])}</span>"),
        ))
        form = self.form(
            "contact",
            [("name", text["form_name"], "text", True), ("email", text["form_email"], "email", True),
             ("phone", text["form_phone"], "tel", False), ("where", text["form_where"], "text", False),
             ("message", text["form_message"], "textarea", True)],
            text["form_contact_submit"], text["form_sent"],
        )
        body = [
            *self.page_head(text["contact_title"], text["contact_lead"], [(text["contact_title"], "")]),
            *self.section([
                '<div class="contact-layout">',
                f'<div><ul class="info-list">{details}</ul>{self.office_map()}</div>',
                f'<div class="form-card"><h2>{esc(text["contact_form_title"])}</h2>{form}</div>',
                "</div>",
            ], "compact"),
        ]
        address = self.contact_url()
        page = self.document(address, text["contact_title"], text["contact_lead"], body, section="contact",
                             jsonld=self.agency_jsonld())
        self.add_page(address, page, self.founded)

    def page_faq(self) -> None:
        text = self.text
        items, questions = [], []
        for question, answer in text["faq"]:
            items.append(
                f'<details class="faq"><summary><span>{esc(question)}</span>{self.icon("chevron")}</summary>'
                f'<div class="answer">{esc(answer)}</div></details>'
            )
            questions.append({"@type": "Question", "name": question,
                              "acceptedAnswer": {"@type": "Answer", "text": answer}})
        body = [
            *self.page_head(text["faq_title"], text["faq_lead"], [(text["faq_title"], "")]),
            *self.section([
                '<div class="faq-layout">',
                f'<aside class="faq-aside"><h2>{esc(text["faq_more_title"])}</h2><p>{esc(text["faq_more_text"])}</p>'
                + self.button(text["cta_talk"], self.contact_url(), "primary", "arrow")
                + "</aside>",
                f'<div class="faq-list">{"".join(items)}</div>',
                "</div>",
            ], "compact"),
        ]
        jsonld = json.dumps({"@context": "https://schema.org", "@type": "FAQPage", "mainEntity": questions},
                            ensure_ascii=False)
        address = self.simple_url(self.urls.faq)
        page = self.document(address, text["faq_title"], text["faq_lead"], body, section="faq", jsonld=jsonld)
        self.add_page(address, page, self.founded)

    def page_auth(self, kind: str) -> None:
        text = self.text
        login, register, recover = (self.account_url(leaf) for leaf in ("login", "register", "recover"))
        if kind == "login":
            title, lead, submit, done = (text["login_title"], text["login_lead"], text["form_login_submit"],
                                         text["form_login_note"])
            fields = [("email", text["form_email"], "email", True),
                      ("password", text["form_password"], "password", True)]
            links = (
                f'<span>{esc(text["login_new"])} <a href="{register}">{esc(text["login_register"])}</a></span>'
                f'<a href="{recover}">{esc(text["login_forgot"])}</a>'
            )
        elif kind == "register":
            title, lead, submit, done = (text["register_title"], text["register_lead"],
                                         text["form_register_submit"], text["form_register_note"])
            fields = [("name", text["form_name"], "text", True), ("email", text["form_email"], "email", True),
                      ("password", text["form_password"], "password", True),
                      ("password2", text["form_password_repeat"], "password", True)]
            links = f'<span>{esc(text["register_have"])} <a href="{login}">{esc(text["form_login_submit"])}</a></span>'
        else:
            title, lead, submit, done = (text["recover_title"], text["recover_lead"],
                                         text["form_recover_submit"], text["form_recover_note"])
            fields = [("email", text["form_email"], "email", True)]
            links = f'<a href="{login}">{esc(text["recover_back"])}</a>'
        art = self.destinations[{"login": 0, "register": 1, "recover": 2}[kind] % len(self.destinations)]
        body = [
            '<section class="auth">',
            f'<div class="auth-art"><img src="{self.image_url("d-" + art.slug)}" width="{CARD_WIDTH}" '
            f'height="{CARD_HEIGHT}" alt=""><p class="auth-quote">{esc(text["auth_quote"])}</p></div>',
            '<div class="auth-panel"><div class="form-card">',
            f"<h1>{esc(title)}</h1>",
            f'<p class="lead">{esc(lead)}</p>',
            self.form(kind, fields, submit, done, links=links),
            "</div></div>",
            "</section>",
        ]
        address = self.account_url(kind)
        page = self.document(address, title, lead, body, section="account", indexed=False)
        self.add_page(address, page, self.founded)

    def page_account(self) -> None:
        text = self.text
        body = [
            *self.page_head(text["account_title"], "", [(text["account_title"], "")]),
            *self.section([
                '<div class="glance">',
                f"<h2>{esc(text['account_heading'])}</h2>",
                f'<p class="{self.skin.names["note"]}">{esc(text["account_lead"])}</p>',
                '<div class="actions">',
                self.button(text["account_login"], self.account_url("login")),
                self.button(text["account_contact"], self.contact_url(), "outline"),
                "</div>",
                "</div>",
            ], "compact"),
        ]
        address = self.account_url()
        page = self.document(address, text["account_title"], text["account_lead"], body, section="account",
                             indexed=False)
        self.add_page(address, page, self.founded)

    def page_legal(self, slug: str, title: str, sections: tuple) -> None:
        text = self.text
        fill = {"brand": self.title, "email": self.contacts["email"]}
        parts = [f'<p class="updated">{esc(text["legal_updated"])}: {esc(self.human_date(self.founded))}</p>']
        for heading, paragraph in sections:
            parts.append(f"<h2>{esc(heading)}</h2><p>{esc(paragraph.format(**fill))}</p>")
        body = [
            *self.page_head(title, "", [(title, "")]),
            *self.section([f'<div class="prose">{"".join(parts)}</div>'], "compact"),
        ]
        address = self.simple_url(slug)
        page = self.document(address, title, sections[0][1].format(**fill), body)
        self.add_page(address, page, self.founded)

    def page_404(self) -> None:
        text = self.text
        body = [
            f'<section class="notfound"><div class="{self.skin.names["wrap"]}">',
            '<p class="code" aria-hidden="true">404</p>',
            f"<h1>{esc(text['missing_title'])}</h1>",
            f"<p>{esc(text['missing_text'])}</p>",
            '<div class="actions">',
            self.button(text["missing_home"], "/"),
            self.button(text["missing_tours"], self.tours_url(), "outline"),
            "</div>",
            "</div></section>",
        ]
        page = self.document("/404.html", text["missing_title"], text["missing_text"], body, indexed=False)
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
            lines += [
                "<entry>",
                f"<title>{esc(tour.title)}</title>",
                f'<link href="{esc(link)}"/>',
                f"<id>{esc(link)}</id>",
                f"<updated>{tour.moment.strftime(stamp)}</updated>",
                f"<summary>{esc(self.type_text(tour.ttype))}</summary>",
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
    print(f"Палитра: {site.skin.palette}, эмблема: {site.skin.emblem}")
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
